//! Embedded Tor (Arti): no separate Tor install needed.

use arti_client::{TorClient, TorClientConfig};
use std::path::PathBuf;
use std::sync::Arc;
use tor_rtcompat::PreferredRuntime;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TorMode {
    Off,
    /// Directory cache and guard state kept here between runs.
    Persistent(PathBuf),
    /// Everything in a temporary folder that's deleted on exit.
    Ephemeral,
}

pub struct Tor {
    pub client: Arc<TorClient<PreferredRuntime>>,
    _temp: Option<tempfile::TempDir>,
}

pub async fn bootstrap(mode: &TorMode) -> anyhow::Result<Option<Tor>> {
    let (dir, temp) = match mode {
        TorMode::Off => return Ok(None),
        TorMode::Persistent(dir) => (dir.clone(), None),
        TorMode::Ephemeral => {
            let temp = tempfile::Builder::new().prefix("dlm-tor-").tempdir()?;
            (temp.path().to_path_buf(), Some(temp))
        }
    };
    let mut builder = TorClientConfig::builder();
    builder
        .storage()
        .cache_dir(arti_client::config::CfgPath::new_literal(dir.join("cache")));
    builder
        .storage()
        .state_dir(arti_client::config::CfgPath::new_literal(dir.join("state")));
    builder.address_filter().allow_onion_addrs(true);
    if temp.is_some() {
        builder.storage().permissions().dangerously_trust_everyone();
    }
    let config = builder.build()?;
    let client = TorClient::create_bootstrapped(config).await?;
    Ok(Some(Tor {
        client,
        _temp: temp,
    }))
}
