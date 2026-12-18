//! Serving the relay as a Tor onion service through embedded Arti.

use crate::Server;
use arti_client::config::CfgPath;
use arti_client::{TorClient, TorClientConfig};
use futures_util::StreamExt;
use std::path::Path;
use tor_cell::relaycell::msg::Connected;
use tor_hsservice::config::OnionServiceConfigBuilder;
use tor_hsservice::{handle_rend_requests, HsNickname};
use tor_proto::stream::IncomingStreamRequest;

pub const ONION_PORT: u16 = 80;

/// Starts the onion service and returns its address once launched. Keys live in `dir`, so the
/// address stays the same across restarts.
pub async fn serve_onion(server: Server, dir: &Path) -> anyhow::Result<String> {
    let mut builder = TorClientConfig::builder();
    builder
        .storage()
        .cache_dir(CfgPath::new_literal(dir.join("cache")));
    builder
        .storage()
        .state_dir(CfgPath::new_literal(dir.join("state")));
    let client = TorClient::create_bootstrapped(builder.build()?).await?;

    let config = OnionServiceConfigBuilder::default()
        .nickname(HsNickname::new("dlm-relay".into())?)
        .build()?;
    let (service, requests) = client
        .launch_onion_service(config)?
        .ok_or_else(|| anyhow::anyhow!("onion services are disabled"))?;
    let address = service
        .onion_address()
        .map(|id| safelog::DisplayRedacted::display_unredacted(&id).to_string())
        .ok_or_else(|| anyhow::anyhow!("onion address not available"))?;

    tokio::spawn(async move {
        let _keep = (client, service);
        let mut streams = Box::pin(handle_rend_requests(requests));
        while let Some(request) = streams.next().await {
            let wanted = matches!(request.request(), IncomingStreamRequest::Begin(b) if b.port().get() == ONION_PORT);
            if !wanted {
                let _ = request.shutdown_circuit();
                continue;
            }
            if let Ok(stream) = request.accept(Connected::new_empty()).await {
                server.accept(stream).await;
            }
        }
    });
    Ok(address)
}
