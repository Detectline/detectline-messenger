//! Relay connection: connect (optionally through SOCKS5), log in, then pass frames both ways.

use crate::account::Identity;
use crate::tor::{Tor, TorMode};
use dlm_proto::encoding::unb64_array;
use dlm_proto::sign::auth_message;
use dlm_proto::{decode_frame, encode_frame, ClientMsg, ServerMsg, MAX_FRAME, PROTOCOL_VERSION};
use futures_util::{SinkExt, StreamExt};
use std::sync::Arc;
use std::time::Duration;
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::client::IntoClientRequest;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{Connector, WebSocketStream};

const PING_EVERY: Duration = Duration::from_secs(30);
const READ_TIMEOUT: Duration = Duration::from_secs(90);
const HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(30);
const MAX_BACKOFF: Duration = Duration::from_secs(60);

#[derive(Clone, Debug)]
pub struct NetConfig {
    pub relay: String,
    pub proxy: Option<String>,
    pub tor: TorMode,
}

#[derive(Debug)]
pub enum NetEvent {
    StartingTor,
    Connecting,
    Online,
    Message(ServerMsg),
    Offline(String),
    Replaced,
}

#[derive(Debug, thiserror::Error)]
enum NetError {
    #[error("{0}")]
    Msg(String),
}

fn err(msg: impl Into<String>) -> NetError {
    NetError::Msg(msg.into())
}

pub fn check_config(cfg: &NetConfig) -> anyhow::Result<()> {
    let (_, _, _) = target(&cfg.relay).map_err(|e| anyhow::anyhow!("{e}"))?;
    if let Some(proxy) = &cfg.proxy {
        proxy_addr(proxy).map_err(|e| anyhow::anyhow!("{e}"))?;
        if cfg.tor != TorMode::Off {
            anyhow::bail!("use either --proxy or the built-in Tor, not both");
        }
    }
    Ok(())
}

fn target(relay: &str) -> Result<(String, u16, bool), NetError> {
    let (tls, rest) = if let Some(r) = relay.strip_prefix("wss://") {
        (true, r)
    } else if let Some(r) = relay.strip_prefix("ws://") {
        (false, r)
    } else {
        return Err(err("the relay address must start with ws:// or wss://"));
    };
    let authority = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if authority.is_empty() || authority.contains('@') {
        return Err(err("the relay address has no host"));
    }
    let (host, port) = match authority.rsplit_once(':') {
        Some((h, p)) if !h.ends_with(']') || authority.starts_with('[') => (
            h.trim_matches(['[', ']']).to_string(),
            p.parse().map_err(|_| err("bad relay port"))?,
        ),
        _ => (
            authority.trim_matches(['[', ']']).to_string(),
            if tls { 443 } else { 80 },
        ),
    };
    Ok((host, port, tls))
}

fn proxy_addr(proxy: &str) -> Result<String, NetError> {
    let addr = proxy
        .strip_prefix("socks5h://")
        .or_else(|| proxy.strip_prefix("socks5://"))
        .ok_or_else(|| err("the proxy must be socks5h://host:port"))?;
    if addr.is_empty() || !addr.contains(':') {
        return Err(err("the proxy must be socks5h://host:port"));
    }
    Ok(addr.trim_end_matches('/').to_string())
}

fn tls_connector() -> Connector {
    let roots = rustls::RootCertStore {
        roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
    };
    let config = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::aws_lc_rs::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("ring supports the default TLS versions")
    .with_root_certificates(roots)
    .with_no_client_auth();
    Connector::Rustls(Arc::new(config))
}

trait Stream: AsyncRead + AsyncWrite + Unpin + Send {}
impl<T: AsyncRead + AsyncWrite + Unpin + Send> Stream for T {}

/// Opens a WebSocket to the relay. `isolate` asks for a separate Tor circuit, so the anonymous
/// connection can't be linked to the logged-in one by the path it takes.
async fn open(
    cfg: &NetConfig,
    tor: Option<&Tor>,
    isolate: bool,
) -> Result<WebSocketStream<impl AsyncRead + AsyncWrite + Unpin>, NetError> {
    let (host, port, tls) = target(&cfg.relay)?;
    let stream: Box<dyn Stream> = match (&cfg.proxy, tor) {
        (_, Some(tor)) => {
            let s = if isolate {
                tor.client
                    .isolated_client()
                    .connect((host.as_str(), port))
                    .await
            } else {
                tor.client.connect((host.as_str(), port)).await
            }
            .map_err(|e| err(format!("tor: {e}")))?;
            Box::new(s)
        }
        (Some(proxy), None) => {
            // The host name goes to the proxy unresolved, so DNS never leaves it. Fresh random
            // credentials make Tor (IsolateSOCKSAuth) put the anonymous connection on its own
            // circuit; proxies that don't take credentials get a plain connection.
            let addr = proxy_addr(proxy)?;
            let target = (host.as_str(), port);
            let isolated = if isolate {
                let user = format!("{:016x}", rand::random::<u64>());
                let pass = format!("{:016x}", rand::random::<u64>());
                tokio_socks::tcp::Socks5Stream::connect_with_password(
                    addr.as_str(),
                    target,
                    &user,
                    &pass,
                )
                .await
                .ok()
            } else {
                None
            };
            let s = match isolated {
                Some(s) => s,
                None => tokio_socks::tcp::Socks5Stream::connect(addr.as_str(), target)
                    .await
                    .map_err(|e| err(format!("proxy: {e}")))?,
            };
            Box::new(s.into_inner())
        }
        (None, None) => {
            let s = TcpStream::connect((host.as_str(), port))
                .await
                .map_err(|e| err(format!("connect: {e}")))?;
            let _ = s.set_nodelay(true);
            Box::new(s)
        }
    };
    let request = cfg
        .relay
        .as_str()
        .into_client_request()
        .map_err(|e| err(format!("relay address: {e}")))?;
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let connector = if tls {
        Some(tls_connector())
    } else {
        Some(Connector::Plain)
    };
    let (ws, _) =
        tokio_tungstenite::client_async_tls_with_config(request, stream, Some(config), connector)
            .await
            .map_err(|e| err(format!("handshake: {e}")))?;
    Ok(ws)
}

async fn session(
    cfg: &NetConfig,
    tor: Option<&Tor>,
    identity: &Identity,
    device: &str,
    outbox: &mut mpsc::Receiver<ClientMsg>,
    events: &mpsc::Sender<NetEvent>,
) -> Result<(), NetError> {
    let mut ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, open(cfg, tor, false))
        .await
        .map_err(|_| err("timed out"))??;

    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read(&mut ws))
        .await
        .map_err(|_| err("timed out"))??;
    let ServerMsg::Challenge { version, nonce } = first else {
        return Err(err("relay didn't send a challenge"));
    };
    if version != PROTOCOL_VERSION {
        return Err(err(format!(
            "relay speaks protocol {version}, this client speaks {PROTOCOL_VERSION}"
        )));
    }
    let nonce = unb64_array::<32>(&nonce).ok_or_else(|| err("bad challenge"))?;
    let device_key = unb64_array::<32>(device).ok_or_else(|| err("bad device key"))?;
    let auth = ClientMsg::Auth {
        account_id: identity.id,
        identity_key: identity.identity_key(),
        device: device.to_string(),
        signature: identity.sign(&auth_message(&nonce, &device_key)),
    };
    write(&mut ws, &auth).await?;
    match tokio::time::timeout(HANDSHAKE_TIMEOUT, read(&mut ws))
        .await
        .map_err(|_| err("timed out"))??
    {
        ServerMsg::AuthOk => {}
        ServerMsg::Error { code, .. } => return Err(err(format!("login refused ({code:?})"))),
        _ => return Err(err("unexpected reply to login")),
    }
    let _ = events.send(NetEvent::Online).await;

    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    loop {
        tokio::select! {
            incoming = tokio::time::timeout(READ_TIMEOUT, read(&mut ws)) => {
                let msg = incoming.map_err(|_| err("relay stopped answering"))??;
                if matches!(msg, ServerMsg::Replaced) {
                    let _ = events.send(NetEvent::Replaced).await;
                    return Ok(());
                }
                if events.send(NetEvent::Message(msg)).await.is_err() {
                    return Ok(());
                }
            }
            out = outbox.recv() => match out {
                Some(msg) => write(&mut ws, &msg).await?,
                None => {
                    let _ = ws.close(None).await;
                    return Ok(());
                }
            },
            _ = ping.tick() => write(&mut ws, &ClientMsg::Ping).await?,
        }
    }
}

async fn read<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
) -> Result<ServerMsg, NetError> {
    loop {
        match ws.next().await {
            Some(Ok(Message::Binary(data))) => {
                return decode_frame(&data).map_err(|e| err(format!("bad frame: {e}")))
            }
            Some(Ok(Message::Ping(_) | Message::Pong(_))) => continue,
            Some(Ok(Message::Close(_))) | None => return Err(err("relay closed the connection")),
            Some(Ok(_)) => return Err(err("unexpected frame")),
            Some(Err(e)) => return Err(err(e.to_string())),
        }
    }
}

async fn write<S: AsyncRead + AsyncWrite + Unpin>(
    ws: &mut WebSocketStream<S>,
    msg: &ClientMsg,
) -> Result<(), NetError> {
    let frame = encode_frame(msg).map_err(|e| err(e.to_string()))?;
    ws.send(Message::Binary(frame.into()))
        .await
        .map_err(|e| err(e.to_string()))
}

/// The connection that never logs in. It carries everything that would tie you to the people
/// you talk to: bundle fetches, sealed messages, typing indicators and call audio.
async fn anonymous_session(
    cfg: &NetConfig,
    tor: Option<&Tor>,
    outbox: &mut mpsc::Receiver<ClientMsg>,
    events: &mpsc::Sender<NetEvent>,
) -> Result<(), NetError> {
    let mut ws = tokio::time::timeout(HANDSHAKE_TIMEOUT, open(cfg, tor, true))
        .await
        .map_err(|_| err("timed out"))??;
    let first = tokio::time::timeout(HANDSHAKE_TIMEOUT, read(&mut ws))
        .await
        .map_err(|_| err("timed out"))??;
    if !matches!(first, ServerMsg::Challenge { version, .. } if version == PROTOCOL_VERSION) {
        return Err(err("unexpected greeting"));
    }
    write(&mut ws, &ClientMsg::Ping).await?;
    let mut ping = tokio::time::interval(PING_EVERY);
    ping.tick().await;
    loop {
        tokio::select! {
            incoming = tokio::time::timeout(READ_TIMEOUT, read(&mut ws)) => {
                let msg = incoming.map_err(|_| err("relay stopped answering"))??;
                if matches!(msg, ServerMsg::Pong) {
                    continue;
                }
                if events.send(NetEvent::Message(msg)).await.is_err() {
                    return Ok(());
                }
            }
            out = outbox.recv() => match out {
                Some(msg) => write(&mut ws, &msg).await?,
                None => {
                    let _ = ws.close(None).await;
                    return Ok(());
                }
            },
            _ = ping.tick() => write(&mut ws, &ClientMsg::Ping).await?,
        }
    }
}

fn is_anonymous(msg: &ClientMsg) -> bool {
    matches!(
        msg,
        ClientMsg::FetchBundle { .. }
            | ClientMsg::Send { .. }
            | ClientMsg::Live { .. }
            | ClientMsg::Stream { .. }
            | ClientMsg::PutChunk { .. }
            | ClientMsg::GetChunk { .. }
    )
}

struct AbortOnDrop(tokio::task::JoinHandle<()>);

impl Drop for AbortOnDrop {
    fn drop(&mut self) {
        self.0.abort();
    }
}

async fn start_tor(cfg: &NetConfig, events: &mpsc::Sender<NetEvent>) -> Option<Option<Arc<Tor>>> {
    if cfg.tor == TorMode::Off {
        return Some(None);
    }
    let mut backoff = Duration::from_secs(1);
    loop {
        events.send(NetEvent::StartingTor).await.ok()?;
        match crate::tor::bootstrap(&cfg.tor).await {
            Ok(t) => return Some(t.map(Arc::new)),
            Err(e) => {
                events
                    .send(NetEvent::Offline(format!("tor: {e}")))
                    .await
                    .ok()?;
                tokio::time::sleep(backoff).await;
                backoff = (backoff * 2).min(MAX_BACKOFF);
            }
        }
    }
}

pub fn spawn(
    cfg: NetConfig,
    identity: Arc<Identity>,
    device: String,
    mut outbox: mpsc::Receiver<ClientMsg>,
    events: mpsc::Sender<NetEvent>,
) -> tokio::task::JoinHandle<()> {
    tokio::spawn(async move {
        let Some(tor) = start_tor(&cfg, &events).await else {
            return;
        };
        let (main_tx, mut main_rx) = mpsc::channel(1024);
        let (anon_tx, mut anon_rx) = mpsc::channel(1024);
        let _split = AbortOnDrop(tokio::spawn(async move {
            while let Some(msg) = outbox.recv().await {
                let tx = if is_anonymous(&msg) {
                    &anon_tx
                } else {
                    &main_tx
                };
                if tx.send(msg).await.is_err() {
                    return;
                }
            }
        }));
        let _anonymous = {
            let (cfg, tor, events) = (cfg.clone(), tor.clone(), events.clone());
            AbortOnDrop(tokio::spawn(async move {
                let mut backoff = Duration::from_secs(1);
                loop {
                    match anonymous_session(&cfg, tor.as_deref(), &mut anon_rx, &events).await {
                        Ok(()) => return,
                        Err(_) if events.is_closed() => return,
                        Err(_) => {}
                    }
                    tokio::time::sleep(backoff).await;
                    backoff = (backoff * 2).min(MAX_BACKOFF);
                }
            }))
        };
        let mut backoff = Duration::from_secs(1);
        loop {
            let _ = events.send(NetEvent::Connecting).await;
            let started = tokio::time::Instant::now();
            match session(
                &cfg,
                tor.as_deref(),
                &identity,
                &device,
                &mut main_rx,
                &events,
            )
            .await
            {
                Ok(()) => return,
                Err(e) => {
                    if events.send(NetEvent::Offline(e.to_string())).await.is_err() {
                        return;
                    }
                }
            }
            if started.elapsed() > Duration::from_secs(60) {
                backoff = Duration::from_secs(1);
            }
            tokio::time::sleep(backoff).await;
            backoff = (backoff * 2).min(MAX_BACKOFF);
        }
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn relay_addresses() {
        assert_eq!(
            target("ws://127.0.0.1:7700").unwrap(),
            ("127.0.0.1".into(), 7700, false)
        );
        assert_eq!(
            target("wss://relay.example.org").unwrap(),
            ("relay.example.org".into(), 443, true)
        );
        assert_eq!(
            target("ws://abc.onion/").unwrap(),
            ("abc.onion".into(), 80, false)
        );
        assert_eq!(
            target("ws://[::1]:9000").unwrap(),
            ("::1".into(), 9000, false)
        );
        assert!(target("http://x").is_err());
        assert!(target("ws://user@host").is_err());
    }

    #[test]
    fn proxy_addresses() {
        assert_eq!(
            proxy_addr("socks5h://127.0.0.1:9050").unwrap(),
            "127.0.0.1:9050"
        );
        assert!(proxy_addr("http://127.0.0.1:8080").is_err());
    }

    #[test]
    fn what_goes_over_the_anonymous_connection() {
        let id: dlm_proto::AccountId = "0000000000000000".parse().unwrap();
        assert!(is_anonymous(&ClientMsg::FetchBundle {
            account_id: id,
            known: vec![]
        }));
        assert!(is_anonymous(&ClientMsg::Send {
            to: id,
            device: String::new(),
            reference: 1,
            ciphertext: String::new()
        }));
        assert!(!is_anonymous(&ClientMsg::Ack { ids: vec![] }));
        assert!(!is_anonymous(&ClientMsg::RemoveDevice {
            device: String::new()
        }));
    }
}
