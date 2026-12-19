//! One client connection: login, then requests until it closes.

use crate::state::{Device, Outgoing, Relay};
use dlm_proto::encoding::{b64, unb64, unb64_array};
use dlm_proto::sign::{auth_message, verify_bundle, verify_identity};
use dlm_proto::{
    decode_frame, encode_frame, AccountId, ClientMsg, ErrorCode, ServerMsg, MAX_CIPHERTEXT,
    MAX_DEVICES, MAX_FRAME, MAX_ONE_TIME_KEYS, MAX_STREAM_DATA, PROTOCOL_VERSION,
};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use rand::RngCore;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::io::{AsyncRead, AsyncWrite};
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
const RATE_PER_SEC: f64 = 10.0;
const RATE_BURST: f64 = 40.0;
const FETCH_COST: f64 = 5.0;

const STREAM_PER_SEC: f64 = 30.0;
const STREAM_BURST: f64 = 60.0;

const CHUNK_PER_SEC: f64 = 40.0;
const CHUNK_BURST: f64 = 80.0;

struct RateLimit {
    tokens: f64,
    rate: f64,
    burst: f64,
    last: Instant,
}

impl RateLimit {
    fn new(rate: f64, burst: f64) -> Self {
        Self {
            tokens: burst,
            rate,
            burst,
            last: Instant::now(),
        }
    }

    fn take(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        self.tokens =
            (self.tokens + now.duration_since(self.last).as_secs_f64() * self.rate).min(self.burst);
        self.last = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

pub async fn handle<S>(stream: S, relay: Arc<Relay>, conn: u64)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
{
    let config = WebSocketConfig::default()
        .max_message_size(Some(MAX_FRAME))
        .max_frame_size(Some(MAX_FRAME));
    let Ok(Ok(ws)) = tokio::time::timeout(
        LOGIN_TIMEOUT,
        tokio_tungstenite::accept_async_with_config(stream, Some(config)),
    )
    .await
    else {
        return;
    };
    let (mut sink, mut source) = ws.split();
    let (tx, mut rx) = mpsc::channel::<Outgoing>(256);

    let writer = tokio::spawn(async move {
        while let Some(out) = rx.recv().await {
            let (msg, last) = match out {
                Outgoing::Msg(m) => (m, false),
                Outgoing::Final(m) => (m, true),
            };
            let Ok(frame) = encode_frame(&msg) else {
                continue;
            };
            if sink.send(Message::Binary(frame.into())).await.is_err() || last {
                break;
            }
        }
        let _ = sink.close().await;
    });

    let mut nonce = [0u8; 32];
    OsRng.fill_bytes(&mut nonce);
    let _ = tx
        .send(Outgoing::Msg(ServerMsg::Challenge {
            version: PROTOCOL_VERSION,
            nonce: b64(&nonce),
        }))
        .await;

    let mut account: Option<Device> = None;
    // A connection that never logs in may still fetch bundles and send. That is how clients send
    // without the relay learning who they are. Once it has done so it can't log in.
    let mut anonymous = false;
    let mut limit = RateLimit::new(RATE_PER_SEC, RATE_BURST);
    let mut stream_limit = RateLimit::new(STREAM_PER_SEC, STREAM_BURST);
    let mut chunk_limit = RateLimit::new(CHUNK_PER_SEC, CHUNK_BURST);
    let opened = Instant::now();

    loop {
        let timeout = if account.is_some() || anonymous {
            IDLE_TIMEOUT
        } else {
            LOGIN_TIMEOUT.saturating_sub(opened.elapsed())
        };
        let frame = match tokio::time::timeout(timeout, source.next()).await {
            Ok(Some(Ok(Message::Binary(data)))) => data,
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            _ => break,
        };
        if writer.is_finished() {
            break;
        }
        let Ok(msg) = decode_frame::<ClientMsg>(&frame) else {
            let _ = tx.try_send(Outgoing::Final(ServerMsg::Error {
                code: ErrorCode::BadRequest,
                reference: None,
            }));
            break;
        };
        let cost = if matches!(msg, ClientMsg::FetchBundle { .. }) {
            FETCH_COST
        } else {
            1.0
        };
        let allowed = match msg {
            ClientMsg::Stream { .. } => stream_limit.take(1.0),
            ClientMsg::PutChunk { .. } | ClientMsg::GetChunk { .. } => chunk_limit.take(1.0),
            _ => limit.take(cost),
        };
        if matches!(msg, ClientMsg::Stream { .. }) && !allowed {
            continue;
        }
        if !allowed {
            if let ClientMsg::PutChunk { blob, index, .. } | ClientMsg::GetChunk { blob, index } =
                msg
            {
                let _ = tx.try_send(Outgoing::Msg(ServerMsg::ChunkError {
                    blob,
                    index,
                    code: ErrorCode::RateLimited,
                }));
                continue;
            }
            let reference = match &msg {
                ClientMsg::Send { reference, .. } => Some(*reference),
                _ => None,
            };
            let _ = tx.try_send(Outgoing::Msg(ServerMsg::Error {
                code: ErrorCode::RateLimited,
                reference,
            }));
            continue;
        }

        let me: Option<AccountId> = account.as_ref().map(|d| d.0);
        if me.is_none() && !matches!(msg, ClientMsg::Auth { .. }) {
            anonymous = matches!(
                msg,
                ClientMsg::FetchBundle { .. }
                    | ClientMsg::Send { .. }
                    | ClientMsg::Live { .. }
                    | ClientMsg::Stream { .. }
                    | ClientMsg::PutChunk { .. }
                    | ClientMsg::GetChunk { .. }
                    | ClientMsg::Ping
            ) || anonymous;
        }
        let reply = match (me, msg) {
            (None, ClientMsg::Auth { .. }) if anonymous => Some(ServerMsg::Error {
                code: ErrorCode::BadRequest,
                reference: None,
            }),
            (
                None,
                ClientMsg::Auth {
                    account_id,
                    identity_key,
                    device,
                    signature,
                },
            ) => {
                let ok = unb64_array::<32>(&device).is_some_and(|d| {
                    verify_identity(
                        &account_id,
                        &identity_key,
                        &auth_message(&nonce, &d),
                        &signature,
                    )
                    .is_ok()
                });
                if ok {
                    let this = (account_id, device);
                    account = Some(this.clone());
                    let _ = tx.send(Outgoing::Msg(ServerMsg::AuthOk)).await;
                    for queued in relay.login(this, conn, tx.clone()) {
                        let _ = tx.send(Outgoing::Msg(queued)).await;
                    }
                    None
                } else {
                    let _ = tx.try_send(Outgoing::Final(ServerMsg::Error {
                        code: ErrorCode::Unauthorized,
                        reference: None,
                    }));
                    break;
                }
            }
            (_, ClientMsg::Ping) => Some(ServerMsg::Pong),
            (
                _,
                ClientMsg::PutChunk {
                    blob,
                    index,
                    total,
                    data,
                },
            ) => {
                let result = match (unb64_array::<16>(&blob), unb64(&data)) {
                    (Some(id), Some(bytes)) => relay.blobs.put(id, index, total, bytes),
                    _ => Err(ErrorCode::BadRequest),
                };
                Some(match result {
                    Ok(()) => ServerMsg::ChunkStored { blob, index },
                    Err(code) => ServerMsg::ChunkError { blob, index, code },
                })
            }
            (_, ClientMsg::GetChunk { blob, index }) => {
                let found = unb64_array::<16>(&blob).and_then(|id| relay.blobs.get(&id, index));
                Some(match found {
                    Some(bytes) => ServerMsg::Chunk {
                        blob,
                        index,
                        data: b64(&bytes),
                    },
                    None => ServerMsg::ChunkError {
                        blob,
                        index,
                        code: ErrorCode::NotFound,
                    },
                })
            }
            (Some(_), ClientMsg::Auth { .. }) => Some(ServerMsg::Error {
                code: ErrorCode::BadRequest,
                reference: None,
            }),
            (Some(me), ClientMsg::PublishBundle { bundle }) => {
                let keys_ok = bundle.one_time_keys.len() <= MAX_ONE_TIME_KEYS
                    && bundle
                        .one_time_keys
                        .iter()
                        .chain(bundle.fallback_key.iter())
                        .all(|k| k.id.len() <= 64);
                let own_device = account.as_ref().is_some_and(|d| d.1 == bundle.curve_key);
                if keys_ok && own_device && verify_bundle(&me, &bundle).is_ok() {
                    relay.publish(me, bundle);
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::BadRequest,
                        reference: None,
                    })
                }
            }
            (_, ClientMsg::FetchBundle { account_id, known }) => {
                if known.len() <= MAX_DEVICES * 2 {
                    Some(ServerMsg::Bundle {
                        account_id,
                        bundles: relay.fetch(account_id, &known),
                    })
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::BadRequest,
                        reference: None,
                    })
                }
            }
            (Some(me), ClientMsg::RemoveDevice { device }) => {
                relay.remove_device(me, &device);
                None
            }
            (
                _,
                ClientMsg::Send {
                    to,
                    device,
                    reference,
                    ciphertext,
                },
            ) => {
                if ciphertext.len() > MAX_CIPHERTEXT {
                    Some(ServerMsg::Error {
                        code: ErrorCode::TooLarge,
                        reference: Some(reference),
                    })
                } else {
                    match relay.send((to, device), ciphertext) {
                        Ok(()) => Some(ServerMsg::Accepted { reference }),
                        Err(code) => Some(ServerMsg::Error {
                            code,
                            reference: Some(reference),
                        }),
                    }
                }
            }
            (Some(_), ClientMsg::Ack { ids }) => {
                if let (true, Some(this)) = (ids.len() <= 1000, &account) {
                    relay.ack(this, &ids);
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::BadRequest,
                        reference: None,
                    })
                }
            }
            (_, ClientMsg::Stream { to, device, data }) => {
                if data.len() <= MAX_STREAM_DATA {
                    relay.forward(&(to, device), ServerMsg::Stream { data });
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::TooLarge,
                        reference: None,
                    })
                }
            }
            (
                _,
                ClientMsg::Live {
                    to,
                    device,
                    ciphertext,
                },
            ) => {
                if ciphertext.len() <= MAX_CIPHERTEXT {
                    relay.forward(&(to, device), ServerMsg::Live { ciphertext });
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::TooLarge,
                        reference: None,
                    })
                }
            }
            (None, _) => Some(ServerMsg::Error {
                code: ErrorCode::Unauthorized,
                reference: None,
            }),
        };
        if let Some(reply) = reply {
            if tx.send(Outgoing::Msg(reply)).await.is_err() {
                break;
            }
        }
    }

    if let Some(this) = &account {
        relay.logout(this, conn);
    }
    drop(tx);
    let _ = writer.await;
}
