//! One client connection: login, then requests until it closes.

use crate::state::{Outgoing, Relay};
use dlm_proto::encoding::b64;
use dlm_proto::sign::{auth_message, verify_bundle, verify_identity};
use dlm_proto::{
    decode_frame, encode_frame, AccountId, ClientMsg, ErrorCode, ServerMsg, MAX_CIPHERTEXT,
    MAX_FRAME, MAX_ONE_TIME_KEYS, PROTOCOL_VERSION,
};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use rand::RngCore;
use std::sync::Arc;
use std::time::{Duration, Instant};
use tokio::net::TcpStream;
use tokio::sync::mpsc;
use tokio_tungstenite::tungstenite::protocol::WebSocketConfig;
use tokio_tungstenite::tungstenite::Message;

/// A connection must log in within this time.
const LOGIN_TIMEOUT: Duration = Duration::from_secs(15);
/// A connection that sends nothing (not even a ping) for this long is closed.
const IDLE_TIMEOUT: Duration = Duration::from_secs(120);
/// Requests per second a connection may make on average, and how many it may burst.
const RATE_PER_SEC: f64 = 10.0;
const RATE_BURST: f64 = 40.0;
/// Fetching a bundle claims a one-time key, so it costs more than other requests.
const FETCH_COST: f64 = 5.0;

struct RateLimit {
    tokens: f64,
    last: Instant,
}

impl RateLimit {
    fn new() -> Self {
        Self {
            tokens: RATE_BURST,
            last: Instant::now(),
        }
    }

    fn take(&mut self, cost: f64) -> bool {
        let now = Instant::now();
        self.tokens = (self.tokens + now.duration_since(self.last).as_secs_f64() * RATE_PER_SEC)
            .min(RATE_BURST);
        self.last = now;
        if self.tokens >= cost {
            self.tokens -= cost;
            true
        } else {
            false
        }
    }
}

pub async fn handle(stream: TcpStream, relay: Arc<Relay>, conn: u64) {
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

    // Writer: everything to this client goes through one task, padded into frames.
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

    let mut account: Option<AccountId> = None;
    let mut limit = RateLimit::new();
    let opened = Instant::now();

    loop {
        let timeout = if account.is_some() {
            IDLE_TIMEOUT
        } else {
            LOGIN_TIMEOUT.saturating_sub(opened.elapsed())
        };
        let frame = match tokio::time::timeout(timeout, source.next()).await {
            Ok(Some(Ok(Message::Binary(data)))) => data,
            Ok(Some(Ok(Message::Ping(_) | Message::Pong(_)))) => continue,
            // Text frames, close frames, errors and timeouts all end the connection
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
        if !limit.take(cost) {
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

        let reply = match (account, msg) {
            (
                None,
                ClientMsg::Auth {
                    account_id,
                    identity_key,
                    signature,
                },
            ) => {
                if verify_identity(
                    &account_id,
                    &identity_key,
                    &auth_message(&nonce),
                    &signature,
                )
                .is_ok()
                {
                    account = Some(account_id);
                    let _ = tx.send(Outgoing::Msg(ServerMsg::AuthOk)).await;
                    for queued in relay.login(account_id, conn, tx.clone()) {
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
            (None, ClientMsg::Ping) => Some(ServerMsg::Pong),
            (None, _) => Some(ServerMsg::Error {
                code: ErrorCode::Unauthorized,
                reference: None,
            }),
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
                if keys_ok && verify_bundle(&me, &bundle).is_ok() {
                    relay.publish(me, bundle);
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::BadRequest,
                        reference: None,
                    })
                }
            }
            (Some(_), ClientMsg::FetchBundle { account_id }) => Some(ServerMsg::Bundle {
                account_id,
                bundle: relay.fetch(account_id),
            }),
            (
                Some(_),
                ClientMsg::Send {
                    to,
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
                    match relay.send(to, ciphertext) {
                        Ok(()) => Some(ServerMsg::Accepted { reference }),
                        Err(code) => Some(ServerMsg::Error {
                            code,
                            reference: Some(reference),
                        }),
                    }
                }
            }
            (Some(me), ClientMsg::Ack { ids }) => {
                if ids.len() <= 1000 {
                    relay.ack(me, &ids);
                    None
                } else {
                    Some(ServerMsg::Error {
                        code: ErrorCode::BadRequest,
                        reference: None,
                    })
                }
            }
            (Some(_), ClientMsg::Ping) => Some(ServerMsg::Pong),
        };
        if let Some(reply) = reply {
            if tx.send(Outgoing::Msg(reply)).await.is_err() {
                break;
            }
        }
    }

    if let Some(me) = account {
        relay.logout(me, conn);
    }
    drop(tx);
    let _ = writer.await;
}
