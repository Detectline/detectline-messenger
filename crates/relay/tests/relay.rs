//! End to end against a real relay on a local port: login, bundles, mailboxes, limits.

use dlm_proto::encoding::{b64, unb64_array};
use dlm_proto::sign::{auth_message, bundle_message};
use dlm_proto::{
    decode_frame, encode_frame, AccountId, Bundle, ClientMsg, ErrorCode, OneTimeKey, ServerMsg,
};
use dlm_relay::{serve, Limits, Relay};
use ed25519_dalek::{Signer, SigningKey};
use futures_util::{SinkExt, StreamExt};
use rand::rngs::OsRng;
use std::sync::Arc;
use std::time::Duration;
use tokio::net::{TcpListener, TcpStream};
use tokio_tungstenite::tungstenite::Message;
use tokio_tungstenite::{MaybeTlsStream, WebSocketStream};

type Ws = WebSocketStream<MaybeTlsStream<TcpStream>>;

async fn start() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, Arc::new(Relay::new(Limits::default()))));
    format!("ws://{addr}")
}

async fn send(ws: &mut Ws, msg: &ClientMsg) {
    ws.send(Message::Binary(encode_frame(msg).unwrap().into()))
        .await
        .unwrap();
}

async fn recv(ws: &mut Ws) -> ServerMsg {
    loop {
        let msg = tokio::time::timeout(Duration::from_secs(5), ws.next())
            .await
            .unwrap()
            .unwrap()
            .unwrap();
        if let Message::Binary(data) = msg {
            return decode_frame(&data).unwrap();
        }
    }
}

struct Client {
    key: SigningKey,
    id: AccountId,
    device: [u8; 32],
    ws: Ws,
}

impl Client {
    fn device(&self) -> String {
        b64(&self.device)
    }
}

async fn connect(url: &str, key: SigningKey) -> (Client, [u8; 32]) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let ServerMsg::Challenge { nonce, .. } = recv(&mut ws).await else {
        panic!("expected a challenge")
    };
    let nonce = unb64_array::<32>(&nonce).unwrap();
    let id = AccountId::from_identity_key(key.verifying_key().as_bytes());
    let device = rand::random();
    (
        Client {
            key,
            id,
            device,
            ws,
        },
        nonce,
    )
}

async fn login(url: &str, key: SigningKey) -> Client {
    login_device(url, key, rand::random()).await
}

async fn login_device(url: &str, key: SigningKey, device: [u8; 32]) -> Client {
    let (mut c, nonce) = connect(url, key).await;
    c.device = device;
    let sig = c.key.sign(&auth_message(&nonce, &c.device));
    let auth = ClientMsg::Auth {
        account_id: c.id,
        identity_key: b64(c.key.verifying_key().as_bytes()),
        device: c.device(),
        signature: b64(&sig.to_bytes()),
    };
    send(&mut c.ws, &auth).await;
    assert!(matches!(recv(&mut c.ws).await, ServerMsg::AuthOk));
    c
}

async fn publish(c: &mut Client, keys: usize) {
    let bundle = bundle_for(c, keys);
    send(&mut c.ws, &ClientMsg::PublishBundle { bundle }).await;
    send(&mut c.ws, &ClientMsg::Ping).await;
    assert!(matches!(recv(&mut c.ws).await, ServerMsg::Pong));
}

fn bundle_for(c: &Client, keys: usize) -> Bundle {
    let curve = c.device;
    let signing = [4u8; 32];
    let seal = [5u8; 32];
    Bundle {
        identity_key: b64(c.key.verifying_key().as_bytes()),
        curve_key: b64(&curve),
        signing_key: b64(&signing),
        seal_key: b64(&seal),
        signature: b64(&c
            .key
            .sign(&bundle_message(&c.id, &curve, &signing, &seal))
            .to_bytes()),
        one_time_keys: (0..keys)
            .map(|i| OneTimeKey {
                id: format!("k{i}"),
                key: b64(&[i as u8; 32]),
            })
            .collect(),
        fallback_key: Some(OneTimeKey {
            id: "fb".into(),
            key: b64(&[99u8; 32]),
        }),
    }
}

#[tokio::test]
async fn login_needs_a_valid_signature() {
    let url = start().await;
    let (mut c, nonce) = connect(&url, SigningKey::generate(&mut OsRng)).await;
    let other = SigningKey::generate(&mut OsRng);
    let auth = ClientMsg::Auth {
        account_id: c.id,
        identity_key: b64(c.key.verifying_key().as_bytes()),
        device: c.device(),
        signature: b64(&other.sign(&auth_message(&nonce, &c.device)).to_bytes()),
    };
    send(&mut c.ws, &auth).await;
    assert!(matches!(
        recv(&mut c.ws).await,
        ServerMsg::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
}

#[tokio::test]
async fn requests_before_login_are_refused() {
    let url = start().await;
    let (mut c, _) = connect(&url, SigningKey::generate(&mut OsRng)).await;
    let msg = ClientMsg::Ack { ids: vec![1] };
    send(&mut c.ws, &msg).await;
    assert!(matches!(
        recv(&mut c.ws).await,
        ServerMsg::Error {
            code: ErrorCode::Unauthorized,
            ..
        }
    ));
}

#[tokio::test]
async fn bundles_are_verified_and_keys_claimed_once() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let mut bob = login(&url, SigningKey::generate(&mut OsRng)).await;

    let mut forged = bundle_for(&bob, 1);
    forged.identity_key = b64(alice.key.verifying_key().as_bytes());
    send(&mut bob.ws, &ClientMsg::PublishBundle { bundle: forged }).await;
    assert!(matches!(
        recv(&mut bob.ws).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));

    let mut someone_elses = bundle_for(&bob, 1);
    someone_elses.curve_key = b64(&[8u8; 32]);
    someone_elses.signature = b64(&bob
        .key
        .sign(&bundle_message(&bob.id, &[8u8; 32], &[4u8; 32], &[5u8; 32]))
        .to_bytes());
    send(
        &mut bob.ws,
        &ClientMsg::PublishBundle {
            bundle: someone_elses,
        },
    )
    .await;
    assert!(matches!(
        recv(&mut bob.ws).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));

    let bundle = bundle_for(&bob, 2);
    send(&mut bob.ws, &ClientMsg::PublishBundle { bundle }).await;
    let fetch = ClientMsg::FetchBundle {
        account_id: bob.id,
        known: vec![],
    };
    for expected in ["k0", "k1"] {
        send(&mut alice.ws, &fetch).await;
        let ServerMsg::Bundle { bundles, .. } = recv(&mut alice.ws).await else {
            panic!()
        };
        assert_eq!(bundles.len(), 1);
        assert!(bundles[0].verify(&bob.id));
        assert_eq!(bundles[0].one_time_keys[0].id, expected);
    }
    send(&mut alice.ws, &fetch).await;
    let ServerMsg::Bundle { mut bundles, .. } = recv(&mut alice.ws).await else {
        panic!()
    };
    let b = bundles.remove(0);
    assert!(b.one_time_keys.is_empty());
    assert_eq!(b.fallback_key.unwrap().id, "fb");
    loop {
        if let ServerMsg::KeysLow { .. } = recv(&mut bob.ws).await {
            break;
        }
    }
}

#[tokio::test]
async fn offline_messages_wait_until_acknowledged() {
    let url = start().await;
    let bob_key = SigningKey::generate(&mut OsRng);
    let bob_id = AccountId::from_identity_key(bob_key.verifying_key().as_bytes());
    let bob_device: [u8; 32] = rand::random();
    let mut bob = login_device(&url, bob_key.clone(), bob_device).await;
    publish(&mut bob, 1).await;
    drop(bob);
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;

    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: bob_id,
            device: b64(&[1u8; 32]),
            reference: 6,
            ciphertext: "lost".into(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Error {
            code: ErrorCode::UnknownDevice,
            reference: Some(6)
        }
    ));
    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: bob_id,
            device: b64(&bob_device),
            reference: 7,
            ciphertext: "secret".into(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Accepted { reference: 7 }
    ));

    let mut bob = login_device(&url, bob_key.clone(), bob_device).await;
    let ServerMsg::Deliver { id, ciphertext } = recv(&mut bob.ws).await else {
        panic!()
    };
    assert_eq!(ciphertext, "secret");
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut bob = login_device(&url, bob_key.clone(), bob_device).await;
    let ServerMsg::Deliver { id: again, .. } = recv(&mut bob.ws).await else {
        panic!()
    };
    assert_eq!(id, again);
    send(&mut bob.ws, &ClientMsg::Ack { ids: vec![id] }).await;
    send(&mut bob.ws, &ClientMsg::Ping).await;
    assert!(matches!(recv(&mut bob.ws).await, ServerMsg::Pong));
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut bob = login_device(&url, bob_key, bob_device).await;
    send(&mut bob.ws, &ClientMsg::Ping).await;
    assert!(
        matches!(recv(&mut bob.ws).await, ServerMsg::Pong),
        "nothing left to deliver"
    );
}

#[tokio::test]
async fn online_recipient_gets_it_right_away() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let mut bob = login(&url, SigningKey::generate(&mut OsRng)).await;
    publish(&mut bob, 0).await;
    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: bob.id,
            device: bob.device(),
            reference: 1,
            ciphertext: "hi".into(),
        },
    )
    .await;
    let ServerMsg::Deliver { ciphertext, .. } = recv(&mut bob.ws).await else {
        panic!()
    };
    assert_eq!(ciphertext, "hi");
}

#[tokio::test]
async fn second_login_replaces_the_first() {
    let url = start().await;
    let key = SigningKey::generate(&mut OsRng);
    let mut first = login(&url, key.clone()).await;
    let mut other_device = login(&url, key.clone()).await;
    let _second = login_device(&url, key, first.device).await;
    assert!(matches!(recv(&mut first.ws).await, ServerMsg::Replaced));
    send(&mut other_device.ws, &ClientMsg::Ping).await;
    assert!(matches!(recv(&mut other_device.ws).await, ServerMsg::Pong));
}

#[tokio::test]
async fn oversized_and_unpadded_input_is_rejected() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let huge = "x".repeat(dlm_proto::MAX_CIPHERTEXT + 1);
    let msg = ClientMsg::Send {
        to: alice.id,
        device: alice.device(),
        reference: 2,
        ciphertext: huge,
    };
    send(&mut alice.ws, &msg).await;
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Error {
            code: ErrorCode::TooLarge,
            reference: Some(2)
        }
    ));
    alice
        .ws
        .send(Message::Binary(vec![1, 2, 3].into()))
        .await
        .unwrap();
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn floods_are_rate_limited() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    for _ in 0..60 {
        send(&mut alice.ws, &ClientMsg::Ping).await;
    }
    let mut limited = false;
    for _ in 0..60 {
        if let ServerMsg::Error {
            code: ErrorCode::RateLimited,
            ..
        } = recv(&mut alice.ws).await
        {
            limited = true;
            break;
        }
    }
    assert!(limited);
}

#[tokio::test]
async fn streams_reach_online_accounts_and_are_never_stored() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let bob_key = SigningKey::generate(&mut OsRng);
    let bob_id = AccountId::from_identity_key(bob_key.verifying_key().as_bytes());
    let bob_device: [u8; 32] = rand::random();

    send(
        &mut alice.ws,
        &ClientMsg::Stream {
            to: bob_id,
            device: b64(&bob_device),
            data: "lost".into(),
        },
    )
    .await;
    let mut bob = login_device(&url, bob_key, bob_device).await;
    send(
        &mut alice.ws,
        &ClientMsg::Stream {
            to: bob_id,
            device: b64(&bob_device),
            data: "live".into(),
        },
    )
    .await;
    let ServerMsg::Stream { data } = recv(&mut bob.ws).await else {
        panic!("expected a stream")
    };
    assert_eq!(data, "live");

    let huge = "x".repeat(dlm_proto::MAX_STREAM_DATA + 1);
    send(
        &mut alice.ws,
        &ClientMsg::Stream {
            to: bob_id,
            device: b64(&bob_device),
            data: huge,
        },
    )
    .await;
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Error {
            code: ErrorCode::TooLarge,
            ..
        }
    ));
}

#[tokio::test]
async fn live_messages_reach_online_accounts_and_are_never_stored() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let bob_key = SigningKey::generate(&mut OsRng);
    let bob_id = AccountId::from_identity_key(bob_key.verifying_key().as_bytes());
    let bob_device: [u8; 32] = rand::random();
    send(
        &mut alice.ws,
        &ClientMsg::Live {
            to: bob_id,
            device: b64(&bob_device),
            ciphertext: "lost".into(),
        },
    )
    .await;
    let mut bob = login_device(&url, bob_key, bob_device).await;
    send(
        &mut alice.ws,
        &ClientMsg::Live {
            to: bob_id,
            device: b64(&bob_device),
            ciphertext: "typing".into(),
        },
    )
    .await;
    let ServerMsg::Live { ciphertext } = recv(&mut bob.ws).await else {
        panic!("expected a live message")
    };
    assert_eq!(ciphertext, "typing");
}

#[tokio::test]
async fn anonymous_connections_can_send_but_not_log_in() {
    let url = start().await;
    let mut bob = login(&url, SigningKey::generate(&mut OsRng)).await;
    publish(&mut bob, 1).await;

    let (mut anon, nonce) = connect(&url, SigningKey::generate(&mut OsRng)).await;
    send(
        &mut anon.ws,
        &ClientMsg::FetchBundle {
            account_id: bob.id,
            known: vec![],
        },
    )
    .await;
    let ServerMsg::Bundle { bundles, .. } = recv(&mut anon.ws).await else {
        panic!()
    };
    assert_eq!(bundles.len(), 1);
    let msg = ClientMsg::Send {
        to: bob.id,
        device: bob.device(),
        reference: 3,
        ciphertext: "from nobody".into(),
    };
    send(&mut anon.ws, &msg).await;
    assert!(matches!(
        recv(&mut anon.ws).await,
        ServerMsg::Accepted { reference: 3 }
    ));
    let ciphertext = loop {
        if let ServerMsg::Deliver { ciphertext, .. } = recv(&mut bob.ws).await {
            break ciphertext;
        }
    };
    assert_eq!(ciphertext, "from nobody");

    let auth = ClientMsg::Auth {
        account_id: anon.id,
        identity_key: b64(anon.key.verifying_key().as_bytes()),
        device: anon.device(),
        signature: b64(&anon
            .key
            .sign(&auth_message(&nonce, &anon.device))
            .to_bytes()),
    };
    send(&mut anon.ws, &auth).await;
    assert!(matches!(
        recv(&mut anon.ws).await,
        ServerMsg::Error {
            code: ErrorCode::BadRequest,
            ..
        }
    ));
}

#[tokio::test]
async fn file_chunks_are_stored_and_fetched_anonymously() {
    let url = start().await;
    let (mut up, _) = connect(&url, SigningKey::generate(&mut OsRng)).await;
    let blob = b64(&[7u8; 16]);
    send(
        &mut up.ws,
        &ClientMsg::PutChunk {
            blob: blob.clone(),
            index: 0,
            total: 2,
            data: b64(b"sealed bytes"),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut up.ws).await,
        ServerMsg::ChunkStored { index: 0, .. }
    ));
    let (mut down, _) = connect(&url, SigningKey::generate(&mut OsRng)).await;
    send(
        &mut down.ws,
        &ClientMsg::GetChunk {
            blob: blob.clone(),
            index: 0,
        },
    )
    .await;
    let ServerMsg::Chunk { data, .. } = recv(&mut down.ws).await else {
        panic!()
    };
    assert_eq!(data, b64(b"sealed bytes"));
    send(&mut down.ws, &ClientMsg::GetChunk { blob, index: 1 }).await;
    assert!(matches!(
        recv(&mut down.ws).await,
        ServerMsg::ChunkError {
            code: ErrorCode::NotFound,
            ..
        }
    ));
}
