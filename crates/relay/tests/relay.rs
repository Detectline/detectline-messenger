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
    ws: Ws,
}

async fn connect(url: &str, key: SigningKey) -> (Client, [u8; 32]) {
    let (mut ws, _) = tokio_tungstenite::connect_async(url).await.unwrap();
    let ServerMsg::Challenge { nonce, .. } = recv(&mut ws).await else {
        panic!("expected a challenge")
    };
    let nonce = unb64_array::<32>(&nonce).unwrap();
    let id = AccountId::from_identity_key(key.verifying_key().as_bytes());
    (Client { key, id, ws }, nonce)
}

async fn login(url: &str, key: SigningKey) -> Client {
    let (mut c, nonce) = connect(url, key).await;
    let sig = c.key.sign(&auth_message(&nonce));
    let auth = ClientMsg::Auth {
        account_id: c.id,
        identity_key: b64(c.key.verifying_key().as_bytes()),
        signature: b64(&sig.to_bytes()),
    };
    send(&mut c.ws, &auth).await;
    assert!(matches!(recv(&mut c.ws).await, ServerMsg::AuthOk));
    c
}

fn bundle_for(c: &Client, keys: usize) -> Bundle {
    let curve = [3u8; 32];
    let signing = [4u8; 32];
    Bundle {
        identity_key: b64(c.key.verifying_key().as_bytes()),
        curve_key: b64(&curve),
        signing_key: b64(&signing),
        signature: b64(&c
            .key
            .sign(&bundle_message(&c.id, &curve, &signing))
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
        signature: b64(&other.sign(&auth_message(&nonce)).to_bytes()),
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
    send(
        &mut c.ws,
        &ClientMsg::Send {
            to: c.id,
            reference: 1,
            ciphertext: "x".into(),
        },
    )
    .await;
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

    let bundle = bundle_for(&bob, 2);
    send(&mut bob.ws, &ClientMsg::PublishBundle { bundle }).await;
    for expected in ["k0", "k1"] {
        send(
            &mut alice.ws,
            &ClientMsg::FetchBundle { account_id: bob.id },
        )
        .await;
        let ServerMsg::Bundle {
            bundle: Some(b), ..
        } = recv(&mut alice.ws).await
        else {
            panic!()
        };
        assert!(b.verify(&bob.id));
        assert_eq!(b.one_time_keys[0].id, expected);
    }
    send(
        &mut alice.ws,
        &ClientMsg::FetchBundle { account_id: bob.id },
    )
    .await;
    let ServerMsg::Bundle {
        bundle: Some(b), ..
    } = recv(&mut alice.ws).await
    else {
        panic!()
    };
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
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;

    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: bob_id,
            reference: 7,
            ciphertext: "secret".into(),
        },
    )
    .await;
    assert!(matches!(
        recv(&mut alice.ws).await,
        ServerMsg::Accepted { reference: 7 }
    ));

    let mut bob = login(&url, bob_key.clone()).await;
    let ServerMsg::Deliver { id, ciphertext } = recv(&mut bob.ws).await else {
        panic!()
    };
    assert_eq!(ciphertext, "secret");
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut bob = login(&url, bob_key.clone()).await;
    let ServerMsg::Deliver { id: again, .. } = recv(&mut bob.ws).await else {
        panic!()
    };
    assert_eq!(id, again);
    send(&mut bob.ws, &ClientMsg::Ack { ids: vec![id] }).await;
    send(&mut bob.ws, &ClientMsg::Ping).await;
    assert!(matches!(recv(&mut bob.ws).await, ServerMsg::Pong));
    drop(bob);
    tokio::time::sleep(Duration::from_millis(100)).await;

    let mut bob = login(&url, bob_key).await;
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
    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: bob.id,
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
    let _second = login(&url, key).await;
    assert!(matches!(recv(&mut first.ws).await, ServerMsg::Replaced));
}

#[tokio::test]
async fn oversized_and_unpadded_input_is_rejected() {
    let url = start().await;
    let mut alice = login(&url, SigningKey::generate(&mut OsRng)).await;
    let huge = "x".repeat(dlm_proto::MAX_CIPHERTEXT + 1);
    send(
        &mut alice.ws,
        &ClientMsg::Send {
            to: alice.id,
            reference: 2,
            ciphertext: huge,
        },
    )
    .await;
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

    send(
        &mut alice.ws,
        &ClientMsg::Stream {
            to: bob_id,
            data: "lost".into(),
        },
    )
    .await;
    let mut bob = login(&url, bob_key).await;
    send(
        &mut alice.ws,
        &ClientMsg::Stream {
            to: bob_id,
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
    send(
        &mut alice.ws,
        &ClientMsg::Live {
            to: bob_id,
            ciphertext: "lost".into(),
        },
    )
    .await;
    let mut bob = login(&url, bob_key).await;
    send(
        &mut alice.ws,
        &ClientMsg::Live {
            to: bob_id,
            ciphertext: "typing".into(),
        },
    )
    .await;
    let ServerMsg::Live { ciphertext } = recv(&mut bob.ws).await else {
        panic!("expected a live message")
    };
    assert_eq!(ciphertext, "typing");
}
