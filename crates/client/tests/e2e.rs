use dlm::account::AccountKey;
use dlm::app::{Chat, LineKind, Status};
use dlm::net::{self, NetConfig, NetEvent};
use dlm::vault::Vault;
use dlm_relay::{serve, Limits, Relay};
use std::sync::Arc;
use std::time::Duration;
use tokio::net::TcpListener;
use tokio::sync::mpsc;

struct Peer {
    chat: Chat,
    tx: Option<mpsc::Sender<dlm_proto::ClientMsg>>,
    rx: mpsc::Receiver<NetEvent>,
}

impl Peer {
    fn start(relay: &str, chat: Chat) -> Self {
        let (tx, out_rx) = mpsc::channel(256);
        let (ev_tx, rx) = mpsc::channel(256);
        let cfg = NetConfig {
            relay: relay.into(),
            proxy: None,
            tor: dlm::tor::TorMode::Off,
        };
        net::spawn(cfg, chat.identity.clone(), chat.device(), out_rx, ev_tx);
        Self {
            chat,
            tx: Some(tx),
            rx,
        }
    }

    fn flush(&mut self) {
        if let Some(tx) = &self.tx {
            for m in self.chat.outbox.drain(..) {
                tx.try_send(m).unwrap();
            }
        }
    }

    async fn pump(&mut self) {
        self.flush();
        while let Ok(Some(ev)) =
            tokio::time::timeout(Duration::from_millis(50), self.rx.recv()).await
        {
            self.chat.on_net(ev);
            self.flush();
        }
    }
}

async fn pump_until(peers: &mut [&mut Peer], mut done: impl FnMut(&[&mut Peer]) -> bool) {
    for _ in 0..100 {
        for p in peers.iter_mut() {
            p.pump().await;
        }
        if done(peers) {
            return;
        }
    }
    panic!("condition not reached");
}

async fn relay() -> String {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(serve(listener, Arc::new(Relay::new(Limits::default()))));
    format!("ws://{addr}")
}

fn received(chat: &Chat, from: &dlm_proto::AccountId) -> Vec<String> {
    chat.lines
        .get(from)
        .into_iter()
        .flatten()
        .filter(|l| l.kind == LineKind::Received)
        .map(|l| l.text.clone())
        .collect()
}

#[tokio::test]
async fn two_clients_talk_through_a_relay() {
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("hello bob");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[1].chat, &alice_id) == ["hello bob"]
    })
    .await;
    assert!(alice.chat.lines[&bob_id]
        .iter()
        .any(|l| l.kind == LineKind::Sent));

    bob.chat.select(0);
    bob.chat.submit("/rename Alice");
    bob.chat.submit("hi alice");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[0].chat, &bob_id) == ["hi alice"]
    })
    .await;

    for i in 0..3 {
        alice.chat.submit(&format!("m{i}"));
    }
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[1].chat, &alice_id).len() == 4
    })
    .await;

    alice.chat.submit("/verify");
    bob.chat.submit("/verify");
    let number = |c: &Chat, id| {
        c.lines[&id]
            .iter()
            .rev()
            .find(|l| l.text.starts_with("Safety number"))
            .unwrap()
            .text
            .split(": ")
            .nth(1)
            .unwrap()[..71]
            .to_string()
    };
    assert_eq!(number(&alice.chat, bob_id), number(&bob.chat, alice_id));

    alice.chat.submit("/timer 1h");
    alice.chat.submit("gone soon");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[1].chat, &alice_id).contains(&"gone soon".to_string())
    })
    .await;
    assert_eq!(bob.chat.contacts[0].timer, Some(3600));
    let line = bob.chat.lines[&alice_id].last().unwrap();
    assert!(line.expires_at.is_some());
}

#[tokio::test]
async fn offline_message_arrives_after_restart_with_vault() {
    let url = relay().await;
    let dir = tempfile::tempdir().unwrap();
    let bob_key = AccountKey::generate();
    let bob_identity = Arc::new(bob_key.identity());
    let bob_id = bob_identity.id;

    let mut bob = Peer::start(
        &url,
        Chat::open(
            bob_identity.clone(),
            Some(Vault::new(dir.path(), &bob_identity)),
        )
        .unwrap(),
    );
    pump_until(&mut [&mut bob], |p| p[0].chat.status == Status::Online).await;
    bob.pump().await;
    drop(bob);

    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let alice_id = alice.identity.id;
    let mut alice = Peer::start(&url, alice);
    pump_until(&mut [&mut alice], |p| p[0].chat.status == Status::Online).await;
    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("while you were away");
    pump_until(&mut [&mut alice], |p| {
        p[0].chat.lines[&bob_id]
            .iter()
            .any(|l| l.kind == LineKind::Sent)
    })
    .await;

    let again = Arc::new(AccountKey::parse(&bob_key.display()).unwrap().identity());
    let mut bob = Peer::start(
        &url,
        Chat::open(again.clone(), Some(Vault::new(dir.path(), &again))).unwrap(),
    );
    pump_until(&mut [&mut bob], |p| {
        received(&p[0].chat, &alice_id) == ["while you were away"]
    })
    .await;
}

#[tokio::test]
async fn voice_message_arrives_and_decodes() {
    use dlm::voice::codec::{decode_clip, encode_clip};
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    let samples: Vec<f32> = (0..16_000 * 15)
        .map(|i| (i as f32 * 0.05).sin() * 0.4)
        .collect();
    let (clip, millis) = encode_clip(&samples).unwrap();
    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit_voice(clip.clone(), millis);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[1].chat
            .lines
            .get(&alice_id)
            .is_some_and(|l| l.iter().any(|l| l.voice.is_some()))
    })
    .await;
    let line = bob.chat.lines[&alice_id]
        .iter()
        .find(|l| l.voice.is_some())
        .unwrap();
    let voice = line.voice.as_ref().unwrap();
    assert_eq!(voice.millis, 15_000);
    assert_eq!(*voice.clip, clip);
    assert_eq!(decode_clip(&voice.clip).unwrap().len(), 16_000 * 15);
    bob.chat.select(0);
    bob.chat.submit("/play");
    assert_eq!(bob.chat.play_requests.len(), 1);
}

#[tokio::test]
async fn call_signaling_and_media_through_the_relay() {
    use dlm::app::CallState;
    use dlm::voice::call::{FRAMES_PER_PACKET, PACKET_FRAME_BYTES};
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob_id = bob.identity.id;
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("/call");
    assert!(matches!(alice.chat.call, CallState::Outgoing(_)));
    pump_until(&mut [&mut alice, &mut bob], |p| {
        matches!(p[1].chat.call, CallState::Incoming(_))
    })
    .await;
    bob.chat.select(0);
    bob.chat.submit("/answer");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        matches!(p[0].chat.call, CallState::Active(_))
            && matches!(p[1].chat.call, CallState::Active(_))
    })
    .await;

    let alice_key = alice.chat.call.info().unwrap().media_key();
    let frames: Vec<Vec<u8>> = (0..FRAMES_PER_PACKET)
        .map(|i| vec![i as u8; PACKET_FRAME_BYTES])
        .collect();
    let data = alice_key.seal(7, &frames).unwrap();
    let device = bob.chat.device();
    alice.chat.outbox.push(dlm_proto::ClientMsg::Stream {
        to: bob_id,
        device,
        data,
    });
    pump_until(&mut [&mut alice, &mut bob], |p| {
        !p[1].chat.media_in.is_empty()
    })
    .await;
    let bob_key = bob.chat.call.info().unwrap().media_key();
    assert_eq!(bob_key.open(&bob.chat.media_in[0]).unwrap(), (7, frames));

    alice.chat.submit("/hangup");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        matches!(p[1].chat.call, CallState::Idle)
    })
    .await;
    assert!(matches!(alice.chat.call, CallState::Idle));
}

#[tokio::test]
async fn read_receipts_and_typing() {
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("did you read this?");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[0].chat.lines[&bob_id]
            .iter()
            .any(|l| l.kind == LineKind::Read)
    })
    .await;

    bob.chat.select(0);
    bob.chat.typing();
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[0].chat.is_typing(&bob_id)
    })
    .await;
    bob.chat.submit("yes");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[0].chat, &bob_id) == ["yes"]
    })
    .await;
    assert!(!alice.chat.is_typing(&bob_id));
    assert!(bob.chat.contacts.iter().any(|c| c.id == alice_id));
}

#[tokio::test]
async fn one_account_on_two_devices() {
    let url = relay().await;
    let alice_key = AccountKey::generate();
    let same_key = || Arc::new(AccountKey::parse(&alice_key.display()).unwrap().identity());
    let laptop = Chat::open(same_key(), None).unwrap();
    let alice_id = laptop.identity.id;
    let mut laptop = Peer::start(&url, laptop);
    pump_until(&mut [&mut laptop], |p| p[0].chat.status == Status::Online).await;
    laptop.pump().await;

    let mut phone = Peer::start(&url, Chat::open(same_key(), None).unwrap());
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob_id = bob.identity.id;
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut laptop, &mut phone, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
            && p[0].chat.my_devices.len() == 1
            && p[1].chat.my_devices.len() == 1
    })
    .await;
    assert_ne!(laptop.chat.device(), phone.chat.device());

    bob.chat.submit(&format!("/add {alice_id} Alice"));
    bob.chat.submit("hi both");
    pump_until(&mut [&mut laptop, &mut phone, &mut bob], |p| {
        received(&p[0].chat, &bob_id) == ["hi both"] && received(&p[1].chat, &bob_id) == ["hi both"]
    })
    .await;

    laptop.chat.select(0);
    laptop.chat.submit("from the laptop");
    pump_until(&mut [&mut laptop, &mut phone, &mut bob], |p| {
        received(&p[2].chat, &alice_id).contains(&"from the laptop".to_string())
            && p[1].chat.lines[&bob_id]
                .iter()
                .any(|l| l.kind == LineKind::Sent && l.text == "from the laptop")
    })
    .await;
    assert_eq!(bob.chat.contacts[0].devices.len(), 2);

    laptop.chat.submit("/devices");
    laptop.chat.submit("/unlink 1");
    pump_until(&mut [&mut laptop, &mut phone, &mut bob], |p| {
        p[0].chat.my_devices.is_empty()
    })
    .await;
}

#[tokio::test]
async fn files_go_through_the_relay_encrypted() {
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    let dir = tempfile::tempdir().unwrap();
    let data: Vec<u8> = (0..1_000_000u32).map(|i| (i * 7 + i / 3) as u8).collect();
    let path = dir.path().join("plans.bin");
    std::fs::write(&path, &data).unwrap();
    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit(&format!("/send {}", path.display()));
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[1].chat
            .lines
            .get(&alice_id)
            .is_some_and(|l| l.iter().any(|l| l.file.is_some()))
    })
    .await;
    assert!(alice.chat.lines[&bob_id]
        .iter()
        .any(|l| l.file.is_some() && l.kind != LineKind::Failed));

    let downloads = tempfile::tempdir().unwrap();
    bob.chat.download_dir = downloads.path().to_path_buf();
    bob.chat.select(0);
    bob.chat.submit("/save");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[1].chat
            .notice
            .as_deref()
            .is_some_and(|n| n.starts_with("Saved"))
    })
    .await;
    let saved = std::fs::read(downloads.path().join("plans.bin")).unwrap();
    assert_eq!(saved, data);
}

#[tokio::test]
async fn group_chat() {
    let url = relay().await;
    let new = || Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice, bob, carol) = (new(), new(), new());
    let (alice_id, bob_id, carol_id) = (alice.identity.id, bob.identity.id, carol.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    let mut carol = Peer::start(&url, carol);
    pump_until(&mut [&mut alice, &mut bob, &mut carol], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;

    alice.chat.submit("/group Friends");
    let group = alice.chat.current().unwrap().id;
    alice.chat.submit(&format!("/invite {bob_id}"));
    alice.chat.submit(&format!("/invite {carol_id}"));
    pump_until(&mut [&mut alice, &mut bob, &mut carol], |p| {
        p[1..]
            .iter()
            .all(|x| x.chat.members_of(&group).is_some_and(|m| m.len() == 3))
    })
    .await;

    alice.chat.submit("hello group");
    let said = |c: &Chat, who: dlm_proto::AccountId, text: &str| {
        c.lines.get(&group).is_some_and(|l| {
            l.iter()
                .any(|l| l.kind == LineKind::Received && l.from == Some(who) && l.text == text)
        })
    };
    pump_until(&mut [&mut alice, &mut bob, &mut carol], |p| {
        said(&p[1].chat, alice_id, "hello group") && said(&p[2].chat, alice_id, "hello group")
    })
    .await;
    assert!(alice.chat.lines[&group]
        .iter()
        .any(|l| l.text == "hello group" && l.kind == LineKind::Sent));

    let index = bob
        .chat
        .contacts
        .iter()
        .position(|c| c.id == group)
        .unwrap();
    bob.chat.select(index);
    bob.chat.submit("hi from bob");
    pump_until(&mut [&mut alice, &mut bob, &mut carol], |p| {
        said(&p[0].chat, bob_id, "hi from bob") && said(&p[2].chat, bob_id, "hi from bob")
    })
    .await;

    let index = carol
        .chat
        .contacts
        .iter()
        .position(|c| c.id == group)
        .unwrap();
    carol.chat.select(index);
    carol.chat.submit("/leave");
    assert!(carol.chat.members_of(&group).is_none());
    pump_until(&mut [&mut alice, &mut bob, &mut carol], |p| {
        p[..2]
            .iter()
            .all(|x| x.chat.members_of(&group).is_some_and(|m| m.len() == 2))
    })
    .await;
}

#[tokio::test]
async fn replies_quote_the_message() {
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;
    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("dinner at eight?");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[1].chat, &alice_id) == ["dinner at eight?"]
    })
    .await;
    bob.chat.select(0);
    bob.chat.move_cursor(true);
    bob.chat.submit("works for me");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[0].chat, &bob_id) == ["works for me"]
    })
    .await;
    let line = alice.chat.lines[&bob_id].last().unwrap();
    assert_eq!(line.reply.as_deref(), Some("You: dinner at eight?"));
    let own = bob.chat.lines[&alice_id].last().unwrap();
    assert_eq!(own.reply.as_deref(), Some("New contact: dinner at eight?"));
}

#[tokio::test]
async fn reactions_reach_the_other_side() {
    let url = relay().await;
    let alice = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let bob = Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap();
    let (alice_id, bob_id) = (alice.identity.id, bob.identity.id);
    let mut alice = Peer::start(&url, alice);
    let mut bob = Peer::start(&url, bob);
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p.iter().all(|x| x.chat.status == Status::Online)
    })
    .await;
    alice.chat.submit(&format!("/add {bob_id} Bob"));
    alice.chat.submit("we shipped it");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        received(&p[1].chat, &alice_id) == ["we shipped it"]
    })
    .await;
    bob.chat.select(0);
    bob.chat.submit("/react fire");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[0].chat.lines[&bob_id]
            .iter()
            .any(|l| l.reactions == vec![(bob_id, "🔥".to_string())])
    })
    .await;
    bob.chat.submit("/react fire");
    pump_until(&mut [&mut alice, &mut bob], |p| {
        p[0].chat.lines[&bob_id]
            .iter()
            .all(|l| l.reactions.is_empty())
    })
    .await;
}
