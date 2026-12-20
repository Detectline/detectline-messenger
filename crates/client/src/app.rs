//! Chat state and logic, independent of the terminal.

use crate::account::Identity;
use crate::crypto::{Content, Crypto, CryptoError};
use crate::files::{self, FileInfo};
use crate::net::NetEvent;
use crate::safety::safety_number;
use crate::vault::{Contact, Settings, Vault, VaultData};
use crate::voice::call::MediaKey;
use crate::voice::codec::MAX_CLIP_MS;
use crate::voice::mask::VoiceMask;
use dlm_proto::encoding::{b64, unb64, unb64_array};
use dlm_proto::{AccountId, Bundle, ClientMsg, ErrorCode, ServerMsg};

const DEVICE_REFRESH: Duration = Duration::from_secs(600);
const CHUNK_WINDOW: usize = 8;
const QUOTE_CHARS: usize = 40;

pub const REACTIONS: [(&str, &str); 8] = [
    ("like", "👍"),
    ("love", "❤️"),
    ("haha", "😂"),
    ("wow", "😮"),
    ("sad", "😢"),
    ("fire", "🔥"),
    ("ok", "👌"),
    ("thanks", "🙏"),
];

/// A reaction name ("like") or an emoji typed or pasted as is.
pub fn parse_reaction(text: &str) -> Option<String> {
    let text = text.trim();
    if let Some((_, emoji)) = REACTIONS
        .iter()
        .find(|(name, _)| text.eq_ignore_ascii_case(name))
    {
        return Some((*emoji).to_string());
    }
    valid_emoji(text).then(|| text.to_string())
}

fn valid_emoji(text: &str) -> bool {
    !text.is_empty()
        && text.len() <= 32
        && text.chars().count() <= 8
        && !text
            .chars()
            .any(|c| c.is_ascii() || c.is_control() || c.is_whitespace())
}

struct Upload {
    to: AccountId,
    line_ref: u64,
    info: Arc<FileInfo>,
    chunks: Vec<String>,
    next: usize,
    stored: usize,
    content: Content,
}

struct Download {
    info: Arc<FileInfo>,
    parts: Vec<Option<Vec<u8>>>,
    next: usize,
    got: usize,
}

fn file_content(info: &FileInfo, expires: Option<u32>, id: u64) -> Content {
    Content::File {
        name: info.name.clone(),
        size: info.size,
        blob: b64(&info.blob),
        key: b64(&info.key),
        chunks: info.chunks,
        sha256: b64(&info.sha256),
        expires,
        id: Some(id),
    }
}

fn file_info(
    name: &str,
    size: u64,
    blob: &str,
    key: &str,
    chunks: u32,
    sha256: &str,
) -> Option<FileInfo> {
    let info = FileInfo {
        name: files::safe_name(name),
        size,
        blob: unb64_array(blob)?,
        key: unb64_array(key)?,
        chunks,
        sha256: unb64_array(sha256)?,
    };
    let expected = size.div_ceil(files::CHUNK as u64);
    (size > 0 && size <= files::MAX_FILE as u64 && u64::from(chunks) == expected).then_some(info)
}

/// The parts of a text, voice or file message that end up on screen.
struct Shown {
    text: String,
    voice: Option<Voice>,
    file: Option<Arc<FileInfo>>,
    expires: Option<u32>,
    id: Option<u64>,
    reply_to: Option<u64>,
}

fn shown(content: Content) -> Option<Shown> {
    let blank = |text: &str, expires, id| Shown {
        text: text.into(),
        voice: None,
        file: None,
        expires,
        id,
        reply_to: None,
    };
    Some(match content {
        Content::Text {
            body,
            expires,
            id,
            reply_to,
        } => Shown {
            text: body,
            reply_to,
            ..blank("", expires, id)
        },
        Content::Voice {
            clip,
            millis,
            expires,
            id,
        } => match unb64(&clip) {
            Some(clip) if millis <= MAX_CLIP_MS + 1000 => Shown {
                text: voice_label(millis),
                voice: Some(Voice {
                    clip: Arc::new(clip),
                    millis,
                }),
                ..blank("", expires, id)
            },
            _ => blank("an unreadable voice message", expires, id),
        },
        Content::File {
            name,
            size,
            blob,
            key,
            chunks,
            sha256,
            expires,
            id,
        } => match file_info(&name, size, &blob, &key, chunks, &sha256) {
            Some(info) => Shown {
                text: format!("{} · /save", file_label(&info)),
                file: Some(Arc::new(info)),
                ..blank("", expires, id)
            },
            None => blank("an unreadable file", expires, id),
        },
        _ => return None,
    })
}

fn file_label(info: &FileInfo) -> String {
    format!("📎 {} ({})", info.name, files::size_label(info.size))
}
use std::collections::{HashMap, HashSet};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const MAX_MESSAGE_CHARS: usize = 4000;
const MAX_NAME_CHARS: usize = 32;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum LineKind {
    Pending,
    Sent,
    Failed,
    Read,
    Received,
    System,
}

#[derive(Clone, Debug)]
pub struct Voice {
    pub clip: Arc<Vec<u8>>,
    pub millis: u32,
}

#[derive(Clone, Debug)]
pub struct Line {
    pub kind: LineKind,
    pub text: String,
    pub time: String,
    pub voice: Option<Voice>,
    pub file: Option<Arc<FileInfo>>,
    /// Who wrote a received line in a group conversation.
    pub from: Option<AccountId>,
    pub expires_at: Option<Instant>,
    pub msg_id: Option<u64>,
    /// The message this one answers, as "Name: start of the text".
    pub reply: Option<String>,
    /// Who reacted with what.
    pub reactions: Vec<(AccountId, String)>,
    reference: Option<u64>,
}

pub fn voice_label(millis: u32) -> String {
    let secs = millis.div_ceil(1000);
    format!("voice message {}:{:02}", secs / 60, secs % 60)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Status {
    StartingTor,
    Connecting,
    Online,
    Offline(String),
    Replaced,
}

const TYPING_EVERY: Duration = Duration::from_secs(4);
const TYPING_SHOWN: Duration = Duration::from_secs(6);
const TYPING_IF_HEARD_WITHIN: Duration = Duration::from_secs(120);

pub const RING_TIMEOUT: Duration = Duration::from_secs(45);
const OFFER_MAX_AGE_SECS: u64 = 60;

#[derive(Clone)]
pub struct CallInfo {
    pub peer: AccountId,
    /// The peer's device on the call, once known.
    pub device: Option<String>,
    pub call_id: [u8; 16],
    key: Zeroizing<[u8; 32]>,
    pub since: Instant,
}

impl CallInfo {
    pub fn media_key(&self) -> MediaKey {
        MediaKey::new(*self.key, self.call_id)
    }
}

#[derive(Clone, Default)]
pub enum CallState {
    #[default]
    Idle,
    Outgoing(CallInfo),
    Incoming(CallInfo),
    Active(CallInfo),
}

impl CallState {
    pub fn info(&self) -> Option<&CallInfo> {
        match self {
            CallState::Idle => None,
            CallState::Outgoing(c) | CallState::Incoming(c) | CallState::Active(c) => Some(c),
        }
    }
}

fn unix_now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub struct Chat {
    pub identity: Arc<Identity>,
    crypto: Crypto,
    vault: Option<Vault>,
    pub contacts: Vec<Contact>,
    pub selected: usize,
    pub lines: HashMap<AccountId, Vec<Line>>,
    pub unread: HashMap<AccountId, usize>,
    pub status: Status,
    pub notice: Option<String>,
    pub outbox: Vec<ClientMsg>,
    pub quit: bool,
    pending: HashMap<AccountId, Vec<(u64, Content)>>,
    pub play_requests: Vec<Arc<Vec<u8>>>,
    pub call: CallState,
    pub muted: bool,
    pub voice_mask: VoiceMask,
    pub media_in: Vec<String>,
    pub settings: Settings,
    /// The selected message in the open conversation, if any. Replies and reactions go to it.
    pub cursor: Option<u64>,
    typing_until: HashMap<AccountId, Instant>,
    typing_sent: HashMap<AccountId, Instant>,
    heard: HashMap<AccountId, Instant>,
    unreceipted: HashMap<AccountId, Vec<u64>>,
    awaiting_bundle: HashSet<AccountId>,
    in_flight: HashMap<u64, (AccountId, String, u64)>,
    refreshed: HashMap<AccountId, Instant>,
    pub my_devices: Vec<String>,
    line_conv: HashMap<u64, AccountId>,
    uploads: Vec<Upload>,
    downloads: Vec<Download>,
    chunk_retry: Vec<ClientMsg>,
    pub download_dir: PathBuf,
    next_ref: u64,
}

fn now() -> String {
    chrono::Local::now().format("%H:%M").to_string()
}

impl Chat {
    pub fn open(identity: Arc<Identity>, vault: Option<Vault>) -> anyhow::Result<Self> {
        Self::unlock(identity, vault, "")
    }

    pub fn unlock(
        identity: Arc<Identity>,
        mut vault: Option<Vault>,
        passphrase: &str,
    ) -> anyhow::Result<Self> {
        let loaded = match vault.as_mut() {
            Some(v) => v.unlock(&identity, passphrase)?,
            None => None,
        };
        let (crypto, contacts, settings) = match loaded {
            Some(data) => (
                Crypto::from_state(data.crypto),
                data.contacts,
                data.settings,
            ),
            _ => (Crypto::new(), Vec::new(), Settings::default()),
        };
        Ok(Self {
            identity,
            crypto,
            vault,
            contacts,
            selected: 0,
            lines: HashMap::new(),
            unread: HashMap::new(),
            status: Status::Connecting,
            notice: None,
            outbox: Vec::new(),
            quit: false,
            pending: HashMap::new(),
            play_requests: Vec::new(),
            call: CallState::Idle,
            muted: false,
            voice_mask: VoiceMask::Off,
            media_in: Vec::new(),
            settings,
            cursor: None,
            typing_until: HashMap::new(),
            typing_sent: HashMap::new(),
            heard: HashMap::new(),
            unreceipted: HashMap::new(),
            awaiting_bundle: HashSet::new(),
            in_flight: HashMap::new(),
            refreshed: HashMap::new(),
            my_devices: Vec::new(),
            line_conv: HashMap::new(),
            uploads: Vec::new(),
            downloads: Vec::new(),
            chunk_retry: Vec::new(),
            download_dir: files::default_download_dir(),
            next_ref: 1,
        })
    }

    /// This device's name on the relay: the Curve25519 key of its Olm account.
    pub fn device(&self) -> String {
        self.crypto.curve_key()
    }

    pub fn ephemeral(&self) -> bool {
        self.vault.is_none()
    }

    pub fn current(&self) -> Option<&Contact> {
        self.contacts.get(self.selected)
    }

    fn vault_data(&self) -> VaultData {
        VaultData {
            crypto: self.crypto.state(),
            contacts: self.contacts.clone(),
            settings: self.settings,
        }
    }

    fn save(&mut self) {
        let Some(vault) = &self.vault else { return };
        if let Err(e) = vault.save(&self.identity, &self.vault_data()) {
            self.notice = Some(format!("Couldn't save the vault: {e}"));
        }
    }

    pub fn create_decoy(&mut self, passphrase: &str) {
        let Some(vault) = &self.vault else {
            self.notice = Some("There's no vault in ephemeral mode.".into());
            return;
        };
        let decoy = VaultData {
            crypto: Crypto::new().state(),
            contacts: Vec::new(),
            settings: Settings::default(),
        };
        self.notice = Some(match vault.create_decoy(&self.identity, passphrase, &decoy) {
            Ok(()) => "Decoy vault created. Log in with your account key and the decoy passphrase to open it, and add some ordinary contacts there.".into(),
            Err(e) => format!("Couldn't create the decoy: {e}"),
        });
    }

    pub fn change_passphrase(&mut self, passphrase: &str) {
        let data = self.vault_data();
        let Some(vault) = &mut self.vault else {
            self.notice = Some("There's no vault in ephemeral mode.".into());
            return;
        };
        self.notice = Some(
            match vault.set_passphrase(&self.identity, passphrase, &data) {
                Ok(()) if passphrase.is_empty() => {
                    "Passphrase removed. Your account key alone opens this vault now.".into()
                }
                Ok(()) => {
                    "Passphrase set. You'll need it with your account key next time you log in."
                        .into()
                }
                Err(e) => format!("Couldn't change the passphrase: {e}"),
            },
        );
    }

    fn system(&mut self, contact: AccountId, text: impl Into<String>) {
        self.lines.entry(contact).or_default().push(Line {
            kind: LineKind::System,
            text: text.into(),
            time: now(),
            voice: None,
            file: None,
            from: None,
            expires_at: None,
            msg_id: None,
            reply: None,
            reactions: Vec::new(),
            reference: None,
        });
    }

    fn system_here(&mut self, text: impl Into<String>) {
        match self.current().map(|c| c.id) {
            Some(id) => self.system(id, text),
            None => self.notice = Some(text.into()),
        }
    }

    pub fn select(&mut self, index: usize) {
        if index < self.contacts.len() {
            self.selected = index;
            self.cursor = None;
            let id = self.contacts[index].id;
            self.unread.remove(&id);
            self.send_receipts(id);
        }
    }

    pub fn select_next(&mut self, forward: bool) {
        let n = self.contacts.len();
        if n > 0 {
            self.select(if forward {
                (self.selected + 1) % n
            } else {
                (self.selected + n - 1) % n
            });
        }
    }

    fn contact_index(&self, id: &AccountId) -> Option<usize> {
        self.contacts.iter().position(|c| c.id == *id)
    }

    fn add_contact(&mut self, id: AccountId, name: String) -> usize {
        if let Some(i) = self.contact_index(&id) {
            return i;
        }
        self.contacts.push(Contact {
            id,
            name,
            verified: false,
            identity_key: None,
            devices: Vec::new(),
            timer: None,
            members: None,
        });
        self.save();
        self.contacts.len() - 1
    }

    pub fn on_net(&mut self, event: NetEvent) {
        match event {
            NetEvent::StartingTor => self.status = Status::StartingTor,
            NetEvent::Connecting => {
                if self.status != Status::Online {
                    self.status = Status::Connecting;
                }
            }
            NetEvent::Online => {
                self.status = Status::Online;
                self.notice = None;
                self.publish_keys();
                let me = self.identity.id;
                self.awaiting_bundle.insert(me);
                for id in self.awaiting_bundle.clone() {
                    let known = self.crypto.devices(&id);
                    self.outbox.push(ClientMsg::FetchBundle {
                        account_id: id,
                        known,
                    });
                }
            }
            NetEvent::Offline(reason) => self.status = Status::Offline(reason),
            NetEvent::Replaced => {
                self.status = Status::Replaced;
                self.notice = Some(
                    "This device's vault was opened somewhere else. This window is disconnected."
                        .into(),
                );
            }
            NetEvent::Message(msg) => self.on_server(msg),
        }
    }

    fn publish_keys(&mut self) {
        let bundle = self.crypto.bundle(&self.identity);
        self.outbox.push(ClientMsg::PublishBundle { bundle });
        self.save();
    }

    fn on_server(&mut self, msg: ServerMsg) {
        match msg {
            ServerMsg::Deliver { id, ciphertext } => {
                if self.receive(&ciphertext) {
                    self.outbox.push(ClientMsg::Ack { ids: vec![id] });
                }
            }
            ServerMsg::Live { ciphertext } => {
                self.receive(&ciphertext);
            }
            ServerMsg::Bundle {
                account_id,
                bundles,
            } => self.on_bundle(account_id, bundles),
            ServerMsg::Accepted { reference } => self.mark(reference, LineKind::Sent),
            ServerMsg::Error {
                code: ErrorCode::UnknownDevice,
                reference: Some(r),
            } => {
                if let Some((to, device, _)) = self.in_flight.get(&r).cloned() {
                    self.drop_device(to, &device);
                }
                self.mark(r, LineKind::Failed);
            }
            ServerMsg::Error { code, reference } => {
                if let Some(r) = reference {
                    self.mark(r, LineKind::Failed);
                }
                self.notice = Some(match code {
                    ErrorCode::RateLimited => {
                        "Slow down: the relay is rate limiting this connection.".into()
                    }
                    ErrorCode::MailboxFull => {
                        "The recipient's mailbox on the relay is full.".into()
                    }
                    ErrorCode::TooLarge => "That message is too long.".into(),
                    other => format!("The relay refused a request ({other:?})."),
                });
            }
            ServerMsg::KeysLow { .. } => self.publish_keys(),
            ServerMsg::ChunkStored { blob, index } => self.on_chunk_stored(&blob, index),
            ServerMsg::Chunk { blob, index, data } => self.on_chunk(&blob, index, &data),
            ServerMsg::ChunkError { blob, index, code } => self.on_chunk_error(blob, index, code),
            ServerMsg::Stream { data } => {
                if matches!(self.call, CallState::Active(_)) && self.media_in.len() < 256 {
                    self.media_in.push(data);
                }
            }
            ServerMsg::Challenge { .. }
            | ServerMsg::AuthOk
            | ServerMsg::Replaced
            | ServerMsg::Pong => {}
        }
    }

    fn mark(&mut self, reference: u64, kind: LineKind) {
        let Some((contact, _, line_ref)) = self.in_flight.remove(&reference) else {
            return;
        };
        let conv = self.line_conv.get(&line_ref).copied().unwrap_or(contact);
        let lines = self.lines.get_mut(&conv).into_iter().flatten();
        if let Some(line) = lines.rev().find(|l| l.reference == Some(line_ref)) {
            let upgrade = match kind {
                LineKind::Sent => matches!(line.kind, LineKind::Pending | LineKind::Failed),
                _ => line.kind == LineKind::Pending,
            };
            if upgrade {
                line.kind = kind;
            }
        }
    }

    fn fail_line(&mut self, contact: AccountId, line_ref: u64) {
        let conv = self.line_conv.get(&line_ref).copied().unwrap_or(contact);
        let lines = self.lines.get_mut(&conv).into_iter().flatten();
        if let Some(line) = lines.rev().find(|l| l.reference == Some(line_ref)) {
            if line.kind == LineKind::Pending {
                line.kind = LineKind::Failed;
            }
        }
    }

    fn devices_of(&self, id: &AccountId) -> Vec<String> {
        if *id == self.identity.id {
            self.my_devices.clone()
        } else {
            self.contact_index(id)
                .map(|i| self.contacts[i].devices.clone())
                .unwrap_or_default()
        }
    }

    fn set_devices(&mut self, id: AccountId, devices: Vec<String>) {
        if id == self.identity.id {
            self.my_devices = devices;
        } else if let Some(i) = self.contact_index(&id) {
            self.contacts[i].devices = devices;
        }
    }

    fn drop_device(&mut self, id: AccountId, device: &str) {
        self.crypto.forget_device(&id, device);
        let mut devices = self.devices_of(&id);
        devices.retain(|d| d != device);
        self.set_devices(id, devices);
        self.refreshed.remove(&id);
    }

    /// True when the device list is recent, the account's seal key is known and there is a
    /// session with every device on it.
    fn ready(&self, id: &AccountId) -> bool {
        (*id == self.identity.id || self.crypto.can_seal(id))
            && self
                .refreshed
                .get(id)
                .is_some_and(|t| t.elapsed() < DEVICE_REFRESH)
            && self
                .devices_of(id)
                .iter()
                .all(|d| self.crypto.has_session(id, d))
    }

    fn fetch(&mut self, id: AccountId) {
        if self.awaiting_bundle.insert(id) {
            let known = self.crypto.devices(&id);
            self.outbox.push(ClientMsg::FetchBundle {
                account_id: id,
                known,
            });
        }
    }

    /// Encrypts `content` for every device of `to`, fetching their device list first if needed.
    /// `line_ref` ties the result back to a line on screen (0 for none).
    fn deliver(&mut self, to: AccountId, line_ref: u64, content: Content) {
        if self.ready(&to) {
            self.send_now(to, line_ref, &content);
            self.save();
        } else {
            self.pending
                .entry(to)
                .or_default()
                .push((line_ref, content));
            self.fetch(to);
        }
    }

    fn send_now(&mut self, to: AccountId, line_ref: u64, content: &Content) {
        for device in self.devices_of(&to) {
            self.send_to_device(to, &device, line_ref, content);
        }
    }

    fn send_to_device(&mut self, to: AccountId, device: &str, line_ref: u64, content: &Content) {
        match self.crypto.encrypt(&self.identity, &to, device, content) {
            Ok(ciphertext) => {
                let reference = self.next_ref;
                self.next_ref += 1;
                self.in_flight
                    .insert(reference, (to, device.to_string(), line_ref));
                self.outbox.push(ClientMsg::Send {
                    to,
                    device: device.to_string(),
                    reference,
                    ciphertext,
                });
            }
            Err(e) => {
                self.fail_line(to, line_ref);
                if to != self.identity.id {
                    self.system(to, format!("Couldn't encrypt: {e}."));
                }
            }
        }
    }

    /// Sends a copy of something sent to `to` to this account's other devices.
    fn sync(&mut self, to: AccountId, content: Content) {
        let me = self.identity.id;
        if to != me {
            self.deliver(
                me,
                0,
                Content::Sent {
                    to,
                    message: Box::new(content),
                },
            );
        }
    }

    fn on_own(&mut self, content: Content) {
        match content {
            Content::GroupUpdate {
                group,
                name,
                members,
            } => self.on_group_update(self.identity.id, group, name, members),
            Content::GroupMessage { group, message } => {
                if self.members_of(&group).is_some() {
                    let me = self.identity.id;
                    match *message {
                        Content::React { id, emoji } => self.apply_reaction(group, me, id, emoji),
                        other => {
                            if let Some(m) = shown(other) {
                                self.push_line(group, LineKind::Sent, m, None);
                            }
                        }
                    }
                }
            }
            Content::Sent { to, message } if to != self.identity.id => {
                let index = self.add_contact(to, to.to_string());
                match *message {
                    Content::Timer { secs } => {
                        let secs = secs.filter(|s| (MIN_TIMER..=MAX_TIMER).contains(s));
                        self.contacts[index].timer = secs;
                        self.system(to, format!("You {}", timer_sentence(secs)));
                    }
                    Content::CallAnswer { call } | Content::CallEnd { call } => {
                        if let CallState::Incoming(info) = &self.call {
                            if info.peer == to && b64(&info.call_id) == call {
                                self.call = CallState::Idle;
                                self.system(to, "Handled on another device.");
                            }
                        }
                    }
                    Content::React { id, emoji } => {
                        let me = self.identity.id;
                        self.apply_reaction(to, me, id, emoji);
                    }
                    other => {
                        if let Some(m) = shown(other) {
                            self.push_line(to, LineKind::Sent, m, None);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn push_line(&mut self, conv: AccountId, kind: LineKind, m: Shown, from: Option<AccountId>) {
        let reply = m.reply_to.map(|id| self.quote(&conv, id));
        self.lines.entry(conv).or_default().push(Line {
            kind,
            text: m.text,
            time: now(),
            voice: m.voice,
            file: m.file,
            from,
            expires_at: expiry(m.expires),
            msg_id: m.id,
            reply,
            reactions: Vec::new(),
            reference: None,
        });
    }

    /// Returns false for a message no session here can open. It stays on the relay, since it
    /// may belong to this account's other vault, and expires there if nobody picks it up.
    fn receive(&mut self, ciphertext: &str) -> bool {
        let incoming = match self.crypto.decrypt(&self.identity, ciphertext) {
            Ok(incoming) => incoming,
            Err(CryptoError::Impostor) => {
                self.notice = Some("Dropped a message whose sender didn't match its keys.".into());
                return true;
            }
            Err(CryptoError::Undecryptable) => return false,
            Err(_) => {
                self.notice = Some("A malformed message was dropped.".into());
                return true;
            }
        };
        let from = incoming.from;
        let device = incoming.curve_key;
        if from == self.identity.id {
            if !self.my_devices.contains(&device) {
                self.my_devices.push(device);
            }
            self.on_own(incoming.content);
            self.save();
            return true;
        }
        let index = self.add_contact(from, "New contact".into());
        let contact = &mut self.contacts[index];
        contact.identity_key = Some(incoming.identity_key);
        let name = contact.name.clone();
        if !contact.devices.contains(&device) {
            let had = !contact.devices.is_empty();
            contact.devices.push(device.clone());
            if had {
                self.system(
                    from,
                    format!("{name} added a new device. Its keys are signed by their account."),
                );
            }
        }
        self.heard.insert(from, Instant::now());
        match incoming.content {
            Content::Sent { .. } | Content::Device => {}
            Content::CallOffer { call, key, sent_at } => {
                self.on_call_offer(from, &device, &call, &key, sent_at)
            }
            Content::CallAnswer { call } => self.on_call_answer(from, &device, &call),
            Content::CallEnd { call } => self.on_call_end(from, &call),
            Content::Timer { secs } => {
                let secs = secs.filter(|s| (MIN_TIMER..=MAX_TIMER).contains(s));
                self.contacts[index].timer = secs;
                self.system(from, format!("{name} {}", timer_sentence(secs)));
            }
            Content::Typing => {
                self.typing_until
                    .insert(from, Instant::now() + TYPING_SHOWN);
            }
            Content::Read { ids } => {
                for line in self.lines.get_mut(&from).into_iter().flatten() {
                    if matches!(line.kind, LineKind::Sent | LineKind::Pending)
                        && line.msg_id.is_some_and(|m| ids.contains(&m))
                    {
                        line.kind = LineKind::Read;
                    }
                }
            }
            Content::React { id, emoji } => self.apply_reaction(from, from, id, emoji),
            Content::GroupUpdate {
                group,
                name,
                members,
            } => self.on_group_update(from, group, name, members),
            Content::GroupMessage { group, message } => {
                let member = self.members_of(&group).is_some_and(|m| m.contains(&from));
                if let (true, Content::React { id, emoji }) = (member, &*message) {
                    self.apply_reaction(group, from, *id, emoji.clone());
                } else if let (true, Some(m)) = (member, shown(*message)) {
                    self.push_line(group, LineKind::Received, m, Some(from));
                    if self.current().map(|c| c.id) != Some(group) {
                        *self.unread.entry(group).or_default() += 1;
                    }
                }
            }
            other => {
                if let Some(m) = shown(other) {
                    let id = m.id;
                    self.push_line(from, LineKind::Received, m, None);
                    self.typing_until.remove(&from);
                    if let Some(id) = id {
                        self.unreceipted.entry(from).or_default().push(id);
                    }
                    if self.current().map(|c| c.id) == Some(from) {
                        self.send_receipts(from);
                    } else {
                        *self.unread.entry(from).or_default() += 1;
                    }
                }
            }
        }
        self.save();
        true
    }

    pub fn members_of(&self, conv: &AccountId) -> Option<&Vec<AccountId>> {
        self.contact_index(conv)
            .and_then(|i| self.contacts[i].members.as_ref())
    }

    pub fn is_group(&self, conv: &AccountId) -> bool {
        self.members_of(conv).is_some()
    }

    pub fn display_name(&self, id: &AccountId) -> String {
        if *id == self.identity.id {
            return "You".into();
        }
        self.name_of(id)
    }

    /// Sends to a contact, or to every member of a group, and copies it to this account's
    /// other devices.
    fn send_to_conversation(&mut self, conv: AccountId, line_ref: u64, content: Content) {
        let me = self.identity.id;
        match self.members_of(&conv).cloned() {
            Some(members) => {
                let wrapped = Content::GroupMessage {
                    group: conv,
                    message: Box::new(content),
                };
                for m in members.into_iter().filter(|m| *m != me) {
                    self.deliver(m, line_ref, wrapped.clone());
                }
                self.deliver(me, 0, wrapped);
            }
            None => {
                self.deliver(conv, line_ref, content.clone());
                self.sync(conv, content);
            }
        }
    }

    fn announce_group(&mut self, group: AccountId, to: &[AccountId]) {
        let Some(i) = self.contact_index(&group) else {
            return;
        };
        let update = Content::GroupUpdate {
            group,
            name: self.contacts[i].name.clone(),
            members: self.contacts[i].members.clone().unwrap_or_default(),
        };
        let me = self.identity.id;
        for m in to.iter().filter(|m| **m != me) {
            self.deliver(*m, 0, update.clone());
        }
        self.deliver(me, 0, update);
    }

    /// Anyone in a group can add people. Nobody can remove anyone but themselves.
    fn on_group_update(
        &mut self,
        from: AccountId,
        group: AccountId,
        name: String,
        members: Vec<AccountId>,
    ) {
        let me = self.identity.id;
        let members: Vec<AccountId> = members.into_iter().take(MAX_GROUP).collect();
        let name: String = name
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        let Some(index) = self.contact_index(&group) else {
            if members.contains(&me) && from != me && self.contact_index(&group).is_none() {
                self.contacts.push(Contact {
                    id: group,
                    name: if name.is_empty() {
                        "Group".into()
                    } else {
                        name.clone()
                    },
                    verified: false,
                    identity_key: None,
                    devices: Vec::new(),
                    timer: None,
                    members: Some(members.clone()),
                });
                for m in &members {
                    if *m != me {
                        self.add_contact(*m, m.to_string());
                    }
                }
                let who = self.display_name(&from);
                self.system(group, format!("{who} added you to {name}."));
                *self.unread.entry(group).or_default() += 1;
            } else if from == me && members.contains(&me) {
                self.contacts.push(Contact {
                    id: group,
                    name,
                    verified: false,
                    identity_key: None,
                    devices: Vec::new(),
                    timer: None,
                    members: Some(members),
                });
            }
            return;
        };
        let Some(current) = self.contacts[index].members.clone() else {
            return;
        };
        if from != me && !current.contains(&from) {
            return;
        }
        let mut updated = current.clone();
        for m in &members {
            if !updated.contains(m) && updated.len() < MAX_GROUP {
                updated.push(*m);
            }
        }
        let left = !members.contains(&from);
        if left {
            updated.retain(|m| *m != from);
        }
        if from == me && left {
            self.contacts.remove(index);
            self.lines.remove(&group);
            self.selected = self.selected.min(self.contacts.len().saturating_sub(1));
            return;
        }
        let who = self.display_name(&from);
        for m in updated.iter().filter(|m| !current.contains(m)) {
            if *m != me {
                self.add_contact(*m, m.to_string());
            }
            let added = self.display_name(m);
            self.system(group, format!("{who} added {added}."));
        }
        if left {
            self.system(group, format!("{who} left the group."));
        }
        if let Some(i) = self.contact_index(&group) {
            self.contacts[i].members = Some(updated);
        }
    }

    fn cmd_group(&mut self, rest: &str) {
        let name: String = rest
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        if name.trim().is_empty() {
            self.notice = Some("Usage: /group <name>".into());
            return;
        }
        let mut seed = [0u8; 32];
        rand::RngCore::fill_bytes(&mut rand::rngs::OsRng, &mut seed);
        let group = AccountId::from_identity_key(&seed);
        self.contacts.push(Contact {
            id: group,
            name: name.clone(),
            verified: false,
            identity_key: None,
            devices: Vec::new(),
            timer: None,
            members: Some(vec![self.identity.id]),
        });
        let index = self.contacts.len() - 1;
        self.select(index);
        self.announce_group(group, &[]);
        self.system(
            group,
            format!("Created {name}. Add people with /invite <account ID>."),
        );
        self.save();
    }

    fn cmd_invite(&mut self, rest: &str) {
        let Some(group) = self.current().map(|c| c.id).filter(|g| self.is_group(g)) else {
            self.notice = Some("Open a group first, or create one with /group <name>.".into());
            return;
        };
        let id: AccountId = match rest.replace(['-', ' '], "").parse() {
            Ok(id) => id,
            Err(e) => {
                self.notice = Some(format!("That isn't an account ID: {e}."));
                return;
            }
        };
        let mut members = self.members_of(&group).cloned().unwrap_or_default();
        if members.contains(&id) {
            self.notice = Some("Already in the group.".into());
            return;
        }
        if members.len() >= MAX_GROUP {
            self.notice = Some(format!("Groups are limited to {MAX_GROUP} people."));
            return;
        }
        let before = members.clone();
        members.push(id);
        self.add_contact(id, id.to_string());
        if let Some(i) = self.contact_index(&group) {
            self.contacts[i].members = Some(members.clone());
        }
        self.announce_group(group, &members);
        let added = self.display_name(&id);
        self.system(group, format!("You added {added}."));
        if before.len() == 1 {
            self.system(
                group,
                "Messages here are encrypted separately for each member.",
            );
        }
        self.save();
    }

    fn cmd_members(&mut self) {
        let Some(group) = self.current().map(|c| c.id).filter(|g| self.is_group(g)) else {
            self.notice = Some("Open a group first.".into());
            return;
        };
        let members = self.members_of(&group).cloned().unwrap_or_default();
        let names: Vec<String> = members.iter().map(|m| self.display_name(m)).collect();
        self.system(
            group,
            format!("{} members: {}", names.len(), names.join(", ")),
        );
    }

    fn leave_group(&mut self, group: AccountId) {
        let me = self.identity.id;
        let Some(i) = self.contact_index(&group) else {
            return;
        };
        let mut members = self.contacts[i].members.clone().unwrap_or_default();
        let everyone = members.clone();
        members.retain(|m| *m != me);
        let name = self.contacts[i].name.clone();
        let update = Content::GroupUpdate {
            group,
            name: name.clone(),
            members,
        };
        for m in everyone {
            if m != me {
                self.deliver(m, 0, update.clone());
            }
        }
        self.deliver(me, 0, update);
        self.contacts.remove(i);
        self.lines.remove(&group);
        self.unread.remove(&group);
        self.selected = self.selected.min(self.contacts.len().saturating_sub(1));
        self.notice = Some(format!("You left {name}."));
        self.save();
    }

    fn on_bundle(&mut self, id: AccountId, bundles: Vec<Bundle>) {
        self.awaiting_bundle.remove(&id);
        let waiting = self.pending.remove(&id).unwrap_or_default();
        let me = self.identity.id;
        let own = self.device();
        let mut devices = Vec::new();
        let mut new_own = Vec::new();
        let mut identity_key = None;
        for b in &bundles {
            if !b.verify(&id) || (id == me && b.curve_key == own) {
                continue;
            }
            if !self.crypto.has_session(&id, &b.curve_key) {
                if self.crypto.start_session(id, b).is_err() {
                    continue;
                }
                if id == me {
                    new_own.push(b.curve_key.clone());
                }
            }
            identity_key = Some(b.identity_key.clone());
            devices.push(b.curve_key.clone());
        }
        for d in self.crypto.devices(&id) {
            if !devices.contains(&d) {
                self.crypto.forget_device(&id, &d);
            }
        }
        if id != me {
            if devices.is_empty() {
                self.refreshed.remove(&id);
                for (line_ref, _) in waiting {
                    self.fail_line(id, line_ref);
                }
                self.system(
                    id,
                    "Couldn't start an encrypted session: this account hasn't logged in yet; they need to open the app once.",
                );
                return;
            }
            let before = self.devices_of(&id);
            if !before.is_empty() && devices.iter().any(|d| !before.contains(d)) {
                let name = self.name_of(&id);
                self.system(
                    id,
                    format!("{name} added a new device. Its keys are signed by their account."),
                );
            }
            if let Some(i) = self.contact_index(&id) {
                self.contacts[i].identity_key = identity_key;
            }
        }
        self.set_devices(id, devices);
        self.refreshed.insert(id, Instant::now());
        for device in new_own {
            self.send_to_device(me, &device, 0, &Content::Device);
        }
        for (line_ref, content) in waiting {
            self.send_now(id, line_ref, &content);
        }
        self.save();
    }

    fn send_text(&mut self, to: AccountId, text: String) {
        let id = rand::random();
        let reply_to = self.cursor.take();
        let content = Content::Text {
            body: text.clone(),
            expires: self.timer_of(&to),
            id: Some(id),
            reply_to,
        };
        self.send_content(to, content, text, None, id);
        if let Some(reply_to) = reply_to {
            let quote = self.quote(&to, reply_to);
            if let Some(line) = self.lines.get_mut(&to).and_then(|l| l.last_mut()) {
                line.reply = Some(quote);
            }
        }
    }

    fn apply_reaction(&mut self, conv: AccountId, who: AccountId, id: u64, emoji: Option<String>) {
        let emoji = emoji.filter(|e| valid_emoji(e));
        let lines = self.lines.get_mut(&conv).into_iter().flatten();
        if let Some(line) = lines.rev().find(|l| l.msg_id == Some(id)) {
            line.reactions.retain(|(w, _)| *w != who);
            if let Some(e) = emoji {
                line.reactions.push((who, e));
            }
        }
    }

    fn cmd_react(&mut self, rest: &str) {
        let Some(conv) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        let Some(emoji) = parse_reaction(rest) else {
            let names: Vec<String> = REACTIONS.iter().map(|(n, e)| format!("{n} {e}")).collect();
            self.notice = Some(format!(
                "Usage: /react <emoji or name>. Names: {}",
                names.join(", ")
            ));
            return;
        };
        let target = self.cursor.take().or_else(|| {
            self.lines.get(&conv).and_then(|l| {
                l.iter()
                    .rev()
                    .find(|l| l.kind == LineKind::Received)
                    .and_then(|l| l.msg_id)
            })
        });
        let Some(id) = target else {
            self.notice = Some("Select a message with ↑ first.".into());
            return;
        };
        let me = self.identity.id;
        let already = self
            .lines
            .get(&conv)
            .and_then(|l| l.iter().find(|l| l.msg_id == Some(id)))
            .is_some_and(|l| l.reactions.iter().any(|(w, e)| *w == me && *e == emoji));
        let emoji = (!already).then_some(emoji);
        self.apply_reaction(conv, me, id, emoji.clone());
        self.send_to_conversation(conv, 0, Content::React { id, emoji });
    }

    /// "Name: start of the text" for a message in a conversation, as shown above a reply.
    pub fn quote(&self, conv: &AccountId, id: u64) -> String {
        let found = self
            .lines
            .get(conv)
            .and_then(|l| l.iter().rev().find(|l| l.msg_id == Some(id)));
        let Some(line) = found else {
            return "a message that's no longer here".into();
        };
        let who = match line.kind {
            LineKind::Received => line
                .from
                .map(|f| self.display_name(&f))
                .unwrap_or_else(|| self.name_of(conv)),
            _ => "You".into(),
        };
        let text: String = line.text.chars().take(QUOTE_CHARS).collect();
        let more = if line.text.chars().count() > QUOTE_CHARS {
            "…"
        } else {
            ""
        };
        format!("{who}: {text}{more}")
    }

    /// Moves the selection through the open conversation's messages. Going down past the
    /// newest one clears it.
    pub fn move_cursor(&mut self, up: bool) {
        let Some(conv) = self.current().map(|c| c.id) else {
            return;
        };
        let ids: Vec<u64> = self
            .lines
            .get(&conv)
            .into_iter()
            .flatten()
            .filter(|l| l.kind != LineKind::System)
            .filter_map(|l| l.msg_id)
            .collect();
        let at = self.cursor.and_then(|c| ids.iter().position(|i| *i == c));
        self.cursor = match (at, up) {
            (None, true) => ids.last().copied(),
            (None, false) => None,
            (Some(i), true) => ids.get(i.saturating_sub(1)).copied(),
            (Some(i), false) => ids.get(i + 1).copied(),
        };
    }

    fn send_receipts(&mut self, from: AccountId) {
        let ids = self.unreceipted.remove(&from).unwrap_or_default();
        if !ids.is_empty() && self.settings.receipts && !self.crypto.devices(&from).is_empty() {
            self.send_signal(from, Content::Read { ids });
        }
    }

    /// Called on every keystroke in the message box. Sends at most one indicator every few
    /// seconds, and only to someone heard from recently, so it is almost never dropped.
    pub fn typing(&mut self) {
        let Some(to) = self.current().map(|c| c.id).filter(|c| !self.is_group(c)) else {
            return;
        };
        let now = Instant::now();
        let recent = self
            .heard
            .get(&to)
            .is_some_and(|t| now.duration_since(*t) < TYPING_IF_HEARD_WITHIN);
        let due = self
            .typing_sent
            .get(&to)
            .is_none_or(|t| now.duration_since(*t) >= TYPING_EVERY);
        let devices = self.crypto.devices(&to);
        if !self.settings.typing || !recent || !due || devices.is_empty() {
            return;
        }
        self.typing_sent.insert(to, now);
        for device in devices {
            if let Ok(ciphertext) =
                self.crypto
                    .encrypt(&self.identity, &to, &device, &Content::Typing)
            {
                self.outbox.push(ClientMsg::Live {
                    to,
                    device,
                    ciphertext,
                });
            }
        }
        self.save();
    }

    pub fn is_typing(&self, id: &AccountId) -> bool {
        self.typing_until
            .get(id)
            .is_some_and(|t| *t > Instant::now())
    }

    fn timer_of(&self, id: &AccountId) -> Option<u32> {
        self.contact_index(id).and_then(|i| self.contacts[i].timer)
    }

    pub fn submit_voice(&mut self, clip: Vec<u8>, millis: u32) {
        let Some(to) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation before recording.".into());
            return;
        };
        let id = rand::random();
        let content = Content::Voice {
            clip: b64(&clip),
            millis,
            expires: self.timer_of(&to),
            id: Some(id),
        };
        let voice = Voice {
            clip: Arc::new(clip),
            millis,
        };
        self.send_content(to, content, voice_label(millis), Some(voice), id);
    }

    fn send_content(
        &mut self,
        to: AccountId,
        content: Content,
        text: String,
        voice: Option<Voice>,
        msg_id: u64,
    ) {
        let reference = self.next_ref;
        self.next_ref += 1;
        self.line_conv.insert(reference, to);
        let expires_at = expiry(self.timer_of(&to));
        self.lines.entry(to).or_default().push(Line {
            kind: LineKind::Pending,
            text,
            time: now(),
            voice,
            file: None,
            from: None,
            expires_at,
            msg_id: Some(msg_id),
            reply: None,
            reactions: Vec::new(),
            reference: Some(reference),
        });
        self.send_to_conversation(to, reference, content);
    }

    pub fn submit(&mut self, input: &str) {
        let input = input.trim();
        if input.is_empty() {
            return;
        }
        if let Some(command) = input.strip_prefix('/') {
            self.command(command);
            return;
        }
        let Some(to) = self.current().map(|c| c.id) else {
            self.notice = Some("Add a contact first: /add <account ID> <name>".into());
            return;
        };
        if input.chars().count() > MAX_MESSAGE_CHARS {
            self.notice = Some(format!(
                "Messages are limited to {MAX_MESSAGE_CHARS} characters."
            ));
            return;
        }
        self.send_text(to, input.to_string());
    }

    fn command(&mut self, command: &str) {
        let (name, rest) = command
            .split_once(' ')
            .map(|(a, b)| (a, b.trim()))
            .unwrap_or((command, ""));
        match name {
            "add" => self.cmd_add(rest),
            "rename" => self.cmd_rename(rest),
            "remove" => self.cmd_remove(),
            "verify" => self.cmd_verify(),
            "verified" => self.cmd_verified(),
            "id" => self.system_here(format!("Your account ID: {}", self.identity.id)),
            "clear" => {
                if let Some(id) = self.current().map(|c| c.id) {
                    self.lines.remove(&id);
                }
            }
            "burn" => {
                if let Some(vault) = &self.vault {
                    let _ = vault.burn();
                }
                self.vault = None;
                self.forget_this_device();
                self.quit = true;
            }
            "quit" | "exit" => {
                if self.ephemeral() {
                    self.forget_this_device();
                }
                self.quit = true;
            }
            "devices" => self.cmd_devices(),
            "send" | "file" => self.cmd_send(rest),
            "react" => self.cmd_react(rest),
            "group" => self.cmd_group(rest),
            "invite" => self.cmd_invite(rest),
            "members" => self.cmd_members(),
            "leave" => match self.current().map(|c| c.id).filter(|g| self.is_group(g)) {
                Some(group) => self.leave_group(group),
                None => self.notice = Some("Open a group first.".into()),
            },
            "save" => self.cmd_save(),
            "unlink" => self.cmd_unlink(rest),
            "help" => self.system_here(HELP),
            "play" => self.cmd_play(),
            "call" => self.cmd_call(),
            "answer" => self.cmd_answer(),
            "hangup" => self.hang_up("Call ended."),
            "voicemask" | "mask" => self.cmd_voice_mask(rest),
            "timer" => self.cmd_timer(rest),
            "receipts" => self.cmd_toggle(rest, true),
            "typing" => self.cmd_toggle(rest, false),
            "mute" => {
                self.muted = !self.muted;
                self.notice = Some(
                    if self.muted {
                        "Microphone muted."
                    } else {
                        "Microphone on."
                    }
                    .into(),
                );
            }
            _ => self.notice = Some(format!("Unknown command /{name}. Type /help.")),
        }
    }

    fn cmd_add(&mut self, rest: &str) {
        let mut parts = rest.split_whitespace();
        let Some(first) = parts.next() else {
            self.notice = Some("Usage: /add <account ID> [name]".into());
            return;
        };
        let mut id_text = first.replace('-', "");
        let mut name_parts = Vec::new();
        for part in parts {
            if id_text.len() < 16 {
                id_text.push_str(&part.replace('-', ""));
            } else {
                name_parts.push(part);
            }
        }
        let id: AccountId = match id_text.parse() {
            Ok(id) => id,
            Err(e) => {
                self.notice = Some(format!("That isn't an account ID: {e}."));
                return;
            }
        };
        if id == self.identity.id {
            self.notice = Some("That's your own account ID.".into());
            return;
        }
        let mut name: String = name_parts
            .join(" ")
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        if name.is_empty() {
            name = id.to_string();
        }
        let existed = self.contact_index(&id).is_some();
        let index = self.add_contact(id, name.clone());
        self.select(index);
        if !existed {
            self.system(
                id,
                format!("Added {name}. Run /verify to compare safety numbers."),
            );
        }
    }

    fn cmd_rename(&mut self, rest: &str) {
        let name: String = rest
            .chars()
            .filter(|c| !c.is_control())
            .take(MAX_NAME_CHARS)
            .collect();
        if name.is_empty() || self.current().is_none() {
            self.notice = Some("Usage: /rename <name> (with a conversation open)".into());
            return;
        }
        self.contacts[self.selected].name = name;
        self.save();
    }

    fn cmd_remove(&mut self) {
        let Some(contact) = self.current().cloned() else {
            return;
        };
        if contact.members.is_some() {
            self.leave_group(contact.id);
            return;
        }
        self.contacts.remove(self.selected);
        self.crypto.forget(&contact.id);
        self.lines.remove(&contact.id);
        self.unread.remove(&contact.id);
        self.selected = self.selected.min(self.contacts.len().saturating_sub(1));
        self.notice = Some(format!("Removed {} and forgot its session.", contact.name));
        self.save();
    }

    fn cmd_verify(&mut self) {
        let Some(contact) = self.current().cloned() else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        if contact.members.is_some() {
            self.notice = Some("Verify people one by one, in their own conversations.".into());
            return;
        }
        let Some(theirs) = contact.identity_key.as_deref().and_then(unb64_array::<32>) else {
            self.system(
                contact.id,
                "Send or receive a message first, so this client has their identity key.",
            );
            return;
        };
        let number = safety_number(&self.identity.identity_key_bytes(), &theirs);
        self.system(
            contact.id,
            format!("Safety number with {}: {number}. Compare it in person or over a channel you trust, then type /verified.", contact.name),
        );
    }

    fn send_signal(&mut self, to: AccountId, content: Content) {
        self.deliver(to, 0, content);
    }

    fn send_signal_device(&mut self, to: AccountId, device: &str, content: Content) {
        if self.crypto.has_session(&to, device) {
            self.send_to_device(to, device, 0, &content);
            self.save();
        }
    }

    fn cmd_send(&mut self, rest: &str) {
        let Some(to) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        let path = rest.trim().trim_matches('"');
        if path.is_empty() {
            self.notice = Some("Usage: /send <path to a file> (up to 25 MB)".into());
            return;
        }
        let path = match (path.strip_prefix("~/"), dirs::home_dir()) {
            (Some(rest), Some(home)) => home.join(rest),
            _ => PathBuf::from(path),
        };
        let data = match std::fs::metadata(&path) {
            Ok(m) if m.len() > files::MAX_FILE as u64 => {
                self.notice = Some("Files are limited to 25 MB.".into());
                return;
            }
            Ok(_) => match std::fs::read(&path) {
                Ok(d) => Zeroizing::new(d),
                Err(e) => {
                    self.notice = Some(format!("Can't read that file: {e}"));
                    return;
                }
            },
            Err(e) => {
                self.notice = Some(format!("Can't read that file: {e}"));
                return;
            }
        };
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_default();
        let Some((info, chunks)) = files::encrypt(&name, &data) else {
            self.notice = Some("That file is empty.".into());
            return;
        };
        let info = Arc::new(info);
        let line_ref = self.next_ref;
        self.next_ref += 1;
        self.line_conv.insert(line_ref, to);
        let id = rand::random();
        let expires = self.timer_of(&to);
        self.lines.entry(to).or_default().push(Line {
            kind: LineKind::Pending,
            text: format!("{} · uploading", file_label(&info)),
            time: now(),
            voice: None,
            file: Some(info.clone()),
            from: None,
            expires_at: expiry(expires),
            msg_id: Some(id),
            reply: None,
            reactions: Vec::new(),
            reference: Some(line_ref),
        });
        let content = file_content(&info, expires, id);
        self.uploads.push(Upload {
            to,
            line_ref,
            info,
            chunks: chunks.iter().map(|c| b64(c)).collect(),
            next: 0,
            stored: 0,
            content,
        });
        let last = self.uploads.len() - 1;
        for _ in 0..CHUNK_WINDOW {
            self.upload_next(last);
        }
    }

    fn upload_next(&mut self, i: usize) {
        let u = &mut self.uploads[i];
        if u.next < u.chunks.len() {
            let msg = ClientMsg::PutChunk {
                blob: b64(&u.info.blob),
                index: u.next as u32,
                total: u.info.chunks,
                data: u.chunks[u.next].clone(),
            };
            u.next += 1;
            self.outbox.push(msg);
        }
    }

    fn set_line_text(&mut self, contact: AccountId, line_ref: u64, text: String) {
        let lines = self.lines.get_mut(&contact).into_iter().flatten();
        if let Some(line) = lines.rev().find(|l| l.reference == Some(line_ref)) {
            line.text = text;
        }
    }

    fn on_chunk_stored(&mut self, blob: &str, index: u32) {
        let Some(i) = self.uploads.iter().position(|u| b64(&u.info.blob) == blob) else {
            return;
        };
        if index as usize >= self.uploads[i].next {
            return;
        }
        self.uploads[i].stored += 1;
        let (to, line_ref, stored, total) = {
            let u = &self.uploads[i];
            (u.to, u.line_ref, u.stored, u.chunks.len())
        };
        if stored < total {
            let label = file_label(&self.uploads[i].info);
            self.set_line_text(
                to,
                line_ref,
                format!("{label} · uploading {}%", stored * 100 / total),
            );
            self.upload_next(i);
            return;
        }
        let upload = self.uploads.remove(i);
        self.set_line_text(to, line_ref, file_label(&upload.info));
        self.send_to_conversation(to, line_ref, upload.content);
    }

    fn cmd_save(&mut self) {
        let Some(id) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        let info = self
            .lines
            .get(&id)
            .and_then(|l| l.iter().rev().find_map(|l| l.file.clone()));
        let Some(info) = info else {
            self.notice = Some("No file in this conversation.".into());
            return;
        };
        if self.downloads.iter().any(|d| d.info.blob == info.blob) {
            self.notice = Some("Already downloading that file.".into());
            return;
        }
        self.notice = Some(format!("Downloading {}…", info.name));
        self.downloads.push(Download {
            parts: vec![None; info.chunks as usize],
            info,
            next: 0,
            got: 0,
        });
        let last = self.downloads.len() - 1;
        for _ in 0..CHUNK_WINDOW {
            self.download_next(last);
        }
    }

    fn download_next(&mut self, i: usize) {
        let d = &mut self.downloads[i];
        if d.next < d.parts.len() {
            let msg = ClientMsg::GetChunk {
                blob: b64(&d.info.blob),
                index: d.next as u32,
            };
            d.next += 1;
            self.outbox.push(msg);
        }
    }

    fn on_chunk(&mut self, blob: &str, index: u32, data: &str) {
        let Some(i) = self
            .downloads
            .iter()
            .position(|d| b64(&d.info.blob) == blob)
        else {
            return;
        };
        let plain = unb64(data)
            .and_then(|bytes| files::decrypt_chunk(&self.downloads[i].info, index, &bytes));
        let d = &mut self.downloads[i];
        match (plain, d.parts.get_mut(index as usize)) {
            (Some(plain), Some(slot)) if slot.is_none() => {
                *slot = Some(plain);
                d.got += 1;
            }
            (None, _) => {
                let d = self.downloads.remove(i);
                self.notice = Some(format!(
                    "{} was damaged in transit and wasn't saved.",
                    d.info.name
                ));
                return;
            }
            _ => return,
        }
        if d.got < d.parts.len() {
            self.notice = Some(format!(
                "Downloading {}… {}%",
                d.info.name,
                d.got * 100 / d.parts.len()
            ));
            self.download_next(i);
            return;
        }
        let d = self.downloads.remove(i);
        let parts: Vec<Vec<u8>> = d.parts.into_iter().flatten().collect();
        self.notice = Some(match files::assemble(&d.info, parts) {
            Some(data) => match files::save(&self.download_dir, &d.info.name, &data) {
                Ok(path) => format!("Saved {}", path.display()),
                Err(e) => format!("Couldn't save {}: {e}", d.info.name),
            },
            None => format!(
                "{} doesn't match what was sent and wasn't saved.",
                d.info.name
            ),
        });
    }

    fn on_chunk_error(&mut self, blob: String, index: u32, code: ErrorCode) {
        if code == ErrorCode::RateLimited {
            let upload = self.uploads.iter().find(|u| b64(&u.info.blob) == blob);
            let retry = match upload {
                Some(u) => u
                    .chunks
                    .get(index as usize)
                    .map(|data| ClientMsg::PutChunk {
                        blob: blob.clone(),
                        index,
                        total: u.info.chunks,
                        data: data.clone(),
                    }),
                None => Some(ClientMsg::GetChunk { blob, index }),
            };
            self.chunk_retry.extend(retry);
            return;
        }
        if let Some(i) = self.uploads.iter().position(|u| b64(&u.info.blob) == blob) {
            let u = self.uploads.remove(i);
            self.fail_line(u.to, u.line_ref);
            self.set_line_text(
                u.to,
                u.line_ref,
                format!("{} · upload failed", file_label(&u.info)),
            );
            self.notice = Some(match code {
                ErrorCode::StorageFull => {
                    "The relay has no room for files right now. Try again later.".into()
                }
                other => format!("The relay refused the file ({other:?})."),
            });
        } else if let Some(i) = self
            .downloads
            .iter()
            .position(|d| b64(&d.info.blob) == blob)
        {
            let d = self.downloads.remove(i);
            self.notice = Some(match code {
                ErrorCode::NotFound => format!(
                    "{} is no longer on the relay. Files expire after 72 hours.",
                    d.info.name
                ),
                other => format!("Couldn't download {} ({other:?}).", d.info.name),
            });
        }
    }

    fn forget_this_device(&mut self) {
        let device = self.device();
        self.outbox.push(ClientMsg::RemoveDevice { device });
    }

    fn cmd_devices(&mut self) {
        let me = self.identity.id;
        self.refreshed.remove(&me);
        self.fetch(me);
        let short = |d: &str| d.chars().take(8).collect::<String>();
        let mut text = format!("This device: {}.", short(&self.device()));
        if self.my_devices.is_empty() {
            text.push_str(" No other devices.");
        } else {
            text.push_str(" Other devices:");
            for (i, d) in self.my_devices.iter().enumerate() {
                text.push_str(&format!(" {}) {}", i + 1, short(d)));
            }
            text.push_str(". /unlink <number> removes one.");
        }
        self.system_here(text);
    }

    fn cmd_unlink(&mut self, rest: &str) {
        let me = self.identity.id;
        let Some(device) = rest
            .trim()
            .parse::<usize>()
            .ok()
            .and_then(|n| n.checked_sub(1))
            .and_then(|i| self.my_devices.get(i).cloned())
        else {
            self.notice = Some("Usage: /unlink <number> (see /devices)".into());
            return;
        };
        self.outbox.push(ClientMsg::RemoveDevice {
            device: device.clone(),
        });
        self.drop_device(me, &device);
        self.notice = Some(
            "Device unlinked. Its keys are gone from the relay; it can log in again with the account key.".into(),
        );
        self.save();
    }

    fn name_of(&self, id: &AccountId) -> String {
        self.contact_index(id)
            .map(|i| self.contacts[i].name.clone())
            .unwrap_or_else(|| id.to_string())
    }

    fn cmd_call(&mut self) {
        let Some(peer) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        if self.is_group(&peer) {
            self.notice = Some("Calls are one to one.".into());
            return;
        }
        if !matches!(self.call, CallState::Idle) {
            self.notice = Some("Already in a call. /hangup first.".into());
            return;
        }
        let media = MediaKey::random();
        let info = CallInfo {
            peer,
            device: None,
            call_id: *media.call_id(),
            key: Zeroizing::new(*media.key_bytes()),
            since: Instant::now(),
        };
        let offer = Content::CallOffer {
            call: b64(&info.call_id),
            key: b64(&info.key[..]),
            sent_at: unix_now(),
        };
        self.call = CallState::Outgoing(info);
        self.send_signal(peer, offer);
        self.system(peer, "Calling… /hangup to cancel.");
    }

    fn cmd_answer(&mut self) {
        let CallState::Incoming(info) = self.call.clone() else {
            self.notice = Some("No incoming call.".into());
            return;
        };
        let peer = info.peer;
        let call = b64(&info.call_id);
        let device = info.device.clone().unwrap_or_default();
        self.call = CallState::Active(CallInfo {
            since: Instant::now(),
            ..info
        });
        self.send_signal_device(peer, &device, Content::CallAnswer { call: call.clone() });
        self.sync(peer, Content::CallAnswer { call });
        self.system(
            peer,
            "Call connected. /mute toggles your microphone, /hangup ends the call.",
        );
    }

    pub fn hang_up(&mut self, reason: &str) {
        let Some(info) = self.call.info().cloned() else {
            self.notice = Some("No call to end.".into());
            return;
        };
        let declined = matches!(self.call, CallState::Incoming(_));
        self.call = CallState::Idle;
        self.media_in.clear();
        let end = Content::CallEnd {
            call: b64(&info.call_id),
        };
        match &info.device {
            Some(d) => self.send_signal_device(info.peer, d, end.clone()),
            None => self.send_signal(info.peer, end.clone()),
        }
        if declined {
            self.sync(info.peer, end);
        }
        self.system(info.peer, reason);
    }

    fn on_call_offer(
        &mut self,
        from: AccountId,
        device: &str,
        call: &str,
        key: &str,
        sent_at: u64,
    ) {
        let (Some(call_id), Some(key)) = (unb64_array::<16>(call), unb64_array::<32>(key)) else {
            return;
        };
        if unix_now().saturating_sub(sent_at) > OFFER_MAX_AGE_SECS {
            self.system(from, format!("Missed call from {}.", self.name_of(&from)));
            return;
        }
        if !matches!(self.call, CallState::Idle) {
            self.send_signal_device(
                from,
                device,
                Content::CallEnd {
                    call: call.to_string(),
                },
            );
            self.system(
                from,
                format!("{} called while you were busy.", self.name_of(&from)),
            );
            return;
        }
        self.call = CallState::Incoming(CallInfo {
            peer: from,
            device: Some(device.to_string()),
            call_id,
            key: Zeroizing::new(key),
            since: Instant::now(),
        });
        let name = self.name_of(&from);
        self.system(
            from,
            format!("Incoming call from {name}. /answer or /hangup."),
        );
        self.notice = Some(format!(
            "Incoming call from {name}: open the conversation and type /answer."
        ));
    }

    fn on_call_answer(&mut self, from: AccountId, device: &str, call: &str) {
        if let CallState::Outgoing(info) = self.call.clone() {
            if info.peer == from && b64(&info.call_id) == call {
                self.call = CallState::Active(CallInfo {
                    since: Instant::now(),
                    device: Some(device.to_string()),
                    ..info
                });
                for other in self.devices_of(&from) {
                    if other != device {
                        self.send_signal_device(
                            from,
                            &other,
                            Content::CallEnd {
                                call: call.to_string(),
                            },
                        );
                    }
                }
                self.system(
                    from,
                    "Call connected. /mute toggles your microphone, /hangup ends the call.",
                );
            }
        }
    }

    fn on_call_end(&mut self, from: AccountId, call: &str) {
        if self
            .call
            .info()
            .is_some_and(|i| i.peer == from && b64(&i.call_id) == call)
        {
            self.call = CallState::Idle;
            self.media_in.clear();
            self.system(from, "Call ended.");
        }
    }

    fn cmd_toggle(&mut self, rest: &str, receipts: bool) {
        let (label, value) = if receipts {
            ("Read receipts", &mut self.settings.receipts)
        } else {
            ("Typing indicators", &mut self.settings.typing)
        };
        match rest.trim() {
            "on" => *value = true,
            "off" => *value = false,
            _ => {}
        }
        let state = if *value { "on" } else { "off" };
        let command = if receipts { "receipts" } else { "typing" };
        self.notice = Some(format!("{label} are {state}. /{command} on|off"));
        self.save();
    }

    fn cmd_timer(&mut self, rest: &str) {
        let Some(peer) = self.current().map(|c| c.id) else {
            self.notice = Some("Open a conversation first.".into());
            return;
        };
        if self.is_group(&peer) {
            let Some(secs) = parse_timer(rest) else {
                self.notice = Some("Usage: /timer off|30s|5m|1h|1d|1w".into());
                return;
            };
            self.contacts[self.selected].timer = secs;
            self.save();
            self.system(
                peer,
                format!(
                    "You {} (for the messages you send here)",
                    timer_sentence(secs).trim_end_matches('.')
                ),
            );
            return;
        }
        let Some(secs) = parse_timer(rest) else {
            self.notice =
                Some("Usage: /timer off|30s|5m|1h|1d|1w (between 5 seconds and 4 weeks)".into());
            return;
        };
        self.contacts[self.selected].timer = secs;
        self.save();
        self.send_signal(peer, Content::Timer { secs });
        self.sync(peer, Content::Timer { secs });
        self.system(peer, format!("You {}", timer_sentence(secs)));
    }

    /// Removes expired messages, retries rate-limited file chunks and gives up on calls nobody
    /// answered.
    pub fn tick(&mut self) {
        let retry: Vec<ClientMsg> = self.chunk_retry.drain(..).collect();
        self.outbox.extend(retry);
        let now = Instant::now();
        for lines in self.lines.values_mut() {
            lines.retain(|l| l.expires_at.is_none_or(|t| t > now));
        }
        let ringing = match &self.call {
            CallState::Outgoing(i) | CallState::Incoming(i) => i.since.elapsed() >= RING_TIMEOUT,
            _ => false,
        };
        if ringing {
            self.hang_up("No answer.");
        }
    }

    fn cmd_voice_mask(&mut self, rest: &str) {
        let names: Vec<&str> = VoiceMask::ALL.iter().map(|m| m.name()).collect();
        match VoiceMask::parse(rest.trim()) {
            Some(mask) => {
                self.voice_mask = mask;
                self.notice = Some(match mask {
                    VoiceMask::Off => "Voice mask off: your real voice is sent.".into(),
                    m => format!(
                        "Voice mask: {}. Applied to voice messages and calls.",
                        m.name()
                    ),
                });
            }
            None => {
                self.notice = Some(format!(
                    "Voice mask is {}. Use /voicemask {}.",
                    self.voice_mask.name(),
                    names.join("|")
                ))
            }
        }
    }

    fn cmd_play(&mut self) {
        let id = self.current().map(|c| c.id);
        let clip = id.and_then(|id| self.lines.get(&id)).and_then(|l| {
            l.iter()
                .rev()
                .find_map(|l| l.voice.as_ref().map(|v| v.clip.clone()))
        });
        match clip {
            Some(clip) => self.play_requests.push(clip),
            None => self.notice = Some("No voice message in this conversation.".into()),
        }
    }

    fn cmd_verified(&mut self) {
        let Some(contact) = self.current().cloned() else {
            return;
        };
        if contact.identity_key.is_none() {
            self.system(contact.id, "Run /verify first.");
            return;
        }
        self.contacts[self.selected].verified = true;
        self.system(
            contact.id,
            format!("{} is marked as verified.", contact.name),
        );
        self.save();
    }
}

pub const HELP: &str = "Commands: /add <account ID> [name] · /rename <name> · /remove · /verify · /verified · /timer off|5m|1h|1d (disappearing messages) · /receipts on|off · /typing on|off · /passphrase (protect the vault) · /decoy (a second vault for another passphrase) · /react <emoji or name> (the selected or last message) · /play (last voice message) · /send <path> (a file, up to 25 MB) · /save (the last file) · /call · /answer · /hangup · /mute · /voicemask off|deep|high|robot · /group <name> · /invite <account ID> · /members · /leave · /devices · /unlink <n> · /id · /clear · /burn (delete this account's vault and quit) · /quit. ↑/↓ with an empty message box selects a message; type and press Enter to reply to it. Ctrl+R records a voice message, Ctrl+R again sends it, Esc cancels. Ctrl+X is the panic key: it wipes everything from the screen and memory and locks the app. Tab switches conversations.";

pub const MAX_GROUP: usize = 50;

pub const MIN_TIMER: u32 = 5;
pub const MAX_TIMER: u32 = 4 * 7 * 24 * 3600;

pub fn parse_timer(text: &str) -> Option<Option<u32>> {
    let text = text.trim().to_ascii_lowercase();
    if text == "off" {
        return Some(None);
    }
    let split = text.find(|c: char| !c.is_ascii_digit())?;
    let (num, unit) = text.split_at(split);
    let unit_secs = match unit {
        "s" => 1,
        "m" => 60,
        "h" => 3600,
        "d" => 86_400,
        "w" => 604_800,
        _ => return None,
    };
    let secs = num.parse::<u32>().ok()?.checked_mul(unit_secs)?;
    (MIN_TIMER..=MAX_TIMER)
        .contains(&secs)
        .then_some(Some(secs))
}

pub fn timer_label(secs: u32) -> String {
    for (unit, size) in [("w", 604_800), ("d", 86_400), ("h", 3600), ("m", 60)] {
        if secs >= size && secs.is_multiple_of(size) {
            return format!("{}{unit}", secs / size);
        }
    }
    format!("{secs}s")
}

fn timer_sentence(secs: Option<u32>) -> String {
    match secs {
        Some(s) => format!("set messages to disappear after {}.", timer_label(s)),
        None => "turned off disappearing messages.".into(),
    }
}

fn expiry(secs: Option<u32>) -> Option<Instant> {
    secs.map(|s| Instant::now() + Duration::from_secs(s.into()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountKey;

    fn chat() -> Chat {
        Chat::open(Arc::new(AccountKey::generate().identity()), None).unwrap()
    }

    #[test]
    fn add_parses_ids_with_spaces_and_names() {
        let mut c = chat();
        let other = AccountKey::generate().identity().id;
        let spaced = other.to_string().replace('-', " ");
        c.submit(&format!("/add {spaced} Bob Smith"));
        assert_eq!(c.contacts.len(), 1);
        assert_eq!(c.contacts[0].name, "Bob Smith");
        assert_eq!(c.contacts[0].id, other);
        c.submit(&format!("/add {other}"));
        assert_eq!(c.contacts.len(), 1);
    }

    #[test]
    fn bad_input_gives_a_notice() {
        let mut c = chat();
        c.submit("/add nope");
        assert!(c.notice.as_deref().unwrap().contains("isn't an account ID"));
        c.submit("hello");
        assert!(c.notice.as_deref().unwrap().contains("Add a contact first"));
        c.submit(&format!("/add {}", c.identity.id));
        assert!(c.contacts.is_empty());
        c.submit("/frobnicate");
        assert!(c.notice.as_deref().unwrap().contains("Unknown command"));
    }

    #[test]
    fn first_message_waits_for_a_bundle() {
        let mut c = chat();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.submit("hi");
        c.submit("there");
        let fetches = c
            .outbox
            .iter()
            .filter(
                |m| matches!(m, ClientMsg::FetchBundle { account_id, .. } if *account_id == other),
            )
            .count();
        assert_eq!(fetches, 1);
        c.on_net(NetEvent::Message(ServerMsg::Bundle {
            account_id: other,
            bundles: vec![],
        }));
        let lines = &c.lines[&other];
        assert_eq!(
            lines.iter().filter(|l| l.kind == LineKind::Failed).count(),
            2
        );
    }

    #[test]
    fn voice_mask_command() {
        let mut c = chat();
        c.submit("/voicemask deep");
        assert_eq!(c.voice_mask, VoiceMask::Deep);
        c.submit("/voicemask nonsense");
        assert_eq!(c.voice_mask, VoiceMask::Deep);
        assert!(c.notice.as_deref().unwrap().contains("off|deep|high|robot"));
        c.submit("/voicemask off");
        assert_eq!(c.voice_mask, VoiceMask::Off);
    }

    #[test]
    fn timer_values() {
        assert_eq!(parse_timer("off"), Some(None));
        assert_eq!(parse_timer("30s"), Some(Some(30)));
        assert_eq!(parse_timer("1H"), Some(Some(3600)));
        assert_eq!(parse_timer("2w"), Some(Some(1_209_600)));
        assert_eq!(parse_timer("1s"), None);
        assert_eq!(parse_timer("5y"), None);
        assert_eq!(parse_timer("9w"), None);
        assert_eq!(parse_timer("m"), None);
        assert_eq!(timer_label(3600), "1h");
        assert_eq!(timer_label(90), "90s");
    }

    #[test]
    fn timed_messages_disappear() {
        let mut c = chat();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.submit("/timer 5m");
        assert_eq!(c.contacts[0].timer, Some(300));
        c.submit("secret");
        let line = c.lines[&other].last().unwrap();
        assert!(line.expires_at.is_some());
        let pending: Vec<_> = c.pending[&other].iter().map(|(_, m)| m.clone()).collect();
        assert!(pending.contains(&Content::Timer { secs: Some(300) }));
        assert!(pending.iter().any(|m| matches!(
            m,
            Content::Text {
                expires: Some(300),
                ..
            }
        )));
        for l in c.lines.get_mut(&other).unwrap() {
            if l.expires_at.is_some() {
                l.expires_at = Some(Instant::now() - Duration::from_secs(1));
            }
        }
        c.tick();
        assert!(c.lines[&other].iter().all(|l| l.text != "secret"));
        c.submit("/timer off");
        assert_eq!(c.contacts[0].timer, None);
    }

    #[test]
    fn receipts_and_typing_can_be_turned_off() {
        let mut c = chat();
        assert!(c.settings.receipts && c.settings.typing);
        c.submit("/receipts off");
        c.submit("/typing off");
        assert!(!c.settings.receipts && !c.settings.typing);
        c.submit("/receipts on");
        assert!(c.settings.receipts);
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.typing();
        assert!(!c.outbox.iter().any(|m| matches!(m, ClientMsg::Live { .. })));
    }

    #[test]
    fn passphrase_protects_the_vault() {
        let dir = tempfile::tempdir().unwrap();
        let key = AccountKey::generate();
        let identity = Arc::new(key.identity());
        let mut c = Chat::open(identity.clone(), Some(Vault::new(dir.path(), &identity))).unwrap();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.change_passphrase("hunter2");
        drop(c);
        let vault = || Some(Vault::new(dir.path(), &identity));
        assert!(Chat::open(identity.clone(), vault()).is_err());
        let c = Chat::unlock(identity.clone(), vault(), "hunter2").unwrap();
        assert_eq!(c.contacts[0].name, "bob");
    }

    #[test]
    fn decoy_vault_from_the_chat() {
        let dir = tempfile::tempdir().unwrap();
        let identity = Arc::new(AccountKey::generate().identity());
        let vault = || Some(Vault::new(dir.path(), &identity));
        let mut c = Chat::open(identity.clone(), vault()).unwrap();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} source"));
        c.create_decoy("innocent");
        drop(c);
        let decoy = Chat::unlock(identity.clone(), vault(), "innocent").unwrap();
        assert!(decoy.contacts.is_empty());
        let real = Chat::open(identity.clone(), vault()).unwrap();
        assert_eq!(real.contacts[0].name, "source");
    }

    #[test]
    fn unreadable_messages_stay_on_the_relay() {
        let mut c = chat();
        c.on_net(NetEvent::Message(ServerMsg::Deliver {
            id: 1,
            ciphertext: "0:AAAA".into(),
        }));
        assert!(c.outbox.iter().any(|m| matches!(m, ClientMsg::Ack { .. })));
    }

    #[test]
    fn group_members_can_add_but_only_remove_themselves() {
        let mut c = chat();
        let me = c.identity.id;
        let (bob, carol, dave) = (
            AccountKey::generate().identity().id,
            AccountKey::generate().identity().id,
            AccountKey::generate().identity().id,
        );
        let group = AccountKey::generate().identity().id;
        c.on_group_update(dave, group, "Spam".into(), vec![dave]);
        assert!(c.members_of(&group).is_none());
        c.on_group_update(bob, group, "Team".into(), vec![bob, carol, me]);
        assert_eq!(c.members_of(&group).unwrap().len(), 3);
        c.on_group_update(bob, group, "Team".into(), vec![bob, me]);
        assert!(c.members_of(&group).unwrap().contains(&carol));
        c.on_group_update(dave, group, "Team".into(), vec![dave]);
        assert!(!c.members_of(&group).unwrap().contains(&dave));
        c.on_group_update(carol, group, "Team".into(), vec![bob, me, dave]);
        let members = c.members_of(&group).unwrap();
        assert!(!members.contains(&carol) && members.contains(&dave));
        c.select(c.contact_index(&group).unwrap());
        c.submit("/call");
        assert!(c.notice.as_deref().unwrap().contains("one to one"));
    }

    #[test]
    fn selecting_and_replying() {
        let mut c = chat();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.submit("first");
        c.submit("second");
        c.move_cursor(false);
        assert_eq!(c.cursor, None);
        c.move_cursor(true);
        c.move_cursor(true);
        let first = c.lines[&other]
            .iter()
            .find(|l| l.text == "first")
            .unwrap()
            .msg_id;
        assert_eq!(c.cursor, first);
        c.move_cursor(true);
        assert_eq!(c.cursor, first);
        c.submit("an answer");
        assert_eq!(c.cursor, None);
        let line = c.lines[&other].last().unwrap();
        assert_eq!(line.reply.as_deref(), Some("You: first"));
        let sent: Vec<_> = c.pending[&other].iter().map(|(_, m)| m.clone()).collect();
        assert!(sent.iter().any(|m| matches!(
            m,
            Content::Text { body, reply_to: Some(_), .. } if body == "an answer"
        )));
        c.move_cursor(true);
        c.move_cursor(false);
        assert_eq!(c.cursor, None);
    }

    #[test]
    fn reaction_names_and_emoji() {
        assert_eq!(parse_reaction("like").as_deref(), Some("👍"));
        assert_eq!(parse_reaction(" FIRE ").as_deref(), Some("🔥"));
        assert_eq!(parse_reaction("🦀").as_deref(), Some("🦀"));
        assert_eq!(parse_reaction("hello"), None);
        assert_eq!(parse_reaction(""), None);
        assert_eq!(parse_reaction("🦀🦀🦀🦀🦀🦀🦀🦀🦀"), None);
    }

    #[test]
    fn reacting_toggles() {
        let mut c = chat();
        let other = AccountKey::generate().identity().id;
        c.submit(&format!("/add {other} bob"));
        c.submit("hello");
        c.move_cursor(true);
        c.submit("/react love");
        let me = c.identity.id;
        assert_eq!(c.lines[&other][1].reactions, vec![(me, "❤️".to_string())]);
        c.move_cursor(true);
        c.submit("/react love");
        assert!(c.lines[&other][1].reactions.is_empty());
        c.submit("/react nonsense");
        assert!(c.notice.as_deref().unwrap().starts_with("Usage"));
    }
}
