//! Olm sessions: bundles, encryption and decryption.

use crate::account::Identity;
use crate::seal;
use dlm_proto::encoding::{b64, unb64_array};
use dlm_proto::sign::{binding_message, bundle_message, verify_identity};
use dlm_proto::{AccountId, Bundle, OneTimeKey};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use vodozemac::olm::{
    Account, AccountPickle, OlmMessage, PreKeyMessage, Session, SessionConfig, SessionPickle,
};
use vodozemac::Curve25519PublicKey;
use zeroize::Zeroizing;

const SESSIONS_PER_DEVICE: usize = 3;
pub const ONE_TIME_KEYS: usize = 50;

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum CryptoError {
    #[error("no session with this contact yet")]
    NoSession,
    #[error("the contact's keys don't verify")]
    BadBundle,
    #[error("the contact has no keys left on the relay")]
    NoKeys,
    #[error("message could not be decrypted")]
    Undecryptable,
    #[error("message is malformed")]
    Malformed,
    #[error("sender's identity doesn't match the session")]
    Impostor,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum Content {
    Text {
        body: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
        /// The ID of the message this one answers.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        reply_to: Option<u64>,
    },
    Voice {
        clip: String,
        millis: u32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
    },
    File {
        name: String,
        size: u64,
        blob: String,
        key: String,
        chunks: u32,
        sha256: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        expires: Option<u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        id: Option<u64>,
    },
    Read {
        ids: Vec<u64>,
    },
    /// An emoji reaction to a message, or `None` to take it back.
    React {
        id: u64,
        emoji: Option<String>,
    },
    Typing,
    Timer {
        secs: Option<u32>,
    },
    CallOffer {
        call: String,
        key: String,
        sent_at: u64,
    },
    CallAnswer {
        call: String,
    },
    CallEnd {
        call: String,
    },
    /// A copy of something this account sent from another of its devices.
    Sent {
        to: AccountId,
        message: Box<Content>,
    },
    /// Introduces a new device to the account's other devices.
    Device,
    /// A group's name and members, sent to everyone in it when someone joins or leaves.
    GroupUpdate {
        group: AccountId,
        name: String,
        members: Vec<AccountId>,
    },
    /// A message in a group, encrypted separately for each member.
    GroupMessage {
        group: AccountId,
        message: Box<Content>,
    },
}

impl Content {
    pub fn text(body: impl Into<String>) -> Self {
        Self::Text {
            body: body.into(),
            expires: None,
            id: None,
            reply_to: None,
        }
    }
}

#[derive(Serialize, Deserialize)]
struct Payload {
    from: AccountId,
    identity_key: String,
    curve_key: String,
    seal_key: String,
    binding: String,
    #[serde(flatten)]
    content: Content,
}

pub struct Incoming {
    pub from: AccountId,
    pub content: Content,
    pub identity_key: String,
    pub curve_key: String,
    seal_key: [u8; 32],
}

struct Entry {
    session: Session,
    remote_curve: String,
}

#[derive(Serialize, Deserialize)]
pub struct StoredSession {
    pickle: SessionPickle,
    remote_curve: String,
}

#[derive(Serialize, Deserialize)]
pub struct CryptoState {
    account: AccountPickle,
    sessions: Vec<(AccountId, Vec<StoredSession>)>,
    #[serde(default)]
    seal_keys: Vec<(AccountId, String)>,
}

pub struct Crypto {
    account: Account,
    sessions: HashMap<AccountId, Vec<Entry>>,
    seal_keys: HashMap<AccountId, [u8; 32]>,
}

impl Default for Crypto {
    fn default() -> Self {
        Self::new()
    }
}

impl Crypto {
    pub fn new() -> Self {
        Self {
            account: Account::new(),
            sessions: HashMap::new(),
            seal_keys: HashMap::new(),
        }
    }

    pub fn from_state(state: CryptoState) -> Self {
        let sessions = state
            .sessions
            .into_iter()
            .map(|(id, list)| {
                let entries = list
                    .into_iter()
                    .map(|s| Entry {
                        session: Session::from_pickle(s.pickle),
                        remote_curve: s.remote_curve,
                    })
                    .collect();
                (id, entries)
            })
            .collect();
        let seal_keys = state
            .seal_keys
            .into_iter()
            .filter_map(|(id, k)| Some((id, unb64_array::<32>(&k)?)))
            .collect();
        Self {
            account: Account::from_pickle(state.account),
            sessions,
            seal_keys,
        }
    }

    pub fn state(&self) -> CryptoState {
        let sessions = self
            .sessions
            .iter()
            .map(|(id, list)| {
                let stored = list
                    .iter()
                    .map(|e| StoredSession {
                        pickle: e.session.pickle(),
                        remote_curve: e.remote_curve.clone(),
                    })
                    .collect();
                (*id, stored)
            })
            .collect();
        CryptoState {
            account: self.account.pickle(),
            sessions,
            seal_keys: self.seal_keys.iter().map(|(id, k)| (*id, b64(k))).collect(),
        }
    }

    pub fn curve_key(&self) -> String {
        self.account.curve25519_key().to_base64()
    }

    /// Whether this client knows the account's seal key, needed to address a sealed envelope.
    pub fn can_seal(&self, contact: &AccountId) -> bool {
        self.seal_keys.contains_key(contact)
    }

    pub fn has_session(&self, contact: &AccountId, device: &str) -> bool {
        self.sessions
            .get(contact)
            .is_some_and(|s| s.iter().any(|e| e.remote_curve == device))
    }

    /// Devices of this account there is a session with.
    pub fn devices(&self, contact: &AccountId) -> Vec<String> {
        let mut devices: Vec<String> = Vec::new();
        for e in self.sessions.get(contact).into_iter().flatten() {
            if !devices.contains(&e.remote_curve) {
                devices.push(e.remote_curve.clone());
            }
        }
        devices
    }

    pub fn forget(&mut self, contact: &AccountId) {
        self.sessions.remove(contact);
    }

    pub fn forget_device(&mut self, contact: &AccountId, device: &str) {
        if let Some(list) = self.sessions.get_mut(contact) {
            list.retain(|e| e.remote_curve != device);
        }
    }

    pub fn bundle(&mut self, identity: &Identity) -> Bundle {
        self.account.generate_one_time_keys(ONE_TIME_KEYS);
        if self.account.fallback_key().is_empty() {
            self.account.generate_fallback_key();
        }
        let keys = self.account.identity_keys();
        let one_time_keys = self
            .account
            .one_time_keys()
            .into_iter()
            .map(|(id, key)| OneTimeKey {
                id: id.to_base64(),
                key: key.to_base64(),
            })
            .collect();
        let fallback_key = self
            .account
            .fallback_key()
            .into_iter()
            .next()
            .map(|(id, key)| OneTimeKey {
                id: id.to_base64(),
                key: key.to_base64(),
            });
        self.account.mark_keys_as_published();
        let seal = identity.seal_key_bytes();
        self.seal_keys.insert(identity.id, seal);
        let signature = identity.sign(&bundle_message(
            &identity.id,
            keys.curve25519.as_bytes(),
            keys.ed25519.as_bytes(),
            &seal,
        ));
        Bundle {
            identity_key: identity.identity_key(),
            curve_key: keys.curve25519.to_base64(),
            signing_key: keys.ed25519.to_base64(),
            seal_key: b64(&seal),
            signature,
            one_time_keys,
            fallback_key,
        }
    }

    pub fn start_session(
        &mut self,
        contact: AccountId,
        bundle: &Bundle,
    ) -> Result<(), CryptoError> {
        if !bundle.verify(&contact) {
            return Err(CryptoError::BadBundle);
        }
        let curve = Curve25519PublicKey::from_base64(&bundle.curve_key)
            .map_err(|_| CryptoError::BadBundle)?;
        let otk = bundle
            .one_time_keys
            .first()
            .or(bundle.fallback_key.as_ref())
            .ok_or(CryptoError::NoKeys)?;
        let otk = Curve25519PublicKey::from_base64(&otk.key).map_err(|_| CryptoError::BadBundle)?;
        let seal = unb64_array::<32>(&bundle.seal_key).ok_or(CryptoError::BadBundle)?;
        let session = self
            .account
            .create_outbound_session(SessionConfig::version_1(), curve, otk)
            .map_err(|_| CryptoError::BadBundle)?;
        self.seal_keys.insert(contact, seal);
        self.insert(
            contact,
            Entry {
                session,
                remote_curve: bundle.curve_key.clone(),
            },
        );
        Ok(())
    }

    fn insert(&mut self, contact: AccountId, entry: Entry) {
        let list = self.sessions.entry(contact).or_default();
        let device = entry.remote_curve.clone();
        list.insert(0, entry);
        let mut seen = 0;
        list.retain(|e| {
            if e.remote_curve != device {
                return true;
            }
            seen += 1;
            seen <= SESSIONS_PER_DEVICE
        });
    }

    pub fn encrypt(
        &mut self,
        identity: &Identity,
        to: &AccountId,
        device: &str,
        content: &Content,
    ) -> Result<String, CryptoError> {
        let recipient_seal = if *to == identity.id {
            identity.seal_key_bytes()
        } else {
            *self.seal_keys.get(to).ok_or(CryptoError::NoSession)?
        };
        let curve_key = self.curve_key();
        let curve_bytes = unb64_array::<32>(&curve_key).ok_or(CryptoError::Malformed)?;
        let seal = identity.seal_key_bytes();
        let payload = Payload {
            from: identity.id,
            identity_key: identity.identity_key(),
            binding: identity.sign(&binding_message(&identity.id, &curve_bytes, &seal)),
            curve_key,
            seal_key: b64(&seal),
            content: content.clone(),
        };
        let plaintext = zeroize::Zeroizing::new(
            serde_json::to_vec(&payload).map_err(|_| CryptoError::Malformed)?,
        );
        let entry = self
            .sessions
            .get_mut(to)
            .and_then(|l| l.iter_mut().find(|e| e.remote_curve == device))
            .ok_or(CryptoError::NoSession)?;
        let message = entry
            .session
            .encrypt(plaintext.as_slice())
            .map_err(|_| CryptoError::Malformed)?;
        let (kind, bytes) = message.to_parts();
        let inner = Zeroizing::new([[kind as u8].as_slice(), &bytes].concat());
        seal::seal(&recipient_seal, &inner).ok_or(CryptoError::Malformed)
    }

    /// Opens a sealed envelope addressed to this account, then the Olm message inside it.
    pub fn decrypt(&mut self, identity: &Identity, sealed: &str) -> Result<Incoming, CryptoError> {
        let inner = seal::open(identity.seal_secret(), sealed).ok_or(CryptoError::Malformed)?;
        let (kind, bytes) = inner.split_first().ok_or(CryptoError::Malformed)?;
        let message =
            OlmMessage::from_parts(*kind as usize, bytes).map_err(|_| CryptoError::Malformed)?;
        let result = match self.try_existing(&message) {
            Some(found) => found,
            None => match &message {
                OlmMessage::PreKey(pre) => self.inbound(pre),
                OlmMessage::Normal(_) => Err(CryptoError::Undecryptable),
            },
        };
        if let Ok(incoming) = &result {
            self.seal_keys.insert(incoming.from, incoming.seal_key);
        }
        result
    }

    fn try_existing(&mut self, message: &OlmMessage) -> Option<Result<Incoming, CryptoError>> {
        let prekey_keys = match message {
            OlmMessage::PreKey(pre) => Some(pre.session_keys()),
            OlmMessage::Normal(_) => None,
        };
        for (contact, list) in self.sessions.iter_mut() {
            for (index, entry) in list.iter_mut().enumerate() {
                if prekey_keys.is_some_and(|k| k != entry.session.session_keys()) {
                    continue;
                }
                let mut trial = Session::from_pickle(entry.session.pickle());
                let Ok(plain) = trial.decrypt(message) else {
                    continue;
                };
                let plain = zeroize::Zeroizing::new(plain);
                let result = open(&plain, &entry.remote_curve).and_then(|incoming| {
                    if incoming.from == *contact {
                        Ok(incoming)
                    } else {
                        Err(CryptoError::Impostor)
                    }
                });
                if result.is_ok() {
                    entry.session = trial;
                    if index > 0 {
                        let e = list.remove(index);
                        list.insert(0, e);
                    }
                }
                return Some(result);
            }
        }
        None
    }

    fn inbound(&mut self, pre: &PreKeyMessage) -> Result<Incoming, CryptoError> {
        let their_curve = pre.identity_key();
        let created = self
            .account
            .create_inbound_session(SessionConfig::version_1(), their_curve, pre)
            .map_err(|_| CryptoError::Undecryptable)?;
        let plain = zeroize::Zeroizing::new(created.plaintext);
        let incoming = open(&plain, &their_curve.to_base64())?;
        self.insert(
            incoming.from,
            Entry {
                session: created.session,
                remote_curve: incoming.curve_key.clone(),
            },
        );
        Ok(incoming)
    }
}

fn open(plain: &[u8], session_curve: &str) -> Result<Incoming, CryptoError> {
    let payload: Payload = serde_json::from_slice(plain).map_err(|_| CryptoError::Malformed)?;
    if payload.curve_key != session_curve {
        return Err(CryptoError::Impostor);
    }
    let curve = unb64_array::<32>(&payload.curve_key).ok_or(CryptoError::Malformed)?;
    let seal_key = unb64_array::<32>(&payload.seal_key).ok_or(CryptoError::Malformed)?;
    verify_identity(
        &payload.from,
        &payload.identity_key,
        &binding_message(&payload.from, &curve, &seal_key),
        &payload.binding,
    )
    .map_err(|_| CryptoError::Impostor)?;
    Ok(Incoming {
        from: payload.from,
        content: payload.content,
        identity_key: payload.identity_key,
        curve_key: payload.curve_key,
        seal_key,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountKey;

    struct Side {
        key: AccountKey,
        identity: Identity,
        crypto: Crypto,
    }

    fn side() -> Side {
        let key = AccountKey::generate();
        Side {
            identity: key.identity(),
            key,
            crypto: Crypto::new(),
        }
    }

    impl Crypto {
        fn clone_for_test(&self) -> Crypto {
            Crypto::from_state(
                serde_json::from_slice(&serde_json::to_vec(&self.state()).unwrap()).unwrap(),
            )
        }
    }

    fn another_device(of: &Side) -> Side {
        let key = AccountKey::parse(&of.key.display()).unwrap();
        Side {
            identity: key.identity(),
            key,
            crypto: Crypto::new(),
        }
    }

    fn connect(a: &mut Side, b: &mut Side) {
        let bundle = b.crypto.bundle(&b.identity);
        let mut claimed = bundle.clone();
        claimed.one_time_keys.truncate(1);
        a.crypto.start_session(b.identity.id, &claimed).unwrap();
    }

    #[test]
    fn conversation_both_ways() {
        let (mut alice, mut bob) = (side(), side());
        connect(&mut alice, &mut bob);
        let c1 = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("hi bob"),
            )
            .unwrap();
        let got = bob.crypto.decrypt(&bob.identity, &c1).unwrap();
        assert_eq!(
            (got.from, got.content),
            (alice.identity.id, Content::text("hi bob"))
        );
        let c2 = bob
            .crypto
            .encrypt(
                &bob.identity,
                &alice.identity.id,
                &alice.crypto.curve_key(),
                &Content::text("hi alice"),
            )
            .unwrap();
        assert_eq!(
            alice.crypto.decrypt(&alice.identity, &c2).unwrap().content,
            Content::text("hi alice")
        );
        for i in 0..5 {
            let c = alice
                .crypto
                .encrypt(
                    &alice.identity,
                    &bob.identity.id,
                    &bob.crypto.curve_key(),
                    &Content::text(format!("m{i}")),
                )
                .unwrap();
            assert_eq!(
                bob.crypto.decrypt(&bob.identity, &c).unwrap().content,
                Content::text(format!("m{i}"))
            );
        }
    }

    #[test]
    fn replayed_message_is_rejected() {
        let (mut alice, mut bob) = (side(), side());
        connect(&mut alice, &mut bob);
        let c1 = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("once"),
            )
            .unwrap();
        bob.crypto.decrypt(&bob.identity, &c1).unwrap();
        let c2 = bob
            .crypto
            .encrypt(
                &bob.identity,
                &alice.identity.id,
                &alice.crypto.curve_key(),
                &Content::text("ok"),
            )
            .unwrap();
        alice.crypto.decrypt(&alice.identity, &c2).unwrap();
        let c3 = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("twice?"),
            )
            .unwrap();
        bob.crypto.decrypt(&bob.identity, &c3).unwrap();
        assert!(bob.crypto.decrypt(&bob.identity, &c3).is_err());
    }

    #[test]
    fn forged_bundle_is_refused() {
        let (mut alice, mut bob) = (side(), side());
        let mallory = side();
        let mut bundle = bob.crypto.bundle(&bob.identity);
        bundle.curve_key = mallory.crypto.curve_key();
        assert_eq!(
            alice.crypto.start_session(bob.identity.id, &bundle),
            Err(CryptoError::BadBundle)
        );
    }

    #[test]
    fn sender_cannot_claim_another_account() {
        let (mut mallory, mut bob) = (side(), side());
        let alice = side();
        connect(&mut mallory, &mut bob);
        let curve = unb64_array::<32>(&mallory.crypto.curve_key()).unwrap();
        let forged = Payload {
            from: alice.identity.id,
            identity_key: alice.identity.identity_key(),
            curve_key: mallory.crypto.curve_key(),
            seal_key: b64(&mallory.identity.seal_key_bytes()),
            binding: mallory.identity.sign(&binding_message(
                &alice.identity.id,
                &curve,
                &mallory.identity.seal_key_bytes(),
            )),
            content: Content::text("I'm Alice"),
        };
        let entry = mallory
            .crypto
            .sessions
            .get_mut(&bob.identity.id)
            .unwrap()
            .first_mut()
            .unwrap();
        let (kind, bytes) = entry
            .session
            .encrypt(serde_json::to_vec(&forged).unwrap())
            .unwrap()
            .to_parts();
        let inner = [[kind as u8].as_slice(), &bytes].concat();
        let ciphertext = seal::seal(&bob.identity.seal_key_bytes(), &inner).unwrap();
        assert_eq!(
            bob.crypto.decrypt(&bob.identity, &ciphertext).err(),
            Some(CryptoError::Impostor)
        );
    }

    #[test]
    fn state_survives_a_restart() {
        let (mut alice, mut bob) = (side(), side());
        connect(&mut alice, &mut bob);
        let c1 = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("before"),
            )
            .unwrap();
        bob.crypto.decrypt(&bob.identity, &c1).unwrap();
        let json = serde_json::to_vec(&bob.crypto.state()).unwrap();
        bob.crypto = Crypto::from_state(serde_json::from_slice(&json).unwrap());
        let c2 = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("after"),
            )
            .unwrap();
        assert_eq!(
            bob.crypto.decrypt(&bob.identity, &c2).unwrap().content,
            Content::text("after")
        );
    }

    #[test]
    fn fallback_key_works_when_one_time_keys_run_out() {
        let (mut alice, mut bob) = (side(), side());
        let mut bundle = bob.crypto.bundle(&bob.identity);
        bundle.one_time_keys.clear();
        alice
            .crypto
            .start_session(bob.identity.id, &bundle)
            .unwrap();
        let c = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("via fallback"),
            )
            .unwrap();
        assert_eq!(
            bob.crypto.decrypt(&bob.identity, &c).unwrap().content,
            Content::text("via fallback")
        );
    }

    #[test]
    fn each_device_has_its_own_session() {
        let mut alice = side();
        let mut laptop = side();
        let mut phone = another_device(&laptop);
        connect(&mut alice, &mut laptop);
        connect(&mut alice, &mut phone);
        let bob = laptop.identity.id;
        assert_eq!(alice.crypto.devices(&bob).len(), 2);
        for device in [&mut laptop, &mut phone] {
            let curve = device.crypto.curve_key();
            let c = alice
                .crypto
                .encrypt(&alice.identity, &bob, &curve, &Content::text("hi"))
                .unwrap();
            let got = device.crypto.decrypt(&device.identity, &c).unwrap();
            assert_eq!(
                (got.content, got.curve_key),
                (Content::text("hi"), alice.crypto.curve_key())
            );
        }
        alice.crypto.forget_device(&bob, &phone.crypto.curve_key());
        assert_eq!(alice.crypto.devices(&bob), vec![laptop.crypto.curve_key()]);
    }

    #[test]
    fn the_envelope_hides_the_sender() {
        let (mut alice, mut bob) = (side(), side());
        connect(&mut alice, &mut bob);
        let c = alice
            .crypto
            .encrypt(
                &alice.identity,
                &bob.identity.id,
                &bob.crypto.curve_key(),
                &Content::text("hi"),
            )
            .unwrap();
        assert!(c.starts_with("s:"));
        let raw = dlm_proto::encoding::unb64(&c[2..]).unwrap();
        let alice_curve = dlm_proto::encoding::unb64(&alice.crypto.curve_key()).unwrap();
        assert!(!raw.windows(32).any(|w| w == alice_curve.as_slice()));
        assert!(!c.contains(&alice.identity.identity_key()));
        let mallory = side();
        assert_eq!(
            mallory
                .crypto
                .clone_for_test()
                .decrypt(&mallory.identity, &c)
                .err(),
            Some(CryptoError::Malformed)
        );
    }
}
