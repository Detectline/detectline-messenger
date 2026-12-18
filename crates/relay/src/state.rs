//! The relay's memory: key bundles, mailboxes and who is online, per device.

use crate::blobs::Blobs;
use dlm_proto::{AccountId, Bundle, ErrorCode, OneTimeKey, ServerMsg, MAX_DEVICES};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

pub const KEYS_LOW: usize = 10;

#[derive(Clone, Debug)]
pub struct Limits {
    pub mailbox_ttl: Duration,
    pub mailbox_max: usize,
    pub bundle_ttl: Duration,
    pub file_ttl: Duration,
    pub file_memory: usize,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            mailbox_ttl: Duration::from_secs(72 * 3600),
            mailbox_max: 1000,
            bundle_ttl: Duration::from_secs(30 * 24 * 3600),
            file_ttl: Duration::from_secs(72 * 3600),
            file_memory: 1024 * 1024 * 1024,
        }
    }
}

#[derive(Debug)]
pub enum Outgoing {
    Msg(ServerMsg),
    Final(ServerMsg),
}

/// An account and one of its devices (the Curve25519 key of the device's Olm account).
pub type Device = (AccountId, String);

struct Envelope {
    id: u64,
    ciphertext: String,
    expires: Instant,
}

struct StoredBundle {
    bundle: Bundle,
    one_time_keys: VecDeque<OneTimeKey>,
    updated: Instant,
}

struct Online {
    conn: u64,
    tx: mpsc::Sender<Outgoing>,
}

#[derive(Default)]
struct Inner {
    bundles: HashMap<AccountId, HashMap<String, StoredBundle>>,
    mailboxes: HashMap<Device, VecDeque<Envelope>>,
    online: HashMap<Device, Online>,
    next_id: u64,
}

impl Inner {
    fn has_device(&self, account: &AccountId, device: &str) -> bool {
        self.bundles
            .get(account)
            .is_some_and(|d| d.contains_key(device))
    }

    fn drop_device(&mut self, account: AccountId, device: &str) {
        if let Some(devices) = self.bundles.get_mut(&account) {
            devices.remove(device);
            if devices.is_empty() {
                self.bundles.remove(&account);
            }
        }
        self.mailboxes.remove(&(account, device.to_string()));
    }
}

pub struct Relay {
    inner: Mutex<Inner>,
    pub blobs: Blobs,
    pub limits: Limits,
}

impl Relay {
    pub fn new(limits: Limits) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            blobs: Blobs::new(limits.file_ttl, limits.file_memory),
            limits,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    pub fn login(&self, device: Device, conn: u64, tx: mpsc::Sender<Outgoing>) -> Vec<ServerMsg> {
        let mut inner = self.lock();
        if let Some(old) = inner.online.insert(device.clone(), Online { conn, tx }) {
            if old.conn != conn {
                let _ = old.tx.try_send(Outgoing::Final(ServerMsg::Replaced));
            }
        }
        let now = Instant::now();
        inner
            .mailboxes
            .get(&device)
            .map(|q| {
                q.iter()
                    .filter(|e| e.expires > now)
                    .map(|e| ServerMsg::Deliver {
                        id: e.id,
                        ciphertext: e.ciphertext.clone(),
                    })
                    .collect()
            })
            .unwrap_or_default()
    }

    pub fn logout(&self, device: &Device, conn: u64) {
        let mut inner = self.lock();
        if inner.online.get(device).is_some_and(|o| o.conn == conn) {
            inner.online.remove(device);
        }
    }

    /// Stores a device's bundle. Past `MAX_DEVICES`, the device that published longest ago is
    /// dropped along with its mailbox.
    pub fn publish(&self, account: AccountId, mut bundle: Bundle) {
        let keys: VecDeque<OneTimeKey> = std::mem::take(&mut bundle.one_time_keys).into();
        let device = bundle.curve_key.clone();
        let mut inner = self.lock();
        let devices = inner.bundles.entry(account).or_default();
        devices.insert(
            device.clone(),
            StoredBundle {
                bundle,
                one_time_keys: keys,
                updated: Instant::now(),
            },
        );
        if devices.len() > MAX_DEVICES {
            let oldest = devices
                .iter()
                .filter(|(d, _)| **d != device)
                .min_by_key(|(_, b)| b.updated)
                .map(|(d, _)| d.clone());
            if let Some(oldest) = oldest {
                inner.drop_device(account, &oldest);
            }
        }
    }

    pub fn remove_device(&self, account: AccountId, device: &str) {
        self.lock().drop_device(account, device);
    }

    pub fn fetch(&self, account: AccountId, known: &[String]) -> Vec<Bundle> {
        let mut inner = self.lock();
        let Some(devices) = inner.bundles.get_mut(&account) else {
            return Vec::new();
        };
        let mut bundles = Vec::with_capacity(devices.len());
        let mut low = Vec::new();
        for (device, stored) in devices.iter_mut() {
            let mut bundle = stored.bundle.clone();
            if !known.contains(device) {
                if let Some(key) = stored.one_time_keys.pop_front() {
                    bundle.one_time_keys = vec![key];
                }
                let remaining = stored.one_time_keys.len();
                if remaining < KEYS_LOW {
                    low.push((device.clone(), remaining));
                }
            }
            bundles.push(bundle);
        }
        for (device, remaining) in low {
            if let Some(owner) = inner.online.get(&(account, device)) {
                let _ = owner
                    .tx
                    .try_send(Outgoing::Msg(ServerMsg::KeysLow { remaining }));
            }
        }
        bundles
    }

    pub fn send(&self, to: Device, ciphertext: String) -> Result<(), ErrorCode> {
        let mut inner = self.lock();
        if !inner.has_device(&to.0, &to.1) {
            return Err(ErrorCode::UnknownDevice);
        }
        inner.next_id += 1;
        let id = inner.next_id;
        let max = self.limits.mailbox_max;
        let expires = Instant::now() + self.limits.mailbox_ttl;
        let queue = inner.mailboxes.entry(to.clone()).or_default();
        if queue.len() >= max {
            return Err(ErrorCode::MailboxFull);
        }
        queue.push_back(Envelope {
            id,
            ciphertext: ciphertext.clone(),
            expires,
        });
        if let Some(online) = inner.online.get(&to) {
            let _ = online
                .tx
                .try_send(Outgoing::Msg(ServerMsg::Deliver { id, ciphertext }));
        }
        Ok(())
    }

    /// Forwards a message to a connected device. Returns false if it was dropped. Never stored.
    pub fn forward(&self, to: &Device, msg: ServerMsg) -> bool {
        let inner = self.lock();
        match inner.online.get(to) {
            Some(online) => online.tx.try_send(Outgoing::Msg(msg)).is_ok(),
            None => false,
        }
    }

    pub fn ack(&self, device: &Device, ids: &[u64]) {
        let mut inner = self.lock();
        if let Some(queue) = inner.mailboxes.get_mut(device) {
            queue.retain(|e| !ids.contains(&e.id));
            if queue.is_empty() {
                inner.mailboxes.remove(device);
            }
        }
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        let bundle_ttl = self.limits.bundle_ttl;
        let mut inner = self.lock();
        inner.mailboxes.retain(|_, q| {
            q.retain(|e| e.expires > now);
            !q.is_empty()
        });
        let mut stale = Vec::new();
        for (account, devices) in &inner.bundles {
            for (device, b) in devices {
                if now.duration_since(b.updated) >= bundle_ttl {
                    stale.push((*account, device.clone()));
                }
            }
        }
        for (account, device) in stale {
            inner.drop_device(account, &device);
        }
    }

    /// Connected devices, published devices and queued messages.
    pub fn counts(&self) -> (usize, usize, usize) {
        let inner = self.lock();
        let queued = inner.mailboxes.values().map(VecDeque::len).sum();
        let devices = inner.bundles.values().map(HashMap::len).sum();
        (inner.online.len(), devices, queued)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> AccountId {
        AccountId::from_identity_key(&[n; 32])
    }

    fn bundle(device: &str, keys: usize) -> Bundle {
        Bundle {
            identity_key: String::new(),
            curve_key: device.into(),
            signing_key: String::new(),
            seal_key: String::new(),
            signature: String::new(),
            one_time_keys: (0..keys)
                .map(|i| OneTimeKey {
                    id: i.to_string(),
                    key: format!("k{i}"),
                })
                .collect(),
            fallback_key: Some(OneTimeKey {
                id: "f".into(),
                key: "fallback".into(),
            }),
        }
    }

    fn dev(n: u8, d: &str) -> Device {
        (id(n), d.to_string())
    }

    #[test]
    fn fetch_claims_each_key_once_then_uses_the_fallback() {
        let relay = Relay::new(Limits::default());
        relay.publish(id(1), bundle("a", 2));
        assert_eq!(relay.fetch(id(1), &[])[0].one_time_keys[0].key, "k0");
        assert_eq!(relay.fetch(id(1), &[])[0].one_time_keys[0].key, "k1");
        let last = relay.fetch(id(1), &[]).remove(0);
        assert!(last.one_time_keys.is_empty());
        assert_eq!(last.fallback_key.unwrap().key, "fallback");
        assert!(relay.fetch(id(2), &[]).is_empty());
    }

    #[test]
    fn known_devices_keep_their_keys() {
        let relay = Relay::new(Limits::default());
        relay.publish(id(1), bundle("a", 2));
        relay.publish(id(1), bundle("b", 2));
        let bundles = relay.fetch(id(1), &["a".into()]);
        assert_eq!(bundles.len(), 2);
        for b in bundles {
            assert_eq!(b.one_time_keys.is_empty(), b.curve_key == "a");
        }
    }

    #[test]
    fn mailboxes_are_per_device() {
        let relay = Relay::new(Limits::default());
        relay.publish(id(1), bundle("a", 1));
        relay.publish(id(1), bundle("b", 1));
        relay.send(dev(1, "a"), "for a".into()).unwrap();
        relay.send(dev(1, "b"), "for b".into()).unwrap();
        assert_eq!(
            relay.send(dev(1, "c"), "nobody".into()),
            Err(ErrorCode::UnknownDevice)
        );
        let (tx, _rx) = mpsc::channel(8);
        let queued = relay.login(dev(1, "a"), 1, tx);
        assert_eq!(queued.len(), 1);
        let ServerMsg::Deliver { id: first, .. } = &queued[0] else {
            panic!()
        };
        relay.ack(&dev(1, "a"), &[*first]);
        assert_eq!(relay.counts().2, 1);
    }

    #[test]
    fn mailbox_is_capped_and_expires() {
        let limits = Limits {
            mailbox_ttl: Duration::ZERO,
            mailbox_max: 2,
            ..Limits::default()
        };
        let relay = Relay::new(limits);
        relay.publish(id(1), bundle("a", 0));
        relay.send(dev(1, "a"), "a".into()).unwrap();
        relay.send(dev(1, "a"), "b".into()).unwrap();
        assert_eq!(
            relay.send(dev(1, "a"), "c".into()),
            Err(ErrorCode::MailboxFull)
        );
        relay.sweep();
        assert_eq!(relay.counts().2, 0);
    }

    #[test]
    fn devices_are_capped_and_removable() {
        let relay = Relay::new(Limits::default());
        for d in ["a", "b", "c", "d", "e"] {
            relay.publish(id(1), bundle(d, 0));
            std::thread::sleep(Duration::from_millis(2));
        }
        relay.send(dev(1, "a"), "x".into()).unwrap();
        relay.publish(id(1), bundle("f", 0));
        let devices: Vec<String> = relay
            .fetch(id(1), &[])
            .into_iter()
            .map(|b| b.curve_key)
            .collect();
        assert_eq!(devices.len(), MAX_DEVICES);
        assert!(!devices.contains(&"a".to_string()));
        assert_eq!(relay.counts().2, 0);
        relay.remove_device(id(1), "f");
        assert_eq!(relay.fetch(id(1), &[]).len(), MAX_DEVICES - 1);
    }

    #[test]
    fn a_new_login_replaces_only_the_same_device() {
        let relay = Relay::new(Limits::default());
        let (old_tx, mut old_rx) = mpsc::channel(8);
        let (other_tx, mut other_rx) = mpsc::channel(8);
        let (new_tx, _new_rx) = mpsc::channel(8);
        relay.login(dev(1, "a"), 1, old_tx);
        relay.login(dev(1, "b"), 2, other_tx);
        relay.login(dev(1, "a"), 3, new_tx);
        assert!(matches!(
            old_rx.try_recv(),
            Ok(Outgoing::Final(ServerMsg::Replaced))
        ));
        assert!(other_rx.try_recv().is_err());
        relay.logout(&dev(1, "a"), 1);
        assert_eq!(relay.counts().0, 2);
    }
}
