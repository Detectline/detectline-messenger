//! The relay's memory: key bundles, mailboxes and who is online.
//!
//! Nothing here is ever written to disk. Restarting the relay forgets every account, key and
//! undelivered message, which is the point.

use dlm_proto::{AccountId, Bundle, ErrorCode, OneTimeKey, ServerMsg};
use std::collections::{HashMap, VecDeque};
use std::sync::Mutex;
use std::time::{Duration, Instant};
use tokio::sync::mpsc;

/// When an account has fewer unclaimed one-time keys than this, it's told to publish more.
pub const KEYS_LOW: usize = 10;

#[derive(Clone, Debug)]
pub struct Limits {
    /// How long an undelivered message is kept.
    pub mailbox_ttl: Duration,
    /// The most undelivered messages kept per account.
    pub mailbox_max: usize,
    /// How long a bundle is kept after its owner last published it.
    pub bundle_ttl: Duration,
}

impl Default for Limits {
    fn default() -> Self {
        Self {
            mailbox_ttl: Duration::from_secs(72 * 3600),
            mailbox_max: 1000,
            bundle_ttl: Duration::from_secs(30 * 24 * 3600),
        }
    }
}

/// What the relay pushes to a connection's writer task.
#[derive(Debug)]
pub enum Outgoing {
    Msg(ServerMsg),
    /// Send this, then close the connection.
    Final(ServerMsg),
}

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
    bundles: HashMap<AccountId, StoredBundle>,
    mailboxes: HashMap<AccountId, VecDeque<Envelope>>,
    online: HashMap<AccountId, Online>,
    next_id: u64,
}

pub struct Relay {
    inner: Mutex<Inner>,
    pub limits: Limits,
}

impl Relay {
    pub fn new(limits: Limits) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            limits,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        // A panic while holding the lock can't leave the maps in a state worse than "some entries
        // missing", so keep serving instead of taking the whole relay down.
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Marks `account` as online on connection `conn` and returns its queued messages. A previous
    /// connection for the same account is told it was replaced and closed.
    pub fn login(
        &self,
        account: AccountId,
        conn: u64,
        tx: mpsc::Sender<Outgoing>,
    ) -> Vec<ServerMsg> {
        let mut inner = self.lock();
        if let Some(old) = inner.online.insert(account, Online { conn, tx }) {
            if old.conn != conn {
                let _ = old.tx.try_send(Outgoing::Final(ServerMsg::Replaced));
            }
        }
        let now = Instant::now();
        inner
            .mailboxes
            .get(&account)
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

    /// Forgets that `account` is online, if `conn` is still the connection that holds it.
    pub fn logout(&self, account: AccountId, conn: u64) {
        let mut inner = self.lock();
        if inner.online.get(&account).is_some_and(|o| o.conn == conn) {
            inner.online.remove(&account);
        }
    }

    /// Replaces the account's bundle. The caller has already verified it.
    pub fn publish(&self, account: AccountId, mut bundle: Bundle) {
        let keys: VecDeque<OneTimeKey> = std::mem::take(&mut bundle.one_time_keys).into();
        self.lock().bundles.insert(
            account,
            StoredBundle {
                bundle,
                one_time_keys: keys,
                updated: Instant::now(),
            },
        );
    }

    /// Returns `account`'s bundle with one one-time key claimed for the caller (or the fallback key
    /// when they've run out). Tells the owner to publish more when they run low.
    pub fn fetch(&self, account: AccountId) -> Option<Bundle> {
        let mut inner = self.lock();
        let stored = inner.bundles.get_mut(&account)?;
        let mut bundle = stored.bundle.clone();
        if let Some(key) = stored.one_time_keys.pop_front() {
            bundle.one_time_keys = vec![key];
        }
        let remaining = stored.one_time_keys.len();
        if remaining < KEYS_LOW {
            if let Some(owner) = inner.online.get(&account) {
                let _ = owner
                    .tx
                    .try_send(Outgoing::Msg(ServerMsg::KeysLow { remaining }));
            }
        }
        Some(bundle)
    }

    /// Queues an encrypted message for `to` and pushes it right away if they're online. The message
    /// stays queued until the recipient acknowledges it, so a dropped connection loses nothing.
    pub fn send(&self, to: AccountId, ciphertext: String) -> Result<(), ErrorCode> {
        let mut inner = self.lock();
        inner.next_id += 1;
        let id = inner.next_id;
        let max = self.limits.mailbox_max;
        let expires = Instant::now() + self.limits.mailbox_ttl;
        let queue = inner.mailboxes.entry(to).or_default();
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

    /// Deletes delivered messages from the account's mailbox.
    pub fn ack(&self, account: AccountId, ids: &[u64]) {
        let mut inner = self.lock();
        if let Some(queue) = inner.mailboxes.get_mut(&account) {
            queue.retain(|e| !ids.contains(&e.id));
            if queue.is_empty() {
                inner.mailboxes.remove(&account);
            }
        }
    }

    /// Drops expired messages and stale bundles.
    pub fn sweep(&self) {
        let now = Instant::now();
        let bundle_ttl = self.limits.bundle_ttl;
        let mut inner = self.lock();
        inner.mailboxes.retain(|_, q| {
            q.retain(|e| e.expires > now);
            !q.is_empty()
        });
        inner
            .bundles
            .retain(|_, b| now.duration_since(b.updated) < bundle_ttl);
    }

    /// Counts for the periodic status line: totals only, never which accounts.
    pub fn counts(&self) -> (usize, usize, usize) {
        let inner = self.lock();
        let queued = inner.mailboxes.values().map(VecDeque::len).sum();
        (inner.online.len(), inner.bundles.len(), queued)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(n: u8) -> AccountId {
        AccountId::from_identity_key(&[n; 32])
    }

    fn bundle(keys: usize) -> Bundle {
        Bundle {
            identity_key: String::new(),
            curve_key: String::new(),
            signing_key: String::new(),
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

    #[test]
    fn fetch_claims_each_key_once_then_uses_the_fallback() {
        let relay = Relay::new(Limits::default());
        relay.publish(id(1), bundle(2));
        assert_eq!(relay.fetch(id(1)).unwrap().one_time_keys[0].key, "k0");
        assert_eq!(relay.fetch(id(1)).unwrap().one_time_keys[0].key, "k1");
        let last = relay.fetch(id(1)).unwrap();
        assert!(last.one_time_keys.is_empty());
        assert_eq!(last.fallback_key.unwrap().key, "fallback");
        assert!(relay.fetch(id(2)).is_none());
    }

    #[test]
    fn mailbox_keeps_messages_until_acknowledged() {
        let relay = Relay::new(Limits::default());
        relay.send(id(1), "a".into()).unwrap();
        relay.send(id(1), "b".into()).unwrap();
        let (tx, _rx) = mpsc::channel(8);
        let queued = relay.login(id(1), 1, tx);
        assert_eq!(queued.len(), 2);
        let ServerMsg::Deliver { id: first, .. } = &queued[0] else {
            panic!()
        };
        relay.ack(id(1), &[*first]);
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
        relay.send(id(1), "a".into()).unwrap();
        relay.send(id(1), "b".into()).unwrap();
        assert_eq!(relay.send(id(1), "c".into()), Err(ErrorCode::MailboxFull));
        relay.sweep();
        assert_eq!(relay.counts().2, 0);
    }

    #[test]
    fn a_new_login_replaces_the_old_connection() {
        let relay = Relay::new(Limits::default());
        let (old_tx, mut old_rx) = mpsc::channel(8);
        let (new_tx, _new_rx) = mpsc::channel(8);
        relay.login(id(1), 1, old_tx);
        relay.login(id(1), 2, new_tx);
        assert!(matches!(
            old_rx.try_recv(),
            Ok(Outgoing::Final(ServerMsg::Replaced))
        ));
        // The old connection logging out doesn't knock out the new one
        relay.logout(id(1), 1);
        assert_eq!(relay.counts().0, 1);
    }
}
