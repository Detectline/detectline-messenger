//! The messages the client and the relay exchange.
//!
//! The relay never sees plaintext: `ciphertext` fields carry end-to-end encrypted Olm messages that
//! only the recipient can open. Envelopes carry the recipient, never the sender.

use crate::id::AccountId;
use crate::sign;
use serde::{Deserialize, Serialize};

/// A one-time (or fallback) Curve25519 key, as published by the client.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeKey {
    /// The key's ID inside the client's Olm account (opaque to the relay).
    pub id: String,
    /// The Curve25519 public key, base64.
    pub key: String,
}

/// Everything a contact needs to open an Olm session with an account.
///
/// `signature` is made with the account's long-term Ed25519 identity key over
/// [`sign::bundle_message`], so a relay can't swap in its own session keys.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    /// Long-term Ed25519 identity public key, base64. Hashes to the account ID.
    pub identity_key: String,
    /// The Olm account's Curve25519 identity key, base64.
    pub curve_key: String,
    /// The Olm account's Ed25519 signing key, base64.
    pub signing_key: String,
    /// Identity-key signature over the account ID, `curve_key` and `signing_key`, base64.
    pub signature: String,
    /// Published: the keys being uploaded. Fetched: at most one key, claimed for the caller.
    #[serde(default)]
    pub one_time_keys: Vec<OneTimeKey>,
    /// Used when the one-time keys run out.
    #[serde(default)]
    pub fallback_key: Option<OneTimeKey>,
}

impl Bundle {
    /// Is this bundle really from `account_id`: does the identity key hash to the ID, and does
    /// the identity key sign the session keys?
    pub fn verify(&self, account_id: &AccountId) -> bool {
        sign::verify_bundle(account_id, self).is_ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    /// Answer to [`ServerMsg::Challenge`]: proves the client holds the identity key for the ID.
    Auth {
        account_id: AccountId,
        /// Ed25519 identity public key, base64.
        identity_key: String,
        /// Signature over [`sign::auth_message`] with the challenge nonce, base64.
        signature: String,
    },
    /// Replaces the account's bundle and one-time keys on the relay.
    PublishBundle {
        bundle: Bundle,
    },
    /// Asks for an account's bundle; the relay claims one of its one-time keys for the caller.
    FetchBundle {
        account_id: AccountId,
    },
    /// An end-to-end encrypted message for `to`. `reference` is chosen by the client and echoed
    /// back in [`ServerMsg::Accepted`] or [`ServerMsg::Error`].
    Send {
        to: AccountId,
        reference: u64,
        ciphertext: String,
    },
    /// The client has stored these deliveries; the relay can forget them.
    Ack {
        ids: Vec<u64>,
    },
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    /// The request needs a logged-in connection, or the login failed.
    Unauthorized,
    /// The request was malformed or failed validation.
    BadRequest,
    /// Too many requests; slow down.
    RateLimited,
    /// The recipient's mailbox is full.
    MailboxFull,
    /// The message is larger than the relay accepts.
    TooLarge,
    /// The relay doesn't speak this protocol version.
    UnsupportedVersion,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    /// First message on every connection. The client signs `nonce` to log in.
    Challenge {
        version: u16,
        nonce: String,
    },
    /// Login succeeded. Queued messages follow as [`ServerMsg::Deliver`].
    AuthOk,
    /// Reply to [`ClientMsg::FetchBundle`]. `None` if the account has never published one.
    Bundle {
        account_id: AccountId,
        bundle: Option<Bundle>,
    },
    /// An end-to-end encrypted message for this account. Acknowledge it with [`ClientMsg::Ack`].
    Deliver {
        id: u64,
        ciphertext: String,
    },
    /// The message with this reference was accepted for delivery.
    Accepted {
        reference: u64,
    },
    /// The account has this many unclaimed one-time keys left; publish more.
    KeysLow {
        remaining: usize,
    },
    /// Another connection logged in to this account; this one is closed.
    Replaced,
    Error {
        code: ErrorCode,
        reference: Option<u64>,
    },
    Pong,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tagged_json() {
        let json = serde_json::to_string(&ClientMsg::Ping).unwrap();
        assert_eq!(json, r#"{"t":"ping"}"#);
        let err = ServerMsg::Error {
            code: ErrorCode::RateLimited,
            reference: Some(3),
        };
        let json = serde_json::to_string(&err).unwrap();
        assert_eq!(json, r#"{"t":"error","code":"rate_limited","reference":3}"#);
    }

    #[test]
    fn unknown_messages_are_rejected() {
        assert!(serde_json::from_str::<ClientMsg>(r#"{"t":"delete_everything"}"#).is_err());
    }
}
