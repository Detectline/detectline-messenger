//! The messages the client and the relay exchange.

use crate::id::AccountId;
use crate::sign;
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct OneTimeKey {
    pub id: String,
    pub key: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Bundle {
    pub identity_key: String,
    pub curve_key: String,
    pub signing_key: String,
    /// The account's X25519 key for sealed envelopes. The same on every device.
    pub seal_key: String,
    pub signature: String,
    #[serde(default)]
    pub one_time_keys: Vec<OneTimeKey>,
    #[serde(default)]
    pub fallback_key: Option<OneTimeKey>,
}

impl Bundle {
    pub fn verify(&self, account_id: &AccountId) -> bool {
        sign::verify_bundle(account_id, self).is_ok()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ClientMsg {
    /// `device` is the Curve25519 key of this device's Olm account, as in its bundle.
    Auth {
        account_id: AccountId,
        identity_key: String,
        device: String,
        signature: String,
    },
    PublishBundle {
        bundle: Bundle,
    },
    /// Every device's bundle. A one-time key is claimed for each device not listed in `known`.
    FetchBundle {
        account_id: AccountId,
        #[serde(default)]
        known: Vec<String>,
    },
    /// Removes one of your own devices: its bundle and its mailbox.
    RemoveDevice {
        device: String,
    },
    Send {
        to: AccountId,
        device: String,
        reference: u64,
        ciphertext: String,
    },
    Ack {
        ids: Vec<u64>,
    },
    /// An encrypted message for an online account only (typing indicators). Never stored.
    Live {
        to: AccountId,
        device: String,
        ciphertext: String,
    },
    /// Real-time data (call audio) for an online account. Never stored; dropped if they're offline.
    Stream {
        to: AccountId,
        device: String,
        data: String,
    },
    /// One encrypted chunk of a file, kept in memory until it expires.
    PutChunk {
        blob: String,
        index: u32,
        total: u32,
        data: String,
    },
    GetChunk {
        blob: String,
        index: u32,
    },
    Ping,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ErrorCode {
    Unauthorized,
    BadRequest,
    RateLimited,
    MailboxFull,
    TooLarge,
    UnsupportedVersion,
    UnknownDevice,
    NotFound,
    StorageFull,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum ServerMsg {
    Challenge {
        version: u16,
        nonce: String,
    },
    AuthOk,
    Bundle {
        account_id: AccountId,
        bundles: Vec<Bundle>,
    },
    Deliver {
        id: u64,
        ciphertext: String,
    },
    Accepted {
        reference: u64,
    },
    KeysLow {
        remaining: usize,
    },
    Replaced,
    Error {
        code: ErrorCode,
        reference: Option<u64>,
    },
    Stream {
        data: String,
    },
    Live {
        ciphertext: String,
    },
    ChunkStored {
        blob: String,
        index: u32,
    },
    Chunk {
        blob: String,
        index: u32,
        data: String,
    },
    ChunkError {
        blob: String,
        index: u32,
        code: ErrorCode,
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
