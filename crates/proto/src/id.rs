//! Account IDs: the short code people share to find each other.
//!
//! An account ID is the first 80 bits of SHA-256 over the account's Ed25519 identity public key,
//! written as 16 Crockford base32 characters in groups of four (`K7QD-M2XA-9FZB-W4RT`). Because it
//! is derived from the key, adding someone by their exact ID pins their identity key: nobody can
//! present a different key for the same ID without a second preimage on SHA-256.

use crate::encoding::{crockford, group4, strip_separators};
use serde::{Deserialize, Deserializer, Serialize, Serializer};
use sha2::{Digest, Sha256};
use std::fmt;
use std::str::FromStr;

pub const ACCOUNT_ID_LEN: usize = 10;

/// Domain separation for the ID hash, so the same key hashed elsewhere never collides with an ID.
const ID_CONTEXT: &[u8] = b"detectline-messenger/account-id/v1";

#[derive(Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct AccountId([u8; ACCOUNT_ID_LEN]);

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum IdError {
    #[error("an account ID has 16 characters")]
    Length,
    #[error("an account ID only uses the characters 0-9 and A-Z (without I, L, O, U)")]
    Characters,
}

impl AccountId {
    /// The account ID that belongs to an Ed25519 identity public key.
    pub fn from_identity_key(identity_key: &[u8; 32]) -> Self {
        let digest = Sha256::new()
            .chain_update(ID_CONTEXT)
            .chain_update(identity_key)
            .finalize();
        let mut id = [0u8; ACCOUNT_ID_LEN];
        id.copy_from_slice(&digest[..ACCOUNT_ID_LEN]);
        Self(id)
    }

    /// Does this ID belong to the given identity key?
    pub fn matches(&self, identity_key: &[u8; 32]) -> bool {
        *self == Self::from_identity_key(identity_key)
    }

    pub fn as_bytes(&self) -> &[u8; ACCOUNT_ID_LEN] {
        &self.0
    }

    /// The ID without dashes.
    pub fn compact(&self) -> String {
        crockford().encode(&self.0)
    }
}

impl fmt::Display for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&group4(&self.compact()))
    }
}

impl fmt::Debug for AccountId {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "AccountId({self})")
    }
}

impl FromStr for AccountId {
    type Err = IdError;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        let compact = strip_separators(s);
        if compact.len() != 16 {
            return Err(IdError::Length);
        }
        let bytes = crockford()
            .decode(compact.as_bytes())
            .map_err(|_| IdError::Characters)?;
        let id: [u8; ACCOUNT_ID_LEN] = bytes.try_into().map_err(|_| IdError::Length)?;
        Ok(Self(id))
    }
}

impl Serialize for AccountId {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&self.compact())
    }
}

impl<'de> Deserialize<'de> for AccountId {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        let s = String::deserialize(d)?;
        s.parse().map_err(serde::de::Error::custom)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn derived_from_key_and_round_trips() {
        let key = [7u8; 32];
        let id = AccountId::from_identity_key(&key);
        assert!(id.matches(&key));
        assert!(!id.matches(&[8u8; 32]));
        let shown = id.to_string();
        assert_eq!(shown.len(), 19);
        assert_eq!(shown.matches('-').count(), 3);
        assert_eq!(shown.parse::<AccountId>().unwrap(), id);
        assert_eq!(
            shown
                .to_lowercase()
                .replace('-', " ")
                .parse::<AccountId>()
                .unwrap(),
            id
        );
    }

    #[test]
    fn rejects_bad_input() {
        assert_eq!("ABCD".parse::<AccountId>(), Err(IdError::Length));
        assert_eq!(
            "ABCD-EFGH-JKMN-PQR!".parse::<AccountId>(),
            Err(IdError::Characters)
        );
    }

    #[test]
    fn serde_uses_compact_text() {
        let id = AccountId::from_identity_key(&[1u8; 32]);
        let json = serde_json::to_string(&id).unwrap();
        assert_eq!(json, format!("\"{}\"", id.compact()));
        assert_eq!(serde_json::from_str::<AccountId>(&json).unwrap(), id);
    }
}
