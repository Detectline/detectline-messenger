//! Account key and the identity derived from it.

use dlm_proto::encoding::{b64, crockford, group4, strip_separators};
use dlm_proto::AccountId;
use ed25519_dalek::{Signer, SigningKey};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::{Digest, Sha256};
use zeroize::{Zeroize, Zeroizing};

const KEY_LEN: usize = 32;
const CHECK_LEN: usize = 3;
const HKDF_SALT: &[u8] = b"detectline-messenger/account-key/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum KeyError {
    #[error("an account key has 56 characters")]
    Length,
    #[error("an account key only uses 0-9 and A-Z (without I, L, O, U)")]
    Characters,
    #[error("this account key has a typo: the checksum doesn't match")]
    Checksum,
}

pub struct AccountKey(Zeroizing<[u8; KEY_LEN]>);

impl AccountKey {
    pub fn generate() -> Self {
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        OsRng.fill_bytes(key.as_mut());
        Self(key)
    }

    pub fn parse(text: &str) -> Result<Self, KeyError> {
        let compact = Zeroizing::new(strip_separators(text));
        if compact.len() != 56 {
            return Err(KeyError::Length);
        }
        let mut bytes = Zeroizing::new(
            crockford()
                .decode(compact.as_bytes())
                .map_err(|_| KeyError::Characters)?,
        );
        if bytes.len() != KEY_LEN + CHECK_LEN {
            return Err(KeyError::Length);
        }
        let mut key = Zeroizing::new([0u8; KEY_LEN]);
        key.copy_from_slice(&bytes[..KEY_LEN]);
        let ok = checksum(&key) == bytes[KEY_LEN..];
        bytes.zeroize();
        if !ok {
            return Err(KeyError::Checksum);
        }
        Ok(Self(key))
    }

    pub fn display(&self) -> Zeroizing<String> {
        let mut bytes = Zeroizing::new(Vec::with_capacity(KEY_LEN + CHECK_LEN));
        bytes.extend_from_slice(self.0.as_ref());
        bytes.extend_from_slice(&checksum(&self.0));
        let compact = Zeroizing::new(crockford().encode(&bytes));
        Zeroizing::new(group4(&compact))
    }

    pub fn identity(&self) -> Identity {
        let hk = Hkdf::<Sha256>::new(Some(HKDF_SALT), self.0.as_ref());
        let mut signing_seed = Zeroizing::new([0u8; 32]);
        let mut vault_key = Zeroizing::new([0u8; 32]);
        let mut seal_secret = Zeroizing::new([0u8; 32]);
        hk.expand(b"identity-signing-key", signing_seed.as_mut())
            .expect("32 bytes is a valid HKDF length");
        hk.expand(b"vault-key", vault_key.as_mut())
            .expect("32 bytes is a valid HKDF length");
        hk.expand(b"seal-key", seal_secret.as_mut())
            .expect("32 bytes is a valid HKDF length");
        let signing = SigningKey::from_bytes(&signing_seed);
        let id = AccountId::from_identity_key(signing.verifying_key().as_bytes());
        Identity {
            signing,
            id,
            vault_key,
            seal_secret,
        }
    }
}

fn checksum(key: &[u8; KEY_LEN]) -> [u8; CHECK_LEN] {
    let digest = Sha256::new()
        .chain_update(b"detectline-messenger/key-check/v1")
        .chain_update(key)
        .finalize();
    [digest[0], digest[1], digest[2]]
}

pub struct Identity {
    signing: SigningKey,
    pub id: AccountId,
    vault_key: Zeroizing<[u8; 32]>,
    seal_secret: Zeroizing<[u8; 32]>,
}

impl Identity {
    /// The X25519 secret that opens sealed envelopes addressed to this account.
    pub fn seal_secret(&self) -> &[u8; 32] {
        &self.seal_secret
    }

    pub fn seal_key_bytes(&self) -> [u8; 32] {
        crate::seal::public_key(&self.seal_secret)
    }
    pub fn identity_key(&self) -> String {
        b64(self.signing.verifying_key().as_bytes())
    }

    pub fn identity_key_bytes(&self) -> [u8; 32] {
        self.signing.verifying_key().to_bytes()
    }

    pub fn sign(&self, message: &[u8]) -> String {
        b64(&self.signing.sign(message).to_bytes())
    }

    pub fn vault_key(&self) -> &[u8; 32] {
        &self.vault_key
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use dlm_proto::sign::{auth_message, verify_identity};

    #[test]
    fn display_and_parse_round_trip() {
        let key = AccountKey::generate();
        let shown = key.display();
        assert_eq!(shown.len(), 56 + 13);
        let parsed = AccountKey::parse(&shown.to_lowercase().replace('-', " ")).unwrap();
        assert_eq!(parsed.identity().id, key.identity().id);
    }

    #[test]
    fn typos_are_caught() {
        let shown = AccountKey::generate().display();
        let mut chars: Vec<char> = shown.chars().collect();
        chars[0] = if chars[0] == 'A' { 'B' } else { 'A' };
        let typo: String = chars.into_iter().collect();
        assert_eq!(AccountKey::parse(&typo).err(), Some(KeyError::Checksum));
        assert_eq!(AccountKey::parse("ABCD").err(), Some(KeyError::Length));
        assert_eq!(
            AccountKey::parse(&"U".repeat(56)).err(),
            Some(KeyError::Characters)
        );
    }

    #[test]
    fn identity_is_deterministic_and_signs_for_its_id() {
        let key = AccountKey::generate();
        let a = key.identity();
        let b = AccountKey::parse(&key.display()).unwrap().identity();
        assert_eq!(a.id, b.id);
        assert_eq!(a.vault_key(), b.vault_key());
        assert_ne!(a.vault_key(), &a.identity_key_bytes());
        let nonce = [5u8; 32];
        let sig = a.sign(&auth_message(&nonce, &nonce));
        assert!(verify_identity(
            &a.id,
            &a.identity_key(),
            &auth_message(&nonce, &nonce),
            &sig
        )
        .is_ok());
    }

    #[test]
    fn different_keys_give_different_accounts() {
        assert_ne!(
            AccountKey::generate().identity().id,
            AccountKey::generate().identity().id
        );
    }
}
