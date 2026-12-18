//! Sealed envelopes: an outer layer that hides who sent a message from the relay.
//!
//! Each envelope uses a fresh X25519 key pair. The shared secret with the recipient's account
//! seal key goes through HKDF-SHA256 into an XChaCha20-Poly1305 key. Only the recipient can open
//! it, and nothing in it points back to the sender.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dlm_proto::encoding::{b64, unb64};
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use sha2::Sha256;
use x25519_dalek::{PublicKey, StaticSecret};
use zeroize::Zeroizing;

const PREFIX: &str = "s:";
const SALT: &[u8] = b"detectline-messenger/seal/v1";
const NONCE_LEN: usize = 24;

pub fn public_key(secret: &[u8; 32]) -> [u8; 32] {
    PublicKey::from(&StaticSecret::from(*secret)).to_bytes()
}

fn key(shared: &[u8; 32], ephemeral: &[u8; 32], recipient: &[u8; 32]) -> Zeroizing<[u8; 32]> {
    let hk = Hkdf::<Sha256>::new(Some(SALT), shared);
    let mut key = Zeroizing::new([0u8; 32]);
    hk.expand(&[ephemeral.as_slice(), recipient].concat(), key.as_mut())
        .expect("valid HKDF length");
    key
}

pub fn seal(recipient: &[u8; 32], plain: &[u8]) -> Option<String> {
    let mut eph_bytes = Zeroizing::new([0u8; 32]);
    OsRng.fill_bytes(eph_bytes.as_mut());
    let eph = StaticSecret::from(*eph_bytes);
    let eph_pub = PublicKey::from(&eph).to_bytes();
    let shared = eph.diffie_hellman(&PublicKey::from(*recipient));
    if !shared.was_contributory() {
        return None;
    }
    let key = key(shared.as_bytes(), &eph_pub, recipient);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ct = XChaCha20Poly1305::new(key.as_ref().into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: plain,
                aad: recipient,
            },
        )
        .ok()?;
    Some(format!(
        "{PREFIX}{}",
        b64(&[eph_pub.as_slice(), &nonce, &ct].concat())
    ))
}

pub fn open(secret: &[u8; 32], sealed: &str) -> Option<Zeroizing<Vec<u8>>> {
    let bytes = unb64(sealed.strip_prefix(PREFIX)?)?;
    let (eph_pub, rest) = bytes.split_at_checked(32)?;
    let (nonce, ct) = rest.split_at_checked(NONCE_LEN)?;
    let eph_pub: [u8; 32] = eph_pub.try_into().ok()?;
    let me = StaticSecret::from(*secret);
    let recipient = PublicKey::from(&me).to_bytes();
    let shared = me.diffie_hellman(&PublicKey::from(eph_pub));
    if !shared.was_contributory() {
        return None;
    }
    let key = key(shared.as_bytes(), &eph_pub, &recipient);
    XChaCha20Poly1305::new(key.as_ref().into())
        .decrypt(
            XNonce::from_slice(nonce),
            Payload {
                msg: ct,
                aad: &recipient,
            },
        )
        .ok()
        .map(Zeroizing::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_the_recipient_opens_it() {
        let alice = [1u8; 32];
        let mallory = [2u8; 32];
        let sealed = seal(&public_key(&alice), b"hello").unwrap();
        assert_eq!(open(&alice, &sealed).unwrap().as_slice(), b"hello");
        assert!(open(&mallory, &sealed).is_none());
        let again = seal(&public_key(&alice), b"hello").unwrap();
        assert_ne!(sealed, again);
    }

    #[test]
    fn tampering_and_garbage_are_rejected() {
        let alice = [1u8; 32];
        let sealed = seal(&public_key(&alice), b"hello").unwrap();
        let mut bytes = unb64(&sealed[2..]).unwrap();
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        assert!(open(&alice, &format!("s:{}", b64(&bytes))).is_none());
        assert!(open(&alice, "s:AAAA").is_none());
        assert!(open(&alice, "1:AAAA").is_none());
        assert!(seal(&[0u8; 32], b"low order").is_none());
    }
}
