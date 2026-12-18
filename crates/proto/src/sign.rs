//! The exact bytes that get signed, and how signatures are checked.
//!
//! Every signed message starts with its own context label, so a signature made for one purpose
//! (logging in, publishing keys, binding a session) can never be replayed as another.

use crate::encoding::unb64_array;
use crate::id::AccountId;
use crate::msg::Bundle;
use ed25519_dalek::{Signature, VerifyingKey};

const AUTH_CONTEXT: &[u8] = b"detectline-messenger/auth/v1";
const BUNDLE_CONTEXT: &[u8] = b"detectline-messenger/bundle/v1";
const BINDING_CONTEXT: &[u8] = b"detectline-messenger/session-binding/v1";

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignError {
    #[error("a key or signature is not valid base64 of the right length")]
    Encoding,
    #[error("the identity key doesn't belong to this account ID")]
    WrongAccount,
    #[error("the signature doesn't verify")]
    BadSignature,
}

/// Signed by the client to log in: the relay's random challenge nonce.
pub fn auth_message(nonce: &[u8; 32]) -> Vec<u8> {
    [AUTH_CONTEXT, nonce].concat()
}

/// Signed by the identity key when publishing a bundle: binds the Olm session keys to the account.
pub fn bundle_message(
    account_id: &AccountId,
    curve_key: &[u8; 32],
    signing_key: &[u8; 32],
) -> Vec<u8> {
    [
        BUNDLE_CONTEXT,
        account_id.as_bytes(),
        curve_key,
        signing_key,
    ]
    .concat()
}

/// Signed by the identity key inside every encrypted message: proves to the recipient that the
/// Olm session they decrypted with belongs to the account the sender claims to be.
pub fn binding_message(account_id: &AccountId, curve_key: &[u8; 32]) -> Vec<u8> {
    [BINDING_CONTEXT, account_id.as_bytes(), curve_key].concat()
}

/// Checks that `identity_key` belongs to `account_id` and signed `message`.
pub fn verify_identity(
    account_id: &AccountId,
    identity_key: &str,
    message: &[u8],
    signature: &str,
) -> Result<VerifyingKey, SignError> {
    let key_bytes = unb64_array::<32>(identity_key).ok_or(SignError::Encoding)?;
    if !account_id.matches(&key_bytes) {
        return Err(SignError::WrongAccount);
    }
    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|_| SignError::Encoding)?;
    let sig = Signature::from_bytes(&unb64_array::<64>(signature).ok_or(SignError::Encoding)?);
    key.verify_strict(message, &sig)
        .map_err(|_| SignError::BadSignature)?;
    Ok(key)
}

/// Checks a bundle: the identity key hashes to the ID and signs the session keys.
pub fn verify_bundle(account_id: &AccountId, bundle: &Bundle) -> Result<(), SignError> {
    let curve = unb64_array::<32>(&bundle.curve_key).ok_or(SignError::Encoding)?;
    let signing = unb64_array::<32>(&bundle.signing_key).ok_or(SignError::Encoding)?;
    for otk in bundle
        .one_time_keys
        .iter()
        .chain(bundle.fallback_key.iter())
    {
        unb64_array::<32>(&otk.key).ok_or(SignError::Encoding)?;
    }
    let message = bundle_message(account_id, &curve, &signing);
    verify_identity(
        account_id,
        &bundle.identity_key,
        &message,
        &bundle.signature,
    )
    .map(|_| ())
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::b64;
    use crate::msg::OneTimeKey;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    fn signed_bundle(key: &SigningKey) -> (AccountId, Bundle) {
        let id = AccountId::from_identity_key(key.verifying_key().as_bytes());
        let curve = [3u8; 32];
        let signing = [4u8; 32];
        let sig = key.sign(&bundle_message(&id, &curve, &signing));
        let bundle = Bundle {
            identity_key: b64(key.verifying_key().as_bytes()),
            curve_key: b64(&curve),
            signing_key: b64(&signing),
            signature: b64(&sig.to_bytes()),
            one_time_keys: vec![OneTimeKey {
                id: "AAAA".into(),
                key: b64(&[5u8; 32]),
            }],
            fallback_key: None,
        };
        (id, bundle)
    }

    #[test]
    fn valid_bundle_verifies() {
        let key = SigningKey::generate(&mut OsRng);
        let (id, bundle) = signed_bundle(&key);
        assert!(bundle.verify(&id));
    }

    #[test]
    fn tampered_bundle_fails() {
        let key = SigningKey::generate(&mut OsRng);
        let (id, mut bundle) = signed_bundle(&key);
        bundle.curve_key = b64(&[9u8; 32]);
        assert_eq!(verify_bundle(&id, &bundle), Err(SignError::BadSignature));
    }

    #[test]
    fn bundle_for_another_account_fails() {
        let key = SigningKey::generate(&mut OsRng);
        let (_, bundle) = signed_bundle(&key);
        let other = AccountId::from_identity_key(&[1u8; 32]);
        assert_eq!(verify_bundle(&other, &bundle), Err(SignError::WrongAccount));
    }

    #[test]
    fn contexts_keep_signatures_apart() {
        let key = SigningKey::generate(&mut OsRng);
        let id = AccountId::from_identity_key(key.verifying_key().as_bytes());
        let nonce = [1u8; 32];
        let auth_sig = b64(&key.sign(&auth_message(&nonce)).to_bytes());
        let pub_b64 = b64(key.verifying_key().as_bytes());
        assert!(verify_identity(&id, &pub_b64, &auth_message(&nonce), &auth_sig).is_ok());
        // The same signature doesn't pass as a session binding
        assert_eq!(
            verify_identity(&id, &pub_b64, &binding_message(&id, &nonce), &auth_sig),
            Err(SignError::BadSignature)
        );
    }
}
