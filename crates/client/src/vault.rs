//! Encrypted on-disk state: Olm account, sessions and contacts. Never messages.

use crate::account::Identity;
use crate::crypto::CryptoState;
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dlm_proto::AccountId;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC: &[u8; 5] = b"DLMV1";
const NONCE_LEN: usize = 24;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("vault file is damaged or belongs to another account")]
    Corrupt,
    #[error("vault I/O failed: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Contact {
    pub id: AccountId,
    pub name: String,
    pub verified: bool,
    #[serde(default)]
    pub identity_key: Option<String>,
    pub curve_key: Option<String>,
    #[serde(default)]
    pub timer: Option<u32>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Settings {
    pub receipts: bool,
    pub typing: bool,
}

impl Default for Settings {
    fn default() -> Self {
        Self {
            receipts: true,
            typing: true,
        }
    }
}

#[derive(Serialize, Deserialize)]
pub struct VaultData {
    pub crypto: CryptoState,
    pub contacts: Vec<Contact>,
    #[serde(default)]
    pub settings: Settings,
}

pub struct Vault {
    path: PathBuf,
}

impl Vault {
    pub fn new(dir: &Path, identity: &Identity) -> Self {
        let digest = Sha256::new()
            .chain_update(b"detectline-messenger/vault-name/v1")
            .chain_update(identity.id.as_bytes())
            .finalize();
        let name: String = digest[..16].iter().map(|b| format!("{b:02x}")).collect();
        Self {
            path: dir.join(format!("{name}.vault")),
        }
    }

    pub fn default_dir() -> Option<PathBuf> {
        dirs::data_local_dir().map(|d| d.join("detectline-messenger"))
    }

    pub fn path(&self) -> &Path {
        &self.path
    }

    pub fn exists(&self) -> bool {
        self.path.exists()
    }

    pub fn load(&self, identity: &Identity) -> Result<Option<VaultData>, VaultError> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(e) => return Err(e.into()),
        };
        if bytes.len() < MAGIC.len() + NONCE_LEN || &bytes[..MAGIC.len()] != MAGIC {
            return Err(VaultError::Corrupt);
        }
        let (nonce, ciphertext) = bytes[MAGIC.len()..].split_at(NONCE_LEN);
        let plain = Zeroizing::new(
            cipher(identity)
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: ciphertext,
                        aad: &aad(&identity.id),
                    },
                )
                .map_err(|_| VaultError::Corrupt)?,
        );
        serde_json::from_slice(&plain)
            .map(Some)
            .map_err(|_| VaultError::Corrupt)
    }

    pub fn save(&self, identity: &Identity, data: &VaultData) -> Result<(), VaultError> {
        let plain = Zeroizing::new(serde_json::to_vec(data).map_err(|_| VaultError::Corrupt)?);
        let mut nonce = [0u8; NONCE_LEN];
        OsRng.fill_bytes(&mut nonce);
        let ciphertext = cipher(identity)
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &aad(&identity.id),
                },
            )
            .map_err(|_| VaultError::Corrupt)?;
        if let Some(dir) = self.path.parent() {
            create_private_dir(dir)?;
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut file = open_private(&tmp)?;
            file.write_all(MAGIC)?;
            file.write_all(&nonce)?;
            file.write_all(&ciphertext)?;
            file.sync_all()?;
        }
        fs::rename(&tmp, &self.path)?;
        Ok(())
    }

    pub fn burn(&self) -> Result<(), VaultError> {
        if let Ok(meta) = fs::metadata(&self.path) {
            let mut noise = vec![0u8; meta.len() as usize];
            OsRng.fill_bytes(&mut noise);
            let mut file = fs::OpenOptions::new().write(true).open(&self.path)?;
            file.write_all(&noise)?;
            file.sync_all()?;
            drop(file);
            fs::remove_file(&self.path)?;
        }
        Ok(())
    }
}

fn cipher(identity: &Identity) -> XChaCha20Poly1305 {
    XChaCha20Poly1305::new(identity.vault_key().into())
}

fn aad(id: &AccountId) -> Vec<u8> {
    [MAGIC.as_slice(), id.as_bytes()].concat()
}

#[cfg(unix)]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    use std::os::unix::fs::DirBuilderExt;
    fs::DirBuilder::new()
        .recursive(true)
        .mode(0o700)
        .create(dir)
}

#[cfg(not(unix))]
fn create_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)
}

#[cfg(unix)]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    use std::os::unix::fs::OpenOptionsExt;
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .mode(0o600)
        .open(path)
}

#[cfg(not(unix))]
fn open_private(path: &Path) -> std::io::Result<fs::File> {
    fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(path)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::account::AccountKey;
    use crate::crypto::Crypto;

    fn data() -> VaultData {
        VaultData {
            crypto: Crypto::new().state(),
            contacts: vec![Contact {
                id: AccountKey::generate().identity().id,
                name: "bob".into(),
                verified: true,
                identity_key: None,
                curve_key: None,
                timer: None,
            }],
            settings: Settings::default(),
        }
    }

    #[test]
    fn round_trip_and_name_hides_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = Vault::new(dir.path(), &identity);
        assert!(vault.load(&identity).unwrap().is_none());
        let saved = data();
        vault.save(&identity, &saved).unwrap();
        let loaded = vault.load(&identity).unwrap().unwrap();
        assert_eq!(loaded.contacts, saved.contacts);
        let name = vault
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(!name.contains(&identity.id.compact()));
        let raw = fs::read(vault.path()).unwrap();
        assert!(!raw.windows(3).any(|w| w == b"bob"));
    }

    #[test]
    fn another_key_cannot_open_it() {
        let dir = tempfile::tempdir().unwrap();
        let owner = AccountKey::generate().identity();
        let vault = Vault::new(dir.path(), &owner);
        vault.save(&owner, &data()).unwrap();
        let other = AccountKey::generate().identity();
        assert!(matches!(vault.load(&other), Err(VaultError::Corrupt)));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = Vault::new(dir.path(), &identity);
        vault.save(&identity, &data()).unwrap();
        let mut raw = fs::read(vault.path()).unwrap();
        let last = raw.len() - 1;
        raw[last] ^= 1;
        fs::write(vault.path(), raw).unwrap();
        assert!(matches!(vault.load(&identity), Err(VaultError::Corrupt)));
    }

    #[test]
    fn burn_removes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = Vault::new(dir.path(), &identity);
        vault.save(&identity, &data()).unwrap();
        vault.burn().unwrap();
        assert!(!vault.exists());
    }
}
