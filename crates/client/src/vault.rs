//! Encrypted on-disk state: Olm account, sessions, contacts and settings. Never messages.
//!
//! A vault file has two equal-sized slots. Each is opened by the account key together with a
//! passphrase (empty if none was set). An unused slot is filled with random bytes, which look
//! the same as an encrypted one, so nobody can tell from the file whether a second vault exists.

use crate::account::Identity;
use crate::crypto::CryptoState;
use argon2::{Algorithm, Argon2, Params, Version};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dlm_proto::AccountId;
use hkdf::Hkdf;
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

const MAGIC_V1: &[u8; 5] = b"DLMV1";
const MAGIC: &[u8; 5] = b"DLMV2";
const SALT_LEN: usize = 16;
const NONCE_LEN: usize = 24;
const HEADER_LEN: usize = MAGIC.len() + SALT_LEN + 4;
const SLOT_HEADER: usize = 4 + NONCE_LEN;
const MIN_SLOT: usize = 256 * 1024;
const SLOT_STEP: usize = 64 * 1024;
pub const SLOTS: usize = 2;

#[derive(Debug, thiserror::Error)]
pub enum VaultError {
    #[error("wrong passphrase, or the vault file is damaged")]
    Locked,
    #[error("vault file is damaged")]
    Corrupt,
    #[error("the vault isn't unlocked")]
    NotUnlocked,
    #[error("the decoy passphrase must be different from this vault's passphrase")]
    SamePassphrase,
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
    /// The contact's devices: the Curve25519 keys of their Olm accounts.
    #[serde(default)]
    pub devices: Vec<String>,
    #[serde(default)]
    pub timer: Option<u32>,
    /// Set for a group: everyone in it, you included.
    #[serde(default)]
    pub members: Option<Vec<AccountId>>,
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

struct SlotKey {
    key: Zeroizing<[u8; 32]>,
    mask: [u8; 4],
}

struct Unlocked {
    salt: [u8; SALT_LEN],
    key: SlotKey,
    slot: usize,
}

pub struct Vault {
    path: PathBuf,
    unlocked: Option<Unlocked>,
}

struct File {
    salt: [u8; SALT_LEN],
    slot_len: usize,
    slots: [Vec<u8>; SLOTS],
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
            unlocked: None,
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

    pub fn is_unlocked(&self) -> bool {
        self.unlocked.is_some()
    }

    /// Opens whichever slot this passphrase belongs to. With no vault file yet, prepares a new
    /// one (written on the first save) and returns `None`.
    pub fn unlock(
        &mut self,
        identity: &Identity,
        passphrase: &str,
    ) -> Result<Option<VaultData>, VaultError> {
        let bytes = match fs::read(&self.path) {
            Ok(b) => b,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                let mut salt = [0u8; SALT_LEN];
                OsRng.fill_bytes(&mut salt);
                self.unlocked = Some(Unlocked {
                    key: slot_key(identity, passphrase, &salt),
                    salt,
                    slot: (OsRng.next_u32() % SLOTS as u32) as usize,
                });
                return Ok(None);
            }
            Err(e) => return Err(e.into()),
        };
        if bytes.starts_with(MAGIC_V1) {
            let data = load_v1(&bytes, identity).ok_or(VaultError::Locked)?;
            let mut salt = [0u8; SALT_LEN];
            OsRng.fill_bytes(&mut salt);
            self.unlocked = Some(Unlocked {
                key: slot_key(identity, passphrase, &salt),
                salt,
                slot: 0,
            });
            return Ok(Some(data));
        }
        let file = parse(&bytes).ok_or(VaultError::Corrupt)?;
        let key = slot_key(identity, passphrase, &file.salt);
        for slot in 0..SLOTS {
            if let Some(data) = open_slot(&file.slots[slot], &key, &identity.id, slot) {
                self.unlocked = Some(Unlocked {
                    salt: file.salt,
                    key,
                    slot,
                });
                return Ok(Some(data));
            }
        }
        Err(VaultError::Locked)
    }

    pub fn save(&self, identity: &Identity, data: &VaultData) -> Result<(), VaultError> {
        let unlocked = self.unlocked.as_ref().ok_or(VaultError::NotUnlocked)?;
        self.write_slot(identity, unlocked, unlocked.slot, data)
    }

    /// Re-encrypts this vault's slot under a new passphrase (empty to remove it).
    pub fn set_passphrase(
        &mut self,
        identity: &Identity,
        passphrase: &str,
        data: &VaultData,
    ) -> Result<(), VaultError> {
        let unlocked = self.unlocked.as_mut().ok_or(VaultError::NotUnlocked)?;
        unlocked.key = slot_key(identity, passphrase, &unlocked.salt);
        let unlocked = self.unlocked.as_ref().ok_or(VaultError::NotUnlocked)?;
        self.write_slot(identity, unlocked, unlocked.slot, data)
    }

    /// Writes a separate vault into the other slot, opened by `passphrase`. Replaces any decoy
    /// that was there before.
    pub fn create_decoy(
        &self,
        identity: &Identity,
        passphrase: &str,
        data: &VaultData,
    ) -> Result<(), VaultError> {
        let unlocked = self.unlocked.as_ref().ok_or(VaultError::NotUnlocked)?;
        let key = slot_key(identity, passphrase, &unlocked.salt);
        if *key.key == *unlocked.key.key {
            return Err(VaultError::SamePassphrase);
        }
        let decoy = Unlocked {
            salt: unlocked.salt,
            key,
            slot: 1 - unlocked.slot,
        };
        if !self.exists() {
            self.write_slot(identity, unlocked, unlocked.slot, data)?;
        }
        self.write_slot(identity, &decoy, decoy.slot, data)
    }

    fn write_slot(
        &self,
        identity: &Identity,
        unlocked: &Unlocked,
        slot: usize,
        data: &VaultData,
    ) -> Result<(), VaultError> {
        let existing = match fs::read(&self.path) {
            Ok(b) => parse(&b).filter(|f| f.salt == unlocked.salt),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(e.into()),
        };
        let sealed = seal_slot(data, &unlocked.key, &identity.id, slot)?;
        let slot_len = existing
            .as_ref()
            .map_or(MIN_SLOT, |f| f.slot_len)
            .max(sealed.len().div_ceil(SLOT_STEP) * SLOT_STEP);
        let mut slots: [Vec<u8>; SLOTS] = match existing {
            Some(f) => f.slots,
            None => std::array::from_fn(|_| Vec::new()),
        };
        slots[slot] = sealed;
        for s in slots.iter_mut() {
            let used = s.len();
            s.resize(slot_len, 0);
            OsRng.fill_bytes(&mut s[used..]);
        }

        if let Some(dir) = self.path.parent() {
            create_private_dir(dir)?;
        }
        let tmp = self.path.with_extension("tmp");
        {
            let mut file = open_private(&tmp)?;
            file.write_all(MAGIC)?;
            file.write_all(&unlocked.salt)?;
            file.write_all(&(slot_len as u32).to_be_bytes())?;
            for s in &slots {
                file.write_all(s)?;
            }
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

fn argon2() -> Argon2<'static> {
    let params = Params::new(64 * 1024, 3, 1, Some(32)).expect("valid Argon2 parameters");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
}

fn slot_key(identity: &Identity, passphrase: &str, salt: &[u8; SALT_LEN]) -> SlotKey {
    let mut stretched = Zeroizing::new([0u8; 32]);
    argon2()
        .hash_password_into(passphrase.as_bytes(), salt, stretched.as_mut())
        .expect("32-byte Argon2 output");
    let mut ikm = Zeroizing::new([0u8; 64]);
    ikm[..32].copy_from_slice(identity.vault_key());
    ikm[32..].copy_from_slice(stretched.as_ref());
    let hk = Hkdf::<Sha256>::new(Some(b"detectline-messenger/vault-slot/v2"), ikm.as_ref());
    let mut key = Zeroizing::new([0u8; 32]);
    let mut mask = [0u8; 4];
    hk.expand(b"slot-key", key.as_mut())
        .expect("valid HKDF length");
    hk.expand(b"length-mask", &mut mask)
        .expect("valid HKDF length");
    SlotKey { key, mask }
}

fn aad(id: &AccountId, slot: usize) -> Vec<u8> {
    [MAGIC.as_slice(), id.as_bytes(), &[slot as u8]].concat()
}

fn seal_slot(
    data: &VaultData,
    key: &SlotKey,
    id: &AccountId,
    slot: usize,
) -> Result<Vec<u8>, VaultError> {
    let plain = Zeroizing::new(serde_json::to_vec(data).map_err(|_| VaultError::Corrupt)?);
    let mut nonce = [0u8; NONCE_LEN];
    OsRng.fill_bytes(&mut nonce);
    let ciphertext = XChaCha20Poly1305::new(key.key.as_ref().into())
        .encrypt(
            XNonce::from_slice(&nonce),
            Payload {
                msg: &plain,
                aad: &aad(id, slot),
            },
        )
        .map_err(|_| VaultError::Corrupt)?;
    let len = (ciphertext.len() as u32).to_be_bytes();
    let masked: Vec<u8> = len.iter().zip(key.mask).map(|(a, b)| a ^ b).collect();
    Ok([masked.as_slice(), &nonce, &ciphertext].concat())
}

fn open_slot(region: &[u8], key: &SlotKey, id: &AccountId, slot: usize) -> Option<VaultData> {
    let masked: [u8; 4] = region.get(..4)?.try_into().ok()?;
    let len = u32::from_be_bytes(std::array::from_fn(|i| masked[i] ^ key.mask[i])) as usize;
    let nonce = region.get(4..SLOT_HEADER)?;
    let ciphertext = region.get(SLOT_HEADER..SLOT_HEADER.checked_add(len)?)?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(key.key.as_ref().into())
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &aad(id, slot),
                },
            )
            .ok()?,
    );
    serde_json::from_slice(&plain).ok()
}

fn parse(bytes: &[u8]) -> Option<File> {
    if bytes.len() < HEADER_LEN || !bytes.starts_with(MAGIC) {
        return None;
    }
    let salt: [u8; SALT_LEN] = bytes[MAGIC.len()..MAGIC.len() + SALT_LEN].try_into().ok()?;
    let slot_len = u32::from_be_bytes(bytes[HEADER_LEN - 4..HEADER_LEN].try_into().ok()?) as usize;
    let body = &bytes[HEADER_LEN..];
    if slot_len < SLOT_HEADER || body.len() != slot_len * SLOTS {
        return None;
    }
    let slots = std::array::from_fn(|i| body[i * slot_len..(i + 1) * slot_len].to_vec());
    Some(File {
        salt,
        slot_len,
        slots,
    })
}

fn load_v1(bytes: &[u8], identity: &Identity) -> Option<VaultData> {
    let (nonce, ciphertext) = bytes.get(MAGIC_V1.len()..)?.split_at_checked(NONCE_LEN)?;
    let plain = Zeroizing::new(
        XChaCha20Poly1305::new(identity.vault_key().into())
            .decrypt(
                XNonce::from_slice(nonce),
                Payload {
                    msg: ciphertext,
                    aad: &[MAGIC_V1.as_slice(), identity.id.as_bytes()].concat(),
                },
            )
            .ok()?,
    );
    serde_json::from_slice(&plain).ok()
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

    fn data(name: &str) -> VaultData {
        VaultData {
            crypto: Crypto::new().state(),
            contacts: vec![Contact {
                id: AccountKey::generate().identity().id,
                name: name.into(),
                verified: true,
                identity_key: None,
                devices: vec![],
                timer: None,
                members: None,
            }],
            settings: Settings::default(),
        }
    }

    fn fresh(dir: &Path, identity: &Identity, passphrase: &str) -> Vault {
        let mut vault = Vault::new(dir, identity);
        assert!(vault.unlock(identity, passphrase).unwrap().is_none());
        vault
    }

    #[test]
    fn round_trip_and_name_hides_the_account() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = fresh(dir.path(), &identity, "");
        vault
            .save(&identity, &data("bob-the-unique-contact"))
            .unwrap();
        let mut again = Vault::new(dir.path(), &identity);
        let loaded = again.unlock(&identity, "").unwrap().unwrap();
        assert_eq!(loaded.contacts[0].name, "bob-the-unique-contact");
        let name = vault
            .path()
            .file_name()
            .unwrap()
            .to_string_lossy()
            .to_string();
        assert!(!name.contains(&identity.id.compact()));
        let raw = fs::read(vault.path()).unwrap();
        assert!(!raw.windows(22).any(|w| w == b"bob-the-unique-contact"));
        assert_eq!(raw.len(), HEADER_LEN + SLOTS * MIN_SLOT);
    }

    #[test]
    fn passphrase_is_needed() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = fresh(dir.path(), &identity, "correct horse");
        vault.save(&identity, &data("bob")).unwrap();
        let mut again = Vault::new(dir.path(), &identity);
        assert!(matches!(
            again.unlock(&identity, ""),
            Err(VaultError::Locked)
        ));
        assert!(matches!(
            again.unlock(&identity, "wrong"),
            Err(VaultError::Locked)
        ));
        assert!(again.unlock(&identity, "correct horse").unwrap().is_some());
    }

    #[test]
    fn passphrase_can_be_changed_and_removed() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let mut vault = fresh(dir.path(), &identity, "");
        vault.save(&identity, &data("bob")).unwrap();
        vault
            .set_passphrase(&identity, "new", &data("bob"))
            .unwrap();
        let mut again = Vault::new(dir.path(), &identity);
        assert!(again.unlock(&identity, "").is_err());
        assert!(again.unlock(&identity, "new").unwrap().is_some());
        again.set_passphrase(&identity, "", &data("bob")).unwrap();
        assert!(Vault::new(dir.path(), &identity)
            .unlock(&identity, "")
            .unwrap()
            .is_some());
    }

    #[test]
    fn another_key_cannot_open_it() {
        let dir = tempfile::tempdir().unwrap();
        let owner = AccountKey::generate().identity();
        fresh(dir.path(), &owner, "")
            .save(&owner, &data("bob"))
            .unwrap();
        let other = AccountKey::generate().identity();
        let mut vault = Vault::new(dir.path(), &owner);
        assert!(matches!(vault.unlock(&other, ""), Err(VaultError::Locked)));
    }

    #[test]
    fn tampering_is_detected() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = fresh(dir.path(), &identity, "");
        vault.save(&identity, &data("bob")).unwrap();
        let mut raw = fs::read(vault.path()).unwrap();
        for i in HEADER_LEN..HEADER_LEN + 64 {
            raw[i] ^= 1;
            raw[i + MIN_SLOT] ^= 1;
        }
        fs::write(vault.path(), raw).unwrap();
        let mut again = Vault::new(dir.path(), &identity);
        assert!(again.unlock(&identity, "").is_err());
    }

    #[test]
    fn grows_without_touching_the_other_slot() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = fresh(dir.path(), &identity, "");
        vault.save(&identity, &data("bob")).unwrap();
        let before = parse(&fs::read(vault.path()).unwrap()).unwrap();
        let other = 1 - vault.unlocked.as_ref().unwrap().slot;
        let big = data(&"x".repeat(32)).contacts[0].clone();
        let mut huge = data("bob");
        huge.contacts = vec![big; 6000];
        vault.save(&identity, &huge).unwrap();
        let after = parse(&fs::read(vault.path()).unwrap()).unwrap();
        assert!(after.slot_len > before.slot_len);
        assert_eq!(
            &after.slots[other][..before.slot_len],
            &before.slots[other][..]
        );
        let mut again = Vault::new(dir.path(), &identity);
        assert_eq!(
            again.unlock(&identity, "").unwrap().unwrap().contacts.len(),
            6000
        );
    }

    #[test]
    fn version_1_vaults_still_open() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let mut vault = Vault::new(dir.path(), &identity);
        let plain = serde_json::to_vec(&data("old")).unwrap();
        let nonce = [7u8; NONCE_LEN];
        let ct = XChaCha20Poly1305::new(identity.vault_key().into())
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &[MAGIC_V1.as_slice(), identity.id.as_bytes()].concat(),
                },
            )
            .unwrap();
        fs::write(vault.path(), [MAGIC_V1.as_slice(), &nonce, &ct].concat()).unwrap();
        let loaded = vault.unlock(&identity, "").unwrap().unwrap();
        assert_eq!(loaded.contacts[0].name, "old");
        vault.save(&identity, &loaded).unwrap();
        assert!(fs::read(vault.path()).unwrap().starts_with(MAGIC));
    }

    #[test]
    fn burn_removes_the_file() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let vault = fresh(dir.path(), &identity, "");
        vault.save(&identity, &data("bob")).unwrap();
        vault.burn().unwrap();
        assert!(!vault.exists());
    }

    #[test]
    fn decoy_opens_with_its_own_passphrase() {
        let dir = tempfile::tempdir().unwrap();
        let identity = AccountKey::generate().identity();
        let real = fresh(dir.path(), &identity, "real");
        real.save(&identity, &data("alice")).unwrap();
        let size = fs::metadata(real.path()).unwrap().len();
        assert!(matches!(
            real.create_decoy(&identity, "real", &data("x")),
            Err(VaultError::SamePassphrase)
        ));
        real.create_decoy(&identity, "decoy", &data("grandma"))
            .unwrap();
        real.save(&identity, &data("alice")).unwrap();
        assert_eq!(fs::metadata(real.path()).unwrap().len(), size);

        let open = |pass| {
            Vault::new(dir.path(), &identity)
                .unlock(&identity, pass)
                .map(|d| d.unwrap().contacts[0].name.clone())
        };
        assert_eq!(open("real").unwrap(), "alice");
        assert_eq!(open("decoy").unwrap(), "grandma");
        assert!(open("").is_err());

        let mut decoy = Vault::new(dir.path(), &identity);
        decoy.unlock(&identity, "decoy").unwrap();
        decoy.save(&identity, &data("aunt")).unwrap();
        assert_eq!(open("real").unwrap(), "alice");
        assert_eq!(open("decoy").unwrap(), "aunt");
    }
}
