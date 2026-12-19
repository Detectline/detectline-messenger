//! Files: encrypted in 32 KiB chunks with a fresh key, uploaded to the relay's memory, and
//! announced to the recipient in an end-to-end encrypted message that carries the key.

use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use rand::rngs::OsRng;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub const MAX_FILE: usize = 25 * 1024 * 1024;
pub const CHUNK: usize = 32 * 1024;
const MAX_NAME: usize = 100;

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct FileInfo {
    pub name: String,
    pub size: u64,
    pub blob: [u8; 16],
    pub key: [u8; 32],
    pub chunks: u32,
    pub sha256: [u8; 32],
}

fn nonce(blob: &[u8; 16], index: u32) -> [u8; 24] {
    let mut n = [0u8; 24];
    n[..16].copy_from_slice(blob);
    n[16..20].copy_from_slice(&index.to_be_bytes());
    n
}

fn aad(blob: &[u8; 16], index: u32, total: u32) -> Vec<u8> {
    [
        b"detectline-messenger/file/v1".as_slice(),
        blob,
        &index.to_be_bytes(),
        &total.to_be_bytes(),
    ]
    .concat()
}

/// Encrypts a file. Returns what the recipient needs and the encrypted chunks to upload.
pub fn encrypt(name: &str, data: &[u8]) -> Option<(FileInfo, Vec<Vec<u8>>)> {
    if data.is_empty() || data.len() > MAX_FILE {
        return None;
    }
    let mut key = Zeroizing::new([0u8; 32]);
    let mut blob = [0u8; 16];
    OsRng.fill_bytes(key.as_mut());
    OsRng.fill_bytes(&mut blob);
    let total = data.len().div_ceil(CHUNK) as u32;
    let cipher = XChaCha20Poly1305::new(key.as_ref().into());
    let mut chunks = Vec::with_capacity(total as usize);
    for (i, part) in data.chunks(CHUNK).enumerate() {
        let i = i as u32;
        chunks.push(
            cipher
                .encrypt(
                    XNonce::from_slice(&nonce(&blob, i)),
                    Payload {
                        msg: part,
                        aad: &aad(&blob, i, total),
                    },
                )
                .ok()?,
        );
    }
    let info = FileInfo {
        name: safe_name(name),
        size: data.len() as u64,
        blob,
        key: *key,
        chunks: total,
        sha256: Sha256::digest(data).into(),
    };
    Some((info, chunks))
}

pub fn decrypt_chunk(info: &FileInfo, index: u32, data: &[u8]) -> Option<Vec<u8>> {
    XChaCha20Poly1305::new(&info.key.into())
        .decrypt(
            XNonce::from_slice(&nonce(&info.blob, index)),
            Payload {
                msg: data,
                aad: &aad(&info.blob, index, info.chunks),
            },
        )
        .ok()
}

/// Joins decrypted chunks and checks the size and hash the sender promised.
pub fn assemble(info: &FileInfo, chunks: Vec<Vec<u8>>) -> Option<Vec<u8>> {
    let data = chunks.concat();
    (data.len() as u64 == info.size && Sha256::digest(&data).as_slice() == info.sha256)
        .then_some(data)
}

/// A file name that can't escape the download folder or confuse a terminal.
pub fn safe_name(name: &str) -> String {
    let base = name.rsplit(['/', '\\']).next().unwrap_or_default();
    let clean: String = base
        .chars()
        .filter(|c| !c.is_control() && !matches!(c, ':' | '*' | '?' | '"' | '<' | '>' | '|'))
        .take(MAX_NAME)
        .collect();
    let clean = clean.trim().trim_start_matches('.').to_string();
    if clean.is_empty() {
        "file".into()
    } else {
        clean
    }
}

pub fn size_label(bytes: u64) -> String {
    match bytes {
        b if b >= 1024 * 1024 => format!("{:.1} MB", b as f64 / (1024.0 * 1024.0)),
        b if b >= 1024 => format!("{:.0} KB", b as f64 / 1024.0),
        b => format!("{b} B"),
    }
}

pub fn default_download_dir() -> PathBuf {
    dirs::download_dir()
        .or_else(dirs::home_dir)
        .unwrap_or_else(|| PathBuf::from("."))
        .join("Detectline")
}

/// Writes the file next to any others with the same name, never over them.
pub fn save(dir: &Path, name: &str, data: &[u8]) -> std::io::Result<PathBuf> {
    std::fs::create_dir_all(dir)?;
    let name = safe_name(name);
    let (stem, ext) = match name.rsplit_once('.') {
        Some((s, e)) if !s.is_empty() => (s.to_string(), format!(".{e}")),
        _ => (name.clone(), String::new()),
    };
    for n in 0..1000 {
        let candidate = if n == 0 {
            dir.join(&name)
        } else {
            dir.join(format!("{stem} ({n}){ext}"))
        };
        match std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&candidate)
        {
            Ok(mut f) => {
                std::io::Write::write_all(&mut f, data)?;
                return Ok(candidate);
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => continue,
            Err(e) => return Err(e),
        }
    }
    Err(std::io::Error::other("too many files with that name"))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn round_trip() {
        let data: Vec<u8> = (0..CHUNK * 2 + 100).map(|i| i as u8).collect();
        let (info, chunks) = encrypt("report.pdf", &data).unwrap();
        assert_eq!(info.chunks, 3);
        assert_eq!(chunks.len(), 3);
        let plain: Vec<Vec<u8>> = chunks
            .iter()
            .enumerate()
            .map(|(i, c)| decrypt_chunk(&info, i as u32, c).unwrap())
            .collect();
        assert_eq!(assemble(&info, plain).unwrap(), data);
        assert!(chunks.iter().all(|c| c.len() <= dlm_proto::MAX_CHUNK));
    }

    #[test]
    fn swapped_or_tampered_chunks_fail() {
        let data = vec![7u8; CHUNK * 2];
        let (info, mut chunks) = encrypt("a", &data).unwrap();
        assert!(decrypt_chunk(&info, 1, &chunks[0]).is_none());
        chunks[0][0] ^= 1;
        assert!(decrypt_chunk(&info, 0, &chunks[0]).is_none());
        let mut wrong = info.clone();
        wrong.size += 1;
        assert!(assemble(&wrong, vec![vec![7; CHUNK]; 2]).is_none());
    }

    #[test]
    fn limits_and_names() {
        assert!(encrypt("empty", &[]).is_none());
        assert!(encrypt("big", &vec![0; MAX_FILE + 1]).is_none());
        assert_eq!(safe_name("../../etc/passwd"), "passwd");
        assert_eq!(safe_name("C:\\\\x\\\\evil\u{1b}[2J.txt"), "evil[2J.txt");
        assert_eq!(safe_name(".hidden"), "hidden");
        assert_eq!(safe_name("..."), "file");
        assert_eq!(size_label(2 * 1024 * 1024), "2.0 MB");
        assert_eq!(size_label(1536), "2 KB");
        assert!(dlm_proto::MAX_CHUNKS as u64 * CHUNK as u64 >= MAX_FILE as u64);
    }

    #[test]
    fn saving_never_overwrites() {
        let dir = tempfile::tempdir().unwrap();
        let a = save(dir.path(), "notes.txt", b"one").unwrap();
        let b = save(dir.path(), "notes.txt", b"two").unwrap();
        assert_ne!(a, b);
        assert!(b.ends_with("notes (1).txt"));
        assert_eq!(std::fs::read(a).unwrap(), b"one");
    }
}
