//! Encrypted file chunks, kept in memory until they expire.
//!
//! Clients encrypt files before uploading, so the relay only holds opaque chunks under random
//! IDs. Nothing records who uploaded or downloaded them.

use dlm_proto::{ErrorCode, MAX_CHUNK, MAX_CHUNKS};
use std::collections::HashMap;
use std::sync::Mutex;
use std::time::{Duration, Instant};

struct Blob {
    chunks: Vec<Option<Vec<u8>>>,
    expires: Instant,
}

#[derive(Default)]
struct Inner {
    blobs: HashMap<[u8; 16], Blob>,
    bytes: usize,
}

pub struct Blobs {
    inner: Mutex<Inner>,
    ttl: Duration,
    max_bytes: usize,
}

impl Blobs {
    pub fn new(ttl: Duration, max_bytes: usize) -> Self {
        Self {
            inner: Mutex::new(Inner::default()),
            ttl,
            max_bytes,
        }
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, Inner> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Stores one chunk. The first write of each chunk wins, so nobody can replace a chunk
    /// they didn't upload.
    pub fn put(
        &self,
        id: [u8; 16],
        index: u32,
        total: u32,
        data: Vec<u8>,
    ) -> Result<(), ErrorCode> {
        if total == 0 || total as usize > MAX_CHUNKS || index >= total {
            return Err(ErrorCode::BadRequest);
        }
        if data.is_empty() || data.len() > MAX_CHUNK {
            return Err(ErrorCode::TooLarge);
        }
        let mut inner = self.lock();
        if inner.bytes + data.len() > self.max_bytes {
            return Err(ErrorCode::StorageFull);
        }
        let expires = Instant::now() + self.ttl;
        let blob = inner.blobs.entry(id).or_insert_with(|| Blob {
            chunks: vec![None; total as usize],
            expires,
        });
        if blob.chunks.len() != total as usize {
            return Err(ErrorCode::BadRequest);
        }
        let slot = &mut blob.chunks[index as usize];
        if slot.is_some() {
            return Ok(());
        }
        let len = data.len();
        *slot = Some(data);
        inner.bytes += len;
        Ok(())
    }

    pub fn get(&self, id: &[u8; 16], index: u32) -> Option<Vec<u8>> {
        let inner = self.lock();
        let blob = inner.blobs.get(id)?;
        if blob.expires <= Instant::now() {
            return None;
        }
        blob.chunks.get(index as usize)?.clone()
    }

    pub fn sweep(&self) {
        let now = Instant::now();
        let mut inner = self.lock();
        let mut freed = 0;
        inner.blobs.retain(|_, b| {
            let keep = b.expires > now;
            if !keep {
                freed += b.chunks.iter().flatten().map(Vec::len).sum::<usize>();
            }
            keep
        });
        inner.bytes -= freed;
    }

    pub fn bytes(&self) -> usize {
        self.lock().bytes
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chunks_round_trip_and_the_first_write_wins() {
        let blobs = Blobs::new(Duration::from_secs(60), 1 << 20);
        blobs.put([1; 16], 0, 2, vec![1, 2, 3]).unwrap();
        blobs.put([1; 16], 0, 2, vec![9, 9, 9]).unwrap();
        assert_eq!(blobs.get(&[1; 16], 0), Some(vec![1, 2, 3]));
        assert_eq!(blobs.get(&[1; 16], 1), None);
        assert_eq!(blobs.get(&[2; 16], 0), None);
        assert_eq!(
            blobs.put([1; 16], 1, 3, vec![1]),
            Err(ErrorCode::BadRequest)
        );
        assert_eq!(
            blobs.put([1; 16], 2, 2, vec![1]),
            Err(ErrorCode::BadRequest)
        );
        assert_eq!(
            blobs.put([3; 16], 0, 1, vec![0; MAX_CHUNK + 1]),
            Err(ErrorCode::TooLarge)
        );
    }

    #[test]
    fn memory_is_capped_and_freed_on_expiry() {
        let blobs = Blobs::new(Duration::ZERO, 10);
        blobs.put([1; 16], 0, 1, vec![0; 8]).unwrap();
        assert_eq!(
            blobs.put([2; 16], 0, 1, vec![0; 8]),
            Err(ErrorCode::StorageFull)
        );
        assert_eq!(blobs.get(&[1; 16], 0), None);
        blobs.sweep();
        assert_eq!(blobs.bytes(), 0);
        blobs.put([2; 16], 0, 1, vec![0; 8]).unwrap();
    }
}
