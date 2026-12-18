//! Live calls: fixed-size encrypted audio packets through the relay, never peer to peer.

use super::audio::{Capture, Playback};
use super::codec::{VoiceDecoder, VoiceEncoder, FRAME};
use super::mask::{Mask, VoiceMask};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use dlm_proto::encoding::{b64, unb64};
use dlm_proto::{AccountId, ClientMsg};
use rand::rngs::OsRng;
use rand::RngCore;
use std::collections::BTreeMap;
use std::sync::atomic::{AtomicBool, AtomicU8, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::JoinHandle;
use std::time::Duration;
use zeroize::Zeroizing;

pub const FRAMES_PER_PACKET: usize = 3;
pub const PACKET_FRAME_BYTES: usize = 30;
const PLAINTEXT_LEN: usize = 4 + FRAMES_PER_PACKET * PACKET_FRAME_BYTES;
const PREFILL: usize = 4;
const MAX_REORDER: usize = 32;

pub struct MediaKey {
    key: Zeroizing<[u8; 32]>,
    call_id: [u8; 16],
}

impl MediaKey {
    pub fn new(key: [u8; 32], call_id: [u8; 16]) -> Self {
        Self {
            key: Zeroizing::new(key),
            call_id,
        }
    }

    pub fn random() -> Self {
        let mut key = [0u8; 32];
        let mut id = [0u8; 16];
        OsRng.fill_bytes(&mut key);
        OsRng.fill_bytes(&mut id);
        Self::new(key, id)
    }

    pub fn key_bytes(&self) -> &[u8; 32] {
        &self.key
    }

    pub fn call_id(&self) -> &[u8; 16] {
        &self.call_id
    }

    /// Seals `frames` (exactly FRAMES_PER_PACKET constant-size Opus packets) with a sequence number.
    pub fn seal(&self, seq: u32, frames: &[Vec<u8>]) -> Option<String> {
        if frames.len() != FRAMES_PER_PACKET || frames.iter().any(|f| f.len() != PACKET_FRAME_BYTES)
        {
            return None;
        }
        let mut plain = Zeroizing::new(Vec::with_capacity(PLAINTEXT_LEN));
        plain.extend_from_slice(&seq.to_be_bytes());
        for f in frames {
            plain.extend_from_slice(f);
        }
        let mut nonce = [0u8; 24];
        OsRng.fill_bytes(&mut nonce);
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let sealed = cipher
            .encrypt(
                XNonce::from_slice(&nonce),
                Payload {
                    msg: &plain,
                    aad: &self.call_id,
                },
            )
            .ok()?;
        Some(b64(&[nonce.as_slice(), &sealed].concat()))
    }

    pub fn open(&self, data: &str) -> Option<(u32, Vec<Vec<u8>>)> {
        let bytes = unb64(data)?;
        if bytes.len() != 24 + PLAINTEXT_LEN + 16 {
            return None;
        }
        let (nonce, sealed) = bytes.split_at(24);
        let cipher = XChaCha20Poly1305::new(self.key.as_ref().into());
        let plain = Zeroizing::new(
            cipher
                .decrypt(
                    XNonce::from_slice(nonce),
                    Payload {
                        msg: sealed,
                        aad: &self.call_id,
                    },
                )
                .ok()?,
        );
        let seq = u32::from_be_bytes(plain[..4].try_into().ok()?);
        let frames = plain[4..]
            .chunks(PACKET_FRAME_BYTES)
            .map(<[u8]>::to_vec)
            .collect();
        Some((seq, frames))
    }
}

/// Reorders packets and fills gaps; yields one packet's frames at a time.
#[derive(Default)]
pub struct Jitter {
    packets: BTreeMap<u32, Vec<Vec<u8>>>,
    next: Option<u32>,
    started: bool,
}

pub enum Slot {
    Frames(Vec<Vec<u8>>),
    Lost,
    Waiting,
}

impl Jitter {
    pub fn push(&mut self, seq: u32, frames: Vec<Vec<u8>>) {
        if self.next.is_some_and(|n| seq < n) {
            return;
        }
        self.packets.insert(seq, frames);
        while self.packets.len() > MAX_REORDER {
            self.packets.pop_first();
        }
    }

    pub fn pop(&mut self) -> Slot {
        if !self.started {
            if self.packets.len() < PREFILL {
                return Slot::Waiting;
            }
            self.started = true;
            self.next = self.packets.keys().next().copied();
        }
        let Some(next) = self.next else {
            return Slot::Waiting;
        };
        if let Some(frames) = self.packets.remove(&next) {
            self.next = Some(next.wrapping_add(1));
            return Slot::Frames(frames);
        }
        if self.packets.is_empty() {
            self.started = false;
            self.next = None;
            return Slot::Waiting;
        }
        self.next = Some(next.wrapping_add(1));
        Slot::Lost
    }
}

/// Microphone → encrypted packets out; packets in → speaker. Stops when dropped.
pub struct CallEngine {
    stop: Arc<AtomicBool>,
    pub muted: Arc<AtomicBool>,
    pub mask: Arc<AtomicU8>,
    incoming: mpsc::Sender<String>,
    threads: Vec<JoinHandle<()>>,
}

impl CallEngine {
    pub fn start(
        peer: AccountId,
        device: String,
        key: MediaKey,
        out: tokio::sync::mpsc::Sender<ClientMsg>,
    ) -> anyhow::Result<Self> {
        let key = Arc::new(key);
        let stop = Arc::new(AtomicBool::new(false));
        let muted = Arc::new(AtomicBool::new(false));
        let mask = Arc::new(AtomicU8::new(VoiceMask::Off.to_u8()));
        let (mic_tx, mic_rx) = mpsc::channel::<Vec<f32>>();
        let capture = Capture::start(mic_tx)?;
        let playback = Playback::start()?;
        let (in_tx, in_rx) = mpsc::channel::<String>();

        let send = {
            let (key, stop, muted, mask_setting) =
                (key.clone(), stop.clone(), muted.clone(), mask.clone());
            std::thread::spawn(move || {
                let _capture = capture;
                let Ok(mut enc) = VoiceEncoder::new() else {
                    return;
                };
                let mut buffer: Vec<f32> = Vec::new();
                let mut frames = Vec::with_capacity(FRAMES_PER_PACKET);
                let mut seq = 0u32;
                let mut masker = Mask::new(VoiceMask::Off);
                while !stop.load(Ordering::Relaxed) {
                    let Ok(chunk) = mic_rx.recv_timeout(Duration::from_millis(100)) else {
                        continue;
                    };
                    buffer.extend(chunk);
                    while buffer.len() >= FRAME {
                        let mut frame: Vec<f32> = buffer.drain(..FRAME).collect();
                        let wanted = VoiceMask::from_u8(mask_setting.load(Ordering::Relaxed));
                        if masker.mask() != wanted {
                            masker = Mask::new(wanted);
                        }
                        masker.process(&mut frame);
                        if muted.load(Ordering::Relaxed) {
                            frame.fill(0.0);
                        }
                        let Ok(packet) = enc.encode(&frame) else {
                            continue;
                        };
                        frames.push(packet);
                        if frames.len() == FRAMES_PER_PACKET {
                            if let Some(data) = key.seal(seq, &frames) {
                                let _ = out.try_send(ClientMsg::Stream {
                                    to: peer,
                                    device: device.clone(),
                                    data,
                                });
                            }
                            seq = seq.wrapping_add(1);
                            frames.clear();
                        }
                    }
                }
            })
        };

        let recv = {
            let (key, stop) = (key, stop.clone());
            std::thread::spawn(move || {
                let Ok(mut dec) = VoiceDecoder::new() else {
                    return;
                };
                let mut jitter = Jitter::default();
                while !stop.load(Ordering::Relaxed) {
                    while let Ok(data) = in_rx.try_recv() {
                        if let Some((seq, frames)) = key.open(&data) {
                            jitter.push(seq, frames);
                        }
                    }
                    while playback.queued() < FRAME * FRAMES_PER_PACKET * 2 {
                        match jitter.pop() {
                            Slot::Frames(frames) => {
                                for f in frames {
                                    if let Ok(pcm) = dec.decode(&f) {
                                        playback.push(&pcm);
                                    }
                                }
                            }
                            Slot::Lost => {
                                for _ in 0..FRAMES_PER_PACKET {
                                    if let Ok(pcm) = dec.decode(&[]) {
                                        playback.push(&pcm);
                                    }
                                }
                            }
                            Slot::Waiting => break,
                        }
                    }
                    std::thread::sleep(Duration::from_millis(10));
                }
            })
        };

        Ok(Self {
            stop,
            muted,
            mask,
            incoming: in_tx,
            threads: vec![send, recv],
        })
    }

    pub fn receive(&self, data: String) {
        let _ = self.incoming.send(data);
    }
}

impl Drop for CallEngine {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        for t in self.threads.drain(..) {
            let _ = t.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn frames(tag: u8) -> Vec<Vec<u8>> {
        (0..FRAMES_PER_PACKET)
            .map(|i| vec![tag + i as u8; PACKET_FRAME_BYTES])
            .collect()
    }

    #[test]
    fn packets_are_fixed_size_and_authenticated() {
        let key = MediaKey::random();
        let a = key.seal(1, &frames(1)).unwrap();
        let b = key.seal(2, &frames(200)).unwrap();
        assert_eq!(a.len(), b.len());
        assert_eq!(key.open(&a).unwrap(), (1, frames(1)));
        let other = MediaKey::new(*key.key_bytes(), [9u8; 16]);
        assert!(other.open(&a).is_none());
        assert!(MediaKey::random().open(&a).is_none());
        assert!(key.seal(1, &frames(1)[..2]).is_none());
    }

    #[test]
    fn jitter_reorders_and_marks_losses() {
        let mut j = Jitter::default();
        for seq in [3u32, 1, 2] {
            j.push(seq, frames(seq as u8));
        }
        assert!(matches!(j.pop(), Slot::Waiting));
        j.push(5, frames(5));
        let order: Vec<Option<u8>> = (0..5)
            .map(|_| match j.pop() {
                Slot::Frames(f) => Some(f[0][0]),
                Slot::Lost => None,
                Slot::Waiting => Some(0),
            })
            .collect();
        assert_eq!(order, vec![Some(1), Some(2), Some(3), None, Some(5)]);
        j.push(2, frames(2));
        assert!(matches!(j.pop(), Slot::Waiting));
    }
}
