//! Opus at a constant bit rate, so packet sizes don't follow speech.

use opus::{Application, Bitrate, Channels, Decoder, Encoder};

pub const RATE: u32 = 16_000;
pub const FRAME: usize = 320;
pub const FRAME_MS: u32 = 20;
pub const BITRATE: i32 = 12_000;
pub const MAX_CLIP_MS: u32 = 15_000;
const MAX_PACKET: usize = 400;

pub struct VoiceEncoder(Encoder);

impl VoiceEncoder {
    pub fn new() -> anyhow::Result<Self> {
        let mut enc = Encoder::new(RATE, Channels::Mono, Application::Voip)?;
        enc.set_vbr(false)?;
        enc.set_bitrate(Bitrate::Bits(BITRATE))?;
        enc.set_inband_fec(false)?;
        enc.set_dtx(false)?;
        Ok(Self(enc))
    }

    pub fn encode(&mut self, frame: &[f32]) -> anyhow::Result<Vec<u8>> {
        let mut padded = [0f32; FRAME];
        padded[..frame.len().min(FRAME)].copy_from_slice(&frame[..frame.len().min(FRAME)]);
        Ok(self.0.encode_vec_float(&padded, MAX_PACKET)?)
    }
}

pub struct VoiceDecoder(Decoder);

impl VoiceDecoder {
    pub fn new() -> anyhow::Result<Self> {
        Ok(Self(Decoder::new(RATE, Channels::Mono)?))
    }

    /// Decodes one packet; an empty packet asks Opus to conceal a lost one.
    pub fn decode(&mut self, packet: &[u8]) -> anyhow::Result<Vec<f32>> {
        let mut out = vec![0f32; FRAME * 3];
        let n = self.0.decode_float(packet, &mut out, false)?;
        out.truncate(n);
        Ok(out)
    }
}

/// Encodes 16 kHz mono samples into a clip: each frame is a big-endian u16 length and the packet.
pub fn encode_clip(samples: &[f32]) -> anyhow::Result<(Vec<u8>, u32)> {
    let max = (MAX_CLIP_MS / FRAME_MS) as usize * FRAME;
    let samples = &samples[..samples.len().min(max)];
    let mut enc = VoiceEncoder::new()?;
    let mut clip = Vec::new();
    for frame in samples.chunks(FRAME) {
        let packet = enc.encode(frame)?;
        clip.extend_from_slice(&(packet.len() as u16).to_be_bytes());
        clip.extend_from_slice(&packet);
    }
    let millis = samples.len().div_ceil(FRAME) as u32 * FRAME_MS;
    Ok((clip, millis))
}

pub fn decode_clip(clip: &[u8]) -> anyhow::Result<Vec<f32>> {
    let mut dec = VoiceDecoder::new()?;
    let mut out = Vec::new();
    let mut rest = clip;
    while rest.len() >= 2 {
        let len = u16::from_be_bytes([rest[0], rest[1]]) as usize;
        let packet = rest
            .get(2..2 + len)
            .ok_or_else(|| anyhow::anyhow!("truncated voice clip"))?;
        out.extend(dec.decode(packet)?);
        rest = &rest[2 + len..];
        if out.len() > (MAX_CLIP_MS / FRAME_MS) as usize * FRAME * 2 {
            anyhow::bail!("voice clip too long");
        }
    }
    Ok(out)
}

/// Linear resampling; good enough for speech.
pub fn resample(input: &[f32], from: u32, to: u32) -> Vec<f32> {
    if from == to || input.is_empty() {
        return input.to_vec();
    }
    let out_len = (input.len() as u64 * to as u64 / from as u64) as usize;
    let step = from as f64 / to as f64;
    (0..out_len)
        .map(|i| {
            let pos = i as f64 * step;
            let idx = pos as usize;
            let frac = (pos - idx as f64) as f32;
            let a = input[idx.min(input.len() - 1)];
            let b = input[(idx + 1).min(input.len() - 1)];
            a + (b - a) * frac
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(ms: u32) -> Vec<f32> {
        let n = (RATE * ms / 1000) as usize;
        (0..n)
            .map(|i| (i as f32 * 440.0 * std::f32::consts::TAU / RATE as f32).sin() * 0.5)
            .collect()
    }

    #[test]
    fn constant_bitrate_packets_are_all_the_same_size() {
        let mut enc = VoiceEncoder::new().unwrap();
        let loud = enc.encode(&tone(20)).unwrap();
        let silent = enc.encode(&[0f32; FRAME]).unwrap();
        assert_eq!(loud.len(), silent.len());
        assert_eq!(
            loud.len(),
            (BITRATE as usize / 8) * FRAME_MS as usize / 1000
        );
    }

    #[test]
    fn clip_round_trip_and_cap() {
        let (clip, millis) = encode_clip(&tone(1000)).unwrap();
        assert_eq!(millis, 1000);
        let back = decode_clip(&clip).unwrap();
        assert_eq!(back.len(), RATE as usize);
        assert!(back.iter().map(|s| s.abs()).fold(0.0, f32::max) > 0.1);
        let (_, capped) = encode_clip(&tone(20_000)).unwrap();
        assert_eq!(capped, MAX_CLIP_MS);
        assert!(decode_clip(&[0, 50, 1, 2]).is_err());
    }

    #[test]
    fn resampling_keeps_duration() {
        assert_eq!(resample(&tone(100), RATE, 48_000).len(), 4800);
        assert_eq!(resample(&vec![0.0; 4410], 44_100, RATE).len(), 1600);
    }
}
