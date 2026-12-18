//! Voice masking: pitch shifting (and an optional ring modulator) applied before encoding.

use super::codec::RATE;
use std::f32::consts::{PI, TAU};

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum VoiceMask {
    #[default]
    Off,
    Deep,
    High,
    Robot,
}

impl VoiceMask {
    pub const ALL: [VoiceMask; 4] = [
        VoiceMask::Off,
        VoiceMask::Deep,
        VoiceMask::High,
        VoiceMask::Robot,
    ];

    pub fn name(self) -> &'static str {
        match self {
            VoiceMask::Off => "off",
            VoiceMask::Deep => "deep",
            VoiceMask::High => "high",
            VoiceMask::Robot => "robot",
        }
    }

    pub fn parse(name: &str) -> Option<Self> {
        Self::ALL
            .into_iter()
            .find(|m| m.name().eq_ignore_ascii_case(name))
    }

    pub fn to_u8(self) -> u8 {
        self as u8
    }

    pub fn from_u8(v: u8) -> Self {
        Self::ALL.get(v as usize).copied().unwrap_or_default()
    }

    fn semitones(self) -> f32 {
        match self {
            VoiceMask::Off => 0.0,
            VoiceMask::Deep => -5.0,
            VoiceMask::High => 5.0,
            VoiceMask::Robot => -3.0,
        }
    }
}

const BUFFER: usize = 4096;
const WINDOW: f32 = 1024.0;
const RING_HZ: f32 = 60.0;

/// Streaming pitch shifter: two crossfaded read heads sweeping a delay line.
pub struct Mask {
    mask: VoiceMask,
    buf: Vec<f32>,
    write: usize,
    phase: f32,
    step: f32,
    ring: f32,
}

impl Mask {
    pub fn new(mask: VoiceMask) -> Self {
        let ratio = 2f32.powf(mask.semitones() / 12.0);
        Self {
            mask,
            buf: vec![0.0; BUFFER],
            write: 0,
            phase: 0.0,
            step: 1.0 - ratio,
            ring: 0.0,
        }
    }

    pub fn mask(&self) -> VoiceMask {
        self.mask
    }

    fn tap(&self, delay: f32) -> f32 {
        let pos = self.write as f32 - delay;
        let pos = pos.rem_euclid(BUFFER as f32);
        let i = pos as usize;
        let frac = pos - i as f32;
        let a = self.buf[i % BUFFER];
        let b = self.buf[(i + 1) % BUFFER];
        a + (b - a) * frac
    }

    pub fn process(&mut self, samples: &mut [f32]) {
        if self.mask == VoiceMask::Off {
            return;
        }
        for s in samples.iter_mut() {
            self.buf[self.write] = *s;
            let d1 = self.phase;
            let d2 = (self.phase + WINDOW / 2.0) % WINDOW;
            let w1 = (PI * d1 / WINDOW).sin().powi(2);
            let w2 = (PI * d2 / WINDOW).sin().powi(2);
            let mut out = self.tap(d1) * w1 + self.tap(d2) * w2;
            if self.mask == VoiceMask::Robot {
                out *= (self.ring * TAU).sin() * 1.4;
                self.ring = (self.ring + RING_HZ / RATE as f32) % 1.0;
            }
            *s = out.clamp(-1.0, 1.0);
            self.phase = (self.phase + self.step).rem_euclid(WINDOW);
            self.write = (self.write + 1) % BUFFER;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn tone(hz: f32, secs: f32) -> Vec<f32> {
        let n = (RATE as f32 * secs) as usize;
        (0..n)
            .map(|i| (i as f32 * hz * TAU / RATE as f32).sin() * 0.5)
            .collect()
    }

    fn frequency(samples: &[f32]) -> f32 {
        let s = &samples[RATE as usize / 4..];
        let crossings = s.windows(2).filter(|w| w[0] <= 0.0 && w[1] > 0.0).count();
        crossings as f32 / (s.len() as f32 / RATE as f32)
    }

    #[test]
    fn off_leaves_audio_untouched() {
        let original = tone(200.0, 0.5);
        let mut audio = original.clone();
        Mask::new(VoiceMask::Off).process(&mut audio);
        assert_eq!(audio, original);
    }

    #[test]
    fn deep_and_high_shift_pitch_and_keep_length() {
        for (mask, expected) in [
            (VoiceMask::Deep, 200.0 * 2f32.powf(-5.0 / 12.0)),
            (VoiceMask::High, 200.0 * 2f32.powf(5.0 / 12.0)),
        ] {
            let mut audio = tone(200.0, 2.0);
            let len = audio.len();
            Mask::new(mask).process(&mut audio);
            assert_eq!(audio.len(), len);
            let got = frequency(&audio);
            assert!(
                (got - expected).abs() < expected * 0.08,
                "{mask:?}: {got} Hz, expected about {expected}"
            );
        }
    }

    #[test]
    fn robot_changes_the_signal_and_stays_in_range() {
        let original = tone(200.0, 1.0);
        let mut audio = original.clone();
        Mask::new(VoiceMask::Robot).process(&mut audio);
        assert_ne!(audio, original);
        assert!(audio.iter().all(|s| s.abs() <= 1.0));
    }

    #[test]
    fn names_round_trip() {
        for m in VoiceMask::ALL {
            assert_eq!(VoiceMask::parse(m.name()), Some(m));
            assert_eq!(VoiceMask::from_u8(m.to_u8()), m);
        }
        assert_eq!(VoiceMask::parse("nope"), None);
    }
}
