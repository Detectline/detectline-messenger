//! Microphone and speaker through cpal, always at 16 kHz mono on our side.

use super::codec::{resample, RATE};
use cpal::traits::{DeviceTrait, HostTrait, StreamTrait};
use cpal::{FromSample, Sample, SampleFormat, SizedSample, StreamConfig};
use std::collections::VecDeque;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc, Mutex};
use std::thread::JoinHandle;
use std::time::Duration;

/// Live microphone input: sends 16 kHz mono chunks until stopped.
pub struct Capture {
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Capture {
    pub fn start(tx: mpsc::Sender<Vec<f32>>) -> anyhow::Result<Self> {
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();
        let flag = stop.clone();
        let thread = std::thread::spawn(move || {
            let stream = match open_input(tx) {
                Ok(s) => s,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            while !flag.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(stream);
        });
        ready_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("audio thread stopped"))??;
        Ok(Self {
            stop,
            thread: Some(thread),
        })
    }
}

impl Drop for Capture {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn open_input(tx: mpsc::Sender<Vec<f32>>) -> anyhow::Result<cpal::Stream> {
    let device = cpal::default_host()
        .default_input_device()
        .ok_or_else(|| anyhow::anyhow!("no microphone found"))?;
    let supported = device.default_input_config()?;
    let format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let stream = match format {
        SampleFormat::F32 => input_stream::<f32>(&device, config, tx)?,
        SampleFormat::I16 => input_stream::<i16>(&device, config, tx)?,
        SampleFormat::U16 => input_stream::<u16>(&device, config, tx)?,
        SampleFormat::I32 => input_stream::<i32>(&device, config, tx)?,
        other => anyhow::bail!("unsupported microphone format {other:?}"),
    };
    stream.play()?;
    Ok(stream)
}

fn input_stream<T>(
    device: &cpal::Device,
    config: StreamConfig,
    tx: mpsc::Sender<Vec<f32>>,
) -> anyhow::Result<cpal::Stream>
where
    T: SizedSample + Sample,
    f32: FromSample<T>,
{
    let channels = config.channels.max(1) as usize;
    let rate = config.sample_rate;
    let stream = device.build_input_stream::<T, _, _>(
        config,
        move |data: &[T], _| {
            let mono: Vec<f32> = data
                .chunks(channels)
                .map(|c| c.iter().map(|s| f32::from_sample(*s)).sum::<f32>() / channels as f32)
                .collect();
            let _ = tx.send(resample(&mono, rate, RATE));
        },
        |_| {},
        None,
    )?;
    Ok(stream)
}

/// Speaker output fed from a queue of 16 kHz mono samples.
pub struct Playback {
    queue: Arc<Mutex<VecDeque<f32>>>,
    stop: Arc<AtomicBool>,
    thread: Option<JoinHandle<()>>,
}

impl Playback {
    pub fn start() -> anyhow::Result<Self> {
        let queue = Arc::new(Mutex::new(VecDeque::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = mpsc::channel();
        let (q, flag) = (queue.clone(), stop.clone());
        let thread = std::thread::spawn(move || {
            let stream = match open_output(q) {
                Ok(s) => s,
                Err(e) => {
                    let _ = ready_tx.send(Err(e));
                    return;
                }
            };
            let _ = ready_tx.send(Ok(()));
            while !flag.load(Ordering::Relaxed) {
                std::thread::sleep(Duration::from_millis(20));
            }
            drop(stream);
        });
        ready_rx
            .recv()
            .map_err(|_| anyhow::anyhow!("audio thread stopped"))??;
        Ok(Self {
            queue,
            stop,
            thread: Some(thread),
        })
    }

    pub fn push(&self, samples: &[f32]) {
        if let Ok(mut q) = self.queue.lock() {
            q.extend(samples);
        }
    }

    pub fn queued(&self) -> usize {
        self.queue.lock().map(|q| q.len()).unwrap_or(0)
    }
}

impl Drop for Playback {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(t) = self.thread.take() {
            let _ = t.join();
        }
    }
}

fn open_output(queue: Arc<Mutex<VecDeque<f32>>>) -> anyhow::Result<cpal::Stream> {
    let device = cpal::default_host()
        .default_output_device()
        .ok_or_else(|| anyhow::anyhow!("no speaker found"))?;
    let supported = device.default_output_config()?;
    let format = supported.sample_format();
    let config: StreamConfig = supported.config();
    let stream = match format {
        SampleFormat::F32 => output_stream::<f32>(&device, config, queue)?,
        SampleFormat::I16 => output_stream::<i16>(&device, config, queue)?,
        SampleFormat::U16 => output_stream::<u16>(&device, config, queue)?,
        SampleFormat::I32 => output_stream::<i32>(&device, config, queue)?,
        other => anyhow::bail!("unsupported speaker format {other:?}"),
    };
    stream.play()?;
    Ok(stream)
}

fn output_stream<T>(
    device: &cpal::Device,
    config: StreamConfig,
    queue: Arc<Mutex<VecDeque<f32>>>,
) -> anyhow::Result<cpal::Stream>
where
    T: SizedSample + Sample + FromSample<f32>,
{
    let channels = config.channels.max(1) as usize;
    let rate = config.sample_rate;
    let mut pending: VecDeque<f32> = VecDeque::new();
    let stream = device.build_output_stream::<T, _, _>(
        config,
        move |out: &mut [T], _| {
            let frames = out.len() / channels;
            let need = (frames as u64 * RATE as u64 / rate as u64) as usize + 2;
            if pending.len() < frames {
                let mut chunk = Vec::with_capacity(need);
                if let Ok(mut q) = queue.lock() {
                    for _ in 0..need {
                        chunk.push(q.pop_front().unwrap_or(0.0));
                    }
                }
                pending.extend(resample(&chunk, RATE, rate));
            }
            for frame in out.chunks_mut(channels) {
                let s = pending.pop_front().unwrap_or(0.0);
                for slot in frame {
                    *slot = T::from_sample(s);
                }
            }
        },
        |_| {},
        None,
    )?;
    Ok(stream)
}

/// Records from the microphone until `stop` is called.
pub struct Recorder {
    _capture: Capture,
    rx: mpsc::Receiver<Vec<f32>>,
}

impl Recorder {
    pub fn start() -> anyhow::Result<Self> {
        let (tx, rx) = mpsc::channel();
        Ok(Self {
            _capture: Capture::start(tx)?,
            rx,
        })
    }

    pub fn stop(self) -> Vec<f32> {
        let Self { _capture, rx } = self;
        drop(_capture);
        rx.try_iter().flatten().collect()
    }
}

/// Plays 16 kHz mono samples in the background.
pub fn play(samples: Vec<f32>) {
    std::thread::spawn(move || {
        let Ok(out) = Playback::start() else { return };
        let total = samples.len();
        out.push(&samples);
        let deadline = std::time::Instant::now()
            + Duration::from_millis(total as u64 * 1000 / RATE as u64 + 1500);
        while out.queued() > 0 && std::time::Instant::now() < deadline {
            std::thread::sleep(Duration::from_millis(50));
        }
        std::thread::sleep(Duration::from_millis(200));
    });
}
