use super::*;
use cpal::{
    BufferSize, Device, StreamConfig,
    traits::{DeviceTrait, HostTrait, StreamTrait},
};
use std::sync::{
    Arc, Mutex,
    atomic::{AtomicBool, AtomicU32, Ordering},
};

pub fn devices() -> Result<Value> {
    let mut rows = vec![];
    for d in cpal::default_host().devices()? {
        rows.push(json!({"id":d.id()?.to_string(),"name":d.description()?.name(),"output":d.supports_output(),"input":d.supports_input(),"driver":driver(std::env::consts::OS)?}));
    }
    Ok(json!(rows))
}

fn device(name: &str) -> Result<Device> {
    cpal::default_host()
        .devices()?
        .find(|d| d.id().is_ok_and(|id| id.to_string() == name))
        .context("requested audio endpoint unavailable")
}

fn finish(b: Arc<Mutex<Buffer>>) -> Result<Buffer> {
    let mut slot = b
        .lock()
        .map_err(|_| anyhow::anyhow!("audio callback failed"))?;
    Ok(std::mem::replace(
        &mut *slot,
        Buffer::new(Instant::now(), vec![]),
    ))
}

pub fn run(r: &Route, play: Buffer, record: Buffer) -> Result<(Buffer, Buffer, u32)> {
    let output = device(&r.output)?;
    ensure!(output.supports_output(), "not a playback device");
    #[cfg(windows)]
    let input = &output;
    #[cfg(target_os = "macos")]
    let input = &device(&r.input)?;
    let config = StreamConfig {
        channels: 2,
        sample_rate: 48000,
        buffer_size: BufferSize::Default,
    };
    let play = Arc::new(Mutex::new(play));
    let record = Arc::new(Mutex::new(record));
    let done = Arc::new(AtomicBool::new(false));
    let xruns = Arc::new(AtomicU32::new(0));
    let error = Arc::new(Mutex::new(None));
    let on_error = {
        let xruns = xruns.clone();
        let error = error.clone();
        move |err: cpal::Error| {
            if err.kind() == cpal::ErrorKind::Xrun {
                xruns.fetch_add(1, Ordering::Relaxed);
            } else if let Ok(mut slot) = error.lock() {
                *slot = Some(err);
            }
        }
    };
    let recorded = record.clone();
    let capture = input.build_input_stream(
        config,
        move |data: &[f32], _| {
            if let Ok(mut b) = recorded.lock() {
                let range = b.block(data.len() / 2);
                for (s, v) in b.pcm[range].iter_mut().zip(data) {
                    *s = convert(*v)
                }
            }
        },
        on_error.clone(),
        Some(TIMEOUT),
    )?;
    let played = play.clone();
    let complete = done.clone();
    let playback = output.build_output_stream(
        config,
        move |data: &mut [f32], _| {
            data.fill(0.0);
            if let Ok(mut b) = played.lock() {
                let range = b.block(data.len() / 2);
                for (s, v) in data.iter_mut().zip(&b.pcm[range]) {
                    *s = f32::from(*v) / 32768.0
                }
                if b.done() {
                    complete.store(true, Ordering::Release)
                }
            }
        },
        on_error,
        Some(TIMEOUT),
    )?;
    capture.play()?;
    playback.play()?;
    let start = Instant::now();
    while !done.load(Ordering::Acquire) && start.elapsed() < TIMEOUT {
        std::thread::sleep(Duration::from_millis(5));
        if error.lock().unwrap().is_some() {
            break;
        }
    }
    std::thread::sleep(Duration::from_millis(350));
    drop(playback);
    drop(capture);
    if let Some(err) = error.lock().unwrap().take() {
        return Err(err.into());
    }
    Ok((
        finish(play)?,
        finish(record)?,
        xruns.load(Ordering::Relaxed),
    ))
}
