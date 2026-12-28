use super::*;
use std::time::{Duration, Instant};

#[cfg(any(windows, target_os = "macos"))]
mod native;
#[cfg(target_os = "linux")]
mod pipewire;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Route {
    pub output: String,
    input: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub route: String,
    pub max_latency_us: u64,
    pub max_delta: u16,
}

pub fn route<'a>(p: &'a Profile, l: &Contract) -> Result<&'a Route> {
    ensure!(
        std::env::var("LA_AUDIO_LIVE").as_deref() == Ok("1"),
        "live audio requires explicit LA_AUDIO_LIVE=1 and a private loopback"
    );
    let r = p
        .audio_routes
        .get(&l.route)
        .with_context(|| format!("missing local audio route {}", l.route))?;
    ensure!(
        !r.output.trim().is_empty() && !r.input.trim().is_empty(),
        "empty endpoint"
    );
    if cfg!(target_os = "linux") || cfg!(windows) {
        ensure!(
            r.input == "monitor",
            "only output monitor capture is supported on this host"
        );
    }
    Ok(r)
}

pub fn devices() -> Result<Value> {
    #[cfg(any(windows, target_os = "macos"))]
    {
        native::devices()
    }
    #[cfg(target_os = "linux")]
    {
        pipewire::devices()
    }
    #[cfg(not(any(target_os = "linux", windows, target_os = "macos")))]
    {
        bail!("live audio unsupported on this host")
    }
}

fn driver(os: &str) -> Result<&'static str> {
    match os {
        "windows" => Ok("WASAPI"),
        "macos" => Ok("CoreAudio"),
        "linux" => Ok("PipeWire/JACK"),
        _ => bail!("unsupported live audio host"),
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct Block {
    time_us: u64,
    frames: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Take {
    pub capture: Wave,
    pub route: Route,
    driver: String,
    xruns: u32,
    playback: Vec<Block>,
    recording: Vec<Block>,
    offset: usize,
    latency_us: Vec<u64>,
}

const PAD: usize = 9600;
const LIMIT: usize = 8192;
const TIMEOUT: Duration = Duration::from_secs(4);

struct Buffer {
    start: Instant,
    pcm: Vec<i16>,
    cursor: usize,
    blocks: Vec<Block>,
}

impl Buffer {
    fn new(start: Instant, pcm: Vec<i16>) -> Self {
        Self {
            start,
            pcm,
            cursor: 0,
            blocks: Vec::with_capacity(LIMIT),
        }
    }
    fn block(&mut self, frames: usize) -> std::ops::Range<usize> {
        let first = self.cursor;
        if first < self.pcm.len() && self.blocks.len() < LIMIT {
            self.blocks.push(Block {
                time_us: self.start.elapsed().as_micros() as u64,
                frames,
            });
            self.cursor = (first + frames * 2).min(self.pcm.len());
        }
        first..self.cursor
    }
    fn done(&self) -> bool {
        self.cursor == self.pcm.len()
    }
}

fn convert(sample: f32) -> i16 {
    (sample * 32768.0).round() as i16
}

fn timestamp(blocks: &[Block], mut frame: usize) -> Result<u64> {
    for b in blocks {
        if frame < b.frames {
            return Ok(b.time_us + frame as u64 * 1000000 / 48000);
        }
        frame -= b.frames;
    }
    bail!("missing audio timestamp")
}

fn latencies(
    playback: &[Block],
    recording: &[Block],
    offset: usize,
    frames: usize,
) -> Result<Vec<u64>> {
    for blocks in [playback, recording] {
        ensure!(
            (1..=LIMIT).contains(&blocks.len())
                && blocks
                    .iter()
                    .all(|b| (1..=96000).contains(&b.frames) && b.time_us <= 5_000_000)
                && blocks.windows(2).all(|p| p[1].time_us >= p[0].time_us),
            "invalid audio buffer trace"
        );
    }
    ensure!(offset <= 96000, "invalid live capture offset");
    timestamp(playback, PAD + frames - 1)?;
    timestamp(recording, offset + frames - 1)?;
    (0..frames)
        .step_by(2400)
        .map(|i| {
            let returned = timestamp(recording, offset + i)?;
            let sent = timestamp(playback, PAD + i)?;
            returned
                .checked_sub(sent)
                .context("return predates playback")
        })
        .collect()
}

pub fn capture(route: &Route, a: &Audio, signal: &[i16]) -> Result<Take> {
    let mut padded = vec![0; 2 * PAD];
    padded.extend_from_slice(signal);
    padded.resize(padded.len() + 2 * PAD, 0);
    let start = Instant::now();
    let play = Buffer::new(start, padded);
    let record = Buffer::new(start, vec![0; 2 * (a.frames + 96000)]);
    #[cfg(target_os = "linux")]
    let (play, record, xruns) = pipewire::run(route, play, record)?;
    #[cfg(any(windows, target_os = "macos"))]
    let (play, record, xruns) = native::run(route, play, record)?;
    #[cfg(not(any(windows, target_os = "linux", target_os = "macos")))]
    let xruns = 0;
    ensure!(play.done(), "playback stalled");
    let pcm = &record.pcm[..record.cursor];
    let offset = pcm
        .as_chunks::<2>()
        .0
        .iter()
        .position(|c| c.iter().any(|v| v.unsigned_abs() >= 3500))
        .context("live audio stalled or missing synchronization pulse")?;
    let window = pcm
        .get(offset * 2..offset * 2 + signal.len())
        .context("truncated live signal")?;
    let latency_us = latencies(&play.blocks, &record.blocks, offset, a.frames)?;
    Ok(Take {
        capture: Wave::new(&wave::write(a, window))?,
        route: route.clone(),
        driver: driver(std::env::consts::OS)?.into(),
        xruns,
        playback: play.blocks,
        recording: record.blocks,
        offset,
        latency_us,
    })
}

impl Take {
    pub fn validate(&self, a: &Audio, os: &str) -> Result<()> {
        self.capture.validate()?;
        ensure!(
            self.driver == driver(os)?
                && !self.route.output.trim().is_empty()
                && !self.route.input.trim().is_empty()
                && (os == "macos" || self.route.input == "monitor")
                && self.capture.frames == a.frames
                && self.capture.sample_rate == 48000
                && self.capture.channels.len() == 2,
            "invalid live device or PCM format"
        );
        ensure!(
            latencies(&self.playback, &self.recording, self.offset, a.frames)? == self.latency_us,
            "inconsistent latency data"
        );
        Ok(())
    }
    pub fn check(
        &self,
        a: &Audio,
        l: &Contract,
        add: &mut impl FnMut(&str, String, String),
    ) -> Result<()> {
        if self.stall_us() > l.max_latency_us {
            add(
                "audio/stall_us",
                l.max_latency_us.to_string(),
                self.stall_us().to_string(),
            )
        }
        if self.xruns > 0 {
            add("audio/xruns", "0".into(), self.xruns.to_string())
        }
        if let Some(t) = self
            .latency_us
            .iter()
            .max()
            .filter(|t| **t > l.max_latency_us)
        {
            add(
                "audio/latency_us",
                l.max_latency_us.to_string(),
                t.to_string(),
            )
        }
        if let Some(reason) =
            wave::difference(&wave::signal(a), &self.capture.validate()?, 2, l.max_delta)
        {
            add(
                "audio/loopback",
                format!("± {} PCM units", l.max_delta),
                reason,
            )
        }
        Ok(())
    }
    fn stall_us(&self) -> u64 {
        self.playback
            .windows(2)
            .chain(self.recording.windows(2))
            .map(|p| {
                (p[1].time_us - p[0].time_us).saturating_sub(p[0].frames as u64 * 1000000 / 48000)
            })
            .max()
            .unwrap_or(0)
    }

    pub fn summary(&self) -> Value {
        let mut times = self.latency_us.clone();
        times.sort_unstable();
        let sizes = |v: &[Block]| v.iter().map(|b| b.frames).collect::<BTreeSet<_>>();
        json!({"route":self.route,"driver":self.driver,"max_stall_us":self.stall_us(),"xruns":self.xruns,"playback_buffers_frames":sizes(&self.playback),"capture_buffers_frames":sizes(&self.recording),"latency_us":self.latency_us,"median_us":times.get(times.len()/2),"max_us":times.last()})
    }
}
