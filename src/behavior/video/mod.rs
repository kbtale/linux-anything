mod measure;
mod signal;
mod tools;

use super::model::*;
use anyhow::{Context, Result, bail, ensure};
use measure::{Block, Clip, Measurements, Stream};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use signal::*;
use std::{collections::BTreeSet, fs, io::Write, path::Path};
pub use tools::fingerprints;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Copy, Debug)]
#[serde(rename_all = "lowercase")]
enum Render {
    Identity,
    Mirror,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Device {
    driver: String,
    source: String,
}

impl Device {
    fn check(&self, os: &str) -> Result<()> {
        ensure!(
            !self.source.trim().is_empty()
                && self.source.len() <= 256
                && !self.source.chars().any(char::is_control),
            "missing or invalid capture source"
        );
        let valid = match (os, self.driver.as_str()) {
            ("windows", "dshow" | "gdigrab") => true,
            ("macos", "avfoundation") => !self.source.contains(':') && self.source != "default",
            ("linux", "v4l2") => self
                .source
                .strip_prefix("/dev/video")
                .is_some_and(|n| n.parse::<u32>().is_ok()),
            ("linux", "x11grab") => self
                .source
                .strip_prefix(':')
                .is_some_and(|n| n.parse::<u32>().is_ok()),
            _ => false,
        };
        ensure!(
            valid,
            "invalid or unsupported local capture driver or source"
        );
        Ok(())
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
struct Capture {
    route: String,
    max_gap_us: u64,
    min_changes: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Video {
    input: String,
    output: String,
    seek_output: String,
    seek_frame: usize,
    #[serde(default)]
    seed: u8,
    render: Render,
    codec: String,
    max_pixel_delta: u8,
    max_sample_delta: u16,
    max_pts_us: u64,
    max_offset_us: u64,
    max_drift_us: u64,
    reason: String,
    capture: Option<Capture>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
struct Live {
    device: Device,
    clip: Clip,
    changes: usize,
}

fn changes(clip: &Clip) -> Result<usize> {
    let (rgb, _) = clip.verify(true)?;
    let s = &clip.stream;
    ensure!(
        (s.width, s.height) == (WIDTH, HEIGHT) && s.codec == "ffv1",
        "invalid capture stream"
    );
    Ok(rgb
        .as_chunks::<FRAME>()
        .0
        .windows(2)
        .filter(|p| p[0] != p[1])
        .count())
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Take {
    version: String,
    encoded_sha256: String,
    encoded: String,
    seek: String,
    clip: Clip,
    measured: Measurements,
    live: Option<Live>,
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("video") == c.steps.iter().any(|s| s.video.is_some()),
        "declare video observer and step contract together"
    );
    if !c.observes("video") {
        return Ok(());
    }
    let mut paths: BTreeSet<_> = c.files.keys().map(|s| s.to_ascii_lowercase()).collect();
    for v in c.steps.iter().filter_map(|s| s.video.as_ref()) {
        for name in [&v.input, &v.output, &v.seek_output] {
            id(name)?;
            safe_path(name)?;
            ensure!(
                paths.insert(name.to_ascii_lowercase()),
                "video assets require unique filenames"
            )
        }
        ensure!(
            v.seek_frame < FRAMES
                && matches!(v.codec.as_str(), "ffv1" | "h264")
                && v.max_pixel_delta <= 64
                && v.max_sample_delta <= 2048
                && v.max_pts_us < 20000
                && v.max_offset_us <= 100000
                && v.max_drift_us <= 100000
                && !v.reason.trim().is_empty(),
            "invalid video contract, tolerance or reason"
        );
        if let Some(d) = &v.capture {
            id(&d.route)?;
            ensure!(
                (1..=9).contains(&d.min_changes) && (1..=500000).contains(&d.max_gap_us),
                "invalid video capture timing contract"
            );
        }
    }
    Ok(())
}

pub fn vary(c: &mut Case, seed: u8) -> Result<&'static str> {
    let v = c
        .steps
        .iter_mut()
        .find_map(|s| s.video.as_mut())
        .context("missing video contract")?;
    v.seed = v.seed.wrapping_add(seed.max(1));
    Ok("video")
}

fn route<'a>(p: &'a Profile, d: &Capture) -> Result<&'a Device> {
    ensure!(
        std::env::var("LA_VIDEO_LIVE").as_deref() == Ok("1"),
        "video device capture requires explicit LA_VIDEO_LIVE=1"
    );
    let device = p
        .video_devices
        .get(&d.route)
        .with_context(|| format!("missing local video route {}", d.route))?;
    device.check(std::env::consts::OS)?;
    Ok(device)
}

pub fn preflight(p: &Profile, c: &Case) -> Result<()> {
    for device in c
        .steps
        .iter()
        .filter_map(|s| s.video.as_ref()?.capture.as_ref())
    {
        route(p, device)?;
    }
    Ok(())
}

pub fn prepare(p: &Profile, s: &Step, work: &Path) -> Result<Option<Device>> {
    let Some(v) = &s.video else { return Ok(None) };
    for name in [&v.input, &v.output, &v.seek_output] {
        ensure!(
            matches!(work.join(name).symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "expected new video asset {name}"
        )
    }
    let device = v
        .capture
        .as_ref()
        .map(|c| route(p, c).cloned())
        .transpose()?;
    tools::fixture(v, work)?;
    Ok(device)
}

pub fn observe(
    s: &Step,
    work: &Path,
    device: Option<Device>,
    tokens: &super::service::Tokens,
) -> Result<Vec<Take>> {
    let Some(spec) = &s.video else {
        return Ok(vec![]);
    };
    let asset = |name: &str| -> Result<Vec<u8>> {
        let path = work.join(name);
        ensure!(
            path.symlink_metadata()
                .with_context(|| format!("missing video output {name}"))?
                .is_file(),
            "expected regular video output"
        );
        let data = read(&path, STREAM)?;
        tokens.check(&data)?;
        Ok(data)
    };
    let encoded = asset(&spec.output)?;
    let seek = asset(&spec.seek_output)?;
    let dir = tempfile::tempdir()?;
    fs::write(dir.path().join("clip.mkv"), &encoded)?;
    let clip = tools::decode_clip(dir.path(), false)?;
    let measured = measure::measure(spec, &clip, &seek)?;
    let live = if let Some(device) = device {
        let clip = tools::capture(&device)?;
        Some(Live {
            device,
            changes: changes(&clip)?,
            clip,
        })
    } else {
        None
    };
    Ok(vec![Take {
        version: tools::version(dir.path())?,
        encoded_sha256: digest(&encoded),
        encoded: encode(&encoded),
        seek: encode(&seek),
        clip,
        measured,
        live,
    }])
}

pub fn validate(s: &Step, o: &Observation, repetitions: u8, os: &str) -> Result<()> {
    ensure!(
        o.video.len()
            == if s.video.is_some() {
                repetitions as usize
            } else {
                0
            },
        "missing or extra video evidence"
    );
    if let Some(spec) = &s.video {
        for t in &o.video {
            ensure!(
                t.version.starts_with("ffmpeg version ")
                    && t.version == o.video[0].version
                    && t.encoded_sha256 == digest(&decode(&t.encoded)?),
                "invalid video provenance"
            );
            ensure!(
                measure::measure(spec, &t.clip, &decode(&t.seek)?)? == t.measured,
                "inconsistent video measurements"
            );
            ensure!(
                spec.capture.is_some() == t.live.is_some(),
                "missing or extra video capture"
            );
            if let Some(live) = &t.live {
                live.device.check(os)?;
                ensure!(
                    live.changes == changes(&live.clip)?
                        && o.video[0]
                            .live
                            .as_ref()
                            .is_some_and(|l| l.device == live.device),
                    "inconsistent video device evidence"
                );
            }
        }
    }
    Ok(())
}

pub fn merge(o: &mut Observation, repeat: &mut Observation, budget: &mut u64) -> Result<()> {
    if !repeat.video.is_empty() {
        *budget = budget
            .checked_sub(serde_json::to_vec(&repeat.video)?.len() as u64)
            .context("video exceeds evidence budget")?;
        o.video.append(&mut repeat.video);
    }
    Ok(())
}

pub fn assertions(s: &Step, o: &Observation) -> Result<()> {
    let mut errors = vec![];
    diff(s, o, o, |field, x, y| {
        errors.push(format!("{field}: expected {x}, observed {y}"))
    })?;
    ensure!(errors.is_empty(), "{}", errors.join(", "));
    Ok(())
}

pub fn diff(
    s: &Step,
    x: &Observation,
    y: &Observation,
    mut add: impl FnMut(&str, String, String),
) -> Result<()> {
    if let Some(v) = &s.video {
        let reference = x.video.first().context("missing video reference")?;
        ensure!(!y.video.is_empty(), "missing video recording");
        for (i, t) in y.video.iter().enumerate() {
            measure::compare(v, reference, t, &mut |field, a, b| {
                if i == 0 {
                    add(field, a, b)
                } else {
                    add(&format!("{field}/repeat/{}", i + 1), a, b)
                }
            })?
        }
    }
    Ok(())
}

pub fn summary(e: &Evidence) -> Value {
    let mut rows = vec![];
    for (case, obs) in &e.observations {
        for o in obs {
            for (i, t) in o.video.iter().enumerate() {
                let m = &t.measured;
                let s = &t.clip.stream;
                let live=t.live.as_ref().map(|l|json!({"device":l.device,"changes":l.changes,"pts_us":l.clip.stream.pts_us}));
                rows.push(json!({"case":case,"step":o.step,"take":i+1,"version":t.version,"codec":s.codec,"frames":s.pts_us.len(),"dimensions":[s.width,s.height],
                    "pixel_format":s.pixel_format,"color_range":s.color_range,"color_space":s.color_space,"duration_us":s.duration_us,"audio":"PCM_S16LE 48000 Hz FL FR",
                    "samples":m.samples,"seek_frame":m.seek_id,"max_pixel_delta":m.frame_errors.iter().max(),"max_sample_delta":m.max_audio_error,
                    "offsets_us":m.offsets_us,"drift_us":m.drift_us,"live":live}));
            }
        }
    }
    json!(rows)
}
