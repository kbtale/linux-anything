use super::model::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct PluginSpec {
    pub output: String,
    pub dry_input: String,
    pub plugin_path: String,
    pub max_peak_delta: u16,
    pub max_rms_delta_e3: u32,
    pub reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct SpeechSpec {
    pub output: String,
    pub min_duration_ms: u32,
    pub max_duration_ms: u32,
    pub min_rms_e3: u32,
    pub reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct CameraSpec {
    pub output: String,
    pub min_frames: u32,
    pub min_changes: u32,
    pub max_gap_us: u64,
    pub max_dropped_frames: u32,
    pub reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct AccelVideoSpec {
    pub output: String,
    #[serde(default)]
    pub require_hw: bool,
    pub max_pixel_delta: u8,
    pub max_dropped_frames: u32,
    pub reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<PluginSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speech: Option<SpeechSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<CameraSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accel_video: Option<AccelVideoSpec>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct PluginObs {
    pub plugin_sha256: String,
    pub dry_sha256: String,
    pub bypassed: bool,
    pub sample_rate: u32,
    pub frames: u32,
    pub pcm_sha256: String,
    pub peak_i16: u16,
    pub rms_e3: u32,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct SpeechObs {
    pub sample_rate: u32,
    pub duration_ms: u32,
    pub rms_e3: u32,
    pub wav_sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct CameraObs {
    pub width: u32,
    pub height: u32,
    pub pixel_format: String,
    pub frames: u32,
    pub max_gap_us: u64,
    pub unique_frames: u32,
    pub dropped_frames: u32,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct AccelVideoObs {
    pub hardware_verification_mode: String,
    pub hw_accelerated: Option<bool>,
    pub width: u32,
    pub height: u32,
    pub frames: u32,
    pub frame_sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub raw: Map,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub plugin: Option<PluginObs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub speech: Option<SpeechObs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub camera: Option<CameraObs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub accel_video: Option<AccelVideoObs>,
}

fn check_out(name: &str, seen: &mut BTreeSet<String>) -> Result<()> {
    id(name)?;
    safe_path(name)?;
    ensure!(
        seen.insert(name.to_ascii_lowercase()),
        "multimedia outputs require unique filenames"
    );
    Ok(())
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("multimedia") == c.steps.iter().any(|s| s.multimedia.is_some()),
        "declare multimedia observer and step contract together"
    );
    let mut seen: BTreeSet<String> = c.files.keys().map(|s| s.to_ascii_lowercase()).collect();
    for m in c.steps.iter().filter_map(|s| s.multimedia.as_ref()) {
        ensure!(
            m.plugin.is_some()
                || m.speech.is_some()
                || m.camera.is_some()
                || m.accel_video.is_some(),
            "multimedia contract requires plugin, speech, camera or accel_video"
        );
        if let Some(p) = &m.plugin {
            check_out(&p.dry_input, &mut seen)?;
            check_out(&p.plugin_path, &mut seen)?;
            check_out(&p.output, &mut seen)?;
            ensure!(
                p.max_peak_delta <= 2048
                    && p.max_rms_delta_e3 <= 50000
                    && !p.reason.trim().is_empty(),
                "invalid plugin contract or tolerance"
            );
        }
        if let Some(sp) = &m.speech {
            check_out(&sp.output, &mut seen)?;
            ensure!(
                sp.min_duration_ms > 0
                    && sp.min_duration_ms <= sp.max_duration_ms
                    && sp.max_duration_ms <= 60000
                    && !sp.reason.trim().is_empty(),
                "invalid speech contract or tolerance"
            );
        }
        if let Some(cam) = &m.camera {
            check_out(&cam.output, &mut seen)?;
            ensure!(
                cam.min_frames > 0
                    && cam.min_changes <= cam.min_frames
                    && cam.max_gap_us > 0
                    && cam.max_gap_us <= 2_000_000
                    && !cam.reason.trim().is_empty(),
                "invalid camera contract or tolerance"
            );
        }
        if let Some(av) = &m.accel_video {
            check_out(&av.output, &mut seen)?;
            ensure!(
                av.max_pixel_delta <= 64 && !av.reason.trim().is_empty(),
                "invalid accel_video contract or tolerance"
            );
        }
    }
    Ok(())
}

pub fn prepare(s: &Step, work: &Path) -> Result<()> {
    let Some(m) = &s.multimedia else {
        return Ok(());
    };
    for name in m
        .plugin
        .iter()
        .flat_map(|v| [&v.output, &v.dry_input, &v.plugin_path])
        .chain(m.speech.iter().map(|v| &v.output))
        .chain(m.camera.iter().map(|v| &v.output))
        .chain(m.accel_video.iter().map(|v| &v.output))
    {
        ensure!(
            matches!(work.join(name).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "expected fresh multimedia output {name}"
        );
    }
    Ok(())
}

fn wav(data: &[u8]) -> Result<(u32, u32, u16, u32, &[u8])> {
    let (rate, channels, pcm) = super::audio::wave::parse(data)?;
    ensure!(!pcm.is_empty(), "empty WAV");
    let mut peak = 0;
    let mut energy = 0f64;
    for sample in pcm.as_chunks::<2>().0 {
        let n = i16::from_le_bytes([sample[0], sample[1]]);
        peak = peak.max(n.unsigned_abs());
        energy += f64::from(n).powi(2);
    }
    let rms = ((energy / (pcm.len() / 2) as f64).sqrt() * 1000.0 / 32768.0).round() as u32;
    Ok((rate, (pcm.len() / 2 / channels) as u32, peak, rms, pcm))
}

struct Frames {
    width: u32,
    height: u32,
    count: u32,
    unique: u32,
    gap: u64,
    rgba: Vec<u8>,
}
fn frames(data: &[u8]) -> Result<Frames> {
    ensure!(
        data.len() >= 12 && data.starts_with(b"LAF1"),
        "expected LAF1 frame sequence"
    );
    let width = u32::from_le_bytes(data[4..8].try_into()?);
    let height = u32::from_le_bytes(data[8..12].try_into()?);
    ensure!(
        (1..=1024).contains(&width) && (1..=1024).contains(&height),
        "invalid frame size"
    );
    let size = 8 + width as usize * height as usize * 4;
    ensure!(
        data.len() > 12 && (data.len() - 12).is_multiple_of(size),
        "truncated frame"
    );
    let mut unique = BTreeSet::new();
    let mut rgba = vec![];
    let mut prev = None;
    let mut gap = 0;
    for chunk in data[12..].chunks_exact(size) {
        let time = u64::from_le_bytes(chunk[..8].try_into()?);
        if let Some(last) = prev {
            ensure!(time > last, "nonmonotonic timestamp");
            gap = gap.max(time - last);
        }
        prev = Some(time);
        unique.insert(digest(&chunk[8..]));
        rgba.extend(&chunk[8..]);
    }
    Ok(Frames {
        width,
        height,
        count: ((data.len() - 12) / size) as u32,
        unique: unique.len() as u32,
        gap,
        rgba,
    })
}

fn summarize(spec: &Contract, raw: Map, binary: Option<String>) -> Result<Capture> {
    let data = |name: &str| -> Result<_> { decode(raw.get(name).context("missing raw media")?) };
    let plugin = if let Some(p) = &spec.plugin {
        let wet = data(&p.output)?;
        let dry = data(&p.dry_input)?;
        let (sample_rate, frames, peak_i16, rms_e3, pcm) = wav(&wet)?;
        let (rate, n, _, _, input) = wav(&dry)?;
        ensure!(
            sample_rate == rate && frames == n && pcm.len() == input.len(),
            "plugin changed stream layout"
        );
        let plugin_sha256 = binary.context("missing plugin hash")?;
        ensure!(
            plugin_sha256.len() == 64 && plugin_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid plugin hash"
        );
        Some(PluginObs {
            plugin_sha256,
            dry_sha256: digest(input),
            bypassed: input == pcm,
            sample_rate,
            frames,
            peak_i16,
            rms_e3,
            pcm_sha256: digest(pcm),
        })
    } else {
        None
    };
    let speech = if let Some(p) = &spec.speech {
        let bytes = data(&p.output)?;
        let (sample_rate, n, _, rms_e3, _) = wav(&bytes)?;
        Some(SpeechObs {
            sample_rate,
            duration_ms: n * 1000 / sample_rate,
            rms_e3,
            wav_sha256: digest(&bytes),
        })
    } else {
        None
    };
    let camera = if let Some(p) = &spec.camera {
        let f = frames(&data(&p.output)?)?;
        Some(CameraObs {
            width: f.width,
            height: f.height,
            frames: f.count,
            pixel_format: "rgba".into(),
            max_gap_us: f.gap,
            unique_frames: f.unique,
            dropped_frames: p.min_frames.saturating_sub(f.count),
        })
    } else {
        None
    };
    let accel_video = if let Some(p) = &spec.accel_video {
        let f = frames(&data(&p.output)?)?;
        Some(AccelVideoObs {
            width: f.width,
            height: f.height,
            frames: f.count,
            frame_sha256: digest(&f.rgba),
            hardware_verification_mode: "app_reported".into(),
            hw_accelerated: None,
        })
    } else {
        None
    };
    Ok(Capture {
        raw,
        plugin,
        speech,
        camera,
        accel_video,
    })
}

pub fn observe(s: &Step, work: &Path, tokens: &super::service::Tokens) -> Result<Option<Capture>> {
    let Some(spec) = &s.multimedia else {
        return Ok(None);
    };
    let take = |name: &str| -> Result<Vec<u8>> {
        let path = work.join(name);
        ensure!(
            path.symlink_metadata().is_ok_and(|m| m.is_file()),
            "missing raw media {name}"
        );
        let b = read(&path, STREAM)?;
        tokens.check(&b)?;
        Ok(b)
    };
    let mut raw = Map::new();
    for name in spec
        .plugin
        .iter()
        .flat_map(|p| [&p.output, &p.dry_input])
        .chain(spec.speech.iter().map(|p| &p.output))
        .chain(spec.camera.iter().map(|p| &p.output))
        .chain(spec.accel_video.iter().map(|p| &p.output))
    {
        raw.insert(name.clone(), encode(&take(name)?));
    }
    let binary = if let Some(p) = &spec.plugin {
        let path = String::from_utf8(take(&p.plugin_path)?)?;
        let path = Path::new(path.trim());
        ensure!(path.is_file(), "plugin binary missing");
        let bytes = read(path, 128 * STREAM)?;
        ensure!(
            bytes.starts_with(b"MZ")
                || bytes.starts_with(b"\x7fELF")
                || bytes.starts_with(&[207, 250, 237, 254]),
            "invalid native plugin"
        );
        Some(digest(&bytes))
    } else {
        None
    };
    Ok(Some(summarize(spec, raw, binary)?))
}
pub fn validate(s: &Step, o: &Observation) -> Result<()> {
    ensure!(
        s.multimedia.is_some() == o.multimedia.is_some(),
        "missing multimedia observation"
    );
    if let (Some(spec), Some(cap)) = (&s.multimedia, &o.multimedia) {
        ensure!(
            summarize(
                spec,
                cap.raw.clone(),
                cap.plugin.as_ref().map(|p| p.plugin_sha256.clone())
            )? == *cap,
            "inconsistent raw media"
        );
    }
    Ok(())
}

pub fn assertions(s: &Step, o: &Observation) -> Result<()> {
    let mut errors = Vec::new();
    diff(s, o, o, |field, x, y| {
        errors.push(format!("{field}: expected {x}, observed {y}"))
    })?;
    ensure!(errors.is_empty(), "{}", errors.join(", "));
    Ok(())
}

fn pixel_delta(left: &Capture, right: &Capture, av: &AccelVideoSpec) -> Result<u8> {
    let pixels = |raw: &Map| -> Result<_> {
        Ok(frames(&decode(raw.get(&av.output).context("missing frames")?)?)?.rgba)
    };
    Ok(pixels(&left.raw)?
        .iter()
        .zip(pixels(&right.raw)?)
        .map(|(x, y)| x.abs_diff(y))
        .max()
        .unwrap_or(0))
}

pub fn diff(
    s: &Step,
    x: &Observation,
    y: &Observation,
    mut add: impl FnMut(&str, String, String),
) -> Result<()> {
    let (Some(spec), Some(left), Some(right)) = (&s.multimedia, &x.multimedia, &y.multimedia)
    else {
        return Ok(());
    };
    if let (Some(ps), Some(a), Some(b)) = (&spec.plugin, &left.plugin, &right.plugin) {
        if a.dry_sha256 != b.dry_sha256 || a.sample_rate != b.sample_rate || a.frames != b.frames {
            add(
                "multimedia/plugin/input",
                a.dry_sha256.clone(),
                b.dry_sha256.clone(),
            );
        }
        let samples = |raw: &Map| -> Result<Vec<i16>> {
            let bytes = decode(&raw[&ps.output])?;
            Ok(wav(&bytes)?
                .4
                .as_chunks::<2>()
                .0
                .iter()
                .map(|v| i16::from_le_bytes([v[0], v[1]]))
                .collect())
        };
        let delta = samples(&left.raw)?
            .iter()
            .zip(samples(&right.raw)?)
            .map(|(x, y)| x.abs_diff(y))
            .max()
            .unwrap_or(0);
        if delta > ps.max_peak_delta {
            add(
                "multimedia/plugin/pcm",
                ps.max_peak_delta.to_string(),
                delta.to_string(),
            );
        }
        if b.bypassed {
            add(
                "multimedia/plugin/bypassed",
                "false".into(),
                "processed PCM equals dry input".into(),
            );
        }
        if a.peak_i16.abs_diff(b.peak_i16) > ps.max_peak_delta {
            add(
                "multimedia/plugin/peak",
                a.peak_i16.to_string(),
                b.peak_i16.to_string(),
            );
        }
        if a.rms_e3.abs_diff(b.rms_e3) > ps.max_rms_delta_e3 {
            add(
                "multimedia/plugin/rms",
                a.rms_e3.to_string(),
                b.rms_e3.to_string(),
            );
        }
    }
    if let (Some(ss), Some(_a), Some(b)) = (&spec.speech, &left.speech, &right.speech) {
        if b.duration_ms < ss.min_duration_ms || b.duration_ms > ss.max_duration_ms {
            add(
                "multimedia/speech/duration_ms",
                format!("{}..{}", ss.min_duration_ms, ss.max_duration_ms),
                b.duration_ms.to_string(),
            );
        }
        if b.rms_e3 == 0 || b.rms_e3 < ss.min_rms_e3 {
            add(
                "multimedia/speech/rms",
                format!(">= {}", ss.min_rms_e3),
                b.rms_e3.to_string(),
            );
        }
    }
    if let (Some(cs), Some(a), Some(b)) = (&spec.camera, &left.camera, &right.camera) {
        if (a.width, a.height) != (b.width, b.height) {
            add(
                "multimedia/camera/size",
                format!("{}x{}", a.width, a.height),
                format!("{}x{}", b.width, b.height),
            );
        }
        if b.frames < cs.min_frames {
            add(
                "multimedia/camera/frames",
                format!(">= {}", cs.min_frames),
                b.frames.to_string(),
            );
        }
        if b.dropped_frames > cs.max_dropped_frames {
            add(
                "multimedia/camera/dropped_frames",
                format!("<= {}", cs.max_dropped_frames),
                b.dropped_frames.to_string(),
            );
        }
        if b.max_gap_us > cs.max_gap_us {
            add(
                "multimedia/camera/gap_us",
                format!("<= {}", cs.max_gap_us),
                b.max_gap_us.to_string(),
            );
        }
        if b.unique_frames < cs.min_changes {
            add(
                "multimedia/camera/changes",
                format!(">= {}", cs.min_changes),
                b.unique_frames.to_string(),
            );
        }
    }
    if let (Some(av), Some(a), Some(b)) = (&spec.accel_video, &left.accel_video, &right.accel_video)
    {
        if av.require_hw {
            add(
                "multimedia/accel_video/hardware",
                "independently verified hardware required".into(),
                "hardware use unverified (app_reported)".into(),
            );
        }
        if a.frames.abs_diff(b.frames) > av.max_dropped_frames
            || (a.width, a.height) != (b.width, b.height)
        {
            add(
                "multimedia/accel_video/layout",
                format!("{}x{} x{}", a.width, a.height, a.frames),
                format!("{}x{} x{}", b.width, b.height, b.frames),
            );
        }
        let delta = pixel_delta(left, right, av)?;
        if delta > av.max_pixel_delta {
            add(
                "multimedia/accel_video/pixel_delta",
                av.max_pixel_delta.to_string(),
                delta.to_string(),
            );
        }
    }
    Ok(())
}

pub fn summary(e: &Evidence) -> Value {
    comparison(e, None)
}
pub fn comparison(e: &Evidence, baseline: Option<&Evidence>) -> Value {
    let mut rows = Vec::new();
    for (case, obs) in &e.observations {
        for o in obs {
            if let Some(m) = &o.multimedia {
                let mut accel = json!(m.accel_video);
                if let (Some(current), Some(reference)) = (
                    &m.accel_video,
                    baseline
                        .and_then(|e| e.observations.get(case))
                        .and_then(|r| r.get(o.step - 1))
                        .and_then(|r| r.multimedia.as_ref()),
                ) && let Some(before) = &reference.accel_video
                    && let Some(output) = e
                        .cases
                        .iter()
                        .find(|c| c.id == *case)
                        .and_then(|c| c.steps.get(o.step - 1))
                        .and_then(|s| s.multimedia.as_ref())
                        .and_then(|v| v.accel_video.as_ref())
                    && let Ok(delta) = pixel_delta(reference, m, output)
                {
                    accel["max_pixel_delta"] = json!(delta);
                    accel["dropped_frames"] = json!(before.frames.saturating_sub(current.frames));
                }
                rows.push(json!({
                    "case": case,"verification_mode":"harness_observed","timing_source":"frame_dump",
                    "step": o.step,
                    "plugin": m.plugin,
                    "speech": m.speech,
                    "camera": m.camera,
                    "accel_video": accel,
                }));
            }
        }
    }
    json!(rows)
}
