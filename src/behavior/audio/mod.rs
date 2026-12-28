mod live;
mod midi;
pub(super) mod wave;

use super::model::*;
use anyhow::{Context, Result, bail, ensure};
pub use live::{Route, devices};
pub use midi::{Midi, Sequence};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, fs, io::Write, path::Path};
use wave::Wave;

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Audio {
    input: String,
    output: String,
    #[serde(default)]
    seed: u32,
    sample_rate: u32,
    frames: usize,
    channels: usize,
    max_delta: u16,
    reason: String,
    expect_gain_percent: Option<u16>,
    live: Option<live::Contract>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Recording {
    export: Wave,
    takes: Vec<live::Take>,
}

pub fn vary(c: &mut Case, seed: u32) -> Result<&'static str> {
    if let Some(a) = c.steps.iter_mut().find_map(|s| s.audio.as_mut()) {
        a.seed = a.seed.wrapping_add(seed.max(1));
        return Ok("audio");
    }
    let midi = c
        .steps
        .iter_mut()
        .find_map(|s| s.midi.as_mut())
        .context("missing MIDI contract")?;
    midi.control = (u32::from(midi.control) + seed % 127 + 1).rem_euclid(128) as u8;
    Ok("midi")
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("audio") == c.steps.iter().any(|s| s.audio.is_some())
            && c.observes("midi") == c.steps.iter().any(|s| s.midi.is_some()),
        "declare audio and midi observers with their step contracts"
    );
    let mut paths = BTreeSet::new();
    let mut check_file = |name: &str| -> Result<()> {
        id(name)?;
        safe_path(name)?;
        ensure!(
            paths.insert(name.to_ascii_lowercase())
                && !c.files.keys().any(|k| k.eq_ignore_ascii_case(name)),
            "use a fresh filename for each audio and MIDI asset"
        );
        Ok(())
    };
    for step in &c.steps {
        if let Some(spec) = &step.audio {
            check_file(&spec.input)?;
            check_file(&spec.output)?;
            ensure!(
                (8000..=192000).contains(&spec.sample_rate)
                    && (1..=2).contains(&spec.channels)
                    && (2..=240000 / spec.channels).contains(&spec.frames)
                    && spec.max_delta <= 64
                    && !spec.reason.trim().is_empty()
                    && spec
                        .expect_gain_percent
                        .is_none_or(|g| (1..=400).contains(&g)),
                "invalid PCM16 contract or missing tolerance reason"
            );
            if let Some(live) = &spec.live {
                id(&live.route)?;
                ensure!(
                    spec.channels == 2
                        && spec.sample_rate == 48000
                        && (9600..=48000).contains(&spec.frames)
                        && (1..=500000).contains(&live.max_latency_us)
                        && live.max_delta <= 64,
                    "live capture requires stereo 48 kHz, 9600..48000 frames and bounded thresholds"
                );
            }
        }
        if let Some(spec) = &step.midi {
            check_file(&spec.input)?;
            check_file(&spec.output)?;
            ensure!(
                spec.control < 128 && spec.tolerance_us <= 50000 && !spec.reason.trim().is_empty(),
                "invalid MIDI tolerance or missing reason"
            );
        }
    }
    Ok(())
}

pub fn preflight(p: &Profile, c: &Case) -> Result<()> {
    let mut routes = std::collections::BTreeMap::new();
    for live in c
        .steps
        .iter()
        .filter_map(|s| s.audio.as_ref()?.live.as_ref())
    {
        let r = live::route(p, live)?;
        if let Some(old) = routes.insert(&r.output, &live.route) {
            ensure!(
                old == &live.route,
                "device change requires distinct outputs"
            );
        }
    }
    Ok(())
}

pub fn prepare(p: &Profile, s: &Step, work: &Path) -> Result<Vec<live::Take>> {
    let mut takes = vec![];
    for name in s
        .audio
        .iter()
        .map(|v| &v.output)
        .chain(s.midi.iter().map(|v| &v.output))
    {
        ensure!(
            matches!(work.join(name).symlink_metadata(),Err(e) if e.kind()==std::io::ErrorKind::NotFound),
            "expected fresh output {name}"
        );
    }
    if let Some(a) = &s.audio {
        let mut samples = wave::signal(a);
        if let Some(contract) = &a.live {
            let take = live::capture(live::route(p, contract)?, a, &samples)?;
            samples = take.capture.validate()?;
            takes.push(take);
        }
        fs::File::create_new(work.join(&a.input))?.write_all(&wave::write(a, &samples))?;
    }
    if let Some(m) = &s.midi {
        fs::File::create_new(work.join(&m.input))?.write_all(&midi::fixture(m.control))?;
    }
    Ok(takes)
}

fn asset(work: &Path, name: &str, tokens: &super::service::Tokens) -> Result<Vec<u8>> {
    let path = work.join(name);
    ensure!(
        path.symlink_metadata()
            .with_context(|| format!("missing export {name}"))?
            .is_file(),
        "invalid media export {name}"
    );
    let data = read(&path, STREAM)?;
    tokens.check(&data)?;
    Ok(data)
}

pub fn observe(
    s: &Step,
    work: &Path,
    takes: Vec<live::Take>,
    tokens: &super::service::Tokens,
) -> Result<(Option<Recording>, Option<Sequence>)> {
    let audio = match &s.audio {
        Some(a) => Some(Recording {
            export: Wave::new(&asset(work, &a.output, tokens)?)?,
            takes,
        }),
        None => None,
    };
    let midi = s
        .midi
        .as_ref()
        .map(|m| midi::parse(&asset(work, &m.output, tokens)?))
        .transpose()?;
    Ok((audio, midi))
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Repeat {
    audio: Option<Recording>,
    midi: Option<Sequence>,
}

fn runs(o: &Observation) -> impl Iterator<Item = (&Option<Recording>, &Option<Sequence>)> {
    std::iter::once((&o.audio, &o.midi)).chain(o.media_repeats.iter().map(|r| (&r.audio, &r.midi)))
}

pub fn validate(s: &Step, o: &Observation, repetitions: u8, os: &str) -> Result<()> {
    let extra = if s.audio.is_some() || s.midi.is_some() {
        usize::from(repetitions) - 1
    } else {
        0
    };
    ensure!(
        o.media_repeats.len() == extra,
        "missing or extra media repetitions"
    );
    let mut route = None;
    for (audio, midi) in runs(o) {
        ensure!(
            s.audio.is_some() == audio.is_some() && s.midi.is_some() == midi.is_some(),
            "missing or extra audio/MIDI observation"
        );
        if let (Some(a), Some(recording)) = (&s.audio, audio) {
            recording.export.validate()?;
            ensure!(
                recording.takes.len() == usize::from(a.live.is_some()),
                "missing or extra live recording"
            );
            for take in &recording.takes {
                take.validate(a, os)?;
                ensure!(
                    *route.get_or_insert(&take.route) == &take.route,
                    "unstable device identity"
                );
            }
        }
        if let Some(seq) = midi {
            midi::validate(seq)?
        }
    }
    Ok(())
}

pub fn merge(o: &mut Observation, repeat: Observation, budget: &mut u64) -> Result<()> {
    if repeat.audio.is_some() || repeat.midi.is_some() {
        let data = Repeat {
            audio: repeat.audio,
            midi: repeat.midi,
        };
        *budget = budget
            .checked_sub(serde_json::to_vec(&data)?.len() as u64)
            .context("observation budget exceeds 32 MiB")?;
        o.media_repeats.push(data);
    }
    o.samples.extend(repeat.samples);
    Ok(())
}

fn check_observed(
    s: &Step,
    audio: &Option<Recording>,
    midi: &Option<Sequence>,
    add: &mut impl FnMut(&str, String, String),
) -> Result<()> {
    if let (Some(a), Some(obs)) = (&s.audio, audio) {
        let w = &obs.export;
        for (field, x, y) in [
            ("audio/frames", a.frames, w.frames),
            ("audio/channels", a.channels, w.channels.len()),
            (
                "audio/sample_rate",
                a.sample_rate as usize,
                w.sample_rate as usize,
            ),
        ] {
            if x != y {
                add(field, x.to_string(), y.to_string())
            }
        }
        if w.peak == 0 {
            add("audio/peak", "non-silent".into(), "silent".into())
        }
        let pcm = w.validate()?;
        if let Some(gain) = a.expect_gain_percent {
            let mut expected = match obs.takes.first() {
                Some(t) => t.capture.validate()?,
                None => wave::signal(a),
            };
            for v in &mut expected {
                *v = (i32::from(*v) * i32::from(gain) / 100) as i16;
            }
            if let Some(msg) = wave::difference(&expected, &pcm, a.channels, a.max_delta) {
                add(
                    "audio/gain",
                    format!("{gain}% ± {} PCM units", a.max_delta),
                    msg,
                )
            }
        }
        if let Some(l) = &a.live {
            for t in &obs.takes {
                t.check(a, l, add)?
            }
        }
    }
    if let (Some(m), Some(seq)) = (&s.midi, midi) {
        midi::compare(m, &midi::parse(&midi::fixture(m.control))?, seq, add)
    }
    Ok(())
}

pub fn validate_routes(c: &Case, obs: &[Observation]) -> Result<()> {
    let mut seen = std::collections::BTreeMap::new();
    let mut names = std::collections::BTreeMap::new();
    for (s, o) in c.steps.iter().zip(obs) {
        if let Some(contract) = s.audio.as_ref().and_then(|a| a.live.as_ref()) {
            let take = o
                .audio
                .as_ref()
                .and_then(|a| a.takes.first())
                .context("missing audio route")?;
            ensure!(
                *seen.entry(&take.route.output).or_insert(&contract.route) == &contract.route
                    && *names.entry(&contract.route).or_insert(&take.route) == &take.route,
                "inconsistent device change"
            );
        }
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
    for (index, (audio, midi)) in runs(y).enumerate() {
        let mut add = |field: &str, x: String, y: String| {
            if index == 0 {
                add(field, x, y)
            } else {
                add(&format!("{field}/repeat/{}", index + 1), x, y)
            }
        };
        check_observed(s, audio, midi, &mut add)?;
        if let (Some(a), Some(left), Some(right)) = (&s.audio, &x.audio, audio) {
            let a_pcm = left.export.validate()?;
            let b_pcm = right.export.validate()?;
            if let Some(msg) = wave::difference(&a_pcm, &b_pcm, a.channels, a.max_delta) {
                add("audio/pcm", format!("± {} PCM units", a.max_delta), msg)
            }
        }
        if let (Some(m), Some(left), Some(right)) = (&s.midi, &x.midi, midi)
            && m.tolerance_us > 0
        {
            midi::compare(m, left, right, &mut add)
        }
    }
    Ok(())
}

pub fn summary(e: &Evidence) -> Value {
    let mut rows = vec![];
    for (case, obs) in &e.observations {
        for o in obs {
            if let Some(a) = &o.audio {
                let w = &a.export;
                let live: Vec<_> = runs(o)
                    .filter_map(|(a, _)| a.as_ref())
                    .flat_map(|a| &a.takes)
                    .map(live::Take::summary)
                    .collect();
                let hashes: Vec<_> = runs(o)
                    .filter_map(|(a, _)| Some(&a.as_ref()?.export.pcm_sha256))
                    .collect();
                rows.push(json!({"case":case,"step":o.step,"format":w.format,"sample_rate":w.sample_rate,"frames":w.frames,"channels":w.channels,"peak":w.peak,"pcm_sha256":w.pcm_sha256,"live":live,"export_hashes":hashes}));
            }
            if let Some(m) = &o.midi {
                let times: Vec<Vec<_>> = runs(o)
                    .filter_map(|(_, m)| m.as_ref())
                    .map(|m| m.events.iter().map(|e| e.time_us).collect())
                    .collect();
                rows.push(json!({"case":case,"step":o.step,"midi_events":m.events.len(),"event_times_us":times}));
            }
        }
    }
    json!(rows)
}
