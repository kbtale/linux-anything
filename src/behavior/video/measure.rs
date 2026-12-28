use super::*;

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Block {
    pub pts_us: i64,
    pub samples: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Stream {
    pub width: usize,
    pub height: usize,
    pub codec: String,
    pub pixel_format: String,
    pub color_space: Option<String>,
    pub color_range: Option<String>,
    pub primaries: Option<String>,
    pub transfer: Option<String>,
    pub duration_us: i64,
    pub pts_us: Vec<i64>,
    pub blocks: Vec<Block>,
}

impl Stream {
    pub fn check(&self, live: bool) -> Result<()> {
        ensure!(
            (1..=320).contains(&self.width)
                && (1..=240).contains(&self.height)
                && (1..=10000000).contains(&self.duration_us)
                && matches!(self.codec.as_str(), "ffv1" | "h264")
                && !self.pixel_format.is_empty()
                && (1..=100).contains(&self.pts_us.len())
                && self.pts_us.len() * self.width * self.height * 3 <= STREAM as usize
                && self.pts_us.iter().all(|t| t.unsigned_abs() <= 10000000)
                && self.pts_us.windows(2).all(|p| p[0] < p[1]),
            "invalid video layout or timestamps"
        );
        ensure!(
            live == self.blocks.is_empty()
                && self.blocks.len() <= 4096
                && self
                    .blocks
                    .iter()
                    .all(|b| b.pts_us.unsigned_abs() <= 10000000
                        && (1..=RATE * 2).contains(&b.samples))
                && self.blocks.iter().map(|b| b.samples).sum::<usize>() <= STREAM as usize / 4
                && self.blocks.windows(2).all(|p| p[0].pts_us <= p[1].pts_us),
            "invalid audio timing or sample count"
        );
        Ok(())
    }
    fn sample_time(&self, mut n: usize) -> Result<i64> {
        for b in &self.blocks {
            if n < b.samples {
                return Ok(b.pts_us + micros(n));
            }
            n -= b.samples;
        }
        bail!("unmapped audio marker")
    }
}

fn micros(n: usize) -> i64 {
    (n as i64 * 1000000 + 24000) / 48000
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Clip {
    pub probe: String,
    pub stream: Stream,
    pub rgb: String,
    pub pcm: String,
    pub decoded_sha256: String,
}

impl Clip {
    pub fn verify(&self, live: bool) -> Result<(Vec<u8>, Vec<u8>)> {
        let s = &self.stream;
        s.check(live)?;
        ensure!(
            tools::metadata(&decode(&self.probe)?, live)? == *s,
            "inconsistent video stream metadata"
        );
        let rgb = decode(&self.rgb)?;
        let pcm = decode(&self.pcm)?;
        ensure!(
            rgb.len() == s.pts_us.len() * s.width * s.height * 3
                && pcm.len() == s.blocks.iter().map(|b| b.samples).sum::<usize>() * 4
                && hash(&(digest(&rgb), digest(&pcm)))? == self.decoded_sha256,
            "decoded video or audio evidence is incomplete"
        );
        Ok((rgb, pcm))
    }
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Measurements {
    pub seek_id: usize,
    pub seek_error: u8,
    pub frame_ids: Vec<usize>,
    pub frame_errors: Vec<u8>,
    pub flashes: Vec<usize>,
    pub click_samples: Vec<usize>,
    pub offsets_us: Vec<i64>,
    pub drift_us: Option<i64>,
    pub max_audio_error: u16,
    pub max_audio_pts_error_us: u64,
    pub samples: usize,
}

pub fn measure(spec: &Video, clip: &Clip, seek: &[u8]) -> Result<Measurements> {
    let (rgb, pcm) = clip.verify(false)?;
    ensure!(
        seek.len() == FRAME,
        "seek must yield exactly one 80x48 RGB24 frame"
    );
    let s = &clip.stream;
    let mut frame_ids = vec![];
    let mut frame_errors = vec![];
    let mut flashes = vec![];
    if s.width == WIDTH && s.height == HEIGHT {
        for (i, img) in rgb.as_chunks::<FRAME>().0.iter().enumerate() {
            frame_ids.push(number(img, spec.render));
            frame_errors.push(error(img, &frame(i, spec.seed, spec.render)));
            if flash(img, spec.render) {
                flashes.push(i)
            }
        }
    }
    let click_samples = clicks(&pcm);
    let offsets_us: Vec<_> = flashes
        .iter()
        .zip(&click_samples)
        .map(|(i, n)| Ok(s.sample_time(*n)? - s.pts_us[*i]))
        .collect::<Result<_>>()?;
    let drift_us = (offsets_us.len() == 3).then(|| offsets_us[2] - offsets_us[0]);
    let mut samples = 0;
    let mut max_audio_pts_error_us = 0;
    for b in &s.blocks {
        max_audio_pts_error_us = max_audio_pts_error_us.max(b.pts_us.abs_diff(micros(samples)));
        samples += b.samples
    }
    let expected = audio(&click_samples);
    Ok(Measurements {
        seek_id: number(seek, Render::Identity),
        seek_error: error(seek, &frame(spec.seek_frame, spec.seed, Render::Identity)),
        frame_ids,
        frame_errors,
        flashes,
        click_samples,
        offsets_us,
        drift_us,
        max_audio_error: sample_error(&pcm, &expected),
        max_audio_pts_error_us,
        samples,
    })
}

type Report<'a> = dyn FnMut(&str, String, String) + 'a;

fn exact<T: PartialEq + std::fmt::Debug>(field: &str, expected: T, actual: T, add: &mut Report) {
    if expected != actual {
        add(field, format!("{expected:?}"), format!("{actual:?}"))
    }
}

fn bound(field: &str, max: u64, actual: u64, add: &mut Report) {
    if actual > max {
        add(field, format!("<= {max}"), actual.to_string())
    }
}

pub fn check(spec: &Video, t: &Take, add: &mut Report) {
    let s = &t.clip.stream;
    let m = &t.measured;
    exact(
        "video/dimensions",
        (WIDTH, HEIGHT),
        (s.width, s.height),
        add,
    );
    exact("video/codec", spec.codec.as_str(), &s.codec, add);
    exact("video/frames", FRAMES, s.pts_us.len(), add);
    exact(
        "video/color_range",
        Some("pc"),
        s.color_range.as_deref(),
        add,
    );
    exact(
        "video/color_space",
        Some("gbr"),
        s.color_space.as_deref(),
        add,
    );
    exact("video/seek", spec.seek_frame, m.seek_id, add);
    bound(
        "video/seek_pixels",
        spec.max_pixel_delta.into(),
        m.seek_error.into(),
        add,
    );
    bound(
        "video/duration_us",
        spec.max_pts_us,
        s.duration_us.abs_diff(STEP * FRAMES as i64),
        add,
    );
    for (i, pts) in s.pts_us.iter().enumerate() {
        let target = i as i64 * STEP;
        if pts.abs_diff(target) > spec.max_pts_us {
            add(
                &format!("video/frame/{i}/pts_us"),
                target.to_string(),
                pts.to_string(),
            );
            break;
        }
    }
    if let Some((i, id)) = m.frame_ids.iter().enumerate().find(|(i, id)| *i != **id) {
        add(
            &format!("video/frame/{i}/identity"),
            i.to_string(),
            id.to_string(),
        )
    }
    if let Some((i, delta)) = m
        .frame_errors
        .iter()
        .enumerate()
        .find(|(_, v)| **v > spec.max_pixel_delta)
    {
        bound(
            &format!("video/frame/{i}/pixels"),
            spec.max_pixel_delta.into(),
            (*delta).into(),
            add,
        )
    }
    exact("video/audio_samples", RATE * 2, m.samples, add);
    bound(
        "video/audio_pts_us",
        spec.max_pts_us,
        m.max_audio_pts_error_us,
        add,
    );
    bound(
        "video/audio_delta",
        spec.max_sample_delta.into(),
        m.max_audio_error.into(),
        add,
    );
    exact(
        "video/flashes",
        MARKERS.as_slice(),
        m.flashes.as_slice(),
        add,
    );
    exact("video/clicks", 3, m.click_samples.len(), add);
    for (label, offset) in ["start", "middle", "end"].iter().zip(&m.offsets_us) {
        if offset.unsigned_abs() > spec.max_offset_us {
            add(
                &format!("video/sync/{label}_us"),
                format!("±{}", spec.max_offset_us),
                offset.to_string(),
            );
        }
    }
    if let Some(drift) = m.drift_us
        && drift.unsigned_abs() > spec.max_drift_us
    {
        add(
            "video/sync/drift_us",
            format!("±{}", spec.max_drift_us),
            drift.to_string(),
        );
    }
    if let (Some(c), Some(live)) = (&spec.capture, &t.live) {
        let pts = &live.clip.stream.pts_us;
        exact("video/live/frames", 10, pts.len(), add);
        bound(
            "video/live/gap_us",
            c.max_gap_us,
            pts.windows(2)
                .map(|p| p[1].abs_diff(p[0]))
                .max()
                .unwrap_or(0),
            add,
        );
        if live.changes < c.min_changes {
            add(
                "video/live/changes",
                format!(">= {}", c.min_changes),
                live.changes.to_string(),
            )
        }
    }
}

pub fn compare(spec: &Video, x: &Take, y: &Take, add: &mut Report) -> Result<()> {
    check(spec, y, add);
    let a = &x.clip.stream;
    let b = &y.clip.stream;
    exact("video/pixel_format", &a.pixel_format, &b.pixel_format, add);
    exact("video/color_primaries", &a.primaries, &b.primaries, add);
    exact("video/color_transfer", &a.transfer, &b.transfer, add);
    bound(
        "video/duration_delta_us",
        spec.max_pts_us,
        a.duration_us.abs_diff(b.duration_us),
        add,
    );
    bound(
        "video/pts_delta_us",
        spec.max_pts_us,
        a.pts_us
            .iter()
            .zip(&b.pts_us)
            .map(|(x, y)| x.abs_diff(*y))
            .max()
            .unwrap_or(0),
        add,
    );
    bound(
        "video/render_delta",
        spec.max_pixel_delta.into(),
        error(&decode(&x.clip.rgb)?, &decode(&y.clip.rgb)?).into(),
        add,
    );
    bound(
        "video/seek_delta",
        spec.max_pixel_delta.into(),
        error(&decode(&x.seek)?, &decode(&y.seek)?).into(),
        add,
    );
    bound(
        "video/sync/offset_delta_us",
        spec.max_offset_us,
        x.measured
            .offsets_us
            .iter()
            .zip(&y.measured.offsets_us)
            .map(|(x, y)| x.abs_diff(*y))
            .max()
            .unwrap_or(0),
        add,
    );
    if let (Some(dx), Some(dy)) = (x.measured.drift_us, y.measured.drift_us) {
        bound(
            "video/sync/drift_delta_us",
            spec.max_drift_us,
            dx.abs_diff(dy),
            add,
        );
    }
    Ok(())
}
