use super::model::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct RenderSpec {
    pub output: String,
    pub width: usize,
    pub height: usize,
    pub color_space: String,
    pub max_pixel_delta: u8,
    pub max_mean_delta: u8,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_top_rgba: Option<[u8; 4]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_bottom_rgba: Option<[u8; 4]>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct ComputeSpec {
    pub output: String,
    pub count: usize,
    pub max_abs_e6: u32,
    pub reason: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_first_e6: Option<i64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_last_e6: Option<i64>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct TypographySpec {
    pub output: String,
    pub bitmap_output: String,
    pub width: usize,
    pub height: usize,
    pub max_pixel_delta: u8,
    pub expected_font: Option<String>,
    pub max_advance_delta: u32,
    #[serde(default)]
    pub allow_fallback: bool,
    pub reason: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render: Option<RenderSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute: Option<ComputeSpec>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typography: Option<TypographySpec>,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct RenderObs {
    pub width: usize,
    pub height: usize,
    pub color_space: String,
    pub rgba: String,
    pub sha256: String,
    pub mean_rgba: [u8; 4],
    pub top_rgba: [u8; 4],
    pub bottom_rgba: [u8; 4],
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct ComputeObs {
    pub count: usize,
    pub values_e6: Vec<i64>,
    pub sha256: String,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct TypographyObs {
    pub requested_font: String,
    pub resolved_font: String,
    pub fallback_used: bool,
    pub missing_glyphs: u32,
    pub glyph_count: u32,
    pub advances: Vec<i32>,
    pub bitmap_sha256: String,
    pub bitmap: String,
    pub font_sha256: String,
    pub ink_pixels: usize,
}

#[derive(Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub render: Option<RenderObs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub compute: Option<ComputeObs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub typography: Option<TypographyObs>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FontMetadata {
    requested_font: String,
    font_file: String,
    missing_glyphs: u32,
    advances: Vec<i32>,
}

fn font_family(data: &[u8]) -> Result<String> {
    let word = |p: usize| -> Result<usize> {
        Ok(u16::from_be_bytes(data.get(p..p + 2).context("short font")?.try_into()?) as usize)
    };
    ensure!(
        data.starts_with(b"\x00\x01\x00\x00") || data.starts_with(b"OTTO"),
        "expected TrueType or OpenType font"
    );
    for i in 0..word(4)? {
        let p = 12 + i * 16;
        if data.get(p..p + 4) != Some(b"name") {
            continue;
        }
        let base = u32::from_be_bytes(
            data.get(p + 8..p + 12)
                .context("short font directory")?
                .try_into()?,
        ) as usize;
        let strings = base + word(base + 4)?;
        for j in 0..word(base + 2)? {
            let row = base + 6 + j * 12;
            if matches!(word(row)?, 0 | 3) && word(row + 6)? == 1 {
                let offset = strings + word(row + 10)?;
                let raw = data
                    .get(offset..offset + word(row + 8)?)
                    .context("invalid font name")?;
                ensure!(raw.len().is_multiple_of(2), "invalid UTF16 font name");
                return Ok(String::from_utf16(
                    &raw.as_chunks::<2>()
                        .0
                        .iter()
                        .map(|v| u16::from_be_bytes([v[0], v[1]]))
                        .collect::<Vec<_>>(),
                )?);
            }
        }
    }
    anyhow::bail!("missing Unicode font family")
}

fn verify_type(t: &TypographySpec, obs: &TypographyObs) -> Result<()> {
    let b = decode(&obs.bitmap)?;
    ensure!(
        b.len() == t.width * t.height
            && digest(&b) == obs.bitmap_sha256
            && obs.ink_pixels > 0
            && b.iter().filter(|v| **v != 0).count() == obs.ink_pixels
            && b.windows(2).any(|w| w[0] != w[1])
            && obs.font_sha256.len() == 64
            && obs.glyph_count > 0
            && obs.advances.len() == obs.glyph_count as usize
            && t.expected_font
                .as_ref()
                .is_none_or(|f| f == &obs.requested_font)
            && obs.fallback_used != obs.resolved_font.eq_ignore_ascii_case(&obs.requested_font),
        "invalid or blank typography bitmap or font evidence"
    );
    Ok(())
}

fn check_out(name: &str, seen: &mut BTreeSet<String>) -> Result<()> {
    id(name)?;
    safe_path(name)?;
    ensure!(
        seen.insert(name.to_ascii_lowercase()),
        "graphics outputs require unique filenames"
    );
    Ok(())
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("graphics") == c.steps.iter().any(|s| s.graphics.is_some()),
        "declare graphics observer and step contract together"
    );
    let mut seen: BTreeSet<String> = c.files.keys().map(|s| s.to_ascii_lowercase()).collect();
    for g in c.steps.iter().filter_map(|s| s.graphics.as_ref()) {
        ensure!(
            g.render.is_some() || g.compute.is_some() || g.typography.is_some(),
            "graphics contract requires render, compute or typography"
        );
        if let Some(r) = &g.render {
            check_out(&r.output, &mut seen)?;
            ensure!(
                (1..=512).contains(&r.width)
                    && (1..=512).contains(&r.height)
                    && r.width * r.height * 4 <= STREAM as usize
                    && matches!(r.color_space.as_str(), "srgb" | "linear")
                    && r.max_pixel_delta <= 64
                    && r.max_mean_delta <= 32
                    && !r.reason.trim().is_empty(),
                "invalid render contract or tolerance"
            );
        }
        if let Some(comp) = &g.compute {
            check_out(&comp.output, &mut seen)?;
            ensure!(
                (1..=65536).contains(&comp.count)
                    && comp.max_abs_e6 <= 100000
                    && !comp.reason.trim().is_empty(),
                "invalid compute contract or tolerance"
            );
        }
        if let Some(t) = &g.typography {
            check_out(&t.bitmap_output, &mut seen)?;
            ensure!(
                (1..=1024).contains(&t.width)
                    && (1..=1024).contains(&t.height)
                    && t.max_pixel_delta <= 96,
                "invalid typography bitmap contract"
            );
            check_out(&t.output, &mut seen)?;
            ensure!(
                t.max_advance_delta <= 1024 && !t.reason.trim().is_empty(),
                "invalid typography contract or tolerance"
            );
        }
    }
    Ok(())
}

pub fn prepare(s: &Step, work: &Path) -> Result<()> {
    let Some(g) = &s.graphics else {
        return Ok(());
    };
    for name in g
        .render
        .iter()
        .map(|v| &v.output)
        .chain(g.compute.iter().map(|v| &v.output))
        .chain(
            g.typography
                .iter()
                .flat_map(|v| [&v.output, &v.bitmap_output]),
        )
    {
        ensure!(
            matches!(work.join(name).symlink_metadata(), Err(e) if e.kind() == std::io::ErrorKind::NotFound),
            "expected fresh graphics output {name}"
        );
    }
    Ok(())
}

fn read_output(work: &Path, name: &str, tokens: &super::service::Tokens) -> Result<Vec<u8>> {
    let path = work.join(name);
    ensure!(
        path.symlink_metadata()
            .with_context(|| format!("missing graphics output {name}"))?
            .is_file(),
        "invalid graphics output {name}"
    );
    let data = read(&path, STREAM)?;
    tokens.check(&data)?;
    Ok(data)
}

fn summarize_render(r: &RenderSpec, bytes: &[u8]) -> Result<RenderObs> {
    let expected = r.width * r.height * 4;
    ensure!(
        bytes.len() == expected,
        "expected {expected} RGBA bytes, got {}",
        bytes.len()
    );
    let mut sum = [0u64; 4];
    let pixels = r.width * r.height;
    for px in bytes.as_chunks::<4>().0 {
        for i in 0..4 {
            sum[i] += u64::from(px[i]);
        }
    }
    let mean_rgba = [
        (sum[0] / pixels as u64) as u8,
        (sum[1] / pixels as u64) as u8,
        (sum[2] / pixels as u64) as u8,
        (sum[3] / pixels as u64) as u8,
    ];
    let row_bytes = r.width * 4;
    let top_row = (r.height / 4).min(r.height - 1);
    let bot_row = ((r.height * 3) / 4).min(r.height - 1);
    let mid_x = r.width / 2;
    let top_off = top_row * row_bytes + mid_x * 4;
    let bot_off = bot_row * row_bytes + mid_x * 4;
    let top_rgba = [
        bytes[top_off],
        bytes[top_off + 1],
        bytes[top_off + 2],
        bytes[top_off + 3],
    ];
    let bottom_rgba = [
        bytes[bot_off],
        bytes[bot_off + 1],
        bytes[bot_off + 2],
        bytes[bot_off + 3],
    ];
    Ok(RenderObs {
        width: r.width,
        height: r.height,
        color_space: r.color_space.clone(),
        rgba: encode(bytes),
        sha256: digest(bytes),
        mean_rgba,
        top_rgba,
        bottom_rgba,
    })
}

fn summarize_compute(c: &ComputeSpec, bytes: &[u8]) -> Result<ComputeObs> {
    ensure!(
        bytes.len() == c.count * 4,
        "expected {} compute bytes, got {}",
        c.count * 4,
        bytes.len()
    );
    let mut values_e6 = Vec::with_capacity(c.count);
    for chunk in bytes.as_chunks::<4>().0 {
        let f = f32::from_le_bytes(*chunk);
        ensure!(f.is_finite(), "non-finite compute output");
        values_e6.push((f64::from(f) * 1_000_000.0).round() as i64);
    }
    Ok(ComputeObs {
        count: c.count,
        values_e6,
        sha256: digest(bytes),
    })
}

pub fn observe(s: &Step, work: &Path, tokens: &super::service::Tokens) -> Result<Option<Capture>> {
    let Some(g) = &s.graphics else {
        return Ok(None);
    };
    let render = match &g.render {
        Some(r) => Some(summarize_render(r, &read_output(work, &r.output, tokens)?)?),
        None => None,
    };
    let compute = match &g.compute {
        Some(c) => Some(summarize_compute(
            c,
            &read_output(work, &c.output, tokens)?,
        )?),
        None => None,
    };
    let typography = match &g.typography {
        Some(t) => {
            let bytes = read_output(work, &t.output, tokens)?;
            let meta: FontMetadata = serde_json::from_slice(&bytes)
                .with_context(|| format!("parse typography output {}", t.output))?;
            let bitmap = read_output(work, &t.bitmap_output, tokens)?;
            let font = read(Path::new(&meta.font_file), 32 * STREAM)?;
            let resolved_font = font_family(&font)?;
            let requested_font = t.expected_font.clone().unwrap_or(meta.requested_font);
            let obs = TypographyObs {
                fallback_used: !resolved_font.eq_ignore_ascii_case(&requested_font),
                resolved_font,
                requested_font,
                missing_glyphs: meta.missing_glyphs,
                glyph_count: meta.advances.len() as u32,
                advances: meta.advances,
                bitmap_sha256: digest(&bitmap),
                font_sha256: digest(&font),
                bitmap: encode(&bitmap),
                ink_pixels: bitmap.iter().filter(|v| **v != 0).count(),
            };
            verify_type(t, &obs)?;
            Ok::<_, anyhow::Error>(Some(obs))
        }
        None => Ok(None),
    }?;
    Ok(Some(Capture {
        render,
        compute,
        typography,
    }))
}

pub fn validate(s: &Step, o: &Observation) -> Result<()> {
    ensure!(
        s.graphics.is_some() == o.graphics.is_some(),
        "missing or extra graphics observation"
    );
    let (Some(spec), Some(cap)) = (&s.graphics, &o.graphics) else {
        return Ok(());
    };
    ensure!(
        spec.render.is_some() == cap.render.is_some()
            && spec.compute.is_some() == cap.compute.is_some()
            && spec.typography.is_some() == cap.typography.is_some(),
        "incomplete graphics observation"
    );
    if let (Some(r), Some(obs)) = (&spec.render, &cap.render) {
        let bytes = decode(&obs.rgba)?;
        ensure!(
            obs.sha256 == digest(&bytes) && bytes.len() == obs.width * obs.height * 4,
            "corrupt render evidence"
        );
        let recomputed = summarize_render(r, &bytes)?;
        ensure!(
            recomputed.mean_rgba == obs.mean_rgba
                && recomputed.top_rgba == obs.top_rgba
                && recomputed.bottom_rgba == obs.bottom_rgba,
            "inconsistent render summary"
        );
    }
    if let (Some(c), Some(obs)) = (&spec.compute, &cap.compute) {
        ensure!(
            obs.count == c.count && obs.values_e6.len() == obs.count && obs.sha256.len() == 64,
            "inconsistent compute evidence"
        );
    }
    if let (Some(t), Some(obs)) = (&spec.typography, &cap.typography) {
        verify_type(t, obs)?;
        ensure!(
            !obs.requested_font.trim().is_empty()
                && !obs.resolved_font.trim().is_empty()
                && obs.advances.len() == obs.glyph_count as usize
                && obs.bitmap_sha256.len() == 64,
            "inconsistent typography evidence"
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

fn rgba_delta(a: [u8; 4], b: [u8; 4]) -> u8 {
    (0..4).map(|i| a[i].abs_diff(b[i])).max().unwrap_or(0)
}

pub fn diff(
    s: &Step,
    x: &Observation,
    y: &Observation,
    mut add: impl FnMut(&str, String, String),
) -> Result<()> {
    let (Some(spec), Some(left), Some(right)) = (&s.graphics, &x.graphics, &y.graphics) else {
        return Ok(());
    };
    if let (Some(r), Some(a), Some(b)) = (&spec.render, &left.render, &right.render) {
        if a.color_space != b.color_space {
            add(
                "graphics/render/color_space",
                a.color_space.clone(),
                b.color_space.clone(),
            );
        }
        if (a.width, a.height) != (b.width, b.height) {
            add(
                "graphics/render/dimensions",
                format!("{}x{}", a.width, a.height),
                format!("{}x{}", b.width, b.height),
            );
        } else {
            let ab = decode(&a.rgba)?;
            let bb = decode(&b.rgba)?;
            let mut max_d = 0u8;
            let mut worst = (0usize, 0usize);
            for (idx, (pa, pb)) in ab
                .as_chunks::<4>()
                .0
                .iter()
                .zip(bb.as_chunks::<4>().0.iter())
                .enumerate()
            {
                let d = rgba_delta(*pa, *pb);
                if d > max_d {
                    max_d = d;
                    worst = (idx % a.width, idx / a.width);
                }
            }
            if max_d > r.max_pixel_delta {
                add(
                    "graphics/render/pixels",
                    format!("delta <= {}", r.max_pixel_delta),
                    format!("delta {max_d} at ({}, {})", worst.0, worst.1),
                );
            }
            let mean_d = rgba_delta(a.mean_rgba, b.mean_rgba);
            if mean_d > r.max_mean_delta {
                add(
                    "graphics/render/mean",
                    format!("{:?} (delta <= {})", a.mean_rgba, r.max_mean_delta),
                    format!("{:?} (delta {mean_d})", b.mean_rgba),
                );
            }
        }
        if let Some(exp) = r.expect_top_rgba
            && rgba_delta(exp, b.top_rgba) > r.max_pixel_delta
        {
            add(
                "graphics/render/pixels",
                format!("top {exp:?}"),
                format!("top {:?}", b.top_rgba),
            );
        }
        if let Some(exp) = r.expect_bottom_rgba
            && rgba_delta(exp, b.bottom_rgba) > r.max_pixel_delta
        {
            add(
                "graphics/render/pixels",
                format!("bottom {exp:?}"),
                format!("bottom {:?}", b.bottom_rgba),
            );
        }
    }
    if let (Some(c), Some(a), Some(b)) = (&spec.compute, &left.compute, &right.compute) {
        if a.count != b.count {
            add(
                "graphics/compute/count",
                a.count.to_string(),
                b.count.to_string(),
            );
        } else {
            let mut max_err = 0u64;
            let mut worst_i = 0usize;
            for (i, (va, vb)) in a.values_e6.iter().zip(&b.values_e6).enumerate() {
                let err = va.abs_diff(*vb);
                if err > max_err {
                    max_err = err;
                    worst_i = i;
                }
            }
            if max_err > u64::from(c.max_abs_e6) {
                add(
                    "graphics/compute/value",
                    format!(
                        "index {worst_i} = {} (tol {})",
                        a.values_e6[worst_i], c.max_abs_e6
                    ),
                    format!("index {worst_i} = {}", b.values_e6[worst_i]),
                );
            }
        }
        if let (Some(exp), Some(got)) = (c.expect_first_e6, b.values_e6.first())
            && exp.abs_diff(*got) > u64::from(c.max_abs_e6)
        {
            add(
                "graphics/compute/value",
                format!("first {exp}"),
                format!("first {got}"),
            );
        }
        if let (Some(exp), Some(got)) = (c.expect_last_e6, b.values_e6.last())
            && exp.abs_diff(*got) > u64::from(c.max_abs_e6)
        {
            add(
                "graphics/compute/value",
                format!("last {exp}"),
                format!("last {got}"),
            );
        }
    }
    if let (Some(t), Some(a), Some(b)) = (&spec.typography, &left.typography, &right.typography) {
        let delta = decode(&a.bitmap)?
            .iter()
            .zip(decode(&b.bitmap)?)
            .map(|(x, y)| x.abs_diff(y))
            .max()
            .unwrap_or_default();
        if delta > t.max_pixel_delta {
            add(
                "graphics/typography/pixels",
                t.max_pixel_delta.to_string(),
                delta.to_string(),
            );
        }
        if !t.allow_fallback && (b.fallback_used || a.font_sha256 != b.font_sha256) {
            add(
                "graphics/typography/font_fallback",
                "false".into(),
                format!("true ({} -> {})", b.requested_font, b.resolved_font),
            );
        }
        if b.missing_glyphs > 0 {
            add(
                "graphics/typography/missing_glyphs",
                a.missing_glyphs.to_string(),
                b.missing_glyphs.to_string(),
            );
        }
        if a.glyph_count != b.glyph_count {
            add(
                "graphics/typography/glyph_count",
                a.glyph_count.to_string(),
                b.glyph_count.to_string(),
            );
        } else {
            let max_adv = a
                .advances
                .iter()
                .zip(&b.advances)
                .map(|(x, y)| x.abs_diff(*y))
                .max()
                .unwrap_or(0);
            if max_adv > t.max_advance_delta {
                add(
                    "graphics/typography/advance",
                    format!("delta <= {}", t.max_advance_delta),
                    format!("delta {max_adv}"),
                );
            }
        }
    }
    Ok(())
}

pub fn summary(e: &Evidence) -> Value {
    let mut rows = Vec::new();
    for (case, obs) in &e.observations {
        for o in obs {
            if let Some(g) = &o.graphics {
                rows.push(json!({
                    "case": case,"verification_mode":"harness_observed",
                    "step": o.step,
                    "render": g.render.as_ref().map(|r| json!({
                        "width": r.width,
                        "height": r.height,
                        "color_space": r.color_space,
                        "sha256": r.sha256,
                        "mean_rgba": r.mean_rgba,
                        "top_rgba": r.top_rgba,
                        "bottom_rgba": r.bottom_rgba,
                    })),
                    "compute": g.compute.as_ref().map(|c| json!({
                        "count": c.count,
                        "sha256": c.sha256,
                        "first_e6": c.values_e6.first(),
                        "last_e6": c.values_e6.last(),
                    })),
                    "typography": g.typography.as_ref().map(|t| json!({
                        "requested_font": t.requested_font,
                        "resolved_font": t.resolved_font,
                        "fallback_used": t.fallback_used,
                        "missing_glyphs": t.missing_glyphs,
                        "glyph_count": t.glyph_count,
                        "bitmap_sha256": t.bitmap_sha256,"ink_pixels":t.ink_pixels,"font_sha256":t.font_sha256,"advance_verification_mode":"app_reported",
                    })),
                }));
            }
        }
    }
    json!(rows)
}
