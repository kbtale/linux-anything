use super::{model::*, storage, verdict};
use anyhow::{Context, Result, ensure};
use serde_json::{Value, json};
use std::{collections::BTreeMap, path::Path};

fn pixels(a: &[u8], b: &[u8], width: usize, tolerance: u8) -> (Value, Vec<u8>) {
    let (mut left, mut top, mut right, mut bottom) = (width, a.len(), 0, 0);
    let (mut changed, mut beyond, mut peak) = (0, 0, 0);
    let mut bins: [BTreeMap<u8, usize>; 3] = Default::default();
    let mut heat = Vec::with_capacity(a.len());
    for (i, (p, q)) in a
        .as_chunks::<3>()
        .0
        .iter()
        .zip(b.as_chunks::<3>().0.iter())
        .enumerate()
    {
        let mut delta = 0;
        for channel in 0..3 {
            let d = p[channel].abs_diff(q[channel]);
            *bins[channel].entry(d).or_default() += 1;
            delta = delta.max(d);
        }
        if delta != 0 {
            peak = peak.max(delta);
            changed += 1;
            beyond += usize::from(delta > tolerance);
            let (x, y) = (i % width, i / width);
            left = left.min(x);
            top = top.min(y);
            right = right.max(x);
            bottom = bottom.max(y);
            heat.extend([255, delta.saturating_mul(4), 32]);
        } else {
            heat.extend([9, 26, 47]);
        }
    }
    let bounds =
        (changed > 0).then(|| json!({"x":left,"y":top,"width":1+right-left,"height":1+bottom-top}));
    let hint = if changed == 0 {
        "identical"
    } else if changed == a.len() / 3 {
        "whole region changed"
    } else if peak <= 3 {
        "small channel shifts"
    } else if right - left < 3 || bottom - top < 3 {
        "thin edge or caret"
    } else {
        "localized rendering change"
    };
    (
        json!({"changed":changed,"outside_tolerance":beyond,"bounds":bounds,"peak":peak,"rgb_absolute_deltas":bins,"pattern":hint}),
        heat,
    )
}

pub(super) fn analyze(e: &Evidence, base: &Evidence, images: bool) -> Result<Value> {
    let mut rows = vec![];
    for case in &e.cases {
        for (s, step) in case.steps.iter().enumerate() {
            for (i, a) in step.actions.iter().enumerate() {
                let Some(r) = a.region() else { continue };
                let before = &base.observations[&case.id][s].desktop[i];
                let after = &e.observations[&case.id][s].desktop[i];
                let left = before.rgb.as_deref().context("missing original image")?;
                let right = after.rgb.as_deref().context("missing candidate image")?;
                let (mut stats, heat) = pixels(
                    &r.rgb(left)?,
                    &r.rgb(right)?,
                    r.width as usize,
                    r.channel_tolerance,
                );
                stats["passed"] = json!(r.difference(left, right)?.is_none());
                stats["case"] = json!(case.id);
                stats["step"] = json!(s + 1);
                stats["action"] = json!(i + 1);
                stats["target"] = json!(before.name);
                stats["region"] = json!(r);
                if images {
                    stats["images"] = json!([left, right, encode(&heat)]);
                }
                rows.push(stats)
            }
        }
    }
    Ok(
        json!({"source_environment":base.rendering,"candidate_environment":e.rendering,"regions":rows}),
    )
}

pub(super) fn run(name: Option<&str>, out: Option<&Path>) -> Result<(u8, Value)> {
    let run = match name {
        Some(id) => id.to_owned(),
        None => storage::last()?,
    };
    let e = storage::load(&run)?;
    let base = storage::load(e.baseline.as_deref().context("expected replay")?)?;
    let (code, diff) = verdict(&e, &base)?;
    let mut value = analyze(&e, &base, out.is_some())?;
    ensure!(
        value["regions"].as_array().is_some_and(|r| !r.is_empty()),
        "replay has no visual observations"
    );
    value["run"] = json!(run);
    value["comparison"] = diff["status"].clone();
    if let Some(path) = out {
        storage::write(path, html(&value)?.as_bytes(), false)?;
        for region in value["regions"].as_array_mut().unwrap() {
            region.as_object_mut().unwrap().remove("images");
        }
    }
    Ok((code, value))
}

pub(super) fn html(value: &Value) -> Result<String> {
    let data = serde_json::to_string(value)?
        .replace('<', "\\u003c")
        .replace('>', "\\u003e")
        .replace('&', "\\u0026");
    Ok(include_str!("comparison.html").replacen("DATA_JSON", &data, 1))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn a_single_pixel_stays_visible_with_any_tolerance() {
        let mut b = [0; 18];
        b[14] = 1;
        let (row, heat) = pixels(&[0; 18], &b, 3, 0);
        assert_eq!(row["bounds"], json!({"x":1,"y":1,"width":1,"height":1}));
        assert_eq!(row["outside_tolerance"], 1);
        assert_eq!(row["rgb_absolute_deltas"][2]["1"], 1);
        assert_eq!(heat[12], 255);
        let (row, _) = pixels(&[0; 18], &b, 3, 1);
        assert_eq!(row["outside_tolerance"], 0);
        assert_eq!(row["changed"], 1);
        assert!(pixels(&b, &b, 3, 0).0["bounds"].is_null());
    }
    #[test]
    fn report_treats_labels_as_data() {
        let doc = html(&json!({"title":"</script><img onerror=alert(1)>"})).unwrap();
        assert!(!doc.contains("<img onerror"));
        assert!(doc.contains("\\u003c/script"));
    }
}
