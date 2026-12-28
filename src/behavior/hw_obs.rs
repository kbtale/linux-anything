use super::model::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub output: String,
    pub print_output: String,
    pub scan_output: String,
    #[serde(default)]
    pub require_hid: bool,
    #[serde(default)]
    pub require_usb: bool,
    #[serde(default)]
    pub require_print: bool,
    #[serde(default)]
    pub require_scan: bool,
    #[serde(default)]
    pub require_disconnect_recovery: bool,
    #[serde(default)]
    pub require_denial_recovery: bool,
    pub max_reconnect_ms: u64,
    pub reason: String,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub device_model: String,
    pub driver_kind: String,
    pub hid_reports_ok: bool,
    pub usb_transfers_ok: bool,
    pub print_job_ok: bool,
    pub print_bytes: u32,
    pub scan_ok: bool,
    pub scan_sha256: String,
    pub disconnect_detected: bool,
    pub reconnected: bool,
    pub reconnect_ms: u64,
    pub denial_handled: bool,
    pub denial_recovered: bool,
    pub persisted_sha256: String,
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("hardware") == c.steps.iter().any(|s| s.hardware.is_some()),
        "declare hardware observer and step contract together"
    );
    let mut seen: BTreeSet<String> = c.files.keys().map(|s| s.to_ascii_lowercase()).collect();
    for spec in c.steps.iter().filter_map(|s| s.hardware.as_ref()) {
        for name in [&spec.print_output, &spec.scan_output] {
            id(name)?;
            safe_path(name)?;
            ensure!(
                seen.insert(name.to_ascii_lowercase()),
                "duplicate hardware output"
            );
        }
        id(&spec.output)?;
        safe_path(&spec.output)?;
        ensure!(
            seen.insert(spec.output.to_ascii_lowercase())
                && (1..=30000).contains(&spec.max_reconnect_ms)
                && !spec.reason.trim().is_empty(),
            "invalid hardware contract or missing reason"
        );
    }
    Ok(())
}

pub fn prepare(s: &Step, work: &Path) -> Result<()> {
    if let Some(c) = &s.hardware {
        for name in [&c.output, &c.print_output, &c.scan_output] {
            ensure!(
                !work.join(name).try_exists()?,
                "expected fresh hardware artifact {name}"
            );
        }
    }
    Ok(())
}

pub fn observe(
    s: &Step,
    work: &Path,
    tokens: &super::service::Tokens,
    mut cap: Capture,
) -> Result<Capture> {
    let c = s.hardware.as_ref().context("hardware contract")?;
    let take = |name: &str| -> Result<Vec<u8>> {
        let p = work.join(name);
        if !p.try_exists()? {
            return Ok(vec![]);
        }
        ensure!(p.symlink_metadata()?.is_file(), "invalid hardware artifact");
        let data = read(&p, STREAM)?;
        tokens.check(&data)?;
        Ok(data)
    };
    let print = take(&c.print_output)?;
    cap.print_bytes = print.len() as u32;
    cap.print_job_ok = print.starts_with(b"%!PS-Adobe-3.0\n")
        && print.ends_with(b"showpage\n%%EOF\n")
        && print.len() > 40;
    let scan = take(&c.scan_output)?;
    cap.scan_ok = scan
        .strip_prefix(b"P5\n16 16\n255\n")
        .is_some_and(|p| p.len() == 256 && p.windows(2).any(|w| w[0] != w[1]));
    cap.scan_sha256 = digest(&scan);
    cap.persisted_sha256 = digest(&take(&c.output)?);
    Ok(cap)
}

pub fn validate(s: &Step, o: &Observation) -> Result<()> {
    ensure!(
        s.hardware.is_some() == o.hardware.is_some(),
        "missing or extra hardware observation"
    );
    if let Some(cap) = &o.hardware {
        ensure!(
            !cap.device_model.trim().is_empty()
                && !cap.driver_kind.trim().is_empty()
                && cap.scan_sha256.len() == 64
                && cap.persisted_sha256.len() == 64,
            "invalid hardware evidence"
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

pub fn diff(
    s: &Step,
    x: &Observation,
    y: &Observation,
    mut add: impl FnMut(&str, String, String),
) -> Result<()> {
    let (Some(spec), Some(a), Some(b)) = (&s.hardware, &x.hardware, &y.hardware) else {
        return Ok(());
    };
    if spec.require_hid && !b.hid_reports_ok {
        add("hardware/hid", "true".into(), "false".into());
    }
    if spec.require_usb && !b.usb_transfers_ok {
        add("hardware/usb", "true".into(), "false".into());
    }
    if spec.require_print && (!b.print_job_ok || b.print_bytes == 0) {
        add(
            "hardware/print",
            "job_ok=true bytes>0".into(),
            format!("job_ok={} bytes={}", b.print_job_ok, b.print_bytes),
        );
    }
    if spec.require_scan && (!b.scan_ok || a.scan_sha256 != b.scan_sha256) {
        add(
            "hardware/scan",
            a.scan_sha256.clone(),
            format!("ok={} sha={}", b.scan_ok, b.scan_sha256),
        );
    }
    if spec.require_disconnect_recovery {
        if !b.disconnect_detected {
            add("hardware/disconnect", "true".into(), "false".into());
        }
        if !b.reconnected {
            add("hardware/reconnect", "true".into(), "false".into());
        }
        if b.reconnect_ms > spec.max_reconnect_ms {
            add(
                "hardware/reconnect_ms",
                format!("<= {}", spec.max_reconnect_ms),
                b.reconnect_ms.to_string(),
            );
        }
    }
    if spec.require_denial_recovery && (!b.denial_handled || !b.denial_recovered) {
        add(
            "hardware/denial",
            "handled=true recovered=true".into(),
            format!(
                "handled={} recovered={}",
                b.denial_handled, b.denial_recovered
            ),
        );
    }
    if a.persisted_sha256 != b.persisted_sha256 {
        add(
            "hardware/persisted_data",
            a.persisted_sha256.clone(),
            b.persisted_sha256.clone(),
        );
    }
    Ok(())
}

pub fn summary(e: &Evidence) -> Value {
    let mut rows = Vec::new();
    for (case, obs) in &e.observations {
        for o in obs {
            if let Some(hw) = &o.hardware {
                rows.push(json!({
                    "case": case,"verification_mode":"harness_observed",
                    "step": o.step,
                    "device_model": hw.device_model,
                    "driver_kind": hw.driver_kind,
                    "hid_reports_ok": hw.hid_reports_ok,
                    "usb_transfers_ok": hw.usb_transfers_ok,
                    "print_job_ok": hw.print_job_ok,
                    "print_bytes": hw.print_bytes,
                    "scan_ok": hw.scan_ok,"scan_sha256":hw.scan_sha256,
                    "disconnect_detected": hw.disconnect_detected,
                    "reconnected": hw.reconnected,
                    "reconnect_ms": hw.reconnect_ms,
                    "denial_handled": hw.denial_handled,
                    "denial_recovered": hw.denial_recovered,
                    "persisted_sha256": hw.persisted_sha256,
                }));
            }
        }
    }
    json!(rows)
}
