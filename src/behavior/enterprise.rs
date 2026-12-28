use super::model::*;
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{collections::BTreeSet, path::Path};

#[derive(Deserialize, Serialize, PartialEq, Eq, Clone, Debug)]
#[serde(deny_unknown_fields)]
pub struct Contract {
    pub output: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expect_identity: Option<String>,
    #[serde(default)]
    pub require_denial_verified: bool,
    #[serde(default)]
    pub require_proxy_used: bool,
    #[serde(default)]
    pub require_async_io: bool,
    #[serde(default)]
    pub require_restart_persisted: bool,
    #[serde(default)]
    pub require_suspend_resumed: bool,
    #[serde(default)]
    pub require_locale_invariant: bool,
    #[serde(default)]
    pub require_com_xpc_boundary: bool,
    pub reason: String,
}

#[derive(Default, Deserialize, Serialize, PartialEq, Eq, Debug)]
#[serde(deny_unknown_fields)]
pub struct Capture {
    pub identity: String,
    pub auth_ok: bool,
    pub statuses: Vec<u16>,
    pub proxy_requests: u32,
    pub denial_status: u16,
    pub proxy_used: bool,
    pub proxy_url: String,
    pub async_ops_completed: u32,
    pub async_ops_expected: u32,
    pub restart_persisted: bool,
    pub suspend_resumed: bool,
    pub suspend_delta_ms: u64,
    pub locales_tested: Vec<String>,
    pub serialized_decimal: String,
    pub decimal_invariant: bool,
    pub boundary_protocol: String,
    pub boundary_ok: bool,
    pub persisted_sha256: String,
}

pub fn check(c: &Case) -> Result<()> {
    ensure!(
        c.observes("enterprise") == c.steps.iter().any(|s| s.enterprise.is_some()),
        "declare enterprise observer and step contract together"
    );
    let mut seen: BTreeSet<String> = c.files.keys().map(|s| s.to_ascii_lowercase()).collect();
    for spec in c.steps.iter().filter_map(|s| s.enterprise.as_ref()) {
        id(&spec.output)?;
        safe_path(&spec.output)?;
        ensure!(
            seen.insert(spec.output.to_ascii_lowercase()) && !spec.reason.trim().is_empty(),
            "enterprise contract requires unique output and reason"
        );
    }
    Ok(())
}

pub fn prepare(s: &Step, work: &Path) -> Result<()> {
    if let Some(c) = &s.enterprise {
        for name in [c.output.as_str(), "decimal.txt", "restored.bin"] {
            ensure!(
                !work.join(name).try_exists()?,
                "expected fresh enterprise artifact {name}"
            );
        }
    }
    Ok(())
}
pub fn sample(
    work: &Path,
    spec: &Contract,
    tokens: &super::service::Tokens,
) -> Result<(Vec<u8>, String, Vec<u8>)> {
    let take = |name: &str| -> Result<Vec<u8>> {
        let p = work.join(name);
        if !p.try_exists()? {
            return Ok(vec![]);
        }
        ensure!(
            p.symlink_metadata()?.is_file(),
            "invalid enterprise artifact"
        );
        let data = read(&p, STREAM)?;
        tokens.check(&data)?;
        Ok(data)
    };
    let decimal = take("decimal.txt")?;
    if work.join("decimal.txt").try_exists()? {
        std::fs::remove_file(work.join("decimal.txt"))?;
    }
    let restored = take("restored.bin")?;
    if work.join("restored.bin").try_exists()? {
        std::fs::remove_file(work.join("restored.bin"))?;
    }
    Ok((
        take(&spec.output)?,
        String::from_utf8(decimal).context("invalid decimal")?,
        restored,
    ))
}

pub fn validate(s: &Step, o: &Observation) -> Result<()> {
    ensure!(
        s.enterprise.is_some() == o.enterprise.is_some(),
        "missing or extra enterprise observation"
    );
    if let Some(cap) = &o.enterprise {
        ensure!(
            cap.auth_ok == cap.statuses.contains(&200)
                && (!cap.proxy_used || cap.proxy_requests > 0)
                && (cap.denial_status == 0 || cap.statuses.contains(&cap.denial_status))
                && (!cap.suspend_resumed || cap.boundary_ok && cap.suspend_delta_ms >= 30)
                && !cap.identity.trim().is_empty()
                && cap.persisted_sha256.len() == 64
                && cap.persisted_sha256.bytes().all(|b| b.is_ascii_hexdigit()),
            "invalid enterprise evidence"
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
    let (Some(spec), Some(a), Some(b)) = (&s.enterprise, &x.enterprise, &y.enterprise) else {
        return Ok(());
    };
    if !b.auth_ok
        || spec
            .expect_identity
            .as_ref()
            .is_some_and(|id| &b.identity != id)
    {
        add(
            "enterprise/auth",
            spec.expect_identity
                .clone()
                .unwrap_or_else(|| "auth_ok=true".into()),
            format!("identity={} auth_ok={}", b.identity, b.auth_ok),
        );
    }
    if spec.require_denial_verified && !matches!(b.denial_status, 401 | 403) {
        add(
            "enterprise/denial",
            "401 or 403".into(),
            b.denial_status.to_string(),
        );
    }
    if spec.require_proxy_used && !b.proxy_used {
        add(
            "enterprise/proxy",
            "proxy_used=true".into(),
            format!("proxy_used=false url={}", b.proxy_url),
        );
    }
    if spec.require_async_io
        && (b.async_ops_expected == 0 || b.async_ops_completed != b.async_ops_expected)
    {
        add(
            "enterprise/async_io",
            format!("{}/{}", b.async_ops_expected, b.async_ops_expected),
            format!("{}/{}", b.async_ops_completed, b.async_ops_expected),
        );
    }
    if spec.require_restart_persisted && !b.restart_persisted {
        add(
            "enterprise/restart",
            "restart_persisted=true".into(),
            "restart_persisted=false".into(),
        );
    }
    if spec.require_suspend_resumed && !b.suspend_resumed {
        add(
            "enterprise/power_suspend",
            "suspend_resumed=true".into(),
            format!("suspend_resumed=false delta_ms={}", b.suspend_delta_ms),
        );
    }
    if spec.require_locale_invariant && !b.decimal_invariant {
        add(
            "enterprise/locale",
            a.serialized_decimal.clone(),
            b.serialized_decimal.clone(),
        );
    }
    if spec.require_com_xpc_boundary && !b.boundary_ok {
        add(
            "enterprise/boundary",
            "boundary_ok=true".into(),
            format!("protocol={} ok=false", b.boundary_protocol),
        );
    }
    if a.persisted_sha256 != b.persisted_sha256 {
        add(
            "enterprise/persisted_data",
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
            if let Some(ent) = &o.enterprise {
                rows.push(json!({
                    "case": case,"verification_mode":"harness_observed",
                    "step": o.step,
                    "identity": ent.identity,
                    "auth_ok": ent.auth_ok,"auth_statuses":ent.statuses,"proxy_requests":ent.proxy_requests,
                    "denial_status": ent.denial_status,
                    "proxy_used": ent.proxy_used,
                    "async_ops_completed": ent.async_ops_completed,
                    "async_ops_expected": ent.async_ops_expected,
                    "restart_persisted": ent.restart_persisted,
                    "suspend_resumed": ent.suspend_resumed,
                    "locales_tested": ent.locales_tested,
                    "decimal_invariant": ent.decimal_invariant,
                    "boundary_protocol": ent.boundary_protocol,
                    "boundary_ok": ent.boundary_ok,
                    "persisted_sha256": ent.persisted_sha256,
                }));
            }
        }
    }
    json!(rows)
}
