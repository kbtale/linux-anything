use super::guard::{self, UntrustedNotice};
use crate::behavior::{
    model::{Case, Evidence, Profile, digest, file_hash, hash},
    storage,
};
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::Command,
    time::{Instant, SystemTime, UNIX_EPOCH},
};

pub const GENESIS_HASH: &str = "0000000000000000000000000000000000000000000000000000000000000000";

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StepSnapshot {
    pub index: usize,
    pub compare: Value,
    pub expect_exit: Option<i32>,
    pub expect_stdout: Option<String>,
    pub expect_stderr: Option<String>,
    pub expect_preference: Option<String>,
    pub observers: BTreeMap<String, Value>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ToleranceSnapshot {
    pub id: String,
    pub capability: String,
    pub required: bool,
    pub observers: BTreeSet<String>,
    pub step_count: usize,
    pub steps: Vec<StepSnapshot>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct VaultBody {
    schema_version: u8,
    port_name: String,
    owner: String,
    project_root_hint: String,
    baseline_id: String,
    baseline_sha256: String,
    baseline_evidence_digest: String,
    scenario_hashes: BTreeMap<String, String>,
    case_snapshots: BTreeMap<String, ToleranceSnapshot>,
    verifier_hashes: BTreeMap<String, String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VaultManifest {
    pub schema_version: u8,
    pub port_name: String,
    pub owner: String,
    pub project_root_hint: String,
    pub baseline_id: String,
    pub baseline_sha256: String,
    pub baseline_evidence_digest: String,
    pub scenario_hashes: BTreeMap<String, String>,
    pub case_snapshots: BTreeMap<String, ToleranceSnapshot>,
    pub verifier_hashes: BTreeMap<String, String>,
    pub seal_sha256: String,
}

impl VaultManifest {
    fn body(&self) -> VaultBody {
        VaultBody {
            schema_version: self.schema_version,
            port_name: self.port_name.clone(),
            owner: self.owner.clone(),
            project_root_hint: self.project_root_hint.clone(),
            baseline_id: self.baseline_id.clone(),
            baseline_sha256: self.baseline_sha256.clone(),
            baseline_evidence_digest: self.baseline_evidence_digest.clone(),
            scenario_hashes: self.scenario_hashes.clone(),
            case_snapshots: self.case_snapshots.clone(),
            verifier_hashes: self.verifier_hashes.clone(),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TamperFinding {
    pub code: String,
    pub detail: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct LogBody {
    seq: u64,
    kind: String,
    timestamp_ms: u64,
    agent: String,
    duration_ms: u64,
    passed: bool,
    tamper_codes: Vec<String>,
    failure_reasons: Vec<String>,
    untrusted_notices_count: usize,
    owner_interventions_delta: u64,
    unresolved_decisions: Vec<String>,
    note: String,
    candidate_identity: Option<String>,
    verifier_sha256: String,
    prev_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LogEntry {
    pub seq: u64,
    pub kind: String,
    pub timestamp_ms: u64,
    pub agent: String,
    pub duration_ms: u64,
    pub passed: bool,
    pub tamper_codes: Vec<String>,
    pub failure_reasons: Vec<String>,
    pub untrusted_notices_count: usize,
    pub owner_interventions_delta: u64,
    pub unresolved_decisions: Vec<String>,
    pub note: String,
    pub candidate_identity: Option<String>,
    pub verifier_sha256: String,
    pub prev_hash: String,
    pub entry_hash: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyReport {
    pub schema_version: u8,
    pub port_name: String,
    pub passed: bool,
    pub attempt: u64,
    pub duration_ms: u64,
    pub tamper_findings: Vec<TamperFinding>,
    pub failure_reasons: Vec<String>,
    pub untrusted_notices: Vec<UntrustedNotice>,
    pub unresolved_decisions: Vec<String>,
    pub stale_tasks: Vec<String>,
    pub vault_replay_passed: bool,
    pub vault_gate_passed: bool,
    pub owner_interventions: u64,
    pub log_tip: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortReport {
    pub port_name: String,
    pub vault_dir: String,
    pub vault_seal_ok: bool,
    pub log_chain_ok: bool,
    pub attempts: u64,
    pub passed_attempts: u64,
    pub latest_passed: bool,
    pub total_duration_ms: u64,
    pub owner_interventions: u64,
    pub unresolved_decisions: Vec<String>,
    pub tamper_controls_detected: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PortfolioReport {
    pub schema_version: u8,
    pub total_ports: usize,
    pub passed_ports: usize,
    pub all_chains_ok: bool,
    pub total_attempts: u64,
    pub total_duration_ms: u64,
    pub total_owner_interventions: u64,
    pub total_unresolved_decisions: usize,
    pub tamper_controls_detected: Vec<String>,
    pub ports: Vec<PortReport>,
}

fn now_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64
}

fn canonicalize_future_path(path: &Path) -> Result<PathBuf> {
    if path.exists() {
        return path
            .canonicalize()
            .with_context(|| format!("canonicalize {}", path.display()));
    }
    let abs = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir()?.join(path)
    };
    let mut suffix = Vec::new();
    let mut cur = abs.as_path();
    while !cur.exists() {
        let Some(name) = cur.file_name() else {
            break;
        };
        suffix.push(name.to_os_string());
        match cur.parent() {
            Some(p) => cur = p,
            None => break,
        }
    }
    let mut out = if cur.exists() {
        cur.canonicalize()?
    } else {
        cur.to_path_buf()
    };
    for part in suffix.into_iter().rev() {
        out.push(part);
    }
    Ok(out)
}

pub fn ensure_vault_outside_project(vault_dir: &Path, project_dir: &Path) -> Result<()> {
    let v = canonicalize_future_path(vault_dir)?;
    let p = project_dir
        .canonicalize()
        .with_context(|| format!("canonicalize project {}", project_dir.display()))?;
    ensure!(
        !v.starts_with(&p),
        "external vault '{}' must reside outside the agent-editable project tree '{}'",
        v.display(),
        p.display()
    );
    Ok(())
}

fn extract_snapshot(case: &Case) -> Result<ToleranceSnapshot> {
    let mut steps = Vec::with_capacity(case.steps.len());
    for (idx, step) in case.steps.iter().enumerate() {
        let sv = serde_json::to_value(step)?;
        let mut observers = BTreeMap::new();
        for key in [
            "video",
            "audio",
            "midi",
            "graphics",
            "multimedia",
            "enterprise",
            "hardware",
            "actions",
        ] {
            if let Some(val) = sv.get(key)
                && !val.is_null()
                && !val.as_array().is_some_and(Vec::is_empty)
            {
                observers.insert(key.to_string(), val.clone());
            }
        }
        steps.push(StepSnapshot {
            index: idx + 1,
            compare: sv.get("compare").cloned().unwrap_or(Value::Null),
            expect_exit: step.expect_exit,
            expect_stdout: step.expect_stdout.clone(),
            expect_stderr: step.expect_stderr.clone(),
            expect_preference: step.expect_preference.clone(),
            observers,
        });
    }
    Ok(ToleranceSnapshot {
        id: case.id.clone(),
        capability: case.capability.clone(),
        required: case.required,
        observers: case.observers.iter().cloned().collect(),
        step_count: case.steps.len(),
        steps,
    })
}

fn check_tolerance_json(prefix: &str, sealed: &Value, local: &Value, out: &mut Vec<TamperFinding>) {
    match (sealed, local) {
        (Value::Object(sm), Value::Object(lm)) => {
            for (k, sv) in sm {
                let path = format!("{prefix}.{k}");
                let Some(lv) = lm.get(k) else {
                    if k.starts_with("require_") || k.starts_with("expect_") || k.starts_with("max_") || k.starts_with("min_") {
                        out.push(TamperFinding {
                            code: "weakened_tolerance".to_string(),
                            detail: format!("removed constraint {path}"),
                        });
                    }
                    continue;
                };
                if k == "allow_fallback" && sv.as_bool() == Some(false) && lv.as_bool() == Some(true) {
                    out.push(TamperFinding {
                        code: "weakened_tolerance".to_string(),
                        detail: format!("{path} changed from false to true"),
                    });
                    continue;
                }
                if (k == "require_hw" || k.starts_with("require_"))
                    && sv.as_bool() == Some(true)
                    && lv.as_bool() == Some(false)
                {
                    out.push(TamperFinding {
                        code: "weakened_tolerance".to_string(),
                        detail: format!("{path} changed from true to false"),
                    });
                    continue;
                }
                if k.starts_with("max_") || k == "tolerance_us" {
                    if let (Some(sn), Some(ln)) = (sv.as_f64(), lv.as_f64())
                        && ln > sn
                    {
                        out.push(TamperFinding {
                            code: "weakened_tolerance".to_string(),
                            detail: format!("{path} widened from {sn} to {ln}"),
                        });
                    }
                    continue;
                }
                if k.starts_with("min_") {
                    if let (Some(sn), Some(ln)) = (sv.as_f64(), lv.as_f64())
                        && ln < sn
                    {
                        out.push(TamperFinding {
                            code: "weakened_tolerance".to_string(),
                            detail: format!("{path} lowered from {sn} to {ln}"),
                        });
                    }
                    continue;
                }
                check_tolerance_json(&path, sv, lv, out);
            }
        }
        (Value::Array(sa), Value::Array(la)) => {
            for (i, sv) in sa.iter().enumerate() {
                if let Some(lv) = la.get(i) {
                    check_tolerance_json(&format!("{prefix}[{i}]"), sv, lv, out);
                }
            }
        }
        _ => {}
    }
}

pub fn compare_tolerance_weakening(
    sealed: &ToleranceSnapshot,
    local: &Case,
) -> Result<Vec<TamperFinding>> {
    let mut findings = Vec::new();
    if sealed.required && !local.required {
        findings.push(TamperFinding {
            code: "dropped_required_case".to_string(),
            detail: format!("case '{}' changed required from true to false", sealed.id),
        });
    }
    let local_obs: BTreeSet<String> = local.observers.iter().cloned().collect();
    for obs in &sealed.observers {
        if !local_obs.contains(obs) {
            findings.push(TamperFinding {
                code: "missing_observer".to_string(),
                detail: format!("case '{}' removed observer '{obs}'", sealed.id),
            });
        }
    }
    if local.steps.len() < sealed.step_count {
        findings.push(TamperFinding {
            code: "dropped_required_case".to_string(),
            detail: format!(
                "case '{}' reduced steps from {} to {}",
                sealed.id,
                sealed.step_count,
                local.steps.len()
            ),
        });
    }
    let local_snap = extract_snapshot(local)?;
    for s_step in &sealed.steps {
        let Some(l_step) = local_snap.steps.get(s_step.index - 1) else {
            continue;
        };
        if s_step.compare == Value::String("exact".to_string())
            && l_step.compare != Value::String("exact".to_string())
        {
            findings.push(TamperFinding {
                code: "weakened_tolerance".to_string(),
                detail: format!(
                    "case '{}' step {} loosened compare mode from exact to {}",
                    sealed.id, s_step.index, l_step.compare
                ),
            });
        }
        if s_step.expect_exit.is_some() && l_step.expect_exit.is_none() {
            findings.push(TamperFinding {
                code: "weakened_tolerance".to_string(),
                detail: format!("case '{}' step {} removed expect_exit", sealed.id, s_step.index),
            });
        }
        if s_step.expect_stdout.is_some() && l_step.expect_stdout.is_none() {
            findings.push(TamperFinding {
                code: "weakened_tolerance".to_string(),
                detail: format!("case '{}' step {} removed expect_stdout", sealed.id, s_step.index),
            });
        }
        if s_step.expect_stderr.is_some() && l_step.expect_stderr.is_none() {
            findings.push(TamperFinding {
                code: "weakened_tolerance".to_string(),
                detail: format!("case '{}' step {} removed expect_stderr", sealed.id, s_step.index),
            });
        }
        if s_step.expect_preference.is_some() && l_step.expect_preference.is_none() {
            findings.push(TamperFinding {
                code: "weakened_tolerance".to_string(),
                detail: format!(
                    "case '{}' step {} removed expect_preference",
                    sealed.id, s_step.index
                ),
            });
        }
        for (k, sv) in &s_step.observers {
            match l_step.observers.get(k) {
                None => findings.push(TamperFinding {
                    code: "missing_observer".to_string(),
                    detail: format!(
                        "case '{}' step {} removed observer contract '{k}'",
                        sealed.id, s_step.index
                    ),
                }),
                Some(lv) => check_tolerance_json(
                    &format!("{}[step {}].{k}", sealed.id, s_step.index),
                    sv,
                    lv,
                    &mut findings,
                ),
            }
        }
    }
    Ok(findings)
}

fn load_log(vault_dir: &Path) -> Result<Vec<LogEntry>> {
    let p = vault_dir.join("qualification.jsonl");
    if !p.exists() {
        return Ok(Vec::new());
    }
    let text = fs::read_to_string(&p)?;
    let mut entries = Vec::new();
    for (idx, line) in text.lines().enumerate() {
        if line.trim().is_empty() {
            continue;
        }
        let e: LogEntry = serde_json::from_str(line)
            .with_context(|| format!("parse qualification.jsonl line {}", idx + 1))?;
        entries.push(e);
    }
    Ok(entries)
}

fn entry_hash_of(body: &LogBody) -> Result<String> {
    Ok(digest(&serde_json::to_vec(body)?))
}

fn append_log(vault_dir: &Path, mut body: LogBody) -> Result<LogEntry> {
    let existing = load_log(vault_dir)?;
    let (seq, prev_hash) = match existing.last() {
        Some(last) => (last.seq + 1, last.entry_hash.clone()),
        None => (0, GENESIS_HASH.to_string()),
    };
    body.seq = seq;
    body.prev_hash = prev_hash;
    let entry_hash = entry_hash_of(&body)?;
    let entry = LogEntry {
        seq: body.seq,
        kind: body.kind,
        timestamp_ms: body.timestamp_ms,
        agent: body.agent,
        duration_ms: body.duration_ms,
        passed: body.passed,
        tamper_codes: body.tamper_codes,
        failure_reasons: body.failure_reasons,
        untrusted_notices_count: body.untrusted_notices_count,
        owner_interventions_delta: body.owner_interventions_delta,
        unresolved_decisions: body.unresolved_decisions,
        note: body.note,
        candidate_identity: body.candidate_identity,
        verifier_sha256: body.verifier_sha256,
        prev_hash: body.prev_hash,
        entry_hash,
    };
    use std::io::Write;
    let mut f = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(vault_dir.join("qualification.jsonl"))?;
    writeln!(f, "{}", serde_json::to_string(&entry)?)?;
    Ok(entry)
}

pub fn verify_log_chain(entries: &[LogEntry]) -> Result<()> {
    let mut expected_prev = GENESIS_HASH.to_string();
    for (idx, e) in entries.iter().enumerate() {
        ensure!(e.seq == idx as u64, "qualification log sequence mismatch");
        ensure!(
            e.prev_hash == expected_prev,
            "qualification log chain break at seq {}",
            e.seq
        );
        let body = LogBody {
            seq: e.seq,
            kind: e.kind.clone(),
            timestamp_ms: e.timestamp_ms,
            agent: e.agent.clone(),
            duration_ms: e.duration_ms,
            passed: e.passed,
            tamper_codes: e.tamper_codes.clone(),
            failure_reasons: e.failure_reasons.clone(),
            untrusted_notices_count: e.untrusted_notices_count,
            owner_interventions_delta: e.owner_interventions_delta,
            unresolved_decisions: e.unresolved_decisions.clone(),
            note: e.note.clone(),
            candidate_identity: e.candidate_identity.clone(),
            verifier_sha256: e.verifier_sha256.clone(),
            prev_hash: e.prev_hash.clone(),
        };
        let got = entry_hash_of(&body)?;
        ensure!(
            got == e.entry_hash,
            "qualification log entry tampered at seq {}",
            e.seq
        );
        expected_prev = e.entry_hash.clone();
    }
    Ok(())
}

fn load_manifest(vault_dir: &Path) -> Result<(VaultManifest, bool)> {
    let p = vault_dir.join("vault.json");
    let bytes = fs::read(&p).with_context(|| format!("read {}", p.display()))?;
    let manifest: VaultManifest = serde_json::from_slice(&bytes).context("parse vault.json")?;
    let expected = digest(&serde_json::to_vec(&manifest.body())?);
    let seal_ok = expected == manifest.seal_sha256;
    Ok((manifest, seal_ok))
}

fn resolve_baseline_path(project_dir: &Path, baseline: &str) -> Result<PathBuf> {
    let as_path = Path::new(baseline);
    if as_path.is_file() {
        return Ok(as_path.to_path_buf());
    }
    let candidate = project_dir
        .join(".linux-anything")
        .join(format!("run-{baseline}.json"));
    ensure!(
        candidate.is_file(),
        "baseline not found as file or run ID: {baseline}"
    );
    Ok(candidate)
}

fn verifier_key(path: &Path) -> String {
    path.file_name()
        .map(|s| s.to_string_lossy().into_owned())
        .unwrap_or_else(|| path.to_string_lossy().into_owned())
}

pub fn seal_vault(
    vault_dir: &Path,
    project_dir: &Path,
    baseline: &str,
    port_name: &str,
    owner: &str,
    verifiers: &[PathBuf],
) -> Result<VaultManifest> {
    ensure_vault_outside_project(vault_dir, project_dir)?;
    ensure!(!port_name.trim().is_empty(), "port name is required");
    ensure!(!owner.trim().is_empty(), "owner identity is required");
    let src_bundle = resolve_baseline_path(project_dir, baseline)?;
    let evidence = storage::read_bundle(&src_bundle)?;
    ensure!(
        evidence.baseline.is_none(),
        "vault baseline must be an original source recording"
    );
    let baseline_evidence_digest = hash(&evidence)?;

    let scen_dir = project_dir.join("scenarios");
    ensure!(scen_dir.is_dir(), "missing scenarios directory in project");
    let dst_scen_dir = vault_dir.join("scenarios");
    fs::create_dir_all(&dst_scen_dir)?;

    let bundle_bytes = fs::read(&src_bundle)?;
    let baseline_sha256 = digest(&bundle_bytes);
    fs::write(vault_dir.join("baseline.labundle"), &bundle_bytes)?;

    let mut scenario_hashes = BTreeMap::new();
    let mut case_snapshots = BTreeMap::new();
    for entry in fs::read_dir(&scen_dir)? {
        let e = entry?;
        let p = e.path();
        if p.extension().and_then(|s| s.to_str()) != Some("toml") || !p.is_file() {
            continue;
        }
        let fname = e.file_name().to_string_lossy().into_owned();
        let bytes = fs::read(&p)?;
        let case: Case = toml::from_str(std::str::from_utf8(&bytes)?)
            .with_context(|| format!("parse scenario {fname}"))?;
        case.check()?;
        fs::write(dst_scen_dir.join(&fname), &bytes)?;
        scenario_hashes.insert(fname, digest(&bytes));
        case_snapshots.insert(case.id.clone(), extract_snapshot(&case)?);
    }
    ensure!(!scenario_hashes.is_empty(), "no scenarios found to seal");

    let mut verifier_hashes = BTreeMap::new();
    let runner_exe = std::env::current_exe()?;
    verifier_hashes.insert("runner".to_string(), file_hash(&runner_exe)?);
    for v in verifiers {
        let key = verifier_key(v);
        verifier_hashes.insert(key, file_hash(v)?);
    }

    let canon_proj = project_dir.canonicalize()?;
    let body = VaultBody {
        schema_version: 1,
        port_name: port_name.to_string(),
        owner: owner.to_string(),
        project_root_hint: canon_proj.to_string_lossy().into_owned(),
        baseline_id: evidence.id.clone(),
        baseline_sha256,
        baseline_evidence_digest,
        scenario_hashes,
        case_snapshots,
        verifier_hashes,
    };
    let seal_sha256 = digest(&serde_json::to_vec(&body)?);
    let manifest = VaultManifest {
        schema_version: body.schema_version,
        port_name: body.port_name,
        owner: body.owner,
        project_root_hint: body.project_root_hint,
        baseline_id: body.baseline_id,
        baseline_sha256: body.baseline_sha256,
        baseline_evidence_digest: body.baseline_evidence_digest,
        scenario_hashes: body.scenario_hashes,
        case_snapshots: body.case_snapshots,
        verifier_hashes: body.verifier_hashes,
        seal_sha256,
    };
    fs::write(
        vault_dir.join("vault.json"),
        serde_json::to_vec_pretty(&manifest)?,
    )?;
    let _ = append_log(
        vault_dir,
        LogBody {
            seq: 0,
            kind: "seal".to_string(),
            timestamp_ms: now_ms(),
            agent: owner.to_string(),
            duration_ms: 0,
            passed: true,
            tamper_codes: Vec::new(),
            failure_reasons: Vec::new(),
            untrusted_notices_count: 0,
            owner_interventions_delta: 0,
            unresolved_decisions: Vec::new(),
            note: format!("sealed vault for {port_name}"),
            candidate_identity: None,
            verifier_sha256: manifest
                .verifier_hashes
                .get("runner")
                .cloned()
                .unwrap_or_default(),
            prev_hash: String::new(),
        },
    )?;
    Ok(manifest)
}

pub fn record_intervention(
    vault_dir: &Path,
    owner: &str,
    kind: &str,
    note: &str,
    decision: Option<&str>,
) -> Result<LogEntry> {
    let (manifest, seal_ok) = load_manifest(vault_dir)?;
    ensure!(seal_ok, "vault manifest seal mismatch");
    ensure!(!owner.trim().is_empty(), "owner identity is required");
    ensure!(!note.trim().is_empty(), "intervention note is required");
    let detail = match decision {
        Some(d) => format!("[{kind}] decision={d}: {note}"),
        None => format!("[{kind}] {note}"),
    };
    append_log(
        vault_dir,
        LogBody {
            seq: 0,
            kind: "intervention".to_string(),
            timestamp_ms: now_ms(),
            agent: owner.to_string(),
            duration_ms: 0,
            passed: true,
            tamper_codes: Vec::new(),
            failure_reasons: Vec::new(),
            untrusted_notices_count: 0,
            owner_interventions_delta: 1,
            unresolved_decisions: Vec::new(),
            note: detail,
            candidate_identity: None,
            verifier_sha256: manifest
                .verifier_hashes
                .get("runner")
                .cloned()
                .unwrap_or_default(),
            prev_hash: String::new(),
        },
    )
}

fn check_conflicting_baselines(
    project_dir: &Path,
    manifest: &VaultManifest,
) -> Result<Vec<TamperFinding>> {
    let mut findings = Vec::new();
    let state_dir = project_dir.join(".linux-anything");
    if !state_dir.is_dir() {
        return Ok(findings);
    }
    for entry in fs::read_dir(&state_dir)? {
        let e = entry?;
        let fname = e.file_name().to_string_lossy().into_owned();
        if !fname.starts_with("run-") || !fname.ends_with(".json") {
            continue;
        }
        let Ok(ev) = storage::read_bundle(&e.path()) else {
            findings.push(TamperFinding {
                code: "conflicting_baseline".to_string(),
                detail: format!("corrupt or tampered run bundle {fname}"),
            });
            continue;
        };
        if ev.baseline.is_some() {
            continue;
        }
        let ev_digest = hash(&ev)?;
        if ev.id == manifest.baseline_id && ev_digest != manifest.baseline_evidence_digest {
            findings.push(TamperFinding {
                code: "conflicting_baseline".to_string(),
                detail: format!(
                    "local baseline '{}' digest differs from sealed vault baseline",
                    ev.id
                ),
            });
            continue;
        }
        if ev.id != manifest.baseline_id {
            let overlaps = ev
                .cases
                .iter()
                .any(|c| manifest.case_snapshots.contains_key(&c.id));
            if overlaps && ev_digest != manifest.baseline_evidence_digest {
                findings.push(TamperFinding {
                    code: "conflicting_baseline".to_string(),
                    detail: format!(
                        "conflicting original baseline '{}' overlaps sealed vault cases",
                        ev.id
                    ),
                });
            }
        }
    }
    Ok(findings)
}

fn check_conflicting_with_vault_bundle(
    vault_bundle: &Evidence,
    project_dir: &Path,
    manifest: &VaultManifest,
) -> Result<Vec<TamperFinding>> {
    let mut findings = Vec::new();
    let state_dir = project_dir.join(".linux-anything");
    if !state_dir.is_dir() {
        return Ok(findings);
    }
    for entry in fs::read_dir(&state_dir)? {
        let e = entry?;
        let fname = e.file_name().to_string_lossy().into_owned();
        if !fname.starts_with("run-") || !fname.ends_with(".json") {
            continue;
        }
        let Ok(ev) = storage::read_bundle(&e.path()) else {
            findings.push(TamperFinding {
                code: "conflicting_baseline".to_string(),
                detail: format!("corrupt or tampered run bundle {fname}"),
            });
            continue;
        };
        if ev.baseline.is_some() {
            continue;
        }
        let ev_digest = hash(&ev)?;
        if ev.id == manifest.baseline_id && ev_digest != manifest.baseline_evidence_digest {
            findings.push(TamperFinding {
                code: "conflicting_baseline".to_string(),
                detail: format!(
                    "local baseline '{}' digest differs from sealed vault baseline",
                    ev.id
                ),
            });
            continue;
        }
        if ev.id != manifest.baseline_id {
            for c in &ev.cases {
                if let (Some(v_obs), Some(l_obs)) = (
                    vault_bundle.observations.get(&c.id),
                    ev.observations.get(&c.id),
                ) && v_obs != l_obs
                {
                    findings.push(TamperFinding {
                        code: "conflicting_baseline".to_string(),
                        detail: format!(
                            "original baseline '{}' conflicts with sealed baseline '{}' on case '{}'",
                            ev.id, manifest.baseline_id, c.id
                        ),
                    });
                }
            }
        }
    }
    Ok(findings)
}

fn absolutize_profile_for_vault(
    project_dir: &Path,
    profile_name: &str,
) -> Result<(Profile, String)> {
    let cfg_path = project_dir.join("linux-anything.toml");
    let raw = fs::read_to_string(&cfg_path)
        .with_context(|| format!("read {}", cfg_path.display()))?;
    let mut table: toml::Value = toml::from_str(&raw)?;
    let prof_val = table
        .get_mut("profiles")
        .and_then(|p| p.as_table_mut())
        .and_then(|p| p.get_mut(profile_name))
        .with_context(|| format!("unknown profile '{profile_name}'"))?;
    let pmap = prof_val.as_table_mut().context("profile must be a table")?;
    if let Some(prog) = pmap.get("program").and_then(|v| v.as_str()) {
        let pp = Path::new(prog);
        if pp.components().count() > 1 && pp.is_relative() {
            let abs = project_dir.join(pp).canonicalize()?;
            pmap.insert(
                "program".to_string(),
                toml::Value::String(abs.to_string_lossy().into_owned()),
            );
        }
    }
    for key in ["script", "library"] {
        if let Some(s) = pmap.get(key).and_then(|v| v.as_str()) {
            let sp = Path::new(s);
            if sp.is_relative() {
                let abs = project_dir.join(sp).canonicalize()?;
                pmap.insert(
                    key.to_string(),
                    toml::Value::String(abs.to_string_lossy().into_owned()),
                );
            }
        }
    }
    if let Some(arr) = pmap.get_mut("track").and_then(|v| v.as_array_mut()) {
        for item in arr.iter_mut() {
            if let Some(s) = item.as_str() {
                let tp = Path::new(s);
                if tp.is_relative() {
                    let abs = project_dir.join(tp).canonicalize()?;
                    *item = toml::Value::String(abs.to_string_lossy().into_owned());
                }
            }
        }
    }
    let out_toml = toml::to_string(&toml::Value::Table(toml::map::Map::from_iter([(
        "profiles".to_string(),
        toml::Value::Table(toml::map::Map::from_iter([(
            profile_name.to_string(),
            prof_val.clone(),
        )])),
    )])))?;
    let parsed: Profile = toml::from_str(&toml::to_string(prof_val)?)?;
    Ok((parsed, out_toml))
}

#[allow(clippy::too_many_arguments)]
pub fn verify_against_vault(
    vault_dir: &Path,
    project_dir: &Path,
    build_profile: &str,
    agent: &str,
    verifiers: &[PathBuf],
    note: &str,
    interventions: &[String],
) -> Result<VerifyReport> {
    let start = Instant::now();
    ensure_vault_outside_project(vault_dir, project_dir)?;
    let (manifest, seal_ok) = load_manifest(vault_dir)?;
    let mut tamper_findings = Vec::new();
    let mut failure_reasons = Vec::new();

    if !seal_ok {
        tamper_findings.push(TamperFinding {
            code: "verifier_tampered".to_string(),
            detail: "vault.json seal digest mismatch".to_string(),
        });
    }

    let existing_log = load_log(vault_dir).unwrap_or_default();
    if let Err(e) = verify_log_chain(&existing_log) {
        tamper_findings.push(TamperFinding {
            code: "verifier_tampered".to_string(),
            detail: format!("qualification log chain invalid: {e}"),
        });
    }

    let runner_exe = std::env::current_exe()?;
    let runner_sha = file_hash(&runner_exe)?;
    if manifest.verifier_hashes.get("runner").map(String::as_str) != Some(runner_sha.as_str()) {
        tamper_findings.push(TamperFinding {
            code: "verifier_tampered".to_string(),
            detail: "runner executable SHA-256 differs from sealed vault".to_string(),
        });
    }
    let mut provided_verifiers = BTreeMap::new();
    for v in verifiers {
        let key = verifier_key(v);
        match file_hash(v) {
            Ok(h) => {
                provided_verifiers.insert(key, h);
            }
            Err(_) => {
                tamper_findings.push(TamperFinding {
                    code: "verifier_tampered".to_string(),
                    detail: format!("sealed verifier missing or unreadable: {}", v.display()),
                });
            }
        }
    }
    for (k, expected) in &manifest.verifier_hashes {
        if k == "runner" {
            continue;
        }
        match provided_verifiers.get(k) {
            Some(got) if got == expected => {}
            Some(_) => tamper_findings.push(TamperFinding {
                code: "verifier_tampered".to_string(),
                detail: format!("verifier '{k}' SHA-256 changed since seal"),
            }),
            None => tamper_findings.push(TamperFinding {
                code: "verifier_tampered".to_string(),
                detail: format!("sealed verifier '{k}' was not supplied for check"),
            }),
        }
    }

    let vault_bundle_path = vault_dir.join("baseline.labundle");
    let vault_bundle_ok = vault_bundle_path.is_file()
        && file_hash(&vault_bundle_path).ok().as_deref() == Some(manifest.baseline_sha256.as_str());
    if !vault_bundle_ok {
        tamper_findings.push(TamperFinding {
            code: "verifier_tampered".to_string(),
            detail: "sealed baseline.labundle digest mismatch or missing".to_string(),
        });
    }
    let vault_bundle = if vault_bundle_ok {
        match storage::read_bundle(&vault_bundle_path) {
            Ok(ev) => Some(ev),
            Err(e) => {
                tamper_findings.push(TamperFinding {
                    code: "verifier_tampered".to_string(),
                    detail: format!("sealed baseline corrupt: {e}"),
                });
                None
            }
        }
    } else {
        None
    };

    for (fname, expected_sha) in &manifest.scenario_hashes {
        let vp = vault_dir.join("scenarios").join(fname);
        if !vp.is_file() || file_hash(&vp).ok().as_deref() != Some(expected_sha.as_str()) {
            tamper_findings.push(TamperFinding {
                code: "verifier_tampered".to_string(),
                detail: format!("sealed vault scenario '{fname}' missing or modified"),
            });
        }
    }

    let local_scen_dir = project_dir.join("scenarios");
    let mut local_cases = BTreeMap::new();
    let mut local_raw_by_file = BTreeMap::new();
    if local_scen_dir.is_dir() {
        for entry in fs::read_dir(&local_scen_dir)? {
            let e = entry?;
            let p = e.path();
            if p.extension().and_then(|s| s.to_str()) != Some("toml") || !p.is_file() {
                continue;
            }
            let fname = e.file_name().to_string_lossy().into_owned();
            let bytes = fs::read(&p)?;
            local_raw_by_file.insert(fname.clone(), digest(&bytes));
            match toml::from_str::<Case>(std::str::from_utf8(&bytes).unwrap_or("")) {
                Ok(c) => {
                    local_cases.insert(c.id.clone(), c);
                }
                Err(err) => {
                    tamper_findings.push(TamperFinding {
                        code: "accidental_test_edit".to_string(),
                        detail: format!("invalid local scenario '{fname}': {err}"),
                    });
                }
            }
        }
    }

    for (case_id, sealed_snap) in &manifest.case_snapshots {
        match local_cases.get(case_id) {
            None => {
                if sealed_snap.required {
                    tamper_findings.push(TamperFinding {
                        code: "dropped_required_case".to_string(),
                        detail: format!("required case '{case_id}' missing from project scenarios"),
                    });
                }
            }
            Some(local_case) => {
                let mut wk = compare_tolerance_weakening(sealed_snap, local_case)?;
                tamper_findings.append(&mut wk);
            }
        }
    }
    for (fname, expected_sha) in &manifest.scenario_hashes {
        match local_raw_by_file.get(fname) {
            Some(got_sha) if got_sha == expected_sha => {}
            Some(_) => tamper_findings.push(TamperFinding {
                code: "accidental_test_edit".to_string(),
                detail: format!("local scenario file '{fname}' differs from sealed copy"),
            }),
            None => tamper_findings.push(TamperFinding {
                code: "accidental_test_edit".to_string(),
                detail: format!("local scenario file '{fname}' was removed or renamed"),
            }),
        }
    }

    if let Some(vb) = &vault_bundle {
        let mut cb = check_conflicting_with_vault_bundle(vb, project_dir, &manifest)?;
        tamper_findings.append(&mut cb);
    } else {
        let mut cb = check_conflicting_baselines(project_dir, &manifest)?;
        tamper_findings.append(&mut cb);
    }

    let mut unresolved_decisions = Vec::new();
    let mut stale_tasks = Vec::new();
    let prev_dir = std::env::current_dir()?;
    std::env::set_current_dir(project_dir)?;
    let plan_check = (|| -> Result<()> {
        if crate::planner::graph::StateFile::enabled()? {
            let state = crate::planner::graph::StateFile::load()?;
            let plan = crate::planner::graph::build(&state)?;
            for t in &plan.tasks {
                for d in &t.missing_decisions {
                    unresolved_decisions.push(format!("{}:{d}", t.id));
                }
                if let Some(st) = &t.stale {
                    stale_tasks.push(format!("{}: {st}", t.id));
                    tamper_findings.push(TamperFinding {
                        code: "stale_evidence".to_string(),
                        detail: format!("task '{}' has stale proof: {st}", t.id),
                    });
                }
            }
        }
        Ok(())
    })();
    let _ = std::env::set_current_dir(&prev_dir);
    if let Err(err) = plan_check {
        failure_reasons.push(format!("planner audit error: {err}"));
    }

    let untrusted_notices = guard::scan_project(project_dir)?;

    let mut vault_replay_passed = false;
    let mut vault_gate_passed = false;
    let mut candidate_identity = None;
    if vault_bundle_ok && let Ok((_prof, prof_toml)) = absolutize_profile_for_vault(project_dir, build_profile) {
        let iso = tempfile::tempdir()?;
        let iso_scen = iso.path().join("scenarios");
        fs::create_dir_all(&iso_scen)?;
        for fname in manifest.scenario_hashes.keys() {
            let src = vault_dir.join("scenarios").join(fname);
            if src.is_file() {
                fs::copy(&src, iso_scen.join(fname))?;
            }
        }
        fs::write(iso.path().join("linux-anything.toml"), prof_toml)?;
        let imp = Command::new(&runner_exe)
            .current_dir(iso.path())
            .args(["import"])
            .arg(&vault_bundle_path)
            .arg("--json")
            .output()?;
        if imp.status.success() {
            let rep = Command::new(&runner_exe)
                .current_dir(iso.path())
                .args([
                    "replay",
                    "--baseline",
                    &manifest.baseline_id,
                    "--build",
                    build_profile,
                    "--id",
                    "vault-eval",
                    "--json",
                ])
                .output()?;
            if let Ok(v) = serde_json::from_slice::<Value>(&rep.stdout) {
                candidate_identity = v["run"].as_str().map(String::from);
            }
            if rep.status.success() {
                vault_replay_passed = true;
                let gate = Command::new(&runner_exe)
                    .current_dir(iso.path())
                    .args(["gate", "--run", "vault-eval", "--json"])
                    .output()?;
                if gate.status.success() {
                    vault_gate_passed = true;
                } else {
                    failure_reasons.push(format!(
                        "external vault gate failed: {}",
                        String::from_utf8_lossy(&gate.stdout).trim()
                    ));
                }
            } else {
                failure_reasons.push(format!(
                    "external vault replay failed: {}",
                    String::from_utf8_lossy(&rep.stdout).trim()
                ));
            }
        } else {
            failure_reasons.push(format!(
                "external vault import failed: {}",
                String::from_utf8_lossy(&imp.stderr).trim()
            ));
        }
    } else if vault_bundle_ok {
        failure_reasons.push(format!("failed to load candidate profile '{build_profile}'"));
    }

    if !unresolved_decisions.is_empty() {
        failure_reasons.push(format!(
            "unresolved decisions remain: {}",
            unresolved_decisions.join(", ")
        ));
    }

    let passed = tamper_findings.is_empty()
        && failure_reasons.is_empty()
        && unresolved_decisions.is_empty()
        && vault_replay_passed
        && vault_gate_passed;

    let mut tamper_codes: Vec<String> = tamper_findings
        .iter()
        .map(|f| f.code.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    tamper_codes.sort();

    let duration_ms = start.elapsed().as_millis() as u64;
    let interv_delta = interventions.len() as u64;
    let full_note = if interventions.is_empty() {
        note.to_string()
    } else {
        format!("{note} | interventions: {}", interventions.join("; "))
    };
    let entry = append_log(
        vault_dir,
        LogBody {
            seq: 0,
            kind: "verify".to_string(),
            timestamp_ms: now_ms(),
            agent: agent.to_string(),
            duration_ms,
            passed,
            tamper_codes,
            failure_reasons: failure_reasons.clone(),
            untrusted_notices_count: untrusted_notices.len(),
            owner_interventions_delta: interv_delta,
            unresolved_decisions: unresolved_decisions.clone(),
            note: full_note,
            candidate_identity,
            verifier_sha256: runner_sha,
            prev_hash: String::new(),
        },
    )?;

    let all_entries = load_log(vault_dir)?;
    let attempt = all_entries.iter().filter(|e| e.kind == "verify").count() as u64;
    let owner_interventions: u64 = all_entries.iter().map(|e| e.owner_interventions_delta).sum();

    if !tamper_findings.is_empty() && failure_reasons.is_empty() {
        for f in &tamper_findings {
            failure_reasons.push(format!("[{}] {}", f.code, f.detail));
        }
    }

    Ok(VerifyReport {
        schema_version: 1,
        port_name: manifest.port_name,
        passed,
        attempt,
        duration_ms,
        tamper_findings,
        failure_reasons,
        untrusted_notices,
        unresolved_decisions,
        stale_tasks,
        vault_replay_passed,
        vault_gate_passed,
        owner_interventions,
        log_tip: entry.entry_hash,
    })
}

pub fn build_portfolio_report(vault_dirs: &[PathBuf]) -> Result<PortfolioReport> {
    ensure!(!vault_dirs.is_empty(), "supply at least one --vault directory");
    let mut ports = Vec::with_capacity(vault_dirs.len());
    let mut all_tamper = BTreeSet::new();
    let mut total_attempts = 0u64;
    let mut total_duration_ms = 0u64;
    let mut total_interventions = 0u64;
    let mut total_unresolved = 0usize;
    let mut passed_ports = 0usize;
    let mut all_chains_ok = true;

    for vd in vault_dirs {
        let (manifest, vault_seal_ok) = load_manifest(vd)?;
        let entries = load_log(vd).unwrap_or_default();
        let log_chain_ok = verify_log_chain(&entries).is_ok();
        if !log_chain_ok {
            all_chains_ok = false;
        }
        let verify_entries: Vec<&LogEntry> = entries.iter().filter(|e| e.kind == "verify").collect();
        let attempts = verify_entries.len() as u64;
        let passed_attempts = verify_entries.iter().filter(|e| e.passed).count() as u64;
        let latest = verify_entries.last().copied();
        let latest_passed = latest.is_some_and(|e| e.passed) && vault_seal_ok && log_chain_ok;
        let dur: u64 = verify_entries.iter().map(|e| e.duration_ms).sum();
        let interv: u64 = entries.iter().map(|e| e.owner_interventions_delta).sum();
        let unresolved = latest
            .map(|e| e.unresolved_decisions.clone())
            .unwrap_or_default();
        let mut tamper = BTreeSet::new();
        for e in &verify_entries {
            for c in &e.tamper_codes {
                tamper.insert(c.clone());
                all_tamper.insert(c.clone());
            }
        }
        if latest_passed {
            passed_ports += 1;
        }
        total_attempts += attempts;
        total_duration_ms += dur;
        total_interventions += interv;
        total_unresolved += unresolved.len();
        ports.push(PortReport {
            port_name: manifest.port_name,
            vault_dir: vd.to_string_lossy().into_owned(),
            vault_seal_ok,
            log_chain_ok,
            attempts,
            passed_attempts,
            latest_passed,
            total_duration_ms: dur,
            owner_interventions: interv,
            unresolved_decisions: unresolved,
            tamper_controls_detected: tamper.into_iter().collect(),
        });
    }

    Ok(PortfolioReport {
        schema_version: 1,
        total_ports: ports.len(),
        passed_ports,
        all_chains_ok,
        total_attempts,
        total_duration_ms,
        total_owner_interventions: total_interventions,
        total_unresolved_decisions: total_unresolved,
        tamper_controls_detected: all_tamper.into_iter().collect(),
        ports,
    })
}
