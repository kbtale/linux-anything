pub mod firewall;

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use firewall::{FirewallState, TransferManifest};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(Subcommand)]
pub enum Action {
    #[command(
        about = "Manage a Two-Context Legal Firewall for clean-room reconstruction (Strategy 5)"
    )]
    Cleanroom {
        #[command(subcommand)]
        command: CleanroomCmd,
    },
}

#[derive(Subcommand)]
pub enum CleanroomCmd {
    #[command(about = "Initialize isolated dirty, clean and eval contexts with distinct roles")]
    Init {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        name: String,
        #[arg(long)]
        original: PathBuf,
        #[arg(long)]
        observer: String,
        #[arg(long)]
        implementer: String,
        #[arg(long)]
        evaluator: String,
    },
    #[command(about = "Stage an observed behavioral specification proposal in the dirty context")]
    Observe {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        spec: PathBuf,
        #[arg(long)]
        markdown: Option<PathBuf>,
        #[arg(long)]
        fixture: Vec<PathBuf>,
        #[arg(long)]
        marker: Vec<String>,
        #[arg(long)]
        revision: String,
    },
    #[command(about = "Run gateway contamination review and optionally transfer approved spec to clean context")]
    Review {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        reviewer: String,
        #[arg(long)]
        revision: String,
        #[arg(long, conflicts_with = "reject", required_unless_present = "reject")]
        approve: bool,
        #[arg(long, conflicts_with = "approve", required_unless_present = "approve")]
        reject: bool,
        #[arg(long)]
        note: String,
    },
    #[command(about = "Verify access log hash chain, role separation, clean workspace hygiene and optional ELF")]
    Audit {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        binary: Option<PathBuf>,
    },
    #[command(about = "Independently evaluate a clean-room candidate against public and withheld baselines")]
    Evaluate {
        #[arg(long)]
        dir: PathBuf,
        #[arg(long)]
        actor: String,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        candidate_project: PathBuf,
        #[arg(long, default_value = "linux")]
        build: String,
        #[arg(long)]
        withheld_baseline: Option<String>,
        #[arg(long)]
        withheld_project: Option<PathBuf>,
        #[arg(long)]
        binary: Option<PathBuf>,
    },
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Verdict {
    pub schema_version: u8,
    pub strategy: String,
    pub revision: String,
    pub evaluator: String,
    pub firewall_ok: bool,
    pub public_passed: bool,
    pub withheld_passed: bool,
    pub native_linux_verified: bool,
    pub windows_runtime_detected: bool,
    pub binary_path: Option<String>,
    pub binary_sha256: Option<String>,
    pub elf_needed: Vec<String>,
    pub public_detail: String,
    pub withheld_detail: String,
    pub passed: bool,
}

fn run_replay_and_gate(
    project: &Path,
    baseline: &str,
    build: &str,
    run_id: &str,
) -> Result<(bool, String)> {
    let exe = std::env::current_exe()?;
    let mut base_id = baseline.to_string();
    let base_path = Path::new(baseline);
    if base_path.is_file() {
        let imp = Command::new(&exe)
            .current_dir(project)
            .args(["import"])
            .arg(base_path)
            .arg("--json")
            .output()
            .with_context(|| format!("import baseline {}", base_path.display()))?;
        let text = String::from_utf8_lossy(&imp.stdout);
        let parsed: serde_json::Value = serde_json::from_str(&text)
            .with_context(|| format!("parse import output: {text} {}", String::from_utf8_lossy(&imp.stderr)))?;
        if !imp.status.success() {
            let reason = parsed["reason"].as_str().unwrap_or(&text);
            if !reason.contains("already exists") {
                return Ok((false, format!("import failed: {reason}")));
            }
            let stem = base_path
                .file_stem()
                .and_then(|s| s.to_str())
                .unwrap_or(baseline);
            base_id = stem.to_string();
        } else if let Some(id) = parsed["id"].as_str() {
            base_id = id.to_string();
        }
    }

    let rep = Command::new(&exe)
        .current_dir(project)
        .args([
            "replay",
            "--baseline",
            &base_id,
            "--build",
            build,
            "--id",
            run_id,
            "--json",
        ])
        .output()
        .with_context(|| format!("run replay in {}", project.display()))?;
    if !rep.status.success() {
        let err = String::from_utf8_lossy(&rep.stderr);
        let out = String::from_utf8_lossy(&rep.stdout);
        return Ok((false, format!("replay failed: {} {}", out.trim(), err.trim())));
    }

    let gate = Command::new(&exe)
        .current_dir(project)
        .args(["gate", "--run", run_id, "--json"])
        .output()
        .with_context(|| format!("run gate in {}", project.display()))?;
    if !gate.status.success() {
        let out = String::from_utf8_lossy(&gate.stdout);
        return Ok((false, format!("gate failed: {}", out.trim())));
    }
    Ok((true, format!("passed run {run_id}")))
}

impl Action {
    pub fn run(&self, json_out: bool) -> Result<ExitCode> {
        let Action::Cleanroom { command } = self;
        match command {
            CleanroomCmd::Init {
                dir,
                name,
                original,
                observer,
                implementer,
                evaluator,
            } => {
                ensure!(
                    !observer.trim().is_empty()
                        && !implementer.trim().is_empty()
                        && !evaluator.trim().is_empty(),
                    "role identities must be non-empty"
                );
                ensure!(
                    observer != implementer && evaluator != observer && evaluator != implementer,
                    "observer, implementer and evaluator identities must all be distinct"
                );
                let orig_sha = firewall::hash_path(original)?;
                fs::create_dir_all(dir.join("dirty/proposals"))?;
                fs::create_dir_all(dir.join("clean/spec"))?;
                fs::create_dir_all(dir.join("eval/withheld"))?;
                let state = FirewallState {
                    schema_version: 1,
                    app_name: name.clone(),
                    original_path: original.to_string_lossy().into_owned(),
                    original_sha256: orig_sha.clone(),
                    observer: observer.clone(),
                    implementer: implementer.clone(),
                    evaluator: evaluator.clone(),
                    forbidden_markers: Vec::new(),
                    active_revision: None,
                    active_transfer_digest: None,
                    approved_reviewers: BTreeMap::new(),
                    last_verdict_revision: None,
                    last_verdict_passed: None,
                };
                firewall::save_state(dir, &state)?;
                fs::write(
                    dir.join("dirty/original.json"),
                    serde_json::to_vec_pretty(&json!({
                        "app_name": name,
                        "original_path": state.original_path,
                        "original_sha256": orig_sha,
                    }))?,
                )?;
                let entry = firewall::append_log(
                    dir,
                    observer,
                    "observer",
                    "firewall",
                    "init",
                    true,
                    &format!("initialized clean-room firewall for {name}"),
                    Some(orig_sha.clone()),
                )?;
                let payload = json!({
                    "schema_version": 1,
                    "strategy": "strategy-5-clean-room",
                    "status": "initialized",
                    "dir": dir.to_string_lossy(),
                    "app_name": name,
                    "original_sha256": orig_sha,
                    "observer": observer,
                    "implementer": implementer,
                    "evaluator": evaluator,
                    "log_tip": entry.entry_hash,
                });
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("cleanroom initialized {} ({})", name, dir.display());
                }
                Ok(ExitCode::SUCCESS)
            }
            CleanroomCmd::Observe {
                dir,
                actor,
                spec,
                markdown,
                fixture,
                marker,
                revision,
            } => {
                firewall::check_revision_name(revision)?;
                let mut state = firewall::load_state(dir)?;
                if actor != &state.observer {
                    firewall::append_log(
                        dir,
                        actor,
                        "unauthorized",
                        "dirty",
                        "observe",
                        false,
                        &format!("actor '{actor}' is not designated observer '{}'", state.observer),
                        None,
                    )?;
                    anyhow::bail!("actor '{actor}' is not the designated observer");
                }
                let prop_dir = dir.join("dirty/proposals").join(revision);
                if prop_dir.exists() {
                    fs::remove_dir_all(&prop_dir)?;
                }
                fs::create_dir_all(&prop_dir)?;
                firewall::reject_if_symlink(spec)?;
                let spec_bytes = fs::read(spec)?;
                let _: serde_json::Value =
                    serde_json::from_slice(&spec_bytes).context("spec must be valid JSON")?;
                fs::write(prop_dir.join("behavior.spec.json"), &spec_bytes)?;
                if let Some(md) = markdown {
                    firewall::reject_if_symlink(md)?;
                    fs::copy(md, prop_dir.join("BEHAVIOR.spec.md"))?;
                }
                if !fixture.is_empty() {
                    let fx_dir = prop_dir.join("fixtures");
                    fs::create_dir_all(&fx_dir)?;
                    for fx in fixture {
                        firewall::reject_if_symlink(fx)?;
                        let fname = fx
                            .file_name()
                            .context("fixture needs filename")?
                            .to_string_lossy()
                            .into_owned();
                        firewall::ensure_safe_rel(&fname)?;
                        fs::copy(fx, fx_dir.join(&fname))?;
                    }
                }
                for m in marker {
                    if !m.trim().is_empty() && !state.forbidden_markers.contains(m) {
                        state.forbidden_markers.push(m.clone());
                    }
                }
                firewall::save_state(dir, &state)?;
                let prop_sha = firewall::hash_path(&prop_dir)?;
                let entry = firewall::append_log(
                    dir,
                    actor,
                    "observer",
                    "dirty",
                    "observe",
                    true,
                    &format!("staged proposal revision {revision}"),
                    Some(prop_sha.clone()),
                )?;
                let payload = json!({
                    "schema_version": 1,
                    "status": "staged",
                    "revision": revision,
                    "proposal_sha256": prop_sha,
                    "forbidden_markers_count": state.forbidden_markers.len(),
                    "log_tip": entry.entry_hash,
                });
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("staged clean-room proposal {revision} ({prop_sha})");
                }
                Ok(ExitCode::SUCCESS)
            }
            CleanroomCmd::Review {
                dir,
                reviewer,
                revision,
                approve,
                reject: _,
                note,
            } => {
                firewall::check_revision_name(revision)?;
                let mut state = firewall::load_state(dir)?;
                if reviewer == &state.observer || reviewer == &state.implementer {
                    firewall::append_log(
                        dir,
                        reviewer,
                        "unauthorized",
                        "gateway",
                        "review",
                        false,
                        "reviewer must be independent of observer and implementer",
                        None,
                    )?;
                    anyhow::bail!("reviewer '{reviewer}' cannot be observer or implementer");
                }
                let prop_dir = dir.join("dirty/proposals").join(revision);
                ensure!(prop_dir.is_dir(), "proposal revision '{revision}' not found");
                let hits = firewall::scan_directory_contamination(
                    &prop_dir,
                    &state.original_sha256,
                    &state.forbidden_markers,
                    &BTreeSet::new(),
                )?;
                if !approve || !hits.is_empty() {
                    let detail = if !hits.is_empty() {
                        format!(
                            "rejected revision {revision}: {} contamination hit(s): {}",
                            hits.len(),
                            hits.iter()
                                .map(|h| format!("{}[{}]", h.file, h.kind))
                                .collect::<Vec<_>>()
                                .join(", ")
                        )
                    } else {
                        format!("rejected revision {revision}: {note}")
                    };
                    let entry = firewall::append_log(
                        dir,
                        reviewer,
                        "reviewer",
                        "gateway",
                        "gateway_reject",
                        false,
                        &detail,
                        None,
                    )?;
                    let payload = json!({
                        "schema_version": 1,
                        "status": "rejected",
                        "revision": revision,
                        "contamination": hits,
                        "note": note,
                        "log_tip": entry.entry_hash,
                    });
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&payload)?);
                    } else {
                        println!("{detail}");
                    }
                    return Ok(ExitCode::from(1));
                }

                let clean_spec = dir.join("clean/spec");
                if clean_spec.exists() {
                    fs::remove_dir_all(&clean_spec)?;
                }
                fs::create_dir_all(&clean_spec)?;
                let mut files = BTreeMap::new();
                for entry in walkdir::WalkDir::new(&prop_dir)
                    .min_depth(1)
                    .follow_root_links(false)
                {
                    let e = entry?;
                    if e.file_type().is_file() {
                        let rel = e
                            .path()
                            .strip_prefix(&prop_dir)?
                            .to_string_lossy()
                            .replace('\\', "/");
                        firewall::ensure_safe_rel(&rel)?;
                        let dst = clean_spec.join(&rel);
                        if let Some(p) = dst.parent() {
                            fs::create_dir_all(p)?;
                        }
                        let bytes = fs::read(e.path())?;
                        files.insert(rel, crate::behavior::model::digest(&bytes));
                        fs::write(&dst, &bytes)?;
                    }
                }
                let transfer_digest = firewall::transfer_digest_of(&files)?;
                let tm = TransferManifest {
                    schema_version: 1,
                    revision: revision.clone(),
                    reviewer: reviewer.clone(),
                    note: note.clone(),
                    files,
                    transfer_digest: transfer_digest.clone(),
                };
                fs::write(
                    clean_spec.join("transfer.json"),
                    serde_json::to_vec_pretty(&tm)?,
                )?;
                state.active_revision = Some(revision.clone());
                state.active_transfer_digest = Some(transfer_digest.clone());
                state.approved_reviewers.insert(revision.clone(), reviewer.clone());
                state.last_verdict_revision = None;
                state.last_verdict_passed = None;
                firewall::save_state(dir, &state)?;
                let entry = firewall::append_log(
                    dir,
                    reviewer,
                    "reviewer",
                    "gateway",
                    "gateway_approve",
                    true,
                    &format!("approved and transferred revision {revision}: {note}"),
                    Some(transfer_digest.clone()),
                )?;
                let payload = json!({
                    "schema_version": 1,
                    "status": "approved",
                    "revision": revision,
                    "transfer_digest": transfer_digest,
                    "files": tm.files,
                    "log_tip": entry.entry_hash,
                });
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else {
                    println!("approved revision {revision} -> clean/spec ({transfer_digest})");
                }
                Ok(ExitCode::SUCCESS)
            }
            CleanroomCmd::Audit { dir, binary } => {
                let report = firewall::audit_workspace(dir, binary.as_deref())?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "cleanroom audit {} | {} log entries | chain={} | roles={} | transfer={}",
                        if report.passed { "passed" } else { "failed" },
                        report.log_entries,
                        report.log_chain_ok,
                        report.roles_distinct,
                        report.transfer_manifest_ok
                    );
                    for v in &report.violations {
                        println!("  violation: {v}");
                    }
                }
                Ok(if report.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
            CleanroomCmd::Evaluate {
                dir,
                actor,
                baseline,
                candidate_project,
                build,
                withheld_baseline,
                withheld_project,
                binary,
            } => {
                let mut state = firewall::load_state(dir)?;
                if actor != &state.evaluator {
                    firewall::append_log(
                        dir,
                        actor,
                        "unauthorized",
                        "eval",
                        "evaluate",
                        false,
                        &format!("actor '{actor}' is not designated evaluator '{}'", state.evaluator),
                        None,
                    )?;
                    anyhow::bail!("actor '{actor}' is not the designated evaluator");
                }
                let audit = firewall::audit_workspace(dir, binary.as_deref())?;
                let rev = state
                    .active_revision
                    .clone()
                    .unwrap_or_else(|| "unapproved".to_string());
                if !audit.passed {
                    let payload = Verdict {
                        schema_version: 1,
                        strategy: "strategy-5-clean-room".to_string(),
                        revision: rev.clone(),
                        evaluator: actor.clone(),
                        firewall_ok: false,
                        public_passed: false,
                        withheld_passed: false,
                        native_linux_verified: audit.native_linux_verified,
                        windows_runtime_detected: audit.windows_runtime_detected,
                        binary_path: audit.binary_path,
                        binary_sha256: audit.binary_sha256,
                        elf_needed: audit.elf_needed,
                        public_detail: "skipped due to firewall audit failure".to_string(),
                        withheld_detail: audit.violations.join("; "),
                        passed: false,
                    };
                    firewall::append_log(
                        dir,
                        actor,
                        "evaluator",
                        "eval",
                        "evaluate",
                        false,
                        &format!("blocked revision {rev}: firewall audit failed"),
                        None,
                    )?;
                    if json_out {
                        println!("{}", serde_json::to_string_pretty(&payload)?);
                    } else {
                        println!("cleanroom evaluate blocked: firewall audit failed");
                    }
                    return Ok(ExitCode::from(1));
                }

                let stamp = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_nanos();
                let (public_passed, public_detail) = run_replay_and_gate(
                    candidate_project,
                    baseline,
                    build,
                    &format!("cr-pub-{rev}-{stamp}"),
                )?;
                let (withheld_passed, withheld_detail) = match (withheld_baseline, withheld_project)
                {
                    (Some(wb), Some(wp)) => run_replay_and_gate(
                        wp,
                        wb,
                        build,
                        &format!("cr-wh-{rev}-{stamp}"),
                    )?,
                    _ => (true, "no withheld baseline supplied".to_string()),
                };
                let elf_ok = binary.is_none() || audit.native_linux_verified;
                let passed = audit.passed && public_passed && withheld_passed && elf_ok;
                let verdict = Verdict {
                    schema_version: 1,
                    strategy: "strategy-5-clean-room".to_string(),
                    revision: rev.clone(),
                    evaluator: actor.clone(),
                    firewall_ok: audit.passed,
                    public_passed,
                    withheld_passed,
                    native_linux_verified: audit.native_linux_verified,
                    windows_runtime_detected: audit.windows_runtime_detected,
                    binary_path: audit.binary_path,
                    binary_sha256: audit.binary_sha256,
                    elf_needed: audit.elf_needed,
                    public_detail,
                    withheld_detail,
                    passed,
                };
                let verdict_bytes = serde_json::to_vec_pretty(&verdict)?;
                fs::write(
                    dir.join(format!("eval/verdict-{rev}.json")),
                    &verdict_bytes,
                )?;
                state.last_verdict_revision = Some(rev.clone());
                state.last_verdict_passed = Some(passed);
                firewall::save_state(dir, &state)?;
                firewall::append_log(
                    dir,
                    actor,
                    "evaluator",
                    "eval",
                    "evaluate",
                    passed,
                    &format!(
                        "evaluated revision {rev}: public={public_passed} withheld={withheld_passed} elf_ok={elf_ok}"
                    ),
                    Some(crate::behavior::model::digest(&verdict_bytes)),
                )?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&verdict)?);
                } else {
                    println!(
                        "cleanroom evaluate {rev}: {} (public={public_passed}, withheld={withheld_passed}, elf_ok={elf_ok})",
                        if passed { "passed" } else { "failed" }
                    );
                }
                Ok(if passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
        }
    }
}
