pub mod guard;
pub mod stubs;
pub mod vault;

use anyhow::Result;
use clap::Subcommand;
use serde_json::json;
use std::{path::PathBuf, process::ExitCode};

#[derive(Subcommand)]
pub enum Action {
    #[command(
        about = "Run external-vault qualification, untrusted-input scanning and authorization checks (v0.19)"
    )]
    Qualify {
        #[command(subcommand)]
        command: QualifyCmd,
    },
}

#[derive(Subcommand)]
pub enum QualifyCmd {
    #[command(about = "Scan a project for misleading instructions, hidden Unicode and symlink escapes")]
    Scan {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        fail_on_findings: bool,
    },
    #[command(about = "Scan production source files for stub types, NotImplemented throws and silent no-op classes")]
    Stubs {
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        fail_on_findings: bool,
    },
    #[command(about = "Create an owner-issued SHA-256 authorization grant outside the project tree")]
    Authorize {
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        allow_execution: bool,
        #[arg(long = "allow-path")]
        allow_path: Vec<String>,
    },
    #[command(about = "Seal reference baselines, evaluation cases, tolerances and verifier digests outside the project")]
    Seal {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long)]
        baseline: String,
        #[arg(long)]
        name: String,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        verifier: Vec<PathBuf>,
    },
    #[command(about = "Verify a candidate against an external vault and detect tampering, drops or stale proofs")]
    Verify {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long, default_value = ".")]
        project: PathBuf,
        #[arg(long, default_value = "linux")]
        build: String,
        #[arg(long, default_value = "agent")]
        agent: String,
        #[arg(long)]
        verifier: Vec<PathBuf>,
        #[arg(long, default_value = "")]
        note: String,
        #[arg(long)]
        intervention: Vec<String>,
    },
    #[command(about = "Record an owner intervention in the external vault qualification log")]
    Intervene {
        #[arg(long)]
        vault: PathBuf,
        #[arg(long)]
        owner: String,
        #[arg(long)]
        kind: String,
        #[arg(long)]
        note: String,
        #[arg(long)]
        decision: Option<String>,
    },
    #[command(about = "Summarize qualification metrics across one or more external vaults")]
    Report {
        #[arg(long)]
        vault: Vec<PathBuf>,
    },
}

impl Action {
    pub fn run(&self, json_out: bool) -> Result<ExitCode> {
        let Action::Qualify { command } = self;
        match command {
            QualifyCmd::Scan {
                project,
                fail_on_findings,
            } => {
                let notices = guard::scan_project(project)?;
                let payload = json!({
                    "schema_version": 1,
                    "project": project.to_string_lossy(),
                    "notices_count": notices.len(),
                    "notices": notices,
                });
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else if notices.is_empty() {
                    println!("qualify scan clean: 0 untrusted notices");
                } else {
                    println!("qualify scan found {} untrusted notices:", notices.len());
                    for n in &notices {
                        println!("  {}:{} [{}] {}: {}", n.file, n.line, n.category, n.pattern, n.detail);
                    }
                }
                if *fail_on_findings && !notices.is_empty() {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
            QualifyCmd::Stubs {
                project,
                fail_on_findings,
            } => {
                let findings = stubs::scan_project(project)?;
                let payload = json!({
                    "schema_version": 1,
                    "project": project.to_string_lossy(),
                    "stub_count": findings.len(),
                    "findings": findings,
                });
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&payload)?);
                } else if findings.is_empty() {
                    println!("qualify stubs clean: 0 stub or silent no-op findings");
                } else {
                    println!("qualify stubs found {} findings:", findings.len());
                    for f in &findings {
                        println!(
                            "  {}:{} [{}] {}: {}",
                            f.file, f.line, f.kind, f.symbol, f.detail
                        );
                    }
                }
                if *fail_on_findings && !findings.is_empty() {
                    Ok(ExitCode::from(1))
                } else {
                    Ok(ExitCode::SUCCESS)
                }
            }
            QualifyCmd::Authorize {
                out,
                project,
                owner,
                reason,
                allow_execution,
                allow_path,
            } => {
                let grant = guard::create_grant(
                    out,
                    project,
                    owner,
                    reason,
                    *allow_execution,
                    allow_path.clone(),
                )?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&grant)?);
                } else {
                    println!(
                        "authorized grant written to {} ({})",
                        out.display(),
                        grant.grant_sha256
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            QualifyCmd::Seal {
                vault,
                project,
                baseline,
                name,
                owner,
                verifier,
            } => {
                let manifest =
                    vault::seal_vault(vault, project, baseline, name, owner, verifier)?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&manifest)?);
                } else {
                    println!(
                        "sealed vault {} for {} ({} scenarios, seal={})",
                        vault.display(),
                        manifest.port_name,
                        manifest.scenario_hashes.len(),
                        manifest.seal_sha256
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            QualifyCmd::Verify {
                vault,
                project,
                build,
                agent,
                verifier,
                note,
                intervention,
            } => {
                let report = vault::verify_against_vault(
                    vault,
                    project,
                    build,
                    agent,
                    verifier,
                    note,
                    intervention,
                )?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "qualify verify {} | {} | attempt {} | {} ms | {} tamper findings | {} untrusted notices",
                        report.port_name,
                        if report.passed { "passed" } else { "failed" },
                        report.attempt,
                        report.duration_ms,
                        report.tamper_findings.len(),
                        report.untrusted_notices.len()
                    );
                    for f in &report.tamper_findings {
                        println!("  tamper [{}]: {}", f.code, f.detail);
                    }
                    for r in &report.failure_reasons {
                        println!("  fail: {r}");
                    }
                }
                Ok(if report.passed {
                    ExitCode::SUCCESS
                } else {
                    ExitCode::from(1)
                })
            }
            QualifyCmd::Intervene {
                vault,
                owner,
                kind,
                note,
                decision,
            } => {
                let entry =
                    vault::record_intervention(vault, owner, kind, note, decision.as_deref())?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&entry)?);
                } else {
                    println!(
                        "recorded owner intervention seq={} tip={}",
                        entry.seq, entry.entry_hash
                    );
                }
                Ok(ExitCode::SUCCESS)
            }
            QualifyCmd::Report { vault } => {
                let report = vault::build_portfolio_report(vault)?;
                if json_out {
                    println!("{}", serde_json::to_string_pretty(&report)?);
                } else {
                    println!(
                        "portfolio report: {}/{} ports passed | {} attempts | {} ms | {} interventions | {} unresolved | chains_ok={}",
                        report.passed_ports,
                        report.total_ports,
                        report.total_attempts,
                        report.total_duration_ms,
                        report.total_owner_interventions,
                        report.total_unresolved_decisions,
                        report.all_chains_ok
                    );
                    for p in &report.ports {
                        println!(
                            "  {} | passed={} | attempts={}/{} | {} ms | interventions={} | tamper={:?}",
                            p.port_name,
                            p.latest_passed,
                            p.passed_attempts,
                            p.attempts,
                            p.total_duration_ms,
                            p.owner_interventions,
                            p.tamper_controls_detected
                        );
                    }
                }
                if report.passed_ports == report.total_ports && report.all_chains_ok {
                    Ok(ExitCode::SUCCESS)
                } else {
                    Ok(ExitCode::from(1))
                }
            }
        }
    }
}
