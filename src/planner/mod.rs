mod bridge;
pub(crate) mod graph;
pub(crate) mod subsystem;
use crate::behavior::{exercise, model::id, storage};
use crate::rules::RULES;
use anyhow::{Context, Result, ensure};
use clap::Subcommand;
use graph::{Decision, Plan, StateFile};
use serde_json::{Value, json};
use std::{fmt::Write, fs, path::Path, process::ExitCode};

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Refresh migration tasks and write local planning documents")]
    Plan {
        #[arg(default_value = ".")]
        path: std::path::PathBuf,
        #[arg(
            long,
            value_name = "FILE",
            help = "Generate or merge migration.toml tasks from a saved ingest JSON report"
        )]
        from_ingest: Option<std::path::PathBuf>,
    },
    #[command(about = "Show current progress and stale evidence")]
    Status,
    #[command(about = "Resume unfinished work or select the next eligible task")]
    Next {
        #[arg(long)]
        claim: bool,
    },
    #[command(about = "Record a reviewed outcome tied to a local scenario")]
    Decide {
        name: String,
        #[arg(long)]
        task: String,
        #[arg(long)]
        reason: String,
        #[arg(long)]
        outcome: String,
        #[arg(long)]
        case: String,
    },
    #[command(about = "Preview or create a task-specific verification bridge")]
    Bridge {
        task: String,
        #[arg(long)]
        domain: Option<String>,
        #[arg(long, conflicts_with = "apply")]
        preview: bool,
        #[arg(long)]
        apply: bool,
    },
    #[command(about = "Show the per-capability fallback ledger and compatibility status")]
    Ledger {
        #[arg(long)]
        run: Option<String>,
    },
    #[command(
        about = "Apply or preview a reviewed subsystem replacement preserving non-conflicting local edits"
    )]
    Replace {
        task: String,
        #[arg(long)]
        file: std::path::PathBuf,
        #[arg(long)]
        from: std::path::PathBuf,
        #[arg(long)]
        id: Option<String>,
        #[arg(long)]
        note: Option<String>,
        #[arg(long)]
        preview: bool,
    },
    #[command(about = "Roll back a recorded subsystem replacement change")]
    Rollback {
        id: Option<String>,
        #[arg(long)]
        task: Option<String>,
        #[arg(long)]
        force: bool,
    },
    #[command(about = "Retire and optionally remove a declared compatibility component")]
    Retire {
        name: String,
        #[arg(long)]
        remove: bool,
    },
    #[command(about = "Write an evidence-based migration handoff")]
    Handoff {
        #[arg(long)]
        task: Option<String>,
        #[arg(long, requires = "task")]
        note: Option<String>,
    },
    #[command(about = "Compare local profiles on deterministic edge cases")]
    Fuzz {
        #[arg(long)]
        case: Option<String>,
        #[arg(long, default_value = "original")]
        profile: String,
        #[arg(long, default_value = "linux")]
        build: String,
        #[arg(long, default_value_t = 1)]
        seed: u64,
        #[arg(long, default_value_t = 5)]
        count: usize,
    },
    #[command(about = "Check a correct CLI and eight deliberately faulty variants")]
    Selftest,
    #[command(about = "List or filter built-in portability rules")]
    Rules { query: Option<String> },
}

fn summary(plan: &Plan, state: &StateFile) -> Value {
    let remaining_compat = subsystem::remaining_compat_paths(plan);
    let active_changes = state.changes.iter().filter(|c| !c.rolled_back).count();
    let unresolved_decisions: Vec<String> = plan
        .tasks
        .iter()
        .flat_map(|t| t.missing_decisions.iter().map(move |d| format!("{}:{d}", t.id)))
        .collect();
    json!({"last_replay":storage::last().ok(),"tasks":plan.tasks,"warnings":plan.warnings,"decisions":state.decisions,"unresolved_decisions":unresolved_decisions,"untrusted_notices":plan.untrusted_notices,"next":plan.next().map(|t|&t.id),
 "verified":plan.tasks.iter().filter(|t|t.state=="verified").count(),"total":plan.tasks.len(),"fallback_ledger":state.fallbacks,"active_changes":active_changes,"remaining_compat":remaining_compat})
}

fn documents(plan: &Plan, state: &StateFile, focus: Option<&str>) -> Result<String> {
    let mut map = "# Capability map\n\n".to_owned();
    let mut ordering = "## Migration plan\n\n".to_owned();
    let mut decisions = "## Reviewed decisions\n\n".to_owned();
    let mut unknown = "## Open questions\n\n".to_owned();
    let mut report = "## Verification report\n\n".to_owned();
    let mut handoff = "# Migration handoff\n\n".to_owned();
    for (name, d) in &state.decisions {
        writeln!(
            decisions,
            "### {name} · {}\n\n{}\n\nRequired outcome - {}\n\nTested by {}\n",
            d.task, d.reason, d.outcome, d.case
        )?;
    }
    for w in &plan.warnings {
        writeln!(unknown, "- {w}")?
    }
    for t in &plan.tasks {
        writeln!(map, "## {}\n", t.id)?;
        for f in &t.files {
            writeln!(map, "- {f}")?
        }
        for site in &t.locations {
            writeln!(map, "- {site}")?
        }
        write!(ordering, "- {} · {}", t.id, t.state)?;
        if !t.depends.is_empty() {
            write!(
                ordering,
                " · requires {}",
                t.depends.iter().cloned().collect::<Vec<_>>().join(", ")
            )?;
        }
        if t.group.len() > 1 {
            write!(
                ordering,
                " · group {}",
                t.group.iter().cloned().collect::<Vec<_>>().join(", ")
            )?;
        }
        ordering.push('\n');
        writeln!(
            report,
            "- {} · {} · {} scenarios · {}",
            t.id,
            t.state,
            t.scenarios.len(),
            t.evidence.as_deref().unwrap_or("no current proof")
        )?;
        if t.scenarios.is_empty() {
            writeln!(unknown, "- {} needs a scenario", t.id)?
        }
        for issue in t.blockers.iter().chain(t.stale.iter()) {
            writeln!(unknown, "- {} - {issue}", t.id)?
        }
    }
    if state.decisions.is_empty() {
        decisions.push_str("No decisions recorded.\n")
    }
    if !unknown.contains("\n- ") {
        unknown.push_str("No open questions recorded.\n")
    }
    let selected = match focus {
        Some(name) => Some(plan.task(name)?),
        None => plan.next(),
    };
    if let Some(t) = selected {
        writeln!(handoff, "## Resume {} · {}\n", t.id, t.state)?;
        if let Some(note) = &t.note {
            writeln!(handoff, "{note}\n")?
        }
        for site in &t.locations {
            writeln!(handoff, "- {site}")?
        }
        for (rule, action) in &t.rules {
            writeln!(handoff, "- {rule} - {action}")?
        }
        for command in &t.commands {
            writeln!(handoff, "- `{command}`")?
        }
    } else if plan.tasks.is_empty() {
        writeln!(
            handoff,
            "No tasks discovered. Add a scenario or declare a capability in migration.toml."
        )?
    } else if plan.tasks.iter().all(|t| t.state == "verified") {
        writeln!(
            handoff,
            "All {} planned tasks have current evidence. Check the full project gate separately.",
            plan.tasks.len()
        )?
    } else {
        writeln!(
            handoff,
            "No eligible task. Review the report and open questions below."
        )?
    }
    let mut fallback_sec = "## Fallback ledger\n\n".to_owned();
    if state.fallbacks.is_empty() {
        fallback_sec.push_str("No fallback observations recorded.\n");
    } else {
        for (cap, rec) in &state.fallbacks {
            writeln!(
                fallback_sec,
                "- {cap} · {} ({} fallbacks, run {})",
                rec.status, rec.count, rec.run
            )?;
        }
    }
    let active_changes: Vec<_> = state.changes.iter().filter(|c| !c.rolled_back).collect();
    if !active_changes.is_empty() {
        fallback_sec.push_str("\n### Active changes\n\n");
        for c in active_changes {
            writeln!(fallback_sec, "- {} ({}) -> {}", c.id, c.task, c.file)?;
        }
    }
    let remaining = subsystem::remaining_compat_paths(plan);
    if !remaining.is_empty() {
        fallback_sec.push_str("\n### Remaining compatibility components\n\n");
        for r in remaining {
            writeln!(fallback_sec, "- {r}")?;
        }
    }
    if !plan.untrusted_notices.is_empty() {
        writeln!(unknown, "\n### Untrusted content notices\n")?;
        for n in &plan.untrusted_notices {
            writeln!(unknown, "- {}:{} [{}] {}", n.file, n.line, n.category, n.detail)?;
        }
    }
    writeln!(report, "\n{fallback_sec}")?;
    write!(
        handoff,
        "\n{ordering}\n{fallback_sec}\n{decisions}\n{unknown}\n{report}"
    )?;
    for (name, body) in [
        ("MAP", &map),
        ("PLAN", &ordering),
        ("DECISIONS", &decisions),
        ("UNKNOWN", &unknown),
        ("REPORT", &report),
        ("HANDOFF", &handoff),
    ] {
        storage::write(
            Path::new(&format!(".linux-anything/{name}.md")),
            body.as_bytes(),
            true,
        )?;
    }
    Ok(handoff)
}

impl Action {
    fn execute(&self) -> Result<(u8, Value)> {
        let mut delta = None;
        let mut root_causes = None;
        let mut workflows = None;
        let mut seeded_from_ingest: Option<Vec<String>> = None;
        match self {
            Self::Plan { path, from_ingest } => {
                let ingest_val = if let Some(report_path) = from_ingest {
                    let raw = fs::read(report_path).with_context(|| {
                        format!("read ingest report {}", report_path.display())
                    })?;
                    Some(
                        serde_json::from_slice::<Value>(&raw)
                            .context("parse ingest report JSON")?,
                    )
                } else {
                    None
                };
                std::env::set_current_dir(path)?;
                if let Some(ref val) = ingest_val {
                    delta = val.get("delta").cloned();
                    root_causes = val.get("root_causes").cloned();
                    workflows = val.get("workflows").cloned();
                    seeded_from_ingest = Some(graph::seed_from_ingest(val)?);
                }
            }
            Self::Fuzz {
                case,
                profile,
                build,
                seed,
                count,
            } => return exercise::fuzz(case.as_deref(), profile, build, *seed, *count),
            Self::Selftest => return exercise::selftest(),
            Self::Rules { query } => {
                let q = query.as_deref().unwrap_or("").to_lowercase();
                let rules: Vec<_> = RULES
                    .iter()
                    .filter(|r| {
                        [r.id, r.platform, r.capability]
                            .into_iter()
                            .chain(r.apis.iter().copied())
                            .any(|v| v.to_lowercase().contains(&q))
                    })
                    .collect();
                return Ok((0, json!({"rules":rules})));
            }
            _ => {}
        }
        let mut state = StateFile::load()?;
        let mut plan = graph::build(&state)?;
        let mut focus = None;
        match self {
            Self::Status => return Ok((0, summary(&plan, &state))),
            Self::Next { claim } => {
                if *claim && let Some(t) = plan.next() {
                    state.claimed.insert(t.id.clone());
                    state.save()?;
                    plan = graph::build(&state)?;
                }
                let blocked: Vec<_> = plan
                    .tasks
                    .iter()
                    .filter(|t| !t.blockers.is_empty())
                    .map(|t| json!({"id":t.id,"reasons":t.blockers}))
                    .collect();
                return Ok((
                    0,
                    json!({"task":plan.next(),"decisions":state.decisions,"blocked":blocked,"untrusted_notices":plan.untrusted_notices}),
                ));
            }
            Self::Bridge {
                task,
                domain,
                apply,
                ..
            } => {
                let t = plan.task(task)?;
                let result = bridge::generate(t, domain.as_deref(), *apply)?;
                if *apply {
                    state.claimed.insert(task.clone());
                    state.save()?;
                }
                return Ok((0, result));
            }
            Self::Ledger { run } => {
                return Ok((0, subsystem::ledger(&plan, &state, run.as_deref())?));
            }
            Self::Replace {
                task,
                file,
                from,
                id: change_id,
                note,
                preview,
            } => {
                let result = subsystem::replace(
                    &plan,
                    &mut state,
                    task,
                    file,
                    from,
                    change_id.as_deref(),
                    note.as_deref(),
                    *preview,
                )?;
                if !preview {
                    plan = graph::build(&state)?;
                    state.save()?;
                    documents(&plan, &state, Some(task))?;
                }
                return Ok((0, result));
            }
            Self::Rollback {
                id: change_id,
                task,
                force,
            } => {
                let result = subsystem::rollback(
                    &plan,
                    &mut state,
                    change_id.as_deref(),
                    task.as_deref(),
                    *force,
                )?;
                let rolled_task = result["task"].as_str().map(ToOwned::to_owned);
                plan = graph::build(&state)?;
                state.save()?;
                documents(&plan, &state, rolled_task.as_deref())?;
                return Ok((0, result));
            }
            Self::Retire { name, remove } => {
                let result = subsystem::retire(&plan, &mut state, name, *remove)?;
                plan = graph::build(&state)?;
                state.save()?;
                documents(&plan, &state, None)?;
                return Ok((0, result));
            }
            Self::Decide {
                name,
                task,
                reason,
                outcome,
                case,
            } => {
                id(name)?;
                ensure!(
                    !reason.trim().is_empty() && !outcome.trim().is_empty(),
                    "reason and outcome are required"
                );
                ensure!(
                    plan.task(task)?.scenarios.contains(case),
                    "decision must reference a scenario in {task}"
                );
                ensure!(
                    state.decisions.get(name).is_none_or(|d| d.task == *task),
                    "decision belongs to a different task"
                );
                state.decisions.insert(
                    name.clone(),
                    Decision {
                        task: task.clone(),
                        reason: reason.clone(),
                        outcome: outcome.clone(),
                        case: case.clone(),
                    },
                );
                plan = graph::build(&state)?;
            }
            Self::Handoff { task, note } => {
                focus = task.as_deref();
                if let Some(t) = task {
                    plan.task(t)?;
                    if let Some(n) = note {
                        state.notes.insert(t.clone(), n.clone());
                        plan = graph::build(&state)?;
                    }
                }
            }
            _ => {}
        }
        state.save()?;
        let body = documents(&plan, &state, focus)?;
        let mut result = summary(&plan, &state);
        if let Some(changes) = delta {
            result["delta"] = changes;
        }
        if let Some(causes) = root_causes {
            result["root_causes"] = causes;
        }
        if let Some(flows) = workflows {
            result["workflows"] = flows;
        }
        if let Some(seeded) = seeded_from_ingest {
            result["seeded_from_ingest"] = json!(seeded);
        }
        if matches!(self, Self::Handoff { .. }) {
            result["handoff"] = json!(body)
        }
        Ok((0, result))
    }
    pub fn run(&self, json_output: bool) -> Result<ExitCode> {
        let (code, mut value) = self.execute()?;
        value["schema_version"] = json!(1);
        if json_output {
            println!("{value}")
        } else if let Some(text) = value["handoff"].as_str() {
            println!("{text}")
        } else if let Some(tasks) = value["tasks"].as_array() {
            println!("{} of {} tasks verified", value["verified"], tasks.len());
            for t in tasks {
                println!(
                    "  {:<14} {}",
                    t["state"].as_str().unwrap_or_default(),
                    t["id"].as_str().unwrap_or_default()
                );
                for b in t["blockers"]
                    .as_array()
                    .into_iter()
                    .flatten()
                    .chain(std::iter::once(&t["stale"]))
                {
                    if let Some(reason) = b.as_str() {
                        println!("    {reason}")
                    }
                }
            }
            if let Some(name) = value["next"].as_str() {
                println!("Next task: {name}")
            }
        } else if let Some(files) = value["files"].as_object() {
            println!(
                "{} {} new files",
                if value["apply"] == true {
                    "Created"
                } else {
                    "Previewing"
                },
                value["new_files"]
                    .as_array()
                    .context("expected file list")?
                    .len()
            );
            for (name, s) in files {
                println!("\n--- {name}\n{}", s.as_str().unwrap_or_default())
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&value)?)
        }
        Ok(ExitCode::from(code))
    }
}
