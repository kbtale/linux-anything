use super::{capture, current, model::*, storage, verdict};
use crate::planner::graph::{self, StateFile};
use anyhow::{Context, Result, ensure};
use clap::{Subcommand, ValueEnum};
use serde_json::{Value, json};
use std::{fs, path::Path, process::ExitCode};

#[derive(Subcommand)]
pub enum Visual {
    #[command(about = "Locate rendering differences and optionally save an offline comparison")]
    Diff {
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
}

#[derive(Subcommand)]
pub enum Action {
    #[command(subcommand, about = "Inspect recorded RGB evidence")]
    Visual(Visual),
    #[command(about = "Generate a reviewable parity.json from original sources")]
    Parity {
        #[arg(long)]
        init: std::path::PathBuf,
    },
    #[command(about = "Inventory application commands, resources and interactions from source")]
    Surface {
        #[arg(default_value = ".")]
        path: std::path::PathBuf,
        #[arg(long)]
        out: Option<std::path::PathBuf>,
    },
    #[command(about = "Initialize a local project with the supplied executable profiles")]
    Init {
        #[arg(long)]
        tool: String,
        #[arg(long)]
        original: String,
        #[arg(long)]
        linux: String,
    },
    #[command(about = "Inspect validated local observations, including raw streams")]
    Inspect {
        run: String,
        #[arg(long)]
        case: Option<String>,
        #[arg(long, requires = "case")]
        step: Option<usize>,
    },
    #[command(about = "Show planned capabilities, scenario coverage and stale proofs")]
    Coverage {
        #[arg(long, conflicts_with = "unverified")]
        run: Option<String>,
        #[arg(long, conflicts_with = "unverified")]
        surface: bool,
        #[arg(long)]
        unverified: bool,
    },
    #[command(about = "Run a local observer contract twice without saving a baseline")]
    Probe {
        observer: String,
        #[arg(long)]
        case: Option<String>,
        #[arg(long, default_value = "original")]
        profile: String,
    },
    #[command(about = "Render an offline replay report without approving any tasks")]
    Report {
        #[arg(long)]
        run: Option<String>,
        #[arg(long, value_enum, default_value = "markdown")]
        format: Format,
    },
}
#[derive(ValueEnum, Clone, Copy)]
pub enum Format {
    Markdown,
    Html,
    Json,
    Junit,
}

fn coverage(unverified: bool) -> Result<Value> {
    let state = StateFile::load()?;
    let plan = graph::build(&state)?;
    let local = if Path::new("scenarios").try_exists()? {
        inventory()?
    } else {
        vec![]
    };
    let last_id = storage::last().ok();
    let last = last_id.as_deref().map(storage::load).transpose();
    let (evidence, last_error) = match last {
        Ok(run) => (run, None),
        Err(error) => (None, Some(format!("{error:#}"))),
    };
    let exercised = |c: &Case| evidence.as_ref().is_some_and(|e| e.cases.contains(c));
    let mut rows = Vec::new();
    let mut verified = 0;
    let mut missing = 0;
    let mut verified_cases = 0;
    for task in &plan.tasks {
        missing += usize::from(task.scenarios.is_empty());
        if task.state == "verified" {
            verified += 1;
            verified_cases += task.scenarios.len();
            if unverified {
                continue;
            }
        }
        let cases:Vec<_>=local.iter()
            .filter(|c|c.capability==task.id)
            .map(|c|json!({
                "case":c.id,"required":c.required,"steps":c.steps.len(),"observers":c.observers,
                "exercised_in_last_replay":exercised(c),
                "desktop_preflight_error":super::desktop::available(c).err().map(|e|e.to_string())
            })).collect();
        rows.push(json!({
            "capability":task.id,"state":task.state,"stale":task.stale,"blockers":task.blockers,
            "proof":task.evidence,"cases":cases,"missing_contract":cases.is_empty(),"locations":task.locations
        }));
    }
    Ok(json!({
        "capabilities":plan.tasks.len(),"verified":verified,"without_contract":missing,
        "contracted_cases":local.len(),"verified_cases":verified_cases,"tasks":rows,"warnings":plan.warnings,
        "last_replay":last_id,"last_replay_error":last_error,
        "exercised_in_last_replay":local.iter().filter(|c|exercised(c)).count()
    }))
}

fn provenance(e: &Evidence) -> Result<Value> {
    Ok(
        json!({"id":e.id,"profile":e.profile,"os":e.os,"arch":e.arch,"runner":e.runner,"build":e.identity,"digest":hash(e)?,"repetitions":e.repetitions}),
    )
}

fn inspect(run: &str, case: Option<&str>, step: Option<usize>) -> Result<Value> {
    let e = storage::load(run)?;
    let mut rows = Vec::new();
    for c in &e.cases {
        if case.is_some_and(|id| id != c.id) {
            continue;
        }
        for (input, obs) in c.steps.iter().zip(&e.observations[&c.id]) {
            if step.is_some_and(|n| n != obs.step) {
                continue;
            }
            rows.push(json!({"case":c.id,"capability":c.capability,"observers":c.observers,"input":input,"observation":obs,
                "stdout_utf8":String::from_utf8(decode(&obs.stdout)?).ok(),"stderr_utf8":String::from_utf8(decode(&obs.stderr)?).ok()}));
        }
    }
    ensure!(!rows.is_empty(), "no matching case or step");
    Ok(json!({"run":provenance(&e)?,"baseline":e.baseline,"scope":e.scope,"steps":rows}))
}

fn report(run: Option<&str>, images: bool) -> Result<(u8, Value)> {
    let name = match run {
        Some(s) => s.to_owned(),
        None => storage::last()?,
    };
    let e = storage::load(&name)?;
    let base = storage::load(
        e.baseline
            .as_deref()
            .context("report requires a replay ID")?,
    )?;
    let (comparison, details) = verdict(&e, &base)?;
    let visual = super::diagnostics::analyze(&e, &base, images)?;
    let mut reproduce = vec![
        format!(
            "linux-anything replay --baseline {} --build {}{} --id reproduced",
            base.id,
            e.profile,
            e.scope
                .as_ref()
                .map(|s| format!(" --case {s}"))
                .unwrap_or_default()
        ),
        format!(
            "linux-anything gate --run reproduced{}",
            e.scope
                .as_ref()
                .map(|s| format!(" --scope {s}"))
                .unwrap_or_default()
        ),
    ];
    if e.repetitions > 2 {
        reproduce[0].push_str(" --measure");
    }
    let freshness = current(&e, &base);
    let stale = freshness.is_err();
    let preservation = if !stale && e.parity.is_some() {
        super::parity::summary(Some(&e))?
    } else {
        None
    };
    let eligibility = freshness.and_then(|_| {
        ensure!(
            details["fallback_count"] == 0,
            "compatibility fallbacks recorded"
        );
        graph::check_gate(&e, false)
    });
    let (code, status) = if stale {
        (3, "stale")
    } else if comparison != 0 {
        (1, "failed")
    } else if eligibility.is_err() {
        (3, "unverified")
    } else {
        (0, "matched")
    };
    let diffs = details["differences"]
        .as_array()
        .context("missing comparison details")?;
    let cases: Vec<_> = e
        .cases
        .iter()
        .map(|c| {
            let changes: Vec<_> = diffs
                .iter()
                .filter(|d| d["case"] == c.id)
                .map(|d| json!({"step":d["step"],"field":d["field"]}))
                .collect();
            json!({"id":c.id,"capability":c.capability,"observers":c.observers,
            "steps":c.steps.len(),"required":c.required,"changes":changes})
        })
        .collect();
    Ok((
        code,
        json!({
            "preservation":preservation,"visual":visual,"reproduce":reproduce,
            "status":status,"desktop_coverage":details["desktop_coverage"],"comparison":details["status"],"scope":e.scope,
            "source":provenance(&base)?,"candidate":provenance(&e)?,
            "video":details["video"],"source_video":super::video::summary(&base),"media":details["media"],"source_media":super::audio::summary(&base),"graphics":details["graphics"],"source_graphics":super::graphics::summary(&base),"multimedia":details["multimedia"],"source_multimedia":super::multimedia::summary(&base),"enterprise":details["enterprise"],"source_enterprise":super::enterprise::summary(&base),"hardware":details["hardware"],"source_hardware":super::hw_obs::summary(&base),"cases":cases,"fallback_count":details["fallback_count"],"resources":details["resources"],
            "reason":eligibility.err().map(|e|format!("{e:#}")),
            "inspect":format!("linux-anything diff --run {}",e.id),"task_inputs":e.task_inputs
        }),
    ))
}

fn xml(s: &str) -> String {
    s.chars().filter(|&c|matches!(c,'\t'|'\n'|'\r'|' '..='\u{d7ff}'|'\u{e000}'..='\u{fffd}'|'\u{10000}'..='\u{10ffff}')).collect::<String>()
    .replace('&',"&amp;").replace('<',"&lt;").replace('>',"&gt;").replace('"',"&quot;")
}

fn render(v: &Value, format: Format) {
    let text = |k: &str| v[k].as_str().unwrap_or_default();
    let cases = v["cases"].as_array().unwrap();
    let summary = |c: &Value| {
        c["changes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|d| format!("step {} {}", d["step"], d["field"].as_str().unwrap()))
            .collect::<Vec<_>>()
            .join(", ")
    };
    if matches!(format, Format::Junit) {
        let incomplete = matches!(text("status"), "stale" | "unverified");
        let failures = cases
            .iter()
            .filter(|c| !c["changes"].as_array().unwrap().is_empty())
            .count();
        println!(
            r#"<testsuite name="linux-anything" tests="{}" failures="{}" errors="{}">"#,
            cases.len(),
            if incomplete { 0 } else { failures },
            if incomplete { cases.len() } else { 0 }
        );
        for c in cases {
            println!(
                r#"<testcase classname="{}" name="{}">"#,
                c["capability"].as_str().unwrap(),
                c["id"].as_str().unwrap()
            );
            if incomplete {
                println!("<error>{}</error>", xml(text("reason")))
            } else if !summary(c).is_empty() {
                println!("<failure>{}</failure>", xml(&summary(c)))
            }
            println!("</testcase>");
        }
        println!("</testsuite>");
        return;
    }
    println!(
        "# Replay report\n\n**{}** · Scope {}\n",
        text("status"),
        v["scope"].as_str().unwrap_or("full suite")
    );
    for label in ["source", "candidate"] {
        let a = &v[label];
        println!(
            "- {label} {} on {} {} with runner {} and build {}",
            a["id"], a["os"], a["arch"], a["runner"], a["build"]
        );
    }
    println!("\nCompatibility calls {}\n", v["fallback_count"]);
    if let Some(reason) = v["reason"].as_str() {
        println!("{}\n", reason.escape_debug());
    }
    for c in cases {
        let changes = summary(c);
        println!(
            "- {} · {} steps · {}",
            c["id"],
            c["steps"],
            if changes.is_empty() {
                "no observed differences".into()
            } else {
                changes.escape_debug().to_string()
            }
        );
    }
    if let Some(reason) = v["reason"].as_str() {
        println!("\nGate detail\n\n    {}", reason.escape_debug());
    }
    println!("\n## Evidence\n");
    for side in ["source", "candidate"] {
        let profile = &v[side];
        println!(
            "- {side} · {} {} · runner {} · build `{}`",
            profile["os"],
            profile["arch"],
            profile["runner"],
            profile["build"].as_str().unwrap_or_default()
        );
    }
    if let Some(rows) = v["preservation"]["features"].as_array() {
        println!("\n## Application coverage\n");
        for row in rows {
            println!(
                "    {}  {}  {}  {}  {}",
                row["id"], row["feature"]["name"], row["strategy"], row["state"], row["blocked"]
            );
        }
    }
    if let Some(regions) = v["visual"]["regions"].as_array().filter(|r| !r.is_empty()) {
        println!("\n## Rendering\n");
        for side in ["source_environment", "candidate_environment"] {
            println!("    {side}  {}", v["visual"][side]);
        }
        for row in regions {
            println!(
                "    {} step {} action {}  {} changed  peak {}  bounds {}",
                row["case"], row["step"], row["action"], row["changed"], row["peak"], row["bounds"]
            );
        }
    }
    println!(
        "\n## Reproduce\n\nWith the original baseline imported and both profiles configured\n"
    );
    for cmd in v["reproduce"].as_array().unwrap() {
        println!("    {}", cmd.as_str().unwrap())
    }
    println!(
        "\nRun {} for expected and observed values.",
        text("inspect")
    );
}

impl Action {
    pub fn run(&self, json_output: bool) -> Result<ExitCode> {
        let (code, mut result) = match self {
            Self::Init {
                tool,
                original,
                linux,
            } => {
                id(tool)?;
                ensure!(
                    !original.trim().is_empty() && !linux.trim().is_empty(),
                    "both programs are required"
                );
                let path = Path::new("linux-anything.toml");
                ensure!(!path.try_exists()?, "linux-anything.toml already exists");
                let config = json!({"profiles":{"original":{"program":original,"tool":tool},"linux":{"program":linux,"tool":tool}}});
                let data = toml::to_string_pretty(&config)?;
                fs::create_dir_all("scenarios")?;
                fs::create_dir_all(".linux-anything")?;
                let state = Path::new(".linux-anything/migration.json");
                if !state.try_exists()? {
                    storage::write(
                        state,
                        &serde_json::to_vec_pretty(&StateFile::default())?,
                        false,
                    )?;
                }
                storage::write(path, data.as_bytes(), false)?;
                (
                    0,
                    json!({"status":"initialized","tool":tool,"profiles":config["profiles"]}),
                )
            }
            Self::Visual(Visual::Diff { run, out }) => {
                super::diagnostics::run(run.as_deref(), out.as_deref())?
            }
            Self::Parity { init } => (0, super::parity::init(init)?),
            Self::Surface { path, out } => (0, super::surface::run(path, out.as_deref())?),
            Self::Inspect { run, case, step } => (0, inspect(run, case.as_deref(), *step)?),
            Self::Coverage {
                unverified,
                run,
                surface,
            } => {
                if *surface || run.is_some() {
                    (0, super::parity::coverage(run.as_deref())?)
                } else {
                    (0, coverage(*unverified)?)
                }
            }
            Self::Probe {
                observer,
                profile,
                case,
            } => {
                id(profile)?;
                let mut selected = cases(case.as_deref())?;
                selected.retain(|c| c.observes(observer));
                ensure!(
                    !selected.is_empty(),
                    "no approved scenario exercises {observer}"
                );
                let e = capture("probe", profile, case.clone(), selected, None, false)?;
                let mut summary = super::original_summary(&e, "passed");
                summary["observer"] = json!(observer);
                (0, summary)
            }
            Self::Report { run, format } => report(
                run.as_deref(),
                matches!(format, Format::Html) && !json_output,
            )?,
        };
        result["schema_version"] = json!(1);
        if json_output
            || matches!(
                self,
                Self::Report {
                    format: Format::Json,
                    ..
                }
            )
        {
            println!("{result}")
        } else if matches!(self, Self::Surface { .. }) {
            println!("{} source files", result["files"]);
            for (kind, count) in result["counts"].as_object().context("missing counts")? {
                println!("  {kind:<20} {count}");
            }
            for w in result["warnings"].as_array().context("missing warnings")? {
                eprintln!("warning {w}");
            }
        } else if let Self::Report { format, .. } = self {
            if matches!(format, Format::Html) {
                println!("{}", super::diagnostics::html(&result)?);
            } else {
                render(&result, *format)
            }
        } else if let Some(items) = result["features"].as_array() {
            println!("{} features | {}", items.len(), result["counts"]);
            for row in items {
                println!(
                    "{} | {} | {} | {}",
                    row["id"], row["state"], row["feature"]["name"], row["strategy"]
                );
            }
        } else if matches!(self, Self::Coverage { .. }) {
            println!(
                "{} of {} capabilities verified | {} missing contracts | {} of {} cases verified",
                result["verified"],
                result["capabilities"],
                result["without_contract"],
                result["verified_cases"],
                result["contracted_cases"]
            );
            for t in result["tasks"].as_array().unwrap() {
                println!(
                    "  {} | {} | {} cases",
                    t["capability"],
                    t["state"],
                    t["cases"].as_array().unwrap().len()
                );
                if let Some(reason) = t["stale"].as_str() {
                    println!("    stale · {reason}")
                }
            }
        } else {
            println!("{}", serde_json::to_string_pretty(&result)?)
        }
        Ok(ExitCode::from(code))
    }
}
