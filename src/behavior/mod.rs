mod audio;
mod enterprise;
mod graphics;
mod hw_obs;
mod multimedia;
mod video;
pub use audio::devices as audio_devices;
mod compare;
pub(crate) mod desktop;
mod diagnostics;
pub mod discovery;
pub(crate) mod exercise;
mod interact;
mod metrics;
pub(crate) mod model;
pub(crate) mod parity;
mod peers;
pub mod proof;
pub mod release;
mod rendering;
pub mod review;
mod runner;
mod scaffold;
mod service;
pub(crate) mod storage;
mod surface;

use anyhow::{Context, Result, ensure};
use clap::Subcommand;
pub use model::OBSERVERS;
use model::*;
use serde_json::{Value, json};
use std::{path::PathBuf, process::ExitCode};

pub fn macos_accessibility_trusted() -> Option<bool> {
    #[cfg(target_os = "macos")]
    {
        Some(desktop::trusted())
    }
    #[cfg(not(target_os = "macos"))]
    {
        None
    }
}

pub fn desktop_environment() -> Value {
    #[cfg(target_os = "linux")]
    {
        let mode = desktop::linux::backend().ok();
        let setting = |key: &str, valid: &[&str]| {
            std::env::var(key)
                .ok()
                .filter(|s| valid.contains(&s.as_str()))
        };
        json!({
            "session":mode,
            "keyboard":match mode {
                Some("x11")=>Some("xtest".to_owned()),
                Some("wayland")=>setting("LA_WAYLAND_INPUT",&["portal","wtype"]),
                _=>None
            },
            "capture":match mode {
                Some("x11")=>Some("x11".to_owned()),
                Some("wayland")=>setting("LA_WAYLAND_CAPTURE",&["portal","sway"]),
                _=>None
            },
            "gdk_scale":std::env::var("GDK_SCALE").ok().and_then(|s|s.parse::<u32>().ok()),
            "gdk_dpi_scale":std::env::var("GDK_DPI_SCALE").ok().and_then(|s|s.parse::<f32>().ok()),
        })
    }
    #[cfg(not(target_os = "linux"))]
    {
        Value::Null
    }
}

pub fn desktop_backend() -> Option<&'static str> {
    match std::env::consts::OS {
        "windows" => Some("Windows UI Automation"),
        "macos" => Some("macOS Accessibility"),
        "linux" => Some("Linux AT-SPI"),
        _ => None,
    }
}

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Validate local scenarios and list the cases in scope")]
    Scenario {
        #[command(subcommand)]
        action: Scenario,
    },
    #[command(about = "Capture the original in fresh profiles and check its contract")]
    Record {
        #[arg(long, help = "Run a warmup and three timed samples per case")]
        measure: bool,
        #[arg(long, default_value = "original")]
        profile: String,
        #[arg(long)]
        id: String,
        #[arg(help = "Exact scenario ID or capability")]
        #[arg(long)]
        case: Option<String>,
    },
    #[command(about = "Preview a baseline or write it to a new portable file")]
    Export {
        id: String,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    #[command(about = "Validate and register a baseline without executing it")]
    Import { file: PathBuf },
    #[command(about = "Run a locally configured candidate against an approved baseline")]
    Replay {
        #[arg(long, help = "Run a warmup and three timed samples per case")]
        measure: bool,
        #[arg(long)]
        baseline: String,
        #[arg(help = "Local prebuilt profile in linux-anything.toml")]
        #[arg(long, visible_alias = "profile", default_value = "linux")]
        build: String,
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        id: Option<String>,
    },
    #[command(about = "Compare stored results without running either application")]
    Diff {
        #[arg(long, conflicts_with = "run")]
        last: bool,
        #[arg(long)]
        run: Option<String>,
    },
    #[command(about = "Require matching evidence and current local build and scenario identities")]
    Gate {
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        scope: Option<String>,
    },
}
#[derive(Subcommand)]
pub enum Scenario {
    #[command(about = "Generate an invocation scenario from a recorded button inventory")]
    Interact {
        #[arg(long)]
        recording: String,
        #[arg(long)]
        case: String,
        #[arg(long)]
        button: String,
        #[arg(long)]
        id: String,
        #[arg(long)]
        out: PathBuf,
    },
    #[command(about = "Validate an ID, a capability or all local scenarios")]
    Check { scope: Option<String> },
    #[command(about = "List local contracts, required observers and step counts")]
    List { scope: Option<String> },
    #[command(about = "Create a single-step process contract without launching it")]
    Create {
        id: String,
        #[arg(long)]
        capability: String,
        #[arg(long)]
        tool: String,
        #[arg(long = "arg", allow_hyphen_values = true)]
        args: Vec<String>,
        #[arg(long, default_value_t = 0, allow_hyphen_values = true)]
        expect_exit: i32,
        #[arg(long)]
        expect_stdout: Option<String>,
    },
    #[command(about = "Scaffold starter scenario contracts from an ingest JSON report")]
    Scaffold {
        #[arg(long = "from-ingest", value_name = "FILE")]
        from_ingest: PathBuf,
        #[arg(long, default_value = "app")]
        tool: String,
        #[arg(long, default_value = "scenarios", value_name = "DIR")]
        out: PathBuf,
        #[arg(long)]
        overwrite: bool,
    },
}

fn detect_binary_arch(p: &Profile) -> Option<String> {
    let target = p.library.clone().or_else(|| p.executable().ok())?;
    let bytes = std::fs::read(target).ok()?;
    if bytes.starts_with(b"\x7fELF") && bytes.len() >= 20 {
        let machine = u16::from_le_bytes([bytes[18], bytes[19]]);
        return Some(
            match machine {
                62 => "x86_64",
                183 => "arm64",
                3 => "x86",
                40 => "arm",
                _ => return None,
            }
            .into(),
        );
    }
    if bytes.starts_with(b"MZ")
        && let Ok(pe) = crate::ingest::native::parse_pe(&bytes)
    {
        return Some(pe.arch);
    }
    if crate::ingest::native::is_macho(&bytes)
        && let Ok(m) = crate::ingest::native::parse_macho(&bytes)
        && let Some(first) = m.slices.first()
    {
        return Some(first.arch.clone());
    }
    None
}

fn capture(
    name: &str,
    profile: &str,
    scope: Option<String>,
    cases: Vec<Case>,
    baseline: Option<&Evidence>,
    measure: bool,
) -> Result<Evidence> {
    for c in &cases {
        desktop::available(c)?;
    }
    let p = Profile::load(profile)?;
    let parity = parity::stamp(baseline.is_some())?;
    let identity = p.identity(&cases)?;
    for c in &cases {
        audio::preflight(&p, c)?;
        video::preflight(&p, c)?;
        if c.observes("preferences") {
            p.backend()?;
        }
        for step in &c.steps {
            ensure!(step.run[0] == p.tool, "{} requests a different tool", c.id)
        }
    }
    let repetitions = if measure {
        4
    } else if baseline.is_none() {
        2
    } else {
        1
    };
    let mut observations = std::collections::BTreeMap::new();
    let mut budget = MAX;
    for c in &cases {
        let mut first = runner::execute(&p, c, &mut budget)?;
        if baseline.is_none() {
            compare::assertions(c, &first)?;
        }
        for _ in 1..repetitions {
            let mut repeat_budget = MAX;
            let again = runner::run(&p, c, &mut repeat_budget, measure)?;
            if baseline.is_none() {
                compare::assertions(c, &again)?;
            }
            let changes = compare::diff(c, &first, &again)?;
            ensure!(
                changes.is_empty(),
                "unstable {} in {} at step {} ({})",
                if baseline.is_none() {
                    "original"
                } else {
                    "candidate"
                },
                c.id,
                changes[0].step,
                changes[0].field
            );
            for (o, mut repeat) in first.iter_mut().zip(again) {
                ensure!(
                    o.fallbacks == repeat.fallbacks,
                    "unstable compatibility use"
                );
                video::merge(o, &mut repeat, &mut budget)?;
                audio::merge(o, repeat, &mut budget)?;
            }
        }
        observations.insert(c.id.clone(), first);
    }
    ensure!(
        identity == p.identity(&cases)?,
        "build changed during execution"
    );
    ensure!(
        parity == parity::stamp(baseline.is_some())?,
        "parity inputs changed during capture"
    );
    Ok(Evidence {
        rendering: cases
            .iter()
            .any(|c| c.observes("desktop"))
            .then(rendering::capture),
        parity,
        desktop_contract: desktop_contract()?,
        task_inputs: Map::new(),
        schema_version: 1,
        runner: VERSION.into(),
        os: std::env::consts::OS.into(),
        arch: std::env::consts::ARCH.into(),
        binary_arch: detect_binary_arch(&p),
        id: name.into(),
        profile: profile.into(),
        identity,
        baseline: baseline.map(|e| e.id.clone()),
        baseline_digest: baseline.map(hash).transpose()?,
        cases,
        observations,
        scope,
        repetitions,
    })
}
fn approved(baseline: &Evidence, scope: Option<&str>) -> Result<Vec<Case>> {
    ensure!(
        baseline.baseline.is_none(),
        "expected an original recording"
    );
    parity::approved(baseline)?;
    if let Some(expected) = &baseline.desktop_contract {
        ensure!(
            desktop_contract()?.as_ref() == Some(expected),
            "desktop contract differs from the recording"
        );
    }
    let local = cases(scope)?;
    let recorded: Vec<_> = baseline.cases.iter().filter(|c| c.matches(scope)).collect();
    ensure!(
        local.iter().eq(recorded),
        "local and recorded scenarios differ or coverage is incomplete"
    );
    Ok(local)
}
pub(crate) fn verdict(e: &Evidence, base: &Evidence) -> Result<(u8, Value)> {
    ensure!(
        base.baseline.is_none()
            && e.baseline.as_ref() == Some(&base.id)
            && e.baseline_digest.as_ref() == Some(&hash(base)?),
        "baseline identity changed"
    );
    ensure!(
        base.cases
            .iter()
            .filter(|c| c.matches(e.scope.as_deref()))
            .eq(e.cases.iter()),
        "missing or changed scenario"
    );
    ensure!(
        base.desktop_contract.is_none() || base.desktop_contract == e.desktop_contract,
        "desktop contract changed"
    );
    parity::linked(e, base)?;
    let mut differences = vec![];
    let mut failed = 0;
    for c in &e.cases {
        let original = base
            .observations
            .get(&c.id)
            .context("missing original observation")?;
        let candidate = e
            .observations
            .get(&c.id)
            .context("missing candidate observation")?;
        let changes = compare::diff(c, original, candidate)?;
        if !changes.is_empty() {
            failed += 1
        }
        differences.extend(changes);
    }
    let fallbacks: Vec<_> = e
        .observations
        .values()
        .flatten()
        .flat_map(|o| &o.fallbacks)
        .collect();
    let fallback_ledger = crate::planner::subsystem::extract_fallbacks(e);
    let status = if failed == 0 { "matched" } else { "failed" };
    let fidelity = desktop::fidelity::assess(e)?;
    Ok((
        u8::from(failed != 0),
        json!({"status":status,"run":e.id,"baseline":base.id,"scope":e.scope,"desktop_coverage":fidelity,
        "source_os":base.os,"candidate_os":e.os,"source_arch":base.arch,"candidate_arch":e.arch,"source_binary_arch":base.binary_arch,"candidate_binary_arch":e.binary_arch,"video":video::summary(e),"media":audio::summary(e),"graphics":graphics::summary(e),"multimedia":multimedia::comparison(e,Some(base)),"enterprise":enterprise::summary(e),"hardware":hw_obs::summary(e),"resources":metrics::summary(base,Some(e)),"cases":e.cases.len(),"matched":e.cases.len()-failed,
        "failed":failed,"differences":differences,"fallback_count":fallbacks.len(),"fallbacks":fallbacks,"fallback_ledger":fallback_ledger}),
    ))
}

fn current(e: &Evidence, base: &Evidence) -> Result<()> {
    parity::check(e)?;
    let scope = &e.scope;
    ensure!(
        approved(base, scope.as_deref())? == e.cases,
        "stale scenarios"
    );
    ensure!(
        e.runner == VERSION && e.os == std::env::consts::OS && e.arch == std::env::consts::ARCH,
        "runner or host changed"
    );
    ensure!(
        Profile::load(&e.profile)?.identity(&e.cases)? == e.identity,
        "candidate or profile changed"
    );
    Ok(())
}

fn original_summary(e: &Evidence, status: &str) -> Value {
    json!({"status":status,"id":e.id,"os":e.os,"arch":e.arch,"cases":e.cases.len(),"repetitions":e.repetitions,
        "video":video::summary(e),"media":audio::summary(e),"graphics":graphics::summary(e),"multimedia":multimedia::summary(e),"enterprise":enterprise::summary(e),"hardware":hw_obs::summary(e),"resources":metrics::summary(e,None),"case_ids":e.cases.iter().map(|c|&c.id).collect::<Vec<_>>()})
}
impl Action {
    fn execute(&self, code: &mut u8) -> Result<(u8, Value)> {
        match self {
            Self::Scenario {
                action: Scenario::Check { scope },
            } => {
                let list = cases(scope.as_deref())?;
                Ok((
                    0,
                    json!({"status":"valid","cases":list.len(),"case_ids":list.iter().map(|c|&c.id).collect::<Vec<_>>()}),
                ))
            }
            Self::Scenario {
                action:
                    Scenario::Interact {
                        recording,
                        case,
                        button,
                        id,
                        out,
                    },
            } => Ok((0, interact::generate(recording, case, button, id, out)?)),
            Self::Scenario {
                action: Scenario::List { scope },
            } => {
                let rows=inventory()?.into_iter().filter(|c|c.matches(scope.as_deref())).map(|c|json!({"id":c.id,"capability":c.capability,"steps":c.steps.len(),"required":c.required,"observers":c.observers})).collect::<Vec<_>>();
                Ok((
                    0,
                    json!({"status":"listed","cases":rows.len(),"scenarios":rows}),
                ))
            }
            Self::Scenario {
                action:
                    Scenario::Create {
                        id: name,
                        capability,
                        tool,
                        args,
                        expect_exit,
                        expect_stdout,
                    },
            } => {
                id(name)?;
                safe_path(name)?;
                let mut run = vec![tool.clone()];
                run.extend_from_slice(args);
                let case: Case = serde_json::from_value(
                    json!({"id":name,"capability":capability,"observers":["process"],"steps":[{"run":run,"expect_exit":expect_exit,"expect_stdout":expect_stdout}]}),
                )?;
                case.check()?;
                std::fs::create_dir_all("scenarios")?;
                ensure!(
                    !inventory()?.iter().any(|c| c.id == *name),
                    "scenario ID already exists"
                );
                let path = PathBuf::from("scenarios").join(format!("{name}.toml"));
                let body = toml::to_string_pretty(&case)?;
                ensure!(body.len() <= STREAM as usize, "scenario exceeds 1 MiB");
                storage::write(&path, body.as_bytes(), false)?;
                Ok((
                    0,
                    json!({"status":"created","cases":1,"id":name,"path":path}),
                ))
            }
            Self::Scenario {
                action:
                    Scenario::Scaffold {
                        from_ingest,
                        tool,
                        out,
                        overwrite,
                    },
            } => Ok((
                0,
                scaffold::from_ingest(from_ingest, tool, out, *overwrite)?,
            )),
            Self::Record {
                measure,
                profile,
                id: name,
                case,
            } => {
                id(profile)?;
                storage::reserve(name)?;
                let list = cases(case.as_deref())?;
                let e = capture(name, profile, case.clone(), list, None, *measure)?;
                let msg = original_summary(&e, "recorded");
                storage::save(e, None)?;
                Ok((0, msg))
            }
            Self::Export { id: name, out } => {
                let e = storage::load(name)?;
                ensure!(
                    e.baseline.is_none(),
                    "only original baselines can be exported"
                );
                let mut msg =
                    original_summary(&e, if out.is_some() { "exported" } else { "preview" });
                msg["contents"] = json!(
                    "Includes runtime effect names and source locations when requested, arguments, stdin, fixture data, raw streams, file names and hashes, preferences, service requests and replies, desktop actions, accessible labels, edit values and any requested RGB crops, audio exports, aligned live samples, endpoint identifiers, rendering and locale settings, MIDI files, encoded exports, decoded video and soundtrack data, seek images, live video samples and any recorded measurements. Review locally before transfer."
                );
                if let Some(path) = out {
                    msg["path"] = json!(path);
                    storage::save(e, Some(path))?;
                }
                Ok((0, msg))
            }
            Self::Import { file } => {
                let e = storage::read_bundle(file)?;
                ensure!(
                    e.baseline.is_none() && e.baseline_digest.is_none(),
                    "not an original recording"
                );
                let msg = original_summary(&e, "imported");
                storage::reserve(&e.id)?;
                storage::save(e, None)?;
                Ok((0, msg))
            }
            Self::Replay {
                measure,
                baseline,
                build,
                case,
                id: name,
            } => {
                id(build)?;
                id(baseline)?;
                let name = name.clone().unwrap_or_else(|| {
                    format!(
                        "replay-{}",
                        std::time::SystemTime::now()
                            .duration_since(std::time::UNIX_EPOCH)
                            .unwrap_or_default()
                            .as_nanos()
                    )
                });
                storage::reserve(&name)?;
                storage::point_to("")?;
                *code = 3;
                let base = storage::load(baseline)?;
                let scope = case.clone().or_else(|| base.scope.clone());
                let local = approved(&base, scope.as_deref())?;
                *code = 2;
                let inputs = crate::planner::graph::snapshot()?;
                let mut e = capture(&name, build, scope, local, Some(&base), *measure)?;
                e.task_inputs = inputs;
                let fallback_updates = crate::planner::subsystem::extract_fallbacks(&e);
                let result = verdict(&e, &base)?;
                storage::save(e, None)?;
                storage::point_to(&name)?;
                crate::planner::graph::record_fallback_map(&fallback_updates)?;
                Ok(result)
            }
            Self::Diff { run, .. } | Self::Gate { run, .. } => {
                *code = 3;
                let name = match run {
                    Some(s) => s.clone(),
                    None => storage::last()?,
                };
                let e = storage::load(&name)?;
                let base = storage::load(e.baseline.as_deref().context("expected a replay ID")?)?;
                if let Self::Gate { scope, .. } = self {
                    ensure!(
                        &e.scope == scope,
                        "replay scope differs from gate scope; run the full suite or request the recorded scope"
                    );
                    current(&e, &base)?;
                }
                let result = verdict(&e, &base)?;
                if matches!(self, Self::Gate { .. }) && result.0 == 0 {
                    ensure!(
                        result.1["fallback_count"] == 0,
                        "candidate used compatibility fallbacks: {}",
                        result.1["fallbacks"]
                    );
                    crate::planner::graph::check_gate(&e, true)?;
                }
                Ok(result)
            }
        }
    }
    pub fn run(&self, json_output: bool) -> ExitCode {
        let mut error_code = 2;
        let (code, mut value) = self.execute(&mut error_code).unwrap_or_else(|err| {
            let message = format!("{err:#}");
            eprintln!("error: {message}");
            (
                error_code,
                json!({"status":if error_code==3{"incomplete"}else{"error"},"reason":message}),
            )
        });
        value["schema_version"] = json!(1);
        if json_output {
            println!("{value}")
        } else if code <= 1 {
            let string = |key: &str| value[key].as_str().unwrap_or_default();
            let name = if value["run"].is_string() {
                string("run")
            } else {
                string("id")
            };
            println!("{} {} | {} cases", string("status"), name, value["cases"]);
            if let Some(missing) = value["desktop_coverage"]["missing"].as_array() {
                for item in missing {
                    println!(
                        "  desktop coverage missing | {}",
                        item.as_str().unwrap_or_default()
                    );
                }
            }
            for observer in ["graphics", "multimedia", "enterprise", "hardware"] {
                if let Some(rows) = value[observer].as_array() {
                    for row in rows {
                        println!(
                            "  {observer} | {} | {}",
                            row["case"], row["verification_mode"]
                        );
                    }
                }
            }
            if let Some(rows) = value["scenarios"].as_array() {
                for row in rows {
                    println!(
                        "  {} | {} | {} steps | {}",
                        row["id"], row["capability"], row["steps"], row["observers"]
                    );
                }
            }
            if let Some(ids) = value["case_ids"].as_array() {
                for id in ids {
                    println!("  {}", id.as_str().unwrap_or_default())
                }
            }
            if let Some(note) = value["contents"].as_str() {
                println!("{note}")
            }
            if let Some(rows) = value["video"].as_array() {
                for row in rows {
                    println!(
                        "  {} step {} take {} | {} frames, seek {}, offsets {} us, drift {} us",
                        row["case"].as_str().unwrap_or_default(),
                        row["step"],
                        row["take"],
                        row["frames"],
                        row["seek_frame"],
                        row["offsets_us"],
                        row["drift_us"]
                    )
                }
            }
            if let Some(rows) = value["media"].as_array() {
                for row in rows {
                    let case = row["case"].as_str().unwrap_or_default();
                    let step = &row["step"];
                    if let Some(count) = row.get("midi_events") {
                        println!("  {case} step {step} | {count} MIDI events");
                    } else {
                        println!(
                            "  {case} step {step} | PCM16, {} Hz, {} frames, {}",
                            row["sample_rate"], row["frames"], row["channels"]
                        );
                    }
                    if let Some(takes) = row["live"].as_array() {
                        for take in takes {
                            println!(
                                "    {} | median {} us, max {} us, {} xruns",
                                take["driver"], take["median_us"], take["max_us"], take["xruns"]
                            );
                        }
                    }
                }
            }
            if let Some(rows) = value["resources"].as_array() {
                for row in rows {
                    let describe = |v: &Value| {
                        if v.is_null() {
                            "unmeasured".into()
                        } else {
                            format!(
                                "{} us, {} bytes",
                                v["median_wall_us"],
                                v["max_resident_bytes"]
                                    .as_u64()
                                    .map(|n| n.to_string())
                                    .unwrap_or_else(|| "unknown".into())
                            )
                        }
                    };
                    let mut report = describe(&row["source"]);
                    if let Some(candidate) = row.get("candidate") {
                        report.push_str(&format!(" -> {}", describe(candidate)));
                    }
                    println!(
                        "  {} step {} | {report}",
                        row["case"].as_str().unwrap_or_default(),
                        row["step"]
                    );
                }
            }
            if let Some(diffs) = value["differences"].as_array() {
                if value["fallback_count"] != 0 {
                    println!("Compatibility calls: {}", value["fallbacks"])
                }
                println!(
                    "{} ({} {}) -> {} {} | {} matched, {} failed",
                    string("baseline"),
                    string("source_os"),
                    string("source_arch"),
                    string("candidate_os"),
                    string("candidate_arch"),
                    value["matched"],
                    value["failed"]
                );
                for d in diffs.iter().take(20) {
                    let text = |field: &str| d[field].as_str().unwrap_or_default();
                    println!(
                        "  {} step {} | {}: expected {}, observed {}",
                        text("case"),
                        d["step"],
                        text("field").escape_debug(),
                        text("expected"),
                        text("observed")
                    );
                }
                if diffs.len() > 20 {
                    println!(
                        "  {} more differences; use --json for all",
                        diffs.len() - 20
                    )
                }
            }
        }
        ExitCode::from(code)
    }
}
