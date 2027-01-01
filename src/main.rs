use anyhow::{Context, Result};
use clap::{Args, CommandFactory, FromArgMatches, Parser, Subcommand};
use linux_anything::{Options, Report, rules::RULES};
use serde_json::json;
use std::{path::PathBuf, process::ExitCode};

#[derive(Parser)]
#[command(
    version,
    about = "Analyze operating system dependencies and verify migrations to Linux"
)]
struct Cli {
    #[command(subcommand)]
    command: Command,
    #[arg(help = "Emit versioned JSON")]
    #[arg(long, global = true)]
    json: bool,
}
#[derive(Subcommand)]
enum Command {
    #[command(
        about = "Configure MCP server and workflow skill for supported coding agents"
    )]
    Setup(linux_anything::setup::SetupArgs),
    #[command(flatten)]
    Qualify(linux_anything::qualify::Action),
    #[command(flatten)]
    Recomp(linux_anything::recomp::Action),
    #[command(flatten)]
    Cleanroom(linux_anything::cleanroom::Action),
    #[command(flatten)]
    Abi(linux_anything::abi::Action),
    #[command(flatten)]
    Hardware(linux_anything::hardware::Action),
    #[command(flatten)]
    Ingest(linux_anything::ingest::Action),
    #[command(flatten)]
    Traps(linux_anything::traps::Action),
    #[command(flatten)]
    Discovery(linux_anything::behavior::discovery::Action),
    #[command(flatten)]
    Release(linux_anything::behavior::release::Action),
    #[command(flatten)]
    Review(linux_anything::behavior::review::Action),
    #[command(about = "Check replay outputs against independent requirements")]
    Proof {
        #[command(subcommand)]
        action: linux_anything::behavior::proof::Action,
    },
    #[command(flatten)]
    Migration(linux_anything::planner::Action),
    #[command(about = "Serve MCP tools over local standard input and output")]
    Mcp {
        #[arg(
            long,
            help = "Enable project writes and execution of configured programs"
        )]
        allow_execution: bool,
        #[arg(long, help = "Pin MCP path arguments inside this workspace root")]
        workspace_root: Option<PathBuf>,
        #[arg(long, help = "Verified owner authorization grant file for scoped edits")]
        authorize: Option<PathBuf>,
    },
    #[command(flatten)]
    Behavior(linux_anything::behavior::Action),
    #[command(about = "Check the embedded parsers and local runtime")]
    Doctor,
    #[command(about = "List local audio endpoints without opening a stream")]
    AudioDevices,
    #[command(about = "List findings, source locations and build targets")]
    Analyze(Scan),
    #[command(about = "Group active findings and identify migration blockers")]
    Assess(Scan),
    #[command(about = "Trace dependencies from targets through source locations to OS APIs")]
    Graph {
        #[command(flatten)]
        scan: Scan,
        #[arg(help = "Restrict paths to an API, rule or capability")]
        #[arg(long)]
        to: Option<String>,
    },
    #[command(about = "Look up an API, rule ID or finding in a project")]
    Explain {
        name: String,
        #[arg(long, default_value = ".")]
        path: PathBuf,
    },
}
#[derive(Args)]
struct Scan {
    #[arg(default_value = ".")]
    path: PathBuf,
    #[arg(help = "Override the inferred platform used for branch evaluation")]
    #[arg(long,value_parser=["macos","windows","linux"])]
    platform: Option<String>,
    #[arg(help = "Restrict results to this target and its linked targets")]
    #[arg(long, visible_alias = "from")]
    target: Option<String>,
    #[arg(help = "Mark an exact link dependency as unavailable on Linux (repeatable)")]
    #[arg(long)]
    unavailable: Vec<String>,
    #[arg(help = "Define a preprocessor macro NAME or NAME=VALUE (repeatable)")]
    #[arg(short = 'D', long)]
    define: Vec<String>,
    #[arg(help = "Undefine a preprocessor macro NAME (repeatable)")]
    #[arg(short = 'U', long)]
    undef: Vec<String>,
    #[arg(help = "Path to a compile_commands.json compilation database")]
    #[arg(long)]
    compile_commands: Option<PathBuf>,
    #[arg(help = "Probe built-in preprocessor macros from an explicit compiler binary")]
    #[arg(long)]
    compiler: Option<String>,
}
fn show(r: &Report, cmd: &Command) {
    println!(
        "{} sources | {} targets | {} findings | {} declared dependency blockers | {} warnings",
        r.sources.len(),
        r.targets.len(),
        r.findings.len(),
        r.blockers.len(),
        r.warnings.len()
    );
    for t in &r.targets {
        println!(
            "  {} [{}] {} ({} sources){}",
            t.name,
            t.system,
            t.manifest,
            t.sources.len(),
            if t.optional { " [optional]" } else { "" }
        );
        if !t.frameworks.is_empty() {
            println!("    {}", t.frameworks.join(", "))
        }
    }
    if matches!(cmd, Command::Analyze(_)) {
        for source in &r.sources {
            println!(
                "  {} [{} | {}] {}",
                source.file, source.language, source.analysis, source.build_hint
            )
        }
    }
    for b in &r.blockers {
        println!(
            "Unavailable dependency{}: {}",
            if b.optional { " (optional)" } else { "" },
            b.path.join(" -> ")
        )
    }
    if matches!(cmd, Command::Assess(_)) {
        println!("\n{}", r.strategy);
        for g in &r.groups {
            let first = r.findings.iter().find(|f| f.id == g.findings[0]).unwrap();
            println!(
                "\n{} ({}) | {} | {} active\n  {}:{} in {} uses {}\n  {}",
                g.capability,
                g.rule,
                g.class,
                g.findings.len(),
                first.site.file,
                first.site.line,
                first.site.symbol,
                first.api,
                g.recommendation,
            );
        }
    } else {
        for f in &r.findings {
            let s = &f.site;
            let target = if f.targets.is_empty() {
                "unassigned".into()
            } else {
                f.targets.join(", ")
            };
            println!(
                "\n{} -> {}:{}:{} -> {} -> {} [{} / {} / {} / source {:?}, Linux {:?}]",
                target,
                s.file,
                s.line,
                s.column,
                s.symbol,
                f.api,
                f.rule,
                f.evidence,
                f.confidence,
                s.state,
                s.linux_state
            );
            for trace in &f.traces {
                let route = trace
                    .path
                    .iter()
                    .map(|s| format!("{} ({}:{})", s.symbol, s.file, s.line))
                    .collect::<Vec<_>>();
                println!(
                    "  {} {}::{} | {} -> {}",
                    trace.mechanism,
                    trace.library,
                    trace.export,
                    route.join(" -> "),
                    f.api
                )
            }
            for c in &f.callers {
                println!("  possible caller: {} ({}:{})", c.symbol, c.file, c.line)
            }
            if matches!(cmd, Command::Analyze(_)) {
                println!("  {}. {}", f.class, f.recommendation)
            }
        }
    }
}
fn run(cli: Cli) -> Result<ExitCode> {
    match &cli.command {
        Command::Setup(args) => return linux_anything::setup::run(args, cli.json),
        Command::Qualify(action) => return action.run(cli.json),
        Command::Recomp(action) => return action.run(cli.json),
        Command::Cleanroom(action) => return action.run(cli.json),
        Command::Abi(action) => return action.run(cli.json),
        Command::Hardware(action) => return action.run(cli.json),
        Command::Ingest(action) => return action.run(cli.json),
        Command::Traps(action) => return action.run(cli.json),
        Command::Discovery(action) => return action.run(cli.json),
        Command::Release(action) => return action.run(cli.json),
        Command::Review(action) => return action.run(cli.json),
        Command::Proof { action } => return action.run(cli.json),
        Command::Migration(action) => {
            return match action.run(cli.json) {
                Err(e) if cli.json => {
                    println!(
                        "{}",
                        json!({"schema_version":1,"status":"error","reason":format!("{e:#}")})
                    );
                    Err(e)
                }
                other => other,
            };
        }
        Command::Mcp {
            allow_execution,
            workspace_root,
            authorize,
        } => linux_anything::mcp::serve_with_policy(
            *allow_execution,
            workspace_root.as_deref(),
            authorize.as_deref(),
        )?,
        Command::Behavior(action) => return Ok(action.run(cli.json)),
        Command::AudioDevices => {
            let devices = linux_anything::behavior::audio_devices()?;
            println!(
                "{}",
                serde_json::to_string_pretty(&json!({"schema_version":1,"devices":devices}))?
            );
            return Ok(ExitCode::SUCCESS);
        }
        Command::Doctor => {
            linux_anything::doctor()?;
            let host = std::env::consts::OS;
            let desktop = linux_anything::behavior::desktop_backend();
            let session = linux_anything::behavior::desktop_environment();
            let distribution = linux_anything::behavior::release::prerequisites();
            let trusted = linux_anything::behavior::macos_accessibility_trusted();
            if cli.json {
                println!(
                    "{}",
                    json!({"schema_version":1,"host":host,"distribution":distribution,"desktop_backend":desktop,"desktop_environment":session,"observers":linux_anything::behavior::OBSERVERS,"macos_accessibility_trusted":trusted,"version":env!("CARGO_PKG_VERSION"),"languages":linux_anything::LANGUAGES,"parsers":linux_anything::LANGUAGES.iter().filter(|l|l.analysis=="syntax").map(|l|l.name).collect::<Vec<_>>(),"rules":RULES.len()})
                )
            } else {
                println!(
                    "linux-anything {} on {host}\n{} languages and {} rules. Static analysis requires no external tools.\nDesktop backend: {}",
                    env!("CARGO_PKG_VERSION"),
                    linux_anything::LANGUAGES.len(),
                    RULES.len(),
                    desktop.unwrap_or("unavailable")
                );
                println!(
                    "Missing distribution prerequisites {}",
                    distribution["missing"]
                );
                if !session.is_null() {
                    println!(
                        "Linux desktop session {}",
                        session["session"].as_str().unwrap_or("unavailable")
                    );
                }
                if let Some(granted) = trusted {
                    println!(
                        "macOS Accessibility permission {}",
                        if granted { "granted" } else { "required" }
                    );
                }
            }
        }
        Command::Explain { name, path } => {
            let direct = RULES
                .iter()
                .find(|r| r.id == name || r.apis.contains(&name.as_str()));
            let finding = if direct.is_none() {
                linux_anything::analyze(path, &Options::default())?
                    .findings
                    .into_iter()
                    .find(|f| f.id == *name)
            } else {
                None
            };
            let r = direct
                .or_else(|| {
                    RULES
                        .iter()
                        .find(|r| finding.as_ref().is_some_and(|f| f.rule == r.id))
                })
                .context("unknown rule, API or finding")?;
            if cli.json {
                println!("{}", json!({"schema_version":1,"rule":r,"finding":finding}))
            } else {
                if let Some(f) = &finding {
                    println!(
                        "{}:{} {} in {}",
                        f.site.file, f.site.line, f.api, f.site.symbol
                    );
                }
                println!(
                    "{} | {} | {} | {}\n{}\nMatches: {}",
                    r.id,
                    r.platform,
                    r.capability,
                    r.class,
                    finding
                        .as_ref()
                        .map_or(r.recommendation, |f| f.recommendation),
                    r.apis.join(", ")
                )
            }
        }
        Command::Analyze(s) | Command::Assess(s) | Command::Graph { scan: s, .. } => {
            let mut r = linux_anything::analyze(
                &s.path,
                &Options {
                    platform: s.platform.clone(),
                    target: s.target.clone(),
                    unavailable: s.unavailable.clone(),
                    defines: s.define.clone(),
                    undefs: s.undef.clone(),
                    compile_commands: s.compile_commands.clone(),
                    compiler: s.compiler.clone(),
                },
            )?;
            if let Command::Graph { to: Some(name), .. } = &cli.command {
                r.findings
                    .retain(|f| f.api == *name || f.rule == name || f.capability == name);
                r.groups.clear();
                anyhow::ensure!(!r.findings.is_empty(), "no dependency paths to '{name}'");
            }
            for w in &r.warnings {
                eprintln!("warning: {w}")
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?)
            } else {
                show(&r, &cli.command)
            }
            if r.sources.is_empty() {
                return Ok(ExitCode::from(3));
            }
        }
    }
    Ok(ExitCode::SUCCESS)
}
const CORE_COMMANDS: &[&str] = &[
    "setup", "init", "assess", "plan", "record", "replay", "diff", "gate", "mcp", "doctor",
];

const EXTRA_COMMAND_GROUPS: &[(&str, &[&str])] = &[
    (
        "Analysis & inspection",
        &[
            "analyze",
            "graph",
            "explain",
            "rules",
            "traps",
            "abi",
            "ingest",
            "plugins-audit",
            "dotnet-probe",
            "deps",
            "hardware",
            "parity",
            "visual",
            "surface",
            "discover",
            "audio-devices",
        ],
    ),
    (
        "Migration & agent workflow",
        &[
            "status", "next", "decide", "handoff", "bridge", "ledger", "replace", "rollback",
            "retire",
        ],
    ),
    (
        "Scenarios, review & fuzzing",
        &[
            "scenario", "export", "import", "inspect", "coverage", "probe", "report", "fuzz",
            "minimize", "selftest", "proof",
        ],
    ),
    (
        "Distribution & upstream sync",
        &["package", "smoke", "matrix", "drift", "sync"],
    ),
    (
        "Binary-only & qualification",
        &["recompile", "cleanroom", "qualify"],
    ),
];

fn additional_commands_help() -> String {
    let mut out =
        String::from("Additional commands (run 'linux-anything <command> --help' for details):\n");
    for (group, names) in EXTRA_COMMAND_GROUPS {
        out.push_str(&format!("  {group:<30} {}\n", names.join(", ")));
    }
    out
}

fn build_cli() -> clap::Command {
    Cli::command()
        .mut_subcommands(|sub| {
            let name = sub.get_name();
            if let Some(idx) = CORE_COMMANDS.iter().position(|c| *c == name) {
                sub.display_order(idx)
            } else if name != "help" {
                sub.hide(true)
            } else {
                sub
            }
        })
        .after_help(additional_commands_help())
}

fn main() -> ExitCode {
    let matches = build_cli().get_matches();
    let cli = Cli::from_arg_matches(&matches).unwrap_or_else(|e| e.exit());
    let json_error = cli.json && !matches!(cli.command, Command::Migration(_));
    match run(cli) {
        Ok(code) => code,
        Err(e) => {
            if json_error {
                println!(
                    "{}",
                    json!({"schema_version":1,"status":"error","reason":format!("{e:#}")})
                );
            }
            eprintln!("error: {e:#}");
            ExitCode::from(2)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::BTreeSet;

    #[test]
    fn all_subcommands_are_classified_in_help() {
        let mut classified = BTreeSet::new();
        for name in CORE_COMMANDS {
            assert!(
                classified.insert(*name),
                "duplicate command '{name}' in CORE_COMMANDS"
            );
        }
        for (_, names) in EXTRA_COMMAND_GROUPS {
            for name in *names {
                assert!(
                    classified.insert(*name),
                    "duplicate command '{name}' in help groups"
                );
            }
        }
        let actual: BTreeSet<String> = Cli::command()
            .get_subcommands()
            .map(|c| c.get_name().to_string())
            .filter(|n| n != "help")
            .collect();
        let expected: BTreeSet<String> = classified.into_iter().map(str::to_string).collect();
        assert_eq!(actual, expected, "help classification out of sync with Cli");
    }
}
