mod audit;
mod drift;
mod sync;
pub(crate) use sync::Monitor;
pub(crate) mod elf;
mod matrix;
mod minimize;
mod package;
pub(super) mod sandbox;

use super::{compare, model::*, runner, storage};
use crate::planner::graph::{self, StateFile};
use anyhow::{Context, Result, bail, ensure};
use clap::Subcommand;
pub use drift::check_upstream;
pub use package::prerequisites;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode, Stdio},
    time::{Duration, Instant},
};

#[derive(Subcommand)]
pub enum Action {
    #[command(about = "Inspect ELF dependencies recursively without executing the binary")]
    Deps {
        #[arg(default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        target: Option<String>,
        #[arg(long)]
        sysroot: Option<PathBuf>,
        #[arg(long)]
        library_path: Vec<PathBuf>,
        #[arg(long)]
        source: Option<PathBuf>,
        #[arg(long)]
        plugin: Vec<String>,
    },
    #[command(
        about = "Compare local migration inputs and recordings with a saved upstream revision"
    )]
    Drift {
        #[arg(long)]
        from: Option<String>,
        #[arg(long)]
        save: Option<String>,
        #[arg(long)]
        baseline: Option<String>,
    },
    #[command(about = "Monitor local upstream changes and review new source recordings")]
    Sync {
        #[arg(long, conflicts_with_all = ["accept","poll_seconds"])]
        init: Option<String>,
        #[arg(long, conflicts_with = "poll_seconds")]
        accept: Option<String>,
        #[arg(long, value_parser = clap::value_parser!(u64).range(1..=86400))]
        poll_seconds: Option<u64>,
    },
    #[command(about = "Reduce a repeatable local failure while preserving its difference")]
    Minimize {
        run: String,
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        profile: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
        #[arg(long, default_value_t = 96)]
        budget: usize,
    },
    #[command(about = "Replay approved cases across the local distribution matrix")]
    Matrix {
        scope: Option<String>,
        #[arg(long)]
        baseline: Option<String>,
        #[arg(long)]
        id: Option<String>,
    },
    #[command(about = "Package the executable of a current full Linux replay")]
    Package {
        #[arg(long)]
        format: String,
        #[arg(long)]
        run: Option<String>,
        #[arg(long)]
        out: Option<PathBuf>,
    },
    #[command(about = "Install, replay, optionally upgrade and remove a locally verified package")]
    Smoke {
        artifact: PathBuf,
        #[arg(long)]
        upgrade_from: Option<PathBuf>,
        #[arg(long, conflicts_with = "allow_ostree_unpack")]
        require_sandbox: bool,
        #[arg(long)]
        allow_ostree_unpack: bool,
    },
}

#[derive(Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    upstream: Option<sync::Settings>,
    package: Option<package::Spec>,
    baseline: Option<String>,
    #[serde(default)]
    matrix: BTreeMap<String, matrix::Environment>,
}

fn config() -> Result<Config> {
    toml::from_str(std::str::from_utf8(&read(
        Path::new("distribution.toml"),
        STREAM,
    )?)?)
    .context("parse distribution.toml")
}

pub(crate) fn command(cmd: &mut Command, timeout: u64) -> Result<(bool, String)> {
    use std::io::{Read, Seek};
    let mut log = tempfile::tempfile()?;
    let mut child = cmd
        .stdin(Stdio::null())
        .stdout(log.try_clone()?)
        .stderr(log.try_clone()?)
        .spawn()
        .with_context(|| format!("launch {:?}", cmd.get_program()))?;
    let start = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None)
                if start.elapsed() < Duration::from_secs(timeout)
                    && log.metadata().is_ok_and(|m| m.len() <= MAX) =>
            {
                std::thread::sleep(Duration::from_millis(15))
            }
            result => {
                let _ = child.kill();
                let _ = child.wait();
                result?;
                bail!("tool exceeded time or log limit")
            }
        }
    };
    log.rewind()?;
    let mut bytes = vec![];
    log.take(MAX + 1).read_to_end(&mut bytes)?;
    ensure!(bytes.len() as u64 <= MAX, "tool log exceeds limit");
    Ok((
        status.success(),
        String::from_utf8_lossy(&bytes).into_owned(),
    ))
}

fn checked(cmd: &mut Command) -> Result<String> {
    let (ok, log) = command(cmd, 120)?;
    ensure!(
        ok,
        "{:?} failed: {}",
        cmd.get_program(),
        log.chars().take(1600).collect::<String>()
    );
    Ok(log)
}

fn fresh_run() -> String {
    format!(
        "run-{}",
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_nanos()
    )
}

fn proof(run: &str) -> Result<(Evidence, Evidence)> {
    let e = storage::load(run)?;
    let base = storage::load(
        e.baseline
            .as_deref()
            .context("expected a candidate replay")?,
    )?;
    super::current(&e, &base)?;
    ensure!(
        e.scope.is_none() && base.scope.is_none(),
        "full release replay required"
    );
    ensure!(
        super::verdict(&e, &base)?.0 == 0
            && e.observations
                .values()
                .flatten()
                .all(|o| o.fallbacks.is_empty()),
        "release gate failed"
    );
    graph::check_gate(&e, false)?;
    Ok((e, base))
}

impl Action {
    fn execute(&self) -> Result<(u8, Value)> {
        match self {
            Self::Deps {
                path,
                target,
                sysroot,
                library_path,
                source,
                plugin,
            } => audit::run(
                path,
                target.as_deref(),
                sysroot.as_deref(),
                library_path,
                source.as_deref(),
                plugin,
            ),
            Self::Sync {
                init,
                accept,
                poll_seconds,
            } => sync::run(init.as_deref(), accept.as_deref(), *poll_seconds),
            Self::Drift {
                from,
                save,
                baseline,
            } => drift::run(from.as_deref(), save.as_deref(), baseline.as_deref()),
            Self::Minimize {
                run,
                case,
                profile,
                out,
                budget,
            } => minimize::run(
                run,
                case.as_deref(),
                profile.as_deref(),
                out.as_deref(),
                *budget,
            ),
            Self::Matrix {
                scope,
                baseline,
                id,
            } => matrix::run(scope.as_deref(), baseline.as_deref(), id.as_deref()),
            Self::Package { format, run, out } => {
                package::build(format, run.as_deref(), out.as_deref())
            }
            Self::Smoke {
                artifact,
                upgrade_from,
                require_sandbox,
                allow_ostree_unpack,
            } => package::smoke(
                artifact,
                upgrade_from.as_deref(),
                *require_sandbox,
                *allow_ostree_unpack,
            ),
        }
    }
    pub fn run(&self, machine: bool) -> Result<ExitCode> {
        let (code, mut result) = self.execute()?;
        result["schema_version"] = json!(1);
        if machine {
            println!("{result}")
        } else {
            println!("{}", serde_json::to_string_pretty(&result)?)
        }
        Ok(ExitCode::from(code))
    }
}
