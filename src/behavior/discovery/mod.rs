mod report;
mod syscall;

use super::{compare, model::*, runner, storage};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::{Path, PathBuf},
    process::{Command, ExitCode},
};

#[derive(clap::Subcommand)]
pub enum Action {
    #[command(about = "Observe real runtime dependencies and propose checks for review")]
    Discover {
        #[arg(long)]
        id: String,
        #[arg(long, default_value = "original")]
        profile: String,
        #[arg(long)]
        case: Option<String>,
        #[arg(long)]
        against: Option<PathBuf>,
        #[arg(long, default_value_t = 2)]
        trials: u8,
    },
}

impl Action {
    pub fn run(&self, machine: bool) -> Result<ExitCode> {
        let Self::Discover {
            id,
            profile,
            case,
            against,
            trials,
        } = self;
        let (code, value) =
            report::discover(id, profile, case.as_deref(), against.as_deref(), *trials)?;
        if machine {
            println!("{value}")
        } else {
            println!("{}", serde_json::to_string_pretty(&value)?)
        }
        Ok(ExitCode::from(code))
    }
}

#[derive(Serialize, Deserialize, Debug, Clone, Default)]
#[serde(deny_unknown_fields)]
pub struct Options {
    pub backend: Option<String>,
    pub locale: Option<String>,
    pub seed: Option<u32>,
    pub epoch: Option<u64>,
    #[serde(default)]
    pub private_bus: bool,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Event {
    pub effect: String,
    pub source: String,
    pid: u32,
    child: Option<u32>,
    error: Option<i32>,
    native_error: Option<String>,
    #[serde(default)]
    category: Option<String>,
}

#[derive(Serialize, Deserialize, Debug, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub struct Trace {
    backend: String,
    events: Vec<Event>,
    count: usize,
    lost: usize,
    root_pid: u32,
}

fn sanitize(text: &str) -> String {
    let lower = text.to_lowercase();
    if text.len() > 512
        || text.contains(['\n', '\r', '\0', '?', '@', '='])
        || [
            "password",
            "secret",
            "token",
            "authorization",
            "apikey",
            "api_key",
            "credential",
            "private_key",
        ]
        .iter()
        .any(|v| lower.contains(v))
    {
        return "redacted".into();
    }
    text.to_owned()
}

impl Trace {
    fn new(
        backend: String,
        mut events: Vec<Event>,
        count: usize,
        lost: usize,
        root_pid: u32,
    ) -> Result<Self> {
        for e in &mut events {
            e.effect = sanitize(&e.effect);
            e.source = sanitize(&e.source);
            e.category = e.error.map(|code| {
                match code {
                    2 => "not-found",
                    1 | 13 => "denied",
                    17 => "exists",
                    20 => "not-directory",
                    110 => "timeout",
                    111 => "refused",
                    _ => "other",
                }
                .to_owned()
            });
        }
        let t = Self {
            backend,
            events,
            count,
            lost,
            root_pid,
        };
        t.check()?;
        Ok(t)
    }
    fn check(&self) -> Result<()> {
        ensure!(
            matches!(self.backend.as_str(), "python" | "syscall")
                && self.root_pid != 0
                && self.count == self.events.len()
                && self.count <= 4096
                && self.lost == 0,
            "incomplete trace or lost events"
        );
        for e in &self.events {
            ensure!(
                e.pid != 0
                    && e.effect == sanitize(&e.effect)
                    && e.source == sanitize(&e.source)
                    && e.error.is_some() == e.category.is_some()
                    && e.error.is_some() == e.native_error.is_some(),
                "invalid trace event"
            );
        }
        Ok(())
    }
}

pub(super) fn check(items: &[String]) -> Result<()> {
    ensure!(
        items.len() <= 256 && items.iter().collect::<BTreeSet<_>>().len() == items.len(),
        "excessive or duplicate effects"
    );
    for item in items {
        ensure!(
            item.split_once(':')
                .is_some_and(|(op, path)| !op.is_empty() && !path.is_empty())
                && *item == sanitize(item),
            "invalid effect"
        )
    }
    Ok(())
}

pub(super) fn find<'a>(o: &'a Observation, key: &str) -> Option<&'a Event> {
    o.trace
        .as_ref()?
        .events
        .iter()
        .find(|e| e.effect == key && e.error.is_none())
}

pub(super) fn validate(step: &Step, obs: &Observation) -> Result<()> {
    ensure!(
        obs.trace.is_some() != step.effects.is_empty(),
        "missing or unexpected trace"
    );
    if let Some(t) = &obs.trace {
        t.check()?;
    }
    Ok(())
}

pub(super) struct Session {
    backend: String,
    options: Options,
    log: PathBuf,
    probe: PathBuf,
    root: PathBuf,
}

impl Session {
    pub fn new(profile: &Profile, tmp: &Path, index: usize) -> Result<Self> {
        let options = profile.observation.clone().unwrap_or_default();
        let python = profile
            .script
            .as_ref()
            .is_some_and(|p| p.extension().is_some_and(|e| e == "py"));
        let backend = options
            .backend
            .clone()
            .unwrap_or_else(|| if python { "python" } else { "syscall" }.into());
        let probe = tmp.join(format!("observe-{index}.py"));
        match backend.as_str() {
            "python" if python => fs::write(&probe, include_str!("probe.py"))?,
            "syscall" if cfg!(target_os = "linux") => {}
            _ => bail!("observer {backend} unavailable for this host or profile"),
        }
        ensure!(
            !options.private_bus || cfg!(target_os = "linux"),
            "a private D-Bus session requires Linux"
        );
        Ok(Self {
            backend,
            options,
            probe,
            log: tmp.join(format!("trace-{index}")),
            root: Path::new(".").canonicalize()?,
        })
    }
    pub fn command(&self, exe: &Path, step: &Step) -> Result<Command> {
        let syscall = self.backend == "syscall";
        ensure!(
            !(syscall || self.options.private_bus) || step.actions.is_empty(),
            "a wrapped desktop would lose its automation PID"
        );
        let mut cmd = if self.options.private_bus {
            let mut cmd = Command::new("dbus-run-session");
            cmd.arg("--");
            if syscall {
                cmd.arg("strace");
            } else {
                cmd.arg(exe);
            }
            cmd
        } else if syscall {
            Command::new("strace")
        } else {
            Command::new(exe)
        };
        if syscall {
            syscall::configure(&mut cmd, &self.log, exe);
        } else {
            cmd.arg("-B")
                .arg(&self.probe)
                .arg(&self.log)
                .arg(&self.root);
        }
        Ok(cmd)
    }
    pub fn configure(&self, cmd: &mut Command) -> Result<()> {
        if let Some(seed) = self.options.seed {
            cmd.env("LA_OBSERVE_SEED", seed.to_string())
                .env("PYTHONHASHSEED", seed.to_string());
        }
        if let Some(epoch) = self.options.epoch {
            cmd.env("SOURCE_DATE_EPOCH", epoch.to_string())
                .env("TZ", "UTC");
        }
        if let Some(locale) = &self.options.locale {
            cmd.env("LANG", locale).env("LC_ALL", locale);
        }
        Ok(())
    }
    pub fn finish(self, exit: i32) -> Result<Trace> {
        if self.backend == "syscall" {
            return syscall::finish(&self.log, &self.root, exit);
        }
        #[derive(Deserialize)]
        struct Footer {
            count: usize,
            lost: usize,
            pid: u32,
        }
        let data =
            read(&self.log, 4 * STREAM).context("Python observer unavailable or no trace")?;
        let mut lines = std::str::from_utf8(&data)?.lines();
        let footer: Footer =
            serde_json::from_str(lines.next_back().context("missing trace footer")?)
                .context("incomplete Python observer")?;
        ensure!(footer.count <= 4096, "trace overflow");
        let events = lines
            .map(serde_json::from_str)
            .collect::<Result<Vec<_>, _>>()?;
        Trace::new(self.backend, events, footer.count, footer.lost, footer.pid)
    }
}
