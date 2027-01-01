use anyhow::{Context, Result};
use clap::Subcommand;
use serde::Serialize;
use std::{
    fs,
    path::PathBuf,
    process::{Command, ExitCode},
};

#[derive(Subcommand)]
pub enum Action {
    #[command(flatten)]
    Core(linux_anything::behavior::proof::Action),
    #[command(flatten)]
    Extension(Extension),
}

#[derive(Subcommand, Serialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum Extension {
    #[command(
        about = "Validate port recordings or replay trusted Linux builds in fresh workspaces"
    )]
    Regress {
        #[arg(long, required = true, value_name = "SUITE=PATH")]
        project: Vec<String>,
        #[arg(long)]
        native: bool,
    },
    #[command(
        about = "Inspect staged Git blobs and encoded fixtures without echoing their contents"
    )]
    Audit {
        #[arg(long, default_value = ".")]
        path: PathBuf,
        #[arg(long)]
        allow_host: Vec<String>,
        #[arg(long)]
        reviewed: Vec<String>,
    },
    #[command(about = "Run a trusted workflow on a disposable Linux X11 desktop")]
    Isolate {
        #[arg(long, default_value_t = 90)]
        timeout: u32,
        #[arg(last = true, required = true)]
        command: Vec<String>,
    },
    #[command(
        about = "Check font references and compare exported RTF text with an independent answer"
    )]
    Document {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        expected: PathBuf,
        #[arg(long)]
        reader: Option<PathBuf>,
    },
    #[command(about = "Check a trusted native plugin with and without the module loaded")]
    Plugin {
        #[arg(long)]
        host: PathBuf,
        #[arg(long)]
        module: PathBuf,
        #[arg(long)]
        contract: PathBuf,
        #[arg(long)]
        driver: Option<PathBuf>,
    },
    #[command(about = "Inventory native menus in a running process without invoking commands")]
    Menus {
        #[arg(long)]
        pid: u32,
    },
    #[command(about = "Generate portable XML, DEFLATE and Unicode fixtures")]
    Corpus {
        #[arg(long)]
        input: PathBuf,
        #[arg(long)]
        out: PathBuf,
        #[arg(long, default_value = "editor")]
        tool: String,
        #[arg(long = "arg")]
        args: Vec<String>,
    },
}

impl Action {
    pub fn run(&self, machine: bool) -> Result<ExitCode> {
        match self {
            Self::Core(core) => core.run(machine),
            Self::Extension(tool) => tool.run(machine),
        }
    }
}

impl Extension {
    fn run(&self, machine: bool) -> Result<ExitCode> {
        let body = match self {
            Self::Regress { .. } => include_str!("proof/regress.py"),
            Self::Audit { .. } => include_str!("proof/audit.py"),
            Self::Isolate { .. } => include_str!("proof/isolate.py"),
            Self::Document { .. } => include_str!("proof/document.py"),
            Self::Plugin { .. } => include_str!("proof/plugin.py"),
            Self::Menus { .. } => include_str!("proof/menus.py"),
            Self::Corpus { .. } => include_str!("proof/corpus.py"),
        };
        let work = tempfile::tempdir()?;
        let script = work.path().join("check.py");
        fs::write(
            &script,
            format!("{body}\n{}", include_str!("proof/driver.py")),
        )?;
        let config = work.path().join("request.json");
        fs::write(
            &config,
            serde_json::to_vec(&serde_json::json!({
                "options":self,"machine":machine,"cli":std::env::current_exe()?
            }))?,
        )?;
        let python = if cfg!(windows) { "python" } else { "python3" };
        let status = Command::new(python)
            .args(["-I", "-B", "-X", "utf8"])
            .arg(script)
            .arg(config)
            .status()
            .context("start Python for proof command")?;
        Ok(ExitCode::from(match status.code() {
            Some(0) => 0,
            Some(1) => 1,
            Some(3) => 3,
            _ => 2,
        }))
    }
}
