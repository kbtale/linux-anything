use anyhow::{Context, Result, ensure};
use clap::{Args, ValueEnum};
use serde::Serialize;
use serde_json::{Map, Value, json};
use std::{
    collections::HashSet,
    env,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
    process::ExitCode,
};

pub const SKILL_MD: &str = include_str!("../skills/linux-anything/SKILL.md");

const SERVER_NAME: &str = "linux-anything";
const PLUGIN_DESCRIPTION: &str =
    "Assess, port and verify Windows and macOS applications on native Linux";
const ALL_CLIENTS: [Client; 13] = [
    Client::Antigravity,
    Client::Claude,
    Client::T3code,
    Client::Cursor,
    Client::Vscode,
    Client::Zed,
    Client::Windsurf,
    Client::Codex,
    Client::Cline,
    Client::Roo,
    Client::Kiro,
    Client::GeminiCli,
    Client::Opencode,
];
const PROJECT_DEFAULT_CLIENTS: [Client; 4] = [
    Client::Antigravity,
    Client::Claude,
    Client::Cursor,
    Client::Codex,
];

#[derive(Copy, Clone, Debug, Eq, PartialEq, Hash, ValueEnum, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum Client {
    Antigravity,
    Claude,
    T3code,
    Cursor,
    Vscode,
    Zed,
    Windsurf,
    Codex,
    Cline,
    Roo,
    Kiro,
    GeminiCli,
    Opencode,
}

impl Client {
    pub fn id(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Claude => "claude",
            Self::T3code => "t3code",
            Self::Cursor => "cursor",
            Self::Vscode => "vscode",
            Self::Zed => "zed",
            Self::Windsurf => "windsurf",
            Self::Codex => "codex",
            Self::Cline => "cline",
            Self::Roo => "roo",
            Self::Kiro => "kiro",
            Self::GeminiCli => "gemini-cli",
            Self::Opencode => "opencode",
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Antigravity => "Antigravity",
            Self::Claude => "Claude Code",
            Self::T3code => "T3 Code",
            Self::Cursor => "Cursor",
            Self::Vscode => "VS Code / Copilot",
            Self::Zed => "Zed",
            Self::Windsurf => "Windsurf",
            Self::Codex => "Codex",
            Self::Cline => "Cline",
            Self::Roo => "Roo Code",
            Self::Kiro => "Kiro",
            Self::GeminiCli => "Gemini CLI",
            Self::Opencode => "OpenCode",
        }
    }
}

#[derive(Args, Debug, Clone)]
pub struct SetupArgs {
    #[arg(long = "client", value_enum, help = "Target AI client (repeatable)")]
    pub clients: Vec<Client>,
    #[arg(
        long,
        conflicts_with = "clients",
        help = "Target all supported AI clients"
    )]
    pub all: bool,
    #[arg(
        long,
        num_args = 0..=1,
        default_missing_value = ".",
        help = "Install into a project directory instead of user global config"
    )]
    pub project: Option<PathBuf>,
    #[arg(
        long,
        help = "Enable project writes and execution flags in the registered MCP server"
    )]
    pub allow_execution: bool,
    #[arg(long, help = "Pin MCP path arguments inside this workspace root")]
    pub workspace_root: Option<PathBuf>,
    #[arg(long, help = "Override the linux-anything binary path written to configs")]
    pub binary: Option<String>,
    #[arg(
        long,
        conflicts_with = "status",
        help = "Remove linux-anything MCP entries and skills while keeping backups"
    )]
    pub remove: bool,
    #[arg(long, help = "Report detection and installation status without modifying files")]
    pub status: bool,
    #[arg(long, help = "Show planned changes without writing or removing files")]
    pub dry_run: bool,
}

#[derive(Serialize)]
struct ClientResult {
    client: &'static str,
    label: &'static str,
    detected: bool,
    mcp_configured: bool,
    skill_installed: bool,
    mcp_path: String,
    skill_path: String,
    backup_path: Option<String>,
    status: &'static str,
}

#[derive(Serialize)]
struct SetupOutput {
    schema_version: u8,
    action: &'static str,
    dry_run: bool,
    scope: &'static str,
    binary: String,
    mcp_args: Vec<String>,
    shared_skill_path: String,
    clients: Vec<ClientResult>,
}

enum ConfigFormat {
    Json {
        section: &'static str,
        entry: Value,
    },
    Toml {
        section: &'static str,
    },
}

struct TargetPaths {
    mcp_path: PathBuf,
    skill_path: PathBuf,
    plugin_root: Option<PathBuf>,
}

fn clean_path_string(path: &Path) -> String {
    let raw = path.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

fn absolutize(path: &Path) -> Result<PathBuf> {
    if let Ok(canon) = fs::canonicalize(path) {
        return Ok(canon);
    }
    if path.is_absolute() {
        return Ok(path.to_path_buf());
    }
    Ok(env::current_dir()
        .context("resolve current directory")?
        .join(path))
}

fn resolve_home() -> Result<PathBuf> {
    for var in ["LA_SETUP_HOME", "HOME", "USERPROFILE"] {
        if let Some(val) = env::var_os(var)
            && !val.is_empty()
        {
            return Ok(PathBuf::from(val));
        }
    }
    anyhow::bail!("could not determine home directory (set HOME, USERPROFILE or LA_SETUP_HOME)")
}

fn resolve_binary(override_bin: Option<&str>) -> Result<String> {
    if let Some(bin) = override_bin {
        ensure!(!bin.trim().is_empty(), "--binary must not be empty");
        return Ok(bin.to_string());
    }
    let exe = env::current_exe().context("resolve current linux-anything executable")?;
    let resolved = fs::canonicalize(&exe).unwrap_or(exe);
    Ok(clean_path_string(&resolved))
}

fn build_mcp_args(args: &SetupArgs) -> Result<Vec<String>> {
    let mut mcp_args = vec!["mcp".to_string()];
    if args.allow_execution {
        mcp_args.push("--allow-execution".to_string());
    }
    if let Some(root) = args.workspace_root.as_deref().or(args.project.as_deref()) {
        let abs = absolutize(root)?;
        mcp_args.push("--workspace-root".to_string());
        mcp_args.push(clean_path_string(&abs));
    }
    Ok(mcp_args)
}

fn which_on_path(bin: &str) -> bool {
    if env::var("LA_SETUP_SKIP_PATH").as_deref() == Ok("1") {
        return false;
    }
    let Some(path_var) = env::var_os("PATH") else {
        return false;
    };
    let candidates: Vec<String> = if cfg!(windows) {
        vec![bin.to_string(), format!("{bin}.exe"), format!("{bin}.cmd")]
    } else {
        vec![bin.to_string()]
    };
    for dir in env::split_paths(&path_var) {
        for cand in &candidates {
            if dir.join(cand).is_file() {
                return true;
            }
        }
    }
    false
}

fn vscode_user_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        home.join("AppData")
            .join("Roaming")
            .join("Code")
            .join("User")
    }
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("Code")
            .join("User")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        home.join(".config").join("Code").join("User")
    }
}

fn zed_config_dir(home: &Path) -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        home.join("AppData").join("Roaming").join("Zed")
    }
    #[cfg(target_os = "macos")]
    {
        home.join("Library")
            .join("Application Support")
            .join("Zed")
    }
    #[cfg(not(any(target_os = "windows", target_os = "macos")))]
    {
        home.join(".config").join("zed")
    }
}

fn shared_skill_path(home: &Path, project: Option<&Path>) -> PathBuf {
    project
        .unwrap_or(home)
        .join(".agents")
        .join("skills")
        .join(SERVER_NAME)
        .join("SKILL.md")
}

fn json_section(client: Client) -> &'static str {
    match client {
        Client::Vscode => "servers",
        Client::Zed => "context_servers",
        Client::Opencode => "mcp",
        _ => "mcpServers",
    }
}

fn is_detected(client: Client, home: &Path) -> bool {
    match client {
        Client::Antigravity => {
            home.join(".gemini").join("antigravity").exists()
                || home.join(".gemini").join("config").exists()
        }
        Client::Claude => {
            home.join(".claude").exists()
                || home.join(".claude.json").exists()
                || which_on_path("claude")
        }
        Client::T3code => home.join(".t3").exists() || which_on_path("t3code"),
        Client::Cursor => home.join(".cursor").exists() || which_on_path("cursor"),
        Client::Vscode => {
            vscode_user_dir(home).exists()
                || home.join(".copilot").exists()
                || which_on_path("code")
        }
        Client::Zed => zed_config_dir(home).exists() || which_on_path("zed"),
        Client::Windsurf => {
            home.join(".codeium").join("windsurf").exists() || which_on_path("windsurf")
        }
        Client::Codex => home.join(".codex").exists() || which_on_path("codex"),
        Client::Cline => {
            home.join(".cline").exists()
                || vscode_user_dir(home)
                    .join("globalStorage")
                    .join("saoudrizwan.claude-dev")
                    .exists()
        }
        Client::Roo => {
            vscode_user_dir(home)
                .join("globalStorage")
                .join("rooveterinaryinc.roo-cline")
                .exists()
                || home.join(".roo").exists()
        }
        Client::Kiro => home.join(".kiro").exists() || which_on_path("kiro"),
        Client::GeminiCli => {
            home.join(".gemini").join("settings.json").exists() || which_on_path("gemini")
        }
        Client::Opencode => {
            home.join(".config").join("opencode").exists() || which_on_path("opencode")
        }
    }
}

fn select_clients(args: &SetupArgs, home: &Path) -> Vec<Client> {
    if args.all || (args.status && args.clients.is_empty()) {
        return ALL_CLIENTS.to_vec();
    }
    if !args.clients.is_empty() {
        let mut seen = HashSet::new();
        let mut out = Vec::new();
        for c in &args.clients {
            if seen.insert(*c) {
                out.push(*c);
            }
        }
        return out;
    }
    let detected: Vec<Client> = ALL_CLIENTS
        .into_iter()
        .filter(|c| is_detected(*c, home))
        .collect();
    if detected.is_empty() && args.project.is_some() && !args.remove {
        return PROJECT_DEFAULT_CLIENTS.to_vec();
    }
    detected
}

fn target_paths(client: Client, home: &Path, project: Option<&Path>) -> TargetPaths {
    match (client, project) {
        (Client::Antigravity, None) => {
            let root = home
                .join(".gemini")
                .join("config")
                .join("plugins")
                .join(SERVER_NAME);
            TargetPaths {
                mcp_path: root.join("mcp_config.json"),
                skill_path: root.join("skills").join(SERVER_NAME).join("SKILL.md"),
                plugin_root: Some(root),
            }
        }
        (Client::Antigravity, Some(proj)) => {
            let root = proj.join(".agents").join("plugins").join(SERVER_NAME);
            TargetPaths {
                mcp_path: root.join("mcp_config.json"),
                skill_path: root.join("skills").join(SERVER_NAME).join("SKILL.md"),
                plugin_root: Some(root),
            }
        }
        (Client::Claude, None) => TargetPaths {
            mcp_path: home.join(".claude.json"),
            skill_path: home
                .join(".claude")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Claude, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".mcp.json"),
            skill_path: proj
                .join(".claude")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::T3code, None) => TargetPaths {
            mcp_path: home.join(".t3").join("userdata").join("settings.json"),
            skill_path: home
                .join(".t3")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::T3code, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".t3").join("settings.json"),
            skill_path: shared_skill_path(home, Some(proj)),
            plugin_root: None,
        },
        (Client::Cursor, None) => TargetPaths {
            mcp_path: home.join(".cursor").join("mcp.json"),
            skill_path: home
                .join(".cursor")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Cursor, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".cursor").join("mcp.json"),
            skill_path: proj
                .join(".cursor")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Vscode, None) => TargetPaths {
            mcp_path: vscode_user_dir(home).join("mcp.json"),
            skill_path: home
                .join(".copilot")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Vscode, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".vscode").join("mcp.json"),
            skill_path: proj
                .join(".github")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Zed, None) => TargetPaths {
            mcp_path: zed_config_dir(home).join("settings.json"),
            skill_path: shared_skill_path(home, None),
            plugin_root: None,
        },
        (Client::Zed, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".zed").join("settings.json"),
            skill_path: shared_skill_path(home, Some(proj)),
            plugin_root: None,
        },
        (Client::Windsurf, None) => TargetPaths {
            mcp_path: home
                .join(".codeium")
                .join("windsurf")
                .join("mcp_config.json"),
            skill_path: home
                .join(".codeium")
                .join("windsurf")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Windsurf, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".windsurf").join("mcp_config.json"),
            skill_path: proj
                .join(".windsurf")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Codex, None) => TargetPaths {
            mcp_path: home.join(".codex").join("config.toml"),
            skill_path: home
                .join(".codex")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Codex, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".codex").join("config.toml"),
            skill_path: shared_skill_path(home, Some(proj)),
            plugin_root: None,
        },
        (Client::Cline, None) => TargetPaths {
            mcp_path: home
                .join(".cline")
                .join("data")
                .join("settings")
                .join("cline_mcp_settings.json"),
            skill_path: home
                .join(".cline")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Cline, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".cline").join("mcp.json"),
            skill_path: proj
                .join(".cline")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Roo, None) => TargetPaths {
            mcp_path: vscode_user_dir(home)
                .join("globalStorage")
                .join("rooveterinaryinc.roo-cline")
                .join("settings")
                .join("mcp_settings.json"),
            skill_path: home
                .join(".roo")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Roo, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".roo").join("mcp.json"),
            skill_path: proj
                .join(".roo")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Kiro, None) => TargetPaths {
            mcp_path: home.join(".kiro").join("settings").join("mcp.json"),
            skill_path: home
                .join(".kiro")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Kiro, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".kiro").join("settings").join("mcp.json"),
            skill_path: proj
                .join(".kiro")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::GeminiCli, None) => TargetPaths {
            mcp_path: home.join(".gemini").join("settings.json"),
            skill_path: home
                .join(".gemini")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::GeminiCli, Some(proj)) => TargetPaths {
            mcp_path: proj.join(".gemini").join("settings.json"),
            skill_path: proj
                .join(".gemini")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Opencode, None) => TargetPaths {
            mcp_path: home.join(".config").join("opencode").join("opencode.json"),
            skill_path: home
                .join(".config")
                .join("opencode")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
        (Client::Opencode, Some(proj)) => TargetPaths {
            mcp_path: proj.join("opencode.json"),
            skill_path: proj
                .join(".opencode")
                .join("skills")
                .join(SERVER_NAME)
                .join("SKILL.md"),
            plugin_root: None,
        },
    }
}

fn config_format(client: Client, binary: &str, mcp_args: &[String]) -> ConfigFormat {
    match client {
        Client::Antigravity
        | Client::T3code
        | Client::Cursor
        | Client::Windsurf
        | Client::Kiro
        | Client::GeminiCli => ConfigFormat::Json {
            section: json_section(client),
            entry: json!({"command": binary, "args": mcp_args}),
        },
        Client::Claude | Client::Vscode => ConfigFormat::Json {
            section: json_section(client),
            entry: json!({"type": "stdio", "command": binary, "args": mcp_args}),
        },
        Client::Zed => ConfigFormat::Json {
            section: json_section(client),
            entry: json!({"command": binary, "args": mcp_args}),
        },
        Client::Cline | Client::Roo => ConfigFormat::Json {
            section: json_section(client),
            entry: json!({"command": binary, "args": mcp_args, "disabled": false}),
        },
        Client::Codex => ConfigFormat::Toml {
            section: "mcp_servers",
        },
        Client::Opencode => {
            let mut command = Vec::with_capacity(1 + mcp_args.len());
            command.push(binary.to_string());
            command.extend(mcp_args.iter().cloned());
            ConfigFormat::Json {
                section: json_section(client),
                entry: json!({"type": "local", "command": command, "enabled": true}),
            }
        }
    }
}

fn backup_path_for(path: &Path) -> PathBuf {
    let mut name = OsString::from(path.as_os_str());
    name.push(".linux-anything.bak");
    PathBuf::from(name)
}

fn ensure_backup(path: &Path, dry_run: bool) -> Result<Option<PathBuf>> {
    if !path.is_file() {
        return Ok(None);
    }
    let bak = backup_path_for(path);
    if bak.exists() {
        return Ok(Some(bak));
    }
    if !dry_run {
        fs::copy(path, &bak).with_context(|| format!("backup {}", path.display()))?;
    }
    Ok(Some(bak))
}

fn write_file_atomic(path: &Path, content: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("create {}", parent.display()))?;
    }
    fs::write(path, content).with_context(|| format!("write {}", path.display()))?;
    Ok(())
}

fn read_json_object(path: &Path) -> Result<Map<String, Value>> {
    if !path.is_file() {
        return Ok(Map::new());
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value =
        json5::from_str(&raw).with_context(|| format!("parse JSON config {}", path.display()))?;
    parsed
        .as_object()
        .cloned()
        .with_context(|| format!("expected top-level JSON object in {}", path.display()))
}

fn read_toml_table(path: &Path) -> Result<toml::Table> {
    if !path.is_file() {
        return Ok(toml::Table::new());
    }
    let raw = fs::read_to_string(path).with_context(|| format!("read {}", path.display()))?;
    if raw.trim().is_empty() {
        return Ok(toml::Table::new());
    }
    toml::from_str(&raw).with_context(|| format!("parse TOML config {}", path.display()))
}

fn check_mcp_installed(client: Client, paths: &TargetPaths) -> bool {
    if let Some(root) = &paths.plugin_root
        && !root.join("plugin.json").is_file()
    {
        return false;
    }
    match client {
        Client::Codex => read_toml_table(&paths.mcp_path)
            .ok()
            .and_then(|t| t.get("mcp_servers").and_then(toml::Value::as_table).cloned())
            .is_some_and(|s| s.contains_key(SERVER_NAME)),
        _ => {
            let section = json_section(client);
            read_json_object(&paths.mcp_path)
                .ok()
                .and_then(|m| m.get(section).and_then(Value::as_object).cloned())
                .is_some_and(|s| s.contains_key(SERVER_NAME))
        }
    }
}

fn install_client(
    client: Client,
    paths: &TargetPaths,
    detected: bool,
    binary: &str,
    mcp_args: &[String],
    dry_run: bool,
) -> Result<ClientResult> {
    let mut backup_path = None;
    let changed = if let Some(root) = &paths.plugin_root {
        let plugin_json = serde_json::to_string_pretty(&json!({
            "name": SERVER_NAME,
            "description": PLUGIN_DESCRIPTION
        }))? + "\n";
        let mcp_json = serde_json::to_string_pretty(&json!({
            "mcpServers": {
                SERVER_NAME: {
                    "command": binary,
                    "args": mcp_args
                }
            }
        }))? + "\n";
        let plugin_path = root.join("plugin.json");
        let plugin_same = fs::read_to_string(&plugin_path).ok().as_deref() == Some(&plugin_json);
        let mcp_same = fs::read_to_string(&paths.mcp_path).ok().as_deref() == Some(&mcp_json);
        let skill_same = fs::read_to_string(&paths.skill_path).ok().as_deref() == Some(SKILL_MD);
        if !dry_run {
            if !plugin_same {
                write_file_atomic(&plugin_path, &plugin_json)?;
            }
            if !mcp_same {
                write_file_atomic(&paths.mcp_path, &mcp_json)?;
            }
            if !skill_same {
                write_file_atomic(&paths.skill_path, SKILL_MD)?;
            }
        }
        !(plugin_same && mcp_same && skill_same)
    } else {
        let mcp_changed = match config_format(client, binary, mcp_args) {
            ConfigFormat::Json { section, entry } => {
                let mut doc = read_json_object(&paths.mcp_path)?;
                let section_val = doc
                    .entry(section.to_string())
                    .or_insert_with(|| Value::Object(Map::new()));
                let section_obj = section_val.as_object_mut().with_context(|| {
                    format!(
                        "expected JSON object for '{section}' in {}",
                        paths.mcp_path.display()
                    )
                })?;
                let same = section_obj.get(SERVER_NAME) == Some(&entry);
                if !same {
                    backup_path = ensure_backup(&paths.mcp_path, dry_run)?;
                    section_obj.insert(SERVER_NAME.to_string(), entry);
                    if !dry_run {
                        let out = serde_json::to_string_pretty(&Value::Object(doc))? + "\n";
                        write_file_atomic(&paths.mcp_path, &out)?;
                    }
                }
                !same
            }
            ConfigFormat::Toml { section } => {
                let mut doc = read_toml_table(&paths.mcp_path)?;
                let mut entry_table = toml::Table::new();
                entry_table.insert("command".to_string(), toml::Value::String(binary.to_string()));
                entry_table.insert(
                    "args".to_string(),
                    toml::Value::Array(
                        mcp_args
                            .iter()
                            .map(|a| toml::Value::String(a.clone()))
                            .collect(),
                    ),
                );
                let new_val = toml::Value::Table(entry_table);
                let section_val = doc
                    .entry(section.to_string())
                    .or_insert_with(|| toml::Value::Table(toml::Table::new()));
                let section_table = section_val.as_table_mut().with_context(|| {
                    format!(
                        "expected TOML table for '{section}' in {}",
                        paths.mcp_path.display()
                    )
                })?;
                let same = section_table.get(SERVER_NAME) == Some(&new_val);
                if !same {
                    backup_path = ensure_backup(&paths.mcp_path, dry_run)?;
                    section_table.insert(SERVER_NAME.to_string(), new_val);
                    if !dry_run {
                        let out = toml::to_string_pretty(&doc)
                            .with_context(|| format!("serialize {}", paths.mcp_path.display()))?;
                        write_file_atomic(&paths.mcp_path, &out)?;
                    }
                }
                !same
            }
        };
        let skill_same = fs::read_to_string(&paths.skill_path).ok().as_deref() == Some(SKILL_MD);
        if !skill_same && !dry_run {
            write_file_atomic(&paths.skill_path, SKILL_MD)?;
        }
        mcp_changed || !skill_same
    };

    let status = if dry_run {
        if changed { "planned" } else { "unchanged" }
    } else if changed {
        "configured"
    } else {
        "unchanged"
    };

    Ok(ClientResult {
        client: client.id(),
        label: client.label(),
        detected,
        mcp_configured: if dry_run {
            check_mcp_installed(client, paths) || changed
        } else {
            true
        },
        skill_installed: if dry_run {
            paths.skill_path.is_file() || changed
        } else {
            true
        },
        mcp_path: clean_path_string(&paths.mcp_path),
        skill_path: clean_path_string(&paths.skill_path),
        backup_path: backup_path.as_deref().map(clean_path_string),
        status,
    })
}

fn remove_client(
    client: Client,
    paths: &TargetPaths,
    shared_skill: &Path,
    detected: bool,
    dry_run: bool,
) -> Result<ClientResult> {
    let mut backup_path = None;
    let changed = if let Some(root) = &paths.plugin_root {
        let exists = root.exists();
        if exists && !dry_run {
            fs::remove_dir_all(root).with_context(|| format!("remove {}", root.display()))?;
        }
        exists
    } else {
        let mcp_changed = if paths.mcp_path.is_file() {
            match client {
                Client::Codex => {
                    let mut doc = read_toml_table(&paths.mcp_path)?;
                    let removed = doc
                        .get_mut("mcp_servers")
                        .and_then(toml::Value::as_table_mut)
                        .and_then(|t| t.remove(SERVER_NAME))
                        .is_some();
                    if removed {
                        backup_path = ensure_backup(&paths.mcp_path, dry_run)?;
                        if !dry_run {
                            let out = toml::to_string_pretty(&doc).with_context(|| {
                                format!("serialize {}", paths.mcp_path.display())
                            })?;
                            write_file_atomic(&paths.mcp_path, &out)?;
                        }
                    }
                    removed
                }
                _ => {
                    let section = json_section(client);
                    let mut doc = read_json_object(&paths.mcp_path)?;
                    let removed = doc
                        .get_mut(section)
                        .and_then(Value::as_object_mut)
                        .and_then(|m| m.remove(SERVER_NAME))
                        .is_some();
                    if removed {
                        backup_path = ensure_backup(&paths.mcp_path, dry_run)?;
                        if !dry_run {
                            let out = serde_json::to_string_pretty(&Value::Object(doc))? + "\n";
                            write_file_atomic(&paths.mcp_path, &out)?;
                        }
                    }
                    removed
                }
            }
        } else {
            false
        };
        let skill_dir = paths.skill_path.parent().unwrap_or(&paths.skill_path);
        let is_shared = paths.skill_path == shared_skill;
        let skill_existed = if is_shared {
            false
        } else {
            let exists = skill_dir.exists();
            if exists && !dry_run {
                fs::remove_dir_all(skill_dir)
                    .with_context(|| format!("remove {}", skill_dir.display()))?;
            }
            exists
        };
        mcp_changed || skill_existed
    };

    let status = if dry_run {
        if changed { "planned" } else { "unchanged" }
    } else if changed {
        "removed"
    } else {
        "unchanged"
    };

    Ok(ClientResult {
        client: client.id(),
        label: client.label(),
        detected,
        mcp_configured: if dry_run {
            check_mcp_installed(client, paths)
        } else {
            false
        },
        skill_installed: if dry_run {
            paths.skill_path.is_file()
        } else {
            false
        },
        mcp_path: clean_path_string(&paths.mcp_path),
        skill_path: clean_path_string(&paths.skill_path),
        backup_path: backup_path.as_deref().map(clean_path_string),
        status,
    })
}

fn status_client(client: Client, paths: &TargetPaths, detected: bool) -> ClientResult {
    let mcp_configured = check_mcp_installed(client, paths);
    let skill_installed = paths.skill_path.is_file();
    let status = if mcp_configured && skill_installed {
        "installed"
    } else {
        "not_installed"
    };
    let bak = backup_path_for(&paths.mcp_path);
    ClientResult {
        client: client.id(),
        label: client.label(),
        detected,
        mcp_configured,
        skill_installed,
        mcp_path: clean_path_string(&paths.mcp_path),
        skill_path: clean_path_string(&paths.skill_path),
        backup_path: bak.exists().then(|| clean_path_string(&bak)),
        status,
    }
}

pub fn run(args: &SetupArgs, emit_json: bool) -> Result<ExitCode> {
    let home = resolve_home()?;
    let project_abs = args.project.as_deref().map(absolutize).transpose()?;
    let scope = if project_abs.is_some() {
        "project"
    } else {
        "global"
    };
    let action = if args.status {
        "status"
    } else if args.remove {
        "remove"
    } else {
        "install"
    };
    let binary = resolve_binary(args.binary.as_deref())?;
    let mcp_args = build_mcp_args(args)?;
    let clients = select_clients(args, &home);
    let shared_skill = shared_skill_path(&home, project_abs.as_deref());

    let mut results = Vec::with_capacity(clients.len());
    for client in clients {
        let detected = is_detected(client, &home);
        let paths = target_paths(client, &home, project_abs.as_deref());
        let res = if args.status {
            status_client(client, &paths, detected)
        } else if args.remove {
            remove_client(client, &paths, &shared_skill, detected, args.dry_run)?
        } else {
            install_client(client, &paths, detected, &binary, &mcp_args, args.dry_run)?
        };
        results.push(res);
    }

    if !args.dry_run && !args.status && !results.is_empty() {
        if args.remove {
            let any_remaining = ALL_CLIENTS.into_iter().any(|c| {
                let p = target_paths(c, &home, project_abs.as_deref());
                check_mcp_installed(c, &p)
                    || (p.skill_path != shared_skill && p.skill_path.is_file())
            });
            if !any_remaining
                && let Some(shared_dir) = shared_skill.parent()
                && shared_dir.exists()
            {
                fs::remove_dir_all(shared_dir)
                    .with_context(|| format!("remove {}", shared_dir.display()))?;
            }
        } else {
            let shared_same = fs::read_to_string(&shared_skill).ok().as_deref() == Some(SKILL_MD);
            if !shared_same {
                write_file_atomic(&shared_skill, SKILL_MD)?;
            }
        }
    }

    let output = SetupOutput {
        schema_version: 1,
        action,
        dry_run: args.dry_run,
        scope,
        binary,
        mcp_args,
        shared_skill_path: clean_path_string(&shared_skill),
        clients: results,
    };

    if emit_json {
        println!("{}", serde_json::to_string_pretty(&output)?);
        return Ok(ExitCode::SUCCESS);
    }

    if output.clients.is_empty() {
        println!(
            "No supported AI clients detected in {}.",
            clean_path_string(&home)
        );
        println!(
            "Specify --client <id>, --all, or --project (run 'linux-anything setup --help' for all clients)."
        );
        return Ok(ExitCode::SUCCESS);
    }

    let mode = if output
        .mcp_args
        .iter()
        .any(|a| a == "--allow-execution")
    {
        "allow-execution"
    } else {
        "read-only"
    };
    println!(
        "linux-anything setup ({action}, {scope}, {mode}{})",
        if output.dry_run { ", dry-run" } else { "" }
    );
    for c in &output.clients {
        println!(
            "  {} [{}]{}",
            c.label,
            c.status,
            if c.detected { " (detected)" } else { "" }
        );
        println!("    MCP:   {}", c.mcp_path);
        println!("    Skill: {}", c.skill_path);
        if let Some(bak) = &c.backup_path {
            println!("    Backup: {bak}");
        }
    }
    if action == "install" && !output.dry_run {
        println!(
            "Restart open AI clients to load the linux-anything MCP server and workflow skill."
        );
    }
    Ok(ExitCode::SUCCESS)
}
