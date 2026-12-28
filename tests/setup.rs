use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;

fn run_setup(home: &Path, args: &[&str]) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .arg("setup")
        .args(args)
        .arg("--json")
        .env("LA_SETUP_HOME", home)
        .env("LA_SETUP_SKIP_PATH", "1")
        .output()
        .expect("run linux-anything setup");
    assert!(
        out.status.success(),
        "setup failed: stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("parse setup JSON output")
}

fn clean_canon(path: &Path) -> String {
    let p = fs::canonicalize(path).expect("canonicalize");
    let raw = p.to_string_lossy();
    raw.strip_prefix(r"\\?\").unwrap_or(&raw).to_string()
}

#[test]
fn antigravity_global_plugin_setup_status_and_remove() {
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".gemini").join("config")).unwrap();

    let res = run_setup(home.path(), &[]);
    assert_eq!(res["action"], "install");
    assert_eq!(res["scope"], "global");
    let clients = res["clients"].as_array().unwrap();
    assert_eq!(clients.len(), 1);
    assert_eq!(clients[0]["client"], "antigravity");
    assert_eq!(clients[0]["detected"], true);
    assert_eq!(clients[0]["status"], "configured");

    let plugin_root = home
        .path()
        .join(".gemini")
        .join("config")
        .join("plugins")
        .join("linux-anything");
    let plugin_json: Value =
        serde_json::from_str(&fs::read_to_string(plugin_root.join("plugin.json")).unwrap())
            .unwrap();
    assert_eq!(plugin_json["name"], "linux-anything");
    assert!(plugin_json["description"].as_str().is_some_and(|s| !s.is_empty()));

    let mcp_json: Value =
        serde_json::from_str(&fs::read_to_string(plugin_root.join("mcp_config.json")).unwrap())
            .unwrap();
    let entry = &mcp_json["mcpServers"]["linux-anything"];
    assert_eq!(entry["args"], json!(["mcp"]));
    assert!(entry["command"].as_str().is_some_and(|s| !s.is_empty()));

    let skill_text =
        fs::read_to_string(plugin_root.join("skills").join("linux-anything").join("SKILL.md"))
            .unwrap();
    assert_eq!(skill_text, linux_anything::setup::SKILL_MD);

    assert!(!home.path().join(".gemini").join("settings.json").exists());

    let status = run_setup(home.path(), &["--status"]);
    let ag = status["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client"] == "antigravity")
        .unwrap();
    assert_eq!(ag["detected"], true);
    assert_eq!(ag["mcp_configured"], true);
    assert_eq!(ag["skill_installed"], true);
    assert_eq!(ag["status"], "installed");

    let gem = status["clients"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["client"] == "gemini-cli")
        .unwrap();
    assert_eq!(gem["detected"], false);
    assert_eq!(gem["mcp_configured"], false);

    let removed = run_setup(home.path(), &["--remove"]);
    assert_eq!(removed["action"], "remove");
    assert_eq!(removed["clients"].as_array().unwrap().len(), 1);
    assert_eq!(removed["clients"][0]["status"], "removed");
    assert!(!plugin_root.exists());
    assert!(home.path().join(".gemini").join("config").exists());
}

fn vscode_user_dir(home: &Path) -> std::path::PathBuf {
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

fn zed_config_dir(home: &Path) -> std::path::PathBuf {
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

#[test]
fn all_clients_preserve_existing_configs_and_backups() {
    let home = TempDir::new().unwrap();
    let claude_path = home.path().join(".claude.json");
    let claude_orig = r#"{"theme":"nord","mcpServers":{"other":{"command":"other-mcp","args":[]}}}"#;
    fs::write(&claude_path, claude_orig).unwrap();

    let t3_path = home.path().join(".t3").join("userdata").join("settings.json");
    fs::create_dir_all(t3_path.parent().unwrap()).unwrap();
    let t3_orig = r#"{"provider":"openai","mcpServers":{"other":{"command":"t3-other","args":[]}}}"#;
    fs::write(&t3_path, t3_orig).unwrap();

    let cursor_path = home.path().join(".cursor").join("mcp.json");
    fs::create_dir_all(cursor_path.parent().unwrap()).unwrap();
    let cursor_orig = "{\n  // keep comment\n  \"mcpServers\": {\n    \"existing\": { \"command\": \"ex\", \"args\": [\"--flag\"], },\n  },\n}\n";
    fs::write(&cursor_path, cursor_orig).unwrap();

    let vscode_path = vscode_user_dir(home.path()).join("mcp.json");
    fs::create_dir_all(vscode_path.parent().unwrap()).unwrap();
    let vscode_orig = r#"{"servers":{"other":{"type":"stdio","command":"vs-other","args":[]}}}"#;
    fs::write(&vscode_path, vscode_orig).unwrap();

    let zed_path = zed_config_dir(home.path()).join("settings.json");
    fs::create_dir_all(zed_path.parent().unwrap()).unwrap();
    let zed_orig = r#"{"theme":"One Dark","context_servers":{"other":{"command":"z-other","args":[]}}}"#;
    fs::write(&zed_path, zed_orig).unwrap();

    let windsurf_path = home
        .path()
        .join(".codeium")
        .join("windsurf")
        .join("mcp_config.json");
    fs::create_dir_all(windsurf_path.parent().unwrap()).unwrap();
    let windsurf_orig = r#"{"mcpServers":{"other":{"command":"ws-other","args":[]}}}"#;
    fs::write(&windsurf_path, windsurf_orig).unwrap();

    let codex_path = home.path().join(".codex").join("config.toml");
    fs::create_dir_all(codex_path.parent().unwrap()).unwrap();
    let codex_orig = "model = \"gpt-5\"\n\n[mcp_servers.other]\ncommand = \"other\"\nargs = []\n";
    fs::write(&codex_path, codex_orig).unwrap();

    let cline_path = home
        .path()
        .join(".cline")
        .join("data")
        .join("settings")
        .join("cline_mcp_settings.json");
    fs::create_dir_all(cline_path.parent().unwrap()).unwrap();
    let cline_orig = r#"{"mcpServers":{"other":{"command":"cl-other","args":[],"disabled":false}}}"#;
    fs::write(&cline_path, cline_orig).unwrap();

    let roo_path = vscode_user_dir(home.path())
        .join("globalStorage")
        .join("rooveterinaryinc.roo-cline")
        .join("settings")
        .join("mcp_settings.json");
    fs::create_dir_all(roo_path.parent().unwrap()).unwrap();
    let roo_orig = r#"{"mcpServers":{"other":{"command":"roo-other","args":[],"disabled":false}}}"#;
    fs::write(&roo_path, roo_orig).unwrap();

    let kiro_path = home.path().join(".kiro").join("settings").join("mcp.json");
    fs::create_dir_all(kiro_path.parent().unwrap()).unwrap();
    let kiro_orig = r#"{"mcpServers":{"other":{"command":"k-other","args":[]}}}"#;
    fs::write(&kiro_path, kiro_orig).unwrap();

    let gemini_path = home.path().join(".gemini").join("settings.json");
    fs::create_dir_all(gemini_path.parent().unwrap()).unwrap();
    let gemini_orig = r#"{"theme":"dark","mcpServers":{"other":{"command":"g-other","args":[]}}}"#;
    fs::write(&gemini_path, gemini_orig).unwrap();

    let opencode_path = home
        .path()
        .join(".config")
        .join("opencode")
        .join("opencode.json");
    fs::create_dir_all(opencode_path.parent().unwrap()).unwrap();
    let opencode_orig = r#"{"mcp":{"other":{"type":"local","command":["oc-other"],"enabled":true}}}"#;
    fs::write(&opencode_path, opencode_orig).unwrap();

    let res = run_setup(home.path(), &["--all", "--allow-execution"]);
    assert_eq!(res["clients"].as_array().unwrap().len(), 13);
    assert_eq!(res["mcp_args"], json!(["mcp", "--allow-execution"]));

    let shared_skill = home
        .path()
        .join(".agents")
        .join("skills")
        .join("linux-anything")
        .join("SKILL.md");
    assert_eq!(
        fs::read_to_string(&shared_skill).unwrap(),
        linux_anything::setup::SKILL_MD
    );

    let claude_doc: Value = serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
    assert_eq!(claude_doc["theme"], "nord");
    assert_eq!(claude_doc["mcpServers"]["other"]["command"], "other-mcp");
    assert_eq!(claude_doc["mcpServers"]["linux-anything"]["type"], "stdio");
    assert_eq!(
        claude_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let t3_doc: Value = serde_json::from_str(&fs::read_to_string(&t3_path).unwrap()).unwrap();
    assert_eq!(t3_doc["provider"], "openai");
    assert_eq!(t3_doc["mcpServers"]["other"]["command"], "t3-other");
    assert_eq!(
        t3_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let cursor_doc: Value = serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
    assert_eq!(cursor_doc["mcpServers"]["existing"]["command"], "ex");
    assert_eq!(
        cursor_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let vscode_doc: Value = serde_json::from_str(&fs::read_to_string(&vscode_path).unwrap()).unwrap();
    assert_eq!(vscode_doc["servers"]["other"]["command"], "vs-other");
    assert_eq!(vscode_doc["servers"]["linux-anything"]["type"], "stdio");
    assert_eq!(
        vscode_doc["servers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let zed_doc: Value = serde_json::from_str(&fs::read_to_string(&zed_path).unwrap()).unwrap();
    assert_eq!(zed_doc["theme"], "One Dark");
    assert_eq!(zed_doc["context_servers"]["other"]["command"], "z-other");
    assert_eq!(
        zed_doc["context_servers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let windsurf_doc: Value =
        serde_json::from_str(&fs::read_to_string(&windsurf_path).unwrap()).unwrap();
    assert_eq!(windsurf_doc["mcpServers"]["other"]["command"], "ws-other");
    assert_eq!(
        windsurf_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let codex_doc: toml::Table = toml::from_str(&fs::read_to_string(&codex_path).unwrap()).unwrap();
    assert_eq!(codex_doc["model"].as_str(), Some("gpt-5"));
    assert_eq!(
        codex_doc["mcp_servers"]["other"]["command"].as_str(),
        Some("other")
    );
    let codex_args: Vec<&str> = codex_doc["mcp_servers"]["linux-anything"]["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    assert_eq!(codex_args, vec!["mcp", "--allow-execution"]);

    let cline_doc: Value = serde_json::from_str(&fs::read_to_string(&cline_path).unwrap()).unwrap();
    assert_eq!(cline_doc["mcpServers"]["other"]["command"], "cl-other");
    assert_eq!(cline_doc["mcpServers"]["linux-anything"]["disabled"], false);
    assert_eq!(
        cline_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let roo_doc: Value = serde_json::from_str(&fs::read_to_string(&roo_path).unwrap()).unwrap();
    assert_eq!(roo_doc["mcpServers"]["other"]["command"], "roo-other");
    assert_eq!(roo_doc["mcpServers"]["linux-anything"]["disabled"], false);
    assert_eq!(
        roo_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let kiro_doc: Value = serde_json::from_str(&fs::read_to_string(&kiro_path).unwrap()).unwrap();
    assert_eq!(kiro_doc["mcpServers"]["other"]["command"], "k-other");
    assert_eq!(
        kiro_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let gemini_doc: Value = serde_json::from_str(&fs::read_to_string(&gemini_path).unwrap()).unwrap();
    assert_eq!(gemini_doc["theme"], "dark");
    assert_eq!(gemini_doc["mcpServers"]["other"]["command"], "g-other");
    assert_eq!(
        gemini_doc["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--allow-execution"])
    );

    let opencode_doc: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
    assert_eq!(opencode_doc["mcp"]["other"]["command"], json!(["oc-other"]));
    let oc_cmd = opencode_doc["mcp"]["linux-anything"]["command"]
        .as_array()
        .unwrap();
    assert_eq!(oc_cmd.len(), 3);
    assert_eq!(oc_cmd[1], "mcp");
    assert_eq!(oc_cmd[2], "--allow-execution");
    assert_eq!(opencode_doc["mcp"]["linux-anything"]["type"], "local");
    assert_eq!(opencode_doc["mcp"]["linux-anything"]["enabled"], true);

    let backups = [
        (&claude_path, claude_orig),
        (&t3_path, t3_orig),
        (&cursor_path, cursor_orig),
        (&vscode_path, vscode_orig),
        (&zed_path, zed_orig),
        (&windsurf_path, windsurf_orig),
        (&codex_path, codex_orig),
        (&cline_path, cline_orig),
        (&roo_path, roo_orig),
        (&kiro_path, kiro_orig),
        (&gemini_path, gemini_orig),
        (&opencode_path, opencode_orig),
    ];
    for (orig_path, orig_text) in backups {
        let bak_path = format!("{}.linux-anything.bak", orig_path.display());
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), orig_text);
    }

    let second = run_setup(home.path(), &["--all", "--allow-execution"]);
    for c in second["clients"].as_array().unwrap() {
        assert_eq!(c["status"], "unchanged");
    }
    for (orig_path, orig_text) in backups {
        let bak_path = format!("{}.linux-anything.bak", orig_path.display());
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), orig_text);
    }

    let removed = run_setup(home.path(), &["--remove", "--all"]);
    for c in removed["clients"].as_array().unwrap() {
        assert_eq!(c["status"], "removed");
    }

    let claude_after: Value =
        serde_json::from_str(&fs::read_to_string(&claude_path).unwrap()).unwrap();
    assert_eq!(claude_after["theme"], "nord");
    assert!(claude_after["mcpServers"]["other"].is_object());
    assert!(claude_after["mcpServers"]["linux-anything"].is_null());

    let t3_after: Value = serde_json::from_str(&fs::read_to_string(&t3_path).unwrap()).unwrap();
    assert_eq!(t3_after["provider"], "openai");
    assert!(t3_after["mcpServers"]["other"].is_object());
    assert!(t3_after["mcpServers"]["linux-anything"].is_null());

    let cursor_after: Value =
        serde_json::from_str(&fs::read_to_string(&cursor_path).unwrap()).unwrap();
    assert!(cursor_after["mcpServers"]["existing"].is_object());
    assert!(cursor_after["mcpServers"]["linux-anything"].is_null());

    let vscode_after: Value =
        serde_json::from_str(&fs::read_to_string(&vscode_path).unwrap()).unwrap();
    assert!(vscode_after["servers"]["other"].is_object());
    assert!(vscode_after["servers"]["linux-anything"].is_null());

    let zed_after: Value = serde_json::from_str(&fs::read_to_string(&zed_path).unwrap()).unwrap();
    assert_eq!(zed_after["theme"], "One Dark");
    assert!(zed_after["context_servers"]["other"].is_object());
    assert!(zed_after["context_servers"]["linux-anything"].is_null());

    let windsurf_after: Value =
        serde_json::from_str(&fs::read_to_string(&windsurf_path).unwrap()).unwrap();
    assert!(windsurf_after["mcpServers"]["other"].is_object());
    assert!(windsurf_after["mcpServers"]["linux-anything"].is_null());

    let codex_after: toml::Table =
        toml::from_str(&fs::read_to_string(&codex_path).unwrap()).unwrap();
    assert_eq!(codex_after["model"].as_str(), Some("gpt-5"));
    assert!(codex_after["mcp_servers"].as_table().unwrap().contains_key("other"));
    assert!(
        !codex_after["mcp_servers"]
            .as_table()
            .unwrap()
            .contains_key("linux-anything")
    );

    let cline_after: Value =
        serde_json::from_str(&fs::read_to_string(&cline_path).unwrap()).unwrap();
    assert!(cline_after["mcpServers"]["other"].is_object());
    assert!(cline_after["mcpServers"]["linux-anything"].is_null());

    let roo_after: Value = serde_json::from_str(&fs::read_to_string(&roo_path).unwrap()).unwrap();
    assert!(roo_after["mcpServers"]["other"].is_object());
    assert!(roo_after["mcpServers"]["linux-anything"].is_null());

    let kiro_after: Value = serde_json::from_str(&fs::read_to_string(&kiro_path).unwrap()).unwrap();
    assert!(kiro_after["mcpServers"]["other"].is_object());
    assert!(kiro_after["mcpServers"]["linux-anything"].is_null());

    let gemini_after: Value =
        serde_json::from_str(&fs::read_to_string(&gemini_path).unwrap()).unwrap();
    assert_eq!(gemini_after["theme"], "dark");
    assert!(gemini_after["mcpServers"]["other"].is_object());
    assert!(gemini_after["mcpServers"]["linux-anything"].is_null());

    let opencode_after: Value =
        serde_json::from_str(&fs::read_to_string(&opencode_path).unwrap()).unwrap();
    assert!(opencode_after["mcp"]["other"].is_object());
    assert!(opencode_after["mcp"]["linux-anything"].is_null());

    for (orig_path, orig_text) in backups {
        let bak_path = format!("{}.linux-anything.bak", orig_path.display());
        assert_eq!(fs::read_to_string(&bak_path).unwrap(), orig_text);
    }

    assert!(!shared_skill.parent().unwrap().exists());
    assert!(
        !home
            .path()
            .join(".claude")
            .join("skills")
            .join("linux-anything")
            .exists()
    );
    assert!(
        !home
            .path()
            .join(".gemini")
            .join("config")
            .join("plugins")
            .join("linux-anything")
            .exists()
    );
}

#[test]
fn t3code_detection_and_shared_skill_lifetime() {
    let home = TempDir::new().unwrap();
    fs::create_dir_all(home.path().join(".t3")).unwrap();
    fs::create_dir_all(zed_config_dir(home.path())).unwrap();

    let installed = run_setup(home.path(), &[]);
    let ids: Vec<&str> = installed["clients"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| c["client"].as_str().unwrap())
        .collect();
    assert_eq!(ids, vec!["t3code", "zed"]);

    let shared_skill = home
        .path()
        .join(".agents")
        .join("skills")
        .join("linux-anything")
        .join("SKILL.md");
    assert!(shared_skill.is_file());

    let _ = run_setup(home.path(), &["--remove", "--client", "zed"]);
    assert!(shared_skill.is_file());

    let _ = run_setup(home.path(), &["--remove", "--client", "t3code"]);
    assert!(!shared_skill.parent().unwrap().exists());
}

#[test]
fn project_setup_pins_workspace_and_launches_live_mcp() {
    let home = TempDir::new().unwrap();
    let project = TempDir::new().unwrap();
    let proj_str = project.path().to_str().unwrap();
    let canon = clean_canon(project.path());

    let res = run_setup(
        home.path(),
        &[
            "--project",
            proj_str,
            "--client",
            "antigravity",
            "--client",
            "claude",
        ],
    );
    assert_eq!(res["scope"], "project");
    assert_eq!(res["mcp_args"], json!(["mcp", "--workspace-root", canon]));

    let ag_mcp_path = project
        .path()
        .join(".agents")
        .join("plugins")
        .join("linux-anything")
        .join("mcp_config.json");
    let ag_mcp: Value = serde_json::from_str(&fs::read_to_string(&ag_mcp_path).unwrap()).unwrap();
    let ag_entry = &ag_mcp["mcpServers"]["linux-anything"];
    assert_eq!(ag_entry["args"], json!(["mcp", "--workspace-root", canon]));

    let claude_mcp: Value =
        serde_json::from_str(&fs::read_to_string(project.path().join(".mcp.json")).unwrap())
            .unwrap();
    assert_eq!(
        claude_mcp["mcpServers"]["linux-anything"]["args"],
        json!(["mcp", "--workspace-root", canon])
    );

    let command = ag_entry["command"].as_str().unwrap();
    let args: Vec<&str> = ag_entry["args"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();

    let mut child = Command::new(command)
        .args(&args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .expect("spawn live MCP server from mcp_config.json");

    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}})
    )
    .unwrap();
    stdin.flush().unwrap();

    let mut line = String::new();
    stdout.read_line(&mut line).unwrap();
    let init_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(init_resp["id"], 1);
    assert_eq!(
        init_resp["result"]["serverInfo"]["name"],
        "linux-anything"
    );

    writeln!(
        stdin,
        "{}",
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})
    )
    .unwrap();
    stdin.flush().unwrap();

    line.clear();
    stdout.read_line(&mut line).unwrap();
    let tools_resp: Value = serde_json::from_str(&line).unwrap();
    assert_eq!(tools_resp["id"], 2);
    let names: Vec<&str> = tools_resp["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .map(|t| t["name"].as_str().unwrap())
        .collect();
    for expected in ["analyze", "assess", "status", "qualify-scan"] {
        assert!(
            names.contains(&expected),
            "missing tool {expected} in {names:?}"
        );
    }

    drop(stdin);
    let exit = child.wait().unwrap();
    assert!(exit.success(), "MCP server exited with {exit}");
}

#[test]
fn dry_run_makes_zero_filesystem_changes() {
    let home = TempDir::new().unwrap();
    let res = run_setup(home.path(), &["--all", "--dry-run"]);
    assert_eq!(res["dry_run"], true);
    assert_eq!(res["clients"].as_array().unwrap().len(), 13);
    for c in res["clients"].as_array().unwrap() {
        assert_eq!(c["status"], "planned");
    }
    assert_eq!(fs::read_dir(home.path()).unwrap().count(), 0);
}
