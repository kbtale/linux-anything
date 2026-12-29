use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_linux-anything")
}

fn run_cli(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(cli())
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

fn write_basic_project(root: &Path, migration_toml: &str) {
    fs::create_dir_all(root.join("scenarios")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::write(
        root.join("src/app.py"),
        "import sys\nsys.stdout.reconfigure(newline='\\n')\nprint('ok=1')\n",
    )
    .unwrap();
    fs::write(
        root.join("linux-anything.toml"),
        r#"[profiles.original]
tool = "app"
program = "python"
script = "src/app.py"

[profiles.linux]
tool = "app"
program = "python"
script = "src/app.py"
"#,
    )
    .unwrap();
    fs::write(root.join("migration.toml"), migration_toml).unwrap();
    fs::write(
        root.join("scenarios/core.toml"),
        r#"id = "core.ok"
capability = "core"
required = true
observers = ["process"]

[[steps]]
run = ["app"]
expect_exit = 0
expect_stdout = "ok=1\n"
"#,
    )
    .unwrap();
}

#[test]
fn qualify_stubs_catches_all_four_kinds_and_skips_tests() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    fs::create_dir_all(root.join("src")).unwrap();
    fs::create_dir_all(root.join("tests")).unwrap();

    fs::write(
        root.join("src/WebView.cs"),
        r#"
public class StubWebView : IWebView {
    public void Open() { }
    public void Close() { }
    public string GetUrl() { return ""; }
    public void Reload() { throw new NotImplementedException(); }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/Renamed.cs"),
        r#"
public class LinuxWebView : IWebView {
    public void Open() { }
    public void Close() { return; }
    public string GetUrl() { return string.Empty; }
    public bool Ready() { return false; }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("src/lib.rs"),
        r#"
pub fn real_fn() -> i32 {
    // TODO: implement real parser
    42
}
pub fn missing() {
    todo!();
}
#[cfg(test)]
mod tests {
    struct MockClient;
    fn helper() {
        unimplemented!();
    }
}
"#,
    )
    .unwrap();
    fs::write(
        root.join("tests/test_mocks.cs"),
        "public class MockService : IService { public void Run() { throw new NotImplementedException(); } }\n",
    )
    .unwrap();

    let out = run_cli(
        root,
        &[
            "qualify",
            "stubs",
            "--project",
            root.to_str().unwrap(),
            "--fail-on-findings",
            "--json",
        ],
    );
    assert_eq!(out.status.code(), Some(1));
    let v: Value = serde_json::from_slice(&out.stdout).unwrap();
    let findings = v["findings"].as_array().unwrap();
    let has = |kind: &str, sym: &str| {
        findings
            .iter()
            .any(|f| f["kind"] == kind && f["symbol"] == sym)
    };
    assert!(has("stub_type_name", "StubWebView"), "{v}");
    assert!(has("silent_noop_class", "StubWebView"), "{v}");
    assert!(has("silent_noop_class", "LinuxWebView"), "{v}");
    assert!(has("not_implemented_body", "NotImplementedException"), "{v}");
    assert!(has("not_implemented_body", "todo!("), "{v}");
    assert!(has("placeholder_marker", "TODO: implement"), "{v}");
    assert!(
        !findings
            .iter()
            .any(|f| f["file"].as_str().unwrap_or("").starts_with("tests/")),
        "tests/ should be ignored: {v}"
    );
    assert!(
        !findings.iter().any(|f| f["symbol"] == "MockClient"),
        "inline cfg(test) should be ignored: {v}"
    );

    fs::remove_file(root.join("src/WebView.cs")).unwrap();
    fs::remove_file(root.join("src/Renamed.cs")).unwrap();
    fs::write(root.join("src/lib.rs"), "pub fn real_fn() -> i32 { 42 }\n").unwrap();
    let clean = run_cli(
        root,
        &[
            "qualify",
            "stubs",
            "--project",
            root.to_str().unwrap(),
            "--fail-on-findings",
            "--json",
        ],
    );
    assert_eq!(
        clean.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&clean.stdout)
    );
}

#[test]
fn gate_and_ledger_block_production_stubs_until_removed() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_basic_project(
        root,
        r#"[tasks.core]
files = ["src/app.py"]
"#,
    );
    fs::write(
        root.join("src/LinuxWebView.cs"),
        r#"
public class LinuxWebView : IWebView {
    public void Open() { }
    public void Close() { return; }
    public string GetUrl() { return ""; }
    public bool Ready() { return false; }
}
"#,
    )
    .unwrap();

    assert_eq!(
        run_cli(root, &["plan", "--json"]).status.code(),
        Some(0)
    );
    assert_eq!(
        run_cli(root, &["record", "--profile", "original", "--id", "base", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            root,
            &["replay", "--baseline", "base", "--build", "linux", "--id", "r1", "--json"]
        )
        .status
        .code(),
        Some(0)
    );

    let bad_gate = run_cli(root, &["gate", "--run", "r1", "--json"]);
    assert_ne!(bad_gate.status.code(), Some(0));
    let bad_text = String::from_utf8_lossy(&bad_gate.stderr);
    assert!(bad_text.contains("silent_noop_class"), "{bad_text}");

    let bad_ledger = run_cli(root, &["ledger", "--run", "r1", "--json"]);
    assert_eq!(bad_ledger.status.code(), Some(0));
    let lv: Value = serde_json::from_slice(&bad_ledger.stdout).unwrap();
    assert_eq!(lv["release_ready"], json!(false));
    assert!(lv["stub_count"].as_u64().unwrap_or(0) >= 1, "{lv}");

    fs::remove_file(root.join("src/LinuxWebView.cs")).unwrap();
    assert_eq!(
        run_cli(root, &["gate", "--run", "r1", "--json"])
            .status
            .code(),
        Some(0)
    );
    let good_ledger = run_cli(root, &["ledger", "--run", "r1", "--json"]);
    let gv: Value = serde_json::from_slice(&good_ledger.stdout).unwrap();
    assert_eq!(gv["release_ready"], json!(true));
    assert_eq!(gv["stub_count"], json!(0));
}

#[test]
fn plugins_audit_verify_host_enforces_real_proof_and_detects_tamper() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    write_basic_project(
        root,
        r#"[tasks.core]
files = ["src/app.py"]
rules = ["win.plugin_host"]
plugins_dir = "plugins"
min_plugins_loaded = 1
"#,
    );
    fs::create_dir_all(root.join("plugins")).unwrap();
    fs::write(root.join("plugins/RealPlugin.dll"), b"plugin-bytes-v1").unwrap();

    fs::write(
        root.join("host_fail.py"),
        r#"import json, sys
print(json.dumps({
    "ok": False,
    "error": "TypeLoadException: Could not load type 'System.Windows.Markup.InternalTypeHelper' from assembly 'WindowsBase, Version=4.0.0.0'. Could not load file or assembly 'PresentationFramework, Version=4.0.0.0'."
}))
sys.exit(0)
"#,
    )
    .unwrap();
    fs::write(
        root.join("host_empty.py"),
        r#"import json
print(json.dumps({"ok": True, "plugins": []}))
"#,
    )
    .unwrap();
    fs::write(
        root.join("host_ok.py"),
        r#"import json
print(json.dumps({"ok": True, "plugins": [{"class_name": "Real.Plugin"}]}))
"#,
    )
    .unwrap();

    let proof = root.join(".linux-anything/plugins-verification.json");
    let fail_audit = run_cli(
        root,
        &[
            "plugins-audit",
            root.join("plugins").to_str().unwrap(),
            "--verify-host",
            &format!("python {}", root.join("host_fail.py").display()),
            "--min-loaded",
            "1",
            "--save-proof",
            proof.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(fail_audit.status.code(), Some(1));
    let fv: Value = serde_json::from_slice(&fail_audit.stdout).unwrap();
    assert_eq!(fv["host_verification"]["passed"], json!(false));
    assert_eq!(fv["host_verification"]["loaded_count"], json!(0));
    assert!(
        fv["host_verification"]["missing_types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t == "System.Windows.Markup.InternalTypeHelper"),
        "{fv}"
    );
    assert!(
        fv["host_verification"]["missing_assemblies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|a| a == "PresentationFramework, Version=4.0.0.0"),
        "{fv}"
    );

    let empty_audit = run_cli(
        root,
        &[
            "plugins-audit",
            root.join("plugins").to_str().unwrap(),
            "--verify-host",
            &format!("python {}", root.join("host_empty.py").display()),
            "--json",
        ],
    );
    assert_eq!(empty_audit.status.code(), Some(1));

    assert_eq!(run_cli(root, &["plan", "--json"]).status.code(), Some(0));
    assert_eq!(
        run_cli(root, &["record", "--profile", "original", "--id", "base", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            root,
            &["replay", "--baseline", "base", "--build", "linux", "--id", "r1", "--json"]
        )
        .status
        .code(),
        Some(0)
    );

    assert_ne!(
        run_cli(root, &["gate", "--run", "r1", "--json"])
            .status
            .code(),
        Some(0),
        "gate must reject failed plugin host verification receipt"
    );

    let ok_audit = run_cli(
        root,
        &[
            "plugins-audit",
            root.join("plugins").to_str().unwrap(),
            "--verify-host",
            &format!("python {}", root.join("host_ok.py").display()),
            "--min-loaded",
            "1",
            "--save-proof",
            proof.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        ok_audit.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_audit.stderr)
    );
    assert_eq!(
        run_cli(root, &["gate", "--run", "r1", "--json"])
            .status
            .code(),
        Some(0),
        "gate should pass when real plugin proof passes and SHA-256 matches"
    );

    fs::write(root.join("plugins/RealPlugin.dll"), b"swapped-toy-bytes").unwrap();
    let tamper_gate = run_cli(root, &["gate", "--run", "r1", "--json"]);
    assert_ne!(tamper_gate.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&tamper_gate.stderr).contains("changed since plugin host"),
        "{}",
        String::from_utf8_lossy(&tamper_gate.stderr)
    );
}

#[test]
fn mcp_exposes_qualify_stubs_and_gates_verify_host() {
    let tmp = tempfile::tempdir().unwrap();
    let call_list = |extra: &[&str]| -> Value {
        let mut child = Command::new(cli())
            .current_dir(tmp.path())
            .arg("mcp")
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut last = Value::Null;
        for req in [
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        ] {
            writeln!(stdin, "{req}").unwrap();
            stdin.flush().unwrap();
            let mut line = String::new();
            stdout.read_line(&mut line).unwrap();
            last = serde_json::from_str(&line).unwrap();
        }
        drop(stdin);
        assert!(child.wait().unwrap().success());
        last
    };

    let ro = call_list(&[]);
    let ro_tools = ro["result"]["tools"].as_array().unwrap();
    assert!(ro_tools.iter().any(|t| t["name"] == "qualify-stubs"));
    let ro_pa = ro_tools.iter().find(|t| t["name"] == "plugins-audit").unwrap();
    assert!(ro_pa["inputSchema"]["properties"].get("verify-host").is_none());

    let rw = call_list(&["--allow-execution"]);
    let rw_pa = rw["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "plugins-audit")
        .unwrap();
    assert!(rw_pa["inputSchema"]["properties"].get("verify-host").is_some());
    assert!(rw_pa["inputSchema"]["properties"].get("save-proof").is_some());
}
