use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");

fn cli(root: &Path, args: &[&str], expected: i32) -> Value {
    let out = Command::new(EXE)
        .current_dir(root)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(expected),
        "args={args:?} stdout={stdout} stderr={stderr}"
    );
    serde_json::from_str(&stdout).unwrap()
}

#[test]
fn hardware_command_inventories_inf_drivers_and_rules_and_mcp_is_read_only() {
    let root = Path::new(".");
    let hw = cli(root, &["hardware", "--path", "examples/enterprise"], 0);
    let drivers = hw["project_drivers"].as_array().unwrap();
    assert!(
        drivers.iter().any(|d| d["class"] == "HIDClass"
            && d["hardware_ids"]
                .as_array()
                .unwrap()
                .iter()
                .any(|h| h.as_str().unwrap().contains("VID_1209&PID_0001"))),
        "{hw}"
    );
    let findings = hw["hardware_findings"].as_array().unwrap();
    assert!(
        findings.iter().any(|f| f["rule"] == "win.drivers")
            && findings.iter().any(|f| f["rule"] == "win.usb_hid")
            && findings.iter().any(|f| f["rule"] == "win.print_scan"),
        "{hw}"
    );

    let mut child = Command::new(EXE)
        .arg("mcp")
        .current_dir(root)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"hardware","arguments":{"path":"examples/enterprise"}}}),
    ] {
        writeln!(stdin, "{req}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows[1]["result"]["isError"], false);
    assert!(
        !rows[1]["result"]["structuredContent"]["project_drivers"]
            .as_array()
            .unwrap()
            .is_empty()
    );
}

#[test]
fn enterprise_observer_verifies_auth_proxy_async_restart_suspend_locale_and_faults() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    fs::copy(
        Path::new("examples/enterprise/enterprise_svc.py"),
        p.join("enterprise_svc.py"),
    )
    .unwrap();
    fs::copy(
        Path::new("examples/enterprise/scenarios/enterprise.toml"),
        p.join("scenarios/enterprise.toml"),
    )
    .unwrap();
    let cfg = fs::read_to_string("examples/enterprise/linux-anything.toml")
        .unwrap()
        .replace("program = \"python\"", &format!("program = \"{py}\""));
    fs::write(p.join("linux-anything.toml"), cfg).unwrap();

    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "linux",
            "--id",
            "ok",
        ],
        0,
    );
    let gate = cli(p, &["gate", "--run", "ok"], 0);
    let (tool, field) = if p.join("enterprise_svc.py").exists() {
        ("ent-app", "enterprise/auth")
    } else {
        ("hw-app", "hardware/hid")
    };
    assert!(gate.to_string().contains("harness_observed"));
    fs::write(p.join("fake.py"),r#"import json,sys
open(sys.argv[-1],"w").write(json.dumps(dict(auth_ok=True,proxy_used=True,denial_status=403,boundary_ok=True,suspend_resumed=True,hid_reports_ok=True,usb_transfers_ok=True,reconnected=True,print_bytes=256,scan_ok=True)))
"#).unwrap();
    let cfg = fs::read_to_string(p.join("linux-anything.toml")).unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!("{cfg}\n[profiles.forged]\ntool='{tool}'\nprogram='{py}'\nscript='fake.py'\n"),
    )
    .unwrap();
    let failed = cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "forged",
            "--id",
            "forged",
        ],
        1,
    );
    assert!(failed["differences"].to_string().contains(field));
    cli(p, &["gate", "--run", "forged"], 1);

    for (prof, field) in [
        ("bad-denial", "enterprise/denial"),
        ("bad-proxy", "enterprise/proxy"),
        ("bad-restart", "enterprise/restart"),
        ("bad-locale", "enterprise/locale"),
    ] {
        let rep = cli(
            p,
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                prof,
                "--id",
                prof,
            ],
            1,
        );
        assert!(
            rep["differences"].to_string().contains(field),
            "{prof}: {rep}"
        );
    }
}

#[test]
fn hardware_observer_verifies_hid_usb_print_scan_disconnect_and_denial_recovery() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    fs::copy(
        Path::new("examples/enterprise/hardware_workflow.py"),
        p.join("hardware_workflow.py"),
    )
    .unwrap();
    let spec = fs::read_to_string("examples/enterprise/scenarios/hardware.toml").unwrap();
    fs::write(p.join("scenarios/hardware.toml"), &spec).unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!(
            r#"[profiles.original]
tool = "hw-app"
program = "{py}"
script = "hardware_workflow.py"

[profiles.linux]
tool = "hw-app"
program = "{py}"
script = "hardware_workflow.py"

[profiles.bad-disconnect]
tool = "hw-app"
program = "{py}"
script = "hardware_workflow.py"
args = ["--bad-disconnect"]

[profiles.bad-denial]
tool = "hw-app"
program = "{py}"
script = "hardware_workflow.py"
args = ["--bad-denial"]

[profiles.bad-print]
tool = "hw-app"
program = "{py}"
script = "hardware_workflow.py"
args = ["--bad-print"]
"#
        ),
    )
    .unwrap();

    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "linux",
            "--id",
            "ok",
        ],
        0,
    );
    let gate = cli(p, &["gate", "--run", "ok"], 0);
    let (tool, field) = if p.join("enterprise_svc.py").exists() {
        ("ent-app", "enterprise/auth")
    } else {
        ("hw-app", "hardware/hid")
    };
    assert!(gate.to_string().contains("harness_observed"));
    fs::write(p.join("fake.py"),r#"import json,sys
open(sys.argv[-1],"w").write(json.dumps(dict(auth_ok=True,proxy_used=True,denial_status=403,boundary_ok=True,suspend_resumed=True,hid_reports_ok=True,usb_transfers_ok=True,reconnected=True,print_bytes=256,scan_ok=True)))
"#).unwrap();
    let cfg = fs::read_to_string(p.join("linux-anything.toml")).unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!("{cfg}\n[profiles.forged]\ntool='{tool}'\nprogram='{py}'\nscript='fake.py'\n"),
    )
    .unwrap();
    let failed = cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "forged",
            "--id",
            "forged",
        ],
        1,
    );
    assert!(failed["differences"].to_string().contains(field));
    cli(p, &["gate", "--run", "forged"], 1);

    for (prof, field) in [
        ("bad-disconnect", "hardware/reconnect"),
        ("bad-denial", "hardware/denial"),
        ("bad-print", "hardware/print"),
    ] {
        let rep = cli(
            p,
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                prof,
                "--id",
                prof,
            ],
            1,
        );
        assert!(
            rep["differences"].to_string().contains(field),
            "{prof}: {rep}"
        );
    }

    fs::write(
        p.join("scenarios/hardware.toml"),
        spec.replace("max_reconnect_ms = 5000", "max_reconnect_ms = 0"),
    )
    .unwrap();
    cli(p, &["scenario", "check"], 2);
}
