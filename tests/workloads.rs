use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

fn run(root: &Path, args: &[&str], code: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(root)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}
fn fixture(example: &str) -> TempDir {
    let temp = tempfile::tempdir().unwrap();
    let base = Path::new("examples").join(example);
    for entry in walkdir::WalkDir::new(&base)
        .into_iter()
        .filter_entry(|d| !d.file_name().to_string_lossy().starts_with('.'))
    {
        let e = entry.unwrap();
        let path = temp.path().join(e.path().strip_prefix(&base).unwrap());
        if e.file_type().is_dir() {
            fs::create_dir_all(path).unwrap();
        } else {
            fs::copy(e.path(), path).unwrap();
        }
    }
    temp
}
fn read(root: &Path, name: &str) -> Value {
    serde_json::from_slice(
        &fs::read(root.join(format!(".linux-anything/run-{name}.json"))).unwrap(),
    )
    .unwrap()
}
#[test]
fn restart_authorization_and_faults_survive_offline_transfer() {
    let a = fixture("service");
    let b = fixture("service");
    let bundle = b.path().join("original.labundle");
    let base = run(a.path(), &["record", "--id", "original", "--measure"], 0);
    assert_eq!(base["repetitions"], 4);
    assert_eq!(base["resources"][0]["source"]["samples"], 3);
    let record = read(a.path(), "original");
    let steps = &record["evidence"]["observations"]["service.restart"];
    assert_eq!(steps[0]["responses"][0]["protocol"], "ipc");
    assert_eq!(steps[1]["responses"][0]["status"], 403);
    assert_eq!(steps[1]["responses"][1]["status"], 200);
    assert_eq!(steps[1]["responses"][2]["outcome"], "disconnect");
    assert_eq!(steps[1]["responses"][3]["outcome"], "timeout");
    assert_eq!(steps[1]["responses"][4]["status"], 200);
    run(
        a.path(),
        &["export", "original", "--out", bundle.to_str().unwrap()],
        0,
    );
    assert!(!fs::read_to_string(&bundle).unwrap().contains("Bearer "));
    let root = b.path();
    run(root, &["import", "original.labundle"], 0);
    run(root, &["plan"], 0);
    let replay = run(
        root,
        &[
            "replay",
            "--baseline",
            "original",
            "--id",
            "ported",
            "--measure",
        ],
        0,
    );
    assert_eq!(replay["resources"][0]["source"]["samples"], 3);
    assert!(
        replay["resources"][0]["candidate"]["median_wall_us"]
            .as_u64()
            .unwrap()
            > 0
    );
    #[cfg(windows)]
    assert!(
        replay["resources"][0]["candidate"]["max_resident_bytes"]
            .as_u64()
            .unwrap()
            > 0
    );
    run(root, &["gate"], 0);
    assert_eq!(run(root, &["status"], 0)["verified"], 1);
    let err = run(
        root,
        &["replay", "--baseline", "original", "--build", "broken"],
        1,
    );
    assert_eq!(err["differences"][0]["field"], "http/2/status");
    assert_eq!(err["differences"][0]["step"], 2);
    run(root, &["gate"], 1);
}
#[test]
fn refused_echo_does_not_create_evidence() {
    let d = fixture("service");
    let file = d.path().join("service.py");
    let src = fs::read_to_string(&file).unwrap().replace(
        "return self.reply(201)",
        "return self.reply(201, auth.encode())",
    );
    fs::write(&file, src).unwrap();
    let err = run(
        d.path(),
        &["record", "--id", "echo", "--profile", "plist"],
        2,
    );
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("exposed a disposable credential"),
        "{err}"
    );
    assert!(!d.path().join(".linux-anything/run-echo.json").exists());
}
#[test]
fn helper_crosses_a_restart_and_detects_wrong_reply() {
    let temp = fixture("helper");
    let p = temp.path();
    let source = if cfg!(target_os = "macos") {
        let result = Command::new("swiftc")
            .current_dir(p)
            .args(["Helper.swift", "-o", "helper-mac"])
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}");
        "original"
    } else {
        "plist"
    };
    run(p, &["record", "--id", "helper", "--profile", source], 0);
    run(p, &["replay", "--baseline", "helper"], 0);
    let helper = p.join("helper.py");
    let broken = fs::read_to_string(&helper)
        .unwrap()
        .replace("path.read_bytes().decode()", r#""lost""#);
    fs::write(&helper, broken).unwrap();
    let err = run(p, &["replay", "--baseline", "helper"], 1);
    assert_eq!(err["differences"][0]["field"], "ipc/1/body");
    assert_eq!(err["differences"][0]["step"], 2);
}
#[test]
fn native_library_identity_is_gated_and_abi_values_are_compared() {
    let temp = fixture("library");
    let p = temp.path();
    let compile = || {
        let output = Command::new("rustc")
            .args([
                "--edition=2021",
                "--crate-type=cdylib",
                "pricing.rs",
                "-o",
                "pricing.native",
            ])
            .current_dir(p)
            .output()
            .unwrap();
        assert!(output.status.success(), "{output:?}");
    };
    compile();
    run(p, &["record", "--id", "pricing"], 0);
    run(
        p,
        &["replay", "--baseline", "pricing", "--id", "correct"],
        0,
    );
    run(p, &["gate"], 0);
    let case = read(p, "correct");
    assert_eq!(
        case["evidence"]["observations"]["pricing.quote"][0]["library_sha256"]
            .as_str()
            .unwrap()
            .len(),
        64
    );
    let file = p.join("pricing.native");
    let original = fs::read(&file).unwrap();
    fs::write(&file, b"not the recorded library").unwrap();
    run(p, &["gate"], 3);
    fs::write(file, original).unwrap();
    run(p, &["gate"], 0);
    let source = p.join("pricing.rs");
    let broken = fs::read_to_string(&source)
        .unwrap()
        .replace("checked_mul", "checked_add");
    fs::write(source, broken).unwrap();
    compile();
    run(p, &["gate"], 3);
    let err = run(p, &["replay", "--baseline", "pricing"], 1);
    assert_eq!(err["differences"][0]["field"], "stdout");
    assert_eq!(err["differences"][0]["expected"], json!("\"2985\""));
}
#[test]
fn invalid_contracts_fail_before_launch() {
    let d = fixture("service");
    let file = d.path().join("scenarios/restart.toml");
    let text = fs::read_to_string(&file).unwrap();
    for bad in [
        text.replace("/theme", "https://invalid.example/"),
        text.replace("timeout_ms = 100", "timeout_ms = 0"),
        text.replace(", \"credentials\"", ""),
        text.replace("ping", "ping\\nstop"),
        text.replace("denied\"", "invalid\""),
    ] {
        fs::write(&file, bad).unwrap();
        run(d.path(), &["scenario", "check"], 2);
    }
}
#[test]
fn no_ready_signal_times_out_and_resets() {
    let d = fixture("helper");
    let root = d.path();
    fs::write(root.join("helper.py"), "import time; time.sleep(30)").unwrap();
    let file = root.join("linux-anything.toml");
    fs::write(
        &file,
        fs::read_to_string(&file)
            .unwrap()
            .replace("[profiles.plist]", "[profiles.plist]\ntimeout_ms=250"),
    )
    .unwrap();
    let err = run(
        root,
        &["record", "--id", "no-ready", "--profile", "plist"],
        2,
    );
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("readiness timed out"),
        "{err}"
    );
    assert!(!root.join(".linux-anything/run-no-ready.json").exists());
}

#[test]
fn unexpected_ipc_output_is_rejected() {
    let d = fixture("helper");
    let file = d.path().join("helper.py");
    let code = fs::read_to_string(&file).unwrap();
    fs::write(&file, format!("{code}\nprint('unexpected')\n")).unwrap();
    let err = run(
        d.path(),
        &["record", "--id", "noise", "--profile", "plist"],
        2,
    );
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("unexpected output"),
        "{err}"
    );
}
#[test]
fn partial_response_is_not_a_disconnect() {
    let d = fixture("service");
    let file = d.path().join("service.py");
    let code = fs::read_to_string(&file).unwrap().replace(
        "self.close_connection = True",
        r#"self.wfile.write(b"HTTP/1.1 200 OK\r\nContent-Length: 10\r\n\r\nshort")"#,
    );
    fs::write(&file, code).unwrap();
    let err = run(
        d.path(),
        &["record", "--id", "partial", "--profile", "plist"],
        2,
    );
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("truncated HTTP body"),
        "{err}"
    );
}

#[test]
fn mcp_measurement_is_a_boolean_and_runs_the_real_helper() {
    use std::{io::Write, process::Stdio};
    let d = fixture("helper");
    let mut proc = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(d.path())
        .args(["mcp", "--allow-execution"])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut input = proc.stdin.take().unwrap();
    for request in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"record","arguments":{"profile":"plist","id":"invalid","measure":"true"}}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"record","arguments":{"profile":"plist","id":"original","measure":true}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"replay","arguments":{"baseline":"original","measure":false}}}),
    ] {
        writeln!(input, "{request}").unwrap();
    }
    drop(input);
    let out = proc.wait_with_output().unwrap();
    assert!(out.status.success());
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|s| serde_json::from_str(s).unwrap())
        .collect();
    let definition = rows[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "record")
        .unwrap();
    assert_eq!(
        definition["inputSchema"]["properties"]["measure"]["type"],
        "boolean"
    );
    assert_eq!(rows[2]["error"]["code"], -32602);
    assert_eq!(rows[3]["result"]["structuredContent"]["repetitions"], 4);
    assert_eq!(rows[4]["result"]["structuredContent"]["status"], "matched");
    assert!(rows[4]["result"]["structuredContent"]["resources"][0]["candidate"].is_null());
}

#[test]
fn fuzz_changes_actual_service_payloads() {
    for (name, kind) in [("service", "http"), ("helper", "ipc")] {
        let d = fixture(name);
        let result = run(
            d.path(),
            &[
                "fuzz",
                "--profile",
                "plist",
                "--build",
                "linux",
                "--seed",
                "5",
                "--count",
                "1",
            ],
            0,
        );
        assert_eq!(result["runs"][0]["input"], kind);
    }
}

#[test]
fn response_instead_of_expected_timeout_fails_replay() {
    let d = fixture("service");
    let root = d.path();
    run(root, &["record", "--profile", "plist", "--id", "slow"], 0);
    let file = root.join("service.py");
    let code = fs::read_to_string(&file)
        .unwrap()
        .replace("time.sleep(1)", "self.reply(200)");
    fs::write(file, code).unwrap();
    let err = run(root, &["replay", "--baseline", "slow"], 1);
    assert_eq!(err["differences"][0]["field"], "http/4/outcome");
}
