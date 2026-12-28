use serde_json::{Value, json};
use std::{fs, path::Path, process::Command};

fn fixture() -> tempfile::TempDir {
    let tmp = tempfile::tempdir().unwrap();
    for entry in walkdir::WalkDir::new("examples/discovery") {
        let entry = entry.unwrap();
        let dest = tmp
            .path()
            .join(entry.path().strip_prefix("examples/discovery").unwrap());
        if entry.file_type().is_dir() {
            fs::create_dir_all(&dest).unwrap();
        } else {
            fs::copy(entry.path(), dest).unwrap();
        }
    }
    tmp
}

fn cli(dir: &Path, args: &[&str], code: i32) -> Value {
    let r = Command::new(
        std::env::var_os("LA_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into()),
    )
    .current_dir(dir)
    .args(args)
    .arg("--json")
    .output()
    .unwrap();
    let output = String::from_utf8(r.stdout).unwrap();
    assert_eq!(
        r.status.code(),
        Some(code),
        "{args:?} {output} {}",
        String::from_utf8_lossy(&r.stderr)
    );
    assert!(!output.contains("sensitive-child-argument"));
    serde_json::from_str(&output).unwrap()
}

#[test]
fn dependencies_are_discovered_then_explicitly_adopted() {
    let tmp = fixture();
    let dir = tmp.path();
    let scenario = dir.join("scenarios/open.toml");
    let prior = fs::read_to_string(&scenario).unwrap();
    let found = cli(dir, &["discover", "--id", "scan"], 0);
    let row = &found["rows"][0];
    let effects = json!([
        "plugin:project/extension.py",
        "read:project/settings.ini",
        "spawn:python"
    ]);
    assert_eq!(row["proposed"], effects);
    assert_eq!(row["trials"].as_array().unwrap().len(), 2);
    for trial in row["trials"].as_array().unwrap() {
        let events = trial["events"].as_array().unwrap();
        assert!(
            events
                .iter()
                .any(|e| e["child"].is_number() && e["pid"] == trial["root_pid"])
        );
        assert!(
            events
                .iter()
                .any(|e| e["category"] == "not-found" && e["native_error"].is_string())
        );
        assert!(events.iter().all(|e| {
            e["source"]
                .as_str()
                .unwrap()
                .starts_with("project/reader.py:")
        }));
    }
    assert_eq!(fs::read_to_string(&scenario).unwrap(), prior);
    assert!(!dir.join(".linux-anything/last").exists());
    let report = found["report"].as_str().unwrap();
    let change = cli(
        dir,
        &[
            "discover",
            "--id",
            "after",
            "--profile",
            "no-setting",
            "--against",
            report,
        ],
        1,
    );
    assert_eq!(change["changes"][0]["effect"], effects[1]);
    assert_eq!(change["changes"][0]["status"], "missing");
    fs::write(&scenario, format!("{prior}\neffects = {effects}\n")).unwrap();
    cli(dir, &["record", "--id", "source"], 0);
    cli(dir, &["replay", "--baseline", "source", "--id", "ok"], 0);
    cli(dir, &["gate", "--run", "ok"], 0);
    for (i, fault) in ["no-plugin", "no-setting", "no-child"].iter().enumerate() {
        let failure = cli(
            dir,
            &[
                "replay",
                "--baseline",
                "source",
                "--build",
                fault,
                "--id",
                fault,
            ],
            1,
        );
        let diff = failure["differences"].as_array().unwrap();
        assert_eq!(diff.len(), 1);
        assert_eq!(
            diff[0]["field"],
            format!("effect/{}", effects[i].as_str().unwrap())
        );
        assert!(diff[0]["expected"].as_str().unwrap().contains("reader.py:"));
        cli(dir, &["gate", "--run", fault], 1);
    }
    cli(
        dir,
        &["record", "--profile", "no-plugin", "--id", "unusable"],
        2,
    );
    assert!(!dir.join(".linux-anything/run-unusable.json").exists());
}

#[test]
fn lost_and_unavailable_observers_never_write_evidence() {
    let tmp = fixture();
    let dir = tmp.path();
    cli(
        dir,
        &["discover", "--profile", "interrupted", "--id", "partial"],
        2,
    );
    assert!(!dir.join(".linux-anything/discovery/partial.json").exists());
    let file = dir.join("linux-anything.toml");
    fs::write(
        &file,
        fs::read_to_string(&file)
            .unwrap()
            .replace("backend = \"python\"", "backend = \"absent\""),
    )
    .unwrap();
    cli(dir, &["discover", "--id", "unknown"], 2);
    cli(dir, &["discover", "--id", "unknown", "--trials", "1"], 2);
}

#[test]
fn native_loopback_and_dynamic_library_events() {
    let tmp = fixture();
    let dir = tmp.path();
    fs::write(
        dir.join("reader.py"),
        r#"import ctypes
import socket
import os
if os.name == "nt":
    import winreg
    with winreg.OpenKey(winreg.HKEY_CURRENT_USER, "Software"):
        pass
    ctypes.CDLL("version.dll")
elif os.uname().sysname == "Darwin":
    ctypes.CDLL("/usr/lib/libSystem.B.dylib")
else:
    ctypes.CDLL("libm.so.6")
with socket.socket() as listener:
    listener.bind(("127.0.0.1",0))
    listener.listen()
    with socket.socket() as client:
        client.connect(listener.getsockname())
        with listener.accept()[0] as peer:
            client.sendall(b"no-payload-in-trace")
            assert peer.recv(64)==b"no-payload-in-trace"
"#,
    )
    .unwrap();
    let report = cli(dir, &["discover", "--id", "live"], 1);
    let row = &report["rows"][0];
    assert!(
        row["stable"]
            .as_array()
            .unwrap()
            .iter()
            .any(|key| key.as_str().unwrap().starts_with("library:"))
    );
    assert!(row["variable"].as_array().unwrap().iter().any(|key| {
        key.as_str()
            .unwrap()
            .starts_with("socket.connect:loopback/")
    }));
    if cfg!(windows) {
        assert!(
            row["stable"]
                .as_array()
                .unwrap()
                .contains(&json!("winreg.OpenKey.attempt:Software"))
        );
    }
    assert!(!report.to_string().contains("no-payload-in-trace"));
}

#[test]
fn repeated_controlled_runs_redact_sensitive_names() {
    let tmp = fixture();
    let dir = tmp.path();
    fs::write(dir.join("reader.py"),"import random, os\nfrom pathlib import Path\nPath('private-token.key').write_text('test-value')\nprint(random.random(),os.environ['SOURCE_DATE_EPOCH'])\n").unwrap();
    let report = cli(dir, &["discover", "--id", "repeat", "--trials", "3"], 0);
    let row = &report["rows"][0];
    assert_eq!(row["outcomes"][0], row["outcomes"][2]);
    assert_eq!(row["trials"][0]["events"][0]["effect"], "redacted");
    let text = fs::read_to_string(dir.join(report["report"].as_str().unwrap())).unwrap();
    assert!(!text.contains("private-token") && !text.contains("test-value"));
    cli(dir, &["discover", "--id", "repeat"], 2);
}
