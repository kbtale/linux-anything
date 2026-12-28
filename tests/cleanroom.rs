use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    process::{Command, Stdio},
};

fn cli() -> &'static str {
    env!("CARGO_BIN_EXE_linux-anything")
}

#[test]
fn cleanroom_enforces_roles_contamination_and_hash_chain() {
    let dir = tempfile::tempdir().unwrap();
    let fw = dir.path().join("fw");
    let orig = dir.path().join("orig.exe");
    fs::write(&orig, b"MZfake-original-binary-payload-PROPRIETARY_TAG_7711").unwrap();

    let bad_roles = Command::new(cli())
        .args([
            "cleanroom", "init",
            "--dir", fw.to_str().unwrap(),
            "--name", "demo",
            "--original", orig.to_str().unwrap(),
            "--observer", "alice",
            "--implementer", "alice",
            "--evaluator", "carol",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(bad_roles.status.code(), Some(2));

    let init = Command::new(cli())
        .args([
            "cleanroom", "init",
            "--dir", fw.to_str().unwrap(),
            "--name", "demo",
            "--original", orig.to_str().unwrap(),
            "--observer", "obs-1",
            "--implementer", "imp-1",
            "--evaluator", "eval-1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(init.status.code(), Some(0));

    let clean_spec = dir.path().join("clean.spec.json");
    fs::write(&clean_spec, r#"{"app":"demo","cmd":"ping","stdout":"pong"}"#).unwrap();

    let wrong_actor = Command::new(cli())
        .args([
            "cleanroom", "observe",
            "--dir", fw.to_str().unwrap(),
            "--actor", "imp-1",
            "--spec", clean_spec.to_str().unwrap(),
            "--revision", "r1",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(wrong_actor.status.code(), Some(2));

    let leaky_spec = dir.path().join("leaky.spec.json");
    fs::write(&leaky_spec, r#"{"note":"found proprietary_tag_7711 in binary"}"#).unwrap();
    let obs_bad = Command::new(cli())
        .args([
            "cleanroom", "observe",
            "--dir", fw.to_str().unwrap(),
            "--actor", "obs-1",
            "--spec", leaky_spec.to_str().unwrap(),
            "--marker", "PROPRIETARY_TAG_7711",
            "--revision", "r-bad",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(obs_bad.status.code(), Some(0));

    let rev_bad = Command::new(cli())
        .args([
            "cleanroom", "review",
            "--dir", fw.to_str().unwrap(),
            "--reviewer", "rev-1",
            "--revision", "r-bad",
            "--approve",
            "--note", "attempt",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(rev_bad.status.code(), Some(1));
    let rev_json: Value = serde_json::from_slice(&rev_bad.stdout).unwrap();
    assert_eq!(rev_json["status"], "rejected");
    assert!(!fw.join("clean/spec/behavior.spec.json").exists());

    let self_rev = Command::new(cli())
        .args([
            "cleanroom", "review",
            "--dir", fw.to_str().unwrap(),
            "--reviewer", "obs-1",
            "--revision", "r-bad",
            "--approve",
            "--note", "self",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(self_rev.status.code(), Some(2));

    let disasm_spec = dir.path().join("disasm.spec.json");
    fs::write(&disasm_spec, r#"{"dump":"Disassembly of section .text:"}"#).unwrap();
    assert!(
        Command::new(cli())
            .args([
                "cleanroom", "observe",
                "--dir", fw.to_str().unwrap(),
                "--actor", "obs-1",
                "--spec", disasm_spec.to_str().unwrap(),
                "--revision", "r-disasm",
                "--json",
            ])
            .status()
            .unwrap()
            .success()
    );
    let rev_disasm = Command::new(cli())
        .args([
            "cleanroom", "review",
            "--dir", fw.to_str().unwrap(),
            "--reviewer", "rev-1",
            "--revision", "r-disasm",
            "--approve",
            "--note", "disasm",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(rev_disasm.status.code(), Some(1));

    assert!(
        Command::new(cli())
            .args([
                "cleanroom", "observe",
                "--dir", fw.to_str().unwrap(),
                "--actor", "obs-1",
                "--spec", clean_spec.to_str().unwrap(),
                "--revision", "r-ok",
                "--json",
            ])
            .status()
            .unwrap()
            .success()
    );
    let rev_ok = Command::new(cli())
        .args([
            "cleanroom", "review",
            "--dir", fw.to_str().unwrap(),
            "--reviewer", "rev-1",
            "--revision", "r-ok",
            "--approve",
            "--note", "clean behavioral transfer",
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(rev_ok.status.code(), Some(0));
    assert!(fw.join("clean/spec/transfer.json").is_file());

    let audit_ok = Command::new(cli())
        .args([
            "cleanroom", "audit",
            "--dir", fw.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(audit_ok.status.code(), Some(0));

    let mut mcp = Command::new(cli())
        .arg("mcp")
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = mcp.stdin.take().unwrap();
    let mut stdout = BufReader::new(mcp.stdout.take().unwrap());
    let mut send = |req: Value| -> Value {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        serde_json::from_str(&line).unwrap()
    };
    send(json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-11-25"}}));
    let call = send(json!({
        "jsonrpc":"2.0","id":2,"method":"tools/call",
        "params":{"name":"cleanroom-audit","arguments":{"dir":fw.to_string_lossy()}}
    }));
    assert_eq!(call["result"]["isError"], false);
    drop(stdin);
    assert!(mcp.wait().unwrap().success());

    fs::copy(&orig, fw.join("clean/leaked.exe")).unwrap();
    let audit_leak = Command::new(cli())
        .args([
            "cleanroom", "audit",
            "--dir", fw.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(audit_leak.status.code(), Some(1));
    fs::remove_file(fw.join("clean/leaked.exe")).unwrap();

    let log_path = fw.join("access.jsonl");
    let log = fs::read_to_string(&log_path).unwrap();
    fs::write(&log_path, log.replace("initialized clean-room", "tampered clean-room")).unwrap();
    let audit_tamper = Command::new(cli())
        .args([
            "cleanroom", "audit",
            "--dir", fw.to_str().unwrap(),
            "--json",
        ])
        .output()
        .unwrap();
    assert_eq!(audit_tamper.status.code(), Some(1));
    let tamper_json: Value = serde_json::from_slice(&audit_tamper.stdout).unwrap();
    assert_eq!(tamper_json["log_chain_ok"], false);
}
