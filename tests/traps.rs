use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn cli(root: &Path, args: &[&str], expected: i32) -> Value {
    let output = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(root)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(
        output.status.code(),
        Some(expected),
        "{args:?} {} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

#[test]
fn source_signals_do_not_match_strings_or_disabled_calls() {
    let dir = tempfile::tempdir().unwrap();
    fs::write(dir.path().join("open.cpp"),"void save(){CreateFileW();}\nconst char *name=\"ReplaceFileW()\";\n#if 0\nvoid other(){GetLastError();}\n#endif\n").unwrap();
    let report = cli(dir.path(), &["analyze", "."], 0);
    let hits = report["trap_signals"].as_array().unwrap();
    assert_eq!(hits.len(), 2);
    assert!(
        hits.iter()
            .all(|h| h["api"] == "CreateFileW" && h["site"]["line"] == 1)
    );
    assert_eq!(
        cli(dir.path(), &["traps"], 0)["traps"]
            .as_array()
            .unwrap()
            .len(),
        38
    );
    cli(dir.path(), &["traps", "--only", "31"], 2);
}

#[test]
#[cfg(any(windows, target_os = "linux"))]
fn local_evidence_is_not_a_cross_platform_verdict() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    let report = cli(p, &["traps", "--only", "10", "--run", "sharing"], 0);
    assert_eq!(report["passed"], 1);
    let path = report["report"].as_str().unwrap();
    let summary = cli(p, &["traps", "--only", "10", "--verify", path], 3);
    assert_eq!(summary["blocked"], 1);
    cli(p, &["traps", "--only", "10", "--run", "sharing"], 2);
    let contents = fs::read_to_string(p.join(path)).unwrap();
    fs::write(
        p.join("modified.json"),
        contents.replace("sharing", "replacement"),
    )
    .unwrap();
    cli(p, &["traps", "--verify", "modified.json"], 2);
}
