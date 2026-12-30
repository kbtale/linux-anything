use serde_json::Value;
use std::{fs, path::Path, process::Command};
fn run(dir: &Path, args: &[&str], code: i32) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .args(args)
        .arg("--json")
        .current_dir(dir)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{args:?} {result:?}");
    serde_json::from_slice(&result.stdout).unwrap_or_else(|_| panic!("{result:?}"))
}
fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path();
    fs::create_dir(path.join("scenarios")).unwrap();
    for f in [
        "linux-anything.toml",
        "settings.py",
        "scenarios/dark.toml",
        "scenarios/light.toml",
    ] {
        fs::copy(Path::new("examples/behavior").join(f), path.join(f)).unwrap();
    }
    dir
}
#[test]
fn restart_and_false_success() {
    let a = project();
    let b = project();
    let baseline = run(
        a.path(),
        &["record", "--profile", "original", "--id", "source"],
        0,
    );
    assert_eq!(baseline["cases"], 2);
    let out = b.path().join("test.labundle");
    run(
        a.path(),
        &["export", "source", "--out", out.to_str().unwrap()],
        0,
    );
    run(b.path(), &["import", "test.labundle"], 0);
    run(
        b.path(),
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "linux",
            "--id",
            "good",
        ],
        0,
    );
    run(b.path(), &["gate"], 0);
    run(
        b.path(),
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "broken",
            "--id",
            "bad",
        ],
        1,
    );
    let diff = run(b.path(), &["diff", "--last"], 1);
    assert!(
        diff["differences"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["field"] == "preference"),
        "{diff}"
    );
    run(b.path(), &["gate"], 1);
    run(b.path(), &["gate", "--run", "good"], 0);
}

fn fixture(config: &str, scenario: &str) -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    fs::create_dir(root.join("scenarios")).unwrap();
    fs::write(root.join("scenarios/example.toml"), scenario).unwrap();
    fs::write(root.join("linux-anything.toml"), config).unwrap();
    dir
}
const SIMPLE: &str = r#"
id="case"
capability="io"
observers=["process","filesystem"]
[[steps]]
run=["tool"]
"#;
const CONFIG: &str = r#"
[profiles.original]
tool="tool"
program="python"
script="tool.py"
[profiles.linux]
tool="tool"
program="python"
script="tool.py"
"#;
fn simple(body: &str) -> tempfile::TempDir {
    let d = fixture(CONFIG, SIMPLE);
    fs::write(d.path().join("tool.py"), body).unwrap();
    d
}
#[test]
fn native_plist_bytes_replay_against_xdg_text() {
    let d = project();
    let p = d.path();
    run(p, &["scenario", "check", "settings"], 0);
    run(
        p,
        &[
            "record",
            "--profile",
            "plist",
            "--case",
            "settings.dark",
            "--id",
            "source",
        ],
        0,
    );
    run(p, &["replay", "--baseline", "source", "--id", "result"], 0);
    run(p, &["gate"], 3);
    run(p, &["gate", "--scope", "settings.dark"], 0);
    let raw: Value =
        serde_json::from_slice(&fs::read(p.join(".linux-anything/run-source.json")).unwrap())
            .unwrap();
    let pref = &raw["evidence"]["observations"]["settings.dark"][1]["preference"];
    assert_eq!(pref["backend"], "plist");
    assert_eq!(pref["value"], "dark");
    assert!(pref["raw"].as_str().unwrap().starts_with("YnBsaXN0"));
}
#[test]
fn cli_binary_streams_and_all_file_deltas() {
    let d = fixture(
        CONFIG,
        r#"
id="case"
capability="io"
observers=["process","filesystem"]
files={"keep.txt"="seed","gone.txt"="bye"}
[[steps]]
run=["tool","two words","λ"]
stdin="input"
expect_exit=7
"#,
    );
    let p = d.path();
    fs::write(
        p.join("tool.py"),
        r#"
import sys
from pathlib import Path
assert sys.argv[1:] == ['two words','λ']
assert Path("keep.txt").read_text() == "seed"
Path("keep.txt").write_text("modified")
Path("gone.txt").unlink()
Path("new").mkdir()
Path("new/raw").write_bytes(b'\0\xff')
sys.stdout.buffer.write(b'\xff'+sys.stdin.buffer.read())
sys.stderr.buffer.write(b'\x00')
sys.exit(7)
"#,
    )
    .unwrap();
    run(p, &["record", "--id", "orig"], 0);
    run(p, &["replay", "--baseline", "orig", "--id", "ok"], 0);
    fs::write(p.join("tool.py"), "print('changed')").unwrap();
    let result = run(p, &["replay", "--baseline", "orig"], 1);
    let fields: Vec<_> = result["differences"]
        .as_array()
        .unwrap()
        .iter()
        .map(|d| d["field"].as_str().unwrap())
        .collect();
    assert_eq!(
        fields,
        [
            "exit",
            "stdout",
            "stderr",
            "filesystem/gone.txt",
            "filesystem/keep.txt",
            "filesystem/new",
            "filesystem/new/raw"
        ]
    );
    run(p, &["diff", "--run", "ok"], 0);
    run(p, &["gate", "--run", "ok"], 3);
}
#[test]
fn transfer_is_offline_and_rejects_corruption_and_duplicates() {
    let d = simple("print('hello')");
    let p = d.path();
    run(p, &["record", "--id", "base"], 0);
    run(p, &["record", "--id", "base"], 2);
    let preview = run(p, &["export", "base"], 0);
    assert_eq!(preview["status"], "preview");
    let b = tempfile::tempdir().unwrap();
    let file = b.path().join("safe.labundle");
    run(p, &["export", "base", "--out", file.to_str().unwrap()], 0);
    run(p, &["export", "base", "--out", file.to_str().unwrap()], 2);
    let mut bytes = fs::read(&file).unwrap();
    let i = bytes.windows(4).position(|w| w == b"base").unwrap();
    bytes[i] = b'X';
    fs::write(b.path().join("bad.labundle"), bytes).unwrap();
    run(b.path(), &["import", "bad.labundle"], 2);
    assert!(!b.path().join(".linux-anything").exists());
    run(b.path(), &["import", "safe.labundle"], 0);
    run(b.path(), &["import", "safe.labundle"], 2);
    run(b.path(), &["replay", "--baseline", "base"], 3);
}
#[test]
fn changed_case_cannot_launch_an_imported_command_or_reuse_last_pass() {
    let d = simple("print(123)");
    let p = d.path();
    run(p, &["record", "--id", "base"], 0);
    run(p, &["replay", "--baseline", "base", "--id", "ok"], 0);
    let missing = p.join("scenarios/example.toml");
    fs::remove_file(&missing).unwrap();
    run(p, &["gate"], 3);
    fs::write(missing, SIMPLE.replace("tool", "other")).unwrap();
    run(p, &["replay", "--baseline", "base"], 3);
    run(p, &["gate"], 3);
    run(p, &["diff", "--run", "ok"], 0);
}
#[test]
fn timeout_overflow_and_unstable_capture_never_commit() {
    for (program, reason) in [
        ("import time; time.sleep(20)", "timed out"),
        ("print('x' * 1100000)", "exceeds"),
        ("import os; print(os.urandom(64).hex())", "unstable"),
    ] {
        let d = simple(program);
        let p = d.path();
        if reason == "timed out" {
            fs::write(
                p.join("linux-anything.toml"),
                CONFIG.replacen("tool=\"tool\"", "tool=\"tool\"\ntimeout_ms=100", 1),
            )
            .unwrap();
        }
        let result = run(p, &["record", "--id", "bad"], 2);
        assert!(
            result["reason"].as_str().unwrap().contains(reason),
            "{result}"
        );
        if reason == "unstable" {
            let message = result["reason"].as_str().unwrap();
            assert!(message.contains("step 1 (stdout"), "{message}");
        }
        assert!(!p.join(".linux-anything/run-bad.json").exists());
    }
}
#[test]
fn scenarios_reject_unsafe_or_unobserved_inputs() {
    for invalid in [
        SIMPLE.replace("filesystem", "network"),
        SIMPLE.replace("[[steps]]", "files={'../escape'='bad'}\n[[steps]]"),
        SIMPLE.replace("[[steps]]", "files={'C:\\outside'='bad'}\n[[steps]]"),
    ] {
        let d = fixture(CONFIG, &invalid);
        run(d.path(), &["scenario", "check"], 2);
    }
    let d = fixture(CONFIG, SIMPLE);
    fs::write(d.path().join("scenarios/two.toml"), SIMPLE).unwrap();
    run(d.path(), &["scenario", "check"], 2);
    run(d.path(), &["record", "--id", "../bad"], 2);
}
#[test]
fn real_python_json_formatter_rejects_different_formatting() {
    let d = fixture(
        r#"
[profiles.original]
tool="json"
program="python"
args=["-m","json.tool"]
[profiles.linux]
tool="json"
program="python"
args=["-m","json.tool","--compact"]
"#,
        r#"
id="json"
capability="format"
observers=["process","filesystem"]
[[steps]]
run=["json"]
stdin='{"answer":42}'
expect_exit=0
"#,
    );
    run(d.path(), &["record", "--id", "formatted"], 0);
    let report = run(d.path(), &["replay", "--baseline", "formatted"], 1);
    assert_eq!(report["differences"][0]["field"], "stdout");
}

#[test]
fn independent_preference_check_catches_a_lying_program() {
    let d = project();
    let root = d.path();
    run(
        root,
        &[
            "record",
            "--profile",
            "plist",
            "--case",
            "settings.dark",
            "--id",
            "recording",
        ],
        0,
    );
    fs::write(
        root.join("settings.py"),
        r#"
import sys, os
from pathlib import Path
path=Path(os.environ["LA_PREFERENCE"])
if sys.argv[1]=="set":
    path.write_text("wrong")
elif path.exists():
    print("dark")
else:
    sys.stderr.write("unset")
    sys.exit(4)
"#,
    )
    .unwrap();
    let report = run(root, &["replay", "--baseline", "recording"], 1);
    let changes = report["differences"].as_array().unwrap();
    assert_eq!(changes.len(), 2);
    assert!(changes.iter().all(|d| d["field"] == "preference"));
}
#[test]
fn validated_contract_and_normalization_are_field_specific() {
    let d = fixture(
        CONFIG,
        &format!("{SIMPLE}expect_stdout='ok'\ncompare='text-with-optional-final-newline'\n"),
    );
    let root = d.path();
    let script = root.join("tool.py");
    fs::write(&script, "print('wrong')").unwrap();
    run(root, &["record", "--id", "source"], 2);
    fs::write(&script, "print('ok')").unwrap();
    run(root, &["record", "--id", "source"], 0);
    fs::write(&script, "print('ok',end='')").unwrap();
    run(root, &["replay", "--baseline", "source"], 0);
    fs::write(
        &script,
        "import sys; print('ok'); print('',file=sys.stderr)",
    )
    .unwrap();
    let v = run(root, &["replay", "--baseline", "source"], 1);
    assert_eq!(v["differences"][0]["field"], "stderr");
}

#[test]
fn file_name_case_is_not_normalized_away() {
    let d = fixture(
        r#"
[profiles.original]
tool="writer"
program="python"
script="write.py"
args=["Report.txt"]
[profiles.linux]
tool="writer"
program="python"
script="write.py"
args=["report.txt"]
"#,
        r#"
id="report.case"
capability="reports"
observers=["process","filesystem"]
[[steps]]
run=["writer"]
expect_exit=0
"#,
    );
    let p = d.path();
    fs::write(
        p.join("write.py"),
        "import sys\nfrom pathlib import Path\nPath(sys.argv[1]).write_bytes(b'contents')",
    )
    .unwrap();
    run(p, &["record", "--id", "base"], 0);
    let bad = run(p, &["replay", "--baseline", "base"], 1);
    assert_eq!(bad["differences"][0]["field"], "filesystem/Report.txt");
    assert_eq!(bad["differences"][1]["field"], "filesystem/report.txt");
    run(p, &["gate"], 1);
    run(
        p,
        &["replay", "--baseline", "base", "--build", "original"],
        0,
    );
    run(p, &["gate"], 0);
}

#[test]
fn pinned_surface_needs_reviewed_implementation_and_replay() {
    let a = project();
    let p = a.path();
    fs::write(
        p.join("Preferences.settings"),
        r#"<Settings><Setting Name="Theme" Type="string"/></Settings>"#,
    )
    .unwrap();
    run(p, &["parity", "--init", "."], 0);
    let contract = p.join("parity.json");
    let mut rows: Value = serde_json::from_slice(&fs::read(&contract).unwrap()).unwrap();
    let key = rows.as_object().unwrap().keys().next().unwrap().clone();
    rows[&key]["cases"] = serde_json::json!(["settings.dark"]);
    fs::write(&contract, rows.to_string()).unwrap();
    assert_eq!(
        run(p, &["coverage", "--surface"], 0)["counts"]["discovered"],
        1
    );
    run(p, &["record", "--profile", "original", "--id", "source"], 0);
    let mapping = p.join("parity-map.json");
    let write =
        |m: Value| fs::write(&mapping, serde_json::json!({(key.clone()):m}).to_string()).unwrap();
    write(serde_json::json!({"path":"gone.py"}));
    assert_eq!(
        run(p, &["coverage", "--surface"], 0)["counts"]["missing"],
        1
    );
    write(serde_json::json!({"blocked":"unavailable device"}));
    assert_eq!(
        run(p, &["coverage", "--surface"], 0)["counts"]["blocked"],
        1
    );
    write(serde_json::json!({"path":"settings.py","strategy":"adapted"}));
    assert_eq!(
        run(p, &["coverage", "--surface"], 0)["counts"]["implemented"],
        1
    );
    let replay = |name: &str, profile: &str, code| {
        run(
            p,
            &[
                "replay",
                "--baseline",
                "source",
                "--id",
                name,
                "--build",
                profile,
            ],
            code,
        )
    };
    let state =
        |name: &str| run(p, &["coverage", "--run", name], 0)["features"][0]["state"].clone();
    replay("unreviewed", "linux", 0);
    assert_eq!(state("unreviewed"), "exercised");
    run(p, &["gate"], 3);
    write(serde_json::json!({"path":"settings.py","strategy":"reimplemented"}));
    replay("bad", "broken", 1);
    assert_eq!(state("bad"), "divergent");
    replay("reviewed", "linux", 0);
    assert_eq!(state("reviewed"), "verified");
    run(p, &["gate"], 0);
    fs::write(&mapping, "{}").unwrap();
    run(p, &["gate"], 3);
    fs::remove_file(&contract).unwrap();
    fs::remove_file(&mapping).unwrap();
    replay("removed", "linux", 3);
}
