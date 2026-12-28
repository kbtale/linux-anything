use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};
use tempfile::TempDir;
const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");
fn cli(root: &Path, args: &[&str], code: i32) -> Value {
    let result = Command::new(EXE)
        .args(args)
        .arg("--json")
        .current_dir(root)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{args:?} {result:?}");
    if result.stdout.is_empty() {
        return Value::Null;
    }
    serde_json::from_slice(&result.stdout).unwrap()
}
fn project() -> TempDir {
    let temp = tempfile::tempdir().unwrap();
    let root = temp.path();
    fs::create_dir(root.join("scenarios")).unwrap();
    for file in [
        "linux-anything.toml",
        "settings.py",
        "scenarios/dark.toml",
        "scenarios/light.toml",
    ] {
        fs::copy(Path::new("examples/behavior").join(file), root.join(file)).unwrap();
    }
    temp
}
fn state(v: &Value, name: &str) -> String {
    v["tasks"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["id"] == name)
        .unwrap()["state"]
        .as_str()
        .unwrap()
        .into()
}
#[test]
fn fresh_session_decision_gate_and_selective_invalidation() {
    let dir = project();
    let p = dir.path();
    fs::write(
        p.join("migration.toml"),
        r#"
[tasks.settings]
rules=["win.registry","mac.defaults"]
files=["adapter.txt"]
decisions=["settings.location"]
[tasks.display]
depends=["settings"]
[tasks.extra]
files=["other.txt"]
"#,
    )
    .unwrap();
    for f in ["adapter.txt", "other.txt"] {
        fs::write(p.join(f), "old").unwrap()
    }
    let plan = cli(p, &["plan"], 0);
    assert_eq!(state(&plan, "settings"), "needs_review");
    assert_eq!(state(&plan, "display"), "blocked");
    cli(
        p,
        &[
            "decide",
            "settings.location",
            "--task",
            "settings",
            "--reason",
            "Preserve persistence",
            "--outcome",
            "Use XDG",
            "--case",
            "settings.dark",
        ],
        0,
    );
    let claimed = cli(p, &["next", "--claim"], 0);
    assert_eq!(claimed["task"]["id"], "settings");
    assert_eq!(claimed["task"]["state"], "in_progress");
    cli(
        p,
        &["handoff", "--task", "settings", "--note", "Verify restart"],
        0,
    );
    let fresh = cli(p, &["next"], 0);
    assert_eq!(fresh["task"]["note"], "Verify restart");
    assert_eq!(
        fresh["decisions"]["settings.location"]["outcome"],
        "Use XDG"
    );
    assert!(
        fs::read_to_string(p.join(".linux-anything/HANDOFF.md"))
            .unwrap()
            .contains("Verify restart")
    );
    cli(p, &["record", "--profile", "plist", "--id", "original"], 0);
    cli(
        p,
        &[
            "replay",
            "--case",
            "settings",
            "--baseline",
            "original",
            "--id",
            "check",
        ],
        0,
    );
    cli(p, &["gate", "--scope", "settings"], 0);
    fs::write(p.join("other.txt"), "different").unwrap();
    let current = cli(p, &["plan"], 0);
    assert_eq!(state(&current, "settings"), "verified");
    assert_eq!(state(&current, "display"), "ready");
    fs::write(p.join("adapter.txt"), "edited").unwrap();
    cli(p, &["gate", "--scope", "settings"], 3);
    fs::write(p.join("adapter.txt"), "old").unwrap();
    let file = p.join("scenarios/dark.toml");
    let body = fs::read_to_string(&file)
        .unwrap()
        .replace("expect_exit = 4", "expect_exit = 5");
    fs::write(file, body).unwrap();
    let stale = cli(p, &["status"], 0);
    assert_eq!(state(&stale, "settings"), "ready");
    assert_eq!(state(&stale, "display"), "blocked");
    cli(p, &["gate", "--scope", "settings"], 3);
}
#[test]
fn graph_from_linked_targets_and_cycle_group() {
    let temp = tempfile::tempdir().unwrap();
    let p = temp.path();
    fs::write(p.join("CMakeLists.txt"),"add_executable(tool main.cpp)\nadd_library(io file.cpp)\ntarget_link_libraries(tool PRIVATE io)").unwrap();
    fs::write(p.join("main.cpp"), "void run(){CreateProcessW();}").unwrap();
    fs::write(p.join("file.cpp"), "void read(){CreateFileW();}").unwrap();
    let a = cli(p, &["plan"], 0);
    assert_eq!(state(&a, "processes"), "blocked");
    assert_eq!(a["next"], "filesystem");
    fs::write(
        p.join("migration.toml"),
        "[tasks.filesystem]\ndepends=['processes']",
    )
    .unwrap();
    let b = cli(p, &["next"], 0);
    assert_eq!(b["task"]["group"], json!(["filesystem", "processes"]));
    assert_eq!(b["task"]["locations"][0], "file.cpp:1 CreateFileW in read");
}
#[test]
fn bridge_compiles_and_verifies_without_overwriting() {
    let temp = project();
    let p = temp.path();
    cli(p, &["bridge", "settings", "--preview"], 0);
    assert!(!p.join("linux").exists());
    let args = ["bridge", "settings", "--apply"];
    cli(p, &args, 0);
    assert_eq!(cli(p, &args, 0)["new_files"], json!([]));
    let dir = p.join("linux/settings");
    for op in ["test", "build"] {
        let result = Command::new(env!("CARGO"))
            .args([op, "--offline"])
            .current_dir(&dir)
            .env("CARGO_TARGET_DIR", dir.join("target"))
            .output()
            .unwrap();
        assert!(result.status.success(), "{result:?}")
    }
    let file = p.join("linux-anything.toml");
    let mut f = fs::OpenOptions::new().append(true).open(file).unwrap();
    writeln!(f,"\n[profiles.generated]\ntool='settings'\nprogram='linux/settings/target/debug/la-preferences{}'\npreference='text'",std::env::consts::EXE_SUFFIX).unwrap();
    cli(p, &["record", "--profile", "plist", "--id", "source"], 0);
    let check = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .current_dir(p)
        .args([
            "linux/settings/verify.py",
            "source",
            "--build",
            "generated",
            "--cli",
            EXE,
        ])
        .output()
        .unwrap();
    assert!(check.status.success(), "{check:?}");
    assert_eq!(state(&cli(p, &["status"], 0), "settings"), "verified");
    let main = dir.join("src/main.rs");
    fs::write(&main, "user edit").unwrap();
    assert_eq!(state(&cli(p, &["status"], 0), "settings"), "ready");
    cli(p, &args, 2);
    assert_eq!(fs::read_to_string(main).unwrap(), "user edit");
}
#[test]
fn mcp_default_is_read_only_and_matches_cli() {
    let temp = project();
    let p = temp.path();
    let mut child = Command::new(EXE)
        .arg("mcp")
        .current_dir(p)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","method":"notifications/initialized"}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/list"}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"next"}}),
        json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"bridge","arguments":{"task":"settings","apply":true}}}),
        json!({"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"record"}}),
    ] {
        writeln!(stdin, "{req}").unwrap()
    }
    drop(stdin);
    let output = child.wait_with_output().unwrap();
    let rows: Vec<Value> = String::from_utf8(output.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows.len(), 5);
    assert_eq!(rows[0]["result"]["protocolVersion"], "2025-06-18");
    assert_eq!(rows[2]["result"]["structuredContent"], cli(p, &["next"], 0));
    for r in &rows[3..] {
        assert_eq!(r["error"]["code"], -32602)
    }
    assert!(!p.join(".linux-anything").exists() && !p.join("linux").exists());
}
#[test]
fn repeatable_edge_cases_and_selftest() {
    let dir = project();
    let p = dir.path();
    let args = [
        "fuzz",
        "--profile",
        "plist",
        "--build",
        "broken",
        "--count",
        "2",
        "--seed",
        "25",
    ];
    let a = cli(p, &args, 1);
    assert_eq!(a["failed"], 2);
    assert_eq!(a, cli(p, &args, 1));
    let mut good = args;
    good[4] = "linux";
    let g = cli(p, &good, 0);
    assert_eq!(g["failed"], 0);
    let out = cli(p, &["selftest"], 0);
    assert_eq!(out["count"], 8);
    assert!(!p.join(".linux-anything").exists());
}

#[test]
fn completed_handoff_and_missing_last_case() {
    let d = project();
    let p = d.path();
    cli(p, &["plan"], 0);
    cli(p, &["record", "--profile", "plist", "--id", "base"], 0);
    cli(p, &["replay", "--baseline", "base"], 0);
    cli(p, &["gate"], 0);
    let handoff = cli(p, &["handoff"], 0);
    assert_eq!(handoff["verified"], 1);
    assert!(
        handoff["handoff"]
            .as_str()
            .unwrap()
            .contains("current evidence")
    );
    fs::remove_file(p.join("scenarios/dark.toml")).unwrap();
    fs::remove_file(p.join("scenarios/light.toml")).unwrap();
    let next = cli(p, &["next"], 0);
    assert_eq!(next["task"]["id"], "settings");
    assert_eq!(next["task"]["state"], "ready");
    assert!(next["task"]["stale"].is_string());
    cli(p, &["gate"], 3);
}

#[test]
fn configured_decisions_apply_even_without_plan() {
    let d = project();
    let p = d.path();
    fs::write(
        p.join("migration.toml"),
        "[tasks.settings]\ndecisions=['storage']",
    )
    .unwrap();
    cli(p, &["record", "--profile", "plist", "--id", "base"], 0);
    cli(p, &["replay", "--baseline", "base"], 0);
    let err = cli(p, &["gate"], 3);
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("decision required"),
        "{err}"
    );
    assert!(!p.join(".linux-anything/migration.json").exists());
    fs::remove_file(p.join("migration.toml")).unwrap();
    cli(p, &["gate"], 3);
}

#[test]
fn dependency_cycle_requires_joint_proof() {
    let d = project();
    let p = d.path();
    fs::write(
        p.join("migration.toml"),
        "[tasks.settings]\ndepends=['other']\n[tasks.other]\ndepends=['settings']",
    )
    .unwrap();
    let light = p.join("scenarios/light.toml");
    fs::write(
        &light,
        fs::read_to_string(&light)
            .unwrap()
            .replace("capability = \"settings\"", "capability = \"other\""),
    )
    .unwrap();
    let plan = cli(p, &["plan"], 0);
    assert_eq!(plan["tasks"][0]["scenarios"].as_array().unwrap().len(), 1);
    cli(p, &["record", "--profile", "plist", "--id", "base"], 0);
    cli(p, &["replay", "--baseline", "base", "--case", "other"], 0);
    cli(p, &["gate", "--scope", "other"], 3);
    assert_eq!(cli(p, &["status"], 0)["verified"], 0);
    cli(p, &["replay", "--baseline", "base"], 0);
    cli(p, &["gate"], 0);
    assert_eq!(cli(p, &["status"], 0)["verified"], 2);
}
