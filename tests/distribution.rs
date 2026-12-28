use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn fixture() -> tempfile::TempDir {
    let temp = tempfile::tempdir().unwrap();
    let p = temp.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    for file in [
        "scenarios/check.toml",
        "scenarios/version.toml",
        "reference.py",
        "linecheck.c",
        "linux-anything.toml",
        "distribution.toml",
        "migration.toml",
    ] {
        fs::copy(Path::new("examples/distribution").join(file), p.join(file)).unwrap();
    }
    temp
}

fn cli(root: &Path, args: &[&str], code: i32) -> Value {
    let result = Command::new(
        std::env::var_os("LA_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into()),
    )
    .current_dir(root)
    .args(args)
    .arg("--json")
    .output()
    .unwrap();
    assert_eq!(
        result.status.code(),
        Some(code),
        "{args:?}: {} {}",
        String::from_utf8_lossy(&result.stderr),
        String::from_utf8_lossy(&result.stdout)
    );
    serde_json::from_slice(&result.stdout).unwrap()
}

#[test]
fn pin_behavior_and_revalidate_only_the_changed_task() {
    let temp = fixture();
    let p = temp.path();
    cli(p, &["record", "--id", "first"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "first",
            "--build",
            "portable",
            "--id",
            "good",
        ],
        0,
    );
    cli(p, &["gate", "--run", "good"], 0);
    cli(p, &["drift", "--save", "v1", "--baseline", "first"], 0);
    cli(p, &["record", "--profile", "updated", "--id", "second"], 0);
    let args = ["drift", "--from", "v1", "--baseline", "second"];
    let preview = cli(p, &args, 1);
    assert_eq!(preview["affected_cases"], serde_json::json!(["version"]));
    assert_eq!(preview["preserved"]["count"], "good");
    assert_eq!(preview["behavior"][0]["field"], "stdout");
    assert_eq!(cli(p, &["status"], 0)["verified"], 2);
    let saved = cli(
        p,
        &[
            "drift",
            "--from",
            "v1",
            "--baseline",
            "second",
            "--save",
            "v2",
        ],
        1,
    );
    assert_eq!(saved["invalidated"]["version"], "good");
    assert_eq!(cli(p, &["status"], 0)["verified"], 1);
    cli(p, &["gate", "--run", "good"], 3);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "first",
            "--build",
            "portable",
            "--id",
            "obsolete",
        ],
        0,
    );
    cli(p, &["gate", "--run", "obsolete"], 3);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "second",
            "--build",
            "updated",
            "--case",
            "version",
            "--id",
            "renewed",
        ],
        0,
    );
    cli(p, &["gate", "--run", "renewed", "--scope", "version"], 0);
    let state = cli(p, &["status"], 0);
    assert_eq!(state["verified"], 2);
    for task in state["tasks"].as_array().unwrap() {
        assert_eq!(
            task["evidence"],
            if task["id"] == "count" {
                "good"
            } else {
                "renewed"
            }
        );
    }
    cli(p, &["drift", "--from", "v2", "--baseline", "second"], 0);
    cli(p, &["drift", "--save", "v2"], 2);
}

#[test]
fn input_and_contract_drift_follow_prerequisites() {
    let temp = fixture();
    let p = temp.path();
    fs::write(
        p.join("migration.toml"),
        "[tasks.count]\nfiles=['data.txt']\n[tasks.version]\ndepends=['count']\n",
    )
    .unwrap();
    fs::write(p.join("data.txt"), "v1").unwrap();
    cli(p, &["drift", "--save", "start"], 0);
    fs::write(p.join("data.txt"), "v2").unwrap();
    let changed = cli(p, &["drift", "--from", "start"], 1);
    assert_eq!(changed["changed_files"], serde_json::json!(["data.txt"]));
    assert_eq!(
        changed["affected_cases"],
        serde_json::json!(["check", "version"])
    );
    fs::write(p.join("data.txt"), "v1").unwrap();
    let path = p.join("scenarios/version.toml");
    fs::write(
        &path,
        fs::read_to_string(&path)
            .unwrap()
            .replace("expect_exit = 0", "expect_exit = 1"),
    )
    .unwrap();
    let changed = cli(p, &["drift", "--from", "start"], 1);
    assert_eq!(changed["changed_contracts"], serde_json::json!(["version"]));
    assert_eq!(changed["affected_cases"], serde_json::json!(["version"]));
}

#[test]
fn shrink_a_real_failure_without_changing_the_scenario_or_last_run() {
    let temp = fixture();
    let p = temp.path();
    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "regression",
            "--id",
            "bad",
        ],
        1,
    );
    let result = cli(p, &["minimize", "bad", "--out", "reduced.toml"], 0);
    assert_eq!(result["after"]["steps"], 1);
    assert_eq!(result["after"]["input_bytes"], 1);
    assert_eq!(result["scenario"]["steps"][0]["stdin"], "!");
    assert_eq!(result["field"], "stdout");
    assert_eq!(result["budget_exhausted"], false);
    let reduced: toml::Value =
        toml::from_str(&fs::read_to_string(p.join("reduced.toml")).unwrap()).unwrap();
    assert_eq!(reduced["steps"][0]["stdin"].as_str(), Some("!"));
    assert_eq!(cli(p, &["diff", "--last"], 1)["run"], "bad");
    cli(p, &["minimize", "bad", "--budget", "0"], 2);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "portable",
            "--id",
            "good",
        ],
        0,
    );
    cli(p, &["minimize", "good"], 2);
}

#[test]
fn invalid_images_and_broken_files_never_pass() {
    let temp = fixture();
    let p = temp.path();
    fs::write(p.join("bad.so"), b"\x7fELF\x02\x01\x01").unwrap();
    let v = cli(p, &["deps", "bad.so", "--target", "linux-arm64"], 1);
    assert!(v["issues"][0].as_str().unwrap().contains("truncated ELF"));
    cli(p, &["deps", "bad.so", "--target", "linux-mips"], 2);
    cli(p, &["record", "--id", "source"], 0);
    fs::write(p.join("distribution.toml"),"baseline='source'\n[matrix.missing]\nprofile='absent'\n[matrix.other]\nprofile='portable'\nimage='no-image'\nrunner='does-not-exist'\n").unwrap();
    let matrix = cli(p, &["matrix", "--id", "negative"], 3);
    assert_eq!(matrix["rows"].as_array().unwrap().len(), 2);
    assert!(
        p.join(".linux-anything/matrix/negative/report.json")
            .is_file()
    );
    cli(p, &["matrix", "--id", "negative"], 2);
}

fn monitor_fixture() -> tempfile::TempDir {
    let temp = fixture();
    let root = temp.path();
    fs::create_dir(root.join("release")).unwrap();
    fs::write(root.join("release/version"), "1").unwrap();
    let script = fs::read_to_string(root.join("reference.py")).unwrap();
    fs::write(root.join("release/source.py"),script.replace("revision, action = sys.argv[1:]", "from pathlib import Path\nrevision = Path(__file__).with_name('version').read_text()\naction = sys.argv[-1]")).unwrap();
    let profiles = fs::read_to_string(root.join("linux-anything.toml")).unwrap();
    fs::write(
        root.join("linux-anything.toml"),
        profiles.replacen(
            "script = \"reference.py\"",
            "script = \"release/source.py\"\ntrack = [\"release/version\"]",
            1,
        ),
    )
    .unwrap();
    fs::write(
        root.join("distribution.toml"),
        r#"[upstream]
profile = "original"
[upstream.sources.vendor]
kind = "release"
path = "release"
capabilities = ["version"]
"#,
    )
    .unwrap();
    temp
}

fn initialize_monitor(p: &Path) {
    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "portable",
            "--id",
            "good",
        ],
        0,
    );
    cli(p, &["gate", "--run", "good"], 0);
    cli(p, &["sync", "--init", "base"], 0);
    cli(p, &["sync", "--init", "base"], 2);
    assert_eq!(cli(p, &["sync"], 0)["status"], "unchanged");
}

#[test]
fn monitor_records_once_blocks_stale_reviews_and_keeps_unrelated_proofs() {
    let temp = monitor_fixture();
    let p = temp.path();
    initialize_monitor(p);
    fs::write(p.join("release/version"), "2").unwrap();
    let first = cli(p, &["sync", "--poll-seconds", "1"], 1);
    assert_eq!(first["conflicts"][0]["field"], "stdout");
    assert_eq!(first["preserved"]["count"], "good");
    assert_eq!(first["invalidated"]["version"], "good");
    assert_eq!(cli(p, &["status"], 0)["verified"], 1);
    cli(p, &["gate", "--run", "good"], 3);
    let repeat = cli(p, &["sync"], 1);
    assert_eq!(repeat["candidate"], first["candidate"]);
    assert_eq!(repeat["cached"], true);
    cli(p, &["sync", "--accept", "bad"], 2);
    fs::write(p.join("release/note"), "new").unwrap();
    cli(
        p,
        &["sync", "--accept", first["review"].as_str().unwrap()],
        2,
    );
    let next = cli(p, &["sync"], 1);
    assert_ne!(next["review"], first["review"]);
    cli(
        p,
        &["sync", "--accept", next["review"].as_str().unwrap()],
        0,
    );
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "portable",
            "--id",
            "stale",
        ],
        0,
    );
    cli(p, &["gate", "--run", "stale"], 3);
    cli(
        p,
        &[
            "replay",
            "--case",
            "version",
            "--baseline",
            next["candidate"].as_str().unwrap(),
            "--build",
            "updated",
            "--id",
            "fixed",
        ],
        0,
    );
    cli(p, &["gate", "--scope", "version", "--run", "fixed"], 0);
    assert_eq!(cli(p, &["status"], 0)["verified"], 2);
    assert_eq!(cli(p, &["sync"], 0)["status"], "unchanged");
}

#[test]
fn repository_changes_invalidate_dependents_even_with_identical_behavior() {
    let temp = monitor_fixture();
    let p = temp.path();
    let cfg = p.join("distribution.toml");
    fs::write(
        &cfg,
        fs::read_to_string(&cfg)
            .unwrap()
            .replace("kind = \"release\"", "kind = \"git\""),
    )
    .unwrap();
    fs::write(
        p.join("migration.toml"),
        "[tasks.count]\ndepends=['version']\n[tasks.version]\n",
    )
    .unwrap();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(p.join("release"))
                .args([
                    "-c",
                    "user.name=Tester",
                    "-c",
                    "user.email=test@localhost",
                    "-c",
                    "commit.gpgsign=false"
                ])
                .args(args)
                .status()
                .unwrap()
                .success()
        );
    };
    git(&["init", "-q"]);
    git(&["add", "."]);
    git(&["commit", "-qm", "initial"]);
    initialize_monitor(p);
    git(&["commit", "--allow-empty", "-qm", "new revision"]);
    let r = cli(p, &["sync"], 1);
    assert_eq!(r["changed_files"], serde_json::json!(["vendor/.git/HEAD"]));
    assert_eq!(r["conflicts"], serde_json::json!([]));
    assert_eq!(r["affected_tasks"], serde_json::json!(["count", "version"]));
    assert_eq!(cli(p, &["status"], 0)["verified"], 0);
    cli(p, &["sync", "--accept", r["review"].as_str().unwrap()], 0);
    cli(p, &["gate", "--run", "good"], 3);
    fs::write(p.join("release/untracked"), "changed").unwrap();
    assert_eq!(
        cli(p, &["sync"], 1)["changed_files"],
        serde_json::json!(["vendor/untracked"])
    );
    fs::remove_file(p.join("release/untracked")).unwrap();
    assert_eq!(cli(p, &["sync"], 0)["status"], "unchanged");
}

#[test]
fn missing_or_unrecordable_inputs_block_review_until_recovered() {
    let temp = monitor_fixture();
    let root = temp.path();
    initialize_monitor(root);
    let path = root.join("release/version");
    fs::remove_file(&path).unwrap();
    cli(root, &["sync"], 2);
    assert_eq!(cli(root, &["status"], 0)["verified"], 1);
    fs::write(&path, "1").unwrap();
    assert_eq!(cli(root, &["sync"], 0)["status"], "unchanged");
    assert_eq!(cli(root, &["status"], 0)["verified"], 2);
    let script = root.join("release/source.py");
    fs::write(script, "raise SystemExit(8)\n").unwrap();
    cli(root, &["sync"], 2);
    cli(root, &["gate", "--run", "good"], 3);
    assert_eq!(cli(root, &["status"], 0)["verified"], 1);
}
