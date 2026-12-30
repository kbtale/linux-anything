use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn run(root: &Path, args: &[&str], code: i32) -> String {
    let out = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(root)
        .args(args)
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{args:?} {out:?}");
    String::from_utf8(out.stdout).unwrap()
}
fn json(root: &Path, args: &[&str], code: i32) -> Value {
    let output = run(root, &[&["--json"][..], args].concat(), code);
    let data: Value = serde_json::from_str(&output).unwrap_or_else(|_| panic!("{args:?} {output}"));
    assert_eq!(data["schema_version"], 1);
    data
}

#[test]
fn local_bootstrap_probe_and_inspection_are_reproducible() {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    let init = [
        "init",
        "--tool",
        "sample",
        "--original",
        "python",
        "--linux",
        "python",
    ];
    json(p, &init, 0);
    let path = p.join("linux-anything.toml");
    let initial = fs::read(&path).unwrap();
    json(p, &init, 2);
    assert_eq!(fs::read(path).unwrap(), initial);
    let create = [
        "scenario",
        "create",
        "sample.exit",
        "--tool",
        "sample",
        "--capability",
        "cli",
        "--arg=-c",
        "--arg",
        "import sys;sys.stdout.write('saved')",
        "--expect-stdout",
        "saved",
    ];
    json(p, &create, 0);
    json(p, &create, 2);
    let list = json(p, &["scenario", "list", "cli"], 0);
    assert_eq!(list["scenarios"][0]["steps"], 1);
    json(p, &["probe", "desktop"], 2);
    assert_eq!(
        json(p, &["probe", "process", "--case", "sample.exit"], 0)["repetitions"],
        2
    );
    assert_eq!(fs::read_dir(p.join(".linux-anything")).unwrap().count(), 1);
    assert_eq!(json(p, &["coverage"], 0)["verified"], 0);
    json(p, &["record", "--id", "base"], 0);
    json(p, &["replay", "--baseline", "base", "--id", "good"], 0);
    json(p, &["gate"], 0);
    assert_eq!(json(p, &["coverage"], 0)["verified"], 1);
    let detail = json(
        p,
        &["inspect", "base", "--case", "sample.exit", "--step", "1"],
        0,
    );
    assert_eq!(detail["steps"][0]["stdout_utf8"], "saved");
    assert_eq!(detail["steps"][0]["observation"]["stdout"], "c2F2ZWQ=");
    json(p, &["inspect", "good", "--case", "typo"], 2);
    json(
        p,
        &["inspect", "good", "--case", "sample.exit", "--step", "2"],
        2,
    );
}

#[test]
fn report_never_promotes_a_run_and_preserves_historical_diffs() {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    for file in [
        "linux-anything.toml",
        "migration.toml",
        "settings.py",
        "scenarios/dark.toml",
        "scenarios/light.toml",
    ] {
        fs::copy(Path::new("examples/behavior").join(file), p.join(file)).unwrap();
    }
    json(p, &["record", "--profile", "plist", "--id", "base"], 0);
    json(p, &["replay", "--baseline", "base", "--id", "good"], 0);
    let html = run(p, &["report", "--format", "html"], 0);
    assert!(html.contains("application/json") && html.contains("linux-anything replay --baseline"));
    let report = json(p, &["report"], 0);
    assert_eq!(report["candidate"]["id"], "good");
    assert_eq!(report["source"]["runner"], env!("CARGO_PKG_VERSION"));
    assert_eq!(report["status"], "matched");
    assert_eq!(json(p, &["coverage"], 0)["verified_cases"], 0);
    assert!(!p.join(".linux-anything/migration.json").exists());
    assert!(run(p, &["report"], 0).contains("linux-anything diff --run good"));
    json(p, &["gate"], 0);
    assert_eq!(json(p, &["coverage"], 0)["verified"], 1);
    let coverage = json(p, &["coverage", "--unverified"], 0);
    assert_eq!(coverage["tasks"].as_array().unwrap().len(), 0);
    assert_eq!(coverage["verified_cases"], 2);
    assert_eq!(coverage["exercised_in_last_replay"], 2);
    json(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "broken",
            "--id",
            "bad",
        ],
        1,
    );
    let failure = json(p, &["report", "--run", "bad"], 1);
    assert_eq!(failure["status"], "failed");
    assert!(
        !failure["cases"][0]["changes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    for (name, count) in [("bad", "2"), ("good", "0")] {
        let xml = run(
            p,
            &["report", "--format", "junit", "--run", name],
            if name == "bad" { 1 } else { 0 },
        );
        let doc = roxmltree::Document::parse(&xml).unwrap();
        assert_eq!(doc.root_element().attribute("failures"), Some(count));
    }
    fs::write(p.join("settings.py"), "raise RuntimeError()").unwrap();
    assert_eq!(json(p, &["report", "--run", "good"], 3)["status"], "stale");
    assert_eq!(json(p, &["diff", "--run", "good"], 0)["status"], "matched");
    let stale = json(p, &["coverage"], 0);
    assert_eq!(stale["verified_cases"], 0);
    assert!(stale["tasks"][0]["stale"].is_string());
    let xml = run(p, &["report", "--format", "junit", "--run", "good"], 3);
    assert_eq!(
        roxmltree::Document::parse(&xml)
            .unwrap()
            .root_element()
            .attribute("errors"),
        Some("2")
    );
}

#[test]
fn coverage_counts_uncontracted_sources_and_explains_a_finding() {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    fs::write(p.join("entry.cpp"), "void start(){CreateProcessW();}").unwrap();
    let data = json(p, &["analyze"], 0);
    let id = data["findings"][0]["id"].as_str().unwrap();
    let info = json(p, &["explain", id], 0);
    assert_eq!(info["finding"]["file"], "entry.cpp");
    assert_eq!(info["rule"]["version"], 1);
    assert_eq!(json(p, &["coverage"], 0)["without_contract"], 1);
    json(p, &["explain", "missing"], 2);
    assert!(!p.join(".linux-anything").exists());
}
