use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{fs, path::Path, process::Command};

fn run(path: &Path, args: &[&str], exit: i32) -> Value {
    let out = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(path)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(exit), "{args:?} {out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}

fn fixture() -> tempfile::TempDir {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        r#"[profiles.original]
tool="transform"
program="python"
script="before.py"
[profiles.linux]
tool="transform"
program="python"
script="after.py"
"#,
    )
    .unwrap();
    fs::write(
        p.join("scenarios/unicode.toml"),
        r#"id="unicode"
capability="io"
observers=["process","filesystem"]
files={input="café"}
[[steps]]
run=["transform"]
"#,
    )
    .unwrap();
    for (name, operation) in [("before", "ascii"), ("after", "utf8")] {
        fs::write(p.join(format!("{name}.py")),format!("import pathlib,sys\np=pathlib.Path\nb=p('input').read_text(encoding='utf8').encode('{operation}','ignore')\np('output').write_bytes(b)\nsys.stdout.buffer.write(b)\n")).unwrap();
    }
    root
}

fn rule(field: &str, expected: &str) -> Value {
    json!({"case":"unicode","step":1,"field":field,"requirement":"Preserve UTF-8 bytes","expected_sha256":format!("{:x}",Sha256::digest(expected))})
}
fn replay(p: &Path, name: &str, code: i32) {
    run(
        p,
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "linux",
            "--id",
            name,
        ],
        code,
    );
}
#[test]
fn independent_answers_do_not_override_parity() {
    let root = fixture();
    let p = root.path();
    run(p, &["record", "--id", "source"], 0);
    replay(p, "port", 1);
    let check = ["proof", "check", "--run", "port", "--rules", "rules.json"];
    let test = |answer: &str| {
        fs::write(
            p.join("rules.json"),
            json!([rule("stdout", answer), rule("filesystem/output", answer)]).to_string(),
        )
        .unwrap();
        run(p, &check, 1)
    };
    for (expected, outcome) in [
        ("café", "original_only_violation"),
        ("caf", "candidate_only_violation"),
        ("bad", "neither_satisfies"),
    ] {
        let report = test(expected);
        for row in report["checks"].as_array().unwrap() {
            assert_eq!(row["result"], outcome)
        }
    }
    run(p, &["gate", "--run", "port"], 1);
    fs::write(p.join("rules.json"), "[]").unwrap();
    run(p, &check, 2);
    fs::copy(p.join("before.py"), p.join("after.py")).unwrap();
    replay(p, "copy", 0);
    let check = ["proof", "check", "--run", "copy", "--rules", "rules.json"];
    for (expected, status) in [("café", 1), ("caf", 0)] {
        fs::write(
            p.join("rules.json"),
            json!([rule("stdout", expected)]).to_string(),
        )
        .unwrap();
        assert_eq!(run(p, &check, status)["comparison"], "matched");
    }
    fs::write(p.join("after.py"), "print(42)").unwrap();
    run(p, &check, 2);
}
