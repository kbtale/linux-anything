use serde_json::Value;
use std::{path::Path, process::Command};

fn invoke(root: &Path, args: &[&str], code: i32) -> Value {
    let result = Command::new(env!("CARGO_BIN_EXE_linux-anything"))
        .current_dir(root)
        .arg("--json")
        .args(args)
        .output()
        .unwrap();
    assert_eq!(result.status.code(), Some(code), "{args:?}: {result:?}");
    serde_json::from_slice(&result.stdout).unwrap()
}

#[cfg(windows)]
#[test]
fn live_menus_keep_duplicate_names() {
    assert!(
        Command::new("python")
            .args([
                "-B",
                "tests/live_menus.py",
                env!("CARGO_BIN_EXE_linux-anything")
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[cfg(target_os = "linux")]
#[test]
fn verify_native_callbacks_and_control() {
    assert!(
        Command::new("python3")
            .args([
                "-B",
                "tests/native_plugin.py",
                env!("CARGO_BIN_EXE_linux-anything")
            ])
            .status()
            .unwrap()
            .success()
    );
}

#[test]
fn rtf_checks_font_references_surrogates_and_paragraphs() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path();
    let output = path.join("result.rtf");
    let sample =
        r"{\rtf1\ansi\deff0{\fonttbl{\f0 Courier;}}\f0 A\par \tab \u-10179?\u-8704? \{x\} \\f7}";
    std::fs::write(path.join("expected.txt"), "A\n\t😀 {x} \\f7").unwrap();
    let check = |data: &str, code| {
        std::fs::write(&output, data).unwrap();
        invoke(
            path,
            &[
                "proof",
                "document",
                "--input",
                "result.rtf",
                "--expected",
                "expected.txt",
            ],
            code,
        )
    };
    let result = check(sample, if cfg!(windows) { 0 } else { 3 });
    assert_eq!(result["text_matches"], true);
    assert_eq!(result["paragraphs"], 1);
    let wrong = check(&sample.replace(r"\f0 A", r"\f42 A"), 1);
    assert_eq!(wrong["missing_fonts"], serde_json::json!([42]));
    assert_eq!(
        check(&sample.replace(r"\par", r"\tab"), 1)["text_matches"],
        false
    );
    check(&sample[..sample.len() - 1], 3);
    check(&sample.replace(r"\tab", r"\object"), 3);
}

#[test]
fn isolation_rejects_an_invalid_timeout_before_launch() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path();
    let result = invoke(
        path,
        &[
            "proof",
            "isolate",
            "--timeout",
            "0",
            "--",
            "python",
            "-c",
            "open('marker','w').close()",
        ],
        2,
    );
    assert_eq!(result["status"], "error");
    assert!(!path.join("marker").exists());
}

#[cfg(windows)]
#[test]
fn no_fallback_to_the_interactive_desktop() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path();
    let result = invoke(
        path,
        &[
            "proof",
            "isolate",
            "--",
            "python",
            "-c",
            "open('marker','w').close()",
        ],
        3,
    );
    assert_eq!(result["status"], "private_display_unavailable");
    assert!(!path.join("marker").exists());
}

#[test]
fn publication_checks_staged_bytes_without_printing_private_content() {
    let root = tempfile::tempdir().unwrap();
    let path = root.path();
    let git = |args: &[&str]| {
        assert!(
            Command::new("git")
                .current_dir(path)
                .args(args)
                .status()
                .unwrap()
                .success()
        )
    };
    git(&["init", "--quiet"]);
    invoke(path, &["proof", "audit"], 3);
    let prepare = r#"from pathlib import Path
import base64,json,zlib,zipfile
data=b'/home/'+b'confidential'+b'/input'
packed=base64.b64encode(zlib.compress(data,wbits=-15)).decode()
with zipfile.ZipFile("bundle.zip","w",zipfile.ZIP_DEFLATED) as z:
    z.writestr("input.json",json.dumps({"data":packed}))
Path("capture.png").write_bytes(base64.b64decode("iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAQAAAC1HAwCAAAAC0lEQVR42mP8/x8AAwMCAO+jRZkAAAAASUVORK5CYII="))
Path("link.txt").write_text("https://example.org/?token="+"confidential")
"#;
    assert!(
        Command::new(if cfg!(windows) { "python" } else { "python3" })
            .current_dir(path)
            .args(["-c", prepare])
            .status()
            .unwrap()
            .success()
    );
    git(&["add", "."]);
    std::fs::write(path.join("link.txt"), "https://example.org/docs").unwrap();
    let check = |args: &[&str], code| {
        let mut cmd = vec!["proof", "audit", "--allow-host", "example.org"];
        cmd.extend_from_slice(args);
        invoke(path, &cmd, code)
    };
    let report = check(&[], 1);
    let encoded = report.to_string();
    assert!(!encoded.contains("confidential"));
    assert!(encoded.contains("machine_path"), "{report}");
    assert!(encoded.contains("visual_review"));
    assert!(encoded.contains("credential"));
    assert_eq!(report["findings"].as_array().unwrap().len(), 3);
    let sha = report["findings"][1]["sha256"].as_str().unwrap();
    git(&["rm", "--cached", "-q", "bundle.zip"]);
    git(&["add", "link.txt"]);
    assert_eq!(check(&["--reviewed", sha], 0)["files"], 2);
    std::fs::OpenOptions::new()
        .write(true)
        .open(path.join("capture.png"))
        .unwrap()
        .set_len(80)
        .unwrap();
    git(&["add", "capture.png"]);
    check(&["--reviewed", sha], 1);
}

#[test]
fn regression_suites_reject_missing_or_substituted_cases() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path();
    let args = [
        "proof",
        "regress",
        "--project",
        "yori=.",
        "--project",
        "linuxpad=.",
    ];
    let missing = invoke(path, &args, 3);
    assert_eq!(missing["results"].as_array().unwrap().len(), 2);
    assert_eq!(missing["results"][0]["status"], "missing_prerequisite");
    std::fs::write(
        path.join("windows.labundle"),
        r#"{"evidence":{"cases":[{"id":"hexdump"}]}}"#,
    )
    .unwrap();
    let invalid = invoke(path, &args, 1);
    assert_eq!(invalid["results"][0]["status"], "invalid_reference");
    assert_eq!(invalid["results"][1]["status"], "invalid_reference");
    invoke(
        path,
        &["proof", "regress", "--project", "fq=.", "--project", "fq=."],
        2,
    );
}

#[test]
fn structured_corpus_is_portable() {
    let root = tempfile::tempdir().unwrap();
    let p = root.path();
    let input = p.join("data.xml");
    std::fs::write(&input, "<p:x xmlns:p='urn:example'>café 雪</p:x>").unwrap();
    let generate = |out: &str, code| {
        invoke(
            p,
            &[
                "proof",
                "corpus",
                "--input",
                "data.xml",
                "--out",
                out,
                "--arg",
                "SAML Decode",
            ],
            code,
        )
    };
    let first = generate("scenarios", 0);
    assert_eq!(first["count"], 14);
    assert_eq!(first, generate("second", 0));
    generate("scenarios", 2);
    invoke(p, &["scenario", "check"], 0);
    let verify = r#"import base64,hashlib,json,pathlib,tomllib,urllib.parse,zlib
p=pathlib.Path("scenarios")
for row in json.loads((p/"manifest.json").read_bytes())["cases"]:
    file=p/(row["case"].split(".")[1]+".toml")
    assert hashlib.sha256(file.read_bytes()).hexdigest()==row["scenario_sha256"]
    fixture=tomllib.loads(file.read_text())
    b=base64.b64decode(fixture["binary_files"]["sample.txt"])
    assert fixture["steps"][0]["run"]==["editor","sample.txt","SAML Decode"]
    try:
        out=zlib.decompress(base64.b64decode(urllib.parse.unquote_to_bytes(b),validate=True),-15)
        assert hashlib.sha256(out).hexdigest()==row["decoded_sha256"]
    except (ValueError,zlib.error):
        assert row["decoded_sha256"] is None
"#;
    assert!(
        Command::new(if cfg!(windows) { "python" } else { "python3" })
            .current_dir(p)
            .args(["-c", verify])
            .status()
            .unwrap()
            .success()
    );
    std::fs::write(input, "<invalid>").unwrap();
    generate("absent", 2);
    assert!(!p.join("absent").exists());
}
