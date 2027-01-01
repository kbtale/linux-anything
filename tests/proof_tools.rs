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
