use serde_json::Value;
use std::{fs, path::Path, process::Command};

const SPEC: &str = "scenarios/clip.toml";

fn fixture() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("scenarios")).unwrap();
    for file in [SPEC, "linux-anything.toml", "cut.py"] {
        fs::copy(
            Path::new("examples/video").join(file),
            dir.path().join(file),
        )
        .unwrap();
    }
    dir
}

fn cli(p: &Path, args: &[&str], code: i32) -> Value {
    let output = Command::new(
        std::env::var_os("LA_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into()),
    )
    .current_dir(p)
    .env_remove("LA_VIDEO_LIVE")
    .args(args)
    .arg("--json")
    .output()
    .unwrap();
    assert_eq!(
        output.status.code(),
        Some(code),
        "{args:?}: {} {}",
        String::from_utf8_lossy(&output.stderr),
        String::from_utf8_lossy(&output.stdout[..output.stdout.len().min(1200)])
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

fn replay(p: &Path, name: &str, code: i32) -> Value {
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            name,
            "--id",
            name,
        ],
        code,
    )
}

#[test]
fn portable_media_and_defective_encodes() {
    let src = fixture();
    let dst = fixture();
    let p = dst.path();
    let result = cli(src.path(), &["record", "--id", "base"], 0);
    assert_eq!(result["video"].as_array().unwrap().len(), 2);
    assert_eq!(
        result["video"][0]["offsets_us"],
        serde_json::json!([0, 0, 0])
    );
    assert_eq!(result["video"][1]["seek_frame"], 17);
    cli(
        src.path(),
        &[
            "export",
            "base",
            "--out",
            p.join("media.labundle").to_str().unwrap(),
        ],
        0,
    );
    cli(p, &["import", "media.labundle"], 0);
    assert_eq!(replay(p, "linux", 0)["video"][0]["frames"], 50);
    cli(p, &["gate", "--run", "linux"], 0);
    for (profile, field) in [
        ("seek", "video/seek"),
        ("drop", "video/frames"),
        ("duplicate", "identity"),
        ("render", "pixels"),
        ("damage", "pixels"),
        ("pts", "pts_us"),
        ("wrongsize", "dimensions"),
        ("mute", "clicks"),
        ("attenuate", "audio_delta"),
        ("recode", "video/codec"),
        ("offset", "sync/start_us"),
        ("drift", "sync/drift_us"),
    ] {
        let result = replay(p, profile, 1);
        assert!(
            result["differences"].to_string().contains(field),
            "{profile}: {result}"
        );
        if profile == "drift" {
            assert_eq!(
                result["video"][0]["offsets_us"],
                serde_json::json!([0, 20000, 40000])
            );
            assert_eq!(result["video"][0]["drift_us"], 40000);
        }
        if profile == "offset" {
            assert_eq!(result["video"][0]["drift_us"], 0)
        }
    }
    cli(p, &["gate", "--run", "drift"], 1);
    cli(p, &["diff", "--run", "drop"], 1);
    let report = cli(p, &["report", "--run", "seek", "--format", "json"], 1);
    assert_eq!(report["source_video"][0]["seek_frame"], 17);
    assert_eq!(report["video"][0]["seek_frame"], 18);
    for mode in ["noaudio", "corrupt", "missing"] {
        replay(p, mode, 2);
        assert!(!p.join(format!(".linux-anything/run-{mode}.json")).exists());
    }
}

#[test]
fn limits_are_bound_to_the_baseline() {
    let f = fixture();
    let p = f.path();
    let baseline = cli(p, &["record", "--id", "base"], 0);
    assert_eq!(baseline["video"][0]["max_pixel_delta"], 0);
    let result = replay(p, "jitter", 0);
    assert_eq!(result["video"][0]["drift_us"], 1000);
    let path = p.join(SPEC);
    let s = fs::read_to_string(&path).unwrap();
    fs::write(
        path,
        s.replace("max_drift_us = 1000", "max_drift_us = 40000"),
    )
    .unwrap();
    replay(p, "drift", 3);
    cli(p, &["gate", "--run", "jitter"], 3);
}

#[test]
fn invalid_contracts_and_unauthorized_devices() {
    let f = fixture();
    let p = f.path();
    let path = p.join(SPEC);
    let source = fs::read_to_string(&path).unwrap();
    for bad in [
        source.replace(", \"video\"", ""),
        source.replace("seek_frame = 17", "seek_frame = 50"),
        source.replace("output.mkv", "../escape.mkv"),
        source.replace("seek.rgb", "input.mkv"),
        source.replace("max_pixel_delta = 0", "max_pixel_delta = 255"),
        source.replace("max_drift_us = 1000", "max_drift_us = -1"),
        source.replace("reason =", "other ="),
    ] {
        fs::write(&path, bad).unwrap();
        cli(p, &["scenario", "check"], 2);
    }
    fs::write(
        path,
        format!("{source}\ncapture = {{route='lab',min_changes=1,max_gap_us=150000}}\n"),
    )
    .unwrap();
    let result = cli(p, &["probe", "video"], 2);
    assert!(
        result["reason"].as_str().unwrap().contains("LA_VIDEO_LIVE"),
        "{result}"
    );
    assert!(!p.join(".linux-anything").exists());
}
