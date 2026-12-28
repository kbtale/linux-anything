use serde_json::Value;
use std::{fs, path::Path, process::Command};

const SPEC: &str = "scenarios/export.toml";
fn project() -> tempfile::TempDir {
    let dir = tempfile::tempdir().unwrap();
    fs::create_dir(dir.path().join("scenarios")).unwrap();
    for file in [SPEC, "mix.py", "linux-anything.toml"] {
        fs::copy(
            Path::new("examples/audio").join(file),
            dir.path().join(file),
        )
        .unwrap();
    }
    dir
}

fn cli(p: &Path, args: &[&str], code: i32) -> Value {
    let out = Command::new(
        std::env::var_os("LA_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into()),
    )
    .current_dir(p)
    .env_remove("LA_AUDIO_LIVE")
    .args(args)
    .arg("--json")
    .output()
    .unwrap();
    assert_eq!(
        out.status.code(),
        Some(code),
        "{args:?}: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).unwrap()
}

fn replay(p: &Path, profile: &str, code: i32) -> Value {
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            profile,
            "--id",
            profile,
        ],
        code,
    )
}

#[test]
fn portable_exports_and_real_faults() {
    let source = project();
    let src = source.path();
    let local = project();
    let p = local.path();
    cli(src, &["probe", "audio"], 0);
    assert!(!src.join(".linux-anything").exists());
    cli(src, &["record", "--id", "base"], 0);
    let out = p.join("capture.json");
    cli(src, &["export", "base", "--out", out.to_str().unwrap()], 0);
    cli(p, &["import", "capture.json"], 0);
    let obs = &cli(p, &["inspect", "base"], 0)["steps"][0]["observation"];
    assert_eq!(obs["audio"]["export"]["frames"], 9600);
    assert_eq!(obs["midi"]["events"][1]["duration_us"], 350000);
    assert_eq!(replay(p, "linux", 0)["status"], "matched");
    cli(p, &["gate", "--run", "linux"], 0);
    for (profile, field) in [
        ("swap", "swapped channels"),
        ("drop", "audio/frames"),
        ("gap", "dropout"),
        ("impulse", "frame 123"),
        ("rate", "audio/sample_rate"),
        ("lost", "midi/notes"),
        ("duplicate", "midi/count"),
        ("late", "time_us"),
        ("order", "message"),
    ] {
        let result = replay(p, profile, 1);
        assert!(
            result["differences"].to_string().contains(field),
            "{profile}: {result}"
        );
        assert_eq!(
            cli(p, &["diff", "--run", profile], 1)["differences"],
            result["differences"]
        );
    }
    cli(p, &["gate", "--run", "swap"], 1);
    for profile in ["corrupt", "absent"] {
        replay(p, profile, 2);
        assert!(
            !p.join(format!(".linux-anything/run-{profile}.json"))
                .exists()
        );
    }
    for profile in ["lost", "gap"] {
        cli(p, &["record", "--profile", profile, "--id", "invalid"], 2);
    }
}

#[test]
fn bounds_are_fixed_before_replay() {
    let dir = project();
    let p = dir.path();
    let path = p.join(SPEC);
    let relaxed = fs::read_to_string(&path)
        .unwrap()
        .replace("tolerance_us = 0", "tolerance_us = 1100")
        .replace("max_delta = 0", "max_delta = 1");
    fs::write(&path, &relaxed).unwrap();
    cli(p, &["record", "--id", "base"], 0);
    replay(p, "jitter", 0);
    replay(p, "impulse", 0);
    assert!(
        replay(p, "shift", 1)["differences"]
            .to_string()
            .contains("duration_us")
    );
    fs::write(path, relaxed.replace("1100", "5000")).unwrap();
    replay(p, "late", 3);
    cli(p, &["gate", "--run", "jitter"], 3);
}

#[test]
fn contracts_and_consent_fail_closed() {
    let dir = project();
    let p = dir.path();
    let path = p.join(SPEC);
    let good = fs::read_to_string(&path).unwrap();
    for bad in [
        good.replace(", \"audio\"", ""),
        good.replace("output.wav", "../output.wav"),
        good.replace("input.mid", "input.wav"),
        good.replace("tolerance_us = 0", "tolerance_us = 50001"),
        good.replace("frames = 9600", "frames = 9999999"),
        good.replace("channels = 2", "channels = 0"),
        good.replace("reason =", "typo ="),
    ] {
        fs::write(&path, bad).unwrap();
        cli(p, &["scenario", "check"], 2);
    }
    fs::write(
        path,
        good.replace(
            "[steps.audio]",
            "[steps.audio]\nlive = {route='a',max_latency_us=90000,max_delta=0}",
        ),
    )
    .unwrap();
    assert!(
        cli(p, &["probe", "audio"], 2)["reason"]
            .as_str()
            .unwrap()
            .contains("LA_AUDIO_LIVE")
    );
    assert!(!p.join(".linux-anything").exists());
}
