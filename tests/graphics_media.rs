use serde_json::Value;
use std::{fs, path::Path, process::Command};

const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");

fn cli(root: &Path, args: &[&str], expected: i32) -> Value {
    let out = Command::new(EXE)
        .current_dir(root)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&out.stdout);
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert_eq!(
        out.status.code(),
        Some(expected),
        "args={args:?} stdout={stdout} stderr={stderr}"
    );
    serde_json::from_str(&stdout).unwrap()
}

#[test]
fn traces_direct3d_metal_compute_typography_speech_and_plugins() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::write(
        p.join("win.cpp"),
        "#include <d3d11.h>\n#include <dwrite.h>\n#include <sapi.h>\nvoid f(){ D3D11CreateDevice(); CreateComputeShader(); DWriteCreateFactory(); ISpVoice(); GetPluginFactory(); }\n",
    )
    .unwrap();
    fs::write(
        p.join("mac.swift"),
        "import Metal\nimport CoreText\nfunc f(){ MTLCreateSystemDefaultDevice(); MTLComputePipelineState(); CTFontCreateWithName(); AVSpeechSynthesizer() }\n",
    )
    .unwrap();
    fs::write(
        p.join("linux.cpp"),
        "void f(){ vkCreateInstance(); FT_Init_FreeType(); FcFontMatch(); vaInitialize(); }\n",
    )
    .unwrap();
    let rep = cli(p, &["analyze", "."], 0);
    let rules: Vec<&str> = rep["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    for expected in [
        "win.graphics",
        "win.compute",
        "win.typography",
        "win.speech",
        "audio.plugins",
        "mac.graphics",
        "mac.compute",
        "mac.typography",
        "mac.speech",
        "linux.graphics",
    ] {
        assert!(
            rules.contains(&expected),
            "missing rule {expected} in {rules:?}"
        );
    }

    let neg = tempfile::tempdir().unwrap();
    fs::write(
        neg.path().join("clean.cpp"),
        "const char *s = \"D3D11CreateDevice MTLCreateSystemDefaultDevice\";\n",
    )
    .unwrap();
    let neg_rep = cli(neg.path(), &["analyze", "."], 0);
    assert!(neg_rep["findings"].as_array().unwrap().is_empty());
}

#[test]
fn graphics_observer_catches_shader_compute_and_font_fallback_faults() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    fs::write(
        p.join("driver.py"),
        r#"import hashlib, json, struct, sys
flags = set(a for a in sys.argv[1:] if a.startswith("--"))
pos = [a for a in sys.argv[1:] if not a.startswith("--")]
cmd, out = pos[0], pos[1]
if cmd == "render":
    buf = bytearray(8 * 8 * 4)
    for y in range(8):
        for x in range(8):
            top = (y < 4)
            if "--bad-shader" in flags:
                top = not top
            r, g, b = (40, 120, 220) if top else (220, 120, 40)
            off = (y * 8 + x) * 4
            buf[off:off+4] = bytes([r, g, b, 255])
    open(out, "wb").write(buf)
elif cmd == "compute":
    bias = 9.0 if "--bad-compute" in flags else 1.0
    vals = [i * 0.5 + bias for i in range(8)]
    open(out, "wb").write(struct.pack("<8f", *vals))
elif cmd == "typography":
    import os
    win = os.name=="nt"
    family = "Segoe UI" if win else "DejaVu Sans"
    font = "C:/Windows/Fonts/segoeui.ttf" if win else "/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf"
    if "--bad-font" in flags:
        font = "C:/Windows/Fonts/arial.ttf" if win else "/usr/share/fonts/truetype/dejavu/DejaVuSerif.ttf"
    obj = {"requested_font":family,"font_file":font,"missing_glyphs":int("--missing-glyph" in flags),"advances":[500]*3}
    if "--cheat" in flags:
        obj.update({"fallback_used":False,"bitmap_sha256":"a"*64})
    else:
        open("text.gray","wb").write(bytes(range(64)) if "--pixels" not in flags else bytes(reversed(range(64))))
    open(out, "w", encoding="utf-8").write(json.dumps(obj))
"#,
    )
    .unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!(
            r#"[profiles.original]
tool = "gpu"
program = "{py}"
script = "driver.py"

[profiles.linux]
tool = "gpu"
program = "{py}"
script = "driver.py"

[profiles.bad-shader]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--bad-shader"]

[profiles.bad-compute]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--bad-compute"]

[profiles.bad-font]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--bad-font"]

[profiles.missing-glyph]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--missing-glyph"]
[profiles.pixels]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--pixels"]
[profiles.forged]
tool = "gpu"
program = "{py}"
script = "driver.py"
args = ["--cheat"]
"#
        ),
    )
    .unwrap();
    let spec = r#"id = "gfx.check"
capability = "graphics"
observers = ["process", "graphics"]

[[steps]]
run = ["gpu", "render", "frame.rgba"]
expect_exit = 0

[steps.graphics.render]
output = "frame.rgba"
width = 8
height = 8
color_space = "srgb"
max_pixel_delta = 2
max_mean_delta = 2
expect_top_rgba = [40, 120, 220, 255]
expect_bottom_rgba = [220, 120, 40, 255]
reason = "Exact software test frame"

[[steps]]
run = ["gpu", "compute", "comp.bin"]
expect_exit = 0

[steps.graphics.compute]
output = "comp.bin"
count = 8
max_abs_e6 = 100
expect_first_e6 = 1000000
expect_last_e6 = 4500000
reason = "Deterministic IEEE-754 compute check"

[[steps]]
run = ["gpu", "typography", "typo.json"]
expect_exit = 0

[steps.graphics.typography]
output = "typo.json"
bitmap_output = "text.gray"
width=8
height=8
max_pixel_delta=5
max_advance_delta = 20
allow_fallback = false
reason = "Reject unexpected font fallback and missing glyphs"
"#;
    fs::write(p.join("scenarios/gfx.toml"), spec).unwrap();

    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "linux",
            "--id",
            "ok",
        ],
        0,
    );
    cli(p, &["gate", "--run", "ok"], 0);

    for (prof, field) in [
        ("bad-shader", "graphics/render/pixels"),
        ("bad-compute", "graphics/compute/value"),
        ("bad-font", "graphics/typography/font_fallback"),
        ("missing-glyph", "graphics/typography/missing_glyphs"),
        ("pixels", "graphics/typography/pixels"),
        ("forged", "graphics/evidence"),
    ] {
        let rep = cli(
            p,
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                prof,
                "--id",
                prof,
            ],
            1,
        );
        cli(p, &["gate", "--run", prof], 1);
        assert!(
            rep["differences"].to_string().contains(field),
            "{prof}: {rep}"
        );
    }

    fs::write(
        p.join("scenarios/gfx.toml"),
        spec.replace("max_pixel_delta = 2", "max_pixel_delta = 64"),
    )
    .unwrap();
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "bad-shader",
            "--id",
            "widened",
        ],
        3,
    );
    cli(p, &["gate", "--run", "ok"], 3);
}

#[test]
fn multimedia_observer_catches_plugin_speech_camera_and_accel_video_faults() {
    let dir = tempfile::tempdir().unwrap();
    let p = dir.path();
    fs::create_dir(p.join("scenarios")).unwrap();
    let py = if cfg!(windows) { "python" } else { "python3" };
    fs::copy("examples/graphics/media_probe.py", p.join("driver.py")).unwrap();
    fs::write(
        p.join("linux-anything.toml"),
        format!(
            r#"[profiles.original]
tool = "media"
program = "{py}"
script = "driver.py"

[profiles.linux]
tool = "media"
program = "{py}"
script = "driver.py"

[profiles.bad-plugin]
tool = "media"
program = "{py}"
script = "driver.py"
args = ["--bad-plugin"]

[profiles.bad-speech]
tool = "media"
program = "{py}"
script = "driver.py"
args = ["--bad-speech"]

[profiles.bad-camera]
tool = "media"
program = "{py}"
script = "driver.py"
args = ["--bad-camera"]

[profiles.bad-accel]
tool = "media"
program = "{py}"
script = "driver.py"
args = ["--bad-accel"]
[profiles.forged]
tool = "media"
program = "{py}"
script = "driver.py"
args = ["--cheat"]
"#
        ),
    )
    .unwrap();
    let spec = include_str!("../examples/graphics/raw-media.toml");
    fs::write(p.join("scenarios/media.toml"), spec).unwrap();

    cli(p, &["record", "--id", "base"], 0);
    cli(
        p,
        &[
            "replay",
            "--baseline",
            "base",
            "--build",
            "linux",
            "--id",
            "ok",
        ],
        0,
    );
    cli(p, &["gate", "--run", "ok"], 0);

    for (prof, field) in [
        ("bad-plugin", "multimedia/plugin/bypassed"),
        ("bad-speech", "multimedia/speech/rms"),
        ("bad-camera", "multimedia/camera/dropped_frames"),
        ("bad-accel", "multimedia/accel_video/pixel_delta"),
        ("forged", "multimedia/evidence"),
    ] {
        let rep = cli(
            p,
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                prof,
                "--id",
                prof,
            ],
            1,
        );
        cli(p, &["gate", "--run", prof], 1);
        assert!(
            rep["differences"].to_string().contains(field),
            "{prof}: {rep}"
        );
    }

    fs::write(
        p.join("scenarios/media.toml"),
        spec.replace("max_pixel_delta = 2", "max_pixel_delta = 255"),
    )
    .unwrap();
    cli(p, &["scenario", "check"], 2);
}
