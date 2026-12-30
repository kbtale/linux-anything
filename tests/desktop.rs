use serde_json::Value;
use std::{fs, path::Path, process::Command};
use tempfile::TempDir;

const DOCUMENT: &str = "scenarios/document.toml";

fn fixture() -> TempDir {
    let d = tempfile::tempdir().unwrap();
    fs::create_dir(d.path().join("scenarios")).unwrap();
    for name in [
        DOCUMENT,
        "Editor.cs",
        "Editor.m",
        "editor.py",
        "linux-anything.toml",
        "migration.toml",
    ] {
        fs::copy(
            Path::new("examples/desktop").join(name),
            d.path().join(name),
        )
        .unwrap();
    }
    d
}
fn executable() -> Command {
    Command::new(
        std::env::var_os("LA_TEST_BINARY")
            .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into()),
    )
}
fn cli(dir: &Path, args: &[&str], code: i32) -> Value {
    let out = executable()
        .current_dir(dir)
        .args(args)
        .arg("--json")
        .output()
        .unwrap();
    assert_eq!(out.status.code(), Some(code), "{args:?}: {out:?}");
    serde_json::from_slice(&out.stdout).unwrap()
}
#[test]
fn validate_before_starting_an_application() {
    let d = fixture();
    let path = d.path().join(DOCUMENT);
    let original = fs::read_to_string(&path).unwrap();
    cli(d.path(), &["scenario", "check"], 0);
    for key in ["PageUp", "PageDown"] {
        let changed = original.replace("key = \"F2\"", &format!("key = \"{key}\""));
        assert_ne!(changed, original);
        fs::write(&path, changed).unwrap();
        cli(d.path(), &["scenario", "check"], 0);
    }
    for bad in [
        format!("binary_files = {{ '../outside.bin' = 'AQ==' }}\n{original}"),
        format!("binary_files = {{ 'bad.bin' = '!!' }}\n{original}"),
        format!("binary_files = {{ 'notes.txt' = 'AQ==' }}\n{original}"),
        original.replace(", \"desktop\",", ","),
        original.replace("\"desktop\", \"filesystem\"", "\"desktop\", \"library\""),
        original.replace("key = \"F2\"", "key = \"Alt+Tab\""),
        original.replace("action = \"close\"", "action = \"invoke\""),
        original.replace("role = \"edit\"", "role = \"text\""),
        original.replace("action = \"type\"", "action = \"type\"\nextra = true"),
        original.replace(", name = \"Document\"", ""),
        original.replace("action = \"key\"", "action = \"click\""),
        original.replace(
            "run = [\"notes\"]",
            "run = [\"notes\"]\nstdin = \"unobserved\"",
        ),
    ] {
        assert_ne!(bad, original);
        fs::write(&path, bad).unwrap();
        cli(d.path(), &["scenario", "check"], 2);
    }
    assert!(!d.path().join(".linux-anything").exists());
}

#[test]
fn encoder_only_evidence_never_certifies_a_declared_desktop_app() {
    let project = tempfile::tempdir().unwrap();
    let root = project.path();
    fs::create_dir(root.join("scenarios")).unwrap();
    let binary = env!("CARGO_BIN_EXE_linux-anything");
    fs::write(root.join("linux-anything.toml"), format!(
        "[desktop]\nrequired_cases=['desktop.launch']\n[profiles.original]\nprogram='{binary}'\ntool='worker'\n"
    )).unwrap();
    fs::write(
        root.join("scenarios/process.toml"),
        r#"
id="worker.help"
capability="worker"
observers=["process"]
[[steps]]
run=["worker","--help"]
expect_exit=0
"#,
    )
    .unwrap();
    cli(root, &["record", "--id", "reference"], 0);
    cli(
        root,
        &["replay", "--baseline", "reference", "--build", "original"],
        0,
    );
    let gate = cli(root, &["gate"], 3);
    assert!(gate["reason"].as_str().unwrap().contains("desktop.launch"));
    assert_eq!(cli(root, &["report"], 3)["status"], "unverified");
    cli(root, &["plan"], 0);
    cli(
        root,
        &[
            "replay",
            "--baseline",
            "reference",
            "--build",
            "original",
            "--case",
            "worker",
        ],
        0,
    );
    cli(root, &["gate"], 3);
    cli(root, &["gate", "--scope", "worker"], 0);
    let status = cli(root, &["status"], 0);
    assert_eq!(status["verified"], 1);
    assert_eq!(status["tasks"].as_array().unwrap().len(), 2);
}

#[cfg(not(any(windows, target_os = "macos", target_os = "linux")))]
#[test]
fn unsupported_host_is_explicit() {
    let d = fixture();
    let err = cli(d.path(), &["record", "--id", "bad"], 2);
    assert!(
        err["reason"]
            .as_str()
            .unwrap()
            .contains("desktop capture unavailable")
    );
}

#[cfg(target_os = "macos")]
#[test]
fn mac_accessibility_preflight() {
    let project = fixture();
    let root = project.path();
    let info = cli(root, &["doctor"], 0);
    assert_eq!(info["desktop_backend"], "macOS Accessibility");
    if !info["macos_accessibility_trusted"].as_bool().unwrap() {
        let err = cli(root, &["record", "--profile", "mac", "--id", "denied"], 2);
        assert!(
            err["reason"]
                .as_str()
                .unwrap()
                .contains("Accessibility permission")
        );
        assert!(!root.join(".linux-anything/run-denied.json").exists());
    }
}

#[cfg(any(windows, target_os = "macos", target_os = "linux"))]
mod native {
    use super::*;
    static SESSION: std::sync::Mutex<()> = std::sync::Mutex::new(());

    struct Profiles {
        original: &'static str,
        candidate: &'static str,
        truncated: &'static str,
        unsaved: &'static str,
        binary: &'static str,
    }

    #[cfg(target_os = "linux")]
    const APP: Profiles = Profiles {
        original: "linux",
        candidate: "linux-stream",
        truncated: "linux-truncated",
        unsaved: "linux-unsaved",
        binary: "editor.py",
    };
    #[cfg(target_os = "linux")]
    fn build(root: &Path) {
        let info = cli(root, &["doctor"], 0);
        assert_eq!(info["desktop_backend"], "Linux AT-SPI");
    }

    #[cfg(windows)]
    const APP: Profiles = Profiles {
        original: "original",
        candidate: "candidate",
        truncated: "truncated",
        unsaved: "unsaved",
        binary: "LocalNotes.exe",
    };
    #[cfg(target_os = "macos")]
    const APP: Profiles = Profiles {
        original: "mac",
        candidate: "mac-stream",
        truncated: "mac-truncated",
        unsaved: "mac-unsaved",
        binary: "LocalNotes-mac",
    };

    #[cfg(target_os = "macos")]
    fn build(root: &Path) {
        let out = Command::new("xcrun")
            .current_dir(root)
            .args([
                "clang",
                "-fobjc-arc",
                "-framework",
                "AppKit",
                "Editor.m",
                "-o",
                APP.binary,
            ])
            .output()
            .unwrap();
        assert!(
            out.status.success(),
            "{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }
    #[cfg(windows)]
    fn build(root: &Path) {
        let csc = std::path::PathBuf::from(std::env::var_os("WINDIR").unwrap())
            .join("Microsoft.NET/Framework64/v4.0.30319/csc.exe");
        let out = Command::new(csc)
            .current_dir(root)
            .args([
                "/nologo",
                "/target:winexe",
                "/out:LocalNotes.exe",
                "/reference:System.Windows.Forms.dll",
                "/reference:System.Drawing.dll",
                "Editor.cs",
            ])
            .output()
            .unwrap();
        assert!(out.status.success(), "{out:?}");
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn save_reopen_and_transfer_with_independent_ui_and_disk_failures() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let first = fixture();
        let second = fixture();
        for root in [first.path(), second.path()] {
            fs::copy(
                "examples/desktop/checks/fidelity.toml",
                root.join("scenarios/fidelity.toml"),
            )
            .unwrap();
        }
        build(first.path());
        let root = second.path();
        fs::copy(first.path().join(APP.binary), root.join(APP.binary)).unwrap();
        cli(
            first.path(),
            &["record", "--profile", APP.original, "--id", "notes"],
            0,
        );
        let bundle = root.join("notes.labundle");
        cli(
            first.path(),
            &["export", "notes", "--out", bundle.to_str().unwrap()],
            0,
        );
        let evidence: Value = serde_json::from_slice(&fs::read(bundle).unwrap()).unwrap();
        let steps = &evidence["evidence"]["observations"]["desktop.document"];
        assert_eq!(steps[0]["desktop"][1]["value"], "Plan");
        assert_eq!(steps[0]["desktop"][4]["value"], "Plan – café");
        assert_eq!(steps[1]["desktop"][1]["value"], "Plan – café");
        assert_eq!(steps[1]["desktop"][1]["read_only"], false);
        assert_eq!(steps[1]["desktop"][1]["enabled"], true);
        assert_eq!(
            steps[0]["filesystem"]["notes.txt"],
            "834b05baa62a2f1336d0397f8a92c5ea47aede9fa2b044b94ead935fb7e166fb"
        );
        cli(root, &["import", "notes.labundle"], 0);
        cli(root, &["plan"], 0);
        let broken = cli(
            root,
            &["replay", "--baseline", "notes", "--build", APP.truncated],
            1,
        );
        assert_eq!(broken["differences"].as_array().unwrap().len(), 1);
        assert_eq!(broken["differences"][0]["step"], 2);
        assert_eq!(broken["differences"][0]["field"], "desktop/2/value");
        cli(root, &["gate"], 1);
        let lost = cli(
            root,
            &["replay", "--baseline", "notes", "--build", APP.unsaved],
            1,
        );
        assert_eq!(lost["differences"][0]["field"], "filesystem/notes.txt");
        cli(
            root,
            &[
                "replay",
                "--baseline",
                "notes",
                "--build",
                APP.candidate,
                "--id",
                "pass",
            ],
            0,
        );
        let gate = cli(root, &["gate"], 0);
        assert_eq!(gate["desktop_coverage"]["missing"], serde_json::json!([]));
        assert_eq!(cli(root, &["status"], 0)["verified"], 1);
        let path = root.join(DOCUMENT);
        fs::write(
            &path,
            fs::read_to_string(&path)
                .unwrap()
                .replace("key = \"End\"", "key = \"Home\""),
        )
        .unwrap();
        cli(root, &["gate"], 3);
        assert!(!root.join("notes.txt").exists());
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn invoke_real_buttons_and_refuse_ambiguous_or_sensitive_controls() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        let path = root.join(DOCUMENT);
        let mut content = fs::read_to_string(&path).unwrap().replace("\r\n", "\n");
        for (key, button) in [("F2", "Open"), ("F4", "Save")] {
            let before = format!(
                r#"action = "key"
target = {{ role = "window", name = "Local Notes" }}
key = "{key}""#
            );
            let after = format!(
                r#"action = "invoke"
target = {{ role = "button", name = "{button}" }}"#
            );
            content = content.replace(&before, &after);
        }
        assert!(content.contains("action = \"invoke\""));
        fs::write(path, &content).unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "buttons"],
            0,
        );
        let config = root.join("linux-anything.toml");
        let original = fs::read_to_string(&config).unwrap();
        let section = format!("[profiles.{}]", APP.original);
        for (id, reason) in [
            ("duplicate", "ambiguous desktop selector"),
            ("password", "password control"),
            ("truncate", "violates expect_value"),
        ] {
            fs::write(
                &config,
                original.replace(&section, &format!("{section}\nargs = [\"--{id}\"]")),
            )
            .unwrap();
            let err = cli(root, &["record", "--profile", APP.original, "--id", id], 2);
            assert!(err["reason"].as_str().unwrap().contains(reason), "{err}");
            assert!(!root.join(format!(".linux-anything/run-{id}.json")).exists());
        }
    }
    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn missing_target_times_out_without_saving_a_run() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        let config = root.join("linux-anything.toml");
        fs::write(
            &config,
            fs::read_to_string(&config).unwrap().replace(
                &format!("[profiles.{}]", APP.original),
                &format!("[profiles.{}]\ntimeout_ms=1500", APP.original),
            ),
        )
        .unwrap();
        let path = root.join(DOCUMENT);
        fs::write(
            &path,
            fs::read_to_string(&path)
                .unwrap()
                .replace("Local Notes", "Other Process"),
        )
        .unwrap();
        let err = cli(
            root,
            &["record", "--profile", APP.original, "--id", "missing"],
            2,
        );
        assert!(
            err["reason"].as_str().unwrap().contains("timed out"),
            "{err}"
        );
        assert!(!root.join(".linux-anything/run-missing.json").exists());
    }

    #[cfg(target_os = "linux")]
    #[test]
    #[ignore = "requires a live graphical session with AT-SPI"]
    fn dialog_disambiguates_identical_open_buttons() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        fs::copy("examples/desktop/checks/dialog.toml", root.join(DOCUMENT)).unwrap();
        cli(
            root,
            &["record", "--profile", "linux-dialog", "--id", "dialog"],
            0,
        );
    }

    #[cfg(any(windows, target_os = "linux"))]
    #[cfg_attr(target_os = "linux", ignore = "requires an X11 session with AT-SPI")]
    #[test]
    fn client_pointer_loads_the_document() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        fs::copy("examples/desktop/checks/pointer.toml", root.join(DOCUMENT)).unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "click"],
            0,
        );
        cli(
            root,
            &["replay", "--baseline", "click", "--build", APP.candidate],
            0,
        );
        fs::copy("examples/desktop/checks/catalog.toml", root.join(DOCUMENT)).unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "catalog"],
            0,
        );
        cli(
            root,
            &[
                "scenario",
                "interact",
                "--recording",
                "catalog",
                "--case",
                "desktop.catalog",
                "--button",
                "Open",
                "--id",
                "desktop.open",
                "--out",
                "scenarios/open.toml",
            ],
            0,
        );
        cli(
            root,
            &[
                "record",
                "--profile",
                APP.original,
                "--case",
                "desktop.open",
                "--id",
                "generated",
            ],
            0,
        );
        let result = cli(root, &["inspect", "generated"], 0);
        assert_eq!(
            result["steps"][0]["observation"]["desktop"][2]["value"],
            "Port this"
        );
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn command_credit_requires_unique_observed_effects() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        fs::copy("examples/desktop/checks/fidelity.toml", root.join(DOCUMENT)).unwrap();
        fs::create_dir(root.join("upstream")).unwrap();
        fs::write(
            root.join("upstream/Commands.xaml"),
            r#"<Window><CommandBinding Command="Open"/><CommandBinding Command="Save"/></Window>"#,
        )
        .unwrap();
        cli(root, &["parity", "--init", "upstream"], 0);
        let path = root.join("parity.json");
        let mut rows: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        let mut mappings = serde_json::json!({});
        let mut second = String::new();
        for (key, row) in rows.as_object_mut().unwrap() {
            row["cases"] = serde_json::json!(["desktop.fidelity"]);
            row["interaction"] = serde_json::json!({"case":"desktop.fidelity","step":1,"action":2});
            mappings[key] = serde_json::json!({"path":APP.binary,"strategy":"reimplemented"});
            if row["source"]["name"] == "Save" {
                second = key.clone();
            }
        }
        fs::write(&path, rows.to_string()).unwrap();
        let err = cli(
            root,
            &["record", "--profile", APP.original, "--id", "duplicate"],
            2,
        );
        assert!(
            err["reason"]
                .as_str()
                .unwrap()
                .contains("duplicate interaction credit"),
            "{err}"
        );
        rows[&second]["interaction"]["action"] = 3.into();
        fs::write(&path, rows.to_string()).unwrap();
        fs::write(root.join("parity-map.json"), mappings.to_string()).unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "source"],
            0,
        );
        cli(
            root,
            &[
                "replay",
                "--baseline",
                "source",
                "--build",
                APP.candidate,
                "--id",
                "port",
            ],
            0,
        );
        let result = cli(root, &["coverage", "--run", "port"], 0);
        assert_eq!(result["counts"]["verified"], 1, "{result}");
        assert_eq!(result["counts"]["exercised"], 1, "{result}");
        cli(root, &["gate", "--run", "port"], 3);
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn visual_replay_detects_changed_background() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        fs::copy("examples/desktop/checks/visual.toml", root.join(DOCUMENT)).unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "pixels"],
            0,
        );
        cli(
            root,
            &["replay", "--baseline", "pixels", "--build", APP.candidate],
            0,
        );
        let incomplete = cli(root, &["gate"], 3);
        assert!(
            incomplete["reason"]
                .as_str()
                .unwrap()
                .contains("incomplete desktop fidelity")
        );
        assert_eq!(cli(root, &["status"], 0)["verified"], 0);
        let tint = match std::env::consts::OS {
            "windows" => "tint",
            "macos" => "mac-tint",
            _ => "linux-tint",
        };
        let bad = cli(
            root,
            &["replay", "--baseline", "pixels", "--build", tint],
            1,
        );
        assert_eq!(bad["differences"][0]["field"], "desktop/1/visual");
        let visual = cli(root, &["visual", "diff", "--out", "compare.html"], 1);
        assert!(visual["source_environment"]["backend"].is_string());
        assert!(visual["regions"][0]["changed"].as_u64().unwrap() > 0);
        assert_eq!(visual["regions"][0]["passed"], false);
        assert!(visual["regions"][0]["images"].is_null());
        let html = fs::read_to_string(root.join("compare.html")).unwrap();
        assert!(html.contains("createImageData") && html.contains("\"images\":["));
        cli(root, &["gate"], 1);
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn minimize_keeps_the_changed_crop_after_action_renumbering() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        let scenario = fs::read_to_string("examples/desktop/checks/visual.toml").unwrap();
        let redundant = r#"action="wait"
target={role="window",name="Local Notes"}
ms=50
[[steps.actions]]
"#;
        fs::write(
            root.join(DOCUMENT),
            scenario.replacen(
                "action = \"observe\"",
                &format!("{redundant}action = \"observe\""),
                1,
            ),
        )
        .unwrap();
        let tint = match std::env::consts::OS {
            "windows" => "tint",
            "macos" => "mac-tint",
            _ => "linux-tint",
        };
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "reference"],
            0,
        );
        let bad = cli(
            root,
            &[
                "replay",
                "--baseline",
                "reference",
                "--build",
                tint,
                "--id",
                "different",
            ],
            1,
        );
        assert_eq!(bad["differences"][0]["field"], "desktop/2/visual");
        let reduced = cli(
            root,
            &[
                "minimize",
                "different",
                "--out",
                "reduced.toml",
                "--budget",
                "8",
            ],
            0,
        );
        assert_eq!(reduced["after"]["actions"], 2);
        assert_eq!(reduced["reduced_field"], "desktop/1/visual");
        let output = fs::read_to_string(root.join("reduced.toml")).unwrap();
        assert!(!output.contains("wait") && output.contains("visual"));
        cli(root, &["gate", "--run", "different"], 1);
    }

    #[test]
    #[cfg_attr(
        target_os = "linux",
        ignore = "requires a live graphical session with AT-SPI"
    )]
    fn a_desktop_contract_cannot_be_satisfied_by_launch_only_or_removed_after_recording() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        fs::remove_file(root.join("migration.toml")).unwrap();
        let config = root.join("linux-anything.toml");
        let profiles = fs::read_to_string(&config).unwrap();
        let declared = format!("{profiles}\n[desktop]\nrequired_cases=['desktop.launch']\n");
        fs::write(&config, &declared).unwrap();
        fs::write(
            root.join(DOCUMENT),
            r#"
id="desktop.launch"
capability="launch"
observers=["process","desktop"]
[[steps]]
run=["notes"]
expect_exit=0
[[steps.actions]]
action="observe"
target={role="window",name="Local Notes"}
[[steps.actions]]
action="close"
target={role="window",name="Local Notes"}
"#,
        )
        .unwrap();
        cli(
            root,
            &["record", "--profile", APP.original, "--id", "launch"],
            0,
        );
        let replay = ["replay", "--baseline", "launch", "--build", APP.candidate];
        let result = cli(root, &replay, 0);
        assert!(
            result["desktop_coverage"]["missing"]
                .as_array()
                .unwrap()
                .len()
                >= 4
        );
        assert!(
            cli(root, &["gate"], 3)["reason"]
                .as_str()
                .unwrap()
                .contains("keyboard action")
        );
        fs::write(config, profiles).unwrap();
        assert!(
            cli(root, &replay, 3)["reason"]
                .as_str()
                .unwrap()
                .contains("contract differs")
        );
    }

    #[cfg(windows)]
    #[test]
    fn visual_replay_waits_for_initial_solid_window_to_paint() {
        let _session = SESSION.lock().unwrap_or_else(|p| p.into_inner());
        let d = fixture();
        let root = d.path();
        build(root);
        fs::copy("examples/desktop/checks/visual.toml", root.join(DOCUMENT)).unwrap();
        let config = root.join("linux-anything.toml");
        let profiles = fs::read_to_string(&config).unwrap();
        fs::write(
            config,
            format!(
                "{profiles}\n[profiles.delayed]\nprogram = './LocalNotes.exe'\ntool = 'notes'\nargs = ['--delayed-tint']\n"
            ),
        )
        .unwrap();
        cli(root, &["record", "--profile", "tint", "--id", "ready"], 0);
        cli(
            root,
            &["replay", "--baseline", "ready", "--build", "delayed"],
            0,
        );
    }
}

#[cfg(target_os = "linux")]
#[test]
fn missing_linux_session_and_unconfigured_wayland_keyboard_fail_before_launch() {
    let dir = fixture();
    for wayland in [false, true] {
        let mut cmd = executable();
        cmd.current_dir(dir.path())
            .env_remove("LA_DESKTOP_SESSION")
            .env_remove("DISPLAY")
            .env_remove("WAYLAND_DISPLAY")
            .env_remove("XDG_SESSION_TYPE")
            .env_remove("LA_WAYLAND_INPUT");
        if wayland {
            cmd.env("WAYLAND_DISPLAY", "wayland-0")
                .env("XDG_RUNTIME_DIR", dir.path());
        }
        let out = cmd
            .args(["record", "--profile", "linux", "--id", "blocked", "--json"])
            .output()
            .unwrap();
        assert_eq!(out.status.code(), Some(2));
        let reason = String::from_utf8_lossy(&out.stdout);
        assert!(
            reason.contains(if wayland {
                "LA_WAYLAND_INPUT"
            } else {
                "desktop capture unavailable"
            }),
            "{reason}"
        );
        assert!(!dir.path().join(".linux-anything/run-blocked.json").exists());
    }
}

#[test]
fn malformed_visual_observations_are_rejected() {
    let dir = fixture();
    let path = dir.path().join(DOCUMENT);
    let visual = include_str!("../examples/desktop/checks/visual.toml");
    fs::write(&path, visual).unwrap();
    cli(dir.path(), &["scenario", "check"], 0);
    for bad in [
        visual.replace("width = 8", "width = 0"),
        visual.replace("max_changed_pixels = 32", "max_changed_pixels = 288"),
        visual.replace("channel_tolerance = 4", "channel_tolerance = 255"),
        visual.replacen("role = \"window\"", "role = \"edit\"", 1),
    ] {
        assert_ne!(visual, bad);
        fs::write(&path, bad).unwrap();
        cli(dir.path(), &["scenario", "check"], 2);
    }
}
