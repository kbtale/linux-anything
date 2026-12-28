use serde_json::Value;
use std::{fs, path::Path, process::Command};

fn cli() -> Command {
    Command::new(env!("CARGO_BIN_EXE_linux-anything"))
}
fn scan(dir: &Path, args: &[&str]) -> Value {
    let result = cli().args(args).arg(dir).arg("--json").output().unwrap();
    assert!(result.status.success(), "{:?}", result);
    serde_json::from_slice(&result.stdout).unwrap()
}
#[test]
fn preferences_have_targets_and_callers() {
    let a = scan(Path::new("examples/preferences"), &["analyze"]);
    assert_eq!(a["schema_version"], 1);
    assert_eq!(a["targets"].as_array().unwrap().len(), 2);
    for (api, caller) in [("RegSetKeyValueW", "wmain"), ("UserDefaults", "run")] {
        let f = a["findings"]
            .as_array()
            .unwrap()
            .iter()
            .find(|f| f["api"] == api && f["symbol"] == "saveTheme")
            .unwrap();
        assert_eq!(f["capability"], "preferences");
        assert_eq!(f["state"], "active");
        assert!(
            f["callers"]
                .as_array()
                .unwrap()
                .iter()
                .any(|c| c["symbol"] == caller),
            "{f}"
        );
    }
}
#[test]
fn analysis_is_read_only_and_distinguishes_branches() {
    let d = tempfile::tempdir().unwrap();
    fs::write(
        d.path().join("CMakeLists.txt"),
        "file(WRITE unexpected.txt BAD)\nadd_executable(tool main.cpp)",
    )
    .unwrap();
    fs::write(
        d.path().join("main.cpp"),
        concat!(
            "// RegOpenKeyExW();\n",
            r#"
const char* s = R"(CreateProcessW())";
void run(){
#if 0
    CreateFileW();
#elif defined(_WIN32)
    GetSystemPowerStatus(nullptr);
#elif defined(__linux__)
    epoll_create1(0);
#endif
#ifdef OPTIONAL
    LoadLibraryW(L"test");
#endif
}
"#
        ),
    )
    .unwrap();
    let args = ["analyze", "--platform", "windows"];
    let a = scan(d.path(), &args);
    assert_eq!(a, scan(d.path(), &args));
    assert_eq!(fs::read_dir(d.path()).unwrap().count(), 2);
    let fs = a["findings"].as_array().unwrap();
    assert_eq!(fs.len(), 4, "{fs:?}");
    for (name, state) in [
        ("CreateFileW", "disabled"),
        ("GetSystemPowerStatus", "active"),
        ("epoll_create1", "disabled"),
        ("LoadLibraryW", "conditional"),
    ] {
        assert!(
            fs.iter().any(|f| f["api"] == name && f["state"] == state),
            "{fs:?}"
        );
    }
    assert!(
        fs.iter()
            .any(|f| f["api"] == "epoll_create1" && f["linux_state"] == "active")
    );
}

#[test]
fn help_is_compact_and_grouped_while_hidden_commands_work() {
    let out = cli().arg("--help").output().unwrap();
    assert!(out.status.success(), "{out:?}");
    let help = String::from_utf8_lossy(&out.stdout);
    let line_count = help.lines().count();
    assert!(
        line_count <= 45,
        "expected compact top-level help (<= 45 lines), got {line_count}:\n{help}"
    );
    let core = [
        "setup", "init", "assess", "plan", "record", "replay", "diff", "gate", "mcp", "doctor",
    ];
    let mut prev = 0;
    for name in core {
        let needle = format!("  {name} ");
        let pos = help
            .find(&needle)
            .unwrap_or_else(|| panic!("missing core command '{name}' in:\n{help}"));
        assert!(pos >= prev, "core command '{name}' out of order in:\n{help}");
        prev = pos;
    }
    for group in [
        "Analysis & inspection",
        "Migration & agent workflow",
        "Scenarios, review & fuzzing",
        "Distribution & upstream sync",
        "Binary-only & qualification",
    ] {
        assert!(help.contains(group), "missing group '{group}' in:\n{help}");
    }
    for sub in ["qualify", "analyze", "recompile"] {
        let sub_out = cli().args([sub, "--help"]).output().unwrap();
        assert!(sub_out.status.success(), "{sub} --help failed: {sub_out:?}");
        let sub_help = String::from_utf8_lossy(&sub_out.stdout);
        assert!(
            sub_help.contains("Usage:"),
            "expected usage output for {sub} --help:\n{sub_help}"
        );
    }
}
