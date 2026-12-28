use serde_json::{Value, json};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn exe() -> std::ffi::OsString {
    std::env::var_os("LA_TEST_BINARY")
        .unwrap_or_else(|| env!("CARGO_BIN_EXE_linux-anything").into())
}

fn cli(cwd: &Path, args: &[&str], expected: i32) -> Value {
    let out = Command::new(exe())
        .current_dir(cwd)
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
fn build_flag_exposes_hidden_windows_dependency_and_plugin() {
    let abi_dir = Path::new("examples/abi");
    let off = cli(abi_dir, &["analyze", "."], 0);
    assert!(
        off["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "RegOpenKeyExW" && f["state"] == "conditional"),
        "{off}"
    );
    assert!(
        off["runtime_plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["library"] == "libaudit_plugin.so" && p["state"] == "conditional")
    );

    let on = cli(
        abi_dir,
        &[
            "analyze",
            ".",
            "-D",
            "USE_WIN_AUDIT=1",
            "-D",
            "USE_AUDIT_PLUGIN=1",
        ],
        0,
    );
    assert!(
        on["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "RegOpenKeyExW" && f["state"] == "active"),
        "{on}"
    );
    assert!(
        on["runtime_plugins"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p["library"] == "libaudit_plugin.so"
                && p["api"] == "dlopen"
                && p["state"] == "active"),
        "{on}"
    );

    let ledger = on["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "ledger")
        .unwrap();
    assert!(
        ledger["generated_sources"]
            .as_array()
            .unwrap()
            .contains(&json!("generated/version.h"))
    );
    let cli_target = on["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "ledger_cli")
        .unwrap();
    assert!(
        cli_target["linker_inputs"]
            .as_array()
            .unwrap()
            .contains(&json!("ledger"))
    );

    let undef = cli(
        abi_dir,
        &[
            "analyze",
            ".",
            "-U",
            "USE_WIN_AUDIT",
            "-U",
            "USE_AUDIT_PLUGIN",
        ],
        0,
    );
    assert!(
        undef["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "RegOpenKeyExW" && f["state"] == "disabled")
    );
    assert!(undef["runtime_plugins"].as_array().unwrap().is_empty());
}

#[test]
fn build_systems_compile_commands_sln_meson_and_make() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    fs::write(
        root.join("app.c"),
        "#if ENABLE_LEGACY_API\nvoid run(void) { RegOpenKeyExW(0,0,0,0,0); }\n#endif\n",
    )
    .unwrap();
    fs::write(
        root.join("CMakeLists.txt"),
        "option(ENABLE_LEGACY_API \"legacy\" ON)\nadd_executable(cmake_app app.c)\nadd_custom_command(OUTPUT gen.c COMMAND echo hi)\n",
    )
    .unwrap();
    let cmake_rep = cli(root, &["analyze", "."], 0);
    assert!(
        cmake_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "RegOpenKeyExW" && f["state"] == "active"),
        "{cmake_rep}"
    );
    assert!(
        cmake_rep["targets"][0]["generated_sources"]
            .as_array()
            .unwrap()
            .contains(&json!("gen.c"))
    );

    let cc_dir = tempfile::tempdir().unwrap();
    fs::write(
        cc_dir.path().join("mod.c"),
        "#if HIDDEN_FLAG == 2\nvoid f(void) { CreateFileW(); }\n#endif\n",
    )
    .unwrap();
    fs::write(
        cc_dir.path().join("compile_commands.json"),
        serde_json::to_string(&json!([{
            "directory": cc_dir.path().to_str().unwrap(),
            "file": "mod.c",
            "command": "cc -DHIDDEN_FLAG=2 -Iinclude -lfoo -fpack-struct=1 -c mod.c"
        }]))
        .unwrap(),
    )
    .unwrap();
    let cc_rep = cli(cc_dir.path(), &["analyze", "."], 0);
    assert!(
        cc_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "CreateFileW" && f["state"] == "active"),
        "{cc_rep}"
    );

    let sln_dir = tempfile::tempdir().unwrap();
    fs::write(
        sln_dir.path().join("App.sln"),
        "Project(\"{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}\") = \"Core\", \"Core.vcxproj\", \"{11111111-1111-1111-1111-111111111111}\"\nEndProject\nProject(\"{8BC9CEB8-8B4A-11D0-8D11-00A0C91BC942}\") = \"Shell\", \"Shell.vcxproj\", \"{22222222-2222-2222-2222-222222222222}\"\nProjectSection(ProjectDependencies) = postProject\n{11111111-1111-1111-1111-111111111111} = {11111111-1111-1111-1111-111111111111}\nEndProjectSection\nEndProject\n",
    )
    .unwrap();
    fs::write(
        sln_dir.path().join("Core.vcxproj"),
        "<Project><ItemGroup><ClCompile Include=\"core.c\"/></ItemGroup><ItemDefinitionGroup><ClCompile><PreprocessorDefinitions>USE_CORE_WIN=1;%(PreprocessorDefinitions)</PreprocessorDefinitions></ClCompile></ItemDefinitionGroup></Project>",
    )
    .unwrap();
    fs::write(
        sln_dir.path().join("Shell.vcxproj"),
        "<Project><ItemGroup><ClCompile Include=\"shell.c\"/></ItemGroup><ItemDefinitionGroup><Link><AdditionalDependencies>ws2_32.lib</AdditionalDependencies></Link></ItemDefinitionGroup></Project>",
    )
    .unwrap();
    fs::write(
        sln_dir.path().join("core.c"),
        "#ifdef USE_CORE_WIN\nvoid c(void) { WSAStartup(); }\n#endif\n",
    )
    .unwrap();
    fs::write(
        sln_dir.path().join("shell.c"),
        "int main(void) { return 0; }\n",
    )
    .unwrap();
    let sln_rep = cli(sln_dir.path(), &["analyze", "."], 0);
    let shell = sln_rep["targets"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "Shell")
        .unwrap();
    assert!(shell["links"].as_array().unwrap().contains(&json!("Core")));
    assert!(
        shell["linker_inputs"]
            .as_array()
            .unwrap()
            .contains(&json!("ws2_32.lib"))
    );
    assert!(
        sln_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "WSAStartup" && f["state"] == "active")
    );

    let meson_dir = tempfile::tempdir().unwrap();
    fs::write(
        meson_dir.path().join("meson.build"),
        "project('m', 'c')\nconfigure_file(input: 'cfg.in', output: 'cfg.h')\ndep = dependency('threads')\nexecutable('mapp', 'main.c', c_args: ['-DMESON_WIN=1', '-Iinc'])\n",
    )
    .unwrap();
    fs::write(
        meson_dir.path().join("main.c"),
        "#ifdef MESON_WIN\nint main(void) { GetLastError(); return 0; }\n#endif\n",
    )
    .unwrap();
    let m_rep = cli(meson_dir.path(), &["analyze", "."], 0);
    assert_eq!(m_rep["targets"][0]["name"], "mapp");
    assert!(
        m_rep["targets"][0]["generated_sources"]
            .as_array()
            .unwrap()
            .contains(&json!("cfg.h"))
    );
    assert!(
        m_rep["targets"][0]["links"]
            .as_array()
            .unwrap()
            .contains(&json!("threads"))
    );
    assert!(
        m_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "GetLastError" && f["state"] == "active")
    );

    let make_dir = tempfile::tempdir().unwrap();
    fs::write(
        make_dir.path().join("Makefile"),
        "BASE = -DMAKE_WIN=1\nCFLAGS := $(BASE) -Isrc\nLDLIBS += -ldl\napp: main.c gen.h\n\tcc $(CFLAGS) main.c $(LDLIBS)\ngen.h:\n\techo hi\n",
    )
    .unwrap();
    fs::write(
        make_dir.path().join("main.c"),
        "#ifdef MAKE_WIN\nint main(void) { SetLastError(0); return 0; }\n#endif\n",
    )
    .unwrap();
    let mk_rep = cli(make_dir.path(), &["analyze", "."], 0);
    assert!(
        mk_rep["targets"][0]["linker_inputs"]
            .as_array()
            .unwrap()
            .contains(&json!("-ldl"))
    );
    assert!(
        mk_rep["targets"][0]["generated_sources"]
            .as_array()
            .unwrap()
            .contains(&json!("gen.h"))
    );
    assert!(
        mk_rep["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "SetLastError" && f["state"] == "active")
    );
}

#[test]
fn abi_detects_llp64_lp64_and_external_caller_mismatches() {
    let dir = Path::new("examples/abi");

    let ok = cli(dir, &["abi", "ledger.h", "--caller", "caller_good.py"], 0);
    assert_eq!(ok["status"], "compatible");
    assert_eq!(ok["mismatches"].as_array().unwrap().len(), 0);

    let bad_caller = cli(dir, &["abi", "ledger.h", "--caller", "caller_bad.py"], 1);
    assert_eq!(bad_caller["status"], "mismatch");
    assert!(
        bad_caller["mismatches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["kind"] == "caller-library-field" && m["field"] == "cents")
    );

    let bad_long = cli(dir, &["abi", "ledger.h", "-D", "BROKEN_ABI_LONG=1"], 1);
    assert_eq!(bad_long["status"], "mismatch");
    assert!(
        bad_long["mismatches"]
            .as_array()
            .unwrap()
            .iter()
            .any(|m| m["kind"] == "cross-abi-size" && m["struct_name"] == "LedgerRecord")
    );

    let tmp = tempfile::tempdir().unwrap();
    fs::write(
        tmp.path().join("lib.h"),
        "struct Packet {\n    uint8_t tag;\n    uint32_t value;\n};\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("bad.rs"),
        "#[repr(C, packed(1))]\nstruct Packet {\n    tag: u8,\n    value: u32,\n}\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("good.rs"),
        "#[repr(C)]\nstruct Packet {\n    tag: u8,\n    value: u32,\n}\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("bad.cs"),
        "[StructLayout(LayoutKind.Sequential, Pack = 1)]\nstruct Packet {\n    public byte tag;\n    public uint value;\n}\n",
    )
    .unwrap();
    fs::write(
        tmp.path().join("good.cs"),
        "[StructLayout(LayoutKind.Sequential)]\nstruct Packet {\n    public byte tag;\n    public uint value;\n}\n",
    )
    .unwrap();

    cli(tmp.path(), &["abi", "lib.h", "--caller", "bad.rs"], 1);
    cli(tmp.path(), &["abi", "lib.h", "--caller", "good.rs"], 0);
    cli(tmp.path(), &["abi", "lib.h", "--caller", "bad.cs"], 1);
    cli(tmp.path(), &["abi", "lib.h", "--caller", "good.cs"], 0);
}

#[test]
fn doctor_publishes_all_32_language_depths_and_mcp_exposes_abi() {
    let tmp = tempfile::tempdir().unwrap();
    let doc = cli(tmp.path(), &["doctor"], 0);
    let langs = doc["languages"].as_array().unwrap();
    assert_eq!(langs.len(), 32);
    for l in langs {
        assert!(!l["parsing"].as_str().unwrap().is_empty());
        assert!(!l["symbol_resolution"].as_str().unwrap().is_empty());
        assert!(!l["build_integration"].as_str().unwrap().is_empty());
        assert!(!l["runtime_verification"].as_str().unwrap().is_empty());
    }

    let mut child = Command::new(exe())
        .arg("mcp")
        .current_dir(Path::new("examples/abi"))
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    for req in [
        json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}}),
        json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"abi","arguments":{"library":"ledger.h","caller":"caller_good.py"}}}),
        json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"analyze","arguments":{"define":"USE_WIN_AUDIT=1"}}}),
    ] {
        writeln!(stdin, "{req}").unwrap();
    }
    drop(stdin);
    let out = child.wait_with_output().unwrap();
    let rows: Vec<Value> = String::from_utf8(out.stdout)
        .unwrap()
        .lines()
        .map(|l| serde_json::from_str(l).unwrap())
        .collect();
    assert_eq!(rows[1]["result"]["isError"], false);
    assert_eq!(
        rows[1]["result"]["structuredContent"]["status"],
        "compatible"
    );
    assert_eq!(rows[2]["result"]["isError"], false);
    assert!(
        rows[2]["result"]["structuredContent"]["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "RegOpenKeyExW" && f["state"] == "active")
    );
}
