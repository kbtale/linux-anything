use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Write},
    path::Path,
    process::{Command, Stdio},
};

const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");

fn run_cli(cwd: &Path, args: &[&str]) -> std::process::Output {
    Command::new(EXE)
        .current_dir(cwd)
        .args(args)
        .output()
        .unwrap()
}

struct ManagedSpec<'a> {
    name: &'a str,
    refs: &'a [&'a str],
    pinvokes: &'a [(&'a str, &'a str)],
    il_only: bool,
}

fn build_synthetic_dotnet_dll(spec: &ManagedSpec<'_>) -> Vec<u8> {
    let mut strings = vec![0u8];
    let mut intern = |s: &str| -> u16 {
        let off = strings.len() as u16;
        strings.extend_from_slice(s.as_bytes());
        strings.push(0);
        off
    };

    let mod_name = intern(&format!("{}.dll", spec.name));
    let mod_type = intern("<Module>");
    let main_type = intern("Bridge");
    let main_ns = intern(spec.name);
    let asm_name = intern(spec.name);

    let ref_offs: Vec<u16> = spec.refs.iter().map(|r| intern(r)).collect();

    let mut mod_refs: Vec<String> = Vec::new();
    let mut pinvoke_rows: Vec<(u16, u16, u16)> = Vec::new();
    for (lib, func) in spec.pinvokes {
        let mod_idx = if let Some(pos) = mod_refs.iter().position(|x| x == lib) {
            (pos + 1) as u16
        } else {
            mod_refs.push((*lib).to_string());
            mod_refs.len() as u16
        };
        let fn_off = intern(func);
        let m_row = (pinvoke_rows.len() + 1) as u16;
        pinvoke_rows.push((m_row, fn_off, mod_idx));
    }
    let mod_ref_offs: Vec<u16> = mod_refs.iter().map(|m| intern(m)).collect();

    while !strings.len().is_multiple_of(4) {
        strings.push(0);
    }

    let mut valid: u64 = (1u64 << 0x00) | (1u64 << 0x02) | (1u64 << 0x20);
    if !pinvoke_rows.is_empty() {
        valid |= (1u64 << 0x06) | (1u64 << 0x1A) | (1u64 << 0x1C);
    }
    if !ref_offs.is_empty() {
        valid |= 1u64 << 0x23;
    }

    let mut tbl = Vec::new();
    tbl.extend_from_slice(&[0u8, 0, 2, 0, 0, 1, 0, 0]);
    tbl.extend_from_slice(&valid.to_le_bytes());
    tbl.extend_from_slice(&0u64.to_le_bytes());

    tbl.extend_from_slice(&1u32.to_le_bytes()); // Module
    tbl.extend_from_slice(&2u32.to_le_bytes()); // TypeDef
    if !pinvoke_rows.is_empty() {
        tbl.extend_from_slice(&(pinvoke_rows.len() as u32).to_le_bytes()); // MethodDef
        tbl.extend_from_slice(&(mod_ref_offs.len() as u32).to_le_bytes()); // ModuleRef
        tbl.extend_from_slice(&(pinvoke_rows.len() as u32).to_le_bytes()); // ImplMap
    }
    tbl.extend_from_slice(&1u32.to_le_bytes()); // Assembly
    if !ref_offs.is_empty() {
        tbl.extend_from_slice(&(ref_offs.len() as u32).to_le_bytes()); // AssemblyRef
    }

    // Module
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&mod_name.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());

    // TypeDef
    tbl.extend_from_slice(&0u32.to_le_bytes());
    tbl.extend_from_slice(&mod_type.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());

    tbl.extend_from_slice(&0x0010_0001u32.to_le_bytes());
    tbl.extend_from_slice(&main_type.to_le_bytes());
    tbl.extend_from_slice(&main_ns.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());

    // MethodDef
    for &(_, fn_off, _) in &pinvoke_rows {
        tbl.extend_from_slice(&0u32.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&0x2006u16.to_le_bytes());
        tbl.extend_from_slice(&fn_off.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&1u16.to_le_bytes());
    }

    // ModuleRef
    for &off in &mod_ref_offs {
        tbl.extend_from_slice(&off.to_le_bytes());
    }

    // ImplMap
    for &(m_row, fn_off, mod_idx) in &pinvoke_rows {
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&((m_row << 1) | 1).to_le_bytes());
        tbl.extend_from_slice(&fn_off.to_le_bytes());
        tbl.extend_from_slice(&mod_idx.to_le_bytes());
    }

    // Assembly
    tbl.extend_from_slice(&0x8004u32.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u32.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&asm_name.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());

    // AssemblyRef
    for &off in &ref_offs {
        tbl.extend_from_slice(&1u16.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&0u32.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&off.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
        tbl.extend_from_slice(&0u16.to_le_bytes());
    }

    while !tbl.len().is_multiple_of(4) {
        tbl.push(0);
    }

    let guid_heap = [0u8; 16];
    let blob_heap = [0u8; 4];
    let ver = b"v4.0.30319\0\0";

    let mut md_hdr = Vec::new();
    md_hdr.extend_from_slice(b"BSJB");
    md_hdr.extend_from_slice(&1u16.to_le_bytes());
    md_hdr.extend_from_slice(&1u16.to_le_bytes());
    md_hdr.extend_from_slice(&0u32.to_le_bytes());
    md_hdr.extend_from_slice(&(ver.len() as u32).to_le_bytes());
    md_hdr.extend_from_slice(ver);
    md_hdr.extend_from_slice(&0u16.to_le_bytes());
    md_hdr.extend_from_slice(&4u16.to_le_bytes());

    let s1 = b"#~\0\0";
    let s2 = b"#Strings\0\0\0\0";
    let s3 = b"#GUID\0\0\0";
    let s4 = b"#Blob\0\0\0";
    let off1 = (md_hdr.len() + 8 + s1.len() + 8 + s2.len() + 8 + s3.len() + 8 + s4.len()) as u32;
    let off2 = off1 + tbl.len() as u32;
    let off3 = off2 + strings.len() as u32;
    let off4 = off3 + guid_heap.len() as u32;

    md_hdr.extend_from_slice(&off1.to_le_bytes());
    md_hdr.extend_from_slice(&(tbl.len() as u32).to_le_bytes());
    md_hdr.extend_from_slice(s1);
    md_hdr.extend_from_slice(&off2.to_le_bytes());
    md_hdr.extend_from_slice(&(strings.len() as u32).to_le_bytes());
    md_hdr.extend_from_slice(s2);
    md_hdr.extend_from_slice(&off3.to_le_bytes());
    md_hdr.extend_from_slice(&(guid_heap.len() as u32).to_le_bytes());
    md_hdr.extend_from_slice(s3);
    md_hdr.extend_from_slice(&off4.to_le_bytes());
    md_hdr.extend_from_slice(&(blob_heap.len() as u32).to_le_bytes());
    md_hdr.extend_from_slice(s4);

    let mut md = md_hdr;
    md.extend_from_slice(&tbl);
    md.extend_from_slice(&strings);
    md.extend_from_slice(&guid_heap);
    md.extend_from_slice(&blob_heap);

    let mut cor20 = [0u8; 72];
    cor20[0..4].copy_from_slice(&72u32.to_le_bytes());
    cor20[4..6].copy_from_slice(&2u16.to_le_bytes());
    cor20[6..8].copy_from_slice(&5u16.to_le_bytes());
    cor20[8..12].copy_from_slice(&0x1100u32.to_le_bytes());
    cor20[12..16].copy_from_slice(&(md.len() as u32).to_le_bytes());
    let cor_flags: u32 = if spec.il_only { 1 } else { 0 };
    cor20[16..20].copy_from_slice(&cor_flags.to_le_bytes());

    let mut text = vec![0u8; 0x100];
    text[..72].copy_from_slice(&cor20);
    text.extend_from_slice(&md);
    let align = (text.len() + 0x1FF) & !0x1FF;
    text.resize(align, 0);

    let mut dos = [0u8; 0x80];
    dos[0..2].copy_from_slice(b"MZ");
    dos[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let mut coff = [0u8; 20];
    coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    coff[2..4].copy_from_slice(&1u16.to_le_bytes());
    coff[16..18].copy_from_slice(&0xF0u16.to_le_bytes());
    coff[18..20].copy_from_slice(&0x2022u16.to_le_bytes());

    let mut opt = [0u8; 0xF0];
    opt[0..2].copy_from_slice(&0x20Bu16.to_le_bytes());
    opt[24..32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
    opt[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
    opt[36..40].copy_from_slice(&0x200u32.to_le_bytes());
    opt[108..112].copy_from_slice(&16u32.to_le_bytes());
    opt[112 + 14 * 8..112 + 14 * 8 + 4].copy_from_slice(&0x1000u32.to_le_bytes());
    opt[112 + 14 * 8 + 4..112 + 14 * 8 + 8].copy_from_slice(&72u32.to_le_bytes());

    let mut sec = [0u8; 40];
    sec[0..5].copy_from_slice(b".text");
    sec[8..12].copy_from_slice(&(text.len() as u32).to_le_bytes());
    sec[12..16].copy_from_slice(&0x1000u32.to_le_bytes());
    sec[16..20].copy_from_slice(&(text.len() as u32).to_le_bytes());
    sec[20..24].copy_from_slice(&0x200u32.to_le_bytes());
    sec[36..40].copy_from_slice(&0x6000_0020u32.to_le_bytes());

    let mut hdr = Vec::with_capacity(0x200);
    hdr.extend_from_slice(&dos);
    hdr.extend_from_slice(b"PE\0\0");
    hdr.extend_from_slice(&coff);
    hdr.extend_from_slice(&opt);
    hdr.extend_from_slice(&sec);
    hdr.resize(0x200, 0);
    hdr.extend_from_slice(&text);
    hdr
}

fn call_mcp_session(cwd: &Path, extra_args: &[&str], requests: &[Value]) -> Vec<Value> {
    let mut child = Command::new(EXE)
        .current_dir(cwd)
        .arg("mcp")
        .args(extra_args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut stdin = child.stdin.take().unwrap();
    let mut stdout = BufReader::new(child.stdout.take().unwrap());
    let mut replies = Vec::new();
    for req in requests {
        writeln!(stdin, "{req}").unwrap();
        stdin.flush().unwrap();
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap();
        replies.push(serde_json::from_str(&line).unwrap());
    }
    drop(stdin);
    assert!(child.wait().unwrap().success());
    replies
}

#[test]
fn dotnet_probe_extracts_failures_rejects_empty_and_enforces_gate_receipt() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let asm_dir = root.join("assemblies");
    fs::create_dir_all(&asm_dir).unwrap();
    fs::create_dir_all(root.join("scenarios")).unwrap();
    fs::create_dir_all(root.join("src")).unwrap();

    let core_bytes = build_synthetic_dotnet_dll(&ManagedSpec {
        name: "CoreEngine",
        refs: &["System.Runtime"],
        pinvokes: &[],
        il_only: true,
    });
    let ui_bytes = build_synthetic_dotnet_dll(&ManagedSpec {
        name: "DesktopUi",
        refs: &["System.Windows.Forms", "DevExpress.XtraEditors"],
        pinvokes: &[],
        il_only: true,
    });
    fs::write(asm_dir.join("CoreEngine.dll"), &core_bytes).unwrap();
    fs::write(asm_dir.join("DesktopUi.dll"), &ui_bytes).unwrap();

    // Verify tier filtering selects only Tier 1/2 by default.
    let sel_out = run_cli(
        root,
        &[
            "dotnet-probe",
            asm_dir.to_str().unwrap(),
            "--tiers",
            "tier1-2",
            "--json",
        ],
    );
    assert_eq!(sel_out.status.code(), Some(0));
    let sv: Value = serde_json::from_slice(&sel_out.stdout).unwrap();
    assert_eq!(sv["selected_count"], json!(1));
    assert_eq!(sv["selected"][0]["assembly_name"], json!("CoreEngine"));

    // Verify --emit-host produces a clean project with zero qualify stubs findings.
    let probe_dir = root.join("probe-host");
    let emit_out = run_cli(
        root,
        &[
            "dotnet-probe",
            asm_dir.to_str().unwrap(),
            "--emit-host",
            probe_dir.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(emit_out.status.code(), Some(0));
    assert!(probe_dir.join("CoreClrProbe.csproj").is_file());
    assert!(probe_dir.join("Program.cs").is_file());
    let stub_out = run_cli(
        root,
        &[
            "qualify",
            "stubs",
            "--project",
            probe_dir.to_str().unwrap(),
            "--fail-on-findings",
            "--json",
        ],
    );
    assert_eq!(
        stub_out.status.code(),
        Some(0),
        "emitted probe host must have 0 stub findings: {}",
        String::from_utf8_lossy(&stub_out.stdout)
    );

    fs::write(
        root.join("host_fail.py"),
        r#"import json, sys
print(json.dumps({
    "ok": False,
    "loaded_types": 0,
    "error": "Could not load file or assembly 'DevExpress.Data, Version=24.1.0.0'. Could not load type 'Core.MissingType'. Unable to load shared library 'rlm1234.dll'."
}))
sys.exit(1)
"#,
    )
    .unwrap();
    fs::write(
        root.join("host_empty.py"),
        r#"import json
print(json.dumps({"ok": True, "loaded_types": []}))
"#,
    )
    .unwrap();
    fs::write(
        root.join("host_ok.py"),
        r#"import hashlib, json, pathlib, sys
def sha(name):
    return hashlib.sha256(pathlib.Path(name).read_bytes()).hexdigest()
print(json.dumps({"ok": True, "outcome": "inspected", "loaded_types": ["CoreEngine.Bridge"],
    "attestation": {"schema_version": 2, "assembly_sha256": sha(sys.argv[1]), "host_sha256": sha(__file__), "runtime": sys.version}}))
"#,
    )
    .unwrap();

    let fail_out = run_cli(
        root,
        &[
            "dotnet-probe",
            asm_dir.to_str().unwrap(),
            "--tiers",
            "tier1-2",
            "--verify-host",
            &format!("python {}", root.join("host_fail.py").display()),
            "--json",
        ],
    );
    assert_eq!(fail_out.status.code(), Some(1));
    let fv: Value = serde_json::from_slice(&fail_out.stdout).unwrap();
    assert_eq!(fv["verification"]["passed"], json!(false));
    assert!(
        fv["verification"]["missing_assemblies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "DevExpress.Data, Version=24.1.0.0"),
        "{fv}"
    );
    assert!(
        fv["verification"]["missing_types"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "Core.MissingType"),
        "{fv}"
    );
    assert!(
        fv["verification"]["missing_pinvokes"]
            .as_array()
            .unwrap()
            .iter()
            .any(|v| v == "rlm1234.dll"),
        "{fv}"
    );

    assert!(fv["verification"]["results"][0]["error"].as_str().unwrap().contains("DevExpress.Data"));
    for response in ["", "invalid", "{}", r#"{"ok":true}"#, r#"{"loaded_types":1}"#, r#"{"ok":true,"loaded_types":[null]}"#] {
        fs::write(root.join("invalid.py"), format!("print('{response}')")).unwrap();
        let result = run_cli(root, &[
            "dotnet-probe", asm_dir.to_str().unwrap(), "--verify-host", "python invalid.py", "--json",
        ]);
        assert_eq!(result.status.code(), Some(1));
        let parsed: Value = serde_json::from_slice(&result.stdout).unwrap();
        assert_eq!(parsed["verification"]["loaded_count"], 0);
        assert_eq!(parsed["verification"]["passed"], false);
    }

    let empty_out = run_cli(
        root,
        &[
            "dotnet-probe",
            asm_dir.to_str().unwrap(),
            "--tiers",
            "tier1-2",
            "--verify-host",
            &format!("python {}", root.join("host_empty.py").display()),
            "--json",
        ],
    );
    assert_eq!(empty_out.status.code(), Some(1));
    let ev: Value = serde_json::from_slice(&empty_out.stdout).unwrap();
    assert_eq!(ev["verification"]["passed"], json!(false));
    assert!(
        ev["verification"]["results"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("0 loaded types"),
        "{ev}"
    );

    // Wire up minimal workspace to test gate enforcement & tamper rejection.
    fs::write(
        root.join("src/app.py"),
        "import sys\nsys.stdout.reconfigure(newline='\\n')\nprint('ok=1')\n",
    )
    .unwrap();
    fs::write(
        root.join("linux-anything.toml"),
        r#"[profiles.original]
tool = "app"
program = "python"
script = "src/app.py"

[profiles.linux]
tool = "app"
program = "python"
script = "src/app.py"
"#,
    )
    .unwrap();
    fs::write(
        root.join("migration.toml"),
        r#"[tasks.core-engine]
files = ["src/app.py"]
assemblies_dir = "assemblies"
min_assemblies_loaded = 1
"#,
    )
    .unwrap();
    fs::write(
        root.join("scenarios/core-engine.toml"),
        r#"id = "core-engine.ok"
capability = "core-engine"
required = true
observers = ["process"]

[[steps]]
run = ["app"]
expect_exit = 0
expect_stdout = "ok=1\n"
"#,
    )
    .unwrap();

    assert_eq!(run_cli(root, &["plan", "--json"]).status.code(), Some(0));
    assert_eq!(
        run_cli(root, &["record", "--profile", "original", "--id", "base", "--json"])
            .status
            .code(),
        Some(0)
    );
    assert_eq!(
        run_cli(
            root,
            &[
                "replay",
                "--baseline",
                "base",
                "--build",
                "linux",
                "--id",
                "r1",
                "--json"
            ]
        )
        .status
        .code(),
        Some(0)
    );

    // Missing receipt must fail gate.
    assert_ne!(
        run_cli(root, &["gate", "--run", "r1", "--json"])
            .status
            .code(),
        Some(0)
    );

    let proof_path = root.join(".linux-anything/coreclr-verification.json");
    let ok_out = run_cli(
        root,
        &[
            "dotnet-probe",
            asm_dir.to_str().unwrap(),
            "--tiers",
            "tier1-2",
            "--verify-host",
            &format!("python {}", root.join("host_ok.py").display()),
            "--save-proof",
            proof_path.to_str().unwrap(),
            "--json",
        ],
    );
    assert_eq!(
        ok_out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&ok_out.stderr)
    );
    let ov: Value = serde_json::from_slice(&ok_out.stdout).unwrap();
    assert_eq!(ov["verification"]["passed"], json!(true));
    assert_eq!(ov["verification"]["loaded_count"], json!(1));
    assert!(proof_path.is_file());

    // Gate passes when SHA-256 matches.
    let good_gate = run_cli(root, &["gate", "--run", "r1", "--json"]);
    assert_eq!(
        good_gate.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&good_gate.stderr)
    );

    let good = fs::read(&proof_path).unwrap();
    let mut duplicate: Value = serde_json::from_slice(&good).unwrap();
    let item = duplicate["results"][0].clone();
    duplicate["results"].as_array_mut().unwrap().push(item);
    duplicate["total_tested"] = json!(2);
    duplicate["loaded_count"] = json!(2);
    fs::write(&proof_path, serde_json::to_vec(&duplicate).unwrap()).unwrap();
    assert!(!run_cli(root, &["gate", "--run", "r1", "--json"]).status.success());
    fs::write(&proof_path, &good).unwrap();
    fs::write(asm_dir.join("Added.dll"), &core_bytes).unwrap();
    let incomplete = run_cli(root, &["gate", "--run", "r1", "--json"]);
    assert!(!incomplete.status.success());
    assert!(String::from_utf8_lossy(&incomplete.stderr).contains("missing required"));
    fs::remove_file(asm_dir.join("Added.dll")).unwrap();

    let mut tampered = core_bytes;
    tampered.push(0xAA);
    fs::write(asm_dir.join("CoreEngine.dll"), tampered).unwrap();
    let bad_gate = run_cli(root, &["gate", "--run", "r1", "--json"]);
    assert_ne!(bad_gate.status.code(), Some(0));
    assert!(
        String::from_utf8_lossy(&bad_gate.stderr).contains("stale receipt"),
        "{}",
        String::from_utf8_lossy(&bad_gate.stderr)
    );
}

#[test]
fn scenario_scaffold_from_ingest_produces_valid_contracts_and_respects_overwrite() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let report_path = root.join("ingest.json");
    let report = json!({
        "schema_version": 1,
        "input": "ExampleApp",
        "strategy": "Framework / Runtime Migration",
        "findings": [
            { "rule": "win.graphics_managed", "capability": "graphics", "artifact": "ExampleApp.dll" }
        ],
        "dotnet_closure": {
            "total_assemblies": 3,
            "portable_percent": 33.33,
            "tier_counts": {
                "tier1-portable-coreclr": 1,
                "tier2-pinvoke-shimmable": 1,
                "tier3-ui-shell": 1
            },
            "native_shims": [
                { "library": "d3d11.dll", "category": "graphics" }
            ],
            "ui_frameworks": ["DevExpress.XtraEditors"],
            "graphics_frameworks": ["SharpDX.Direct3D11"],
            "licensing_libraries": ["rlm"],
            "webview_frameworks": ["CefSharp"],
            "plugin_host_detected": true,
            "total_pinvokes": 5,
            "total_ui_traces": 3
        },
        "ui_traces": [
            { "ui_element": "Button", "ui_name": "Run Simulation", "event": "Click", "source": "MainForm.cs" },
            { "ui_element": "TextBox", "ui_name": "ModelName", "event": "TextChanged", "source": "MainForm.cs" },
            { "ui_element": "Label", "ui_name": "StatusText", "event": "Render", "source": "MainForm.cs" }
        ]
    });
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    let out = run_cli(
        root,
        &[
            "scenario",
            "scaffold",
            "--from-ingest",
            report_path.to_str().unwrap(),
            "--tool",
            "myapp",
            "--json",
        ],
    );
    assert_eq!(
        out.status.code(),
        Some(0),
        "stdout={} stderr={}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    let sv: Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(sv["status"], json!("scaffolded"));
    assert_eq!(sv["cases"], json!(8));

    let scenarios_dir = root.join("scenarios");
    for expected in [
        "core-engine.toml",
        "native-shims.toml",
        "graphics-render.toml",
        "plugin-host.toml",
        "webview.toml",
    ] {
        assert!(
            scenarios_dir.join(expected).is_file(),
            "missing scaffolded file {expected}"
        );
    }

    let check = run_cli(root, &["scenario", "check", "--json"]);
    assert_eq!(
        check.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&check.stderr)
    );
    let cv: Value = serde_json::from_slice(&check.stdout).unwrap();
    assert_eq!(cv["status"], json!("valid"));
    assert_eq!(cv["cases"], json!(8));

    // Must refuse overwrite without --overwrite.
    let no_ow = run_cli(
        root,
        &[
            "scenario",
            "scaffold",
            "--from-ingest",
            report_path.to_str().unwrap(),
            "--tool",
            "myapp",
            "--json",
        ],
    );
    assert_ne!(no_ow.status.code(), Some(0));

    // Succeeds with --overwrite.
    let ow = run_cli(
        root,
        &[
            "scenario",
            "scaffold",
            "--from-ingest",
            report_path.to_str().unwrap(),
            "--tool",
            "myapp",
            "--overwrite",
            "--json",
        ],
    );
    assert_eq!(ow.status.code(), Some(0));
}

#[test]
fn mcp_exposes_dotnet_probe_and_scenario_scaffold_with_gating() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let report_path = root.join("ingest.json");
    fs::write(
        &report_path,
        serde_json::to_vec(&json!({
            "schema_version": 1,
            "findings": [],
            "ui_traces": []
        }))
        .unwrap(),
    )
    .unwrap();

    // Read-only MCP hides execution flags and scenario-scaffold.
    let ro = call_mcp_session(
        root,
        &[],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
        ],
    );
    let ro_tools = ro[1]["result"]["tools"].as_array().unwrap();
    let ro_dp = ro_tools.iter().find(|t| t["name"] == "dotnet-probe").unwrap();
    assert!(ro_dp["inputSchema"]["properties"].get("tiers").is_some());
    assert!(
        ro_dp["inputSchema"]["properties"]
            .get("verify-host")
            .is_none()
    );
    assert!(
        ro_dp["inputSchema"]["properties"]
            .get("save-proof")
            .is_none()
    );
    assert!(!ro_tools.iter().any(|t| t["name"] == "scenario-scaffold"));

    // Execution-enabled MCP exposes full flags and enforces workspace-root confinement.
    let root_canon = root.canonicalize().unwrap();
    let rw = call_mcp_session(
        root,
        &[
            "--allow-execution",
            "--workspace-root",
            root_canon.to_str().unwrap(),
        ],
        &[
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}),
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({
                "jsonrpc": "2.0",
                "id": 3,
                "method": "tools/call",
                "params": {
                    "name": "scenario-scaffold",
                    "arguments": { "from-ingest": "../escape.json" }
                }
            }),
            json!({
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "scenario-scaffold",
                    "arguments": { "from-ingest": "ingest.json", "tool": "myapp" }
                }
            }),
        ],
    );
    let rw_tools = rw[1]["result"]["tools"].as_array().unwrap();
    let rw_dp = rw_tools.iter().find(|t| t["name"] == "dotnet-probe").unwrap();
    for flag in ["tiers", "verify-host", "min-loaded", "save-proof", "emit-host"] {
        assert!(rw_dp["inputSchema"]["properties"].get(flag).is_some(), "missing {flag}");
    }
    assert!(rw_tools.iter().any(|t| t["name"] == "scenario-scaffold"));

    // Traversal must be rejected.
    let traversal_rejected = rw[2]["result"]["isError"] == json!(true)
        || rw[2].get("error").is_some();
    assert!(traversal_rejected, "expected traversal rejection: {}", rw[2]);
    assert!(
        rw[2]["result"]["content"][0]["text"]
            .as_str()
            .unwrap_or("")
            .contains("traversal")
            || rw[2]["error"]["message"]
                .as_str()
                .unwrap_or("")
                .contains("traversal"),
        "expected traversal message: {}",
        rw[2]
    );

    // Valid in-root call succeeds and writes scenarios/.
    assert_eq!(rw[3]["result"]["isError"], json!(false), "{}", rw[3]);
    assert!(root.join("scenarios/smoke.toml").is_file());
}
