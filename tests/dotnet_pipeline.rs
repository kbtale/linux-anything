use serde_json::{Value, json};
use std::{
    fs,
    io::{BufRead, BufReader, Cursor, Write},
    path::Path,
    process::{Command, Stdio},
};

const EXE: &str = env!("CARGO_BIN_EXE_linux-anything");

fn cli(cwd: &Path, args: &[&str], expected: i32) -> Value {
    let out = Command::new(EXE)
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

    // Row counts in table-ID order.
    tbl.extend_from_slice(&1u32.to_le_bytes()); // 0x00 Module
    tbl.extend_from_slice(&2u32.to_le_bytes()); // 0x02 TypeDef
    if !pinvoke_rows.is_empty() {
        tbl.extend_from_slice(&(pinvoke_rows.len() as u32).to_le_bytes()); // 0x06 MethodDef
        tbl.extend_from_slice(&(mod_ref_offs.len() as u32).to_le_bytes()); // 0x1A ModuleRef
        tbl.extend_from_slice(&(pinvoke_rows.len() as u32).to_le_bytes()); // 0x1C ImplMap
    }
    tbl.extend_from_slice(&1u32.to_le_bytes()); // 0x20 Assembly
    if !ref_offs.is_empty() {
        tbl.extend_from_slice(&(ref_offs.len() as u32).to_le_bytes()); // 0x23 AssemblyRef
    }

    // 0x00 Module (10 bytes)
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&mod_name.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());

    // 0x02 TypeDef (14 bytes each)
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

    // 0x06 MethodDef (14 bytes each)
    for &(_, fn_off, _) in &pinvoke_rows {
        tbl.extend_from_slice(&0u32.to_le_bytes()); // RVA
        tbl.extend_from_slice(&0u16.to_le_bytes()); // ImplFlags
        tbl.extend_from_slice(&0x2006u16.to_le_bytes()); // Flags (PinvokeImpl | Static | Public)
        tbl.extend_from_slice(&fn_off.to_le_bytes()); // Name
        tbl.extend_from_slice(&0u16.to_le_bytes()); // Signature
        tbl.extend_from_slice(&1u16.to_le_bytes()); // ParamList
    }

    // 0x1A ModuleRef (2 bytes each)
    for &off in &mod_ref_offs {
        tbl.extend_from_slice(&off.to_le_bytes());
    }

    // 0x1C ImplMap (8 bytes each)
    for &(m_row, fn_off, mod_idx) in &pinvoke_rows {
        tbl.extend_from_slice(&0u16.to_le_bytes()); // MappingFlags
        tbl.extend_from_slice(&((m_row << 1) | 1).to_le_bytes()); // MemberForwarded (MethodDef)
        tbl.extend_from_slice(&fn_off.to_le_bytes()); // ImportName
        tbl.extend_from_slice(&mod_idx.to_le_bytes()); // ImportScope
    }

    // 0x20 Assembly (22 bytes)
    tbl.extend_from_slice(&0x8004u32.to_le_bytes());
    tbl.extend_from_slice(&1u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&0u32.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());
    tbl.extend_from_slice(&asm_name.to_le_bytes());
    tbl.extend_from_slice(&0u16.to_le_bytes());

    // 0x23 AssemblyRef (20 bytes each)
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
    // DataDirectory[14] = CLR runtime header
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

fn write_enterprise_fixture(dir: &Path) {
    fs::create_dir_all(dir).unwrap();
    fs::write(
        dir.join("SimEngine.dll"),
        build_synthetic_dotnet_dll(&ManagedSpec {
            name: "SimEngine",
            refs: &["System.Runtime"],
            pinvokes: &[],
            il_only: true,
        }),
    )
    .unwrap();
    fs::write(
        dir.join("SimLicense.dll"),
        build_synthetic_dotnet_dll(&ManagedSpec {
            name: "SimLicense",
            refs: &["SimEngine"],
            pinvokes: &[
                ("rlm1502.dll", "rlm_checkout"),
                ("advapi32.dll", "RegOpenKeyExW"),
            ],
            il_only: true,
        }),
    )
    .unwrap();
    fs::write(
        dir.join("SimShell.dll"),
        build_synthetic_dotnet_dll(&ManagedSpec {
            name: "SimShell",
            refs: &[
                "SimEngine",
                "System.Windows.Forms",
                "DevExpress.XtraBars.v24.1",
                "CefSharp.Wpf",
            ],
            pinvokes: &[],
            il_only: true,
        }),
    )
    .unwrap();
    fs::write(
        dir.join("SimViewport.dll"),
        build_synthetic_dotnet_dll(&ManagedSpec {
            name: "SimViewport",
            refs: &["SimEngine", "SharpDX.Direct3D11"],
            pinvokes: &[
                ("d3d11.dll", "D3D11CreateDevice"),
                ("dxgi.dll", "CreateDXGIFactory1"),
            ],
            il_only: true,
        }),
    )
    .unwrap();
    fs::write(
        dir.join("SimGlue.dll"),
        build_synthetic_dotnet_dll(&ManagedSpec {
            name: "SimGlue",
            refs: &["SimShell"],
            pinvokes: &[],
            il_only: true,
        }),
    )
    .unwrap();
}

#[test]
fn dotnet_closure_partitions_four_tiers_and_transitive_blockers() {
    let tmp = tempfile::tempdir().unwrap();
    write_enterprise_fixture(tmp.path());

    let report = cli(tmp.path(), &["ingest", "."], 0);
    let cl = &report["dotnet_closure"];
    assert_eq!(cl["total_assemblies"], 5, "{report}");
    assert_eq!(cl["tier_counts"]["tier1-portable-coreclr"], 2, "{cl}");
    assert_eq!(cl["tier_counts"]["tier2-pinvoke-shimmable"], 1, "{cl}");
    assert_eq!(cl["tier_counts"]["tier3-ui-shell"], 1, "{cl}");
    assert_eq!(cl["tier_counts"]["tier4-native-gpu"], 1, "{cl}");
    assert_eq!(cl["portable_percent"], 40.0, "{cl}");

    let glue = cl["assemblies"]
        .as_array()
        .unwrap()
        .iter()
        .find(|a| a["assembly_name"] == "SimGlue")
        .unwrap();
    assert!(
        glue["transitive_blockers"]
            .as_array()
            .unwrap()
            .iter()
            .any(|b| b == "SimShell (tier3-ui-shell)"),
        "{glue}"
    );

    let shims = cl["native_shims"].as_array().unwrap();
    let has_shim = |lib: &str, target_part: &str| {
        shims.iter().any(|s| {
            s["library"] == lib
                && s["suggested_linux_target"]
                    .as_str()
                    .unwrap_or("")
                    .contains(target_part)
        })
    };
    assert!(has_shim("rlm1502.dll", "librlm.so"), "{shims:?}");
    assert!(has_shim("d3d11.dll", "libdxvk_d3d11.so"), "{shims:?}");
    assert!(has_shim("dxgi.dll", "libdxvk_dxgi.so"), "{shims:?}");
    assert!(has_shim("advapi32.dll", "libla_shim_advapi32.so"), "{shims:?}");

    let rules: Vec<&str> = report["findings"]
        .as_array()
        .unwrap()
        .iter()
        .filter_map(|f| f["rule"].as_str())
        .collect();
    for expected in [
        "win.winforms_suite",
        "win.graphics_managed",
        "win.licensing",
        "win.webview",
        "win.registry",
        "win.window",
    ] {
        assert!(
            rules.contains(&expected),
            "missing rule {expected} in {rules:?}"
        );
    }
}

#[test]
fn plan_from_ingest_builds_layered_dag_and_bridge_emits_dllimport_resolver() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("app");
    let ws = tmp.path().join("workspace");
    fs::create_dir_all(&ws).unwrap();
    write_enterprise_fixture(&app_dir);

    let report = cli(&app_dir, &["ingest", "."], 0);
    let report_path = tmp.path().join("ingest-report.json");
    fs::write(&report_path, serde_json::to_vec_pretty(&report).unwrap()).unwrap();

    // Run from tmp root using relative paths to verify from-ingest resolves before set_current_dir.
    let planned = cli(
        tmp.path(),
        &[
            "plan",
            "workspace",
            "--from-ingest",
            "ingest-report.json",
        ],
        0,
    );
    let tasks = planned["tasks"].as_array().unwrap();
    let find_task = |id: &str| tasks.iter().find(|t| t["id"] == id).unwrap();

    assert_eq!(find_task("core-engine")["depends"], json!([]));
    assert!(
        find_task("licensing")["missing_decisions"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d == "win.licensing"),
        "{}",
        find_task("licensing")
    );
    let desktop_deps = find_task("desktop")["depends"].as_array().unwrap();
    for dep in ["core-engine", "native-shims", "graphics", "webview"] {
        assert!(
            desktop_deps.iter().any(|d| d == dep),
            "desktop missing dep {dep}: {desktop_deps:?}"
        );
    }

    for (task_id, expected_marker) in [
        ("graphics", "libdxvk_d3d11.so"),
        ("licensing", "librlm.so"),
        ("native-shims", "libla_shim_advapi32.so"),
    ] {
        let applied = cli(&ws, &["bridge", task_id, "--apply"], 0);
        assert_eq!(applied["apply"], true);
        assert_eq!(
            fs::read_to_string(ws.join(format!("linux/{task_id}/shim_probe.py"))).unwrap(),
            include_str!("../templates/shim_probe.py")
        );
        let resolver = fs::read_to_string(ws.join(format!("linux/{task_id}/DllImportResolver.cs")))
            .unwrap();
        assert!(
            resolver.contains(expected_marker),
            "missing {expected_marker} in {resolver}"
        );
        let contract: Value = serde_json::from_str(
            &fs::read_to_string(ws.join(format!("linux/{task_id}/contract.json"))).unwrap(),
        )
        .unwrap();
        assert_eq!(
            contract["csharp_resolver"],
            format!("linux/{task_id}/DllImportResolver.cs")
        );
    }
    assert!(ws.join("linux/graphics/adapter.h").is_file());
    assert!(ws.join("linux/graphics/adapter.c").is_file());

    let stubs = cli(
        &ws,
        &["qualify", "stubs", "--project", ".", "--fail-on-findings"],
        0,
    );
    assert_eq!(stubs["stub_count"], 0, "{stubs}");
}

#[test]
fn mcp_exposes_plan_from_ingest_and_validates_workspace_root() {
    let tmp = tempfile::tempdir().unwrap();
    let app_dir = tmp.path().join("app");
    write_enterprise_fixture(&app_dir);
    let report = cli(&app_dir, &["ingest", "."], 0);
    let ws = tmp.path().join("ws");
    fs::create_dir_all(&ws).unwrap();
    fs::write(
        ws.join("ingest.json"),
        serde_json::to_vec_pretty(&report).unwrap(),
    )
    .unwrap();

    let call_mcp = |extra: &[&str], calls: Vec<Value>| -> Vec<Value> {
        let mut child = Command::new(EXE)
            .current_dir(&ws)
            .arg("mcp")
            .args(extra)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{}})
        )
        .unwrap();
        for c in calls {
            writeln!(stdin, "{c}").unwrap();
        }
        drop(stdin);
        let stdout = BufReader::new(child.stdout.take().unwrap());
        let rows: Vec<Value> = stdout
            .lines()
            .map(|l| serde_json::from_str(&l.unwrap()).unwrap())
            .collect();
        assert!(child.wait().unwrap().success());
        rows
    };

    let ro = call_mcp(
        &[],
        vec![json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}})],
    );
    assert!(
        !ro[1]["result"]["tools"]
            .as_array()
            .unwrap()
            .iter()
            .any(|t| t["name"] == "plan")
    );

    let rw = call_mcp(
        &["--allow-execution", "--workspace-root", ws.to_str().unwrap()],
        vec![
            json!({"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"plan","arguments":{"from-ingest":"../escape.json"}}}),
            json!({"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"plan","arguments":{"from-ingest":"ingest.json"}}}),
        ],
    );
    let plan_tool = rw[1]["result"]["tools"]
        .as_array()
        .unwrap()
        .iter()
        .find(|t| t["name"] == "plan")
        .unwrap();
    assert!(plan_tool["inputSchema"]["properties"].get("from-ingest").is_some());
    assert_eq!(rw[2]["error"]["code"], -32602);
    assert_eq!(rw[3]["result"]["isError"], false);
    assert!(ws.join("migration.toml").is_file());
    assert!(ws.join(".linux-anything/ingest-plan.json").is_file());
}

fn build_cab(entries: &[(&str, &[u8])]) -> Vec<u8> {
    let mut builder = cab::CabinetBuilder::new();
    let folder = builder.add_folder(cab::CompressionType::MsZip);
    for (name, _) in entries {
        folder.add_file(*name);
    }
    let mut buf = Cursor::new(Vec::new());
    let mut writer = builder.build(&mut buf).unwrap();
    let mut idx = 0usize;
    while let Some(mut fw) = writer.next_file().unwrap() {
        fw.write_all(entries[idx].1).unwrap();
        idx += 1;
    }
    writer.finish().unwrap();
    buf.into_inner()
}

fn encode_msi_name(name: &str, is_table: bool) -> String {
    const CHARS: &[u8] = b"0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._";
    let mut out = String::new();
    if is_table {
        out.push(char::from_u32(0x4840).unwrap());
    }
    let bytes = name.as_bytes();
    let mut i = 0usize;
    while i + 1 < bytes.len() {
        let a = CHARS.iter().position(|&b| b == bytes[i]).unwrap() as u32;
        let b = CHARS.iter().position(|&b| b == bytes[i + 1]).unwrap() as u32;
        out.push(char::from_u32(0x3800 + a + (b << 6)).unwrap());
        i += 2;
    }
    if i < bytes.len() {
        let a = CHARS.iter().position(|&b| b == bytes[i]).unwrap() as u32;
        out.push(char::from_u32(0x4800 + a).unwrap());
    }
    out
}

fn build_msi_with_cab(cab_bytes: &[u8], file_rows: &[(&str, &str)]) -> Vec<u8> {
    const SEC: usize = 512;
    const ENDOF: u32 = 0xFFFF_FFFE;
    const FREE: u32 = 0xFFFF_FFFF;
    const FATSEC: u32 = 0xFFFF_FFFD;

    let mut pool_strs: Vec<String> = Vec::new();
    let mut intern = |s: &str| -> u16 {
        if let Some(pos) = pool_strs.iter().position(|x| x == s) {
            return (pos + 1) as u16;
        }
        pool_strs.push(s.to_string());
        pool_strs.len() as u16
    };

    let s_file_tbl = intern("File");
    let s_file_col = intern("File");
    let s_fname_col = intern("FileName");
    let mut row_ids = Vec::new();
    for (k, f) in file_rows {
        row_ids.push((intern(k), intern(f)));
    }

    let mut str_data = Vec::new();
    let mut str_pool = Vec::new();
    str_pool.extend_from_slice(&1252u16.to_le_bytes());
    str_pool.extend_from_slice(&0u16.to_le_bytes());
    for s in &pool_strs {
        let b = s.as_bytes();
        str_pool.extend_from_slice(&(b.len() as u16).to_le_bytes());
        str_pool.extend_from_slice(&1u16.to_le_bytes());
        str_data.extend_from_slice(b);
    }

    let mut cols_tbl = Vec::new();
    for tbl in [s_file_tbl, s_file_tbl] {
        cols_tbl.extend_from_slice(&tbl.to_le_bytes());
    }
    for num in [0x8001u16, 0x8002u16] {
        cols_tbl.extend_from_slice(&num.to_le_bytes());
    }
    for cname in [s_file_col, s_fname_col] {
        cols_tbl.extend_from_slice(&cname.to_le_bytes());
    }
    for ty in [0x8800u16, 0x8800u16] {
        cols_tbl.extend_from_slice(&ty.to_le_bytes());
    }

    let mut file_tbl = Vec::new();
    for (k, _) in &row_ids {
        file_tbl.extend_from_slice(&k.to_le_bytes());
    }
    for (_, f) in &row_ids {
        file_tbl.extend_from_slice(&f.to_le_bytes());
    }

    let stream_defs: Vec<(String, &[u8])> = vec![
        (encode_msi_name("_StringPool", true), &str_pool),
        (encode_msi_name("_StringData", true), &str_data),
        (encode_msi_name("_Columns", true), &cols_tbl),
        (encode_msi_name("File", true), &file_tbl),
        ("payload.cab".to_string(), cab_bytes),
    ];

    let mut sectors: Vec<[u8; SEC]> = Vec::new();
    let mut fat: Vec<u32> = Vec::new();
    let add_sector = |sectors: &mut Vec<[u8; SEC]>, fat: &mut Vec<u32>, chunk: &[u8]| -> u32 {
        let idx = sectors.len() as u32;
        let mut s = [0u8; SEC];
        let n = chunk.len().min(SEC);
        s[..n].copy_from_slice(&chunk[..n]);
        sectors.push(s);
        fat.push(ENDOF);
        idx
    };

    let fat_sec0 = add_sector(&mut sectors, &mut fat, &[]);
    let dir_sec0 = add_sector(&mut sectors, &mut fat, &[]);
    let dir_sec1 = add_sector(&mut sectors, &mut fat, &[]);
    fat[fat_sec0 as usize] = FATSEC;
    fat[dir_sec0 as usize] = dir_sec1;
    fat[dir_sec1 as usize] = ENDOF;

    let mut stream_meta = Vec::new();
    for (name, content) in stream_defs {
        let mut first = ENDOF;
        let mut prev = ENDOF;
        for chunk in content.chunks(SEC) {
            let s = add_sector(&mut sectors, &mut fat, chunk);
            if first == ENDOF {
                first = s;
            } else {
                fat[prev as usize] = s;
            }
            prev = s;
        }
        stream_meta.push((name, first, content.len() as u32));
    }

    let make_dir = |name: &str, obj_type: u8, start: u32, size: u32| -> [u8; 128] {
        let mut e = [0u8; 128];
        let mut nb = Vec::new();
        for u in name.encode_utf16() {
            nb.extend_from_slice(&u.to_le_bytes());
        }
        nb.extend_from_slice(&0u16.to_le_bytes());
        e[..nb.len()].copy_from_slice(&nb);
        e[64..66].copy_from_slice(&(nb.len() as u16).to_le_bytes());
        e[66] = obj_type;
        e[116..120].copy_from_slice(&start.to_le_bytes());
        e[120..124].copy_from_slice(&size.to_le_bytes());
        e
    };

    let mut dbytes = Vec::new();
    dbytes.extend_from_slice(&make_dir("Root Entry", 5, ENDOF, 0));
    for (name, start, size) in stream_meta {
        dbytes.extend_from_slice(&make_dir(&name, 2, start, size));
    }
    dbytes.resize(SEC * 2, 0);
    sectors[dir_sec0 as usize].copy_from_slice(&dbytes[..SEC]);
    sectors[dir_sec1 as usize].copy_from_slice(&dbytes[SEC..]);

    let mut fat_buf = [0u8; SEC];
    for i in 0..(SEC / 4) {
        let v = fat.get(i).copied().unwrap_or(FREE);
        fat_buf[i * 4..i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }
    sectors[fat_sec0 as usize] = fat_buf;

    let mut hdr = [0u8; 512];
    hdr[0..8].copy_from_slice(&[0xD0, 0xCF, 0x11, 0xE0, 0xA1, 0xB1, 0x1A, 0xE1]);
    hdr[24..26].copy_from_slice(&0x003Eu16.to_le_bytes());
    hdr[26..28].copy_from_slice(&3u16.to_le_bytes());
    hdr[28..30].copy_from_slice(&0xFFFEu16.to_le_bytes());
    hdr[30..32].copy_from_slice(&9u16.to_le_bytes());
    hdr[32..34].copy_from_slice(&6u16.to_le_bytes());
    hdr[44..48].copy_from_slice(&1u32.to_le_bytes());
    hdr[48..52].copy_from_slice(&dir_sec0.to_le_bytes());
    hdr[56..60].copy_from_slice(&0u32.to_le_bytes());
    hdr[60..64].copy_from_slice(&ENDOF.to_le_bytes());
    hdr[68..72].copy_from_slice(&ENDOF.to_le_bytes());
    for i in 0..109 {
        let v = if i == 0 { fat_sec0 } else { FREE };
        hdr[76 + i * 4..76 + i * 4 + 4].copy_from_slice(&v.to_le_bytes());
    }

    let mut out = Vec::with_capacity(512 + sectors.len() * SEC);
    out.extend_from_slice(&hdr);
    for s in sectors {
        out.extend_from_slice(&s);
    }
    out
}

#[test]
fn msi_cab_containing_dotnet_assemblies_produces_closure_report() {
    let tmp = tempfile::tempdir().unwrap();
    let engine = build_synthetic_dotnet_dll(&ManagedSpec {
        name: "SimEngine",
        refs: &["System.Runtime"],
        pinvokes: &[],
        il_only: true,
    });
    let viewport = build_synthetic_dotnet_dll(&ManagedSpec {
        name: "SimViewport",
        refs: &["SimEngine", "SharpDX.Direct3D11"],
        pinvokes: &[("d3d11.dll", "D3D11CreateDevice")],
        il_only: true,
    });
    let cab = build_cab(&[("fil_engine", &engine), ("fil_viewport", &viewport)]);
    let msi = build_msi_with_cab(
        &cab,
        &[
            ("fil_engine", "SIMENG~1.DLL|SimEngine.dll"),
            ("fil_viewport", "SIMVIE~1.DLL|SimViewport.dll"),
        ],
    );
    fs::write(tmp.path().join("app.msi"), msi).unwrap();

    let report = cli(tmp.path(), &["ingest", "app.msi"], 0);
    let cl = &report["dotnet_closure"];
    assert_eq!(cl["total_assemblies"], 2, "{report}");
    assert_eq!(cl["tier_counts"]["tier1-portable-coreclr"], 1, "{cl}");
    assert_eq!(cl["tier_counts"]["tier4-native-gpu"], 1, "{cl}");
}

#[test]
fn platform_imports_are_inventoried_without_fabricated_windows_shims() {
    let dir = tempfile::tempdir().unwrap();
    let bytes = build_synthetic_dotnet_dll(&ManagedSpec {
        name: "NativeClient",
        refs: &["System.Runtime"],
        pinvokes: &[("libdl.so.2", "dlclose"), ("libc.dylib", "free"), ("System/AGL.framework/AGL", "agl")],
        il_only: true,
    });
    fs::write(dir.path().join("NativeClient.dll"), bytes).unwrap();
    let report = cli(dir.path(), &["dotnet-probe", ".", "--tiers", "all"], 0);
    let closure = &report["closure"];
    assert_eq!(closure["native_shims"].as_array().unwrap().len(), 0);
    let imports = &closure["assemblies"][0]["platform_imports"];
    assert_eq!(imports["libdl.so.2"], "linux");
    assert_eq!(imports["libc.dylib"], "macos");
    assert_eq!(imports["System/AGL.framework/AGL"], "macos");
}

#[test]
fn sibling_resolution_is_independent_of_plugin_directory_order() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("app");
    fs::create_dir(&app).unwrap();
    let emit = |path: &Path, name: &str, refs: &[&str]| {
        fs::write(path.join(format!("{name}.dll")), build_synthetic_dotnet_dll(&ManagedSpec {
            name, refs, pinvokes: &[], il_only: true,
        })).unwrap();
    };
    emit(&app, "Runner", &["Shared"]);
    emit(&app, "Shared", &["System.Runtime"]);
    for plugin in ["zplugin", "aplugin"] {
        let plugin = root.path().join(plugin);
        fs::create_dir(&plugin).unwrap();
        emit(&plugin, "Shared", &["System.Windows.Forms"]);
        let result = cli(root.path(), &["dotnet-probe", ".", "--tiers", "all"], 0);
        let runner = &result["closure"]["assemblies"][0];
        assert_eq!(runner["dependency_paths"][0], "app/Shared.dll");
        assert_eq!(runner["transitive_blockers"].as_array().unwrap().len(), 0);
    }
    fs::remove_file(app.join("Shared.dll")).unwrap();
    let result = cli(root.path(), &["dotnet-probe", ".", "--tiers", "all"], 0);
    assert!(result["closure"]["assemblies"][0]["resolution_issues"][0].as_str().unwrap().contains("ambiguous"));
}

#[test]
fn cache_preserves_findings_and_invalidates_corrupt_and_changed_entries() {
    let root = tempfile::tempdir().unwrap();
    let app = root.path().join("app");
    fs::create_dir(&app).unwrap();
    let emit = |name: &str| fs::write(app.join("Client.dll"), build_synthetic_dotnet_dll(&ManagedSpec {
        name, refs: &["System.Windows.Forms"], pinvokes: &[], il_only: true,
    })).unwrap();
    emit("Client");
    let scan = || cli(root.path(), &["ingest", "app", "--cache-dir", "cache"], 0);
    let mut cold = scan();
    let mut warm = scan();
    assert_eq!(cold["cache"]["misses"], 1);
    assert_eq!(warm["cache"]["hits"], 1);
    cold.as_object_mut().unwrap().remove("cache");
    warm.as_object_mut().unwrap().remove("cache");
    assert_eq!(cold, warm);
    let entry = walkdir::WalkDir::new(root.path().join("cache")).into_iter().flatten().find(|e| e.file_type().is_file()).unwrap();
    fs::write(entry.path(), "corrupted").unwrap();
    assert_eq!(scan()["cache"]["misses"], 1);
    emit("Other");
    let changed = scan();
    assert_eq!(changed["cache"]["misses"], 1);
    assert_eq!(changed["dotnet_closure"]["assemblies"][0]["assembly_name"], "Other");
    cli(root.path(), &["ingest", "app", "--cache-dir", "app/inventory"], 2);
}

#[test]
fn workflow_coverage_is_scoped_cycle_safe_and_reports_missing_edges() {
    let root = tempfile::tempdir().unwrap();
    for (name, refs) in [
        ("Runner", vec!["Engine"]),
        ("Engine", vec!["Runner", "UninstalledPlugin"]),
        ("Editor", vec!["System.Windows.Forms", "Engine"]),
    ] {
        fs::write(root.path().join(format!("{name}.dll")), build_synthetic_dotnet_dll(&ManagedSpec {
            name, refs: &refs, pinvokes: &[], il_only: true,
        })).unwrap();
    }
    let result = cli(root.path(), &["ingest", ".", "--entry", "Editor.dll", "--entry", "Runner.dll"], 0);
    let flows = &result["workflows"];
    assert_eq!(flows[0]["entry"], "Runner.dll");
    assert_eq!(flows[0]["reachable"], json!(["Engine.dll","Runner.dll"]));
    assert_eq!(flows[0]["unresolved"]["Engine.dll"][0], "UninstalledPlugin");
    assert!(flows[1]["blockers"]["Editor.dll"].is_array());
    let causes = result["root_causes"].as_array().unwrap();
    assert_eq!(causes[0]["key"], "unresolved:UninstalledPlugin");
    assert_eq!(causes[0]["workflows"].as_array().unwrap().len(), 2);
    for (collection, indices) in [("findings", "finding_indices"), ("incompatible_dependencies", "dependency_indices")] {
        let mut ids: Vec<_> = causes.iter().flat_map(|c|c[indices].as_array().unwrap()).map(|v|v.as_u64().unwrap()).collect();
        ids.sort();
        assert_eq!(ids, (0..result[collection].as_array().unwrap().len() as u64).collect::<Vec<_>>());
    }
    cli(root.path(), &["ingest", ".", "--entry", "Wrong.dll"], 2);
}

#[test]
fn inventory_diff_targets_changed_dependencies_and_separates_removed_scope() {
    let root = tempfile::tempdir().unwrap();
    let write = |name: &str, refs: &[&str]| {
        fs::write(root.path().join(format!("{name}.dll")), build_synthetic_dotnet_dll(&ManagedSpec {
            name, refs, pinvokes: &[], il_only: true,
        })).unwrap();
    };
    write("Runner", &["Engine"]);
    write("Engine", &["System.Runtime"]);
    write("Editor", &["System.Windows.Forms"]);
    let before = cli(root.path(), &["ingest", ".", "--entry", "Runner.dll"], 0);
    fs::write(root.path().join("before.json"), serde_json::to_vec(&before).unwrap()).unwrap();
    let scan = || cli(root.path(), &["ingest", ".", "--entry", "Runner.dll", "--compare-ingest", "before.json"], 0);
    assert_eq!(scan()["delta"]["recheck_workflows"], json!([]));
    write("Engine", &["UnresolvedLibrary"]);
    fs::remove_file(root.path().join("Editor.dll")).unwrap();
    let after = scan();
    let delta = &after["delta"];
    assert_eq!(delta["recheck_workflows"], json!(["Runner.dll"]));
    assert_eq!(delta["next"]["key"], "unresolved:UnresolvedLibrary");
    assert!(!delta["removed_scope"].as_array().unwrap().is_empty());
    assert_eq!(delta["no_longer_detected"], json!([]));
}
