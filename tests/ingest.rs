use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Write,
    path::Path,
    process::{Command, Stdio},
};

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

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

fn run_py(script: &str, args: &[&str]) {
    let py = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(py)
        .args(["-c", script])
        .args(args)
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "python failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

fn run_py_file(file: &str, args: &[&str]) {
    let py = if cfg!(windows) { "python" } else { "python3" };
    let out = Command::new(py).arg(file).args(args).output().unwrap();
    assert!(
        out.status.success(),
        "python {file} failed: {} {}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
}

#[test]
fn track2_asar_unpack_provenance_and_tamper_rejection() {
    let tmp = tempfile::tempdir().unwrap();
    let dist = tmp.path().join("dist");
    run_py_file(
        "examples/ingest/bundle/build_bundle.py",
        &[dist.to_str().unwrap()],
    );
    let asar_path = dist.join("app.asar");
    let before_sha = digest(&fs::read(&asar_path).unwrap());
    let unpacked = tmp.path().join("unpacked");

    let report = cli(
        tmp.path(),
        &[
            "ingest",
            dist.to_str().unwrap(),
            "--unpack",
            unpacked.to_str().unwrap(),
        ],
        0,
    );
    assert_eq!(report["schema_version"], 1);
    assert_eq!(report["strategy"], "Framework / Runtime Migration");
    let art = &report["artifacts"][0];
    assert_eq!(art["track"], 2);
    assert_eq!(art["kind"], "electron-asar");
    assert_eq!(art["bundle"]["name"], "bundle-prefs");
    assert_eq!(art["bundle"]["runtime"], "electron 31.0.0");
    assert_eq!(art["bundle"]["entry_points"], json!(["main.js"]));
    assert!(
        art["bundle"]["assets"]
            .as_array()
            .unwrap()
            .contains(&json!("assets/template.txt"))
    );
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "win.registry" && f["api"] == "reg.exe")
    );
    assert!(
        report["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "native/winpref.node" && d["platform"] == "windows")
    );
    assert!(
        report["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "advapi32.dll")
    );
    assert!(
        report["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "native-machine-code")
    );
    assert_eq!(digest(&fs::read(&asar_path).unwrap()), before_sha);

    let prov = unpacked.join("provenance.json");
    assert!(prov.is_file());
    let verified = cli(
        tmp.path(),
        &["ingest", "--verify", prov.to_str().unwrap()],
        0,
    );
    assert_eq!(verified["schema_version"], 1);
    assert_eq!(verified["status"], "verified");

    cli(
        tmp.path(),
        &[
            "ingest",
            dist.to_str().unwrap(),
            "--unpack",
            unpacked.to_str().unwrap(),
        ],
        2,
    );

    fs::write(unpacked.join("extracted/assets/template.txt"), b"tampered").unwrap();
    cli(
        tmp.path(),
        &["ingest", "--verify", prov.to_str().unwrap()],
        2,
    );
}

#[test]
fn track2_nwjs_pyinstaller_node_sea_jar_and_scripts() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let script = r#"
import json, struct, sys, zipfile, zlib
from pathlib import Path

root = Path(sys.argv[1])

with zipfile.ZipFile(root / "app.nw", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("package.json", json.dumps({"name": "nw-demo", "main": "index.html", "node-main": "bg.js", "dependencies": {"nw": "0.90.0"}}))
    zf.writestr("index.html", "<html></html>")
    zf.writestr("bg.js", "const cp = require('child_process'); cp.execFileSync('reg.exe', ['query']);")
    zf.writestr("assets/logo.png", b"\x89PNG\r\n\x1a\n")

stub_pe = bytearray(0x200)
stub_pe[0:2] = b"MZ"
struct.pack_into("<I", stub_pe, 0x3C, 0x80)
stub_pe[0x80:0x84] = b"PE\x00\x00"
struct.pack_into("<HHIIIHH", stub_pe, 0x84, 0x8664, 0, 0, 0, 0, 0xF0, 0x0022)
struct.pack_into("<H", stub_pe, 0x98, 0x20B)
struct.pack_into("<H", stub_pe, 0x98 + 68, 3)

nw_exe_bytes = bytes(stub_pe) + (root / "app.nw").read_bytes()
(root / "nw-bundled.exe").write_bytes(nw_exe_bytes)

pyz_mod = b"helper_mod"
marshal_toc = b"[" + struct.pack("<I", 1) + b")" + bytes([2]) + b"z" + bytes([len(pyz_mod)]) + pyz_mod + b"i" + struct.pack("<I", 0)
pyz_payload = b"PYZ\x00" + struct.pack("<H", 3571) + b"\x0d\x0a" + struct.pack(">I", 12) + marshal_toc

entry_script = zlib.compress(b"import winreg\nprint('hello')\n")
ext_bytes = b"MZ" + b"\x00" * 62
pyz_raw = pyz_payload
entries = [
    (entry_script, len(b"import winreg\nprint('hello')\n"), 1, b"s", b"entry"),
    (ext_bytes, len(ext_bytes), 0, b"b", b"native.pyd"),
    (pyz_raw, len(pyz_raw), 0, b"z", b"PYZ.pyz"),
    (b"cfg=1", 5, 0, b"x", b"assets/app.cfg"),
]
carchive = bytearray()
toc = bytearray()
for data, ulen, cflag, tc, name in entries:
    dpos = len(carchive)
    carchive.extend(data)
    name_padded = name + b"\x00"
    while (18 + len(name_padded)) % 16 != 0:
        name_padded += b"\x00"
    toc.extend(struct.pack(">IIIIBc", 18 + len(name_padded), dpos, len(data), ulen, cflag, tc))
    toc.extend(name_padded)
toc_pos = len(carchive)
carchive.extend(toc)
pkg_len = len(carchive) + 88
pylib = b"python313.dll".ljust(64, b"\x00")
cookie = b"MEI\x0c\x0b\x0a\x0b\x0e" + struct.pack(">IIII", pkg_len, toc_pos, len(toc), 313) + pylib
(root / "frozen.exe").write_bytes(bytes(stub_pe) + bytes(carchive) + cookie)

def build_node_sea_pe() -> bytes:
    code_path = b"sea-main.js"
    main_js = b"const cp = require('child_process'); cp.execFileSync('reg.exe', ['add']);"
    asset_k = b"assets/config.json"
    asset_v = b'{"ok":true}'
    blob = bytearray()
    blob.extend(struct.pack("<II", 0x0143DA20, 0x02))
    blob.extend(struct.pack("<Q", len(code_path)) + code_path)
    blob.extend(struct.pack("<Q", len(main_js)) + main_js)
    blob.extend(struct.pack("<Q", 1))
    blob.extend(struct.pack("<Q", len(asset_k)) + asset_k)
    blob.extend(struct.pack("<Q", len(asset_v)) + asset_v)

    rsrc_rva = 0x1000
    rsrc = bytearray()
    name_str = "NODE_SEA_BLOB".encode("utf-16-le")
    dir0_off = 0
    dir1_off = 24
    dir2_off = 48
    entry_off = 72
    str_off = 88
    data_off = (str_off + 2 + len(name_str) + 3) & ~3
    rsrc.extend(b"\x00" * data_off)
    struct.pack_into("<HH", rsrc, dir0_off + 12, 0, 1)
    struct.pack_into("<II", rsrc, dir0_off + 16, 10, 0x80000000 | dir1_off)
    struct.pack_into("<HH", rsrc, dir1_off + 12, 1, 0)
    struct.pack_into("<II", rsrc, dir1_off + 16, 0x80000000 | str_off, 0x80000000 | dir2_off)
    struct.pack_into("<HH", rsrc, dir2_off + 12, 0, 1)
    struct.pack_into("<II", rsrc, dir2_off + 16, 1033, entry_off)
    struct.pack_into("<II", rsrc, entry_off, rsrc_rva + data_off, len(blob))
    struct.pack_into("<H", rsrc, str_off, len(name_str) // 2)
    rsrc[str_off + 2:str_off + 2 + len(name_str)] = name_str
    rsrc.extend(blob)
    while len(rsrc) % 0x200 != 0:
        rsrc.append(0)

    rdata = b"NODE_SEA_FUSE_fce680ab2cc467b6e072b8b5df1996b2:1\x00".ljust(0x200, b"\x00")
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x1000)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 2 * 8, rsrc_rva, len(rsrc))
    s1 = struct.pack("<8sIIIIIIHHI", b".rsrc\x00\x00\x00", len(rsrc), rsrc_rva, len(rsrc), 0x200, 0, 0, 0, 0, 0x40000040)
    s2 = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", len(rdata), 0x2000, len(rdata), 0x200 + len(rsrc), 0, 0, 0, 0, 0x40000040)
    hdr = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + s1 + s2).ljust(0x200, b"\x00")
    return hdr + bytes(rsrc) + rdata

(root / "sea.exe").write_bytes(build_node_sea_pe())

def build_java_class() -> bytes:
    cp = []
    def add_utf8(s: str) -> int:
        b = s.encode("utf-8")
        cp.append(b"\x01" + struct.pack(">H", len(b)) + b)
        return len(cp)
    def add_class(name_idx: int) -> int:
        cp.append(b"\x07" + struct.pack(">H", name_idx))
        return len(cp)
    def add_nat(n: int, d: int) -> int:
        cp.append(b"\x0c" + struct.pack(">HH", n, d))
        return len(cp)
    def add_mref(c: int, nat: int) -> int:
        cp.append(b"\x0a" + struct.pack(">HH", c, nat))
        return len(cp)
    u_sys = add_utf8("java/lang/System")
    c_sys = add_class(u_sys)
    u_ll = add_utf8("loadLibrary")
    u_desc = add_utf8("(Ljava/lang/String;)V")
    nat_ll = add_nat(u_ll, u_desc)
    add_mref(c_sys, nat_ll)
    add_utf8("com/sun/jna/platform/win32/Advapi32")
    hdr = b"\xca\xfe\xba\xbe" + struct.pack(">HH", 0, 61) + struct.pack(">H", len(cp) + 1)
    return hdr + b"".join(cp)

with zipfile.ZipFile(root / "demo.jar", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("META-INF/MANIFEST.MF", "Manifest-Version: 1.0\r\nMain-Class: com.example.App\r\nBuild-Jdk: 17.0.12\r\n")
    zf.writestr("com/example/App.class", build_java_class())
    zf.writestr("native/winhelper.dll", b"MZ" + b"\x00" * 62)

with zipfile.ZipFile(root / "tool.pyz", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("__main__.py", "import winreg\nprint('pyz')\n")

(root / "install.ps1").write_text("Get-ItemProperty 'HKCU:\\Software\\Demo'\n", encoding="utf-8")
"#;
    run_py(script, &[root.to_str().unwrap()]);

    let nw = cli(root, &["ingest", "app.nw"], 0);
    assert_eq!(nw["artifacts"][0]["kind"], "nwjs");
    assert_eq!(nw["artifacts"][0]["bundle"]["runtime"], "nwjs 0.90.0");
    assert!(
        nw["artifacts"][0]["bundle"]["entry_points"]
            .as_array()
            .unwrap()
            .contains(&json!("bg.js"))
    );

    let nw_exe = cli(root, &["ingest", "nw-bundled.exe"], 0);
    assert_eq!(nw_exe["artifacts"][0]["kind"], "nwjs-exe");
    assert_eq!(nw_exe["artifacts"][0]["bundle"]["name"], "nw-demo");

    let pyi = cli(root, &["ingest", "frozen.exe"], 0);
    assert_eq!(pyi["artifacts"][0]["kind"], "pyinstaller");
    assert_eq!(
        pyi["artifacts"][0]["bundle"]["entry_points"],
        json!(["entry"])
    );
    assert_eq!(
        pyi["artifacts"][0]["bundle"]["runtime"],
        "python 313 (python313.dll)"
    );
    assert_eq!(
        pyi["artifacts"][0]["bundle"]["metadata"]["pyz.modules"],
        "helper_mod"
    );
    assert!(
        pyi["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "pyz-bytecode")
    );
    assert!(
        pyi["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "native.pyd")
    );

    let sea = cli(root, &["ingest", "sea.exe"], 0);
    assert_eq!(sea["artifacts"][0]["kind"], "node-sea");
    assert_eq!(
        sea["artifacts"][0]["bundle"]["entry_points"],
        json!(["sea-main.js"])
    );
    assert!(
        sea["artifacts"][0]["bundle"]["assets"]
            .as_array()
            .unwrap()
            .contains(&json!("assets/config.json"))
    );
    assert!(
        sea["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "v8-code-cache")
    );
    assert!(
        sea["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["api"] == "reg.exe")
    );

    let jar = cli(root, &["ingest", "demo.jar"], 0);
    assert_eq!(jar["artifacts"][0]["kind"], "jar");
    assert_eq!(
        jar["artifacts"][0]["bundle"]["entry_points"],
        json!(["com.example.App"])
    );
    assert_eq!(
        jar["artifacts"][0]["bundle"]["metadata"]["java.bytecode_version"],
        "17"
    );
    assert!(
        jar["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"].as_str().unwrap().contains("loadLibrary"))
    );
    assert!(
        jar["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "native/winhelper.dll")
    );

    let pyz = cli(root, &["ingest", "tool.pyz"], 0);
    assert_eq!(pyz["artifacts"][0]["kind"], "python-zipapp");
    assert_eq!(
        pyz["artifacts"][0]["bundle"]["entry_points"],
        json!(["__main__.py"])
    );

    let ps1 = cli(root, &["ingest", "install.ps1"], 0);
    assert_eq!(ps1["artifacts"][0]["kind"], "packaged-script");
    assert!(
        ps1["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "win.registry")
    );
}

#[test]
#[cfg(windows)]
fn track3_real_csc_managed_assembly_xaml_baml_pinvoke_and_ui_trace() {
    let tmp = tempfile::tempdir().unwrap();
    let dist = tmp.path().join("dist");
    run_py_file(
        "examples/ingest/managed/build_managed.py",
        &[dist.to_str().unwrap()],
    );
    let exe = dist.join("NotesApp.exe");
    let report = cli(tmp.path(), &["ingest", exe.to_str().unwrap()], 0);
    assert_eq!(report["strategy"], "Framework / Runtime Migration");
    let art = &report["artifacts"][0];
    assert_eq!(art["track"], 3);
    assert_eq!(art["kind"], "dotnet-assembly");
    let mgd = &art["managed"];
    assert_eq!(mgd["assembly_name"], "NotesApp");
    assert!(mgd["entry_point"].as_str().unwrap().ends_with("Main"));
    assert!(
        mgd["native_imports"]
            .as_array()
            .unwrap()
            .iter()
            .any(|i| i["library"] == "advapi32.dll" && i["entry_point"] == "RegSetValueExW")
    );
    let bindings = mgd["ui_bindings"].as_array().unwrap();
    assert!(
        bindings.iter().any(
            |b| b["source"].as_str().unwrap().contains("xaml") && b["handler"] == "OnSaveClick"
        ),
        "bindings={bindings:?}"
    );
    assert!(
        bindings.iter().any(
            |b| b["source"].as_str().unwrap().contains("baml") && b["handler"] == "OnSaveClick"
        ),
        "bindings={bindings:?}"
    );
    let traces = report["ui_traces"].as_array().unwrap();
    assert!(
        traces.iter().any(|t| {
            t["ui_element"] == "Button"
                && t["ui_name"] == "SaveButton"
                && t["event"] == "Click"
                && t["boundary_kind"] == "P/Invoke"
                && t["library"] == "advapi32.dll"
                && t["target"] == "RegSetValueExW"
                && t["chain"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|c| c.as_str().unwrap().contains("SettingsBridge.Save"))
        }),
        "traces={traces:?}"
    );
}

#[test]
fn track3_winrt_winmd_detection() {
    let tmp = tempfile::tempdir().unwrap();
    let script = r##"
import struct, sys
from pathlib import Path

def cstr_pad(items):
    blob = bytearray(b"\x00")
    offsets = {}
    for s in items:
        offsets[s] = len(blob)
        blob.extend(s.encode("utf-8") + b"\x00")
    return bytes(blob), offsets

strs, off = cstr_pad(["<Module>", "Sample.WinRT", "ToastNotifier", "Toast.winmd"])
ver = b"WindowsRuntime 1.4\x00\x00"
tbl = bytearray(24)
tbl[0:8] = struct.pack("<BBBBBBBB", 2, 0, 0, 0, 0, 1, 0, 0)
valid = (1 << 0x00) | (1 << 0x02)
struct.pack_into("<Q", tbl, 8, valid)
tbl.extend(struct.pack("<II", 1, 2))
tbl.extend(struct.pack("<HHHHH", 0, off["Toast.winmd"], 0, 0, 0))
tbl.extend(struct.pack("<IHHHHH", 0, off["<Module>"], 0, 0, 1, 1))
tbl.extend(struct.pack("<IHHHHH", 0x4000, off["ToastNotifier"], off["Sample.WinRT"], 0, 1, 1))

md_hdr = bytearray(b"BSJB")
md_hdr.extend(struct.pack("<HHI", 1, 1, 0))
md_hdr.extend(struct.pack("<I", len(ver)) + ver)
md_hdr.extend(struct.pack("<HH", 0, 2))
s1_name = b"#~\x00\x00"
s2_name = b"#Strings\x00\x00\x00\x00"
headers_end = len(md_hdr) + 8 + len(s1_name) + 8 + len(s2_name)
s1_off = headers_end
s2_off = s1_off + len(tbl)
md_hdr.extend(struct.pack("<II", s1_off, len(tbl)) + s1_name)
md_hdr.extend(struct.pack("<II", s2_off, len(strs)) + s2_name)
md = bytes(md_hdr) + bytes(tbl) + strs

cor20 = bytearray(72)
struct.pack_into("<IHHIIIII", cor20, 0, 72, 2, 5, 0x1100, len(md), 1, 0, 0)
sec_data = (bytes(cor20).ljust(0x100, b"\x00") + md).ljust(0x400, b"\x00")

dos = bytearray(0x80)
dos[0:2] = b"MZ"
struct.pack_into("<I", dos, 0x3C, 0x80)
coff = struct.pack("<HHIIIHH", 0x014C, 1, 0, 0, 0, 0xE0, 0x2102)
opt = bytearray(0xE0)
struct.pack_into("<H", opt, 0, 0x10B)
struct.pack_into("<I", opt, 32, 0x1000)
struct.pack_into("<I", opt, 36, 0x200)
struct.pack_into("<I", opt, 92, 16)
struct.pack_into("<II", opt, 96 + 14 * 8, 0x1000, 72)
sec = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", len(sec_data), 0x1000, len(sec_data), 0x200, 0, 0, 0, 0, 0x40000040)
hdr = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
Path(sys.argv[1]).write_bytes(hdr + sec_data)
"##;
    let winmd = tmp.path().join("Sample.winmd");
    run_py(script, &[winmd.to_str().unwrap()]);
    let report = cli(tmp.path(), &["ingest", "Sample.winmd"], 0);
    assert_eq!(report["artifacts"][0]["kind"], "winrt-metadata");
    assert_eq!(report["artifacts"][0]["managed"]["is_winrt"], true);
    assert_eq!(
        report["artifacts"][0]["managed"]["winrt_types"],
        json!(["Sample.WinRT.ToastNotifier"])
    );
}

#[test]
fn track4_pe_msi_macho_universal_and_macos_app_bundle() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let script = r#"
import plistlib, struct, sys
from pathlib import Path

root = Path(sys.argv[1])

def make_macho(cputype: int, dylib: bytes, sym: bytes) -> bytes:
    cmds = bytearray()
    d_pad = (len(dylib) + 1 + 7) & ~7
    cmds.extend(struct.pack("<IIIIII", 0x0C, 24 + d_pad, 24, 0, 0, 0))
    cmds.extend((dylib + b"\x00").ljust(d_pad, b"\x00"))
    cmds.extend(struct.pack("<IIIIII", 0x32, 24, 1, 0x000D0000, 0x000E0000, 0))
    symtab_cmd_idx = len(cmds)
    cmds.extend(struct.pack("<IIIIII", 0x02, 24, 0, 1, 0, 0))
    cmds.extend(struct.pack("<IIII", 0x1D, 16, 0, 0))
    hdr = struct.pack("<IIIIIIII", 0xFEEDFACF, cputype, 3, 2, 4, len(cmds), 0, 0)
    sym_off = len(hdr) + len(cmds)
    nlist = struct.pack("<IBBHQ", 1, 0x01, 0, 0, 0)
    str_off = sym_off + len(nlist)
    strtab = b"\x00" + sym + b"\x00"
    struct.pack_into("<IIII", cmds, symtab_cmd_idx + 8, sym_off, 1, str_off, len(strtab))
    return hdr + bytes(cmds) + nlist + strtab

arm64 = make_macho(0x0100000C, b"/System/Library/Frameworks/AppKit.framework/Versions/C/AppKit", b"_NSApplicationMain")
x64 = make_macho(0x01000007, b"/System/Library/Frameworks/CoreAudio.framework/Versions/A/CoreAudio", b"_AudioObjectGetPropertyData")
(root / "single.dylib").write_bytes(arm64)
off1 = 64
off2 = (off1 + len(arm64) + 15) & ~15
fat_hdr = struct.pack(">II", 0xCAFEBABE, 2)
fat_hdr += struct.pack(">IIIII", 0x0100000C, 0, off1, len(arm64), 0)
fat_hdr += struct.pack(">IIIII", 0x01000007, 3, off2, len(x64), 0)
fat = fat_hdr.ljust(off1, b"\x00") + arm64
fat = fat.ljust(off2, b"\x00") + x64
(root / "universal.bin").write_bytes(fat)

app = root / "Sample.app" / "Contents"
(app / "MacOS").mkdir(parents=True)
(app / "Frameworks").mkdir()
(app / "Resources" / "MainMenu.nib").mkdir(parents=True)
(app / "_CodeSignature").mkdir()
(app / "Info.plist").write_bytes(plistlib.dumps({
    "CFBundleIdentifier": "org.example.sample",
    "CFBundleName": "Sample",
    "CFBundleExecutable": "Sample",
    "CFBundleShortVersionString": "2.1.0",
    "LSMinimumSystemVersion": "13.0",
}))
(app / "MacOS" / "Sample").write_bytes(fat)
(app / "Frameworks" / "Helper.framework").mkdir()
(app / "_CodeSignature" / "CodeResources").write_text("<plist/>", encoding="utf-8")

def encode_msi_name(name: str, is_table: bool) -> str:
    chars = "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz._"
    out = "\u4840" if is_table else ""
    i = 0
    while i + 1 < len(name):
        a = chars.index(name[i])
        b = chars.index(name[i + 1])
        out += chr(0x3800 + a + (b << 6))
        i += 2
    if i < len(name):
        out += chr(0x4800 + chars.index(name[i]))
    return out

def make_msi() -> bytes:
    sec = 512
    ENDOF = 0xFFFFFFFE
    FREE = 0xFFFFFFFF
    FATSEC = 0xFFFFFFFD

    def make_summary(title: str, author: str) -> bytes:
        prop_hdr = bytearray(48)
        struct.pack_into("<HHI", prop_hdr, 0, 0xFFFE, 0, 0)
        struct.pack_into("<I", prop_hdr, 24, 1)
        struct.pack_into("<I", prop_hdr, 44, 48)
        def vt_str(s: str) -> bytes:
            b = s.encode("utf-8") + b"\x00"
            pad = (-len(b)) & 3
            return struct.pack("<II", 30, len(b)) + b + b"\x00" * pad
        v1 = vt_str(title)
        v2 = vt_str(author)
        sec_body = struct.pack("<IIIIII", 8 + 16 + len(v1) + len(v2), 2, 2, 24, 4, 24 + len(v1)) + v1 + v2
        return bytes(prop_hdr) + sec_body

    pool_strs = ["ProductName", "AcmeApp"]
    str_data = b"".join(s.encode("utf-8") for s in pool_strs)
    str_pool = struct.pack("<HH", 1252, 0) + b"".join(struct.pack("<HH", len(s), 1) for s in pool_strs)
    prop_tbl = struct.pack("<HH", 1, 2)
    summary = make_summary("Acme Installer", "Acme Corp")
    cab = b"MSCF\x00\x00\x00\x00" + struct.pack("<I", 64) + b"\x00" * 52

    stream_defs = [
        ("\x05SummaryInformation", summary),
        (encode_msi_name("_StringPool", True), str_pool),
        (encode_msi_name("_StringData", True), str_data),
        (encode_msi_name("Property", True), prop_tbl),
        ("payload.cab", cab),
    ]
    def pad_sec(b: bytes) -> bytes:
        return b + b"\x00" * ((-len(b)) & (sec - 1))

    sectors = []
    fat = []
    def add_sector(chunk: bytes) -> int:
        idx = len(sectors)
        sectors.append(chunk.ljust(sec, b"\x00"))
        fat.append(ENDOF)
        return idx

    fat_sec = add_sector(b"")
    fat[fat_sec] = FATSEC
    dir_sec0 = add_sector(b"")
    dir_sec1 = add_sector(b"")
    fat[dir_sec0] = dir_sec1
    fat[dir_sec1] = ENDOF

    stream_meta = []
    for name, content in stream_defs:
        start = add_sector(pad_sec(content)[:sec])
        stream_meta.append((name, start, len(content)))

    def dir_entry(name: str, obj_type: int, start: int, size: int) -> bytes:
        e = bytearray(128)
        nb = (name + "\x00").encode("utf-16-le")
        e[0:len(nb)] = nb
        struct.pack_into("<H", e, 64, len(nb))
        e[66] = obj_type
        struct.pack_into("<II", e, 116, start, size)
        return bytes(e)

    dbytes = bytearray()
    dbytes.extend(dir_entry("Root Entry", 5, ENDOF, 0))
    for name, start, size in stream_meta:
        dbytes.extend(dir_entry(name, 2, start, size))
    dbytes = dbytes.ljust(sec * 2, b"\x00")
    sectors[dir_sec0] = bytes(dbytes[:sec])
    sectors[dir_sec1] = bytes(dbytes[sec:])

    fat_buf = bytearray()
    for v in fat:
        fat_buf.extend(struct.pack("<I", v))
    while len(fat_buf) < sec:
        fat_buf.extend(struct.pack("<I", FREE))
    sectors[fat_sec] = bytes(fat_buf)

    hdr = bytearray(512)
    hdr[0:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
    struct.pack_into("<H", hdr, 24, 0x003E)
    struct.pack_into("<H", hdr, 26, 3)
    struct.pack_into("<H", hdr, 28, 0xFFFE)
    struct.pack_into("<H", hdr, 30, 9)
    struct.pack_into("<H", hdr, 32, 6)
    struct.pack_into("<I", hdr, 44, 1)
    struct.pack_into("<I", hdr, 48, dir_sec0)
    struct.pack_into("<I", hdr, 56, 0)
    struct.pack_into("<I", hdr, 60, ENDOF)
    struct.pack_into("<I", hdr, 68, ENDOF)
    for i in range(109):
        struct.pack_into("<I", hdr, 76 + i * 4, fat_sec if i == 0 else FREE)
    return bytes(hdr) + b"".join(sectors)

(root / "setup.msi").write_bytes(make_msi())

def make_pe_with_manifest_and_version() -> bytes:
    manifest = b'<assembly><trustInfo><security><requestedPrivileges><requestedExecutionLevel level="requireAdministrator"/></requestedPrivileges></security></trustInfo></assembly>'
    def vblock(key: str, val_bytes: bytes, w_type: int, val_len: int, children: bytes = b"") -> bytes:
        kb = (key + "\x00").encode("utf-16-le")
        hdr_len = 6 + len(kb)
        pad1 = (-hdr_len) & 3
        after_hdr = val_bytes
        pad2 = (-len(after_hdr)) & 3 if children else 0
        total = hdr_len + pad1 + len(after_hdr) + pad2 + len(children)
        return struct.pack("<HHH", total, val_len, w_type) + kb + b"\x00" * pad1 + after_hdr + b"\x00" * pad2 + children
    s_ver = vblock("FileVersion", ("3.4.5.0\x00").encode("utf-16-le"), 1, 8)
    s_tbl = vblock("040904B0", b"", 1, 0, s_ver)
    sfi = vblock("StringFileInfo", b"", 1, 0, s_tbl)
    ver_info = vblock("VS_VERSION_INFO", b"\x00" * 52, 0, 52, sfi)

    rsrc_rva = 0x1000
    rsrc = bytearray()
    dir0 = 0
    d1_ver = 32
    d1_man = 56
    d2_ver = 80
    d2_man = 104
    e_ver = 128
    e_man = 144
    data_ver = 160
    data_man = data_ver + ((len(ver_info) + 3) & ~3)
    rsrc.extend(b"\x00" * data_man)
    struct.pack_into("<HH", rsrc, dir0 + 12, 0, 2)
    struct.pack_into("<II", rsrc, dir0 + 16, 16, 0x80000000 | d1_ver)
    struct.pack_into("<II", rsrc, dir0 + 24, 24, 0x80000000 | d1_man)
    struct.pack_into("<HH", rsrc, d1_ver + 12, 0, 1)
    struct.pack_into("<II", rsrc, d1_ver + 16, 1, 0x80000000 | d2_ver)
    struct.pack_into("<HH", rsrc, d1_man + 12, 0, 1)
    struct.pack_into("<II", rsrc, d1_man + 16, 1, 0x80000000 | d2_man)
    struct.pack_into("<HH", rsrc, d2_ver + 12, 0, 1)
    struct.pack_into("<II", rsrc, d2_ver + 16, 1033, e_ver)
    struct.pack_into("<HH", rsrc, d2_man + 12, 0, 1)
    struct.pack_into("<II", rsrc, d2_man + 16, 1033, e_man)
    struct.pack_into("<II", rsrc, e_ver, rsrc_rva + data_ver, len(ver_info))
    struct.pack_into("<II", rsrc, e_man, rsrc_rva + data_man, len(manifest))
    rsrc[data_ver:data_ver + len(ver_info)] = ver_info
    rsrc.extend(manifest)
    while len(rsrc) % 0x200 != 0:
        rsrc.append(0)

    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)
    coff = struct.pack("<HHIIIHH", 0x8664, 1, 0, 0, 0, 0xF0, 0x0022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<Q", opt, 24, 0x140000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 68, 2)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 2 * 8, rsrc_rva, len(rsrc))
    sec = struct.pack("<8sIIIIIIHHI", b".rsrc\x00\x00\x00", len(rsrc), rsrc_rva, len(rsrc), 0x200, 0, 0, 0, 0, 0x40000040)
    hdr = (bytes(dos) + b"PE\x00\x00" + coff + bytes(opt) + sec).ljust(0x200, b"\x00")
    return hdr + bytes(rsrc)

(root / "native.exe").write_bytes(make_pe_with_manifest_and_version())
"#;
    run_py(script, &[root.to_str().unwrap()]);

    let pe = cli(root, &["ingest", "native.exe"], 0);
    assert_eq!(pe["artifacts"][0]["kind"], "pe-exe");
    assert_eq!(pe["artifacts"][0]["pe"]["arch"], "x86_64");
    assert_eq!(
        pe["artifacts"][0]["pe"]["requested_execution_level"],
        "requireAdministrator"
    );
    assert_eq!(
        pe["artifacts"][0]["pe"]["version_info"]["FileVersion"],
        "3.4.5.0"
    );

    let msi = cli(root, &["ingest", "setup.msi"], 0);
    assert_eq!(msi["artifacts"][0]["kind"], "msi");
    assert_eq!(
        msi["artifacts"][0]["msi"]["summary"]["Title"],
        "Acme Installer"
    );
    assert_eq!(
        msi["artifacts"][0]["msi"]["properties"]["ProductName"],
        "AcmeApp"
    );
    assert!(
        msi["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "msi-cab")
    );

    let fat = cli(root, &["ingest", "universal.bin"], 0);
    assert_eq!(fat["artifacts"][0]["kind"], "macho");
    assert_eq!(fat["artifacts"][0]["macho"]["is_fat"], true);
    assert_eq!(
        fat["artifacts"][0]["macho"]["slices"]
            .as_array()
            .unwrap()
            .len(),
        2
    );
    assert!(
        fat["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "mac.window")
    );
    assert!(
        fat["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "mac.media")
    );

    let app = cli(root, &["ingest", "Sample.app"], 0);
    assert_eq!(app["artifacts"][0]["kind"], "macos-app-bundle");
    assert_eq!(
        app["artifacts"][0]["app_bundle"]["bundle_id"],
        "org.example.sample"
    );
    assert_eq!(app["artifacts"][0]["app_bundle"]["code_signed"], true);
    assert!(
        app["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "apple-compiled-resource")
    );
}

#[test]
fn corrupt_archives_traversal_and_bounds_are_rejected() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let script = r#"
import json, struct, sys, zipfile
from pathlib import Path

root = Path(sys.argv[1])

(root / "trunc.asar").write_bytes(struct.pack("<II", 4, 20) + b"{")

def write_asar(name: str, obj: dict):
    jb = json.dumps(obj, separators=(",", ":")).encode("utf-8")
    pad = (-len(jb)) & 3
    hp = struct.pack("<I", len(jb)) + jb + b"\x00" * pad
    h = struct.pack("<I", len(hp)) + hp
    (root / name).write_bytes(struct.pack("<II", 4, len(h)) + h + b"abc")

write_asar("badjson.asar", {"notfiles": {}})
write_asar("escape.asar", {"files": {"../evil.js": {"size": 3, "offset": "0"}}})
write_asar("symlink.asar", {"files": {"link.js": {"link": "../../etc/passwd"}}})

with zipfile.ZipFile(root / "slip.nw", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("../../pwn.txt", "boom")

with zipfile.ZipFile(root / "bomb.nw", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("big.bin", b"A" * 100000)

with zipfile.ZipFile(root / "badcrc.jar", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.writestr("a.txt", b"hello world")
raw = bytearray((root / "badcrc.jar").read_bytes())
cd_idx = raw.index(b"PK\x01\x02")
raw[cd_idx + 16] ^= 0xFF
(root / "badcrc.jar").write_bytes(bytes(raw))

msi = bytearray(1536)
msi[0:8] = b"\xD0\xCF\x11\xE0\xA1\xB1\x1A\xE1"
struct.pack_into("<H", msi, 30, 9)
struct.pack_into("<H", msi, 32, 6)
struct.pack_into("<I", msi, 44, 1)
struct.pack_into("<I", msi, 48, 1)
struct.pack_into("<I", msi, 60, 0xFFFFFFFE)
struct.pack_into("<I", msi, 68, 0xFFFFFFFE)
for i in range(109):
    struct.pack_into("<I", msi, 76 + i * 4, 0 if i == 0 else 0xFFFFFFFF)
struct.pack_into("<II", msi, 512, 0xFFFFFFFD, 1)
(root / "cycle.msi").write_bytes(bytes(msi))

(root / "bad.dylib").write_bytes(b"\xCF\xFA\xED\xFE" + b"\x00" * 12)
"#;
    run_py(script, &[root.to_str().unwrap()]);

    for name in [
        "trunc.asar",
        "badjson.asar",
        "escape.asar",
        "symlink.asar",
        "slip.nw",
        "bomb.nw",
        "badcrc.jar",
        "cycle.msi",
        "bad.dylib",
    ] {
        cli(root, &["ingest", name], 2);
    }

    cli(root, &["ingest", "bomb.nw", "--max-bytes", "1024"], 2);
}

#[test]
fn strategy2_bundle_migration_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path();
    fs::create_dir_all(proj.join("scenarios")).unwrap();
    fs::create_dir_all(proj.join("migrated")).unwrap();
    fs::create_dir_all(proj.join("broken")).unwrap();
    fs::copy(
        "examples/ingest/bundle/linux-anything.toml",
        proj.join("linux-anything.toml"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/bundle/scenarios/prefs.toml",
        proj.join("scenarios/prefs.toml"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/bundle/run_bundle.js",
        proj.join("run_bundle.js"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/bundle/migrated/main.js",
        proj.join("migrated/main.js"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/bundle/broken/main.js",
        proj.join("broken/main.js"),
    )
    .unwrap();

    run_py_file(
        "examples/ingest/bundle/build_bundle.py",
        &[proj.join("dist").to_str().unwrap()],
    );
    let unpacked = proj.join("unpacked");
    cli(
        proj,
        &["ingest", "dist", "--unpack", unpacked.to_str().unwrap()],
        0,
    );
    fs::copy(
        unpacked.join("extracted/assets/template.txt"),
        proj.join("migrated/template.txt"),
    )
    .unwrap();
    fs::copy(
        unpacked.join("extracted/assets/template.txt"),
        proj.join("broken/template.txt"),
    )
    .unwrap();

    cli(proj, &["record", "--id", "source"], 0);
    cli(
        proj,
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "broken",
            "--id",
            "bad",
        ],
        1,
    );
    cli(proj, &["gate", "--run", "bad"], 1);
    cli(
        proj,
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "linux",
            "--id",
            "good",
        ],
        0,
    );
    cli(proj, &["gate", "--run", "good"], 0);
}

#[test]
#[cfg(windows)]
fn strategy2_managed_dotnet_migration_end_to_end() {
    let tmp = tempfile::tempdir().unwrap();
    let proj = tmp.path();
    fs::create_dir_all(proj.join("scenarios")).unwrap();
    fs::create_dir_all(proj.join("migrated")).unwrap();
    fs::create_dir_all(proj.join("broken")).unwrap();
    fs::copy(
        "examples/ingest/managed/linux-anything.toml",
        proj.join("linux-anything.toml"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/managed/scenarios/notes.toml",
        proj.join("scenarios/notes.toml"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/managed/migrated/notes.py",
        proj.join("migrated/notes.py"),
    )
    .unwrap();
    fs::copy(
        "examples/ingest/managed/broken/notes.py",
        proj.join("broken/notes.py"),
    )
    .unwrap();
    run_py_file(
        "examples/ingest/managed/build_managed.py",
        &[proj.join("dist").to_str().unwrap()],
    );

    cli(proj, &["record", "--id", "source"], 0);
    cli(
        proj,
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "broken",
            "--id",
            "bad",
        ],
        1,
    );
    cli(proj, &["gate", "--run", "bad"], 1);
    cli(
        proj,
        &[
            "replay",
            "--baseline",
            "source",
            "--build",
            "linux",
            "--id",
            "good",
        ],
        0,
    );
    cli(proj, &["gate", "--run", "good"], 0);
}

#[test]
fn mcp_ingest_enforces_execution_flag() {
    let tmp = tempfile::tempdir().unwrap();
    let dist = tmp.path().join("dist");
    run_py_file(
        "examples/ingest/bundle/build_bundle.py",
        &[dist.to_str().unwrap()],
    );
    let unpack_ro = tmp.path().join("ro");
    let unpack_rw = tmp.path().join("rw");

    let run_mcp = |allow_exec: bool, calls: Vec<Value>| -> Vec<Value> {
        let mut cmd = Command::new(exe());
        cmd.arg("mcp");
        if allow_exec {
            cmd.arg("--allow-execution");
        }
        let mut child = cmd
            .current_dir(tmp.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let mut stdin = child.stdin.take().unwrap();
        writeln!(
            stdin,
            "{}",
            json!({"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18"}})
        )
        .unwrap();
        for c in calls {
            writeln!(stdin, "{c}").unwrap();
        }
        drop(stdin);
        let out = child.wait_with_output().unwrap();
        String::from_utf8(out.stdout)
            .unwrap()
            .lines()
            .map(|l| serde_json::from_str(l).unwrap())
            .collect()
    };

    let ro = run_mcp(
        false,
        vec![
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ingest","arguments":{"path":"dist"}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ingest","arguments":{"path":"dist","unpack":unpack_ro.to_str().unwrap()}}}),
        ],
    );
    assert_eq!(ro[1]["result"]["isError"], false);
    assert_eq!(ro[2]["error"]["code"], -32602);
    assert!(!unpack_ro.exists());

    let rw = run_mcp(
        true,
        vec![
            json!({"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"ingest","arguments":{"path":"dist","unpack":unpack_rw.to_str().unwrap()}}}),
            json!({"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"ingest","arguments":{"verify":unpack_rw.join("provenance.json").to_str().unwrap()}}}),
        ],
    );
    assert_eq!(rw[1]["result"]["isError"], false);
    assert_eq!(rw[2]["result"]["structuredContent"]["status"], "verified");
}

#[path = "ingest/msi.rs"]
mod msi;

fn build_cab(entries: &[(&str, &[u8])]) -> Vec<u8> {
    use std::io::Cursor;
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
    let size = intern("FileSize");
    let sequence = intern("Sequence");
    let attributes = intern("Attributes");
    let s_prop_name = intern("ProductName");
    let s_prop_val = intern("CabAcmeApp");

    let mut row_ids = Vec::new();
    for (key, fname) in file_rows {
        row_ids.push((intern(key), intern(fname)));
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
    for word in [s_file_tbl; 5].into_iter()
        .chain(0x8001u16..=0x8005)
        .chain([s_file_col, size, s_fname_col, attributes, sequence])
        .chain([0x8800, 0x8104, 0x8800, 0x9502, 0x8104])
    {
        cols_tbl.extend_from_slice(&word.to_le_bytes());
    }
    let mut file_tbl = Vec::new();
    for (k, _) in &row_ids {
        file_tbl.extend_from_slice(&k.to_le_bytes());
    }
    for _ in &row_ids {
        file_tbl.extend_from_slice(&0x80010000u32.to_le_bytes());
    }
    for (_, f) in &row_ids {
        file_tbl.extend_from_slice(&f.to_le_bytes());
    }
    file_tbl.resize(file_tbl.len() + row_ids.len() * 6, 0);

    let mut prop_tbl = Vec::new();
    prop_tbl.extend_from_slice(&s_prop_name.to_le_bytes());
    prop_tbl.extend_from_slice(&s_prop_val.to_le_bytes());

    let stream_defs: Vec<(String, &[u8])> = vec![
        (encode_msi_name("_StringPool", true), &str_pool),
        (encode_msi_name("_StringData", true), &str_data),
        (encode_msi_name("_Columns", true), &cols_tbl),
        (encode_msi_name("File", true), &file_tbl),
        (encode_msi_name("Property", true), &prop_tbl),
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
        if content.is_empty() {
            stream_meta.push((name, ENDOF, 0u32));
            continue;
        }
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

    let make_dir_entry = |name: &str, obj_type: u8, start: u32, size: u32| -> [u8; 128] {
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
    dbytes.extend_from_slice(&make_dir_entry("Root Entry", 5, ENDOF, 0));
    for (name, start, size) in stream_meta {
        dbytes.extend_from_slice(&make_dir_entry(&name, 2, start, size));
    }
    dbytes.resize(SEC * 2, 0);
    sectors[dir_sec0 as usize].copy_from_slice(&dbytes[..SEC]);
    sectors[dir_sec1 as usize].copy_from_slice(&dbytes[SEC..]);

    assert!(
        fat.len() <= SEC / 4,
        "test helper supports up to {} sectors",
        SEC / 4
    );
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

fn build_minimal_pe_with_import(dll: &str, func: &str) -> Vec<u8> {
    let mut dos = [0u8; 0x80];
    dos[0..2].copy_from_slice(b"MZ");
    dos[0x3C..0x40].copy_from_slice(&0x80u32.to_le_bytes());

    let mut coff = [0u8; 20];
    coff[0..2].copy_from_slice(&0x8664u16.to_le_bytes());
    coff[2..4].copy_from_slice(&1u16.to_le_bytes());
    coff[16..18].copy_from_slice(&0xF0u16.to_le_bytes());
    coff[18..20].copy_from_slice(&0x2022u16.to_le_bytes());

    let rdata_rva = 0x1000u32;
    let mut opt = [0u8; 0xF0];
    opt[0..2].copy_from_slice(&0x20Bu16.to_le_bytes());
    opt[24..32].copy_from_slice(&0x1_8000_0000u64.to_le_bytes());
    opt[32..36].copy_from_slice(&0x1000u32.to_le_bytes());
    opt[36..40].copy_from_slice(&0x200u32.to_le_bytes());
    opt[68..70].copy_from_slice(&2u16.to_le_bytes());
    opt[108..112].copy_from_slice(&16u32.to_le_bytes());
    opt[112 + 8..112 + 12].copy_from_slice(&rdata_rva.to_le_bytes());
    opt[112 + 12..112 + 16].copy_from_slice(&40u32.to_le_bytes());

    let mut sec = [0u8; 40];
    sec[0..6].copy_from_slice(b".rdata");
    sec[8..12].copy_from_slice(&0x200u32.to_le_bytes());
    sec[12..16].copy_from_slice(&rdata_rva.to_le_bytes());
    sec[16..20].copy_from_slice(&0x200u32.to_le_bytes());
    sec[20..24].copy_from_slice(&0x200u32.to_le_bytes());
    sec[36..40].copy_from_slice(&0x4000_0040u32.to_le_bytes());

    let mut hdr = Vec::with_capacity(0x200);
    hdr.extend_from_slice(&dos);
    hdr.extend_from_slice(b"PE\0\0");
    hdr.extend_from_slice(&coff);
    hdr.extend_from_slice(&opt);
    hdr.extend_from_slice(&sec);
    hdr.resize(0x200, 0);

    let mut rdata = [0u8; 0x200];
    // Import descriptor at 0x00
    rdata[0..4].copy_from_slice(&(rdata_rva + 0x40).to_le_bytes());
    rdata[12..16].copy_from_slice(&(rdata_rva + 0x80).to_le_bytes());
    rdata[16..20].copy_from_slice(&(rdata_rva + 0x40).to_le_bytes());
    // ILT/IAT entry at 0x40 pointing to Hint/Name at 0x60
    rdata[0x40..0x48].copy_from_slice(&(u64::from(rdata_rva + 0x60)).to_le_bytes());
    // Hint/Name at 0x60
    rdata[0x62..0x62 + func.len()].copy_from_slice(func.as_bytes());
    // DLL name at 0x80
    rdata[0x80..0x80 + dll.len()].copy_from_slice(dll.as_bytes());

    hdr.extend_from_slice(&rdata);
    hdr
}

#[test]
fn large_files_over_256_mib_ingest_without_input_limit() {
    use std::io::{Seek, SeekFrom};
    let big_size = 270u64 * 1024 * 1024;

    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let dat = fs::File::create(root.join("assets.dat")).unwrap();
        dat.set_len(big_size).unwrap();
        fs::write(
            root.join("app.ps1"),
            "Get-ItemProperty -Path 'HKCU:\\Software\\Acme'\n",
        )
        .unwrap();
        let report = cli(root, &["ingest", "."], 0);
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "win.registry"),
            "{report}"
        );
    }

    {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let zip_path = root.join("huge.zip");
        let mut f = fs::File::create(&zip_path).unwrap();

        let huge_name = b"huge.bin";
        let huge_lfh_off = 0u32;
        f.write_all(b"PK\x03\x04").unwrap();
        f.write_all(&20u16.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        f.write_all(&(big_size as u32).to_le_bytes()).unwrap();
        f.write_all(&(big_size as u32).to_le_bytes()).unwrap();
        f.write_all(&(huge_name.len() as u16).to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(huge_name).unwrap();

        let body_start = f.stream_position().unwrap();
        let body_end = body_start + big_size;
        f.set_len(body_end).unwrap();
        f.seek(SeekFrom::Start(body_end)).unwrap();

        let ps_name = b"init.ps1";
        let ps_data = b"Get-ItemProperty -Path 'HKCU:\\Software\\Acme'\n";
        let ps_crc = linux_anything::ingest::archive::crc32(ps_data);
        let ps_lfh_off = f.stream_position().unwrap() as u32;
        f.write_all(b"PK\x03\x04").unwrap();
        f.write_all(&20u16.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&0u32.to_le_bytes()).unwrap();
        f.write_all(&ps_crc.to_le_bytes()).unwrap();
        f.write_all(&(ps_data.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&(ps_data.len() as u32).to_le_bytes()).unwrap();
        f.write_all(&(ps_name.len() as u16).to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(ps_name).unwrap();
        f.write_all(ps_data).unwrap();

        let cd_start = f.stream_position().unwrap() as u32;
        let write_cd = |file: &mut fs::File, name: &[u8], crc: u32, size: u32, lfh: u32| {
            file.write_all(b"PK\x01\x02").unwrap();
            file.write_all(&20u16.to_le_bytes()).unwrap();
            file.write_all(&20u16.to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u32.to_le_bytes()).unwrap();
            file.write_all(&crc.to_le_bytes()).unwrap();
            file.write_all(&size.to_le_bytes()).unwrap();
            file.write_all(&size.to_le_bytes()).unwrap();
            file.write_all(&(name.len() as u16).to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u16.to_le_bytes()).unwrap();
            file.write_all(&0u32.to_le_bytes()).unwrap();
            file.write_all(&lfh.to_le_bytes()).unwrap();
            file.write_all(name).unwrap();
        };
        write_cd(&mut f, huge_name, 0, big_size as u32, huge_lfh_off);
        write_cd(&mut f, ps_name, ps_crc, ps_data.len() as u32, ps_lfh_off);
        let cd_end = f.stream_position().unwrap() as u32;
        let cd_size = cd_end - cd_start;

        f.write_all(b"PK\x05\x06").unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.write_all(&2u16.to_le_bytes()).unwrap();
        f.write_all(&2u16.to_le_bytes()).unwrap();
        f.write_all(&cd_size.to_le_bytes()).unwrap();
        f.write_all(&cd_start.to_le_bytes()).unwrap();
        f.write_all(&0u16.to_le_bytes()).unwrap();
        f.flush().unwrap();
        drop(f);

        let report = cli(root, &["ingest", "huge.zip", "--max-bytes", "67108864"], 0);
        assert!(
            report["findings"]
                .as_array()
                .unwrap()
                .iter()
                .any(|f| f["rule"] == "win.registry"),
            "{report}"
        );
        let oversized = report["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .find(|o| o["kind"] == "zip-entry-oversized")
            .unwrap();
        assert_eq!(oversized["path"], "huge.bin");
        assert!(
            oversized["reason"]
                .as_str()
                .unwrap()
                .contains("--max-bytes"),
            "{oversized}"
        );
    }
}

#[test]
fn msi_embedded_cab_unpacks_with_file_table_mapping_and_analyzes_payloads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ps_bytes = b"Get-ItemProperty -Path 'HKCU:\\Software\\Acme'\n";
    let dll_bytes = build_minimal_pe_with_import("user32.dll", "MessageBoxW");
    let cab = build_cab(&[("fil_script", ps_bytes), ("fil_native", &dll_bytes)]);
    let msi = build_msi_with_cab(
        &cab,
        &[
            ("fil_script", "SHORT~1.PS1|setup_helper.ps1"),
            ("fil_native", "APP~1.DLL|AcmeNative.dll"),
        ],
    );
    fs::write(root.join("installer.msi"), msi).unwrap();

    let unpacked = root.join("unpacked");
    let report = cli(
        root,
        &["ingest", "installer.msi", "--unpack", unpacked.to_str().unwrap()],
        0,
    );
    assert_eq!(report["artifacts"][0]["kind"], "msi");
    assert!(
        !report["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "msi-cab"),
        "{report}"
    );
    assert!(unpacked.join("extracted/setup_helper.ps1").exists());
    assert!(unpacked.join("extracted/AcmeNative.dll").exists());
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "win.registry"),
        "{report}"
    );
    assert!(
        report["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "user32.dll"),
        "{report}"
    );

    let verified = cli(
        root,
        &["ingest", "--verify", unpacked.to_str().unwrap()],
        0,
    );
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["files_verified"], 2);
}

#[test]
fn msi_cab_respects_bounds_and_rejects_traversal() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let big_payload = vec![b'X'; 4096];
    let cab_big = build_cab(&[("fil_big", &big_payload)]);
    let msi_big = build_msi_with_cab(&cab_big, &[("fil_big", "BIG~1.BIN|big.bin")]);
    fs::write(root.join("big.msi"), msi_big).unwrap();

    let ro = cli(root, &["ingest", "big.msi", "--max-bytes", "512"], 0);
    assert!(
        ro["opaque"]
            .as_array()
            .unwrap()
            .iter()
            .any(|o| o["kind"] == "msi-cab-oversized"),
        "{ro}"
    );
    cli(
        root,
        &[
            "ingest",
            "big.msi",
            "--unpack",
            root.join("out").to_str().unwrap(),
            "--max-bytes",
            "512",
        ],
        2,
    );

    let cab_bad = build_cab(&[("../escape.dll", b"evil")]);
    let msi_bad = build_msi_with_cab(&cab_bad, &[]);
    fs::write(root.join("bad.msi"), msi_bad).unwrap();
    cli(root, &["ingest", "bad.msi"], 2);
}

#[test]
fn zip_containing_nested_msi_inspects_msi_and_cab_payloads() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let ps_bytes = b"Get-ItemProperty -Path 'HKCU:\\Software\\Nested'\n";
    let dll_bytes = build_minimal_pe_with_import("user32.dll", "MessageBoxW");
    let cab = build_cab(&[("fil_ps", ps_bytes), ("fil_dll", &dll_bytes)]);
    let msi = build_msi_with_cab(
        &cab,
        &[
            ("fil_ps", "N~1.PS1|nested_helper.ps1"),
            ("fil_dll", "N~1.DLL|NestedNative.dll"),
        ],
    );
    fs::write(root.join("nested.msi"), &msi).unwrap();
    run_py(
        r#"
import sys, zipfile
from pathlib import Path
r = Path(sys.argv[1])
with zipfile.ZipFile(r / "bundle.zip", "w", zipfile.ZIP_DEFLATED) as zf:
    zf.write(r / "nested.msi", "nested.msi")
"#,
        &[root.to_str().unwrap()],
    );

    let out = root.join("out");
    let report = cli(
        root,
        &["ingest", "bundle.zip", "--unpack", out.to_str().unwrap()],
        0,
    );
    assert!(out.join("extracted/nested.msi").exists());
    assert!(out.join("extracted/nested_helper.ps1").exists());
    assert!(out.join("extracted/NestedNative.dll").exists());
    assert!(
        report["findings"]
            .as_array()
            .unwrap()
            .iter()
            .any(|f| f["rule"] == "win.registry"),
        "{report}"
    );
    assert!(
        report["incompatible_dependencies"]
            .as_array()
            .unwrap()
            .iter()
            .any(|d| d["name"] == "user32.dll"),
        "{report}"
    );

    let verified = cli(root, &["ingest", "--verify", out.to_str().unwrap()], 0);
    assert_eq!(verified["status"], "verified");
    assert_eq!(verified["files_verified"], 3);
}

#[test]
fn default_ingest_limits_match_large_installers() {
    let out = Command::new(exe())
        .args(["ingest", "--help"])
        .output()
        .unwrap();
    assert!(out.status.success());
    let help = String::from_utf8_lossy(&out.stdout);
    assert!(help.contains("16384"), "{help}");
    assert!(help.contains("2147483648"), "{help}");
}
