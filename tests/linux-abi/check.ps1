param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Image = "linux-anything-traps:local"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$zig = (Resolve-Path -LiteralPath "target/mac-check-tools/ziglang/zig.exe").Path
$base = (New-Item -ItemType Directory -Path "target/abi-$([guid]::NewGuid().ToString('N'))").FullName
$winProj = (New-Item -ItemType Directory -Path "$base/win").FullName
$linProj = (New-Item -ItemType Directory -Path "$base/linux").FullName
Write-Output "ABI evidence in $base"

Copy-Item examples/abi/* $winProj -Recurse
New-Item -ItemType Directory -Path "$winProj/dist" -Force | Out-Null
$vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmd /c "`"$vcvars`" >nul && cl /nologo /Fo:`"$winProj\dist\cli.obj`" /Fe:`"$winProj\dist\ledger-win.exe`" `"$winProj\cli.c`""
if ($LASTEXITCODE) { throw "MSVC compile failed" }

Push-Location -LiteralPath $winProj
try {
    & $cli record --id win-x64 --json | Set-Content "$base/win-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows record failed" }
    & $cli export win-x64 --out "$base/win-x64.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows export failed" }
} finally {
    Pop-Location
}

Copy-Item examples/abi/* $linProj -Recurse
New-Item -ItemType Directory -Path "$linProj/dist" -Force | Out-Null
New-Item -ItemType Directory -Force -Path "target/zig-cache","target/zig-local" | Out-Null
$env:ZIG_GLOBAL_CACHE_DIR = (Resolve-Path "target/zig-cache").Path
$env:ZIG_LOCAL_CACHE_DIR = (Resolve-Path "target/zig-local").Path
& $zig cc -target aarch64-linux-musl -static "$linProj/cli.c" -o "$linProj/dist/ledger-arm64"
if ($LASTEXITCODE) { throw "Zig arm64 compile failed" }

$verifyScript = @'
import json, os, shutil, subprocess
from pathlib import Path

base = Path("/evidence")
lin = base / "linux"
dist = lin / "dist"

def run(cmd, cwd, expected):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={cmd} cwd={cwd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def la(args, cwd, expected):
    p = run(["/bin/la", *args, "--json"], cwd, expected)
    return json.loads(p.stdout)

run(["gcc", "-O2", "-o", str(dist / "ledger-x64"), str(lin / "cli.c")], lin, 0)

arm_deps = la(["deps", str(dist / "ledger-arm64"), "--target", "linux-arm64-musl"], lin, 0)
assert arm_deps["status"] == "resolved"

la(["import", str(base / "win-x64.labundle")], lin, 0)
rx64 = la(["replay", "--baseline", "win-x64", "--build", "linux-x64", "--id", "x64"], lin, 0)
assert rx64["source_binary_arch"] == "x86_64" and rx64["candidate_binary_arch"] == "x86_64", rx64
la(["gate", "--run", "x64"], lin, 0)

rarm = la(["replay", "--baseline", "win-x64", "--build", "linux-arm64", "--id", "arm64"], lin, 0)
assert rarm["source_binary_arch"] == "x86_64" and rarm["candidate_binary_arch"] == "arm64", rarm
la(["gate", "--run", "arm64"], lin, 0)

arm_rec = la(["record", "--profile", "linux-arm64", "--id", "src-arm64"], lin, 0)
assert arm_rec["cases"] == 1
rx_from_arm = la(["replay", "--baseline", "src-arm64", "--build", "linux-x64", "--id", "x64-from-arm"], lin, 0)
assert rx_from_arm["source_binary_arch"] == "arm64" and rx_from_arm["candidate_binary_arch"] == "x86_64", rx_from_arm
la(["gate", "--run", "x64-from-arm"], lin, 0)

plug_dir = base / "plug"
(plug_dir / "plugins").mkdir(parents=True)
(plug_dir / "src").mkdir()
(plug_dir / "src" / "host.c").write_text('#include <dlfcn.h>\nint main(void){void *h=dlopen("libaudit_plugin.so",RTLD_NOW);return h?0:1;}\n')
(plug_dir / "src" / "plugin.c").write_text('int audit_ping(void){return 7;}\n')
run(["gcc", "-o", str(plug_dir / "host"), "-Wl,-rpath,$ORIGIN/plugins", str(plug_dir / "src" / "host.c"), "-ldl"], plug_dir, 0)
missing = la(["deps", str(plug_dir / "host"), "--source", str(plug_dir / "src")], plug_dir, 1)
assert any("missing runtime plugin: libaudit_plugin.so" in i for i in missing["issues"]), missing
run(["gcc", "-shared", "-fPIC", "-o", str(plug_dir / "plugins" / "libaudit_plugin.so"), str(plug_dir / "src" / "plugin.c")], plug_dir, 0)
found = la(["deps", str(plug_dir / "host"), "--source", str(plug_dir / "src")], plug_dir, 0)
assert any(item["name"] == "libaudit_plugin.so" and item["status"] == "resolved" for item in found["lineage"]), found

ver_dir = base / "symver"
ver_dir.mkdir()
(ver_dir / "v1.map").write_text("LEDGER_1.0 { global: sym_fn; local: *; };\n")
(ver_dir / "v2.map").write_text("LEDGER_2.0 { global: sym_fn; local: *; };\n")
(ver_dir / "lib.c").write_text("int sym_fn(void) { return 42; }\n")
(ver_dir / "app.c").write_text("extern int sym_fn(void); int main(void) { return sym_fn() == 42 ? 0 : 1; }\n")
run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libver.so", "-Wl,--version-script=v2.map", "-o", "libver.so", "lib.c"], ver_dir, 0)
run(["gcc", "-Wl,-rpath,$ORIGIN", "-L.", "-o", "app", "app.c", "-lver"], ver_dir, 0)
la(["deps", str(ver_dir / "app")], ver_dir, 0)
run(["gcc", "-shared", "-fPIC", "-Wl,-soname,libver.so", "-Wl,--version-script=v1.map", "-o", "libver.so", "lib.c"], ver_dir, 0)
bad_ver = la(["deps", str(ver_dir / "app")], ver_dir, 1)
assert any("missing version LEDGER_2.0" in i for i in bad_ver["issues"]), bad_ver

abi_dir = base / "rtabi"
abi_dir.mkdir()
run(["gcc", "-shared", "-fPIC", "-o", str(abi_dir / "libgood.so"), str(lin / "ledger.c")], abi_dir, 0)
run(["gcc", "-shared", "-fPIC", "-DBROKEN_ABI_LONG=1", "-o", str(abi_dir / "libbad.so"), str(lin / "ledger.c")], abi_dir, 0)
la(["abi", str(lin / "ledger.h"), "--caller", str(lin / "caller_good.py")], abi_dir, 0)
la(["abi", str(lin / "ledger.h"), "--caller", str(lin / "caller_bad.py")], abi_dir, 1)
good_out = run(["python3", str(lin / "caller_good.py"), str(abi_dir / "libgood.so"), "250", "4", "1"], abi_dir, 0).stdout.strip()
assert good_out == "1050", good_out
bad_out = run(["python3", str(lin / "caller_bad.py"), str(abi_dir / "libgood.so"), "250", "4", "1"], abi_dir, 0).stdout.strip()
assert bad_out != "1050", bad_out

(base / "abi-verify.json").write_text(json.dumps({
    "x64_from_win": rx64["status"],
    "arm64_from_win": rarm["status"],
    "x64_from_arm64": rx_from_arm["status"],
    "runtime_plugin_missing_detected": True,
    "symbol_version_mismatch_detected": True,
    "abi_good_output": good_out,
    "abi_bad_output": bad_out,
}, indent=2), encoding="utf-8")
print("Linux ABI, plugin, symbol version, and x86_64/arm64 cross-arch verification passed")
'@
$verifyPath = Join-Path $base "verify.py"
$verifyScript | Set-Content -LiteralPath $verifyPath -Encoding utf8

docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" --workdir /evidence $Image python3 /evidence/verify.py
if ($LASTEXITCODE) { throw "Linux ABI verification failed" }
