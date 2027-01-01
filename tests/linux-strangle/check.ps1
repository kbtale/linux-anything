param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Image = "linux-anything-traps:local"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$base = (New-Item -ItemType Directory -Path "target/strangle-$([guid]::NewGuid().ToString('N'))").FullName
$winProj = (New-Item -ItemType Directory -Path "$base/win").FullName
$linProj = (New-Item -ItemType Directory -Path "$base/linux").FullName
Write-Output "Strangle evidence in $base"

Copy-Item examples/strangle/* $winProj -Recurse
New-Item -ItemType Directory -Path "$winProj/dist" -Force | Out-Null
$vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmd /c "`"$vcvars`" >nul && cl /nologo /Fo:`"$winProj\dist\\`" /Fe:`"$winProj\dist\workstation-win.exe`" `"$winProj\src\main.c`" `"$winProj\src\win_adapters.c`" advapi32.lib ws2_32.lib"
if ($LASTEXITCODE) { throw "MSVC strangle compile failed" }

Push-Location -LiteralPath $winProj
try {
    & $cli record --id win-strangle --json | Set-Content "$base/win-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows strangle record failed" }
    & $cli export win-strangle --out "$base/win-strangle.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows strangle export failed" }
} finally {
    Pop-Location
}

Copy-Item examples/strangle/* $linProj -Recurse
Remove-Item -LiteralPath "$linProj/src/win_adapters.c" -Force
New-Item -ItemType Directory -Path "$linProj/dist" -Force | Out-Null

$verifyScript = @'
import json, os, shutil, subprocess
from pathlib import Path

base = Path("/evidence")
lin = base / "linux"
dist = lin / "dist"
compat_dir = lin / "compat" / "win_runtime"
compat_so = compat_dir / "libwincompat.so"

def run(cmd, cwd, expected=0, env=None):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, env=env)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={cmd} cwd={cwd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def la(args, cwd, expected=0):
    p = run(["/bin/la", *args, "--json"], cwd, expected)
    return json.loads(p.stdout)

def build_compat_linked():
    run([
        "gcc", "-O2", "-o", str(dist / "workstation"),
        str(lin / "src" / "main.c"),
        str(lin / "src" / "config_adapter.c"),
        str(lin / "src" / "ipc_adapter.c"),
        str(lin / "src" / "net_adapter.c"),
        "-I", str(lin / "src"),
        "-ldl", "-Wl,-rpath,$ORIGIN/../compat/win_runtime",
    ], lin, 0)

def build_native_only():
    run([
        "gcc", "-O2", "-o", str(dist / "workstation"),
        str(lin / "src" / "main.c"),
        str(lin / "src" / "config_adapter.c"),
        str(lin / "src" / "ipc_adapter.c"),
        str(lin / "src" / "net_adapter.c"),
        "-I", str(lin / "src"),
    ], lin, 0)

la(["import", str(base / "win-strangle.labundle")], lin, 0)
la(["plan"], lin, 0)

run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(compat_so), str(compat_dir / "wincompat.c")], lin, 0)
build_compat_linked()

r0 = la(["replay", "--baseline", "win-strangle", "--id", "r0"], lin, 0)
assert r0["fallback_count"] >= 3, r0
led0 = la(["ledger"], lin, 0)
assert led0["total_fallbacks"] >= 3 and not led0["release_ready"], led0
la(["gate", "--run", "r0"], lin, 3)

rep_cfg = la(["replace", "configuration", "--file", "src/config_adapter.c", "--from", "adapters/config_native.c", "--id", "chg-cfg"], lin, 0)
assert rep_cfg["status"] == "applied"
cfg_path = lin / "src" / "config_adapter.c"
cfg_text = cfg_path.read_text(encoding="utf-8")
cfg_path.write_text(cfg_text.replace("return 1;", "return 2;"), encoding="utf-8")
build_compat_linked()
r_cfg = la(["replay", "--baseline", "win-strangle", "--case", "configuration", "--id", "r-cfg"], lin, 0)
assert r_cfg["fallback_count"] == 0, r_cfg
la(["gate", "--run", "r-cfg", "--scope", "configuration"], lin, 0)

rep_bad = la(["replace", "ipc", "--file", "src/ipc_adapter.c", "--from", "adapters/ipc_faulty.c", "--id", "bad-ipc"], lin, 0)
assert rep_bad["status"] == "applied"
build_compat_linked()
r_bad = la(["replay", "--baseline", "win-strangle", "--case", "ipc", "--id", "r-bad"], lin, 1)
assert r_bad["failed"] == 1, r_bad
la(["handoff", "--task", "ipc", "--note", "agent1 paused after bad-ipc failure"], lin, 0)

agent2_code = '''
import json, subprocess
from pathlib import Path
lin = Path("/evidence/linux")
def la(args, expected=0):
    p = subprocess.run(["/bin/la", *args, "--json"], cwd=lin, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"agent2 {args}: {p.returncode} {p.stdout} {p.stderr}")
    return json.loads(p.stdout)
st = la(["status"])
cfg_task = next(t for t in st["tasks"] if t["id"] == "configuration")
assert cfg_task["state"] == "ready" and cfg_task["stale"] == "candidate changed", cfg_task
handoff = (lin / ".linux-anything" / "HANDOFF.md").read_text(encoding="utf-8")
assert "agent1 paused after bad-ipc failure" in handoff
rb = la(["rollback", "bad-ipc"])
assert rb["status"] == "rolled_back"
rep = la(["replace", "ipc", "--file", "src/ipc_adapter.c", "--from", "adapters/ipc_native.c", "--id", "good-ipc"])
assert rep["status"] == "applied"
'''
run(["python3", "-c", agent2_code], lin, 0)
build_compat_linked()
r_ipc = la(["replay", "--baseline", "win-strangle", "--case", "ipc", "--id", "r-ipc"], lin, 0)
assert r_ipc["fallback_count"] == 0, r_ipc
la(["gate", "--run", "r-ipc", "--scope", "ipc"], lin, 0)

rep_net = la(["replace", "networking", "--file", "src/net_adapter.c", "--from", "adapters/net_native.c", "--id", "good-net"], lin, 0)
assert rep_net["status"] == "applied"
build_native_only()
r_net = la(["replay", "--baseline", "win-strangle", "--case", "networking", "--id", "r-net"], lin, 0)
assert r_net["fallback_count"] == 0, r_net
la(["gate", "--run", "r-net", "--scope", "networking"], lin, 0)

r_full = la(["replay", "--baseline", "win-strangle", "--id", "r-full"], lin, 0)
assert r_full["fallback_count"] == 0, r_full
blocked = la(["gate", "--run", "r-full"], lin, 3)
assert "compatibility components still present" in blocked["reason"], blocked

la(["retire", "wincompat", "--remove"], lin, 0)
la(["retire", "runtime", "--remove"], lin, 0)
assert not compat_dir.exists()

deps = la(["deps", str(dist / "workstation")], lin, 0)
assert deps["status"] == "resolved", deps
assert not any("wincompat" in json.dumps(e) for e in deps["edges"]), deps

la(["gate", "--run", "r-full"], lin, 0)
led_final = la(["ledger"], lin, 0)
assert led_final["total_fallbacks"] == 0, led_final
assert led_final["remaining_compat"] == [], led_final
assert led_final["release_ready"] is True, led_final

install_dir = Path("/tmp/installed-workstation/bin")
install_dir.mkdir(parents=True, exist_ok=True)
installed_bin = install_dir / "workstation"
shutil.copy2(dist / "workstation", installed_bin)
ipc_out = run([str(installed_bin), "ipc", "ping", "installed-ok"], Path("/tmp"), 0).stdout.strip()
assert ipc_out == "ipc:installed-ok", ipc_out

cfg_env = os.environ.copy()
cfg_env["LA_PREFERENCE"] = "/tmp/installed-workstation/pref.txt"
run([str(installed_bin), "config", "set", "native-saved"], Path("/tmp"), 0, env=cfg_env)
cfg_out = run([str(installed_bin), "config", "get"], Path("/tmp"), 0, env=cfg_env).stdout.strip()
assert cfg_out == "native-saved", cfg_out

(base / "strangle-verify.json").write_text(json.dumps({
    "initial_fallbacks": led0["total_fallbacks"],
    "config_after_change1_fallbacks": r_cfg["fallback_count"],
    "bad_ipc_failed": r_bad["failed"],
    "agent2_rollback_and_fix": True,
    "final_fallbacks": led_final["total_fallbacks"],
    "remaining_compat": led_final["remaining_compat"],
    "release_ready": led_final["release_ready"],
    "compat_dir_exists": compat_dir.exists(),
    "installed_ipc_output": ipc_out,
    "installed_config_output": cfg_out,
}, indent=2), encoding="utf-8")
print("Linux Strategy 3 incremental strangle verification passed")
'@
$verifyPath = Join-Path $base "verify.py"
$verifyScript | Set-Content -LiteralPath $verifyPath -Encoding utf8

docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" --workdir /evidence $Image python3 /evidence/verify.py
if ($LASTEXITCODE) { throw "Linux strangle verification failed" }
