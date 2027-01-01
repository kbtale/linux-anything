param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Image = "linux-anything-release:local"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$base = (New-Item -ItemType Directory -Path "target/recomp-$([guid]::NewGuid().ToString('N'))").FullName
$binDir = (New-Item -ItemType Directory -Path "$base/bins").FullName
$winV1 = (New-Item -ItemType Directory -Path "$base/win-v1/scenarios").FullName
$winV2 = (New-Item -ItemType Directory -Path "$base/win-v2/scenarios").FullName
$linDir = (New-Item -ItemType Directory -Path "$base/linux/scenarios").FullName
Write-Output "Recomp evidence in $base"

$vcvars64 = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
$vcvars32 = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars32.bat"

$srcV1 = (Resolve-Path "examples/recomp/upstream_v1/kvvault.c").Path
$srcV2 = (Resolve-Path "examples/recomp/upstream_v2/kvvault.c").Path
$srcProbe = (Resolve-Path "examples/recomp/unsupported_probe.c").Path

cmd /c "`"$vcvars64`" >nul && cl /nologo /O1 /Oi- /GS- /Gs65536 /Fo:`"$binDir\kvvault-v1-x64.obj`" `"$srcV1`" /link /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:win_main /OUT:`"$binDir\kvvault-v1-x64.exe`" kernel32.lib advapi32.lib"
if ($LASTEXITCODE) { throw "MSVC v1 x64 compile failed" }

cmd /c "`"$vcvars32`" >nul && cl /nologo /O1 /Oi- /GS- /Gs65536 /arch:IA32 /Fo:`"$binDir\kvvault-v1-x86.obj`" `"$srcV1`" /link /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:win_main /OUT:`"$binDir\kvvault-v1-x86.exe`" kernel32.lib advapi32.lib"
if ($LASTEXITCODE) { throw "MSVC v1 x86 compile failed" }

cmd /c "`"$vcvars64`" >nul && cl /nologo /O1 /Oi- /GS- /Gs65536 /Fo:`"$binDir\kvvault-v2-x64.obj`" `"$srcV2`" /link /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:win_main /OUT:`"$binDir\kvvault-v2-x64.exe`" kernel32.lib advapi32.lib"
if ($LASTEXITCODE) { throw "MSVC v2 x64 compile failed" }

cmd /c "`"$vcvars64`" >nul && cl /nologo /O1 /Oi- /GS- /Gs65536 /Fo:`"$binDir\probe.obj`" `"$srcProbe`" /link /NODEFAULTLIB /SUBSYSTEM:CONSOLE /ENTRY:win_main /OUT:`"$binDir\probe.exe`" kernel32.lib user32.lib"
if ($LASTEXITCODE) { throw "MSVC negative probe compile failed" }

$regV1 = "Software\LA_Recomp_V1_$([guid]::NewGuid().ToString('N'))"
$regV2 = "Software\LA_Recomp_V2_$([guid]::NewGuid().ToString('N'))"

try {
    Copy-Item "examples/recomp/scenarios/vault_v1.toml" "$winV1/"
    Copy-Item "examples/recomp/scenarios/vault_errors.toml" "$winV1/"
    @"
[profiles.original]
tool = "kvvault"
program = "$($binDir -replace '\\','/')/kvvault-v1-x64.exe"
[profiles.original.env]
KVVAULT_REG_KEY = "$($regV1 -replace '\\','\\')"
"@ | Set-Content "$base/win-v1/linux-anything.toml" -Encoding ascii

    Push-Location -LiteralPath "$base/win-v1"
    try {
        & $cli record --id v1-win --json | Set-Content "$base/v1-win-record.json" -Encoding utf8
        if ($LASTEXITCODE) { throw "Windows v1 record failed" }
        & $cli export v1-win --out "$base/v1-win.labundle" --json | Out-Null
        if ($LASTEXITCODE) { throw "Windows v1 export failed" }
    } finally {
        Pop-Location
    }

    Copy-Item "examples/recomp/scenarios/vault_v2.toml" "$winV2/"
    @"
[profiles.original]
tool = "kvvault"
program = "$($binDir -replace '\\','/')/kvvault-v2-x64.exe"
[profiles.original.env]
KVVAULT_REG_KEY = "$($regV2 -replace '\\','\\')"
"@ | Set-Content "$base/win-v2/linux-anything.toml" -Encoding ascii

    Push-Location -LiteralPath "$base/win-v2"
    try {
        & $cli record --id v2-win --json | Set-Content "$base/v2-win-record.json" -Encoding utf8
        if ($LASTEXITCODE) { throw "Windows v2 record failed" }
        & $cli export v2-win --out "$base/v2-win.labundle" --json | Out-Null
        if ($LASTEXITCODE) { throw "Windows v2 export failed" }
    } finally {
        Pop-Location
    }
} finally {
    if (Test-Path "HKCU:\$regV1") { reg.exe delete "HKCU\$regV1" /f | Out-Null }
    if (Test-Path "HKCU:\$regV2") { reg.exe delete "HKCU\$regV2" /f | Out-Null }
}

$withheld = (New-Item -ItemType Directory -Path "$base/withheld").FullName
Copy-Item "$binDir\kvvault-v1-x64.exe" "$withheld\"
Copy-Item "$binDir\kvvault-v1-x86.exe" "$withheld\"
Copy-Item "$binDir\kvvault-v2-x64.exe" "$withheld\"
Copy-Item "$binDir\probe.exe" "$withheld\"

$verifyPy = @'
import json, shutil, subprocess
from pathlib import Path

base = Path("/evidence")
withheld = base / "withheld"
assert not list(withheld.glob("*.c")), "source code leaked into withheld directory"

def run(cmd, cwd, expected):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={cmd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def la(args, cwd, expected):
    p = run(["/bin/la", *args, "--json"], cwd, expected)
    return json.loads(p.stdout)

probe = la(["recompile", str(withheld / "probe.exe")], base, 1)
assert probe["status"] == "unsupported", probe
assert len(probe["unsupported_instructions"]) >= 1, probe
assert any(u["function"] == "MessageBoxA" for u in probe["unsupported_imports"]), probe

out_x64 = base / "recomp-v1-x64"
bin_x64 = base / "kvvault-v1-x64-linux"
r64 = la(["recompile", str(withheld / "kvvault-v1-x64.exe"), "--out", str(out_x64), "--compile", str(bin_x64), "--cc", "gcc"], base, 0)
assert r64["native_linux_verified"] is True and r64["windows_runtime_detected"] is False, r64
assert (out_x64 / "ir.json").is_file() and (out_x64 / "recompiled.c").is_file()

out_x86 = base / "recomp-v1-x86"
bin_x86 = base / "kvvault-v1-x86-linux"
r32 = la(["recompile", str(withheld / "kvvault-v1-x86.exe"), "--out", str(out_x86), "--compile", str(bin_x86), "--cc", "gcc"], base, 0)
assert r32["arch"] == "x86" and r32["native_linux_verified"] is True and r32["windows_runtime_detected"] is False, r32

out_v2 = base / "recomp-v2-x64"
bin_v2 = base / "kvvault-v2-x64-linux"
rv2 = la(["recompile", str(withheld / "kvvault-v2-x64.exe"), "--out", str(out_v2), "--compile", str(bin_v2), "--cc", "gcc"], base, 0)
assert rv2["native_linux_verified"] is True and rv2["windows_runtime_detected"] is False, rv2

for b in [bin_x64, bin_x86, bin_v2]:
    dep = la(["deps", str(b)], base, 0)
    assert dep["status"] == "resolved", dep

proj = base / "proj-v1"
(proj / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/vault_v1.toml", proj / "scenarios" / "vault_v1.toml")
shutil.copy("/scenarios/vault_errors.toml", proj / "scenarios" / "vault_errors.toml")
(proj / "linux-anything.toml").write_text(f"""
[profiles.linux]
tool = "kvvault"
program = "{bin_x64}"

[profiles.linux-x86]
tool = "kvvault"
program = "{bin_x86}"
""")
(proj / "distribution.toml").write_text("""
baseline = "v1-win"
[package]
runtime_branch = "24.08"
name = "kvvault"
version = "1.0.0"
license = "LicenseRef-Local"
[matrix.native]
profile = "linux"
""")

la(["import", str(base / "v1-win.labundle")], proj, 0)
la(["replay", "--baseline", "v1-win", "--build", "linux", "--id", "v1-x64"], proj, 0)
la(["gate", "--run", "v1-x64"], proj, 0)
la(["replay", "--baseline", "v1-win", "--build", "linux-x86", "--id", "v1-x86"], proj, 0)
la(["gate", "--run", "v1-x86"], proj, 0)

deb1 = base / "kvvault-v1.deb"
la(["package", "--format", "deb", "--run", "v1-x64", "--out", str(deb1)], proj, 0)
smoke1 = la(["smoke", str(deb1)], proj, 0)
assert smoke1["status"] == "passed", smoke1

proj2 = base / "proj-v2"
(proj2 / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/vault_v2.toml", proj2 / "scenarios" / "vault_v2.toml")
(proj2 / "linux-anything.toml").write_text(f"""
[profiles.linux-old]
tool = "kvvault"
program = "{bin_x64}"

[profiles.linux]
tool = "kvvault"
program = "{bin_v2}"
""")
(proj2 / "distribution.toml").write_text("""
baseline = "v2-win"
[package]
runtime_branch = "24.08"
name = "kvvault"
version = "2.0.0"
license = "LicenseRef-Local"
[matrix.native]
profile = "linux"
""")
la(["import", str(base / "v2-win.labundle")], proj2, 0)
v1_on_v2 = la(["replay", "--baseline", "v2-win", "--build", "linux-old", "--id", "v1-on-v2"], proj2, 1)
assert v1_on_v2["status"] == "failed" and len(v1_on_v2["differences"]) >= 2, v1_on_v2
la(["gate", "--run", "v1-on-v2"], proj2, 1)

la(["replay", "--baseline", "v2-win", "--build", "linux", "--id", "v2-ok"], proj2, 0)
la(["gate", "--run", "v2-ok"], proj2, 0)
deb2 = base / "kvvault-v2.deb"
la(["package", "--format", "deb", "--run", "v2-ok", "--out", str(deb2)], proj2, 0)
shutil.copytree(proj / ".linux-anything", proj2 / ".linux-anything", dirs_exist_ok=True)
smoke2 = la(["smoke", str(deb2), "--upgrade-from", str(deb1)], proj2, 0)
assert smoke2["status"] == "passed", smoke2

(base / "recomp-verify.json").write_text(json.dumps({
    "negative_probe_blocked": True,
    "v1_x64_recompiled_elf": r64["elf_arch"],
    "v1_x86_recompiled_elf": r32["elf_arch"],
    "v2_x64_recompiled_elf": rv2["elf_arch"],
    "v1_deb_smoke": smoke1["status"],
    "v1_on_v2_rejected": True,
    "v2_deb_upgrade_smoke": smoke2["status"],
}, indent=2))
print("RECOMP END-TO-END VERIFIED")
'@
[System.IO.File]::WriteAllText("$base/verify.py", ($verifyPy -replace "`r`n", "`n"), [System.Text.Encoding]::ASCII)

$root = (Resolve-Path ".").Path
docker run --rm --pull never --network none `
    --mount "type=bind,src=$runner,dst=/bin/la,readonly" `
    --mount "type=bind,src=$root/examples/recomp/scenarios,dst=/scenarios,readonly" `
    --mount "type=bind,src=$base,dst=/evidence" `
    $Image python3 /evidence/verify.py
if ($LASTEXITCODE) { throw "Recomp Docker verification failed" }
Get-Content "$base/recomp-verify.json"
