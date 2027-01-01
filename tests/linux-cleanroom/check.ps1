param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Image = "linux-anything-release:local"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$root = (Resolve-Path ".").Path
$base = (New-Item -ItemType Directory -Path "target/cleanroom-$([guid]::NewGuid().ToString('N'))").FullName
$binDir = (New-Item -ItemType Directory -Path "$base/bins").FullName
$fwDir = "$base/firewall"
Write-Output "Clean-room evidence in $base"

$vcvars64 = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
$srcWinV1 = (Resolve-Path "examples/cleanroom/upstream_v1/ledgerbook.c").Path
$srcWinV2 = (Resolve-Path "examples/cleanroom/upstream_v2/ledgerbook.c").Path

cmd /c "`"$vcvars64`" >nul && cl /nologo /O2 /Fe:`"$binDir\ledgerbook-v1.exe`" /Fo:`"$binDir\v1.obj`" `"$srcWinV1`""
if ($LASTEXITCODE) { throw "MSVC ledgerbook v1 compile failed" }
cmd /c "`"$vcvars64`" >nul && cl /nologo /O2 /Fe:`"$binDir\ledgerbook-v2.exe`" /Fo:`"$binDir\v2.obj`" `"$srcWinV2`""
if ($LASTEXITCODE) { throw "MSVC ledgerbook v2 compile failed" }

foreach ($spec in @(
    @{ tag = "v1-pub"; exe = "ledgerbook-v1.exe"; scen = "public_v1.toml" },
    @{ tag = "v1-wh";  exe = "ledgerbook-v1.exe"; scen = "withheld_v1.toml" },
    @{ tag = "v2-pub"; exe = "ledgerbook-v2.exe"; scen = "public_v2.toml" },
    @{ tag = "v2-wh";  exe = "ledgerbook-v2.exe"; scen = "withheld_v2.toml" }
)) {
    $d = (New-Item -ItemType Directory -Path "$base/win-$($spec.tag)/scenarios").FullName
    Copy-Item "examples/cleanroom/scenarios/$($spec.scen)" "$d/"
    @"
[profiles.original]
tool = "ledgerbook"
program = "$($binDir -replace '\\','/')/$($spec.exe)"
"@ | Set-Content "$base/win-$($spec.tag)/linux-anything.toml" -Encoding ascii
    Push-Location -LiteralPath "$base/win-$($spec.tag)"
    try {
        & $cli record --id $spec.tag --json | Out-Null
        if ($LASTEXITCODE) { throw "Windows record failed for $($spec.tag)" }
        & $cli export $spec.tag --out "$base/$($spec.tag).labundle" --json | Out-Null
        if ($LASTEXITCODE) { throw "Windows export failed for $($spec.tag)" }
    } finally {
        Pop-Location
    }
}

& $cli cleanroom init --dir $fwDir --name ledgerbook --original "$binDir\ledgerbook-v1.exe" --observer obs-1 --implementer imp-1 --evaluator eval-1 --json | Out-Null
if ($LASTEXITCODE) { throw "cleanroom init failed" }

$badSpec = "$base/bad.spec.json"
'{"note":"leaked PROPRIETARY_INTERNAL_LEDGER_TAG_9481 from dirty binary"}' | Set-Content $badSpec -Encoding ascii
& $cli cleanroom observe --dir $fwDir --actor obs-1 --spec $badSpec --marker PROPRIETARY_INTERNAL_LEDGER_TAG_9481 --revision bad-rev --json | Out-Null
if ($LASTEXITCODE) { throw "cleanroom observe bad-rev failed" }

& $cli cleanroom review --dir $fwDir --reviewer rev-1 --revision bad-rev --approve --note "should reject" --json | Out-Null
if ($LASTEXITCODE -ne 1) { throw "expected contamination rejection (exit 1), got $LASTEXITCODE" }

$ErrorActionPreference = "Continue"
& $cli cleanroom review --dir $fwDir --reviewer obs-1 --revision bad-rev --approve --note "same actor" --json 2>&1 | Out-Null
$sameActorCode = $LASTEXITCODE
$ErrorActionPreference = "Stop"
if ($sameActorCode -eq 0) { throw "expected same-actor reviewer rejection" }

& $cli cleanroom observe --dir $fwDir --actor obs-1 --spec "examples/cleanroom/specs/v1.spec.json" --markdown "examples/cleanroom/specs/v1.spec.md" --marker PROPRIETARY_INTERNAL_LEDGER_TAG_9481 --revision v1 --json | Out-Null
if ($LASTEXITCODE) { throw "cleanroom observe v1 failed" }
& $cli cleanroom review --dir $fwDir --reviewer rev-1 --revision v1 --approve --note "clean behavioral spec v1" --json | Out-Null
if ($LASTEXITCODE) { throw "cleanroom review v1 approve failed" }

$verifyPy = @'
import json, shutil, subprocess
from pathlib import Path

base = Path("/evidence")
fw = base / "firewall"
clean_root = fw / "clean"
assert (clean_root / "spec" / "behavior.spec.json").is_file()
assert (clean_root / "spec" / "transfer.json").is_file()

def run(cmd, cwd, expected):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={cmd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def la(args, cwd, expected):
    p = run(["/bin/la", *args, "--json"], cwd, expected)
    return json.loads(p.stdout)

src_v1 = clean_root / "ledgerbook_v1.c"
bin_v1 = clean_root / "ledgerbook-v1"
shutil.copy("/clean_src/clean_v1/ledgerbook.c", src_v1)
run(["gcc", "-O2", "-std=c11", "-Wall", str(src_v1), "-o", str(bin_v1)], clean_root, 0)

audit1 = la(["cleanroom", "audit", "--dir", str(fw), "--binary", str(bin_v1)], base, 0)
assert audit1["passed"] is True and audit1["native_linux_verified"] is True and audit1["windows_runtime_detected"] is False, audit1

pub1 = base / "eval-pub-v1"
(pub1 / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/public_v1.toml", pub1 / "scenarios" / "public_v1.toml")
(pub1 / "linux-anything.toml").write_text(f"""
[profiles.linux]
tool = "ledgerbook"
program = "{bin_v1}"
""")
(pub1 / "distribution.toml").write_text("""
baseline = "v1-pub"
[package]
runtime_branch = "24.08"
name = "ledgerbook"
version = "1.0.0"
license = "LicenseRef-Local"
[matrix.native]
profile = "linux"
""")

wh1 = fw / "eval" / "withheld" / "v1"
(wh1 / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/withheld_v1.toml", wh1 / "scenarios" / "withheld_v1.toml")
(wh1 / "linux-anything.toml").write_text(f"""
[profiles.linux]
tool = "ledgerbook"
program = "{bin_v1}"
""")

ev1 = la([
    "cleanroom", "evaluate",
    "--dir", str(fw),
    "--actor", "eval-1",
    "--baseline", str(base / "v1-pub.labundle"),
    "--candidate-project", str(pub1),
    "--withheld-baseline", str(base / "v1-wh.labundle"),
    "--withheld-project", str(wh1),
    "--binary", str(bin_v1),
], base, 0)
assert ev1["passed"] and ev1["public_passed"] and ev1["withheld_passed"] and ev1["firewall_ok"] and ev1["native_linux_verified"], ev1

la(["replay", "--baseline", "v1-pub", "--build", "linux", "--id", "pkg-v1"], pub1, 0)
deb1 = base / "ledgerbook-v1.deb"
la(["package", "--format", "deb", "--run", "pkg-v1", "--out", str(deb1)], pub1, 0)
smoke1 = la(["smoke", str(deb1)], pub1, 0)
assert smoke1["status"] == "passed", smoke1

la(["cleanroom", "observe", "--dir", str(fw), "--actor", "obs-1", "--spec", "/specs/v2.spec.json", "--markdown", "/specs/v2.spec.md", "--revision", "v2"], base, 0)
la(["cleanroom", "review", "--dir", str(fw), "--reviewer", "rev-1", "--revision", "v2", "--approve", "--note", "clean behavioral spec v2"], base, 0)

bin_v1.unlink()
src_v2 = clean_root / "ledgerbook_v2.c"
bin_v2 = clean_root / "ledgerbook-v2"
shutil.copy("/clean_src/clean_v2/ledgerbook.c", src_v2)
run(["gcc", "-O2", "-std=c11", "-Wall", str(src_v2), "-o", str(bin_v2)], clean_root, 0)

pub2 = base / "eval-pub-v2"
(pub2 / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/public_v2.toml", pub2 / "scenarios" / "public_v2.toml")
(pub2 / "linux-anything.toml").write_text(f"""
[profiles.linux]
tool = "ledgerbook"
program = "{bin_v2}"
""")
(pub2 / "distribution.toml").write_text("""
baseline = "v2-pub"
[package]
runtime_branch = "24.08"
name = "ledgerbook"
version = "2.0.0"
license = "LicenseRef-Local"
[matrix.native]
profile = "linux"
""")

wh2 = fw / "eval" / "withheld" / "v2"
(wh2 / "scenarios").mkdir(parents=True)
shutil.copy("/scenarios/withheld_v2.toml", wh2 / "scenarios" / "withheld_v2.toml")
(wh2 / "linux-anything.toml").write_text(f"""
[profiles.linux]
tool = "ledgerbook"
program = "{bin_v2}"
""")

ev2 = la([
    "cleanroom", "evaluate",
    "--dir", str(fw),
    "--actor", "eval-1",
    "--baseline", str(base / "v2-pub.labundle"),
    "--candidate-project", str(pub2),
    "--withheld-baseline", str(base / "v2-wh.labundle"),
    "--withheld-project", str(wh2),
    "--binary", str(bin_v2),
], base, 0)
assert ev2["passed"] and ev2["public_passed"] and ev2["withheld_passed"], ev2

la(["replay", "--baseline", "v2-pub", "--build", "linux", "--id", "pkg-v2"], pub2, 0)
deb2 = base / "ledgerbook-v2.deb"
la(["package", "--format", "deb", "--run", "pkg-v2", "--out", str(deb2)], pub2, 0)
shutil.copytree(pub1 / ".linux-anything", pub2 / ".linux-anything", dirs_exist_ok=True)
smoke2 = la(["smoke", str(deb2), "--upgrade-from", str(deb1)], pub2, 0)
assert smoke2["status"] == "passed", smoke2

leaked = clean_root / "leaked.exe"
shutil.copy(base / "bins" / "ledgerbook-v1.exe", leaked)
tampered = la(["cleanroom", "audit", "--dir", str(fw)], base, 1)
assert not tampered["passed"] and len(tampered["clean_contamination"]) >= 1, tampered
leaked.unlink()

(base / "cleanroom-verify.json").write_text(json.dumps({
    "contamination_rejected": True,
    "same_actor_rejected": True,
    "v1_verdict": ev1["passed"],
    "v1_withheld_passed": ev1["withheld_passed"],
    "v1_deb_smoke": smoke1["status"],
    "v2_verdict": ev2["passed"],
    "v2_withheld_passed": ev2["withheld_passed"],
    "v2_deb_upgrade_smoke": smoke2["status"],
    "post_drop_contamination_caught": True,
}, indent=2))
print("CLEANROOM END-TO-END VERIFIED")
'@
[System.IO.File]::WriteAllText("$base/verify.py", ($verifyPy -replace "`r`n", "`n"), [System.Text.Encoding]::ASCII)

docker run --rm --pull never --network none `
    --mount "type=bind,src=$runner,dst=/bin/la,readonly" `
    --mount "type=bind,src=$root/examples/cleanroom,dst=/clean_src,readonly" `
    --mount "type=bind,src=$root/examples/cleanroom/scenarios,dst=/scenarios,readonly" `
    --mount "type=bind,src=$root/examples/cleanroom/specs,dst=/specs,readonly" `
    --mount "type=bind,src=$base,dst=/evidence" `
    $Image python3 /evidence/verify.py
if ($LASTEXITCODE) { throw "Clean-room Docker verification failed" }
Get-Content "$base/cleanroom-verify.json"
