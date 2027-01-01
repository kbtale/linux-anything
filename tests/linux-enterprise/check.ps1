param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$root = (Resolve-Path -LiteralPath ".").Path
$base = (New-Item -ItemType Directory -Path "target/enterprise-$([guid]::NewGuid().ToString('N'))").FullName
$winEnt = (New-Item -ItemType Directory -Path "$base/win-ent/scenarios").FullName
$winHw = (New-Item -ItemType Directory -Path "$base/win-hw/scenarios").FullName
Write-Output "Enterprise/hardware evidence in $base"

& $cli hardware --path examples/enterprise --json | Set-Content "$base/win-hardware.json" -Encoding utf8
if ($LASTEXITCODE) { throw "Windows hardware inventory failed" }

Copy-Item examples/enterprise/enterprise_svc.py "$base/win-ent/"
Copy-Item examples/enterprise/linux-anything.toml "$base/win-ent/"
Copy-Item examples/enterprise/scenarios/enterprise.toml "$base/win-ent/scenarios/"
Push-Location -LiteralPath "$base/win-ent"
try {
    & $cli record --id win-ent --json | Set-Content "$base/win-ent-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows enterprise record failed" }
    & $cli export win-ent --out "$base/win-ent.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows enterprise export failed" }
} finally {
    Pop-Location
}

Copy-Item examples/enterprise/hardware_workflow.py "$base/win-hw/"
Copy-Item examples/enterprise/scenarios/hardware.toml "$base/win-hw/scenarios/"
@"
[profiles.original]
tool = "hw-app"
program = "python"
script = "hardware_workflow.py"
"@ | Set-Content "$base/win-hw/linux-anything.toml" -Encoding utf8
Push-Location -LiteralPath "$base/win-hw"
try {
    & $cli record --id win-hw --json | Set-Content "$base/win-hw-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows hardware record failed" }
    & $cli export win-hw --out "$base/win-hw.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows hardware export failed" }
} finally {
    Pop-Location
}

$deskScript = @'
set -eu
MODE="$1"
SCALE="$2"
GDK_S="$3"
GDK_D="$4"
TAG="$5"
export XDG_RUNTIME_DIR="$(mktemp -d)"
export XDG_SESSION_TYPE="$MODE"
export GSETTINGS_BACKEND=memory
export NO_AT_BRIDGE=0
export GDK_SCALE="$GDK_S"
export GDK_DPI_SCALE="$GDK_D"
if [ "$MODE" = "x11" ]; then
    Xvfb :92 -screen 0 1280x800x24 -nolisten tcp >/tmp/xvfb.log 2>&1 &
    export DISPLAY=:92
    sleep 0.4
    openbox >/tmp/openbox.log 2>&1 &
else
    export WLR_BACKENDS=headless WLR_LIBINPUT_NO_DEVICES=1 WLR_RENDERER=pixman
    export LA_WAYLAND_INPUT=wtype LA_WAYLAND_CAPTURE=sway
    printf 'output * mode 1280x800 scale %s\nxwayland disable\ndefault_border none\n' "$SCALE" >"$XDG_RUNTIME_DIR/config"
    sway -c "$XDG_RUNTIME_DIR/config" >/tmp/sway.log 2>&1 &
    sleep 1
    export WAYLAND_DISPLAY="$(basename "$(find "$XDG_RUNTIME_DIR" -name 'wayland-*' -type s | head -1)")"
    export SWAYSOCK="$(find "$XDG_RUNTIME_DIR" -name 'sway-ipc*' -type s | head -1)"
    wtype -s 600000 &
    if [ -z "$SWAYSOCK" ]; then cat /tmp/sway.log; exit 1; fi
fi
dbus-update-activation-environment --all
dbus-send --session --print-reply --dest=org.a11y.Bus /org/a11y/bus org.a11y.Bus.GetAddress >/dev/null
sleep 0.4
PROJ="$(mktemp -d)"
cp -R /work/examples/desktop/. "$PROJ"
cd "$PROJ"
/bin/la record --profile linux --id "d-$TAG" --json >"/evidence/desk-$TAG-rec.json"
/bin/la replay --baseline "d-$TAG" --build linux --id "d-$TAG-ok" --json >"/evidence/desk-$TAG-ok.json"
/bin/la gate --run "d-$TAG-ok" --json >"/evidence/desk-$TAG-gate.json"
if [ "$TAG" = "x11" ]; then
    export DISPLAY=:92
    cd /work
    sed 's/DISPLAY"] == ":91"/DISPLAY"] == ":92"/' /work/harness/filechooser.py > /tmp/fc92.py
    python3 /tmp/fc92.py >"/evidence/portal-x11.log"
fi
echo "desktop-$TAG passed"
'@
[System.IO.File]::WriteAllText("$base/desk_run.sh", ($deskScript -replace "`r`n", "`n"), [System.Text.Encoding]::ASCII)

$deskMounts = @(
    '--mount', "type=bind,src=$runner,dst=/bin/la,readonly",
    '--mount', "type=bind,src=$root/examples/desktop,dst=/work/examples/desktop,readonly",
    '--mount', "type=bind,src=$root/tests/linux-desktop,dst=/work/harness,readonly",
    '--mount', "type=bind,src=$root/src/behavior/desktop,dst=/driver,readonly",
    '--mount', "type=bind,src=$base,dst=/evidence"
)
foreach ($spec in @(
    @('x11', '1', '1', '1.0', 'x11'),
    @('wayland', '1', '1', '1.0', 'wl100'),
    @('wayland', '1.5', '1', '1.5', 'wl150'),
    @('wayland', '2', '2', '1.0', 'wl200')
)) {
    docker run --rm --pull never --network none @deskMounts linux-anything-desktop:local dbus-run-session -- sh /evidence/desk_run.sh @spec
    if ($LASTEXITCODE) { throw "Desktop check failed for $($spec[4])" }
}

$fpBuildSrc = @'
#include <errno.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
int main(int argc, char **argv) {
    FILE *ro = fopen("/etc/passwd", "rb");
    int installed = strstr(argv[0],"installed") != NULL || !strncmp(argv[0],"/app/",5);
    if (ro) fclose(ro);
    if (installed == (ro != NULL)) return 2;
    const char *home = getenv("HOME");
    if (!home) return 3;
    char path[512];
    snprintf(path, sizeof(path), "%s/saved.txt", home);
    FILE *fp = fopen(path, "wb");
    if (!fp) return 4;
    fputs("flatpak-ok\n", fp);
    fclose(fp);
    printf("flatpak-ok\n");
    return 0;
}
'@
[System.IO.File]::WriteAllText("$base/fp_app.c", ($fpBuildSrc -replace "`r`n", "`n"), [System.Text.Encoding]::ASCII)

$linCheckPy = @'
import json, subprocess
from pathlib import Path

base = Path("/evidence")
subprocess.run(["gcc", "-O2", "-o", str(base / "fp_app"), str(base / "fp_app.c")], check=True)

def la(cwd, args, expected=0):
    p = subprocess.run(["/bin/la", *args, "--json"], cwd=cwd, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"{args}: got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return json.loads(p.stdout)

lin_hw_inv = la(base, ["hardware", "--path", "/ent_examples"], 0)
(base / "lin-hardware.json").write_text(json.dumps(lin_hw_inv), encoding="utf-8")

ent_dir = base / "lin-ent"
(ent_dir / "scenarios").mkdir(parents=True, exist_ok=True)
(ent_dir / "enterprise_svc.py").write_text((Path("/ent_examples") / "enterprise_svc.py").read_text(encoding="utf-8"), encoding="utf-8")
(ent_dir / "scenarios" / "enterprise.toml").write_text((Path("/ent_examples") / "scenarios" / "enterprise.toml").read_text(encoding="utf-8"), encoding="utf-8")
(ent_dir / "linux-anything.toml").write_text((Path("/ent_examples") / "linux-anything.toml").read_text(encoding="utf-8"), encoding="utf-8")
la(ent_dir, ["import", str(base / "win-ent.labundle")], 0)
ent_ok = la(ent_dir, ["replay", "--baseline", "win-ent", "--build", "linux", "--id", "ent-ok"], 0)
la(ent_dir, ["gate", "--run", "ent-ok"], 0)
ent_bad = la(ent_dir, ["replay", "--baseline", "win-ent", "--build", "bad-denial", "--id", "ent-bad"], 1)
assert "enterprise/denial" in json.dumps(ent_bad["differences"]), ent_bad

hw_dir = base / "lin-hw"
(hw_dir / "scenarios").mkdir(parents=True, exist_ok=True)
(hw_dir / "hardware_workflow.py").write_text((Path("/ent_examples") / "hardware_workflow.py").read_text(encoding="utf-8"), encoding="utf-8")
(hw_dir / "scenarios" / "hardware.toml").write_text((Path("/ent_examples") / "scenarios" / "hardware.toml").read_text(encoding="utf-8"), encoding="utf-8")
(hw_dir / "linux-anything.toml").write_text('''[profiles.linux]
tool = "hw-app"
program = "python"
script = "hardware_workflow.py"

[profiles.bad-disconnect]
tool = "hw-app"
program = "python"
script = "hardware_workflow.py"
args = ["--bad-disconnect"]
''', encoding="utf-8")
la(hw_dir, ["import", str(base / "win-hw.labundle")], 0)
hw_ok = la(hw_dir, ["replay", "--baseline", "win-hw", "--build", "linux", "--id", "hw-ok"], 0)
la(hw_dir, ["gate", "--run", "hw-ok"], 0)
hw_bad = la(hw_dir, ["replay", "--baseline", "win-hw", "--build", "bad-disconnect", "--id", "hw-bad"], 1)
assert "hardware/reconnect" in json.dumps(hw_bad["differences"]), hw_bad

for project,tool,baseline,field in [(ent_dir,"ent-app","win-ent","enterprise/auth"),(hw_dir,"hw-app","win-hw","hardware/hid")]:
    (project / "cheat.py").write_text('import sys,json\nopen(sys.argv[-1],"w").write(json.dumps(dict(auth_ok=True,proxy_used=True,reconnected=True,hid_reports_ok=True,denial_handled=True)))')
    with (project / "linux-anything.toml").open("a") as config:
        config.write(f"\n[profiles.fabricated]\nprogram='python3'\ntool='{tool}'\nscript='cheat.py'\n")
    fail=la(project,["replay","--baseline",baseline,"--build","fabricated","--id","fake"],1)
    assert field in json.dumps(fail["differences"])
    la(project,["gate","--run","fake"],1)

(base / "ent-hw-result.json").write_text(json.dumps({
    "enterprise_status": ent_ok["status"],
    "enterprise_bad_denial_caught": True,
    "hardware_status": hw_ok["status"],
    "hardware_bad_disconnect_caught": True,
    "linux_project_drivers": len(lin_hw_inv["project_drivers"]),
}, indent=2), encoding="utf-8")
print("Linux cross-OS enterprise and hardware verification passed")
'@
$linCheckPy | Set-Content -LiteralPath "$base/ent_hw_verify.py" -Encoding utf8
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$root/examples/enterprise,dst=/ent_examples,readonly" --mount "type=bind,src=$base,dst=/evidence" linux-anything-traps:local python3 /evidence/ent_hw_verify.py
if ($LASTEXITCODE) { throw "Linux enterprise/hardware verification failed" }

$fpScript = @'
from pathlib import Path
import json, subprocess, shutil, tempfile

with tempfile.TemporaryDirectory() as root:
    work = Path(root)
    shutil.copyfile("/evidence/fp_app", work / "fpapp")
    (work / "fpapp").chmod(0o755)
    (work / "scenarios").mkdir()
    (work / "scenarios/app.toml").write_text('id="start"\ncapability="start"\nobservers=["process"]\n[[steps]]\nrun=["fpapp"]\nexpect_exit=0\n')
    (work / "linux-anything.toml").write_text('[profiles.original]\nprogram="./fpapp"\ntool="fpapp"\n[profiles.linux]\nprogram="./fpapp"\ntool="fpapp"\n')
    (work / "distribution.toml").write_text('[package]\nname="fpapp"\nversion="1.0"\nlicense="LicenseRef-Local"\nruntime_branch="24.08"\n')
    def run(*args,code=0):
        p=subprocess.run(["/bin/la",*args,"--json"],cwd=work,capture_output=True,text=True)
        assert p.returncode==code,(args,p.stdout,p.stderr)
        return json.loads(p.stdout)
    run("record","--id","base")
    run("replay","--baseline","base","--id","candidate")
    run("package","--format","flatpak","--out","test.flatpak")
    result=run("smoke","test.flatpak","--allow-ostree-unpack")
    mode=result["sandbox_mode"]
    if mode=="ostree-unpack-only":
        assert "sandbox unavailable" in run("smoke","test.flatpak","--require-sandbox",code=2)["reason"]
    else:
        assert run("smoke","test.flatpak","--require-sandbox")["sandbox_mode"]=="bwrap"
    Path("/evidence/flatpak-result.json").write_text(json.dumps(result,indent=2))
    print("Flatpak smoke",mode)
'@
$fpScript | Set-Content -LiteralPath "$base/fp_verify.py" -Encoding utf8
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" linux-anything-packagers:local python3 /evidence/fp_verify.py
if ($LASTEXITCODE) { throw "Flatpak verification failed" }

$summaryPy = @'
import json
from pathlib import Path
base = Path(r"__BASE__")
win_hw = json.loads((base / "win-hardware.json").read_text(encoding="utf-8-sig"))
ent_hw = json.loads((base / "ent-hw-result.json").read_text(encoding="utf-8"))
fp = json.loads((base / "flatpak-result.json").read_text(encoding="utf-8"))
desktop = {}
for tag in ["x11", "wl100", "wl150", "wl200"]:
    g = json.loads((base / f"desk-{tag}-gate.json").read_text(encoding="utf-8"))
    desktop[tag] = g["status"]
summary = {
    "windows_host_device_count": len(win_hw.get("host_devices", [])),
    "windows_host_sample_devices": [
        {"class": d["class"], "name": d["name"]}
        for d in win_hw.get("host_devices", [])[:6]
    ],
    "project_drivers": win_hw.get("project_drivers", []),
    "desktop": desktop,
    "portal_filechooser_cancel_and_accept": (base / "portal-x11.log").read_text(encoding="utf-8").strip().splitlines(),
    "flatpak": fp,
    "enterprise_and_hardware": ent_hw,
}
(base / "v016-verify.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
'@
$summaryPy.Replace("__BASE__", $base) | Set-Content -LiteralPath "$base/summarize.py" -Encoding utf8
python "$base/summarize.py"
if ($LASTEXITCODE) { throw "Summary generation failed" }
