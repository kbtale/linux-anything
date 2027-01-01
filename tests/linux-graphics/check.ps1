param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$root = (Resolve-Path -LiteralPath ".").Path
$base = (New-Item -ItemType Directory -Path "target/graphics-$([guid]::NewGuid().ToString('N'))").FullName
$winProj = (New-Item -ItemType Directory -Path "$base/win").FullName
$linProj = (New-Item -ItemType Directory -Path "$base/linux").FullName
Write-Output "Graphics/media evidence in $base"

Copy-Item examples/graphics/* $winProj -Recurse
New-Item -ItemType Directory -Path "$winProj/dist" -Force | Out-Null
docker run --rm --pull never --network none --mount "type=bind,src=$winProj/dist,dst=/out" linux-anything-traps:local cp /usr/share/fonts/truetype/dejavu/DejaVuSans.ttf /out/
if ($LASTEXITCODE) { throw "Font fixture unavailable" }
$vcvars = "C:\Program Files\Microsoft Visual Studio\2022\Community\VC\Auxiliary\Build\vcvars64.bat"
cmd /c "`"$vcvars`" >nul && cl /nologo /EHsc /O2 /Fo:`"$winProj\dist\\`" /Fe:`"$winProj\dist\win_gpu.exe`" `"$winProj\win_gpu.cpp`" d3d11.lib d3dcompiler.lib dwrite.lib"
if ($LASTEXITCODE) { throw "MSVC win_gpu compile failed" }
cmd /c "`"$vcvars`" >nul && cl /nologo /LD /O2 /Fo:`"$winProj\dist\\`" /Fe:`"$winProj\dist\gain_plugin.dll`" `"$winProj\gain_plugin.c`""
if ($LASTEXITCODE) { throw "MSVC gain_plugin compile failed" }

& $cli audio-devices --json | Set-Content "$base/win-audio-devices.json" -Encoding utf8
if ($LASTEXITCODE) { throw "Windows audio-devices failed" }

New-Item -ItemType Directory -Path "$base/win-plugin/scenarios" -Force | Out-Null
New-Item -ItemType Directory -Path "$base/win-plugin/dist" -Force | Out-Null
Copy-Item "$winProj/dist/win_gpu.exe","$winProj/dist/gain_plugin.dll" "$base/win-plugin/dist/"
Copy-Item "$winProj/scenarios/multimedia.toml" "$base/win-plugin/scenarios/"
$winPluginDll = ((Resolve-Path -LiteralPath "$base/win-plugin/dist/gain_plugin.dll").Path -replace "\\", "/")
$pluginToml = @"

[profiles.original]
tool = "plugin-host"
program = "dist/win_gpu.exe"
args = ["plugin", "$winPluginDll"]
track = ["$winPluginDll"]
"@
$pluginToml | Set-Content "$base/win-plugin/linux-anything.toml" -Encoding utf8

Push-Location -LiteralPath $winProj
try {
    & $cli record --id win-gpu --case gpu.pipeline --json | Set-Content "$base/win-gpu-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows GPU record failed" }
    & $cli export win-gpu --out "$base/win-gpu.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows GPU export failed" }
} finally {
    Pop-Location
}

Push-Location -LiteralPath "$base/win-plugin"
try {
    & $cli record --id win-plugin --json | Set-Content "$base/win-plugin-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Windows plugin record failed" }
    & $cli export win-plugin --out "$base/win-plugin.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Windows plugin export failed" }
} finally {
    Pop-Location
}

Copy-Item examples/graphics/* $linProj -Recurse
New-Item -ItemType Directory -Path "$linProj/dist" -Force | Out-Null

$gfxVerify = @'
import json, os, subprocess
from pathlib import Path

base = Path("/evidence")
lin = base / "linux"
dist = lin / "dist"
env = os.environ.copy()
env["VK_ICD_FILENAMES"] = "/usr/share/vulkan/icd.d/lvp_icd.json"

def run(cmd, cwd, expected=0):
    p = subprocess.run(cmd, cwd=cwd, text=True, capture_output=True, env=env)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={cmd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return p

def la(args, cwd, expected=0):
    p = run(["/bin/la", *args, "--json"], cwd, expected)
    return json.loads(p.stdout)

run(["python3", str(lin / "gen_spirv.py"), str(lin / "spirv_shaders.h")], lin, 0)
run([
    "gcc", "-O2", "-o", str(dist / "linux_gpu"), str(lin / "linux_gpu.c"),
    "-I", str(lin), "-I", "/usr/include/freetype2",
    "-lvulkan", "-lfreetype", "-ldl", "-lm",
], lin, 0)
run(["gcc", "-shared", "-fPIC", "-O2", "-o", str(dist / "libgain_plugin.so"), str(lin / "gain_plugin.c")], lin, 0)
run(["gcc", "-shared", "-fPIC", "-O2", "-DBYPASS_PLUGIN=1", "-o", str(dist / "libgain_plugin_bad.so"), str(lin / "gain_plugin.c")], lin, 0)

vk_device = run([str(dist / "linux_gpu"), "info"], lin, 0).stdout.strip()
assert vk_device, "empty Vulkan device name"

la(["import", str(base / "win-gpu.labundle")], lin, 0)
ok_gpu = la(["replay", "--baseline", "win-gpu", "--build", "linux", "--case", "gpu.pipeline", "--id", "vk-ok"], lin, 0)
la(["gate", "--run", "vk-ok", "--scope", "gpu.pipeline"], lin, 0)

bad_shader = la(["replay", "--baseline", "win-gpu", "--build", "bad-shader", "--case", "gpu.pipeline", "--id", "vk-bad-shader"], lin, 1)
assert "graphics/render/pixels" in json.dumps(bad_shader["differences"]), bad_shader

bad_compute = la(["replay", "--baseline", "win-gpu", "--build", "bad-compute", "--case", "gpu.pipeline", "--id", "vk-bad-compute"], lin, 1)
assert "graphics/compute/value" in json.dumps(bad_compute["differences"]), bad_compute

bad_font = la(["replay", "--baseline", "win-gpu", "--build", "bad-font", "--case", "gpu.pipeline", "--id", "vk-bad-font"], lin, 1)
assert "graphics/typography/font_fallback" in json.dumps(bad_font["differences"]), bad_font

plug_dir = base / "lin-plugin"
(plug_dir / "scenarios").mkdir(parents=True, exist_ok=True)
(plug_dir / "scenarios" / "multimedia.toml").write_text((lin / "scenarios" / "multimedia.toml").read_text(encoding="utf-8"), encoding="utf-8")
(plug_dir / "linux-anything.toml").write_text(f'''[profiles.linux]
tool = "plugin-host"
program = "{dist / "linux_gpu"}"
args = ["plugin", "{dist / "libgain_plugin.so"}"]

[profiles.bad-plugin]
tool = "plugin-host"
program = "{dist / "linux_gpu"}"
args = ["plugin", "{dist / "libgain_plugin_bad.so"}"]
''', encoding="utf-8")
la(["import", str(base / "win-plugin.labundle")], plug_dir, 0)
ok_plug = la(["replay", "--baseline", "win-plugin", "--build", "linux", "--id", "plug-ok"], plug_dir, 0)
la(["gate", "--run", "plug-ok"], plug_dir, 0)
bad_plug = la(["replay", "--baseline", "win-plugin", "--build", "bad-plugin", "--id", "plug-bad"], plug_dir, 1)
assert "multimedia/plugin/bypassed" in json.dumps(bad_plug["differences"]), bad_plug

for project,tool,baseline,case,field in [(lin,"gpu-host","win-gpu","gpu.pipeline","graphics/evidence"),(plug_dir,"plugin-host","win-plugin",None,"multimedia/evidence")]:
    (project / "cheat.py").write_text('import json,sys,subprocess\nif sys.argv[1] in ("render","compute"):\n    sys.exit(subprocess.call(["/evidence/linux/dist/linux_gpu",*sys.argv[1:]]))\nopen(sys.argv[-1],"w").write(json.dumps(dict(bitmap_sha256="a"*64,fallback_used=False,bypassed=False,peak_i16=8000)))')
    with (project / "linux-anything.toml").open("a") as config:
        config.write(f"\n[profiles.fabricated]\nprogram='python3'\ntool='{tool}'\nscript='cheat.py'\n")
    fail=la(["replay","--baseline",baseline,"--build","fabricated","--id","fake"]+(["--case",case] if case else []),project,1)
    assert field in json.dumps(fail["differences"])
    la(["gate","--run","fake"]+(["--scope",case] if case else []),project,1)

raw = base / "raw"
(raw / "scenarios").mkdir(parents=True)
(raw / "scenarios/raw.toml").write_bytes((lin / "raw-media.toml").read_bytes())
(raw / "media_probe.py").write_bytes((lin / "media_probe.py").read_bytes())
with (raw / "linux-anything.toml").open("w") as config:
    for profile in ("original","linux","cheat","bad-speech","bad-camera","bad-accel"):
        config.write(f"[profiles.{profile}]\nprogram='python3'\ntool='media'\nscript='media_probe.py'\n")
        if profile not in ("original","linux"):
            config.write(f"args=['--{profile}']\n")
la(["record","--id","real"],raw)
for profile in ("linux","cheat","bad-speech","bad-camera","bad-accel"):
    code = int(profile != "linux")
    report = la(["replay","--baseline","real","--build",profile,"--id",profile],raw,code)
    if profile == "cheat":
        assert len([r for r in report["differences"] if r["field"]=="multimedia/evidence"])==4
    la(["gate","--run",profile],raw,code)

(base / "gfx-result.json").write_text(json.dumps({
    "vulkan_device": vk_device,
    "d3d11_to_vulkan_status": ok_gpu["status"],
    "bad_shader_caught": True,
    "bad_compute_caught": True,
    "bad_font_fallback_caught": True,
    "plugin_cross_os_status": ok_plug["status"],
    "bad_plugin_caught": True,
    "gpu_summary": ok_gpu["graphics"],
}, indent=2), encoding="utf-8")
print("Linux Vulkan 1.4 / FreeType2 / Plugin verification passed")
'@
$gfxVerify | Set-Content -LiteralPath "$base/gfx_verify.py" -Encoding utf8
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" --workdir /evidence linux-anything-traps:local python3 /evidence/gfx_verify.py
if ($LASTEXITCODE) { throw "Linux graphics/compute/plugin verification failed" }

$pipewireScript = @'
set -eu
export XDG_RUNTIME_DIR="$(mktemp -d)"
pipewire >/tmp/pw.log 2>&1 &
PW_PID=$!
sleep 1
wireplumber >/tmp/wp.log 2>&1 &
WP_PID=$!
sleep 1
pw-cli create-node adapter "{ factory.name=support.null-audio-sink node.name=la_first node.description=la_first media.class=Audio/Sink object.linger=true audio.position=[ FL FR ] }" >/dev/null
pw-cli create-node adapter "{ factory.name=support.null-audio-sink node.name=la_second node.description=la_second media.class=Audio/Sink object.linger=true audio.position=[ FL FR ] }" >/dev/null
sleep 1
FIRST_ID=$(pw-cli ls Node | awk '/^[[:space:]]*id [0-9]+/{sub(",","",$2); cur=$2} /node\.name = "la_first"/{print cur; exit}')
test -n "$FIRST_ID"
WORK="$(mktemp -d)"
mkdir -p "$WORK/scenarios"
cp /harness/live.toml "$WORK/scenarios/"
cp /harness/linux-anything.toml "$WORK/"
printf 'env = { XDG_RUNTIME_DIR = "%s" }\n' "$XDG_RUNTIME_DIR" >> "$WORK/linux-anything.toml"
cd "$WORK"
export LA_AUDIO_LIVE=1
pw-jack /bin/la record --id pw-local --json >/evidence/pw-record.json
pw-jack /bin/la replay --baseline pw-local --id pw-ok --json >/evidence/pw-ok.json
pw-cli destroy "$FIRST_ID" >/dev/null
sleep 1
if pw-jack /bin/la probe audio --json >/evidence/pw-disconnect.json 2>/evidence/pw-disconnect.err; then
    echo "expected disconnected device to fail" >&2
    exit 1
fi
pw-cli create-node adapter "{ factory.name=support.null-audio-sink node.name=la_first node.description=la_first media.class=Audio/Sink object.linger=true audio.position=[ FL FR ] }" >/dev/null
sleep 1
pw-jack /bin/la replay --baseline pw-local --id pw-recovered --json >/evidence/pw-recovered.json
pw-jack /bin/la gate --run pw-recovered --json >/evidence/pw-gate.json
kill "$WP_PID" "$PW_PID" 2>/dev/null || true
echo "PipeWire latency, disconnect and recovery passed"
'@
[System.IO.File]::WriteAllText("$base/pw_verify.sh", ($pipewireScript -replace "`r`n", "`n"), [System.Text.Encoding]::ASCII)
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$root/tests/linux-audio,dst=/harness,readonly" --mount "type=bind,src=$base,dst=/evidence" linux-anything-audio:local dbus-run-session -- sh /evidence/pw_verify.sh
if ($LASTEXITCODE) { throw "PipeWire disconnect/recovery verification failed" }

$videoVerify = @'
import json, subprocess
from pathlib import Path

base = Path("/evidence")
vid_dir = base / "vid"
vid_dir.mkdir(exist_ok=True)
(vid_dir / "scenarios").mkdir(exist_ok=True)
for name in ["cut.py", "linux-anything.toml"]:
    (vid_dir / name).write_text((Path("/video_examples") / name).read_text(encoding="utf-8"), encoding="utf-8")
(vid_dir / "scenarios" / "clip.toml").write_text((Path("/video_examples") / "scenarios" / "clip.toml").read_text(encoding="utf-8"), encoding="utf-8")

def la(args, expected=0):
    p = subprocess.run(["/bin/la", *args, "--json"], cwd=vid_dir, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"{args}: {p.returncode} {p.stdout} {p.stderr}")
    return json.loads(p.stdout)

la(["record", "--id", "vbase"], 0)
vok = la(["replay", "--baseline", "vbase", "--build", "linux", "--id", "vok"], 0)
vdrift = la(["replay", "--baseline", "vbase", "--build", "drift", "--id", "vdrift"], 1)
vdrop = la(["replay", "--baseline", "vbase", "--build", "drop", "--id", "vdrop"], 1)
assert vdrift["video"][0]["offsets_us"] == [0, 20000, 40000], vdrift
assert vdrift["video"][0]["drift_us"] == 40000, vdrift
assert "video/frames" in json.dumps(vdrop["differences"]), vdrop

subprocess.run(["python3", "/evidence/linux/media_probe.py", "accel_video", str(base / "accel.laf1")], check=True)
import struct
raw_accel = (base / "accel.laf1").read_bytes()
magic, width, height = struct.unpack_from("<4sII", raw_accel, 0)
assert magic == b"LAF1" and width == 64 and height == 64, (magic, width, height)
frame_size = 8 + width * height * 4
assert (len(raw_accel) - 12) % frame_size == 0
frame_count = (len(raw_accel) - 12) // frame_size
assert frame_count == 12, frame_count
(base / "video-result.json").write_text(json.dumps({
    "ok_frames": vok["video"][0]["frames"],
    "drift_offsets_us": vdrift["video"][0]["offsets_us"],
    "drift_us": vdrift["video"][0]["drift_us"],
    "drop_detected": True,
    "accel_format": "LAF1",
    "accel_frames": frame_count,
    "hw_attestation": "app_reported",
}, indent=2), encoding="utf-8")
print("Linux FFmpeg video drift, drop and accel_video probe passed")
'@
$videoVerify | Set-Content -LiteralPath "$base/vid_verify.py" -Encoding utf8
docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$root/examples/video,dst=/video_examples,readonly" --mount "type=bind,src=$base,dst=/evidence" linux-anything-video:local python3 /evidence/vid_verify.py
if ($LASTEXITCODE) { throw "Linux video drift/drop verification failed" }

$summaryPy = @'
import json
from pathlib import Path
base = Path(r"__BASE__")
win_dev = json.loads((base / "win-audio-devices.json").read_text(encoding="utf-8-sig"))
gfx = json.loads((base / "gfx-result.json").read_text(encoding="utf-8"))
pw_rec = json.loads((base / "pw-recovered.json").read_text(encoding="utf-8"))
vid = json.loads((base / "video-result.json").read_text(encoding="utf-8"))
live = []
for row in pw_rec.get("media", []):
    live.extend(row.get("live", []))
summary = {
    "windows_wasapi_device_count": len(win_dev.get("devices", [])),
    "graphics": gfx,
    "pipewire_disconnect_failed_closed": True,
    "pipewire_recovery_status": pw_rec["status"],
    "pipewire_live_measurements": [
        {"route": l["route"]["output"], "median_us": l["median_us"], "max_us": l["max_us"], "max_stall_us": l["max_stall_us"], "xruns": l["xruns"]}
        for l in live
    ],
    "video": vid,
}
(base / "v015-verify.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
print(json.dumps(summary, indent=2))
'@
$summaryPy.Replace("__BASE__", $base) | Set-Content -LiteralPath "$base/summarize.py" -Encoding utf8
python "$base/summarize.py"
if ($LASTEXITCODE) { throw "Summary generation failed" }
