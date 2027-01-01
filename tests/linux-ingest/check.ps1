param(
    [string]$App = "target/release/linux-anything.exe",
    [string]$Linux = "target/x86_64-unknown-linux-gnu/debug/linux-anything",
    [string]$Image = "linux-anything-traps:local"
)
$ErrorActionPreference = "Stop"
$cli = (Resolve-Path -LiteralPath $App).Path
$runner = (Resolve-Path -LiteralPath $Linux).Path
$base = (New-Item -ItemType Directory -Path "target/ingest-$([guid]::NewGuid().ToString('N'))").FullName
$bundleProj = (New-Item -ItemType Directory -Path "$base/bundle").FullName
$managedProj = (New-Item -ItemType Directory -Path "$base/managed").FullName
Write-Output "Ingest evidence in $base"

Copy-Item examples/ingest/bundle/linux-anything.toml $bundleProj
Copy-Item examples/ingest/bundle/run_bundle.js $bundleProj
Copy-Item examples/ingest/bundle/scenarios $bundleProj -Recurse
Copy-Item examples/ingest/bundle/migrated $bundleProj -Recurse
Copy-Item examples/ingest/bundle/broken $bundleProj -Recurse
python examples/ingest/bundle/build_bundle.py "$bundleProj/dist"
if ($LASTEXITCODE) { throw "Bundle build failed" }

Push-Location -LiteralPath $bundleProj
try {
    & $cli record --id source --json | Set-Content "$base/bundle-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Bundle Windows record failed" }
    & $cli export source --out "$base/bundle-source.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Bundle export failed" }
} finally {
    Pop-Location
}

Copy-Item examples/ingest/managed/linux-anything.toml $managedProj
Copy-Item examples/ingest/managed/scenarios $managedProj -Recurse
Copy-Item examples/ingest/managed/migrated $managedProj -Recurse
Copy-Item examples/ingest/managed/broken $managedProj -Recurse
python examples/ingest/managed/build_managed.py "$managedProj/dist"
if ($LASTEXITCODE) { throw "Managed build failed" }

Push-Location -LiteralPath $managedProj
try {
    & $cli record --id source --json | Set-Content "$base/managed-record.json" -Encoding utf8
    if ($LASTEXITCODE) { throw "Managed Windows record failed" }
    & $cli export source --out "$base/managed-source.labundle" --json | Out-Null
    if ($LASTEXITCODE) { throw "Managed export failed" }
} finally {
    Pop-Location
}

$bundleLinux = (New-Item -ItemType Directory -Path "$base/bundle-linux").FullName
Copy-Item examples/ingest/bundle/linux-anything.toml $bundleLinux
Copy-Item examples/ingest/bundle/scenarios $bundleLinux -Recurse
Copy-Item examples/ingest/bundle/migrated $bundleLinux -Recurse
Copy-Item examples/ingest/bundle/broken $bundleLinux -Recurse
Copy-Item "$bundleProj/dist" "$bundleLinux/dist" -Recurse

$managedLinux = (New-Item -ItemType Directory -Path "$base/managed-linux").FullName
Copy-Item examples/ingest/managed/linux-anything.toml $managedLinux
Copy-Item examples/ingest/managed/scenarios $managedLinux -Recurse
Copy-Item examples/ingest/managed/migrated $managedLinux -Recurse
Copy-Item examples/ingest/managed/broken $managedLinux -Recurse
Copy-Item "$managedProj/dist" "$managedLinux/dist" -Recurse

$verifyScript = @'
import json, shutil, subprocess
from pathlib import Path

base = Path("/evidence")

def run(args, cwd, expected):
    p = subprocess.run(["/bin/la", *args, "--json"], cwd=cwd, text=True, capture_output=True)
    if p.returncode != expected:
        raise RuntimeError(f"cmd={args} cwd={cwd} got={p.returncode} expected={expected}\nstdout={p.stdout}\nstderr={p.stderr}")
    return json.loads(p.stdout)

bundle = base / "bundle-linux"
b_unpack = base / "bundle-unpacked"
b_ingest = run(["ingest", "dist", "--unpack", str(b_unpack)], bundle, 0)
assert b_ingest["strategy"] == "Framework / Runtime Migration"
assert b_ingest["artifacts"][0]["kind"] == "electron-asar"
assert any(d["name"] == "native/winpref.node" for d in b_ingest["incompatible_dependencies"])
assert any(f["api"] == "reg.exe" for f in b_ingest["findings"])
b_ver = run(["ingest", "--verify", str(b_unpack / "provenance.json")], base, 0)
assert b_ver["schema_version"] == 1 and b_ver["status"] == "verified"

tamper_copy = base / "bundle-tamper"
shutil.copytree(b_unpack, tamper_copy)
(tamper_copy / "extracted" / "assets" / "template.txt").write_bytes(b"tampered")
run(["ingest", "--verify", str(tamper_copy / "provenance.json")], base, 2)

tpl = b_unpack / "extracted" / "assets" / "template.txt"
shutil.copy2(tpl, bundle / "migrated" / "template.txt")
shutil.copy2(tpl, bundle / "broken" / "template.txt")
run(["import", str(base / "bundle-source.labundle")], bundle, 0)
run(["replay", "--baseline", "source", "--build", "broken-py", "--id", "bad"], bundle, 1)
run(["gate", "--run", "bad"], bundle, 1)
run(["replay", "--baseline", "source", "--build", "linux-py", "--id", "good"], bundle, 0)
run(["gate", "--run", "good"], bundle, 0)

managed = base / "managed-linux"
m_unpack = base / "managed-unpacked"
m_ingest = run(["ingest", "dist/NotesApp.exe", "--unpack", str(m_unpack)], managed, 0)
assert m_ingest["strategy"] == "Framework / Runtime Migration"
assert m_ingest["artifacts"][0]["kind"] == "dotnet-assembly"
assert any(
    t["ui_element"] == "Button" and t["ui_name"] == "SaveButton" and t["library"] == "advapi32.dll" and t["target"] == "RegSetValueExW"
    for t in m_ingest["ui_traces"]
), m_ingest["ui_traces"]
m_ver = run(["ingest", "--verify", str(m_unpack / "provenance.json")], base, 0)
assert m_ver["schema_version"] == 1 and m_ver["status"] == "verified"
run(["import", str(base / "managed-source.labundle")], managed, 0)
run(["replay", "--baseline", "source", "--build", "broken", "--id", "bad"], managed, 1)
run(["gate", "--run", "bad"], managed, 1)
run(["replay", "--baseline", "source", "--build", "linux", "--id", "good"], managed, 0)
run(["gate", "--run", "good"], managed, 0)

(base / "linux-verify.json").write_text(json.dumps({
    "bundle_findings": len(b_ingest["findings"]),
    "bundle_incompatible": len(b_ingest["incompatible_dependencies"]),
    "managed_ui_traces": len(m_ingest["ui_traces"]),
    "status": "verified",
}, indent=2), encoding="utf-8")
print("Linux Docker verification passed for Track 2 ASAR bundle and Track 3 .NET assembly")
'@
$verifyPath = Join-Path $base "verify.py"
$verifyScript | Set-Content -LiteralPath $verifyPath -Encoding utf8

docker run --rm --pull never --network none --mount "type=bind,src=$runner,dst=/bin/la,readonly" --mount "type=bind,src=$base,dst=/evidence" --workdir /evidence $Image python3 /evidence/verify.py
if ($LASTEXITCODE) { throw "Linux ingest verification failed" }
