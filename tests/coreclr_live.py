import json
import pathlib
import subprocess
import sys
import tempfile

cli = pathlib.Path(sys.argv[1]).resolve()
tfm = sys.argv[2]


def run(*args):
    return subprocess.run(args, check=True, capture_output=True, text=True).stdout


with tempfile.TemporaryDirectory() as temp:
    root = pathlib.Path(temp)
    app = root / "app"
    host = root / "probe"
    app.mkdir()
    (app / "runner.runtimeconfig.json").write_text(json.dumps({"runtimeOptions": {"tfm": tfm}}))
    run(cli, "dotnet-probe", app, "--emit-host", host, "--json")
    assert f"<TargetFramework>{tfm}</TargetFramework>" in (host / "CoreClrProbe.csproj").read_text()
    subprocess.run(["dotnet", "build", host, "--nologo", "-p:NuGetAudit=false"], check=True)
    dll = host / "bin" / "Debug" / tfm / "CoreClrProbe.dll"
    result = subprocess.run(["dotnet", dll, dll], capture_output=True, text=True)
    report = json.loads(result.stdout)
    assert result.returncode == 0 and report["outcome"] == "internal-only", report
    assert report["loaded_types"] > 0 and report["missing_assemblies"] == [], report
    broken = root / "invalid.dll"
    broken.write_bytes(b"not an assembly")
    error = subprocess.run(["dotnet", dll, broken], capture_output=True, text=True)
    assert error.returncode != 0 and json.loads(error.stdout)["error"]
    run(cli, "dotnet-probe", app, "--emit-host", host, "--tfm", "net9.0")
    assert "net9.0" in (host / "CoreClrProbe.csproj").read_text()
