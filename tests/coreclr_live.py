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
    copies = root / "assemblies"
    copies.mkdir()
    (host / "Embedded.xml").write_text("<sample/>")
    project = host / "CoreClrProbe.csproj"
    project.write_text(project.read_text().replace("</Project>", '<ItemGroup><EmbeddedResource Include="Embedded.xml" LogicalName="ILLink.Substitutions.xml" /></ItemGroup></Project>'))
    run("dotnet", "build", host, "--nologo", "-p:NuGetAudit=false")
    for name in ["first", "second"]:
        (copies / f"{name}.dll").write_bytes(dll.read_bytes())
    out = root / "unpack"
    run(cli, "ingest", copies, "--unpack", out, "--json")
    resources = list(out.rglob("ILLink.Substitutions.xml"))
    assert len(resources) == 2 and all(path.read_bytes() == b"<sample/>" for path in resources)
    receipt = root / "receipt.json"
    run(cli, "dotnet-probe", dll, "--tiers", "all", "--verify-host", f'dotnet "{dll}"', "--save-proof", receipt, "--json")
    proof = json.loads(receipt.read_bytes())
    assert proof["complete"] and proof["results"][0]["attestation"]["runtime"], proof
    for name, code, expected in [
        ("Strings.resources", '[assembly: System.Reflection.AssemblyCulture("fr")]', "resource-only"),
        ("Facade", '[assembly: System.Runtime.CompilerServices.TypeForwardedTo(typeof(System.Text.StringBuilder))]', "forwarder"),
    ]:
        fixture = root / name
        fixture.mkdir()
        (fixture / "Text.xml").write_text("<sample/>")
        (fixture / "Types.cs").write_text(code)
        (fixture / f"{name}.csproj").write_text(
            f'<Project Sdk="Microsoft.NET.Sdk"><PropertyGroup><TargetFramework>{tfm}</TargetFramework>'
            '<GenerateAssemblyInfo>false</GenerateAssemblyInfo></PropertyGroup>'
            '<ItemGroup><EmbeddedResource Include="Text.xml" /></ItemGroup></Project>'
        )
        run("dotnet", "build", fixture, "--nologo", "-p:NuGetAudit=false")
        assembly = fixture / "bin" / "Debug" / tfm / f"{name}.dll"
        run(cli, "dotnet-probe", assembly, "--tiers", "all", "--verify-host", f'dotnet "{dll}"', "--save-proof", receipt, "--json")
        recorded = json.loads(receipt.read_bytes())
        assert recorded["complete"] and recorded["results"][0]["outcome"] == expected, recorded
    broken = root / "invalid.dll"
    broken.write_bytes(b"not an assembly")
    error = subprocess.run(["dotnet", dll, broken], capture_output=True, text=True)
    assert error.returncode != 0 and json.loads(error.stdout)["error"]
    run(cli, "dotnet-probe", app, "--emit-host", host, "--tfm", "net9.0")
    assert "net9.0" in (host / "CoreClrProbe.csproj").read_text()
