import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile


script = Path(__file__).resolve().parents[1] / "templates" / "shim_probe.py"


def run(*args, expected=0):
    result = subprocess.run([sys.executable, script, *args], capture_output=True, text=True)
    assert result.returncode == expected, (result.stdout, result.stderr)
    return json.loads(result.stdout)


with tempfile.TemporaryDirectory() as tmp:
    root = Path(tmp)
    spec = root / "contract.json"
    baseline = root / "reference.json"
    spec.write_text(json.dumps({"abi": "cdecl-i32", "calls": [{"symbol": "abs", "args": [-42]}]}))
    if os.name == "nt":
        lib = Path(os.environ["SystemRoot"]) / "System32" / "msvcrt.dll"
    else:
        lib = root / "example.so"
        source = root / "example.c"
        source.write_text("int abs(int x) {return x < 0 ? -x : x;}")
        subprocess.run(["cc", "-shared", "-fPIC", source, "-o", lib], check=True)
    reference = run(lib, spec)
    assert reference["results"] == [{"stage": "invoked", "return": 42}]
    baseline.write_text(json.dumps(reference))
    assert run(lib, spec, "--baseline", baseline)["status"] == "matched"
    reference["results"][0]["return"] = 41
    baseline.write_text(json.dumps(reference))
    assert run(lib, spec, "--baseline", baseline, expected=1)["status"] == "divergent"
    spec.write_text(spec.read_text().replace('"abs"', '"abs_missing"'))
    assert run(lib, spec, expected=1)["results"][0]["stage"] == "loaded"
