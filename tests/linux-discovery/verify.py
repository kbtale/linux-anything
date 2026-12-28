from pathlib import Path
import json
import hashlib
import subprocess
import tempfile
import shutil
import os


def cli(*args, code=0):
    result = subprocess.run(["/bin/la", *args, "--json"], capture_output=True, timeout=60)
    assert result.returncode == code, (args, result.returncode, result.stderr[-750:], result.stdout[-800:])
    assert b"sensitive-command-argument" not in result.stdout
    return json.loads(result.stdout)


with tempfile.TemporaryDirectory() as tmp:
    os.chdir(tmp)
    shutil.copytree("/example", ".", dirs_exist_ok=True)
    if Path("/transfer/source.labundle").exists():
        for fault in ("lost", "removed", "missing"):
            obj = json.loads(Path("/transfer/source.labundle").read_bytes())
            step = obj["evidence"]["observations"]["open"][0]
            if fault == "lost":
                step["trace"]["lost"] = 1
            elif fault == "removed":
                trace = step["trace"]
                trace["events"] = [e for e in trace["events"] if e["effect"] != "spawn:python"]
                trace["count"] = len(trace["events"])
            else:
                del step["trace"]
            obj["sha256"] = hashlib.sha256(json.dumps(obj["evidence"], separators=(",", ":"), ensure_ascii=False).encode()).hexdigest()
            Path("bad.labundle").write_text(json.dumps(obj, separators=(",", ":"), ensure_ascii=False))
            rejected = cli("import", "bad.labundle", code=2)
            assert "digest" not in rejected["reason"] and ("trace" in rejected["reason"] or "required effect" in rejected["reason"]), rejected
        print("Rejected missing, incomplete and lost evidence with recomputed digests", flush=True)
        cli("import", "/transfer/source.labundle")
        cli("replay", "--baseline", "source", "--id", "portable")
        cli("gate", "--run", "portable")
        print("Windows Python trace matched native Linux", flush=True)
    scenario = Path("scenarios/open.toml")
    raw = scenario.read_text().split("effects =")[0]
    scenario.write_text(raw)
    subprocess.run(["gcc", "-fPIC", "-shared", "/tests/plugin.c", "-o", "libcompute.so"], check=True)
    subprocess.run(["gcc", "/tests/reader.c", "-ldl", "-o", "reader"], check=True)
    faults = {"setting": "read:project/settings.ini", "plugin": "library-open:project/libcompute.so", "child": "spawn:true"}
    profiles = ["original", "linux", *faults]
    Path("linux-anything.toml").write_text("\n".join(f"""
[profiles.{name}]
program = "./reader"
args = ["{name}", "test"]
tool = "reader"
observation = {{ backend = "syscall", private_bus = true }}
""" for name in profiles))
    discovery = cli("discover", "--id", "native")
    row = discovery["rows"][0]
    print("Discovered", row["stable"], flush=True)
    assert set(faults.values()).issubset(row["proposed"])
    assert "ipc:socketpair" in row["stable"]
    assert any(e["child"] for e in row["trials"][0]["events"])
    scenario.write_text(raw + "\neffects = " + json.dumps(list(faults.values())) + "\n")
    cli("record", "--id", "base")
    cli("replay", "--baseline", "base", "--id", "correct")
    cli("gate", "--run", "correct")
    for fault, key in faults.items():
        result = cli("replay", "--baseline", "base", "--build", fault, "--id", fault, code=1)
        assert [d["field"] for d in result["differences"]] == ["effect/" + key], result
        cli("gate", "--run", fault, code=1)
    print("Native syscall discovery, isolated D-Bus and three independent regressions passed")
    if Path("/out").is_dir():
        shutil.copytree(".linux-anything", "/out/results")
