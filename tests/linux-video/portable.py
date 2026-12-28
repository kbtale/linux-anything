import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import tempfile


def cli(*args, code=0):
    run = subprocess.run(["/bin/la", *args, "--json"], cwd=project, capture_output=True, timeout=90)
    assert run.returncode == code, (args, run.stderr, run.stdout[:500])
    return json.loads(run.stdout)


def pack(data):
    return json.dumps(data, ensure_ascii=False, separators=(",", ":")).encode()


with tempfile.TemporaryDirectory() as directory:
    project = Path(directory)
    base = Path("/work/examples/video")
    shutil.copytree(base / "scenarios", project / "scenarios")
    for name in ("cut.py", "linux-anything.toml"):
        shutil.copy(base / name, project / name)
    bundle = Path("/windows.labundle").read_bytes()
    for fault, message in [
        ("drift", "video measurements"),
        ("seek", "video measurements"),
        ("pts", "stream metadata"),
        ("encoded", "video provenance"),
        ("repeat", "extra video evidence"),
    ]:
        obj = json.loads(bundle)
        evidence = obj["evidence"]
        takes = evidence["observations"]["clip"][0]["video"]
        take = takes[1]
        if fault == "drift":
            take["measured"]["drift_us"] += 100
        elif fault == "seek":
            take["measured"]["seek_id"] += 1
        elif fault == "pts":
            take["clip"]["stream"]["pts_us"][2] += 2000
        elif fault == "encoded":
            take["encoded_sha256"] = "0" * 64
        else:
            takes.pop()
        obj["sha256"] = hashlib.sha256(pack(evidence)).hexdigest()
        (project / "bad.labundle").write_bytes(pack(obj))
        error = cli("import", "bad.labundle", code=2)
        assert message in error["reason"], (fault, error)
    print("Altered measurements, stream evidence, export hash and missing repeat rejected")
    cli("import", "/windows.labundle")
    cli("replay", "--baseline", "windows", "--id", "ok")
    gate = cli("gate", "--run", "ok")
    assert (gate["source_os"], gate["candidate_os"]) == ("windows", "linux")
    assert gate["video"][0]["offsets_us"] == [0, 0, 0]
    print("Windows to Linux", gate["status"], gate["video"][0])
    for name, field in (("seek", "video/seek"), ("drop", "video/frames"), ("drift", "video/sync/drift_us")):
        cli("replay", "--baseline", "windows", "--id", name, "--build", name, code=1)
        result = cli("gate", "--run", name, code=1)
        assert field in [row["field"] for row in result["differences"]]
        print(name, "rejected", result["video"][0]["offsets_us"])
