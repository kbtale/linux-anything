import argparse
import base64
from hashlib import sha256
import json
from pathlib import Path
from statistics import median
from subprocess import run
from tempfile import TemporaryDirectory
from time import perf_counter

parser = argparse.ArgumentParser()
parser.add_argument("binary", type=Path)
parser.add_argument("--rounds", type=int, choices=range(1, 101), default=7)
args = parser.parse_args()
binary = args.binary.resolve(strict=True)


def execute(*command):
    result = run([binary, *command, "--json"], cwd=work, capture_output=True, check=True, timeout=120)
    return json.loads(result.stdout)


def measure(name, operation, count):
    times = []
    for i in range(args.rounds + 1):
        start = perf_counter()
        observed = operation()
        elapsed = (perf_counter() - start) * 1000
        if observed != count:
            raise RuntimeError((name, observed, count))
        if i:
            times.append(elapsed)
    print(json.dumps(dict(workload=name, items=count, rounds=len(times), median_ms=round(median(times), 3),
                          min_ms=round(min(times), 3), max_ms=round(max(times), 3))))


with TemporaryDirectory() as folder:
    work = Path(folder)
    (work / "scenarios").mkdir()
    (work / "linux-anything.toml").write_text(
        "".join(f'[profiles.{name}]\ntool="writer"\nprogram="python"\nscript="write.py"\n'
                for name in ("original", "linux")))
    (work / "write.py").write_text("from pathlib import Path\nfor i in range(128): Path(str(i)).write_bytes(bytes([i]))\n")
    (work / "scenarios/files.toml").write_text(
        'id="files"\ncapability="io"\nobservers=["process","filesystem"]\n[[steps]]\nrun=["writer"]\n')
    execute("record", "--id", "source")
    execute("replay", "--baseline", "source", "--build", "linux", "--id", "port")
    rules = [dict(case="files", step=1, field=f"filesystem/{i}", requirement="One byte matching the index",
                  expected_sha256=sha256(bytes([i])).hexdigest()) for i in range(128)]
    (work / "answers.json").write_text(json.dumps(rules))
    measure("known_answers", lambda: len(execute("proof", "check", "--run", "port",
                                                "--rules", "answers.json")["checks"]), len(rules))
    (work / "fixture.xml").write_bytes("<p:text xmlns:p='urn:example'>café 雪</p:text>".encode())
    outputs = iter(str(index) for index in range(args.rounds+1))
    measure("structured_inputs", lambda: execute("proof", "corpus", "--input", "fixture.xml",
                                                "--out", next(outputs))["count"], 14)
    index = work / "index"
    index.mkdir()
    data = base64.b64encode(b"example text " * 65536)
    (index / "archive.json").write_text(json.dumps({"data": data.decode()}))
    run(["git", "init", "-q"], cwd=index, check=True)
    run(["git", "add", "archive.json"], cwd=index, check=True)
    measure("encoded_index", lambda: execute("proof", "audit", "--path", "index")["files"], 1)
