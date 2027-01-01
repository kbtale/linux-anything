import json
from pathlib import Path
import subprocess as sp
import sys


COUNTS = {"yori": 1, "fq": 10, "screentogif": 10, "awake": 8, "linuxpad": 35, "compressed": 1}
binary = str(Path(sys.argv[1]).resolve(strict=True))
projects = sys.argv[2:]
if not projects:
    raise ValueError("Provide one or more suite=directory arguments")
args = [part for project in projects for part in ("--project", project)]
suites = [project.split("=", 1)[0] for project in projects]


def check(native):
    command = [binary, "proof", "regress", "--json", *args]
    if native:
        command.append("--native")
    result = sp.run(command, capture_output=True, timeout=900)
    report = json.loads(result.stdout)
    print(json.dumps(report), flush=True)
    assert [row["suite"] for row in report["results"]] == suites
    rows = {row["suite"]: row for row in report["results"]}
    for suite, row in rows.items():
        assert row["cases"] == COUNTS[suite]
    return result.returncode, rows


status, imported = check(False)
assert status == 0 and all(row["status"] == "imported" for row in imported.values())
status, native = check(True)
for name, row in native.items():
    assert row["bundle_sha256"] == imported[name]["bundle_sha256"]
    if name == "compressed":
        assert row["status"] == "divergent" and row["gate"] == "failed"
        assert {d["field"] for d in row["differences"]} == {"stdout", "filesystem/sample.txt"}
    elif name == "linuxpad":
        assert row["replay"] == "matched" and row["matched"] == COUNTS[name]
        assert row["status"] == "blocked" and row["gate"] == "incomplete"
    else:
        assert row["status"] == "matched" and row["matched"] == COUNTS[name]
    if name == "yori":
        assert row["control"] == "rejected"
assert status == (1 if "compressed" in native else 3 if "linuxpad" in native else 0)
