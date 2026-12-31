import argparse
import ctypes
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys


def digest(path):
    with path.open("rb") as stream:
        return hashlib.file_digest(stream, "sha256").hexdigest()


def invoke(path, case):
    lib = ctypes.CDLL(str(path))
    print("loaded", flush=True)
    function = lib[case["symbol"]]
    print("resolved", flush=True)
    function.argtypes = [ctypes.c_int32] * len(case["args"])
    function.restype = ctypes.c_int32
    print(function(*case["args"]), flush=True)


def probe(path, case, timeout):
    try:
        child = subprocess.run(
            [sys.executable, "-I", __file__, "--worker", str(path), json.dumps(case)],
            text=True, capture_output=True, timeout=timeout,
        )
    except subprocess.TimeoutExpired:
        return {"stage": "timeout"}
    lines = child.stdout.splitlines()
    if child.returncode == 0 and len(lines) == 3 and lines[:2] == ["loaded", "resolved"]:
        return {"stage": "invoked", "return": int(lines[2])}
    stage = "resolved" if lines[:2] == ["loaded", "resolved"] else "loaded" if lines[:1] == ["loaded"] else "failed"
    return {"stage": stage, "exit": child.returncode, "error": child.stderr[-1024:]}


def main():
    parser = argparse.ArgumentParser(description="Compare trusted cdecl int32 calls in isolated child processes")
    parser.add_argument("library", type=Path)
    parser.add_argument("spec", type=Path)
    parser.add_argument("--baseline", type=Path)
    parser.add_argument("--timeout", type=int, default=10)
    args = parser.parse_args()
    path = args.library.resolve(strict=True)
    spec = json.loads(args.spec.read_bytes())
    cases = spec["calls"]
    if spec.get("abi") != "cdecl-i32" or not isinstance(cases, list) or not cases or args.timeout <= 0:
        parser.error("expected nonempty cdecl-i32 calls and a positive timeout")
    for case in cases:
        values = case.get("args")
        if not re.fullmatch(r"[A-Za-z_]\w*", case["symbol"], re.ASCII):
            parser.error("invalid symbol")
        if not isinstance(values, list) or len(values) > 8 or any(type(x) is not int or not -(2**31) <= x < 2**31 for x in values):
            parser.error("expected up to eight int32 arguments")
    before = digest(path)
    results = [probe(path, case, args.timeout) for case in cases]
    success = all(r["stage"] == "invoked" for r in results) and before == digest(path)
    report = dict(schema_version=1, platform=sys.platform, library_sha256=before, spec=spec, results=results)
    report["status"] = "recorded" if success else "failed"
    if args.baseline:
        reference = json.loads(args.baseline.read_bytes())
        success = success and reference.get("schema_version") == 1 and reference.get("status") == "recorded" and reference.get("spec") == spec and reference.get("results") == results
        report["baseline_sha256"] = digest(args.baseline)
        report["status"] = "matched" if success else "divergent"
    print(json.dumps(report, sort_keys=True))
    return 0 if success else 1


if __name__ == "__main__":
    if sys.argv[1:2] == ["--worker"]:
        invoke(Path(sys.argv[2]), json.loads(sys.argv[3]))
    else:
        sys.exit(main())
