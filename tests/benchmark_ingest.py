import argparse
import hashlib
import json
from pathlib import Path
import platform
import statistics
import subprocess
import tempfile
import time


def measure(command):
    start = time.perf_counter()
    result = subprocess.run(command, check=True, capture_output=True)
    elapsed = time.perf_counter() - start
    report = json.loads(result.stdout)
    stats = report.pop("cache", None)
    canonical = json.dumps(report, sort_keys=True, separators=(",", ":")).encode()
    return {
        "seconds": round(elapsed, 4),
        "inventory_sha256": hashlib.sha256(canonical).hexdigest(),
        "artifacts": len(report["artifacts"]),
        "bytes": sum(item["size"] for item in report["artifacts"]),
        "assemblies": report.get("dotnet_closure", {}).get("total_assemblies", 0),
        "findings": len(report["findings"]),
        "cache": stats,
    }


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("cli", type=Path)
    parser.add_argument("input", type=Path)
    parser.add_argument("--repeats", type=int, default=3)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error("expected a positive run count")
    cli = args.cli.resolve(strict=True)
    command = [cli, "ingest", args.input.resolve(strict=True), "--json"]
    version = subprocess.check_output([cli, "--version"], text=True).strip()
    uncached = measure(command)
    with tempfile.TemporaryDirectory() as cache:
        cached = [*command, "--cache-dir", cache]
        cold = measure(cached)
        warm = [measure(cached) for _ in range(args.repeats)]
    for row in [cold, *warm]:
        if row["inventory_sha256"] != uncached["inventory_sha256"]:
            raise RuntimeError("inventory changed between scans")
    median = statistics.median(row["seconds"] for row in warm)
    print(json.dumps({
        "environment": platform.platform(),
        "version": version,
        "uncached": uncached,
        "cold": cold,
        "warm": warm,
        "median_warm_s": median,
    }, indent=2))


if __name__ == "__main__":
    main()
