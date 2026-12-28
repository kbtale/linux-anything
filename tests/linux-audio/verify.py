import hashlib
import json
from pathlib import Path
import subprocess


def cli(*args, code=0):
    result = subprocess.run(["la", *args, "--json"], capture_output=True, timeout=40)
    assert result.returncode == code, (args, result.stderr, result.stdout[:500])
    return json.loads(result.stdout)


def encode(obj):
    return json.dumps(obj, ensure_ascii=False, separators=(",", ":")).encode()


report = cli("report", "--run", "candidate", "--format", "json")
for key, count in (("source_media", 2), ("media", 1)):
    rows = report[key]
    assert len(rows) == 2 and rows[0]["pcm_sha256"] != rows[1]["pcm_sha256"]
    for row, port in zip(rows, ("la_first", "la_second")):
        assert len(row["live"]) == count
        for take in row["live"]:
            assert take["driver"] == "PipeWire/JACK" and take["route"]["output"] == port
            assert take["xruns"] == 0 and len(take["latency_us"]) == 8
            assert take["max_us"] <= 150000 and take["max_stall_us"] <= 150000
            print(port, "max us", take["max_us"], "xruns", take["xruns"])
baseline = Path(".linux-anything/run-local.json").read_bytes()
for fault, message in [
    ("xruns", "audio/xruns"),
    ("latency_us", "inconsistent latency"),
    ("samples", "inconsistent WAV"),
    ("route", "device change"),
    ("repeat", "media repetitions"),
]:
    bundle = json.loads(baseline)
    evidence = bundle["evidence"]
    first, second = evidence["observations"]["switch"]
    take = first["media_repeats"][0]["audio"]["takes"][0]
    if fault == "xruns":
        take["xruns"] = 1
    elif fault == "latency_us":
        take["latency_us"][0] += 10
    elif fault == "samples":
        take["capture"]["frames"] -= 1
    elif fault == "repeat":
        del first["media_repeats"]
    else:
        for step in [second, *second["media_repeats"]]:
            step["audio"]["takes"][0]["route"]["output"] = "la_first"
    bundle["sha256"] = hashlib.sha256(encode(evidence)).hexdigest()
    Path("bad.json").write_bytes(encode(bundle))
    result = cli("import", "bad.json", code=2)
    assert message in result["reason"], (fault, result)

path = Path("linux-anything.toml")
config = path.read_text()
for endpoint, message in [("la_first", "distinct outputs"), ("unplugged", "missing PipeWire port")]:
    path.write_text(config.replace("la_second", endpoint))
    assert message in cli("record", "--id", "missing", code=2)["reason"]
path.write_text(config)
path = Path("scenarios/live.toml")
path.write_text(path.read_text().replace("150000", "1"))
assert "audio/latency_us" in cli("record", "--id", "fast", code=2)["reason"]
print("Live control, repeated evidence, timing, xrun and device checks passed")
