import hashlib
import json
from pathlib import Path
import shutil
import subprocess as sp
import sys
import tempfile


SUITES = {
    "yori": ("windows.labundle", "cbcd0d6da6f27bfab24498ae30332039639fe80c5eba524fc2790402805a7ab2",
             ["yori-hex", "broken"]),
    "fq": ("verification/win64.labundle", "d61d46ea5a7f2e57535615b2d29cee7a0af891d8b94f33894fe682a8d12c9749",
           ["build/fq", "test"]),
    "screentogif": ("verification/wpf.labundle", "7c1fa4886fd9df9c073908d32bd9b7653ee6a423519ec3deee924517da0b39db",
                    ["build/GifEncoder.exe", "encoder"]),
    "awake": ("evidence/microsoft.labundle", "c10252e593392f2e6c3c98b6378f268b494b50919eec96835671efc5e57ce9af",
              ["out", "tests"]),
    "linuxpad": ("windows.labundle", "7e38e2101beee841ff4afa86d64bfe82fa294170721434e324de91d92efe4e84",
                 ["out", "tests", "src"]),
    "compressed": ("plugin-checks/winsamlcompressed.labundle",
                   "6812827b5e68d1651ea85ea2dbbca983b9aab759d6f39d97587ea497793fc47e", ["out", "tests", "src"]),
}


def invoke(cli, work, *args):
    proc = sp.run([cli, "--json", *args], cwd=work, capture_output=True, timeout=600)
    return proc.returncode, json.loads(proc.stdout)


def stage(root, work, name, runtime):
    profile = root / "plugin-checks" if name == "compressed" else root
    shutil.copyfile(profile / "linux-anything.toml", work / "linux-anything.toml")
    if name == "compressed":
        (work / "scenarios").mkdir()
        shutil.copy2(profile / "scenarios/samlcompressed.toml", work / "scenarios")
    else:
        shutil.copytree(profile / "scenarios", work / "scenarios")
    for rel in runtime:
        src = root / rel
        dest = work / rel
        if src.is_dir():
            shutil.copytree(src, dest, ignore=shutil.ignore_patterns("__pycache__"))
        else:
            dest.parent.mkdir(exist_ok=True, parents=True)
            shutil.copy2(src, dest)


def verify(cli, name, root, native):
    bundle, expected, runtime = SUITES[name]
    source = root / bundle
    data = source.read_bytes()
    original = json.loads(data)["evidence"]
    cases = original["cases"]
    digest = hashlib.sha256(json.dumps(cases, sort_keys=True, separators=(",", ":")).encode()).hexdigest()
    ids = sorted(case["id"] for case in cases)
    info = dict(suite=name, cases=len(ids), bundle_sha256=hashlib.sha256(data).hexdigest())
    if (digest != expected or sorted(original["observations"]) != ids or original["os"] != "windows"
            or original["repetitions"] < 2 or original["baseline"] is not None):
        return dict(info, status="invalid_reference")
    with tempfile.TemporaryDirectory() as folder:
        work = Path(folder)
        artifact = work / "source.labundle"
        artifact.write_bytes(data)
        status, reference = invoke(cli, work, "import", str(artifact))
        if status != 0 or sorted(reference.get("case_ids", [])) != ids:
            return dict(info, status="invalid_reference")
        if not native:
            return dict(info, status="imported")
        if not sys.platform.startswith("linux"):
            return dict(info, status="linux_required")
        stage(root, work, name, runtime)
        if invoke(cli, work, "scenario", "check")[0] != 0:
            return dict(info, status="invalid_scenarios")
        baseline = original["id"]
        replay_scope = ["--case", "gif"] if name == "screentogif" else []
        gate_scope = ["--scope", "gif"] if replay_scope else []
        if name == "yori":
            fail, _ = invoke(cli, work, "replay", "--baseline", baseline, "--build", "broken", "--id", "control")
            code, control = invoke(cli, work, "gate", "--run", "control")
            if (fail != 1 or code != 1 or control.get("failed") != 1 or
                    not any(d.get("case") == "hexdump" and d.get("field") == "stdout"
                            for d in control.get("differences", []))):
                return dict(info, status="control_failed")
            info["control"] = "rejected"
        rcode, replay = invoke(cli, work, "replay", "--baseline", baseline, "--build", "linux",
                               "--id", "candidate", *replay_scope)
        gcode, gate = invoke(cli, work, "gate", "--run", "candidate", *gate_scope)
        passed = rcode == gcode == 0 and all(
            report.get("status") == "matched" and report.get("cases") == report.get("matched") == len(ids)
            and report.get("fallback_count") == 0 and report.get("failed") == 0
            for report in (replay, gate))
        return dict(info, replay=replay.get("status"), gate=gate.get("status"),
                    replay_exit=rcode, gate_exit=gcode, matched=replay.get("matched"),
                    differences=[dict(case=d["case"], field=d["field"], step=d["step"])
                                 for d in gate.get("differences", [])],
                    status="matched" if passed else "divergent" if rcode == 1 or gcode == 1 else "blocked")


def execute(options, cli):
    projects = {}
    for value in options["project"]:
        name, separator, folder = value.partition("=")
        if not separator or not folder or name not in SUITES or name in projects:
            raise ValueError("Supply distinct suite=directory arguments")
        projects[name] = Path(folder).resolve()
    rows = []
    for name, root in projects.items():
        try:
            rows.append(verify(cli, name, root, options["native"]))
        except FileNotFoundError:
            rows.append(dict(suite=name, status="missing_prerequisite"))
        except sp.TimeoutExpired:
            rows.append(dict(suite=name, status="timeout"))
        except (ValueError, KeyError, TypeError, OSError):
            rows.append(dict(suite=name, status="invalid_workspace"))
    target = "matched" if options["native"] else "imported"
    code = 1 if any(r["status"] in ("divergent", "control_failed", "invalid_reference") for r in rows) else (
        0 if rows and all(r["status"] == target for r in rows) else 3)
    return code, dict(status=target if code == 0 else "failed" if code == 1 else "incomplete", results=rows)
