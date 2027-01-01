import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess as sp
import sys
import tempfile


def digest(data):
    return hashlib.sha256(data).hexdigest()


def symbols(module):
    if os.name == "nt":
        cmd = ["dumpbin", "/nologo", "/exports", module]
        pattern = r"^\s*\d+\s+\w+\s+\w+\s+(\S+)"
    elif sys.platform.startswith("linux"):
        cmd = ["nm", "-D", "--defined-only", module]
        pattern = r"^\s*\w+\s+[TWi]\s+([^\s@]+)"
    else:
        raise RuntimeError("Unsupported module format")
    if not shutil.which(cmd[0]):
        return None
    result = sp.run(cmd, capture_output=True, timeout=15, check=True)
    return set(re.findall(pattern, result.stdout.decode(errors="replace"), re.M))


def local(name):
    path = Path(name)
    if path.anchor or not path.name or ".." in path.parts:
        raise ValueError("Expected a relative file name")
    return path


def trial(host, module, driver, spec, original, expected, enabled):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        env = os.environ.copy()
        for key in ("HOME", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME", "APPDATA", "LOCALAPPDATA"):
            folder = root / key
            folder.mkdir()
            env[key] = str(folder)
        document = root / local(spec["fixture"]).name
        log = root / local(spec["events"])
        if document == log:
            raise ValueError("Document and event log must be distinct")
        document.write_bytes(original)
        args = spec["args" if enabled else "control_args"]
        if not isinstance(args, list) or args.count("{document}") != 1 or args.count("{module}") != int(enabled):
            raise ValueError("Both commands require the document and only the positive run takes the module")
        values = {"{document}": document, "{module}": module, "{events}": log}
        cmd = [host, *(values.get(arg, arg) for arg in args)]
        with sp.Popen(cmd, env=env, cwd=root, stdin=sp.DEVNULL, stdout=sp.DEVNULL, stderr=sp.DEVNULL) as child:
            try:
                if driver:
                    sp.run([sys.executable, "-I", "-B", driver, str(child.pid)], cwd=root, env=env,
                           capture_output=True, check=True, timeout=45)
                code = child.wait(timeout=30)
            finally:
                if child.poll() is None:
                    child.kill()
        if log.is_symlink() or document.is_symlink():
            raise ValueError("Unexpected output link")
        events = log.read_text(encoding="utf-8").splitlines() if log.exists() else []
        outcome = digest(document.read_bytes()) if document.is_file() else None
        return dict(exit_code=code, document_sha256=outcome, event_count=len(events),
                    events_sha256=digest(json.dumps(events).encode()),
                    callbacks_match=events == (spec["callbacks"] if enabled else []),
                    output_matches=outcome == digest(expected if enabled else original))


def execute(options, cli):
    host, module, contract = (Path(options[k]).resolve(strict=True) for k in ("host", "module", "contract"))
    driver = Path(options["driver"]).resolve(strict=True) if options.get("driver") else None
    spec = json.loads(contract.read_bytes())
    if set(spec) != {"fixture", "expected", "events", "callbacks", "exports", "args", "control_args"}:
        raise ValueError("Unexpected plugin contract fields")
    for name in ("exports", "callbacks"):
        items = spec[name]
        if not isinstance(items, list) or not items or any(not isinstance(s, str) or not s for s in items):
            raise ValueError("Provide explicit export and callback expectations")
    original, expected = ((contract.parent / local(spec[key])).read_bytes() for key in ("fixture", "expected"))
    if original == expected:
        raise ValueError("The expected transformation must be observable")
    paths = dict(module=module, host=host, contract=contract)
    if driver:
        paths["driver"] = driver
    hashes = {key: digest(file.read_bytes()) for key, file in paths.items()}
    hashes.update(fixture=digest(original), expected=digest(expected))
    found = symbols(module)
    if found is None:
        return 3, dict(status="missing_symbol_reader", hashes=hashes)
    missing = sorted(set(spec["exports"]) - found)
    if missing:
        return 1, dict(status="missing_exports", missing=missing, hashes=hashes)
    runs = [trial(host, module, driver, spec, original, expected, enabled) for enabled in (False, True)]
    if any(digest(file.read_bytes()) != hashes[key] for key, file in paths.items()):
        raise RuntimeError("Input changed during execution")
    ok = all(r["exit_code"] == 0 and r["output_matches"] and r["callbacks_match"] for r in runs)
    return (0 if ok else 1), dict(status="verified" if ok else "divergent", hashes=hashes,
                                  control=runs[0], plugin=runs[1])
