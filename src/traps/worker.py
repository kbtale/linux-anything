import json
import os
import platform
import subprocess
import sys
from pathlib import Path


def probe(key):
    if sys.platform == "linux":
        import linux
        number = int(key)
        binary = linux.compile_core(number)
        return {"broken": linux.run(number, False, binary), "correct": linux.run(number, True, binary)}
    if sys.platform == "win32":
        import windows
        return {"native": windows.run(int(key))}
    if sys.platform == "darwin":
        if not Path("apple").exists():
            subprocess.run(["swiftc", "apple.swift", "-o", "apple"], capture_output=True, timeout=80, check=True)
        return {"native": subprocess.check_output(["./apple", key], text=True, timeout=12).strip()}
    raise RuntimeError("unsupported native host")


def execute(keys):
    results = {}
    for key in keys:
        try:
            results[key] = probe(key)
        except subprocess.CalledProcessError as error:
            log = error.stderr or ""
            if isinstance(log, bytes):
                log = log.decode(errors="replace")
            results[key] = {"reason": f"{error.cmd[0]} exited {error.returncode} {log[-600:]}"}
        except Exception as error:
            results[key] = {"reason": f"{type(error).__name__}: {str(error)[:400]}"}
    print(json.dumps(dict(host=platform.platform(), python=sys.version.split()[0], results=results)))


if __name__ == "__main__":
    execute(sys.argv[1:])
