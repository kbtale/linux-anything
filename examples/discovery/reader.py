import importlib
import os
from pathlib import Path
import subprocess
import sys

mode, action = sys.argv[1:]
if action != "open":
    raise SystemExit(2)
if mode == "interrupted":
    os._exit(0)
if mode != "no-setting":
    style = Path(__file__).with_name("settings.ini").read_text(encoding="utf8").strip()
    if style != "dark":
        raise ValueError("unexpected setting")
if mode != "no-plugin":
    if importlib.import_module("extension").render("ready") != "READY":
        raise ValueError("plugin failed")
if mode != "no-child":
    subprocess.run([sys.executable, "-c", "import sys; sys.exit(0)", "sensitive-child-argument"], check=True)
try:
    Path("optional.ini").read_text()
except FileNotFoundError:
    pass
print("ready")
