import os
import plistlib
import sys
from pathlib import Path

sys.stdin.reconfigure(encoding="utf-8")
sys.stdout.reconfigure(encoding="utf-8")
apple = "--plist" in sys.argv
path = Path.home() / "helper.plist" if apple else Path(os.environ["XDG_CONFIG_HOME"]) / "helper" / "theme"
path.parent.mkdir(parents=True, exist_ok=True)
marker = Path(os.environ["LA_READY_FILE"])
stage = marker.with_suffix(".next")
stage.write_text("0")
stage.replace(marker)
for line in sys.stdin:
    request = line.rstrip("\r\n")
    if request == "stop":
        print("bye", flush=True)
        break
    if request.startswith("save "):
        theme = request[5:]
        path.write_bytes(plistlib.dumps({"theme": theme}) if apple else theme.encode())
        print("saved", flush=True)
    elif request == "get":
        print(plistlib.loads(path.read_bytes())["theme"] if apple else path.read_bytes().decode(), flush=True)
    else:
        print("unknown", flush=True)
