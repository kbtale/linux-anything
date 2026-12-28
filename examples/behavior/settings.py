"""Preference CLI for the local demo. Uses only the isolated store supplied by the runner."""
import os
from pathlib import Path
import plistlib
import sys


def theme(new=None):
    backend = os.environ["LA_BACKEND"]
    store = os.environ["LA_PREFERENCE"]
    if backend == "registry":
        import winreg
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, store, 0,
                            winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
            if new is not None:
                winreg.SetValueEx(key, "theme", 0, winreg.REG_SZ, new)
            return winreg.QueryValueEx(key, "theme")[0]
    path = Path(store)
    if new is not None:
        path.parent.mkdir(parents=True, exist_ok=True)
        if backend == "plist":
            path.write_bytes(plistlib.dumps({"theme": new}, fmt=plistlib.FMT_BINARY))
        else:
            path.write_text(new, encoding="utf8")
    if backend == "plist":
        return plistlib.loads(path.read_bytes())["theme"]
    return path.read_text(encoding="utf8")


args = sys.argv[1:]
forget = args[:1] == ["--forget"]
if forget:
    args.pop(0)
if len(args) == 2 and args[0] == "set":
    if not forget:
        theme(args[1])
elif args == ["get"]:
    try:
        print(theme())
    except FileNotFoundError:
        sys.stderr.write("unset")
        sys.exit(4)
else:
    sys.exit(2)
