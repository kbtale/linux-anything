import hashlib
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import tempfile
import time


def run(timeout, *args):
    if sys.argv[1] == "source":
        sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/proof"))
        from isolate import execute
        return execute(dict(timeout=timeout, command=args), "")
    result = sp.run([sys.argv[1], "proof", "isolate", "--json", "--timeout", str(timeout), "--", *args],
                    capture_output=True, timeout=timeout+10)
    return result.returncode, json.loads(result.stdout)


def clipboard():
    import gi
    gi.require_version("Gtk", "3.0")
    from gi.repository import Gtk, Gdk
    return Gtk.Clipboard.get(Gdk.SELECTION_CLIPBOARD)


if sys.argv[1] == "child":
    assert os.environ["DISPLAY"] != sys.argv[2]
    assert os.environ["DBUS_SESSION_BUS_ADDRESS"] != sys.argv[3]
    assert "WAYLAND_DISPLAY" not in os.environ
    assert "OUTER_SECRET" not in os.environ
    assert not (Path.home() / "marker").exists()
    board = clipboard()
    assert board.wait_for_text() is None
    board.set_text("private", -1)
    assert board.wait_for_text() == "private"
    Path("local").write_text("inside")
    Path(sys.argv[4]).write_text(str(Path.cwd()))
    print("private")
elif sys.argv[1] == "linger":
    sp.Popen([sys.executable, "-c", "import time,sys,pathlib; pathlib.Path(sys.argv[2]).touch(); "
              "time.sleep(10); pathlib.Path(sys.argv[1]).touch()", sys.argv[2], sys.argv[3]])
    time.sleep(30)
else:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        os.environ.update(HOME=directory, WAYLAND_DISPLAY="unavailable", GDK_BACKEND="x11", OUTER_SECRET="outer")
        (root / "marker").write_text("outside")
        board = clipboard()
        board.set_text("outer", -1)
        stage = root / "stage"
        cmd = [sys.executable, str(Path(__file__).resolve())]
        code, data = run(15, *cmd, "child", os.environ["DISPLAY"], os.environ["DBUS_SESSION_BUS_ADDRESS"], str(stage))
        assert code == 0 and data["stdout"]["sha256"] == hashlib.sha256(b"private\n").hexdigest(), data
        assert not Path(stage.read_text()).exists()
        assert board.wait_for_text() == "outer"
        assert (root / "marker").read_text() == "outside"
        late = root / "late"
        started = root / "started"
        code, data = run(8, *cmd, "linger", str(late), str(started))
        assert started.exists() and code == 1 and data["status"] == "timeout", data
        time.sleep(max(0, started.stat().st_mtime + 11 - time.time()))
        assert not late.exists()
        code, data = run(10, sys.executable, "-c", "raise SystemExit(7)")
        assert code == 1 and data["exit_code"] == 7, data
        print("Private clipboard, bus, home, workspace, failure and timeout controls passed")
