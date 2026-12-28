import os
from pathlib import Path
import sys
import shutil
import subprocess
import tempfile
import threading
import time

from Xlib import X, XK
from Xlib.display import Display
from Xlib.ext import xtest
from gi.repository import GLib

sys.path.insert(0, "/driver")
from portal import Portal


def respond(accept):
    display = Display()
    def focused_picker():
        candidate = display.get_input_focus().focus
        for _ in range(12):
            if not hasattr(candidate, "get_full_property"):
                break
            owner = candidate.get_full_property(display.intern_atom("_NET_WM_PID"), X.AnyPropertyType)
            if owner:
                if Path(f"/proc/{owner.value[0]}/exe").resolve().name == "xdg-desktop-portal-gtk":
                    return candidate
                break
            candidate = candidate.query_tree().parent
        return None

    deadline = time.monotonic() + 8
    while time.monotonic() < deadline:
        window = focused_picker()
        if window is not None:
            time.sleep(0.35)
            if window == focused_picker():
                break
        time.sleep(0.05)
    else:
        raise RuntimeError("GTK portal chooser did not receive focus")

    def press(name, ctrl=False):
        assert focused_picker() == window
        code = display.keysym_to_keycode(XK.string_to_keysym(name))
        mod = display.keysym_to_keycode(XK.string_to_keysym("Control_L"))
        if ctrl:
            xtest.fake_input(display, X.KeyPress, mod)
        xtest.fake_input(display, X.KeyPress, code)
        xtest.fake_input(display, X.KeyRelease, code)
        if ctrl:
            xtest.fake_input(display, X.KeyRelease, mod)
        display.sync()

    time.sleep(0.3)
    if accept:
        press("l", True)
        time.sleep(0.15)
        for key in ["n", "o", "t", "e", "s", "period", "t", "x", "t"]:
            press(key)
        time.sleep(0.3)
        press("Return")
    else:
        press("Escape")


def check(folder, accept):
    portal = Portal(time.monotonic() + 12)
    user = threading.Thread(target=respond, args=(accept,))
    user.start()
    try:
        reply = portal.request("org.freedesktop.portal.FileChooser", "OpenFile", "(ssa{sv})",
                               ("", "Open notes.txt"),
                               current_folder=GLib.Variant("ay", os.fsencode(folder) + b"\0"))
        assert accept and reply["uris"] == [(folder / "notes.txt").as_uri()], reply
    except RuntimeError as error:
        if accept or str(error) not in {f"portal OpenFile cancelled or denied ({n})" for n in (1, 2)}:
            raise
    finally:
        user.join()
    print("FileChooser", "accepted" if accept else "cancelled")


if __name__ == "__main__":
    assert Path("/.dockerenv").exists() and os.environ["DISPLAY"] == ":91"
    with tempfile.TemporaryDirectory() as root:
        folder = Path(root)
        (folder / "notes.txt").write_text("Plan", encoding="utf8")
        check(folder, False)
        check(folder, True)
        project = folder / "project"
        shutil.copytree("examples/desktop", project)
        proc = subprocess.Popen(["/bin/la", "record", "--id", "portal", "--profile", "linux-portal"],
                                cwd=project)
        try:
            for _ in range(4):
                respond(True)
                time.sleep(0.3)
            assert proc.wait(timeout=10) == 0
        finally:
            if proc.poll() is None:
                proc.terminate()
                proc.wait()
