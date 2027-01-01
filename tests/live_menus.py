import ctypes as ct
import json
import os
from pathlib import Path
import subprocess as sp
import sys
import time


def app():
    if os.name == "nt":
        from ctypes import wintypes as wt
        u = ct.WinDLL("user32")
        for name in ("CreateWindowExW", "CreateMenu", "CreatePopupMenu"):
            getattr(u, name).restype = wt.HANDLE
        win = wt.HWND(u.CreateWindowExW(0, "STATIC", "test", 0, 0, 0, 10, 10, None, None, None, None))
        bar, menu = wt.HANDLE(u.CreateMenu()), wt.HANDLE(u.CreatePopupMenu())
        assert u.AppendMenuW(bar, 16, menu, "&Tools")
        assert u.SetMenu(win, bar)
        assert u.AppendMenuW(menu, 0, 701, "&Format\tCtrl+K")
        assert u.AppendMenuW(menu, 3, 702, "Format")
        print("ready", flush=True)
        time.sleep(35)
    else:
        import gi
        gi.require_version("Gtk", "3.0")
        from gi.repository import Gtk, GLib
        win = Gtk.Window()
        bar, menu = Gtk.MenuBar(), Gtk.Menu()
        win.add(bar)
        tools = Gtk.MenuItem(label="Tools")
        tools.set_submenu(menu)
        bar.append(tools)
        for active in (True, False):
            item = Gtk.MenuItem(label="Format")
            item.set_sensitive(active)
            menu.append(item)
        win.show_all()
        GLib.timeout_add(700, lambda: print("ready", flush=True))
        Gtk.main()


if __name__ == "__main__":
    if len(sys.argv) == 1:
        app()
    else:
        with sp.Popen([sys.executable, __file__], stdout=sp.PIPE) as child:
            try:
                assert child.stdout.readline().strip() == b"ready"
                if sys.argv[1] == "source":
                    sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src/proof"))
                    from menus import atspi
                    items = atspi(child.pid)
                else:
                    items = json.loads(sp.check_output([sys.argv[1], "proof", "menus", "--pid", str(child.pid),
                                                        "--json"], timeout=25))["menus"]
                matches = [r for r in items if r["path"] == ["Tools", "Format"]]
                assert [r["enabled"] for r in matches] == [True, False], items
                assert matches[0]["position"] != matches[1]["position"]
                if os.name == "nt":
                    assert [r["command"] for r in matches] == [701, 702]
                    assert matches[0]["shortcut"] == "Ctrl+K"
                print("Verified dynamic menus and duplicate names")
            finally:
                child.kill()
