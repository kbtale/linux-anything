import base64
from collections import deque
import io
import json
import subprocess
import sys

import gi

gi.require_version("Atspi", "2.0")
from gi.repository import Atspi

R = Atspi.Role
S = Atspi.StateType
ROLES = {
    "window": (R.FRAME, R.WINDOW, R.DIALOG, R.ALERT, R.FILE_CHOOSER),
    "button": (R.PUSH_BUTTON, R.TOGGLE_BUTTON),
    "edit": (R.ENTRY, R.TEXT, R.PASSWORD_TEXT),
    "text": (R.LABEL, R.STATIC, R.PARAGRAPH),
}
KEYS = {
    "PageUp": 0xff55, "PageDown": 0xff56,
    "Home": 0xff50, "End": 0xff57, "Left": 0xff51, "Up": 0xff52,
    "Right": 0xff53, "Down": 0xff54, "Delete": 0xffff, "Enter": 0xff0d,
    "Escape": 0xff1b, "Tab": 0xff09, "Backspace": 0xff08,
    **{f"F{i}": 0xffbd + i for i in range(1, 13)},
}


def require(condition, reason):
    if not condition:
        raise RuntimeError(reason)


def has(node, state):
    return node.get_state_set().contains(state)


class TreeChanged(Exception):
    pass


def children(node, limit):
    n = node.get_child_count()
    if n < 0:
        raise TreeChanged()
    require(n <= limit, "accessibility tree exceeds limit")
    for index in range(n):
        child = node.get_child_at_index(index)
        if child is None:
            raise TreeChanged()
        yield child


def secure(node):
    return node.get_role() == R.PASSWORD_TEXT or node.get_attributes().get("password") == "true"


def invoke(node):
    actions = node.get_action_iface()
    require(actions is not None, "missing AT-SPI Action interface")
    names = [actions.get_action_name(i) for i in range(actions.get_n_actions())]
    for name in ("click", "press", "activate"):
        if name in names:
            require(actions.do_action(names.index(name)), "AT-SPI button failed")
            return
    raise RuntimeError("button has no click, press or activate action")


class Desktop:
    def __init__(self, mode, pid, end):
        self.mode, self.pid, self.end = mode, pid, end
        self.portal = None
        self.x = None
        if mode == "x11":
            from Xlib.display import Display
            self.x = Display()
        Atspi.init()
        Atspi.set_timeout(700, 1000)
        self.root = Atspi.get_desktop(0)
        require(self.root is not None, "AT-SPI registry unavailable")

    def live(self):
        require(time.monotonic() < self.end, "desktop step timed out")
        os.kill(self.pid, 0)

    def match(self, node, target):
        if node.get_role() not in ROLES[target["role"]]:
            return False
        if not has(node, S.SHOWING) or has(node, S.DEFUNCT):
            return False
        if target.get("name") is not None and node.get_name() != target["name"]:
            return False
        return not target.get("id") or node.get_accessible_id() == target["id"]

    def find(self, target):
        queue = deque()
        remaining = 4096
        self.root.clear_cache()
        for app in children(self.root, remaining):
            if app.get_process_id() != self.pid:
                continue
            app.clear_cache()
            for win in children(app, remaining - len(queue)):
                if win.get_role() not in ROLES["window"] or has(win, S.ICONIFIED):
                    continue
                if not target.get("window") or win.get_name() == target["window"]:
                    queue.append((win, win))
        found = None
        while queue:
            self.live()
            node, win = queue.popleft()
            remaining -= 1
            require(node.get_process_id() == self.pid, "foreign AT-SPI control")
            node.clear_cache()
            if self.match(node, target):
                require(found is None, "ambiguous desktop selector")
                found = node, win
            if target["role"] != "window":
                for item in children(node, remaining - len(queue)):
                    queue.append((item, win))
        return found

    def resolve(self, target):
        while True:
            self.live()
            try:
                found = self.find(target)
                if found:
                    return found
            except (GLib.Error, TreeChanged) as error:
                if time.monotonic() + 0.2 >= self.end:
                    raise RuntimeError(f"AT-SPI selector timed out ({error})") from error
            time.sleep(0.035)

    def focused(self, node, win):
        if node != win and not has(node, S.FOCUSED):
            comp = node.get_component_iface()
            require(comp and comp.grab_focus(), "cannot focus AT-SPI control")
        until = min(self.end, time.monotonic() + 1.2)
        while time.monotonic() < until:
            self.live()
            win.clear_cache()
            node.clear_cache()
            if has(win, S.ACTIVE) and (node == win or has(node, S.FOCUSED)):
                require(not secure(node) and node.get_process_id() == self.pid,
                        "keyboard target changed or is protected")
                return
            time.sleep(0.03)
        raise RuntimeError("keyboard target lacks focus in the active child application")

    def xwindow(self, title_expected):
        from Xlib import X
        window = self.x.get_input_focus().focus
        for _ in range(32):
            if not hasattr(window, "get_full_property"):
                break
            owner = window.get_full_property(self.x.intern_atom("_NET_WM_PID"), X.AnyPropertyType)
            if owner:
                title = window.get_full_property(self.x.intern_atom("_NET_WM_NAME"), X.AnyPropertyType)
                name = title.value.decode("utf8") if title else window.get_wm_name()
                require(owner.value[0] == self.pid and name == title_expected, "wrong focused X11 window")
                return window
            window = window.query_tree().parent
        raise RuntimeError("cannot verify focused X11 window")

    def get_portal(self):
        if not self.portal:
            self.portal = Portal(self.end)
        return self.portal

    def chord(self, node, win, key):
        from Xlib import X
        from Xlib.ext import xtest
        self.focused(node, win)
        title = win.get_name()
        modifiers = {"Ctrl": 0xffe3, "Shift": 0xffe1, "Alt": 0xffe9}
        parts = key.split("+")
        main = parts.pop()
        symbols = [modifiers[name] for name in parts]
        symbols.append(KEYS[main] if main in KEYS else ord(main.lower()))
        codes = [self.x.keysym_to_keycode(sym) for sym in symbols]
        require(all(codes), "unmapped key in chord")
        pressed = []
        self.x.grab_server()
        try:
            self.xwindow(title)
            mask = self.x.screen().root.query_pointer().mask
            require(not mask & (X.ShiftMask | X.ControlMask | X.Mod1Mask | X.Mod4Mask), "physical modifier held")
            for code in codes:
                xtest.fake_input(self.x, X.KeyPress, code)
                pressed.append(code)
        finally:
            for code in reversed(pressed):
                xtest.fake_input(self.x, X.KeyRelease, code)
            self.x.ungrab_server()
            self.x.sync()

    def pointer(self, win, action):
        from Xlib import X
        from Xlib.ext import xtest
        title = win.get_name()
        root = self.x.screen().root
        window = self.xwindow(title)
        size = window.get_geometry()

        def point(pos):
            x, y = pos["x"], pos["y"]
            require(0 <= x < size.width and 0 <= y < size.height, "pointer outside window")
            pt = root.translate_coords(window, x, y)
            require(0 <= pt.x < root.get_geometry().width and 0 <= pt.y < root.get_geometry().height,
                    "pointer outside screen")
            return pt.x, pt.y

        def move(x, y):
            xtest.fake_input(self.x, X.MotionNotify, x=x, y=y)
            current = root
            for _ in range(32):
                current = current.query_pointer().child
                if current == window:
                    return
                require(current, "pointer obscured by another window")
            raise RuntimeError("pointer owner not found")

        event = action["gesture"]
        kind = event["kind"]
        x, y = point(action)
        end = point(event) if kind == "drag" else None
        button = 3 if kind == "right" else 1
        repeat = 2 if kind == "double" else 1
        if kind == "wheel":
            repeat = abs(event["ticks"])
            button = 4 if event["ticks"] > 0 else 5
        for _ in range(repeat):
            self.x.grab_server()
            try:
                self.xwindow(title)
                move(x, y)
                if kind == "hover":
                    return
                xtest.fake_input(self.x, X.ButtonPress, button)
            finally:
                self.x.ungrab_server()
                self.x.sync()
            try:
                if kind == "hold":
                    require(self.end - time.monotonic() > event["ms"]/1000 + 0.1, "insufficient hold time")
                    time.sleep(event["ms"]/1000)
                if end:
                    for step in range(1, 13):
                        self.live()
                        self.xwindow(title)
                        move(x + (end[0]-x)*step//12, y + (end[1]-y)*step//12)
                        time.sleep(0.008)
            finally:
                xtest.fake_input(self.x, X.ButtonRelease, button)
                self.x.sync()

    def resize(self, win, width, height):
        window = self.xwindow(win.get_name())
        window.configure(width=width, height=height)
        self.x.sync()
        while True:
            self.live()
            geometry = window.get_geometry()
            if (geometry.width, geometry.height) == (width, height):
                return
            time.sleep(0.015)

    def key(self, node, win, name):
        symbol = KEYS[name]
        if self.x:
            from Xlib import X
            from Xlib.ext import xtest
            code = self.x.keysym_to_keycode(symbol)
            require(code, "key missing from X11 keyboard map")
            self.focused(node, win)
            title = win.get_name()
            self.x.grab_server()
            try:
                self.xwindow(title)
                xtest.fake_input(self.x, X.KeyPress, code)
                xtest.fake_input(self.x, X.KeyRelease, code)
            finally:
                self.x.ungrab_server()
                self.x.sync()
        elif os.environ["LA_WAYLAND_INPUT"] == "wtype":
            self.focused(node, win)
            key = {"Enter": "Return", "Backspace": "BackSpace", "PageUp": "Page_Up", "PageDown": "Page_Down"}.get(name, name)
            subprocess.run(["/usr/bin/wtype", "-k", key], check=True)
        else:
            portal = self.get_portal()
            portal.keyboard()
            self.focused(node, win)
            portal.key(symbol, True)
            portal.key(symbol, False)
        time.sleep(0.07)

    def screenshot(self, win, region):
        from PIL import Image
        x, y, w, h = (region[key] for key in ("x", "y", "width", "height"))
        time.sleep(0.12)
        self.focused(win, win)
        if self.x:
            from Xlib import X
            window = self.xwindow(win.get_name())
            size = window.get_geometry()
            require(x + w <= size.width and y + h <= size.height, "visual region outside window")
            data = window.get_image(x, y, w, h, X.ZPixmap, 0xffffffff)
            require(data.depth in (24, 32) and len(data.data) == w*h*4, "unsupported X11 pixel format")
            img = Image.frombytes("RGB", (w, h), data.data, "raw", "BGRX")
        elif os.environ["LA_WAYLAND_CAPTURE"] == "sway":
            tree = json.loads(subprocess.check_output(["/usr/bin/swaymsg", "-t", "get_tree", "-r"]))
            queue = [tree]
            while queue:
                view = queue.pop()
                if view.get("focused") and view.get("pid") == self.pid and view.get("name") == win.get_name():
                    break
                queue.extend(view["nodes"] + view["floating_nodes"])
            else:
                raise RuntimeError("cannot verify focused Sway window")
            rect, area = view["rect"], view["window_rect"]
            require(x + w <= area["width"] and y + h <= area["height"], "visual region outside window")
            pos = f'{rect["x"]+area["x"]+x},{rect["y"]+area["y"]+y} {w}x{h}'
            data = subprocess.check_output(["/usr/bin/grim", "-s", "1", "-g", pos, "-"])
            img = Image.open(io.BytesIO(data)).convert("RGB")
        else:
            img = self.get_portal().screenshot()
            size = win.get_component_iface().get_size()
            require(img.size == (size.x, size.y), "select only the requested window at native size")
            require(x + w <= img.width and y + h <= img.height, "visual region outside window")
            img = img.crop((x, y, x+w, y+h))
        require(img.size == (w,h), "wrong screenshot dimensions")
        return base64.b64encode(img.tobytes()).decode("ascii")

    def close(self, win):
        if self.x:
            from Xlib import protocol
            self.focused(win, win)
            window = self.xwindow(win.get_name())
            delete = self.x.intern_atom("WM_DELETE_WINDOW")
            require(delete in window.get_wm_protocols(), "window does not support WM_DELETE_WINDOW")
            event = protocol.event.ClientMessage(window=window, client_type=self.x.intern_atom("WM_PROTOCOLS"),
                                                 data=(32,[delete,0,0,0,0]))
            window.send_event(event)
            self.x.sync()
        else:
            found = self.find({"role": "button", "name": "Close", "window": win.get_name()})
            if found:
                button, parent = found
                require(win == parent and has(button, S.ENABLED) and has(button, S.SENSITIVE),
                        "missing enabled Close button")
                invoke(button)
                return
            mode = os.getenv("LA_WAYLAND_INPUT")
            require(mode in ("wtype", "portal"), "no Close button or configured keyboard for Alt+F4")
            if mode == "wtype":
                self.focused(win, win)
                subprocess.run(["/usr/bin/wtype", "-M", "alt", "-k", "F4", "-m", "alt"], check=True)
            else:
                portal = self.get_portal()
                portal.keyboard()
                self.focused(win, win)
                portal.key(0xffe9, True)
                try:
                    portal.key(KEYS["F4"], True)
                    portal.key(KEYS["F4"], False)
                finally:
                    portal.key(0xffe9, False)

    def perform(self, index, action):
        target = action["target"]
        node, win = self.resolve(target)
        kind = action["action"]
        require(not secure(node), "refusing password control")
        enabled = has(node, S.ENABLED) and has(node, S.SENSITIVE)
        require(enabled or kind == "observe", "desktop target disabled")
        frame = dict(action=index, role=target["role"], name=node.get_name() or "",
                     id=target.get("id"), enabled=enabled, value=None, read_only=None)
        if kind == "catalog":
            names = []
            queue = deque(children(win, 4096))
            remaining = 4096
            while queue:
                self.live()
                control = queue.popleft()
                remaining -= 1
                require(control.get_process_id() == self.pid, "foreign control")
                if self.match(control, {"role": "button"}) and has(control, S.ENABLED) and has(control, S.SENSITIVE) and not secure(control):
                    name = control.get_name() or ""
                    if name.strip() and len(name.encode()) <= 512:
                        names.append(name)
                queue.extend(children(control, remaining - len(queue)))
            frame["buttons"] = sorted(names)
        elif kind == "pointer":
            self.pointer(win, action)
        elif kind == "resize":
            self.resize(win, action["width"], action["height"])
        elif kind == "wait":
            time.sleep(action["ms"]/1000)
        elif kind == "chord":
            self.chord(node, win, action["key"])
        elif kind == "key":
            self.key(node, win, action["key"])
        elif kind == "type":
            self.focused(node, win)
            text = node.get_text_iface()
            edit = node.get_editable_text_iface()
            require(text and edit and has(node, S.EDITABLE), "edit control is read-only")
            offset = text.get_caret_offset()
            value = action["text"]
            require(offset >= 0 and edit.insert_text(offset, value, len(value.encode("utf8"))),
                    "AT-SPI insertion failed")
            require(text.set_caret_offset(offset + len(value)), "cannot advance caret")
        elif kind == "invoke":
            invoke(node)
        elif kind == "close":
            self.close(win)
        elif kind == "observe" and target["role"] == "edit":
            text = node.get_text_iface()
            require(text, "edit has no AT-SPI text")
            until = time.monotonic() + 0.5
            while True:
                self.live()
                node.clear_cache()
                require(not secure(node), "refusing password control")
                count = text.get_character_count()
                require(0 <= count <= 65536, "oversized AT-SPI text")
                value = Atspi.Text.get_text(text, 0, count)
                require(len(value.encode("utf8")) <= 65536, "oversized edit value")
                if action.get("expect_value") in (None, value) or time.monotonic() >= until:
                    break
                time.sleep(0.025)
            frame.update(value=value, read_only=not has(node, S.EDITABLE))
        elif kind == "observe" and action.get("visual"):
            frame["rgb"] = self.screenshot(win, action["visual"])
        return frame


def run():
    mode, pid, duration = sys.argv[1:]
    desktop = Desktop(mode, int(pid), time.monotonic() + max(0, int(duration)/1000 - 0.22))
    frames = []
    try:
        for index, action in enumerate(json.load(sys.stdin), 1):
            try:
                frames.append(desktop.perform(index, action))
            except Exception as error:
                raise RuntimeError(f"desktop action {index} ({action['action']}): {error}") from error
    finally:
        if desktop.portal:
            desktop.portal.close()
    json.dump(frames, sys.stdout)


if __name__ == "__main__":
    try:
        run()
    except Exception as failure:
        sys.exit(str(failure))
