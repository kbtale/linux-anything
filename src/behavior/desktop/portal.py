import os
import secrets
import time

from gi.repository import Gio, GLib


class Portal:
    destination = "org.freedesktop.portal.Desktop"
    root = "/org/freedesktop/portal/desktop"
    remote = "org.freedesktop.portal.RemoteDesktop"

    def __init__(self, end):
        self.end = end
        self.bus = Gio.bus_get_sync(Gio.BusType.SESSION)
        self.session = None

    def call(self, path, interface, method, data=None):
        remaining = max(1, int(1000 * (self.end - time.monotonic())))
        return self.bus.call_sync(self.destination, path, interface, method, data,
                                  None, Gio.DBusCallFlags.NONE, remaining, None)

    def request(self, interface, method, signature, args, **options):
        token = "la" + secrets.token_hex(12)
        options["handle_token"] = GLib.Variant("s", token)
        sender = self.bus.get_unique_name()[1:].replace(".", "_")
        expected_path = f"{self.root}/request/{sender}/{token}"
        replies = {}

        def response(bus, sender, source, interface, signal, values):
            if source == expected_path:
                replies[source] = values.unpack()

        sub = self.bus.signal_subscribe(self.destination, "org.freedesktop.portal.Request",
                                        "Response", None, None, Gio.DBusSignalFlags.NONE, response)
        try:
            params = GLib.Variant(signature, (*args, options))
            path, = self.call(self.root, interface, method, params).unpack()
            if path != expected_path:
                raise RuntimeError(f"unexpected portal {method} request path")
            ctx = GLib.MainContext.default()
            while path not in replies:
                if time.monotonic() >= self.end:
                    self.bus.call(self.destination, path, "org.freedesktop.portal.Request", "Close",
                                  None, None, Gio.DBusCallFlags.NONE, 100, None, None)
                    raise RuntimeError(f"portal {method} timed out")
                ctx.iteration(False)
                time.sleep(0.01)
            code, values = replies[path]
            if code:
                raise RuntimeError(f"portal {method} cancelled or denied ({code})")
            return values
        finally:
            self.bus.signal_unsubscribe(sub)

    def keyboard(self):
        if self.session:
            return
        result = self.request(self.remote, "CreateSession", "(a{sv})", (),
                              session_handle_token=GLib.Variant("s", "la" + secrets.token_hex(12)))
        self.session = result["session_handle"]
        self.request(self.remote, "SelectDevices", "(oa{sv})", (self.session,),
                     types=GLib.Variant("u", 1))
        granted = self.request(self.remote, "Start", "(osa{sv})", (self.session, ""))
        if not granted.get("devices", 0) & 1:
            raise RuntimeError("portal denied keyboard access")

    def key(self, symbol, pressed):
        data = GLib.Variant("(oa{sv}iu)", (self.session, {}, symbol, int(pressed)))
        self.call(self.root, self.remote, "NotifyKeyboardKeysym", data)

    def screenshot(self):
        from PIL import Image
        result = self.request("org.freedesktop.portal.Screenshot", "Screenshot",
                              "(sa{sv})", ("",), interactive=GLib.Variant("b", True))
        path = Gio.File.new_for_uri(result["uri"]).get_path()
        if not path or not os.path.isfile(path):
            raise RuntimeError("portal did not return a local screenshot")
        with Image.open(path, formats=["PNG"]) as img:
            if img.width * img.height > 33554432:
                raise RuntimeError("oversized screenshot")
            return img.convert("RGB")

    def close(self):
        if self.session:
            self.call(self.session, "org.freedesktop.portal.Session", "Close")
            self.session = None
