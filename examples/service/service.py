import os
import plistlib
import sys
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path


class Theme:
    def __init__(self):
        self.backend = os.environ["LA_BACKEND"]
        self.path = os.environ["LA_PREFERENCE"]

    def update(self, value=None):
        if self.backend == "registry":
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, self.path, 0,
                                winreg.KEY_READ | winreg.KEY_SET_VALUE) as key:
                if value is not None:
                    winreg.SetValueEx(key, "theme", 0, winreg.REG_SZ, value)
                return winreg.QueryValueEx(key, "theme")[0]
        path = Path(self.path)
        if self.backend == "plist":
            if value is not None:
                path.write_bytes(plistlib.dumps({"theme": value}, fmt=plistlib.FMT_BINARY))
            return plistlib.loads(path.read_bytes())["theme"]
        if value is not None:
            path.write_text(value, encoding="utf8")
        return path.read_text(encoding="utf8")


class Request(BaseHTTPRequestHandler):
    def log_message(self, *args):
        return

    def reply(self, status, data=b""):
        self.send_response(status)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        if data:
            self.wfile.write(data)

    def authorized(self):
        return self.server.session.exists() and self.headers.get("Authorization") == self.server.session.read_text()

    def do_PUT(self):
        if self.path == "/session" and not self.server.session.exists():
            auth = self.headers.get("Authorization")
            if not auth:
                return self.reply(403, b"denied")
            with self.server.session.open("x") as f:
                f.write(auth)
            return self.reply(201)
        if not self.authorized():
            return self.reply(403, b"denied")
        if self.path != "/theme":
            return self.reply(404)
        value = self.rfile.read(int(self.headers["Content-Length"])).decode()
        self.server.theme.update(value)
        self.reply(204)

    def do_GET(self):
        if self.path == "/disconnect":
            self.close_connection = True
            return
        if self.path == "/slow":
            time.sleep(1)
            return
        if not self.authorized():
            return self.reply(403, b"denied")
        if self.path != "/theme":
            return self.reply(404)
        try:
            value = self.server.theme.update()
        except FileNotFoundError:
            return self.reply(404)
        self.reply(200, value.encode())


def serve():
    with ThreadingHTTPServer(("127.0.0.1", 0), Request) as server:
        server.session = Path.home() / "fixture.session"
        server.theme = Theme()
        thread = threading.Thread(target=server.serve_forever, args=(0.02,), daemon=True)
        thread.start()
        ready = Path(os.environ["LA_READY_FILE"])
        staging = ready.with_suffix(".new")
        staging.write_text(str(server.server_port))
        staging.replace(ready)
        try:
            for line in sys.stdin:
                if line.strip() == "stop":
                    print("bye", flush=True)
                    break
                print("pong" if line.strip() == "ping" else "unknown", flush=True)
        finally:
            server.shutdown()
            thread.join()
            if "--forget" in sys.argv:
                server.session.unlink(missing_ok=True)


if __name__ == "__main__":
    serve()
