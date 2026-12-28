import atexit
import builtins
import ctypes
import hashlib
import io
import json
import os
import random
import runpy
import socket
import subprocess
import sys
import threading

log, root, script = sys.argv[1:4]
sys.argv = sys.argv[3:]
sys.path[0] = os.path.dirname(script)
sys.dont_write_bytecode = True
raw_open = builtins.open
stream = raw_open(log, "x", encoding="ascii")
lock = threading.RLock()
total = lost = 0
pid = os.getpid()


def absolute(value):
    return os.path.normcase(os.path.abspath(os.fsdecode(value))).removeprefix("\\\\?\\")


roots = [(absolute(path) + os.sep, label) for path, label in [
    (os.getcwd(), "work"), (os.environ["HOME"], "home"), (root, "project")
]]


def resource(path):
    if not isinstance(path, (str, bytes, os.PathLike)):
        return None
    value = absolute(path)
    for base, label in roots:
        if value.startswith(base):
            return label + "/" + value[len(base):].replace(os.sep, "/")
    return None


def site():
    frame = sys._getframe(2)
    while frame:
        name = frame.f_code.co_filename
        if not name.startswith("<"):
            path = resource(name)
            if path and path.startswith("project/"):
                return path + ":" + str(frame.f_lineno)
        frame = frame.f_back
    return "runtime"


def emit(kind, target, child=None, error=None):
    global total, lost
    if not target or os.getpid() != pid:
        return
    with lock:
        try:
            if total >= 4096:
                lost += 1
                return
            source = site()
            if source == "runtime" and kind in ("read", "write"):
                return
            row = dict(effect=kind + ":" + target, source=source, pid=pid, child=child,
                       error=error.errno if error else None, native_error=str(getattr(error, "winerror", None) or error.errno) if error else None)
            stream.write(json.dumps(row) + "\n")
            total += 1
        except Exception:
            lost += 1


@atexit.register
def finish():
    if os.getpid() == pid:
        with lock:
            stream.write(json.dumps(dict(count=total, lost=lost, pid=pid)) + "\n")
            stream.close()


def monitored(fn, kind, target, child=False):
    def call(*args, **kwargs):
        name = target(*args, **kwargs)
        try:
            result = fn(*args, **kwargs)
        except OSError as error:
            emit(kind, name, error=error)
            raise
        emit(kind, name, args[0].pid if child else None)
        return result
    return call


class _Opening:
    def __call__(self, file, mode="r", *args, **kwargs):
        kind = "write" if any(c in mode for c in "wax+") else "read"
        return monitored(raw_open, kind, lambda *a, **k: resource(file))(file, mode, *args, **kwargs)


opening = _Opening()


def process(self, args, *rest, **kwargs):
    exe = kwargs.get("executable") or (args[0] if isinstance(args, (tuple, list)) else args)
    if kwargs.get("shell") or isinstance(args, (str, bytes)):
        return "shell"
    if absolute(exe) == absolute(sys.executable):
        return "python"
    return os.path.splitext(os.path.basename(os.fsdecode(exe)))[0] if os.name == "nt" else os.path.basename(os.fsdecode(exe))


def library(self, name, *args, **kwargs):
    if name:
        return resource(name) if os.path.isabs(name) and resource(name) else os.path.basename(os.fsdecode(name))


def audit(event, args):
    if event == "exec" and hasattr(args[0], "co_filename"):
        path = args[0].co_filename
        if not path.startswith("<") and absolute(path) != absolute(script):
            emit("plugin", resource(path))
    elif event == "socket.bind":
        address = args[1]
        if isinstance(address, tuple):
            host, port = address[:2]
            host = "loopback" if host in ("localhost", "127.0.0.1", "::1") else hashlib.sha256(str(host).encode()).hexdigest()[:12]
            emit(event + ".attempt", host + "/" + str(port))
        elif isinstance(address, (str, bytes)):
            emit("ipc.attempt", resource(address) or "external")
    elif event in ("winreg.OpenKey", "winreg.QueryValue", "winreg.SetValue", "winreg.DeleteValue"):
        emit(event + ".attempt", str(args[1] or "default").replace("\\", "/"))
    elif event in ("os.remove", "os.mkdir", "os.rename"):
        emit(event + ".attempt", resource(args[0]))


if "LA_OBSERVE_SEED" in os.environ:
    random.seed(int(os.environ["LA_OBSERVE_SEED"]))
builtins.open = io.open = opening
ctypes.CDLL.__init__ = monitored(ctypes.CDLL.__init__, "library", library)
subprocess.Popen.__init__ = monitored(subprocess.Popen.__init__, "spawn", process, True)


def endpoint(self, address):
    if isinstance(address, tuple):
        host, port = address[:2]
        host = "loopback" if host in ("localhost", "127.0.0.1", "::1") else hashlib.sha256(str(host).encode()).hexdigest()[:12]
        return host + "/" + str(port)
    return resource(address) or "local"


socket.socket.connect = monitored(socket.socket.connect, "socket.connect", endpoint)
sys.addaudithook(audit)
runpy.run_path(script, run_name="__main__")
