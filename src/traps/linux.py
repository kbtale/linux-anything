import fcntl
import locale
import os
import queue
import re
import select
import signal
import socket
import subprocess
import sys
import threading
from pathlib import Path


def command(*args, **kwargs):
    return subprocess.check_output(args, stderr=subprocess.PIPE, text=True, timeout=20, **kwargs).strip()


def compile_core(n):
    if n in (1, 2, 3, 4, 5, 6, 9, 15, 18, 29):
        if not Path("core").exists():
            command("g++", "-std=c++17", "-Wall", "-Werror", "-frounding-math", "core.cpp", "-pthread", "-ldl", "-o", "core")
        if n == 2:
            for name, number in [("first", 11), ("second", 22)]:
                command("gcc", "-shared", "-fPIC", "-x", "c", "-", "-o", name + ".so", input=f"int value(void){{return {number};}}")
        if n in (3, 29):
            command("g++", "-shared", "-fPIC", "boundary.cpp", "-o", "lifecycle.so" if n == 3 else "boundary.so")
        return "core"
    if n in (20, 22, 23, 24):
        lib = {20: "wayland-client", 22: "vulkan", 23: "freetype2", 24: "libpipewire-0.3"}[n]
        flags = command("pkg-config", "--libs", "--cflags", lib).split()
        command("gcc", "-std=gnu11", "-Wall", "-Werror", f"device{n}.c", *flags, "-o", f"device{n}")
        return f"device{n}"


def sharing(fix):
    script = """
import fcntl,sys
with open("shared","a") as file:
    try:
        if int(sys.argv[1]):
            fcntl.flock(file,fcntl.LOCK_EX|fcntl.LOCK_NB)
        file.write("b")
    except BlockingIOError:
        pass
"""
    path = Path("shared")
    path.write_text("")
    def attempt():
        size = path.stat().st_size
        command(sys.executable, "-c", script, str(int(fix)))
        return str(int(path.stat().st_size > size))
    with path.open("a") as owner:
        fcntl.flock(owner, fcntl.LOCK_EX)
        held = attempt()
    return held + attempt()


def durability(fix):
    Path("state").write_text("old")
    script = """
import os,signal,sys
fd=os.open("incoming",os.O_CREAT|os.O_TRUNC|os.O_WRONLY,0o600)
os.write(fd,b"new")
os.fsync(fd)
os.close(fd)
os.rename("incoming","state")
if int(sys.argv[1]):
    parent=os.open(".",os.O_DIRECTORY|os.O_RDONLY)
    os.fsync(parent)
    os.close(parent)
os.kill(os.getpid(),signal.SIGKILL)
"""
    result = subprocess.run(["strace", "-qq", "-yy", "-o", "journal", "-e", "trace=fsync,rename", sys.executable, "-c", script, str(int(fix))], timeout=8)
    if result.returncode not in (-9, 137):
        raise RuntimeError("crash point not reached")
    seen = []
    for line in Path("journal").read_text().splitlines():
        if line.endswith("= 0"):
            if line.startswith("fsync("):
                seen.append("file" if "/incoming>" in line else "directory")
            if line.startswith('rename("incoming", "state")'):
                seen.append("rename")
    return " ".join(seen + [Path("state").read_text()])


def symbols(fix):
    def build(tag):
        Path("abi.map").write_text(f"{tag} {{ global: compute; }};")
        command("gcc", "-x", "c", "-", "-shared", "-fPIC", "-Wl,--version-script=abi.map", "-o", "libabi.so", input="int compute(void){return 17;}")
    build("ABI_1" if fix else "ABI_2")
    command("gcc", "-x", "c", "-", "-L.", "-labi", "-Wl,-rpath,$ORIGIN", "-o", "consumer", input='extern int compute(void); int main(void){return compute()!=17;}')
    build("ABI_1")
    result = subprocess.run(["./consumer"], capture_output=True, timeout=4, env=dict(os.environ, LC_ALL="C"))
    if result.returncode and b"ABI_2" in result.stderr and b"not found" in result.stderr:
        return "version-missing"
    result.check_returncode()
    return "loaded"


def device(n, fix, binary):
    import time
    import tempfile
    with tempfile.TemporaryDirectory() as runtime:
        env = dict(os.environ, XDG_RUNTIME_DIR=runtime, WAYLAND_DISPLAY="test-wayland", PIPEWIRE_RUNTIME_DIR=runtime)
        for key in ["DISPLAY", "PIPEWIRE_REMOTE", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_SOCKET"]:
            env.pop(key, None)
        if n == 20:
            daemon = subprocess.Popen(["weston", "--backend=headless-backend.so", "--socket=test-wayland", "--idle-time=0"], env=env, stderr=subprocess.DEVNULL)
            try:
                for _ in range(60):
                    if Path(runtime, "test-wayland").exists():
                        break
                    time.sleep(0.05)
                return command("./" + binary, str(n), str(int(fix)), env=env)
            finally:
                daemon.terminate()
                daemon.wait(timeout=4)
        script = """
set -eu
pipewire >/dev/null 2>&1 &
pw=$!
wireplumber >/dev/null 2>&1 &
wp=$!
trap 'kill "$wp" "$pw" 2>/dev/null || true' EXIT
sleep 1
pw-cli create-node adapter '{ factory.name=support.null-audio-sink node.name=trap_sink media.class=Audio/Sink object.linger=true audio.position=[ MONO ] }' >/dev/null
sleep 1
for frames in 64 128
do
    pw-metadata -n settings 0 clock.force-quantum "$frames" >/dev/null
    sleep 0.4
    ./device24 24 "$1"
done
"""
        data = command("dbus-run-session", "--", "sh", "-c", script, "probe", str(int(fix)), env=env)
        pairs = [list(map(int, line.split())) for line in data.splitlines()]
        if [p[0] for p in pairs] != [64, 128]:
            raise RuntimeError("unexpected PipeWire quanta " + data)
        return str(sum(p[1] for p in pairs))


def run(n, fix, binary):
    if n in (20,24):
        return device(n,fix,binary)
    if n == 22 and Path("/usr/share/vulkan/icd.d/lvp_icd.json").exists():
        os.environ["VK_DRIVER_FILES"] = "/usr/share/vulkan/icd.d/lvp_icd.json"
    if binary:
        return command("./" + binary, str(n), str(int(fix)))
    if n == 7:
        data = b"A\r\n\x1aB"
        Path("stream").write_bytes(data)
        raw = Path("stream").read_bytes()
        return str(len(raw if fix else raw.split(b"\x1a")[0].replace(b"\r\n", b"\n")))
    if n == 8:
        args = [b"hello world", b"", b"x\xff"]
        actual = subprocess.check_output([sys.executable, "-c", "import sys,os;sys.stdout.buffer.write(b'\\0'.join(map(os.fsencode,sys.argv[1:])))", *(args if fix else b" ".join(args).split())], timeout=5)
        return str(int(actual == b"\0".join(args)))
    if n == 10:
        return sharing(fix)
    if n == 11:
        Path("Data.TXT").write_text("saved")
        names = {p.name.casefold(): p for p in Path(".").iterdir()}
        path = names["data.txt"] if fix else Path("data.txt")
        reserved = Path("CON.txt")
        if not fix or reserved.stem.upper() not in {"CON", "PRN", "AUX", "NUL"}:
            reserved.touch()
        value = f"{int(path.exists() and path.read_text()=='saved')}{int(not reserved.exists())}"
        reserved.unlink(missing_ok=True)
        return value
    if n == 12:
        return durability(fix)
    if n == 13:
        r, w = os.pipe()
        try:
            os.set_inheritable(w, not fix)
            path = f"/proc/self/fd/{w}"
            code = "import os,sys;p=sys.argv[1];print(int(os.path.lexists(p) and os.readlink(p)==sys.argv[2]))"
            return command(sys.executable, "-c", code, path, os.readlink(path), close_fds=False)
        finally:
            os.close(r)
            os.close(w)
    if n == 14:
        code = """
import signal,os,sys
signal.signal(signal.SIGPIPE,signal.SIG_IGN if int(sys.argv[1]) else signal.SIG_DFL)
r,w=os.pipe()
os.close(r)
try:
    os.write(w,b"test")
except BrokenPipeError:
    print("EPIPE")
"""
        res = subprocess.run([sys.executable, "-c", code, str(int(fix))], capture_output=True, timeout=4)
        if res.returncode == -signal.SIGPIPE:
            return "SIGPIPE"
        res.check_returncode()
        return res.stdout.decode().strip()
    if n == 16:
        with select.epoll() as poller:
            a, b = socket.socketpair()
            with a, b:
                poller.register(b, select.EPOLLIN)
                a.sendall(b"abcd")
                received = b""
                while len(received) < 4:
                    if not poller.poll(1):
                        raise RuntimeError("missing readiness")
                    received += b.recv(2)
                    if not fix:
                        break
                return str(len(received))
    if n == 17:
        with socket.socket(socket.AF_INET6) as server:
            server.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, int(fix))
            server.bind(("::", 0))
            return str(server.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
    if n == 19:
        children = []
        try:
            for _ in range(4):
                pid = os.fork()
                if not pid:
                    os._exit(0)
                children.append(pid)
                os.waitid(os.P_PID, pid, os.WEXITED | os.WNOWAIT)
            if fix:
                for pid in children:
                    os.waitpid(pid, 0)
            return str(sum(Path(f"/proc/{pid}/stat").read_text().split()[2] == "Z" for pid in children if Path(f"/proc/{pid}/stat").exists()))
        finally:
            for pid in children:
                try:
                    os.waitpid(pid, 0)
                except ChildProcessError:
                    pass
    if n == 21:
        pending = queue.Queue()
        seen = []
        state = "updating"
        worker = threading.Thread(target=lambda: pending.put(lambda: seen.append(state)))
        worker.start()
        callback = pending.get(timeout=2)
        if not fix:
            callback()
        state = "committed"
        if fix:
            callback()
        worker.join()
        return seen[0]
    if n == 25:
        prior = locale.setlocale(locale.LC_NUMERIC)
        try:
            locale.setlocale(locale.LC_NUMERIC, "de_DE.UTF-8")
            return format(1.5, ".2f") if fix else locale.format_string("%.2f", 1.5)
        finally:
            locale.setlocale(locale.LC_NUMERIC, prior)
    if n == 26:
        ticks = 116444736010000000
        epoch = 116444736000000000 if fix else 0
        from datetime import datetime, timezone
        date = datetime.fromtimestamp((ticks - epoch) / 10000000, timezone.utc)
        return date.isoformat()
    if n == 27:
        if os.geteuid() == 0:
            raise RuntimeError("run as an unprivileged user")
        Path("install").mkdir(exist_ok=True)
        Path("install").chmod(0o555)
        dest = Path("userdata" if fix else "install") / "preferences"
        dest.parent.mkdir(exist_ok=True)
        try:
            dest.write_text("dark")
        except PermissionError:
            pass
        return str(int(Path("userdata/preferences").is_file() and Path("userdata/preferences").read_text() == "dark"))
    if n == 28:
        return symbols(fix)
    if n == 30:
        def acquire():
            return os.open("event", os.O_CREAT | os.O_WRONLY, 0o600) if fix else 19
        handle = acquire()
        if fix:
            os.close(handle)
        observed = command(sys.executable, "-c", "import os;print(int(os.path.isfile('event')))")
        return str(int(handle >= 0)) + observed
    raise ValueError(n)
