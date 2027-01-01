import hashlib
import os
from pathlib import Path
import shutil
import signal
import subprocess as sp
import sys
import tempfile
import time


def private_environment(root):
    env = {k: os.environ[k] for k in ("PATH", "LANG", "LC_ALL", "TZ") if k in os.environ}
    for key in ("HOME", "TMPDIR", "XDG_CONFIG_HOME", "XDG_STATE_HOME", "XDG_CACHE_HOME",
                "XDG_DATA_HOME", "XDG_RUNTIME_DIR"):
        folder = root / key
        folder.mkdir(mode=0o700)
        env[key] = str(folder)
    env.update(GDK_BACKEND="x11", QT_QPA_PLATFORM="xcb", XDG_SESSION_TYPE="x11")
    return env


def stop_group(pid):
    for sig in (signal.SIGTERM, signal.SIGKILL):
        try:
            os.killpg(pid, sig)
        except ProcessLookupError:
            return
        if sig == signal.SIGTERM:
            time.sleep(.15)


def stream_info(stream):
    stream.seek(0)
    sha = hashlib.sha256()
    size = 0
    for chunk in iter(lambda: stream.read(65536), b""):
        size += len(chunk)
        sha.update(chunk)
    return dict(bytes=size, sha256=sha.hexdigest())


def execute(options, cli):
    timeout = options["timeout"]
    command = options["command"]
    if not command or not 1 <= timeout <= 3600:
        raise ValueError("Provide a command and a timeout between one second and one hour")
    if not sys.platform.startswith("linux"):
        return 3, dict(status="private_display_unavailable")
    required = ["xvfb-run", "Xvfb", "xauth", "dbus-run-session"]
    missing = [name for name in required if not shutil.which(name)]
    if missing:
        return 3, dict(status="missing_tools", missing=missing)
    program = shutil.which(command[0])
    if not program:
        raise ValueError("Command unavailable")
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        env = private_environment(root)
        cwd = root / "work"
        cwd.mkdir()
        args = ["xvfb-run", "-a", "-s", "-screen 0 1440x900x24 -nolisten tcp",
                "dbus-run-session", "--", "/bin/sh", "-c",
                'exec "$@" >../stdout 2>../stderr', "workflow", os.path.abspath(program), *command[1:]]
        with (root / "stdout").open("w+b") as out, (root / "stderr").open("w+b") as err:
            with sp.Popen(args, start_new_session=True, env=env, cwd=cwd, stdin=sp.DEVNULL,
                          stdout=sp.DEVNULL, stderr=sp.DEVNULL) as process:
                try:
                    code = process.wait(timeout=timeout)
                except sp.TimeoutExpired:
                    code = None
                finally:
                    stop_group(process.pid)
                    process.wait(timeout=5)
            status = "timeout" if code is None else "completed" if code == 0 else "failed"
            return (0 if code == 0 else 1), dict(status=status, exit_code=code,
                                                 stdout=stream_info(out), stderr=stream_info(err))
