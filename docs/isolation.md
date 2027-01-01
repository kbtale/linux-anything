# Disposable desktops

Use `linux-anything proof isolate --timeout 60 -- python3 /opt/tests/workflow.py` to run a trusted Linux GUI workflow. The executable is located before entering a fresh working directory. Pass absolute paths to inputs. Export evidence explicitly to a path outside this directory if it must survive the run.

The command creates an authenticated Xvfb display with a separate clipboard, session bus, home and XDG directories. It clears inherited display and session settings. A workflow can launch its own window manager. Output streams are summarized by byte count and SHA-256. A timeout or child failure returns 1. Unsupported systems and missing Xvfb, xauth or D-Bus tooling return 3 without starting the workflow.

This isolates desktop state only. The program retains the caller's filesystem permissions and network access. Processes that deliberately detach from the process group require a container or VM. Run `dbus-run-session -- xvfb-run -a python3 tests/isolated_desktop.py target/debug/linux-anything` with GTK and PyGObject to test clipboard separation, cleanup and timeout handling.
