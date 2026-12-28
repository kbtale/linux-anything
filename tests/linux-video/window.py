import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import uuid


def display(title):
    import tkinter as tk

    root = tk.Tk()
    root.title(title)
    root.geometry("320x192")
    surface = tk.Canvas(root, width=320, height=192, highlightthickness=0, bg="#102240")
    surface.pack()

    def update(frame):
        surface.delete("all")
        surface.create_rectangle(frame % 288, 30, frame % 288 + 32, 155, fill="#ffff70")
        surface.create_text(160, 95, text=str(frame), fill="white")
        root.after(32, update, frame + 7)

    update(0)
    root.after(120000, root.destroy)
    root.after(300, lambda: print("ready", flush=True))
    root.mainloop()


def exercise(app, device, driver):
    base = Path(__file__).resolve().parent
    example = base.parent.parent / "examples" / "video" if os.name == "nt" else Path("/work/examples/video")
    with tempfile.TemporaryDirectory() as directory:
        project = Path(directory)
        (project / "scenarios").mkdir()
        for name in ["cut.py", "linux-anything.toml", "scenarios/clip.toml"]:
            shutil.copyfile(example / name, project / name)
        path = project / "scenarios" / "clip.toml"
        with path.open("a") as out:
            out.write("\ncapture = {route='test', min_changes=2, max_gap_us=300000}\n")
        profile = project / "linux-anything.toml"
        config = profile.read_text()

        def probe(source, status):
            settings = f"video_devices.test = {{driver='{driver}',source='{source}'}}"
            profile.write_text(config.replace("[profiles.original]", "[profiles.original]\n" + settings))
            result = subprocess.run([app, "probe", "video", "--json"], cwd=project, capture_output=True, timeout=100, env=dict(os.environ, LA_VIDEO_LIVE="1"))
            assert result.returncode == status, result.stderr
            return json.loads(result.stdout)

        rows = probe(device, 0)["video"]
        assert len(rows) == 2
        for row in rows:
            live = row["live"]
            assert live["device"]["source"] == device
            assert len(live["pts_us"]) == 10 and live["changes"] >= 2
            print(driver, live["changes"], "changes", live["pts_us"])
        missing = uuid.uuid4().hex if os.name == "nt" else ":64001"
        assert "ffmpeg" in probe(missing, 2)["reason"]
        assert not (project / ".linux-anything").exists()


if __name__ == "__main__":
    if sys.argv[1] == "display":
        display(sys.argv[2])
    elif os.name == "nt":
        title = "LA-" + uuid.uuid4().hex
        window = subprocess.Popen([sys.executable, __file__, "display", title], stdout=subprocess.PIPE, text=True)
        try:
            assert window.stdout.readline().strip() == "ready"
            exercise(str(Path(sys.argv[1]).resolve()), title, "gdigrab")
        finally:
            window.terminate()
            window.wait(timeout=5)
    else:
        exercise("/bin/la", os.environ["DISPLAY"], "x11grab")
