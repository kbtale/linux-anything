import json
import subprocess
import sys
import time
import wave
from pathlib import Path


_, flag, source, target, effect, gain = sys.argv
device = "la_" + Path(source).stem
nodes = json.loads(subprocess.check_output(["pw-dump"]))
serial, = [n["info"]["props"]["object.serial"] for n in nodes if n["type"] == "PipeWire:Interface:Node" and n["info"]["props"].get("node.name") == device]
settings = ["--raw", "--target", str(serial), "--rate", "48000", "--channels", "2", "--format", "s16", "--latency", "1024", "-"]
with wave.open(source, "rb") as stream:
    frames = stream.readframes(stream.getnframes())
silence = bytes(48000)
path = Path("monitor.raw")
with path.open("wb") as raw:
    rec = subprocess.Popen(["pw-record", "-P", "{ stream.capture.sink=true }", *settings], stdout=raw)
    try:
        start = time.monotonic()
        while path.stat().st_size < 16384:
            if rec.poll() is not None or time.monotonic() - start > 2:
                raise RuntimeError("monitor failed to start")
            time.sleep(0.01)
        Path("play.raw").write_bytes(silence + frames + silence)
        with Path("play.raw").open("rb") as samples:
            play = subprocess.Popen(["pw-play", *settings], stdin=samples)
            connected = False
            try:
                for _ in range(25):
                    links = subprocess.check_output(["pw-link", "-l"], text=True)
                    if all(f"{device}:{port}_{channel}" in links for port in ["playback", "monitor"] for channel in ["FL", "FR"]):
                        connected = True
                        break
                    time.sleep(0.01)
                if play.wait(timeout=3) or not connected:
                    raise RuntimeError(f"Playback or monitor failed on {device}")
            finally:
                if play.poll() is None:
                    play.terminate()
                    play.wait(timeout=2)
        time.sleep(0.15)
    finally:
        rec.terminate()
        rec.wait(timeout=2)
pcm = path.read_bytes()
start = pcm.index(frames[:16])
with wave.open("captured.wav", "wb") as capture:
    capture.setparams((2, 2, 48000, 0, "NONE", "not compressed"))
    capture.writeframes(pcm[start:start + len(frames)])
subprocess.run(["sox", flag, "captured.wav", target, effect, gain], check=True)
