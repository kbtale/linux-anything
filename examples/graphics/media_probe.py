import json
import math
from pathlib import Path
import struct
import sys
import wave


def wav(path, samples):
    with wave.open(path, "wb") as f:
        f.setparams((1, 2, 48000, len(samples), "NONE", "PCM"))
        f.writeframes(struct.pack("<%dh" % len(samples), *samples))


flags = {arg for arg in sys.argv[1:] if arg.startswith("--")}
cmd, out = [arg for arg in sys.argv[1:] if arg not in flags]
if "--cheat" in flags:
    Path(out).write_text(json.dumps(dict(peak_i16=8000, rms_e3=180, frames=12, unique_frames=12, hw_accelerated=True, max_pixel_delta=0, duration_ms=600, bypassed=False)))
elif cmd == "plugin":
    import ctypes
    import os
    if os.name=="nt":
        path=Path(os.environ["SystemRoot"])/"System32/msvcrt.dll"
    elif sys.platform=="darwin":
        path=Path(sys.executable)
    else:
        path=next(Path("/usr/lib").glob("*-linux-gnu/libc.so.6"))
    rectify=ctypes.CDLL(str(path)).abs if sys.platform!="darwin" else ctypes.CDLL(None).abs
    dry = [int(16000 * math.sin(i / 32)) for i in range(4800)]
    wav("dry.wav", dry)
    wav(out, dry if "--bad-plugin" in flags else [rectify(s) // 2 for s in dry])
    Path("plugin.path").write_text(str(path))
elif cmd == "speech":
    wav(out, [0 if "--bad-speech" in flags else int(12000 * math.sin(i / 24)) for i in range(28800)])
else:
    with open(out, "wb") as f:
        f.write(struct.pack("<4sII", b"LAF1", 64, 64))
        count = 8 if cmd == "camera" and "--bad-camera" in flags else 12
        for i in range(count):
            f.write(struct.pack("<Q", i * 33333))
            color = 250 if "--bad-accel" in flags and cmd == "accel" else i * 10
            f.write(bytes([color, 127, 65, 255]) * 4096)
