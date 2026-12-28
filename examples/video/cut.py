from pathlib import Path
import subprocess
import sys


def run(*args):
    subprocess.run(["ffmpeg", "-nostdin", "-v", "error", "-xerror", *args], check=True)


mode, source, preview, output, target = sys.argv[1:]
position = (int(target) + int(mode == "seek")) / 25
seek = ["-ss", f"{position:.3f}"]
inputs = ["-i", source]
read = inputs + seek if mode == "linux" else seek + inputs
run(*read, "-map", "0:v", "-frames:v", "1", "-pix_fmt", "rgb24", "-f", "rawvideo", preview)
if mode == "missing":
    sys.exit(0)
video = {
    "drop": "select=not(eq(n\\,16)),hflip",
    "duplicate": "select=not(eq(n\\,16)),fps=25,hflip",
    "render": "null",
    "damage": "hflip,drawbox=x=12:y=21:w=12:h=10:color=black:t=fill",
    "pts": "hflip,settb=1/1000,setpts=PTS+10*gte(N\\,16)",
    "wrongsize": "hflip,crop=76:48",
}.get(mode, "hflip")
audio = ["-map", "0:a"]
if mode in ("drift", "offset", "jitter"):
    run("-i", source, "-map", "0:a", "-f", "s16le", "source.pcm")
    pcm = Path("source.pcm").read_bytes()
    result = bytearray(len(pcm))
    shifts = {"drift": (0, 960, 1920), "offset": (960, 960, 960), "jitter": (0, 24, 48)}
    for marker, shift in zip((3840, 48000, 90240), shifts[mode]):
        start = marker * 4
        dest = start + shift * 4
        result[dest:dest + 24] = pcm[start:start + 24]
    Path("delayed.pcm").write_bytes(result)
    inputs += ["-f", "s16le", "-ar", "48000", "-ac", "2", "-i", "delayed.pcm"]
    audio = ["-map", "1:a"]
if mode == "noaudio":
    audio = ["-an"]
else:
    volume = {"mute": "0", "attenuate": "0.5"}.get(mode, "1")
    audio += ["-af", f"volume={volume},asetnsamples=n=1920:p=0", "-c:a", "pcm_s16le"]
encoder = ["-c:v", "ffv1", "-level", "3", "-pix_fmt", "bgr0", "-g", "10" if mode == "linux" else "5"]
if mode == "recode":
    encoder = ["-c:v", "libx264rgb", "-crf", "0", "-pix_fmt", "rgb24"]
run(*inputs, "-map", "0:v", *audio, "-vf", video, "-enc_time_base:v", "1:1000", "-fps_mode", "passthrough",
    *encoder, "-color_range", "pc", "-colorspace", "rgb", "-threads", "1", output)
if mode == "corrupt":
    path = Path(output)
    path.write_bytes(path.read_bytes()[:128])
