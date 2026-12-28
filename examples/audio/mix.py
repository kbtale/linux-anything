from pathlib import Path
import struct
import sys
import wave


def render(source, target, mode):
    with wave.open(source, "rb") as src:
        rate = src.getframerate()
        frames = list(struct.iter_unpack("<hh", src.readframes(src.getnframes())))
    data = [(left // 2, right // 2) for left, right in frames]
    if mode == "swap":
        data = [(right, left) for left, right in data]
    if mode == "gap":
        data[480:528] = [(0, 0)] * 48
    if mode == "drop":
        del data[480]
    if mode == "rate":
        rate = 44100
    if mode == "impulse":
        left, right = data[123]
        data[123] = (left + 1, right)
    with wave.open(target, "wb") as out:
        out.setparams((2, 2, rate, 0, "NONE", "not compressed"))
        out.writeframes(b"".join(struct.pack("<hh", *frame) for frame in data))


def route(source, target, mode):
    data = Path(source).read_bytes()
    track = data[22:]
    release = bytes([120, 0x81, 60, 0])
    control = bytes([0, 0xb1, 1, 17])
    note = bytes([0, 0x91, 60, 64])
    if mode == "lost":
        track = track.replace(release, b"")
    if mode == "duplicate":
        track = track.replace(control, control * 2)
    if mode == "order":
        track = track.replace(control + note, note + control)
    if mode in ("late", "jitter"):
        track = track.replace(release, bytes([125 if mode == "late" else 121]) + release[1:])
    if mode == "shift":
        track = track.replace(note, bytes([1]) + note[1:])
        track = track.replace(bytes([120, 0xb1]), bytes([119, 0xb1]))
        track = track.replace(release, bytes([119]) + release[1:])
    if mode == "linux":
        track = track.replace(release, bytes([120, 0x91, 60, 0]))
    if mode == "corrupt":
        track = track[:-1]
    Path(target).write_bytes(data[:18] + struct.pack(">I", len(track)) + track)


mode, source, target, events, result = sys.argv[1:]
if mode != "absent":
    render(source, target, mode)
route(events, result, mode)
