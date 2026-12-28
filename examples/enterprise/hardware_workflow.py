import os
from pathlib import Path
import socket
import sys

host, port = os.environ["LA_HW_ENDPOINT"].split(":")


def transfer(frame):
    with socket.create_connection((host, int(port)), 3) as peer:
        peer.sendall(frame)
        return peer.makefile("rb").read()


assert transfer(b"\x01\x06HID001") == b"OK"
assert transfer(b"\x02\x06USB001") == b""
if "--bad-disconnect" not in sys.argv:
    assert transfer(b"\x02\x06RESUME") == b"EACCES"
    if "--bad-denial" not in sys.argv:
        assert transfer(b"\x02\x06DENIED") == b"RETRY"
        assert transfer(b"\x02\x06USB001") == b"OK"
if "--bad-print" not in sys.argv:
    Path("job.ps").write_bytes(b"%!PS-Adobe-3.0\n0 0 moveto 32 32 lineto stroke\nshowpage\n%%EOF\n")
Path("scan.pgm").write_bytes(b"P5\n16 16\n255\n" + bytes(range(256)))
Path(sys.argv[-1]).write_bytes(b"duplex=off\n")
