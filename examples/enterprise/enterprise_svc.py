import http.client
import os
from pathlib import Path
import socket
import sys
from urllib.parse import urlsplit

env = os.environ
state = Path(sys.argv[-1])
restart = env["LA_ENTERPRISE_PHASE"] == "restart"
decimal = "1234,50" if "--bad-locale" in sys.argv and env["LC_ALL"].startswith("de") else format(1234.5, ".2f")
Path("decimal.txt").write_bytes(decimal.encode())
if restart:
    if "--bad-restart" not in sys.argv:
        Path("restored.bin").write_bytes(state.read_bytes())
    sys.exit(0)

url = env["LA_ENTERPRISE_AUTH_URL"]
auth = urlsplit(url)
proxy = urlsplit(env["LA_ENTERPRISE_PROXY_URL"])
direct = "--bad-proxy" in sys.argv


def fetch(token):
    target = auth if direct else proxy
    conn = http.client.HTTPConnection(target.hostname, target.port, timeout=3)
    conn.request("GET", auth.path if direct else url, headers={"Authorization": "Bearer " + token})
    reply = conn.getresponse()
    body = reply.read()
    conn.close()
    return reply.status, body


if "--bad-denial" not in sys.argv:
    assert fetch("invalid")[0] == 403
status, identity = fetch(env["LA_ENTERPRISE_TOKEN"])
assert status == 200
state.write_bytes(identity)
with socket.create_connection((auth.hostname, auth.port), 3) as one, socket.create_connection((auth.hostname, auth.port), 3) as two:
    one.sendall(b"ASYNC1")
    two.sendall(b"ASYNC2")
    assert one.recv(5) == b"DONE1" and two.recv(5) == b"DONE2"
addr = env["LA_ENTERPRISE_IPC_ADDR"]
if os.name == "nt":
    host, port = addr.split(":")
    peer = socket.create_connection((host, int(port)), 3)
else:
    peer = socket.socket(socket.AF_UNIX)
    peer.connect(addr)
with peer:
    data = peer.makefile("rb").read(32)
    peer.sendall(data[::-1])
