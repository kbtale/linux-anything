import base64
import hashlib
import io
import json
from pathlib import Path
import re
import subprocess as sp
import urllib.parse
import zipfile
import zlib


def sha(data):
    return hashlib.sha256(data).hexdigest()


def staged(root):
    def git(*args):
        return sp.run(["git", "-C", root, *args], capture_output=True, check=True, timeout=60).stdout

    if git("rev-parse", "--show-prefix").strip():
        raise ValueError("Run at the repository root")
    records = git("ls-files", "--stage", "-z").split(b"\0")
    with sp.Popen(["git", "-C", root, "cat-file", "--batch-command"], stdin=sp.PIPE,
                  stdout=sp.PIPE, stderr=sp.DEVNULL) as batch:
        def request(action, oid):
            batch.stdin.write(action + b" " + oid + b"\n")
            batch.stdin.flush()
            entry, kind, size = batch.stdout.readline().split()
            if entry != oid or kind != b"blob":
                raise ValueError("Unknown object")
            return int(size)

        try:
            for entry in filter(None, records):
                meta, path = entry.split(b"\t", 1)
                mode, oid, stage = meta.split()
                if stage != b"0" or mode not in (b"100644", b"100755"):
                    yield path, None, "unsupported_entry"
                elif request(b"info", oid) > 16777216:
                    yield path, None, "oversize"
                else:
                    size = request(b"contents", oid)
                    data = batch.stdout.read(size)
                    if len(data) != size or batch.stdout.read(1) != b"\n":
                        raise ValueError("Incomplete blob")
                    yield path, data, None
        finally:
            batch.stdin.close()
        if batch.wait(timeout=10) != 0:
            raise ValueError("Incomplete index")


PATTERNS = {
    "machine_path": re.compile(r"(?i)(?:\b[a-z]:[\\/]|/(?:home|users|private|mnt|root)/|\\\\[^\\\s]+\\)"),
    "credential": re.compile(r"(?i)(?:-----BEGIN [\w ]*PRIVATE KEY-----|(?:gh[pousr]_|github_pat_)[\w-]{20,}|"
                             r"\b(?:password|secret|token|api[_-]?key)[\"']?\s*[:=]\s*[\"']?[^\s\"']{6,})"),
    "email": re.compile(r"(?<![\w.+-])[\w.+-]+@[\w-]+(?:\.[\w-]+)+"),
}
URL = re.compile(r"(?i)\b(?:https?|ftp|ssh)://[^\s<>'\"]+")
ENCODED = re.compile(r"(?<![\w+/])(?:[A-Za-z0-9+/]{4}){4,}(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?(?![\w+/])")


class Audit:
    def __init__(self, allowed, reviewed):
        self.allowed = allowed
        self.reviewed = reviewed
        self.rows = []
        self.budget = 67108864
        self.entries = 0

    def flag(self, category, depth, line=None, digest=None):
        if len(self.rows) < 100:
            self.rows.append(dict(category=category, depth=depth, line=line, digest=digest))

    def inspect_text(self, text, depth):
        for n, line in enumerate(text.splitlines(), 1):
            for name, pattern in PATTERNS.items():
                if (name != "email" or "@" in line) and pattern.search(line):
                    self.flag(name, depth, n)
            for match in URL.finditer(line):
                try:
                    url = urllib.parse.urlsplit(match.group())
                    if url.scheme != "https" or url.hostname not in self.allowed or url.username is not None or url.query or url.fragment or url.port:
                        self.flag("link", depth, n)
                except ValueError:
                    self.flag("link", depth, n)
            if "%" in line:
                decoded = urllib.parse.unquote(line)
                if decoded != line:
                    self.inspect(decoded.encode(), depth+1)
            for match in ENCODED.finditer(line):
                value = match.group()
                if re.fullmatch("[0-9a-fA-F]+", value):
                    continue
                try:
                    content = base64.b64decode(value, validate=True)
                except ValueError:
                    continue
                if any(c in value for c in "+/=") or len(value) >= 40 or content.isascii():
                    self.inspect(content, depth+1)

    def inspect(self, data, depth=0):
        self.entries += 1
        self.budget -= len(data)
        if depth > 6 or self.budget < 0 or self.entries > 4096:
            raise OverflowError
        if data.startswith((b"PK\x03\x04", b"PK\x05\x06")):
            with zipfile.ZipFile(io.BytesIO(data)) as archive:
                for item in archive.infolist():
                    self.inspect_text(item.filename, depth+1)
                    if ".." in item.filename.split("/") or item.filename.startswith("/") or "\\" in item.filename or (item.external_attr >> 28) == 10:
                        self.flag("unsafe_archive_entry", depth)
                    if item.file_size > self.budget:
                        raise OverflowError
                    self.inspect(archive.read(item), depth+1)
            return
        if data.startswith((b"\x89PNG", b"\xff\xd8\xff", b"GIF8", b"BM", b"RIFF")):
            if sha(data) not in self.reviewed:
                self.flag("visual_review", depth, digest=sha(data))
            return
        for bits in (31, 15, -15):
            try:
                stream = zlib.decompressobj(bits)
                content = stream.decompress(data, self.budget+1)
            except zlib.error:
                continue
            if len(content) > self.budget:
                raise OverflowError
            if stream.eof and not stream.unused_data:
                self.inspect(content, depth+1)
                return
        try:
            text = data.decode("utf-16" if data.startswith((b"\xff\xfe", b"\xfe\xff")) else "utf-8-sig")
            if "\0" in text:
                raise UnicodeError
        except UnicodeError:
            if sha(data) not in self.reviewed:
                self.flag("opaque_review", depth, digest=sha(data))
            return
        self.inspect_text(text, depth)
        if text.lstrip().startswith(("{", "[")) and "\\" in text:
            try:
                obj = json.loads(text)
            except ValueError:
                return
            def walk(node):
                if isinstance(node, dict):
                    for key, value in node.items():
                        walk(key)
                        walk(value)
                elif isinstance(node, list):
                    for part in node:
                        walk(part)
                elif isinstance(node, str) and ("\\" in node or "/" in node or "@" in node or ":" in node):
                    self.inspect(node.encode(), depth+1)
            walk(obj)


def execute(options, cli):
    allowed = {host.lower() for host in options["allow_host"]}
    reviewed = set(options["reviewed"])
    if not all(re.fullmatch("[0-9a-f]{64}", h) for h in reviewed):
        raise ValueError("Use lowercase SHA-256 digests for reviewed media")
    findings, count = [], 0
    try:
        for count, (path, data, problem) in enumerate(staged(Path(options["path"])), 1):
            audit = Audit(allowed, reviewed)
            try:
                audit.inspect_text(path.decode("utf-8"), 0)
                if problem:
                    audit.flag(problem, 0)
                else:
                    audit.inspect(data)
            except Exception:
                audit.flag("incomplete_scan", 0)
            if audit.rows:
                findings.append(dict(index=count, path_sha256=sha(path), sha256=sha(data) if data is not None else None,
                                     issues=audit.rows))
    except Exception:
        return 3, dict(status="index_unavailable")
    if count == 0:
        return 3, dict(status="empty_index")
    return (1 if findings else 0), dict(status="review" if findings else "clear", files=count, findings=findings)
