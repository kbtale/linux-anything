import hashlib
import os
from pathlib import Path
import re
import subprocess as sp
import tempfile


TOKEN = re.compile(r"\\([a-z]+)(-?\d+)? ?|\\'([a-fA-F0-9]{2})|\\([{}\\])|([{}])|([^{}\\\r\n]+)|([\r\n]+)")
STYLE = set("rtf ansi deftab fs cb cf highlight red green blue b i ul ulnone plain pard "
            "strike fnil fmodern fswiss froman fcharset lang viewkind".split())


def inspect(data):
    if len(data) > 8388608 or not data.startswith(b"{\\rtf") or b"\0" in data:
        raise ValueError("Expected a bounded text RTF document")
    raw = data.decode("cp1252").strip()
    stack, fonts, used, out = [], set(), set(), []
    destination, skip, fallback, pos = "body", 1, 0, 0
    for token in TOKEN.finditer(raw):
        if token.start() != pos:
            raise ValueError("Unknown escape")
        pos = token.end()
        name, param, hexbyte, escaped, brace, text, newline = token.groups()
        if newline:
            continue
        if brace:
            if fallback:
                raise ValueError("Missing Unicode fallback")
            if brace == "{":
                if len(stack) > 127 or not stack and pos != 1:
                    raise ValueError("Invalid group nesting")
                stack.append((destination, skip))
            elif stack:
                destination, skip = stack.pop()
            else:
                raise ValueError("Unmatched closing brace")
            continue
        if not stack:
            raise ValueError("Unexpected content outside RTF")
        if name:
            if fallback:
                raise ValueError("Unsupported Unicode fallback")
            number = int(param) if param else None
            if name in ("fonttbl", "colortbl"):
                destination = name
            elif name in ("f", "deff"):
                if number is None or number < 0:
                    raise ValueError("Invalid font identifier")
                if destination == "fonttbl" and name == "f":
                    if number in fonts:
                        raise ValueError("Duplicate font identifier")
                    fonts.add(number)
                else:
                    used.add(number)
            elif name == "uc" and number in range(17):
                skip = number
            elif name == "u" and number is not None and -32768 <= number <= 32767:
                if destination == "body":
                    out.append(chr(number & 65535))
                fallback = skip
            elif name in ("tab", "line", "par") and destination == "body":
                out.append("\t" if name == "tab" else "\n")
            elif name == "ansicpg" and number == 1252:
                continue
            elif name not in STYLE:
                raise ValueError("Unsupported control word")
        else:
            chars = text or escaped or bytes.fromhex(hexbyte).decode("cp1252")
            if destination == "body":
                out.append(chars[fallback:])
            fallback = max(0, fallback-len(chars))
    if stack or pos != len(raw) or fallback:
        raise ValueError("Incomplete RTF")
    decoded = "".join(out).encode("utf-16-le", "surrogatepass").decode("utf-16-le")
    return decoded, sorted(fonts), sorted(used - fonts)


RICHEDIT = r"""
$ErrorActionPreference='Stop'
Add-Type -AssemblyName System.Windows.Forms
$box = New-Object System.Windows.Forms.RichTextBox
try {
    $box.DetectUrls=$false
    $box.LoadFile($env:RTF_INPUT, [System.Windows.Forms.RichTextBoxStreamType]::RichText)
    [Console]::Write([Convert]::ToBase64String([Text.Encoding]::UTF8.GetBytes($box.Text)))
} finally {
    $box.Dispose()
}
"""


def read_text(data, reader):
    with tempfile.TemporaryDirectory() as folder:
        path = Path(folder) / "input.rtf"
        path.write_bytes(data)
        if reader:
            program = Path(reader).resolve(strict=True)
            result = sp.run([program, path], capture_output=True, timeout=20, check=True, cwd=folder)
            return hashlib.sha256(program.read_bytes()).hexdigest(), result.stdout.decode("utf-8")
        if os.name == "nt":
            import base64
            program = "powershell.exe"
            result = sp.run([program, "-NoProfile", "-NonInteractive", "-STA", "-Command", RICHEDIT],
                            env=dict(os.environ, RTF_INPUT=str(path)), capture_output=True, check=True,
                            timeout=20, cwd=folder)
            return "RichEdit", base64.b64decode(result.stdout, validate=True).decode("utf-8")
        return None, None


def execute(options, cli):
    data = Path(options["input"]).read_bytes()
    expected = Path(options["expected"]).read_bytes()
    report = dict(document_sha256=hashlib.sha256(data).hexdigest(), expected_sha256=hashlib.sha256(expected).hexdigest())
    try:
        text, fonts, missing = inspect(data)
    except ValueError as exc:
        return 3, dict(report, status="unreadable", reason=str(exc))
    answer = expected.decode("utf-8").replace("\r\n", "\n")
    reader, observed = read_text(data, options.get("reader"))
    actual = observed.replace("\r\n", "\n") if reader else None
    match = actual == answer if reader else None
    if reader:
        report.update(reader_text_sha256=hashlib.sha256(actual.encode()).hexdigest(),
                      expected_length=len(answer), reader_length=len(actual))
        if not match:
            report["reader_first_difference"] = next((i for i, pair in enumerate(zip(actual, answer))
                                                       if pair[0] != pair[1]), min(len(actual), len(answer)))
    report.update(fonts=fonts, missing_fonts=missing, paragraphs=text.count("\n"),
                  text_matches=text == answer, reader=reader, reader_matches=match,
                  text_sha256=hashlib.sha256(text.encode()).hexdigest())
    if missing or text != answer or match is False:
        return 1, dict(report, status="divergent")
    if not reader:
        return 3, dict(report, status="reader_required")
    return 0, dict(report, status="verified")
