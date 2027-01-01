import base64
from hashlib import sha256
import re
from tempfile import TemporaryDirectory
import unicodedata
from urllib.parse import quote_from_bytes
from xml.etree import ElementTree as et
import zlib


def variants(data):
    text = data.decode("utf8")
    if "<!DOCTYPE" in text or "<!ENTITY" in text:
        raise ValueError("Use XML without DTDs")
    root = et.fromstring(text)
    sources = {"original": data}
    if root.tag.startswith("{"):
        namespace = root.tag[1:].split("}")[0]
        et.register_namespace("alternate", namespace)
        sources["prefix"] = et.tostring(root, encoding="utf-8")
    for form in ("NFC", "NFD"):
        encoded = unicodedata.normalize(form, text).encode()
        if encoded not in sources.values():
            et.fromstring(encoded)
            sources[form.lower()] = encoded
    for variant, raw in sources.items():
        for method, level, strategy in [("stored", 0, 0), ("default", 6, 0),
                                         ("fixed", 6, zlib.Z_FIXED), ("huffman", 6, zlib.Z_HUFFMAN_ONLY)]:
            writer = zlib.compressobj(level, zlib.DEFLATED, -15, 8, strategy)
            block = writer.compress(raw) + writer.flush()
            if zlib.decompress(block, -15) != raw:
                raise ValueError("Deflate round trip failed")
            yield variant + "-" + method, escape(block), raw
    yield "truncated", escape(block[:-2]), None
    yield "invalid-base64", b"%21", None


def escape(block):
    return quote_from_bytes(base64.b64encode(block), safe="").encode()


def execute(options, cli):
    out = Path(options["out"])
    tool = options["tool"]
    if out.exists() or out.is_symlink() or not re.fullmatch(r"[a-zA-Z][a-zA-Z0-9_.-]{0,63}", tool):
        raise ValueError("Use a new output path and a valid tool name")
    with Path(options["input"]).open("rb") as source:
        data = source.read(131073)
    if len(data) > 131072:
        raise ValueError("Expected at most 128 KiB of UTF-8 XML")
    manifest = []
    with TemporaryDirectory(dir=out.parent) as tmp:
        folder = Path(tmp) / "scenarios"
        folder.mkdir()
        for name, payload, raw in variants(data):
            case = "corpus." + name
            encoded = base64.b64encode(payload).decode()
            args = json.dumps([tool, "sample.txt", *options["args"]], ensure_ascii=False)
            scenario = (f'id = "{case}"\ncapability = "io"\nrequired = true\n'
                        'observers = ["process", "filesystem"]\n'
                        f'binary_files = {{ "sample.txt" = "{encoded}" }}\n\n[[steps]]\nrun = {args}\n')
            (folder / (name + ".toml")).write_bytes(scenario.encode())
            manifest.append(dict(case=case, input_sha256=sha256(payload).hexdigest(),
                                 scenario_sha256=sha256(scenario.encode()).hexdigest(),
                                 decoded_sha256=None if raw is None else sha256(raw).hexdigest()))
        report = dict(source_sha256=sha256(data).hexdigest(), cases=manifest)
        content = json.dumps(report, sort_keys=True, indent=2).encode()
        (folder / "manifest.json").write_bytes(content)
        folder.rename(out)
    return 0, dict(status="generated", count=len(manifest), manifest_sha256=sha256(content).hexdigest())
