import json
from pathlib import Path
import struct
import sys


def build_pe_dll(dll_name: bytes, imports: list[tuple[bytes, list[bytes]]], exports: list[bytes]) -> bytes:
    dos = bytearray(0x80)
    dos[0:2] = b"MZ"
    struct.pack_into("<I", dos, 0x3C, 0x80)

    rdata_rva = 0x1000
    rdata = bytearray()

    def put_bytes(b: bytes) -> int:
        rva = rdata_rva + len(rdata)
        rdata.extend(b)
        return rva

    def align(n: int = 8) -> None:
        while len(rdata) % n != 0:
            rdata.append(0)

    imp_dir_rva = 0
    imp_dir_size = 0
    if imports:
        desc_offset = len(rdata)
        imp_dir_rva = rdata_rva + desc_offset
        rdata.extend(b"\x00" * ((len(imports) + 1) * 20))
        imp_dir_size = (len(imports) + 1) * 20
        for i, (mod_name, funcs) in enumerate(imports):
            align(8)
            ilt_rva = rdata_rva + len(rdata)
            rdata.extend(b"\x00" * ((len(funcs) + 1) * 8))
            name_rva = put_bytes(mod_name + b"\x00")
            for j, fn in enumerate(funcs):
                align(2)
                hn_rva = put_bytes(b"\x00\x00" + fn + b"\x00")
                struct.pack_into("<Q", rdata, (ilt_rva - rdata_rva) + j * 8, hn_rva)
            struct.pack_into("<IIIII", rdata, desc_offset + i * 20, ilt_rva, 0, 0, name_rva, ilt_rva)

    exp_dir_rva = 0
    exp_dir_size = 0
    if exports:
        align(4)
        exp_offset = len(rdata)
        exp_dir_rva = rdata_rva + exp_offset
        rdata.extend(b"\x00" * 40)
        dll_rva = put_bytes(dll_name + b"\x00")
        align(4)
        funcs_rva = rdata_rva + len(rdata)
        for _ in exports:
            rdata.extend(struct.pack("<I", 0x2000))
        names_rva = rdata_rva + len(rdata)
        rdata.extend(b"\x00" * (len(exports) * 4))
        ords_rva = rdata_rva + len(rdata)
        for j in range(len(exports)):
            rdata.extend(struct.pack("<H", j))
        for j, fn in enumerate(exports):
            fn_rva = put_bytes(fn + b"\x00")
            struct.pack_into("<I", rdata, (names_rva - rdata_rva) + j * 4, fn_rva)
        exp_dir_size = (rdata_rva + len(rdata)) - exp_dir_rva
        struct.pack_into(
            "<IIIIIIIIIII",
            rdata,
            exp_offset,
            0,
            0,
            0,
            dll_rva,
            1,
            len(exports),
            len(exports),
            funcs_rva,
            names_rva,
            ords_rva,
            0,
        )

    text = bytearray(b"\xc3" + b"\x90" * 63)
    while len(rdata) < 0x200:
        rdata.append(0)
    rdata_raw = (len(rdata) + 0x1FF) & ~0x1FF
    rdata.extend(b"\x00" * (rdata_raw - len(rdata)))
    text_raw = 0x200
    text.extend(b"\x00" * (text_raw - len(text)))

    pe_sig = b"PE\x00\x00"
    coff = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, 0x2022)
    opt = bytearray(0xF0)
    struct.pack_into("<H", opt, 0, 0x20B)
    struct.pack_into("<I", opt, 16, 0x2000)
    struct.pack_into("<Q", opt, 24, 0x180000000)
    struct.pack_into("<I", opt, 32, 0x1000)
    struct.pack_into("<I", opt, 36, 0x200)
    struct.pack_into("<H", opt, 68, 3)
    struct.pack_into("<I", opt, 108, 16)
    struct.pack_into("<II", opt, 112 + 0 * 8, exp_dir_rva, exp_dir_size)
    struct.pack_into("<II", opt, 112 + 1 * 8, imp_dir_rva, imp_dir_size)

    sec_rdata = struct.pack("<8sIIIIIIHHI", b".rdata\x00\x00", len(rdata), 0x1000, len(rdata), 0x200, 0, 0, 0, 0, 0x40000040)
    sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", len(text), 0x2000, len(text), 0x200 + len(rdata), 0, 0, 0, 0, 0x60000020)
    hdr = bytes(dos) + pe_sig + coff + bytes(opt) + sec_rdata + sec_text
    hdr = hdr.ljust(0x200, b"\x00")
    return hdr + bytes(rdata) + bytes(text)


def build_asar(files: dict[str, bytes], unpacked: list[str]) -> bytes:
    payload = bytearray()
    root: dict[str, dict] = {"files": {}}
    for rel, content in files.items():
        parts = rel.split("/")
        cur = root["files"]
        for p in parts[:-1]:
            cur = cur.setdefault(p, {"files": {}})["files"]
        cur[parts[-1]] = {"size": len(content), "offset": str(len(payload))}
        payload.extend(content)
    for rel in unpacked:
        parts = rel.split("/")
        cur = root["files"]
        for p in parts[:-1]:
            cur = cur.setdefault(p, {"files": {}})["files"]
        cur[parts[-1]] = {"size": 0, "unpacked": True}
    json_bytes = json.dumps(root, separators=(",", ":")).encode("utf-8")
    pad = (-len(json_bytes)) & 3
    header_payload = struct.pack("<I", len(json_bytes)) + json_bytes + (b"\x00" * pad)
    header_pickle = struct.pack("<I", len(header_payload)) + header_payload
    size_pickle = struct.pack("<II", 4, len(header_pickle))
    return size_pickle + header_pickle + bytes(payload)


def main() -> None:
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else Path(__file__).parent / "dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    pkg = {
        "name": "bundle-prefs",
        "version": "1.2.0",
        "main": "main.js",
        "devDependencies": {"electron": "31.0.0"},
        "engines": {"node": "20.16.0"},
    }
    main_js = (
        "const fs = require('fs');\n"
        "const path = require('path');\n"
        "const cp = require('child_process');\n"
        "function format(tpl, val) { return tpl.trim() + ':' + val; }\n"
        "function readWin(key) {\n"
        "  const out = cp.execFileSync('reg.exe', ['query', 'HKCU\\\\' + key, '/v', 'theme'], { encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'] });\n"
        "  const m = out.match(/REG_SZ\\s+(.+)/);\n"
        "  return m ? m[1].trim() : null;\n"
        "}\n"
        "function writeWin(key, val) {\n"
        "  cp.execFileSync('reg.exe', ['add', 'HKCU\\\\' + key, '/v', 'theme', '/t', 'REG_SZ', '/d', val, '/f']);\n"
        "}\n"
        "module.exports = function run(args, templateText) {\n"
        "  const backend = process.env.LA_BACKEND;\n"
        "  const store = process.env.LA_PREFERENCE;\n"
        "  if (args.length === 2 && args[0] === 'set') {\n"
        "    if (backend === 'registry') writeWin(store, args[1]);\n"
        "    else { fs.mkdirSync(path.dirname(store), { recursive: true }); fs.writeFileSync(store, args[1], 'utf8'); }\n"
        "    process.exit(0);\n"
        "  }\n"
        "  if (args.length === 1 && args[0] === 'get') {\n"
        "    let val = null;\n"
        "    if (backend === 'registry') { try { val = readWin(store); } catch (_) { val = null; } }\n"
        "    else if (fs.existsSync(store)) val = fs.readFileSync(store, 'utf8');\n"
        "    if (val === null) { process.stderr.write('unset'); process.exit(4); }\n"
        "    process.stdout.write(format(templateText, val));\n"
        "    process.exit(0);\n"
        "  }\n"
        "  process.exit(2);\n"
        "};\n"
    ).encode("utf-8")
    template = b"theme="
    addon = build_pe_dll(
        b"winpref.node",
        [
            (b"advapi32.dll", [b"RegSetValueExW", b"RegQueryValueExW"]),
            (b"kernel32.dll", [b"GetCurrentDirectoryW"]),
        ],
        [b"napi_register_module_v1"],
    )
    asar_bytes = build_asar(
        {
            "package.json": json.dumps(pkg, indent=2).encode("utf-8"),
            "main.js": main_js,
            "assets/template.txt": template,
        },
        ["native/winpref.node"],
    )
    (out_dir / "app.asar").write_bytes(asar_bytes)
    addon_dir = out_dir / "app.asar.unpacked" / "native"
    addon_dir.mkdir(parents=True, exist_ok=True)
    (addon_dir / "winpref.node").write_bytes(addon)


if __name__ == "__main__":
    main()
