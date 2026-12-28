from pathlib import Path
import shutil
import struct
import subprocess
import sys


def encode_7bit(n: int) -> bytes:
    out = bytearray()
    while n >= 0x80:
        out.append((n & 0x7F) | 0x80)
        n >>= 7
    out.append(n)
    return bytes(out)


def baml_var(rec_type: int, payload: bytes) -> bytes:
    return bytes([rec_type]) + encode_7bit(len(payload)) + payload


def s7(text: str) -> bytes:
    raw = text.encode("utf-8")
    return encode_7bit(len(raw)) + raw


def build_baml() -> bytes:
    sig = "MSBAML".encode("utf-16-le")
    header = struct.pack("<I", len(sig)) + sig + struct.pack("<III", 0x0060_0000, 0x0060_0000, 0x0060_0000)
    body = bytearray()
    body.extend(bytes([1]) + struct.pack("<BIB", 0, 0, 0))
    body.extend(baml_var(28, struct.pack("<H", 1) + s7("PresentationFramework")))
    body.extend(baml_var(29, struct.pack("<HH", 1, 1) + s7("System.Windows.Window")))
    body.extend(baml_var(29, struct.pack("<HH", 2, 1) + s7("System.Windows.Controls.Button")))
    body.extend(baml_var(30, struct.pack("<HHB", 1, 2, 0) + s7("Name")))
    body.extend(baml_var(30, struct.pack("<HHB", 2, 2, 0) + s7("Click")))
    body.extend(baml_var(31, struct.pack("<H", 1) + s7("Class")))
    body.extend(bytes([3]) + struct.pack("<HB", 1, 0))
    body.extend(baml_var(25, s7("NotesApp.MainWindow") + struct.pack("<H", 1)))
    body.extend(bytes([3]) + struct.pack("<HB", 2, 0))
    body.extend(baml_var(5, struct.pack("<H", 1) + s7("SaveButton")))
    body.extend(baml_var(8, struct.pack("<H", 2) + s7("OnSaveClick")))
    body.extend(bytes([4]))
    body.extend(bytes([4]))
    body.extend(bytes([2]))
    return header + bytes(body)


def build_dotnet_resources(entries: list[tuple[str, bytes]]) -> bytes:
    reader_hdr = s7("System.Resources.ResourceReader, mscorlib") + s7("System.Resources.RuntimeResourceSet")
    pre = struct.pack("<III", 0xBEEF_CACE, 1, len(reader_hdr)) + reader_hdr
    meta = struct.pack("<III", 2, len(entries), 0)
    prefix = bytearray(pre + meta)
    while len(prefix) % 8 != 0:
        prefix.append(ord("P"))
    name_section = bytearray()
    data_section = bytearray()
    hashes = bytearray()
    offsets = bytearray()
    for name, payload in entries:
        hashes.extend(struct.pack("<I", 0))
        offsets.extend(struct.pack("<I", len(name_section)))
        name_u16 = name.encode("utf-16-le")
        name_section.extend(encode_7bit(len(name_u16)) + name_u16 + struct.pack("<I", len(data_section)))
        data_section.extend(encode_7bit(0x21) + struct.pack("<I", len(payload)) + payload)
    data_section_off = len(prefix) + len(hashes) + len(offsets) + 4 + len(name_section)
    return bytes(prefix) + bytes(hashes) + bytes(offsets) + struct.pack("<I", data_section_off) + bytes(name_section) + bytes(data_section)


def find_csc() -> str:
    found = shutil.which("csc")
    if found:
        return found
    candidate = Path(r"C:\Windows\Microsoft.NET\Framework64\v4.0.30319\csc.exe")
    if candidate.is_file():
        return str(candidate)
    raise RuntimeError("csc.exe not found")


def main() -> None:
    src_dir = Path(__file__).parent
    out_dir = Path(sys.argv[1]) if len(sys.argv) > 1 else src_dir / "dist"
    out_dir.mkdir(parents=True, exist_ok=True)
    res_file = out_dir / "NotesApp.g.resources"
    res_file.write_bytes(build_dotnet_resources([("mainwindow.baml", build_baml())]))
    exe_file = out_dir / "NotesApp.exe"
    cmd = [
        find_csc(),
        "/nologo",
        "/target:exe",
        f"/out:{exe_file}",
        f"/resource:{src_dir / 'MainWindow.xaml'},NotesApp.MainWindow.xaml",
        f"/resource:{res_file},NotesApp.g.resources",
        str(src_dir / "NotesApp.cs"),
    ]
    subprocess.run(cmd, check=True)
    res_file.unlink(missing_ok=True)


if __name__ == "__main__":
    main()
