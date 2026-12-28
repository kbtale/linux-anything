from pathlib import Path
import re
import sys

root = Path(sys.argv[1])
library = (root / "lib/hexdump.c").read_text()
command = (root / "hexdump/hexdump.c").read_text()
notice = command[command.index("Copyright"):command.index(" */", command.index("Copyright"))]
Path("LICENSE.yori").write_text(notice.replace("\n * ", "\n").replace("\n *", "\n"))
sections = []
for text, start, stop in [(library, "static UCHAR HexDigits", "YoriLibHexDiff("), (command, "typedef struct _HEXDUMP_CONTEXT", "typedef BOOL HEXDUMP_PROCESS_STREAM_FN")]:
    source = text[text.index(start):text.index(stop)]
    source = source[:source.rindex("}") + 1]
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    source = re.sub(r"__in_ecount\([^)]*\)|__(inout|in|out_opt|out)\b", "", source)
    source = source.replace("%lli", "%llu")
    source = source.replace("YoriLibLineReadCloseOrCache(LineContext);", "free(LineContext);")
    source = source.replace("YoriLibGetHandleSectorSize(hSource)", "1")
    source = source.replace("GetStdHandle(STD_OUTPUT_HANDLE)", "stdout")
    source = source.replace("YoriLibMaximumAllocationInRange", "allocation")
    source = source.replace("SetFilePointer(", "seek_file(").replace("ReadFile(", "read_file(").replace("WriteFile(", "write_file(")
    source = source.replace("GetFileType(hSource)", "file_type(hSource)")
    source = source.replace("YoriLibOutput(YORI_LIB_OUTPUT_STDERR,", "fprintf(stderr,")
    source = source.replace("YoriLibOutputString(hOut, 0, &OutputBuffer);", "emit(hOut, &OutputBuffer);")
    sections += [line.rstrip() for line in source.splitlines() if line.strip()]
Path("engine.inc").write_text("\n".join(sections) + "\n")
print(f"Retained {len(sections)} nonblank lines across both upstream sources")
