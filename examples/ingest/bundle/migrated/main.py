import os
from pathlib import Path
import sys

store = Path(os.environ["LA_PREFERENCE"])
template_path = Path(os.environ.get("LA_TEMPLATE", Path(__file__).parent / "template.txt"))
template = template_path.read_text(encoding="utf-8").strip()
args = sys.argv[1:]
if len(args) == 2 and args[0] == "set":
    store.parent.mkdir(parents=True, exist_ok=True)
    store.write_text(args[1], encoding="utf-8")
    sys.exit(0)
if args == ["get"]:
    if not store.exists():
        sys.stderr.write("unset")
        sys.exit(4)
    val = store.read_text(encoding="utf-8")
    sys.stdout.write(f"{template}:{val}")
    sys.exit(0)
sys.exit(2)
