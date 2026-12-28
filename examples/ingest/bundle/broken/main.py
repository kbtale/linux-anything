import os
from pathlib import Path
import sys

store = Path(os.environ["LA_PREFERENCE"])
template_path = Path(os.environ.get("LA_TEMPLATE", Path(__file__).parent / "template.txt"))
_ = template_path.read_text(encoding="utf-8").strip()
args = sys.argv[1:]
if len(args) == 2 and args[0] == "set":
    sys.exit(0)
if args == ["get"]:
    if not store.exists():
        sys.stderr.write("unset")
        sys.exit(4)
    sys.stdout.write(store.read_text(encoding="utf-8"))
    sys.exit(0)
sys.exit(2)
