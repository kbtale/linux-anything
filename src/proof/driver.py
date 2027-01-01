import json
from pathlib import Path
import sys


def main():
    try:
        request = json.loads(Path(sys.argv[1]).read_bytes())
        code, report = execute(request["options"], request["cli"])
        result = dict(report, schema_version=1)
        print(json.dumps(result, indent=None if request["machine"] else 2, allow_nan=False))
        return code
    except Exception as exc:
        print(json.dumps(dict(schema_version=1, status="error", reason=str(exc))))
        return 2


if __name__ == "__main__":
    raise SystemExit(main())
