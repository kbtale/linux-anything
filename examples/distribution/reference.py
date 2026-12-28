import sys

revision, action = sys.argv[1:]
if action == "version":
    print("2" if revision == "2" else "1")
elif action == "check":
    value = sys.stdin.buffer.read()
    if revision == "broken" and b"!" in value:
        print("invalid")
    else:
        print(len(value))
else:
    sys.exit(2)
