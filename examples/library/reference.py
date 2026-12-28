import sys

unit, count = map(int, sys.argv[1:])
if unit < 0 or count < 0 or unit * count > 2147483647:
    sys.stderr.write("invalid")
    sys.exit(2)
sys.stdout.write(str(unit * count))
