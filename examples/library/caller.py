import ctypes
import os
import sys

library = ctypes.CDLL(os.environ["LA_LIBRARY"])
quote = library.quote_cents
quote.argtypes = [ctypes.c_int32, ctypes.c_int32]
quote.restype = ctypes.c_int32
value = quote(int(sys.argv[1]), int(sys.argv[2]))
if value == -1:
    sys.stderr.write("invalid")
    sys.exit(2)
sys.stdout.write(str(value))
