import ctypes
import sys


class LedgerRecord(ctypes.Structure):
    _fields_ = [
        ("cents", ctypes.c_int32),
        ("count", ctypes.c_int32),
        ("flags", ctypes.c_int32),
    ]


def call(lib_path: str, cents: int, count: int, flags: int) -> int:
    lib = ctypes.CDLL(lib_path)
    lib.ledger_total.argtypes = [ctypes.POINTER(LedgerRecord)]
    lib.ledger_total.restype = ctypes.c_int64
    rec = LedgerRecord(cents=cents, count=count, flags=flags)
    return int(lib.ledger_total(ctypes.byref(rec)))


if __name__ == "__main__":
    print(call(sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), int(sys.argv[4])))
