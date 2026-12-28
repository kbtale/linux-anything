import ctypes
import sys

if sys.platform == "win32":
    desk = ctypes.CDLL("./desk.dll")
else:
    desk = ctypes.CDLL("./libdesk.so")


def check_location():
    return desk.read_location()


if __name__ == "__main__":
    print(check_location())
