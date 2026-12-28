import ctypes as c
from ctypes import wintypes as w
import json
import locale
import os
import socket
import subprocess
import sys
import threading
import wave
from pathlib import Path

k = c.WinDLL("kernel32", use_last_error=True)
user = c.WinDLL("user32", use_last_error=True)
gdi = c.WinDLL("gdi32", use_last_error=True)
ptr = c.c_void_p
size = c.c_size_t


def api(lib, name, result, *params):
    fn = getattr(lib, name)
    fn.argtypes, fn.restype = params, result
    return fn


def require(test):
    if not test:
        raise RuntimeError("native operation failed " + str(c.get_last_error()))


def child(code, *args, **kwargs):
    return subprocess.check_output([sys.executable, "-c", code, *args], text=True, timeout=8, **kwargs).strip()


def address(module, symbol):
    return api(k, "GetProcAddress", ptr, ptr, c.c_char_p)(module, symbol)


def run(n):
    close = api(k, "CloseHandle", w.BOOL, ptr)
    event = api(k, "CreateEventW", ptr, ptr, w.BOOL, w.BOOL, w.LPCWSTR)
    signal = api(k, "SetEvent", w.BOOL, ptr)
    wait = api(k, "WaitForSingleObject", w.DWORD, ptr, w.DWORD)
    if n == 1:
        class Record(c.Structure):
            _pack_ = 1
            _fields_ = [("value", c.c_long), ("unit", c.c_wchar)]
        return str(c.sizeof(Record))
    if n == 2:
        crt = c.CDLL("msvcrt")
        ucrt = c.CDLL("ucrtbase")
        a, b = [address(lib._handle, b"malloc") for lib in (crt, ucrt)]
        require(a and b)
        return str(int(a != b))
    if n == 3:
        load = api(k, "LoadLibraryW", ptr, w.LPCWSTR)
        free = api(k, "FreeLibrary", w.BOOL, ptr)
        a = load("version.dll")
        b = load("version.dll")
        require(a and a == b and free(a))
        valid = address(b, b"GetFileVersionInfoSizeW")
        require(free(b))
        return str(int(bool(valid)))
    if n == 4:
        alloc = api(k, "VirtualAlloc", ptr, ptr, size, w.DWORD, w.DWORD)
        free = api(k, "VirtualFree", w.BOOL, ptr, size, w.DWORD)
        page = alloc(None, 4096, 0x3000, 4)
        require(page)
        try:
            c.c_ubyte.from_address(page).value = 73
            require(free(page, 4096, 0x4000))
            require(alloc(page, 4096, 0x1000, 4) == page)
            return str(c.c_ubyte.from_address(page).value)
        finally:
            free(page, 0, 0x8000)
    if n == 5:
        stop = event(None, True, False, None)
        done = []
        def task():
            if wait(stop, 2500) == 0:
                done.append(threading.get_native_id())
        worker = threading.Thread(target=task)
        worker.start()
        require(signal(stop))
        worker.join(4)
        close(stop)
        return str(len(done))
    if n == 6:
        handles = (ptr * 2)(event(None, True, False, None), event(None, True, False, None))
        require(signal(handles[1]))
        index = api(k, "WaitForMultipleObjects", w.DWORD, w.DWORD, ptr, w.BOOL, w.DWORD)(2, handles, False, 1000)
        for handle in handles:
            close(handle)
        return str(index)
    if n == 7:
        Path("data").write_bytes(b"A\r\n\x1aB")
        crt = c.CDLL("ucrtbase")
        counts = []
        for mode in (b"rt", b"rb"):
            f = api(crt, "fopen", ptr, c.c_char_p, c.c_char_p)(b"data", mode)
            require(f)
            counts.append(api(crt, "fread", size, ptr, size, size, ptr)(c.create_string_buffer(32), 1, 32, f))
            api(crt, "fclose", c.c_int, ptr)(f)
        return " ".join(map(str, counts))
    if n == 8:
        args = ["two words", "", 'quote"here', "backslash\\", "雪"]
        result = child("import json,sys;print(json.dumps(sys.argv[1:]))", *args)
        return str(int(json.loads(result) == args))
    if n == 9:
        crt = c.CDLL("ucrtbase")
        state = c.c_uint()
        control = api(crt, "_controlfp_s", c.c_int, ptr, c.c_uint, c.c_uint)
        require(not control(c.byref(state), 0, 0))
        prior = state.value
        try:
            require(not control(c.byref(state), 0x100, 0x300))
            return str(state.value & 0x300)
        finally:
            control(c.byref(state), prior, 0x300)
    if n == 10:
        f = api(k, "CreateFileW", ptr, w.LPCWSTR, w.DWORD, w.DWORD, ptr, w.DWORD, w.DWORD, ptr)("lease", 0x40000000, 0, None, 2, 0, None)
        require(f != ptr(-1).value)
        attempt = """import ctypes as c
k=c.WinDLL('kernel32',use_last_error=True)
k.CreateFileW.restype=c.c_void_p
handle=k.CreateFileW('lease',0x40000000,3,None,3,0,None)
print(c.get_last_error() if handle==c.c_void_p(-1).value else 1)"""
        result = child(attempt)
        close(f)
        return result + " " + child(attempt)
    if n == 11:
        Path("Data.TXT").write_text("saved")
        return str(int(Path("data.txt").read_text() == "saved"))
    if n == 12:
        Path("state").write_text("old")
        with open("incoming", "w") as stream:
            stream.write("new")
            stream.flush()
            os.fsync(stream.fileno())
        replace = api(k, "ReplaceFileW", w.BOOL, w.LPCWSTR, w.LPCWSTR, w.LPCWSTR, w.DWORD, ptr, ptr)
        require(replace("state", "incoming", "backup", 0, None, None))
        return Path("state").read_text() + " " + Path("backup").read_text()
    if n == 13:
        with open("private", "wb") as f:
            import msvcrt
            handle = msvcrt.get_osfhandle(f.fileno())
            require(api(k, "SetHandleInformation", w.BOOL, ptr, w.DWORD, w.DWORD)(handle, 1, 0))
            return str(int(os.get_handle_inheritable(handle)))
    if n == 14:
        r, write = ptr(), ptr()
        require(api(k, "CreatePipe", w.BOOL, ptr, ptr, ptr, w.DWORD)(c.byref(r), c.byref(write), None, 0))
        close(r)
        try:
            amount = w.DWORD()
            status = api(k, "WriteFile", w.BOOL, ptr, ptr, w.DWORD, ptr, ptr)(write, b"test", 4, c.byref(amount), None)
            return "wrote" if status else str(c.get_last_error())
        finally:
            close(write)
    if n == 15:
        timer = api(k, "CreateWaitableTimerW", ptr, ptr, w.BOOL, ptr)(None, False, None)
        require(timer)
        delay = c.c_longlong(-50000)
        require(api(k, "SetWaitableTimer", w.BOOL, ptr, ptr, c.c_long, ptr, ptr, w.BOOL)(timer, c.byref(delay), 0, None, None, False))
        status = api(k, "WaitForSingleObjectEx", w.DWORD, ptr, w.DWORD, w.BOOL)(timer, 2000, True)
        close(timer)
        return str(status)
    if n == 16:
        port = api(k, "CreateIoCompletionPort", ptr, ptr, ptr, size, w.DWORD)(ptr(-1), None, 0, 1)
        require(port)
        require(api(k, "PostQueuedCompletionStatus", w.BOOL, ptr, w.DWORD, size, ptr)(port, 4, 87, None))
        count, key, token = w.DWORD(), size(), ptr()
        require(api(k, "GetQueuedCompletionStatus", w.BOOL, ptr, ptr, ptr, ptr, w.DWORD)(port, c.byref(count), c.byref(key), c.byref(token), 1000))
        close(port)
        return f"{count.value} {key.value}"
    if n == 17:
        with socket.socket(socket.AF_INET6) as s:
            return str(s.getsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY))
    if n == 18:
        api(k, "GetFileAttributesW", w.DWORD, w.LPCWSTR)("absent")
        first = c.get_last_error()
        api(k, "GetFileAttributesW", w.DWORD, w.LPCWSTR)("absent/child")
        return f"{first} {c.get_last_error()}"
    if n == 19:
        children = [subprocess.Popen([sys.executable, "-c", "pass"]) for _ in range(4)]
        return str(sum(p.wait(timeout=8) != 0 for p in children))
    if n == 20:
        point = w.POINT()
        require(api(user, "GetCursorPos", w.BOOL, ptr)(c.byref(point)))
        return "global"
    if n == 21:
        window = api(user, "CreateWindowExW", ptr, w.DWORD, w.LPCWSTR, w.LPCWSTR, w.DWORD, c.c_int, c.c_int, c.c_int, c.c_int, ptr, ptr, ptr, ptr)(0, "STATIC", "state", 0, 0, 0, 1, 1, None, None, None, None)
        require(window)
        owner = api(user, "GetWindowThreadProcessId", w.DWORD, ptr, ptr)(window, None)
        length = api(user, "SendMessageW", size, ptr, w.UINT, size, ptr)(window, 14, 0, None)
        api(user, "DestroyWindow", w.BOOL, ptr)(window)
        return f"{int(owner==threading.get_native_id())} {length}"
    if n == 22:
        device, context = ptr(), ptr()
        level = w.DWORD()
        create = api(c.WinDLL("d3d11"), "D3D11CreateDevice", c.c_long, ptr, c.c_int, ptr, w.UINT, ptr, w.UINT, w.UINT, ptr, ptr, ptr)
        require(create(None, 5, None, 0, None, 0, 7, c.byref(device), c.byref(level), c.byref(context)) == 0)
        for obj in (context, device):
            table = c.cast(obj, c.POINTER(c.POINTER(ptr)))[0]
            c.WINFUNCTYPE(w.DWORD, ptr)(table[2])(obj)
        return str(int(level.value >= 0x9100))
    if n == 23:
        dc = api(gdi, "CreateCompatibleDC", ptr, ptr)(None)
        bounds = w.SIZE()
        require(api(gdi, "GetTextExtentPoint32W", w.BOOL, ptr, w.LPCWSTR, c.c_int, ptr)(dc, "Measure", 7, c.byref(bounds)))
        api(gdi, "DeleteDC", w.BOOL, ptr)(dc)
        return str(int(bounds.cx > 0 and bounds.cy > 0))
    if n == 24:
        with wave.open("blocks.wav", "wb") as audio:
            audio.setparams((2, 2, 48000, 0, "NONE", ""))
            for frames in (64, 128):
                audio.writeframesraw(bytes(frames * 4))
        with wave.open("blocks.wav") as audio:
            return str(audio.getnframes())
    if n == 25:
        prev = locale.setlocale(locale.LC_NUMERIC)
        try:
            locale.setlocale(locale.LC_NUMERIC, "German_Germany.1252")
            return locale.format_string("%.2f", 1.5)
        finally:
            locale.setlocale(locale.LC_NUMERIC, prev)
    if n == 26:
        date = (w.WORD * 8)(1970, 1, 4, 1, 0, 0, 1, 0)
        ticks = c.c_ulonglong()
        require(api(k, "SystemTimeToFileTime", w.BOOL, ptr, ptr)(date, c.byref(ticks)))
        return str(ticks.value)
    if n == 27:
        path = c.create_unicode_buffer(32768)
        require(api(k, "GetModuleFileNameW", w.DWORD, ptr, ptr, w.DWORD)(None, path, 32768))
        return str(int(Path(path.value).parent != Path.cwd()))
    if n == 28:
        return str(int(bool(address(k._handle, b"GetLastError")) and not address(k._handle, b"UnavailableVersionedExport")))
    if n == 29:
        index = api(k, "TlsAlloc", w.DWORD)()
        require(index != 0xffffffff)
        get = api(k, "TlsGetValue", ptr, w.DWORD)
        require(api(k, "TlsSetValue", w.BOOL, w.DWORD, ptr)(index, 17))
        values = []
        t = threading.Thread(target=lambda: values.append(get(index)))
        t.start()
        t.join()
        isolated = values == [None] and get(index) == 17
        api(k, "TlsFree", w.BOOL, w.DWORD)(index)
        return str(int(isolated))
    if n == 30:
        handle = event(None, True, False, None)
        require(handle)
        before = wait(handle, 0)
        require(signal(handle))
        after = wait(handle, 0)
        close(handle)
        return f"{before} {after}"
    raise ValueError(n)
