import ctypes as ct
import os


def win32(pid):
    from ctypes import wintypes as wt

    user = ct.WinDLL("user32", use_last_error=True)
    for name in ("GetMenu", "GetSubMenu"):
        getattr(user, name).restype = wt.HANDLE
    user.GetMenuItemID.restype = wt.UINT
    handles = []

    @ct.WINFUNCTYPE(wt.BOOL, wt.HWND, wt.LPARAM)
    def visit(value, arg):
        owner = wt.DWORD()
        window = wt.HWND(value)
        user.GetWindowThreadProcessId(window, ct.byref(owner))
        if owner.value == pid and user.GetMenu(window):
            handles.append(window)
        return True

    if not user.EnumWindows(visit, 0):
        raise ct.WinError(ct.get_last_error())
    rows = []

    def walk(menu, window, path, positions):
        size = user.GetMenuItemCount(menu)
        if size < 0 or len(path) >= 32 or size + len(rows) > 8192:
            raise RuntimeError("Invalid or excessive native menu")
        for index in range(size):
            label = ct.create_unicode_buffer(4096)
            if user.GetMenuStringW(menu, index, label, len(label), 0x400) == len(label)-1:
                raise RuntimeError("Truncated menu label")
            state = user.GetMenuState(menu, index, 0x400)
            if state == -1:
                raise RuntimeError("Menu changed during enumeration")
            if state & 0x800:
                continue
            title, _, chord = label.value.partition("\t")
            title = title.replace("&&", "\0").replace("&", "").replace("\0", "&")
            sub = user.GetSubMenu(menu, index)
            key = user.GetMenuItemID(menu, index)
            entry = [*path, title]
            pos = [*positions, index]
            rows.append(dict(window=window, path=entry, position=pos, shortcut=chord or None,
                             command=None if sub or key == 0xffffffff else key,
                             enabled=not bool(state & 3), checked=bool(state & 8), submenu=bool(sub)))
            if sub:
                walk(wt.HANDLE(sub), window, entry, pos)

    for number, window in enumerate(handles):
        owner = wt.DWORD()
        user.GetWindowThreadProcessId(window, ct.byref(owner))
        if owner.value != pid:
            raise RuntimeError("Process changed")
        walk(wt.HANDLE(user.GetMenu(window)), number, [], [])
    return rows


def atspi(pid):
    import gi
    gi.require_version("Atspi", "2.0")
    from gi.repository import Atspi

    Atspi.init()
    Atspi.set_timeout(1500, 3000)
    roles = Atspi.Role
    items = (roles.MENU, roles.MENU_ITEM, roles.CHECK_MENU_ITEM, roles.RADIO_MENU_ITEM)
    rows = []
    count = 0

    def walk(node, window, path, pos, depth):
        nonlocal count
        count += 1
        n = node.get_child_count()
        if depth > 48 or n < 0 or n + count > 16000:
            raise RuntimeError("Invalid or excessive accessibility tree")
        role = node.get_role()
        if role in items:
            path = [*path, node.get_name()]
            states = node.get_state_set()
            action = node.get_action_iface()
            key = action.get_key_binding(0) if action and action.get_n_actions() else None
            rows.append(dict(window=window, path=path, position=pos, command=None,
                             shortcut=key or None, enabled=bool(states.contains(Atspi.StateType.ENABLED)),
                             checked=bool(states.contains(Atspi.StateType.CHECKED)), submenu=n > 0))
        if role in (roles.TEXT, roles.ENTRY, roles.PASSWORD_TEXT, roles.TABLE, roles.DOCUMENT_TEXT):
            return
        for index in range(n):
            child = node.get_child_at_index(index)
            if child is None:
                raise RuntimeError("Accessibility tree changed")
            walk(child, window, path, [*pos, index], depth+1)

    desktop = Atspi.get_desktop(0)
    for i in range(desktop.get_child_count()):
        app = desktop.get_child_at_index(i)
        if app and app.get_process_id() == pid:
            for j in range(app.get_child_count()):
                walk(app.get_child_at_index(j), j, [], [], 0)
    return rows


def execute(options, cli):
    pid = options["pid"]
    if pid <= 0:
        raise ValueError("Expected an application process ID")
    if os.name == "nt":
        rows = win32(pid)
    elif sys.platform.startswith("linux"):
        rows = atspi(pid)
    else:
        raise RuntimeError("Live menus require Win32 or Linux AT-SPI")
    return (0 if rows else 3), dict(status="observed" if rows else "unavailable", menus=rows)
