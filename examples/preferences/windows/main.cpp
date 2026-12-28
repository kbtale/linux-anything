#include <windows.h>
#include <iostream>

DWORD saveTheme(const wchar_t* theme) {
    return RegSetKeyValueW(HKEY_CURRENT_USER, L"Software\\ThemeExample", L"Theme",
                           REG_SZ, theme, (lstrlenW(theme) + 1) * sizeof(wchar_t));
}

int wmain(int argc, wchar_t** argv) {
    if (argc == 2) return saveTheme(argv[1]) == ERROR_SUCCESS ? 0 : 1;
    wchar_t theme[128] = {};
    DWORD size = sizeof(theme);
    if (RegGetValueW(HKEY_CURRENT_USER, L"Software\\ThemeExample", L"Theme",
                     RRF_RT_REG_SZ, nullptr, theme, &size) != ERROR_SUCCESS) return 1;
    std::wcout << theme << std::endl;
    return 0;
}
