#include "location.h"
#ifdef _WIN32
#include <windows.h>
#else
#include <filesystem>
#endif

std::string CurrentLocation() {
#ifdef _WIN32
    const DWORD size = GetCurrentDirectoryW(0, nullptr);
    if (!size) return {};
    std::wstring path(size, L'\0');
    const DWORD length = GetCurrentDirectoryW(size, path.data());
    if (!length || length >= size) return {};
    const int count = WideCharToMultiByte(CP_UTF8, 0, path.data(), length, nullptr, 0, nullptr, nullptr);
    std::string result(count, '\0');
    WideCharToMultiByte(CP_UTF8, 0, path.data(), length, result.data(), count, nullptr, nullptr);
    return result;
#else
    return std::filesystem::current_path().string();
#endif
}
