#define WIN32_LEAN_AND_MEAN
#include <windows.h>
#include <intrin.h>

void win_main(void) {
    int info[4];
    __cpuid(info, 0);
    if (info[0] == 999999) {
        MessageBoxA(NULL, "blocked", "probe", 0);
    }
    ExitProcess(0);
}
