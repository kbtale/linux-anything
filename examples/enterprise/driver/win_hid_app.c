#include <stddef.h>

void probe_enterprise_and_hardware(void) {
    SetupDiGetClassDevsW();
    DeviceIoControl();
    HidD_GetAttributes();
    WinUsb_Initialize();
    OpenPrinterW();
    IWiaDevMgr2();
    CoInitializeEx();
    WinHttpOpen();
    Shell_NotifyIconW();
    ImmGetContext();
}
