// Bastion Endpoint Security - management console entry point.
#include "../common/winutil.h"

#include <objbase.h>

#include "app.h"

int WINAPI wWinMain(HINSTANCE instance, HINSTANCE, PWSTR, int show) {
    // One console per session is enough.
    HANDLE mutex = CreateMutexW(nullptr, TRUE, L"Local\\BastionConsoleSingleInstance");
    if (mutex && GetLastError() == ERROR_ALREADY_EXISTS) {
        if (HWND existing = FindWindowW(L"BastionConsoleWindow", nullptr)) {
            ShowWindow(existing, SW_RESTORE);
            SetForegroundWindow(existing);
        }
        return 0;
    }
    HRESULT hr = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED | COINIT_DISABLE_OLE1DDE);
    int rc;
    {
        bastion::console::App app;
        rc = app.Run(instance, show);
    }
    if (SUCCEEDED(hr)) CoUninitialize();
    if (mutex) CloseHandle(mutex);
    return rc;
}
