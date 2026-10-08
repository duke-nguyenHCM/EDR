// Bastion Endpoint Security - kernel driver (minifilter) installation helpers.
//
// Performs the same steps as BastionDrv.inf (DefaultInstall) so the MSI can
// install the sensor without SetupAPI: create the file-system-driver service,
// write the minifilter instance/altitude keys and the sensor configuration,
// then load the filter.
#include "driver_setup.h"

#include "../common/winutil.h"

#include <fltuser.h>

#include <cstdio>
#include <vector>

#include "../common/bastion_protocol.h"
#include "../common/text.h"

#ifdef _MSC_VER
#pragma comment(lib, "fltlib.lib")
#endif

namespace bastion::ctl {

namespace {

constexpr wchar_t kServiceKey[] = L"SYSTEM\\CurrentControlSet\\Services\\BastionDrv";
constexpr wchar_t kDisplayName[] = L"Bastion Endpoint Security Kernel Sensor";
constexpr wchar_t kInstanceName[] = L"Bastion Instance";

bool SetString(HKEY key, const wchar_t* name, const std::wstring& value, DWORD type = REG_SZ) {
    return RegSetValueExW(key, name, 0, type, reinterpret_cast<const BYTE*>(value.c_str()),
                          static_cast<DWORD>((value.size() + 1) * sizeof(wchar_t))) == ERROR_SUCCESS;
}

bool SetMultiString(HKEY key, const wchar_t* name, const std::vector<std::wstring>& values) {
    std::wstring data;
    for (const auto& v : values) {
        data += v;
        data.push_back(L'\0');
    }
    data.push_back(L'\0');
    return RegSetValueExW(key, name, 0, REG_MULTI_SZ, reinterpret_cast<const BYTE*>(data.data()),
                          static_cast<DWORD>(data.size() * sizeof(wchar_t))) == ERROR_SUCCESS;
}

bool SetDword(HKEY key, const wchar_t* name, DWORD value) {
    return RegSetValueExW(key, name, 0, REG_DWORD, reinterpret_cast<const BYTE*>(&value), sizeof(value)) ==
           ERROR_SUCCESS;
}

// MSI passes "[INSTALLFOLDER] " (a space keeps the trailing backslash from
// escaping the closing quote), so trim spaces as well as separators.
std::wstring TrimSlash(std::wstring s) {
    while (!s.empty() && (s.back() == L' ' || ((s.back() == L'\\' || s.back() == L'/') && s.size() > 3))) s.pop_back();
    return s;
}

const char* LoadErrorHint(HRESULT hr) {
    switch (HRESULT_CODE(hr)) {
        case ERROR_INVALID_IMAGE_HASH:
            return "Windows rejected the driver signature. Production builds must be attestation-signed by "
                   "Microsoft; for test-signed builds run 'bcdedit /set testsigning on' and reboot (Secure Boot off).";
        case ERROR_FILE_NOT_FOUND:
            return "BastionDrv.sys is missing from %SystemRoot%\\System32\\drivers.";
        case ERROR_PRIVILEGE_NOT_HELD:
            return "SeLoadDriverPrivilege is required (run as Administrator).";
        default:
            return "";
    }
}

}  // namespace

bool EnablePrivilege(const wchar_t* name) {
    HANDLE token = nullptr;
    if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &token)) return false;
    TOKEN_PRIVILEGES tp{};
    tp.PrivilegeCount = 1;
    tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
    bool ok = LookupPrivilegeValueW(nullptr, name, &tp.Privileges[0].Luid) &&
              AdjustTokenPrivileges(token, FALSE, &tp, sizeof(tp), nullptr, nullptr) &&
              GetLastError() == ERROR_SUCCESS;
    CloseHandle(token);
    return ok;
}

bool IsDriverRunning() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return false;
    bool running = false;
    if (SC_HANDLE svc = OpenServiceW(scm, BST_DRIVER_SERVICE_NAME, SERVICE_QUERY_STATUS)) {
        SERVICE_STATUS st{};
        running = QueryServiceStatus(svc, &st) && st.dwCurrentState == SERVICE_RUNNING;
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    return running;
}

int DriverInstall(const DriverInstallOptions& options) {
    const std::wstring installDir = TrimSlash(options.installDir);
    const std::wstring dataDir = TrimSlash(options.dataDir.empty() ? win::Paths().dataDir : options.dataDir);
    const std::wstring driverFile = win::ExpandEnv(L"%SystemRoot%\\System32\\drivers\\BastionDrv.sys");
    if (installDir.empty()) {
        fprintf(stderr, "driver install: --install-dir is required\n");
        return 2;
    }
    if (!win::FileExists(driverFile)) {
        fprintf(stderr, "driver install: %s not found\n", text::Narrow(driverFile).c_str());
        return 3;
    }

    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) {
        fprintf(stderr, "driver install: cannot open service manager: %s\n", win::ErrorMessageA(GetLastError()).c_str());
        return 4;
    }
    const wchar_t dependencies[] = L"FltMgr\0";
    SC_HANDLE svc = CreateServiceW(scm, BST_DRIVER_SERVICE_NAME, kDisplayName, SERVICE_ALL_ACCESS,
                                   SERVICE_FILE_SYSTEM_DRIVER, SERVICE_SYSTEM_START, SERVICE_ERROR_NORMAL,
                                   L"system32\\drivers\\BastionDrv.sys", L"FSFilter Anti-Virus", nullptr, dependencies,
                                   nullptr, nullptr);
    if (!svc && GetLastError() == ERROR_SERVICE_EXISTS) {
        svc = OpenServiceW(scm, BST_DRIVER_SERVICE_NAME, SERVICE_ALL_ACCESS);
        if (svc &&
            !ChangeServiceConfigW(svc, SERVICE_FILE_SYSTEM_DRIVER, SERVICE_SYSTEM_START, SERVICE_ERROR_NORMAL,
                                  L"system32\\drivers\\BastionDrv.sys", L"FSFilter Anti-Virus", nullptr, dependencies,
                                  nullptr, nullptr, kDisplayName))
            fprintf(stderr, "driver install: warning: cannot update service: %s\n",
                    win::ErrorMessageA(GetLastError()).c_str());
    }
    if (!svc) {
        fprintf(stderr, "driver install: cannot create service: %s\n", win::ErrorMessageA(GetLastError()).c_str());
        CloseServiceHandle(scm);
        return 5;
    }
    SERVICE_DESCRIPTIONW desc{const_cast<LPWSTR>(L"Bastion Endpoint Security kernel sensor: process telemetry, "
                                                 L"prevention and anti-tamper protection.")};
    ChangeServiceConfig2W(svc, SERVICE_CONFIG_DESCRIPTION, &desc);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);

    HKEY root = nullptr;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, kServiceKey, 0, KEY_ALL_ACCESS | KEY_WOW64_64KEY, &root) != ERROR_SUCCESS) {
        fprintf(stderr, "driver install: cannot open service key\n");
        return 6;
    }
    bool ok = SetDword(root, L"SupportedFeatures", 3);
    HKEY instances = nullptr, instance = nullptr, params = nullptr;
    if (RegCreateKeyExW(root, L"Instances", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &instances, nullptr) ==
        ERROR_SUCCESS) {
        ok &= SetString(instances, L"DefaultInstance", kInstanceName);
        if (RegCreateKeyExW(instances, kInstanceName, 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &instance, nullptr) ==
            ERROR_SUCCESS) {
            ok &= SetString(instance, L"Altitude", BST_DRIVER_ALTITUDE);
            ok &= SetDword(instance, L"Flags", 0);
            RegCloseKey(instance);
        } else {
            ok = false;
        }
        RegCloseKey(instances);
    } else {
        ok = false;
    }
    if (RegCreateKeyExW(root, L"Parameters", 0, nullptr, 0, KEY_ALL_ACCESS, nullptr, &params, nullptr) ==
        ERROR_SUCCESS) {
        ok &= SetMultiString(params, L"ProtectedPaths", {installDir, dataDir, driverFile});
        ok &= SetString(params, L"AgentImage", win::JoinPath(installDir, L"BastionAgent.exe"));
        // Protection starts disabled: the agent enables it once its own
        // service registration is complete (otherwise the SCM could not
        // finish installing the agent service).
        ok &= SetDword(params, L"TamperProtection", 0);
        ok &= SetDword(params, L"DevMode", options.devMode ? 1 : 0);
        RegCloseKey(params);
    } else {
        ok = false;
    }
    RegCloseKey(root);
    if (!ok) {
        fprintf(stderr, "driver install: failed to write driver configuration\n");
        return 7;
    }

    EnablePrivilege(SE_LOAD_DRIVER_NAME);
    HRESULT hr = FilterLoad(BST_DRIVER_SERVICE_NAME);
    if (SUCCEEDED(hr) || HRESULT_CODE(hr) == ERROR_ALREADY_EXISTS || HRESULT_CODE(hr) == ERROR_SERVICE_ALREADY_RUNNING) {
        printf("Kernel sensor installed and loaded.\n");
        return 0;
    }
    fprintf(stderr, "driver install: service registered but the driver could not be loaded: %s\n%s\n",
            win::ErrorMessageA(HRESULT_CODE(hr)).c_str(), LoadErrorHint(hr));
    fprintf(stderr, "The agent will run in degraded mode (ETW sensor, no self-protection) until the driver loads.\n");
    return options.strict ? 8 : 0;
}

int DriverUninstall() {
    EnablePrivilege(SE_LOAD_DRIVER_NAME);
    if (IsDriverRunning()) {
        HRESULT hr = FilterUnload(BST_DRIVER_SERVICE_NAME);
        if (FAILED(hr) && HRESULT_CODE(hr) != ERROR_SERVICE_NOT_ACTIVE) {
            fprintf(stderr,
                    "driver uninstall: the kernel sensor refused to unload (%s).\n"
                    "Tamper protection is active: run 'bastionctl maintenance --passphrase <passphrase>' first.\n",
                    win::ErrorMessageA(HRESULT_CODE(hr)).c_str());
            return 10;
        }
    }
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!scm) return 11;
    int rc = 0;
    if (SC_HANDLE svc = OpenServiceW(scm, BST_DRIVER_SERVICE_NAME, DELETE)) {
        if (!DeleteService(svc) && GetLastError() != ERROR_SERVICE_MARKED_FOR_DELETE) {
            fprintf(stderr, "driver uninstall: DeleteService failed: %s\n", win::ErrorMessageA(GetLastError()).c_str());
            rc = 12;
        }
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
    if (rc == 0) printf("Kernel sensor removed.\n");
    return rc;
}

int DriverStatus() {
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return 1;
    SC_HANDLE svc = OpenServiceW(scm, BST_DRIVER_SERVICE_NAME, SERVICE_QUERY_STATUS | SERVICE_QUERY_CONFIG);
    if (!svc) {
        printf("Kernel sensor: not installed\n");
        CloseServiceHandle(scm);
        return 1;
    }
    SERVICE_STATUS st{};
    QueryServiceStatus(svc, &st);
    printf("Kernel sensor: %s\n", st.dwCurrentState == SERVICE_RUNNING ? "loaded" : "installed, not loaded");
    DWORD flags = 0;
    if (win::RegReadDword(HKEY_LOCAL_MACHINE, std::wstring(kServiceKey) + L"\\Parameters", L"TamperProtection", flags))
        printf("Tamper protection (persisted): 0x%lX\n", flags);
    CloseServiceHandle(svc);
    CloseServiceHandle(scm);
    return st.dwCurrentState == SERVICE_RUNNING ? 0 : 1;
}

}  // namespace bastion::ctl
