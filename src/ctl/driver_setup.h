// Bastion Endpoint Security - kernel driver (minifilter) installation helpers.
#pragma once

#include <string>

namespace bastion::ctl {

struct DriverInstallOptions {
    std::wstring installDir;   // C:\Program Files\Bastion
    std::wstring dataDir;      // C:\ProgramData\Bastion
    bool devMode = false;      // accept any administrative agent client (development only)
    bool strict = false;       // fail if the driver cannot be loaded right now
};

int DriverInstall(const DriverInstallOptions& options);
int DriverUninstall();
int DriverStatus();

bool IsDriverRunning();
bool EnablePrivilege(const wchar_t* name);

}  // namespace bastion::ctl
