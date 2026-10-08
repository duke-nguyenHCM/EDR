// Bastion Endpoint Security - response actions: process termination and file deletion.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace bastion::agent {

class DriverClient;
class ProcessTable;

struct KillResult {
    bool ok = false;
    std::string error;
    std::vector<uint32_t> killed;
};

enum class DeleteOutcome { Deleted, PendingReboot, NotFound, Failed };
const char* DeleteOutcomeName(DeleteOutcome o);

class Remediator {
public:
    Remediator(DriverClient& driver, ProcessTable& processes) : driver_(driver), processes_(processes) {}

    // Terminates a process (and optionally its descendants). Refuses the
    // agent itself, PID 0/4 and processes marked critical by Windows.
    KillResult Kill(uint32_t pid, bool tree);
    bool IsProtectedFromKill(uint32_t pid, std::string* reason) const;

    // Deletes a file, terminating processes that run it if needed; falls back
    // to delete-on-reboot when the file stays locked.
    DeleteOutcome RemoveFile(const std::wstring& path, std::string* error);

private:
    bool KillOne(uint32_t pid, std::string* error);

    DriverClient& driver_;
    ProcessTable& processes_;
};

}  // namespace bastion::agent
