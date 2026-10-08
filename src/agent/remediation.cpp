// Bastion Endpoint Security - response actions.
#include "remediation.h"

#include "../common/winutil.h"

#include <algorithm>

#include "../common/text.h"
#include "driver_client.h"
#include "log.h"
#include "process_table.h"

namespace bastion::agent {

const char* DeleteOutcomeName(DeleteOutcome o) {
    switch (o) {
        case DeleteOutcome::Deleted: return "deleted";
        case DeleteOutcome::PendingReboot: return "pending_reboot";
        case DeleteOutcome::NotFound: return "not_found";
        case DeleteOutcome::Failed: return "failed";
    }
    return "failed";
}

namespace {

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

bool IsCriticalProcess(uint32_t pid) {
    static auto query = reinterpret_cast<NtQueryInformationProcessFn>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));
    if (!query) return false;
    win::Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    if (!h) return false;
    constexpr ULONG kProcessBreakOnTermination = 29;
    ULONG critical = 0;
    if (query(h.Get(), kProcessBreakOnTermination, &critical, sizeof(critical), nullptr) < 0) return false;
    return critical != 0;
}

}  // namespace

bool Remediator::IsProtectedFromKill(uint32_t pid, std::string* reason) const {
    if (pid <= 4) {
        if (reason) *reason = "system process";
        return true;
    }
    if (pid == GetCurrentProcessId()) {
        if (reason) *reason = "Bastion agent";
        return true;
    }
    if (IsCriticalProcess(pid)) {
        if (reason) *reason = "critical system process (terminating it would crash Windows)";
        return true;
    }
    return false;
}

bool Remediator::KillOne(uint32_t pid, std::string* error) {
    std::string reason;
    if (IsProtectedFromKill(pid, &reason)) {
        if (error) *error = "refused: " + reason;
        return false;
    }
    constexpr uint32_t kExitCode = 0xB5710001;  // recognisable "killed by Bastion" exit code
    if (driver_.Connected()) {
        uint32_t status = 0;
        if (driver_.Kill(pid, kExitCode, &status)) return true;
        LOGD("remediation: kernel kill of %u failed (0x%08X), trying user mode", pid, status);
    }
    win::Handle h(OpenProcess(PROCESS_TERMINATE | SYNCHRONIZE, FALSE, pid));
    if (!h) {
        DWORD err = GetLastError();
        if (error) *error = err == ERROR_INVALID_PARAMETER ? "process already exited" : win::ErrorMessageA(err);
        return false;
    }
    if (!TerminateProcess(h.Get(), kExitCode)) {
        if (error) *error = win::ErrorMessageA(GetLastError());
        return false;
    }
    WaitForSingleObject(h.Get(), 2000);
    return true;
}

KillResult Remediator::Kill(uint32_t pid, bool tree) {
    KillResult result;
    std::vector<uint32_t> targets;
    if (tree) {
        targets = processes_.Descendants(pid);
        std::reverse(targets.begin(), targets.end());  // leaves first
    }
    targets.push_back(pid);
    for (uint32_t target : targets) {
        std::string err;
        if (KillOne(target, &err)) {
            result.killed.push_back(target);
        } else if (target == pid) {
            result.error = err;
        }
    }
    result.ok = std::find(result.killed.begin(), result.killed.end(), pid) != result.killed.end();
    LOGI("remediation: kill pid %u (tree=%d) -> %s%s", pid, tree ? 1 : 0, result.ok ? "ok" : "failed: ",
         result.ok ? "" : result.error.c_str());
    return result;
}

DeleteOutcome Remediator::RemoveFile(const std::wstring& path, std::string* error) {
    DWORD attrs = GetFileAttributesW(path.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return DeleteOutcome::NotFound;
    if (attrs & (FILE_ATTRIBUTE_READONLY | FILE_ATTRIBUTE_SYSTEM | FILE_ATTRIBUTE_HIDDEN))
        SetFileAttributesW(path.c_str(), FILE_ATTRIBUTE_NORMAL);

    if (::DeleteFileW(path.c_str())) return DeleteOutcome::Deleted;
    DWORD err = GetLastError();
    if (err == ERROR_FILE_NOT_FOUND || err == ERROR_PATH_NOT_FOUND) return DeleteOutcome::NotFound;

    if (err == ERROR_SHARING_VIOLATION || err == ERROR_ACCESS_DENIED || err == ERROR_USER_MAPPED_FILE) {
        // A running image cannot be deleted: stop every process using it.
        for (uint32_t pid : processes_.FindByImage(path)) KillOne(pid, nullptr);
        for (int attempt = 0; attempt < 10; ++attempt) {
            if (::DeleteFileW(path.c_str())) return DeleteOutcome::Deleted;
            err = GetLastError();
            if (err == ERROR_FILE_NOT_FOUND) return DeleteOutcome::Deleted;
            Sleep(200);
        }
    }
    if (MoveFileExW(path.c_str(), nullptr, MOVEFILE_DELAY_UNTIL_REBOOT)) {
        if (error) *error = "file is locked; it will be deleted at the next reboot";
        return DeleteOutcome::PendingReboot;
    }
    if (error) *error = win::ErrorMessageA(err);
    return DeleteOutcome::Failed;
}

}  // namespace bastion::agent
