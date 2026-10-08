// Bastion Endpoint Security - ETW process sensor (degraded mode).
#include "etw_monitor.h"

#include <evntcons.h>
#include <tdh.h>

#include <vector>

#include "log.h"

#ifdef _MSC_VER
#pragma comment(lib, "tdh.lib")
#pragma comment(lib, "advapi32.lib")
#endif

namespace bastion::agent {

namespace {

// {22FB2CD6-0E7B-422B-A0C7-2FAD1FD0E716} Microsoft-Windows-Kernel-Process
constexpr GUID kKernelProcessProvider = {0x22fb2cd6, 0x0e7b, 0x422b, {0xa0, 0xc7, 0x2f, 0xad, 0x1f, 0xd0, 0xe7, 0x16}};
constexpr ULONGLONG kKeywordProcess = 0x10;
constexpr wchar_t kSessionName[] = L"BastionProcessSensor";

struct PropertiesBuffer {
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
};

void InitProperties(PropertiesBuffer& buf) {
    ZeroMemory(&buf, sizeof(buf));
    buf.props.Wnode.BufferSize = sizeof(buf);
    buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buf.props.Wnode.ClientContext = 1;  // QPC timestamps
    buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    buf.props.FlushTimer = 1;
    buf.props.LoggerNameOffset = offsetof(PropertiesBuffer, name);
}

bool GetProperty(PEVENT_RECORD record, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(name);
    desc.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(record, 0, nullptr, 1, &desc, &size) != ERROR_SUCCESS || size == 0) return false;
    out.resize(size);
    return TdhGetProperty(record, 0, nullptr, 1, &desc, size, out.data()) == ERROR_SUCCESS;
}

uint32_t GetU32(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 4) return 0;
    uint32_t v;
    memcpy(&v, data.data(), 4);
    return v;
}

int64_t GetI64(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 8) return 0;
    int64_t v;
    memcpy(&v, data.data(), 8);
    return v;
}

std::wstring GetString(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 2) return {};
    std::wstring s(reinterpret_cast<const wchar_t*>(data.data()), data.size() / sizeof(wchar_t));
    while (!s.empty() && s.back() == L'\0') s.pop_back();
    return s;
}

using NtQueryInformationProcessFn = LONG(NTAPI*)(HANDLE, ULONG, PVOID, ULONG, PULONG);

}  // namespace

std::wstring EtwProcessMonitor::QueryCommandLine(HANDLE process) {
    static auto fn = reinterpret_cast<NtQueryInformationProcessFn>(
        reinterpret_cast<void*>(GetProcAddress(GetModuleHandleW(L"ntdll.dll"), "NtQueryInformationProcess")));
    if (!fn) return {};
    constexpr ULONG kProcessCommandLineInformation = 60;  // Windows 8.1+
    ULONG size = 0;
    fn(process, kProcessCommandLineInformation, nullptr, 0, &size);
    if (size == 0 || size > (1u << 20)) return {};
    std::vector<BYTE> buf(size);
    if (fn(process, kProcessCommandLineInformation, buf.data(), size, &size) < 0) return {};
    struct UnicodeString {
        USHORT Length;
        USHORT MaximumLength;
        PWSTR Buffer;
    };
    auto* us = reinterpret_cast<UnicodeString*>(buf.data());
    if (!us->Buffer || us->Length == 0) return {};
    return std::wstring(us->Buffer, us->Length / sizeof(wchar_t));
}

EtwProcessMonitor::~EtwProcessMonitor() { Stop(); }

bool EtwProcessMonitor::Start(Callback cb, std::string* error) {
    Stop();
    callback_ = std::move(cb);

    PropertiesBuffer buf;
    InitProperties(buf);
    ULONG rc = StartTraceW(&session_, kSessionName, &buf.props);
    if (rc == ERROR_ALREADY_EXISTS) {
        // Stale session from a previous agent instance.
        InitProperties(buf);
        ControlTraceW(0, kSessionName, &buf.props, EVENT_TRACE_CONTROL_STOP);
        InitProperties(buf);
        rc = StartTraceW(&session_, kSessionName, &buf.props);
    }
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "StartTrace failed: " + win::ErrorMessageA(rc);
        return false;
    }
    rc = EnableTraceEx2(session_, &kKernelProcessProvider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION,
                        kKeywordProcess, 0, 0, nullptr);
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "EnableTraceEx2 failed: " + win::ErrorMessageA(rc);
        Stop();
        return false;
    }

    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<LPWSTR>(kSessionName);
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = &EtwProcessMonitor::OnEventRecord;
    log.Context = this;
    trace_ = OpenTraceW(&log);
    if (trace_ == INVALID_PROCESSTRACE_HANDLE) {
        if (error) *error = "OpenTrace failed: " + win::ErrorMessageA(GetLastError());
        Stop();
        return false;
    }
    running_ = true;
    thread_ = std::thread([this] {
        TRACEHANDLE handle = trace_;
        ULONG status = ProcessTrace(&handle, 1, nullptr, nullptr);
        if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) LOGW("etw: ProcessTrace ended with %lu", status);
        running_ = false;
    });
    LOGI("etw: degraded-mode process sensor started");
    return true;
}

void EtwProcessMonitor::Stop() {
    if (session_) {
        PropertiesBuffer buf;
        InitProperties(buf);
        ControlTraceW(session_, nullptr, &buf.props, EVENT_TRACE_CONTROL_STOP);
        session_ = 0;
    }
    if (trace_ != INVALID_PROCESSTRACE_HANDLE) {
        CloseTrace(trace_);
        trace_ = INVALID_PROCESSTRACE_HANDLE;
    }
    if (thread_.joinable()) thread_.join();
    running_ = false;
}

void WINAPI EtwProcessMonitor::OnEventRecord(PEVENT_RECORD record) {
    auto* self = static_cast<EtwProcessMonitor*>(record->UserContext);
    if (self) self->Handle(record);
}

void EtwProcessMonitor::Handle(PEVENT_RECORD record) {
    if (!IsEqualGUID(record->EventHeader.ProviderId, kKernelProcessProvider)) return;
    USHORT id = record->EventHeader.EventDescriptor.Id;
    RawEvent ev;
    ev.fromDriver = false;
    ev.timestamp = 0;
    FILETIME now;
    GetSystemTimeAsFileTime(&now);
    ev.timestamp = (static_cast<int64_t>(now.dwHighDateTime) << 32) | now.dwLowDateTime;

    if (id == 1) {  // ProcessStart
        ev.type = RawEvent::Type::ProcessCreate;
        ev.pid = GetU32(record, L"ProcessID");
        ev.ppid = GetU32(record, L"ParentProcessID");
        ev.creatorPid = record->EventHeader.ProcessId;
        ev.sessionId = GetU32(record, L"SessionID");
        ev.createTime = GetI64(record, L"CreateTime");
        ev.image = GetString(record, L"ImageName");

        win::Handle process(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ev.pid));
        if (process) {
            ev.commandLine = QueryCommandLine(process.Get());
            HANDLE token = nullptr;
            if (OpenProcessToken(process.Get(), TOKEN_QUERY, &token)) {
                alignas(8) BYTE buffer[sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE];
                DWORD len = 0;
                if (GetTokenInformation(token, TokenUser, buffer, sizeof(buffer), &len)) {
                    PSID sid = reinterpret_cast<TOKEN_USER*>(buffer)->User.Sid;
                    DWORD sidLen = GetLengthSid(sid);
                    ev.sid.assign(static_cast<BYTE*>(sid), static_cast<BYTE*>(sid) + sidLen);
                }
                if (GetTokenInformation(token, TokenIntegrityLevel, buffer, sizeof(buffer), &len)) {
                    PSID sid = reinterpret_cast<TOKEN_MANDATORY_LABEL*>(buffer)->Label.Sid;
                    UCHAR count = *GetSidSubAuthorityCount(sid);
                    if (count) ev.integrityRid = *GetSidSubAuthority(sid, count - 1);
                }
                TOKEN_STATISTICS stats{};
                if (GetTokenInformation(token, TokenStatistics, &stats, sizeof(stats), &len))
                    ev.logonId = (static_cast<uint64_t>(static_cast<uint32_t>(stats.AuthenticationId.HighPart)) << 32) |
                                 stats.AuthenticationId.LowPart;
                CloseHandle(token);
            }
        }
    } else if (id == 2) {  // ProcessStop
        ev.type = RawEvent::Type::ProcessExit;
        ev.pid = GetU32(record, L"ProcessID");
        ev.createTime = GetI64(record, L"CreateTime");
    } else {
        return;
    }
    if (callback_) callback_(std::move(ev));
}

}  // namespace bastion::agent
