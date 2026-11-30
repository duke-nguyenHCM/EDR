// Bastion Endpoint Security - network and DNS telemetry (ETW).
#include "etw_network.h"

#include <ws2tcpip.h>

#include <vector>

#include "../common/text.h"
#include "etw_util.h"
#include "log.h"

namespace bastion::agent {

namespace {

// {7DD42A49-5329-4832-8DFD-43D979153A88} Microsoft-Windows-Kernel-Network
constexpr GUID kKernelNetworkProvider = {0x7dd42a49, 0x5329, 0x4832, {0x8d, 0xfd, 0x43, 0xd9, 0x79, 0x15, 0x3a, 0x88}};
// {1C95126E-7EEA-49A9-A3FE-A378B03DDB4D} Microsoft-Windows-DNS-Client
constexpr GUID kDnsClientProvider = {0x1c95126e, 0x7eea, 0x49a9, {0xa3, 0xfe, 0xa3, 0x78, 0xb0, 0x3d, 0xdb, 0x4d}};
constexpr wchar_t kSessionName[] = L"BastionNetworkSensor";

// Kernel-Network TCP events and keywords.
constexpr USHORT kTcpConnectV4 = 12;
constexpr USHORT kTcpAcceptV4 = 15;
constexpr USHORT kTcpConnectV6 = 28;
constexpr USHORT kTcpAcceptV6 = 31;
constexpr ULONGLONG kKeywordIpv4 = 0x10;
constexpr ULONGLONG kKeywordIpv6 = 0x20;
// DNS-Client: query completed.
constexpr USHORT kDnsQueryCompleted = 3008;

struct PropertiesBuffer {
    EVENT_TRACE_PROPERTIES props;
    wchar_t name[64];
};

void InitProperties(PropertiesBuffer& buf) {
    ZeroMemory(&buf, sizeof(buf));
    buf.props.Wnode.BufferSize = sizeof(buf);
    buf.props.Wnode.Flags = WNODE_FLAG_TRACED_GUID;
    buf.props.Wnode.ClientContext = 1;
    buf.props.LogFileMode = EVENT_TRACE_REAL_TIME_MODE;
    buf.props.FlushTimer = 1;
    buf.props.LoggerNameOffset = offsetof(PropertiesBuffer, name);
}

// EVENT_FILTER_EVENT_ID and EVENT_FILTER_TYPE_EVENT_ID (evntprov.h, Windows
// 8.1 SDK); defined here because older SDK and MinGW headers lack them.
struct EventIdFilter {
    BOOLEAN FilterIn;
    UCHAR Reserved;
    USHORT Count;
    USHORT Events[1];
};
constexpr ULONG kFilterTypeEventId = 0x80000200;

// Enables a provider for the given event IDs only (Windows 8.1+).
ULONG EnableEventIds(TRACEHANDLE session, const GUID& provider, ULONGLONG keywords, const std::vector<USHORT>& ids) {
    std::vector<BYTE> filter(offsetof(EventIdFilter, Events) + ids.size() * sizeof(USHORT));
    auto* f = reinterpret_cast<EventIdFilter*>(filter.data());
    f->FilterIn = TRUE;
    f->Reserved = 0;
    f->Count = static_cast<USHORT>(ids.size());
    for (size_t i = 0; i < ids.size(); ++i) f->Events[i] = ids[i];
    EVENT_FILTER_DESCRIPTOR desc{};
    desc.Ptr = reinterpret_cast<ULONGLONG>(filter.data());
    desc.Size = static_cast<ULONG>(filter.size());
    desc.Type = kFilterTypeEventId;
    ENABLE_TRACE_PARAMETERS params{};
    params.Version = ENABLE_TRACE_PARAMETERS_VERSION_2;
    params.EnableFilterDesc = &desc;
    params.FilterDescCount = 1;
    return EnableTraceEx2(session, &provider, EVENT_CONTROL_CODE_ENABLE_PROVIDER, TRACE_LEVEL_INFORMATION, keywords, 0,
                          0, &params);
}

std::wstring Ipv4(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 4) return {};
    wchar_t buf[16];
    swprintf(buf, 16, L"%u.%u.%u.%u", data[0], data[1], data[2], data[3]);  // network byte order
    return buf;
}

std::wstring Ipv6(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 16) return {};
    IN6_ADDR addr;
    std::memcpy(&addr, data.data(), 16);
    wchar_t buf[64];
    if (!InetNtopW(AF_INET6, &addr, buf, 64)) return {};
    return buf;
}

uint16_t Port(PEVENT_RECORD record, const wchar_t* name) {
    uint16_t raw = GetU16(record, name);
    return static_cast<uint16_t>((raw >> 8) | (raw << 8));  // network byte order
}

}  // namespace

EtwNetworkMonitor::~EtwNetworkMonitor() { Stop(); }

bool EtwNetworkMonitor::Start(bool network, bool dns, Callback cb, std::string* error) {
    Stop();
    if (!network && !dns) return true;
    callback_ = std::move(cb);

    PropertiesBuffer buf;
    InitProperties(buf);
    ULONG rc = StartTraceW(&session_, kSessionName, &buf.props);
    if (rc == ERROR_ALREADY_EXISTS) {
        InitProperties(buf);
        ControlTraceW(0, kSessionName, &buf.props, EVENT_TRACE_CONTROL_STOP);
        InitProperties(buf);
        rc = StartTraceW(&session_, kSessionName, &buf.props);
    }
    if (rc != ERROR_SUCCESS) {
        if (error) *error = "StartTrace failed: " + win::ErrorMessageA(rc);
        return false;
    }
    if (network) {
        rc = EnableEventIds(session_, kKernelNetworkProvider, kKeywordIpv4 | kKeywordIpv6,
                            {kTcpConnectV4, kTcpAcceptV4, kTcpConnectV6, kTcpAcceptV6});
        if (rc != ERROR_SUCCESS) LOGW("etw: network telemetry unavailable: %s", win::ErrorMessageA(rc).c_str());
    }
    if (dns) {
        rc = EnableEventIds(session_, kDnsClientProvider, 0, {kDnsQueryCompleted});
        if (rc != ERROR_SUCCESS) LOGW("etw: DNS telemetry unavailable: %s", win::ErrorMessageA(rc).c_str());
    }

    EVENT_TRACE_LOGFILEW log{};
    log.LoggerName = const_cast<LPWSTR>(kSessionName);
    log.ProcessTraceMode = PROCESS_TRACE_MODE_REAL_TIME | PROCESS_TRACE_MODE_EVENT_RECORD;
    log.EventRecordCallback = &EtwNetworkMonitor::OnEventRecord;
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
        if (status != ERROR_SUCCESS && status != ERROR_CANCELLED) LOGW("etw: network ProcessTrace ended with %lu", status);
        running_ = false;
    });
    LOGI("etw: network telemetry %s, DNS telemetry %s", network ? "on" : "off", dns ? "on" : "off");
    return true;
}

void EtwNetworkMonitor::Stop() {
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

void WINAPI EtwNetworkMonitor::OnEventRecord(PEVENT_RECORD record) {
    auto* self = static_cast<EtwNetworkMonitor*>(record->UserContext);
    if (self) self->Handle(record);
}

void EtwNetworkMonitor::Handle(PEVENT_RECORD record) {
    USHORT id = record->EventHeader.EventDescriptor.Id;
    try {
        if (IsEqualGUID(record->EventHeader.ProviderId, kKernelNetworkProvider)) {
            if (id == kTcpConnectV4 || id == kTcpAcceptV4) HandleTcp(record, id == kTcpConnectV4, false);
            else if (id == kTcpConnectV6 || id == kTcpAcceptV6) HandleTcp(record, id == kTcpConnectV6, true);
        } else if (IsEqualGUID(record->EventHeader.ProviderId, kDnsClientProvider) && id == kDnsQueryCompleted) {
            HandleDns(record);
        }
    } catch (const std::exception& e) {
        LOGD("etw: network event failed: %s", e.what());
    }
}

void EtwNetworkMonitor::HandleTcp(PEVENT_RECORD record, bool connect, bool ipv6) {
    RawEvent ev;
    ev.type = RawEvent::Type::Network;
    ev.fromDriver = false;
    ev.pid = GetU32(record, L"PID");
    if (ev.pid == 0) ev.pid = record->EventHeader.ProcessId;
    ev.protocol = L"tcp";
    ev.initiated = connect;
    ev.ipv6 = ipv6;
    // Kernel-Network reports from the local stack's view: saddr is the local
    // endpoint, daddr the remote one, for connects and accepts alike.
    ev.localIp = ipv6 ? Ipv6(record, L"saddr") : Ipv4(record, L"saddr");
    ev.remoteIp = ipv6 ? Ipv6(record, L"daddr") : Ipv4(record, L"daddr");
    ev.localPort = Port(record, L"sport");
    ev.remotePort = Port(record, L"dport");
    if (ev.remoteIp.empty()) return;
    if (callback_) callback_(std::move(ev));
}

void EtwNetworkMonitor::HandleDns(PEVENT_RECORD record) {
    RawEvent ev;
    ev.type = RawEvent::Type::Dns;
    ev.fromDriver = false;
    ev.pid = record->EventHeader.ProcessId;
    ev.queryName = GetString(record, L"QueryName");
    ev.queryStatus = GetU32(record, L"QueryStatus");
    ev.queryResults = GetString(record, L"QueryResults");
    if (ev.queryName.empty()) return;
    if (callback_) callback_(std::move(ev));
}

}  // namespace bastion::agent
