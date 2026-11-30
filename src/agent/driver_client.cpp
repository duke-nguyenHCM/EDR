// Bastion Endpoint Security - user-mode side of the kernel communication port.
#include "driver_client.h"

#include <fltuser.h>

#include <cstring>

#include "log.h"

#ifdef _MSC_VER
#pragma comment(lib, "fltlib.lib")
#endif

namespace bastion::agent {

namespace {

constexpr int kOutstandingRequests = 8;
constexpr int kWorkerThreads = 4;

// Copies a UTF-16 string at (offset, length) if it lies inside the message.
bool ReadString(const uint8_t* base, size_t size, uint32_t offset, uint32_t length, std::wstring& out) {
    out.clear();
    if (length == 0) return true;
    if (offset > size || length > size - offset || (length % 2) != 0) return false;
    out.resize(length / 2);
    std::memcpy(out.data(), base + offset, length);
    return true;
}

}  // namespace

struct DriverClient::Request {
    OVERLAPPED ov{};
    // FILTER_MESSAGE_HEADER followed by the event (8-byte aligned).
    alignas(8) uint8_t buffer[sizeof(FILTER_MESSAGE_HEADER) + BST_MAX_MESSAGE_SIZE];
};

bool ParseDriverEvent(const uint8_t* data, size_t size, RawEvent& ev) {
    if (size < sizeof(BST_EVENT_HEADER)) return false;
    BST_EVENT_HEADER header;
    std::memcpy(&header, data, sizeof(header));
    if (header.Size < sizeof(BST_EVENT_HEADER) || header.Size > size) return false;
    size = header.Size;
    ev.sequence = header.Sequence;
    ev.timestamp = header.Timestamp;
    ev.fromDriver = true;

    switch (header.Type) {
        case BstEventProcessCreate: {
            if (size < sizeof(BST_PROCESS_CREATE_EVENT)) return false;
            BST_PROCESS_CREATE_EVENT pc;
            std::memcpy(&pc, data, sizeof(pc));
            ev.type = RawEvent::Type::ProcessCreate;
            ev.pid = pc.ProcessId;
            ev.ppid = pc.ParentProcessId;
            ev.creatorPid = pc.CreatorProcessId;
            ev.sessionId = pc.SessionId;
            ev.integrityRid = pc.IntegrityRid;
            ev.flags = pc.Flags;
            ev.createTime = pc.CreateTime;
            ev.logonId = pc.LogonId;
            if (!ReadString(data, size, pc.ImageOffset, pc.ImageLength, ev.image)) return false;
            if (!ReadString(data, size, pc.CommandLineOffset, pc.CommandLineLength, ev.commandLine)) return false;
            if (!ReadString(data, size, pc.ParentImageOffset, pc.ParentImageLength, ev.parentImage)) return false;
            if (pc.UserSidLength != 0) {
                if (pc.UserSidOffset > size || pc.UserSidLength > size - pc.UserSidOffset ||
                    pc.UserSidLength > BST_MAX_SID_BYTES)
                    return false;
                ev.sid.assign(data + pc.UserSidOffset, data + pc.UserSidOffset + pc.UserSidLength);
            }
            return true;
        }
        case BstEventProcessExit: {
            if (size < sizeof(BST_PROCESS_EXIT_EVENT)) return false;
            BST_PROCESS_EXIT_EVENT pe;
            std::memcpy(&pe, data, sizeof(pe));
            ev.type = RawEvent::Type::ProcessExit;
            ev.pid = pe.ProcessId;
            ev.createTime = pe.CreateTime;
            return true;
        }
        case BstEventTamper: {
            if (size < sizeof(BST_TAMPER_EVENT)) return false;
            BST_TAMPER_EVENT te;
            std::memcpy(&te, data, sizeof(te));
            ev.type = RawEvent::Type::Tamper;
            ev.tamperKind = te.Kind;
            ev.sourcePid = te.SourceProcessId;
            ev.targetPid = te.TargetProcessId;
            ev.access = te.DesiredAccess;
            return ReadString(data, size, te.TargetOffset, te.TargetLength, ev.target);
        }
        case BstEventFileScan: {
            if (size < sizeof(BST_FILE_SCAN_EVENT)) return false;
            BST_FILE_SCAN_EVENT fs;
            std::memcpy(&fs, data, sizeof(fs));
            ev.type = RawEvent::Type::FileScan;
            ev.scanId = fs.ScanId;
            ev.fileSize = fs.FileSize;
            ev.scanReason = fs.Reason;
            ev.scanFlags = fs.Flags;
            ev.pid = fs.ProcessId;
            return ReadString(data, size, fs.PathOffset, fs.PathLength, ev.filePath) && !ev.filePath.empty();
        }
        case BstEventImageLoad: {
            if (size < sizeof(BST_IMAGE_LOAD_EVENT)) return false;
            BST_IMAGE_LOAD_EVENT il;
            std::memcpy(&il, data, sizeof(il));
            ev.type = RawEvent::Type::ImageLoad;
            ev.pid = il.ProcessId;
            ev.flags = il.Flags;
            ev.imageBase = il.ImageBase;
            ev.imageSize = il.ImageSize;
            ev.signatureLevel = il.SignatureLevel;
            return ReadString(data, size, il.PathOffset, il.PathLength, ev.filePath) && !ev.filePath.empty();
        }
        case BstEventRemoteThread: {
            if (size < sizeof(BST_REMOTE_THREAD_EVENT)) return false;
            BST_REMOTE_THREAD_EVENT rt;
            std::memcpy(&rt, data, sizeof(rt));
            ev.type = RawEvent::Type::RemoteThread;
            ev.sourcePid = rt.SourceProcessId;
            ev.targetPid = rt.TargetProcessId;
            ev.startAddress = rt.StartAddress;
            return true;
        }
        case BstEventProcessAccess: {
            if (size < sizeof(BST_PROCESS_ACCESS_EVENT)) return false;
            BST_PROCESS_ACCESS_EVENT pa;
            std::memcpy(&pa, data, sizeof(pa));
            ev.type = RawEvent::Type::ProcessAccess;
            ev.sourcePid = pa.SourceProcessId;
            ev.targetPid = pa.TargetProcessId;
            ev.access = pa.DesiredAccess;
            ev.flags = pa.Flags;
            return true;
        }
        case BstEventFileActivity: {
            if (size < sizeof(BST_FILE_ACTIVITY_EVENT)) return false;
            BST_FILE_ACTIVITY_EVENT fa;
            std::memcpy(&fa, data, sizeof(fa));
            ev.type = RawEvent::Type::FileActivity;
            ev.kind = fa.Kind;
            ev.pid = fa.ProcessId;
            return ReadString(data, size, fa.PathOffset, fa.PathLength, ev.filePath) &&
                   ReadString(data, size, fa.SourceOffset, fa.SourceLength, ev.sourcePath) && !ev.filePath.empty();
        }
        case BstEventRegistry: {
            if (size < sizeof(BST_REGISTRY_EVENT)) return false;
            BST_REGISTRY_EVENT re;
            std::memcpy(&re, data, sizeof(re));
            ev.type = RawEvent::Type::Registry;
            ev.kind = re.Kind;
            ev.pid = re.ProcessId;
            ev.regType = re.ValueType;
            ev.regDataSize = re.DataSize;
            if (!ReadString(data, size, re.KeyOffset, re.KeyLength, ev.regKey) ||
                !ReadString(data, size, re.ValueOffset, re.ValueLength, ev.regValue))
                return false;
            if (re.DataLength != 0) {
                if (re.DataOffset > size || re.DataLength > size - re.DataOffset || re.DataLength > BST_MAX_REGISTRY_DATA)
                    return false;
                ev.regData.assign(data + re.DataOffset, data + re.DataOffset + re.DataLength);
            }
            return !ev.regKey.empty();
        }
        default:
            return false;
    }
}

DriverClient::DriverClient() = default;

DriverClient::~DriverClient() { Disconnect(); }

bool DriverClient::Connect(std::string* error) {
    Disconnect();
    HANDLE port = INVALID_HANDLE_VALUE;
    HRESULT hr = FilterConnectCommunicationPort(BST_PORT_NAME, 0, nullptr, 0, nullptr, &port);
    if (FAILED(hr)) {
        if (error) {
            if (hr == HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND))
                *error = "kernel driver is not loaded";
            else if (hr == HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED) || hr == E_ACCESSDENIED)
                *error = "kernel driver rejected this process (untrusted agent image)";
            else
                *error = "FilterConnectCommunicationPort failed: " + win::ErrorMessageA(HRESULT_CODE(hr));
        }
        return false;
    }
    port_.Reset(port);
    iocp_.Reset(CreateIoCompletionPort(port_.Get(), nullptr, 0, kWorkerThreads));
    if (!iocp_) {
        if (error) *error = "CreateIoCompletionPort failed: " + win::ErrorMessageA(GetLastError());
        port_.Reset();
        return false;
    }
    connected_ = true;
    return true;
}

void DriverClient::Start(EventCallback onEvent, VerdictCallback onVerdict, std::function<void()> onDisconnect) {
    onEvent_ = std::move(onEvent);
    onVerdict_ = std::move(onVerdict);
    onDisconnect_ = std::move(onDisconnect);
    stopping_ = false;
    requests_.clear();
    for (int i = 0; i < kOutstandingRequests; ++i) requests_.push_back(std::make_unique<Request>());
    activeWorkers_ = kWorkerThreads;
    for (int i = 0; i < kWorkerThreads; ++i) workers_.emplace_back([this] { WorkerLoop(); });
    for (auto& r : requests_) PostRequest(r.get());
}

bool DriverClient::PostRequest(Request* req) {
    std::memset(&req->ov, 0, sizeof(req->ov));
    HRESULT hr = FilterGetMessage(port_.Get(), reinterpret_cast<PFILTER_MESSAGE_HEADER>(req->buffer),
                                  static_cast<DWORD>(sizeof(req->buffer)), &req->ov);
    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING) || SUCCEEDED(hr)) return true;
    LOGW("driver: FilterGetMessage failed 0x%08lX", static_cast<unsigned long>(hr));
    return false;
}

void DriverClient::WorkerLoop() {
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = nullptr;
        BOOL ok = GetQueuedCompletionStatus(iocp_.Get(), &bytes, &key, &ov, INFINITE);
        if (ov == nullptr) {
            if (!ok && !stopping_) LOGW("driver: completion port failure %lu", GetLastError());
            break;  // shutdown packet or port closed
        }
        Request* req = CONTAINING_RECORD(ov, Request, ov);
        if (!ok) {
            DWORD err = GetLastError();
            if (!stopping_) LOGW("driver: message receive failed (%lu), connection lost", err);
            break;
        }
        Dispatch(req);
        if (stopping_ || !PostRequest(req)) break;
    }
    if (--activeWorkers_ == 0) {
        bool unexpected = !stopping_;
        connected_ = false;
        if (unexpected && onDisconnect_) onDisconnect_();
    }
}

void DriverClient::Dispatch(Request* req) {
    auto* header = reinterpret_cast<FILTER_MESSAGE_HEADER*>(req->buffer);
    const uint8_t* payload = req->buffer + sizeof(FILTER_MESSAGE_HEADER);
    RawEvent ev;
    bool parsed = ParseDriverEvent(payload, BST_MAX_MESSAGE_SIZE, ev);
    bool wantsReply = header->ReplyLength != 0;

    if (wantsReply) {
        uint32_t verdict = BST_VERDICT_ALLOW;
        if (parsed && ev.type == RawEvent::Type::ProcessCreate && onVerdict_) {
            try {
                verdict = onVerdict_(std::move(ev));
            } catch (const std::exception& e) {
                LOGE("driver: verdict handler threw: %s", e.what());
            }
        }
        struct {
            FILTER_REPLY_HEADER header;
            BST_VERDICT_REPLY reply;
        } msg{};
        msg.header.Status = 0;
        msg.header.MessageId = header->MessageId;
        msg.reply.Verdict = verdict;
        HRESULT hr = FilterReplyMessage(port_.Get(), &msg.header,
                                        static_cast<DWORD>(sizeof(FILTER_REPLY_HEADER) + sizeof(BST_VERDICT_REPLY)));
        if (FAILED(hr)) {
            // The driver gave up waiting (timeout). It re-delivers the event
            // asynchronously flagged BST_PROC_FLAG_VERDICT_TIMEOUT.
            LOGD("driver: verdict reply failed 0x%08lX", static_cast<unsigned long>(hr));
        }
        return;
    }
    if (!parsed) {
        LOGW("driver: dropped malformed message");
        return;
    }
    if (onEvent_) {
        try {
            onEvent_(std::move(ev));
        } catch (const std::exception& e) {
            LOGE("driver: event handler threw: %s", e.what());
        }
    }
}

void DriverClient::Disconnect() {
    stopping_ = true;
    if (port_) {
        CancelIoEx(port_.Get(), nullptr);
        port_.Reset();
    }
    if (iocp_) {
        for (size_t i = 0; i < workers_.size(); ++i) PostQueuedCompletionStatus(iocp_.Get(), 0, 0, nullptr);
    }
    for (auto& t : workers_)
        if (t.joinable()) t.join();
    workers_.clear();
    iocp_.Reset();
    requests_.clear();
    connected_ = false;
}

bool DriverClient::Send(const void* in, uint32_t inSize, void* out, uint32_t outSize, uint32_t* returned, HRESULT* hrOut) {
    std::lock_guard<std::mutex> lock(sendMu_);
    if (!port_) return false;
    DWORD ret = 0;
    HRESULT hr = FilterSendMessage(port_.Get(), const_cast<void*>(in), inSize, out, outSize, &ret);
    if (returned) *returned = ret;
    if (hrOut) *hrOut = hr;
    if (FAILED(hr)) {
        LOGD("driver: FilterSendMessage failed 0x%08lX", static_cast<unsigned long>(hr));
        return false;
    }
    return true;
}

bool DriverClient::Hello(BST_HELLO_REPLY& reply) {
    BST_CMD_HELLO cmd{};
    cmd.Header.Command = BstCmdHello;
    cmd.Header.Size = sizeof(cmd);
    cmd.ProtocolVersion = BST_PROTOCOL_VERSION;
    uint32_t ret = 0;
    return Send(&cmd, sizeof(cmd), &reply, sizeof(reply), &ret) && ret >= sizeof(reply);
}

bool DriverClient::SetProtection(uint32_t flags, bool persist) {
    BST_CMD_SET_PROTECTION cmd{};
    cmd.Header.Command = BstCmdSetProtection;
    cmd.Header.Size = sizeof(cmd);
    cmd.Flags = flags;
    cmd.Persist = persist ? 1 : 0;
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::SetVerdictMode(bool enabled, uint32_t timeoutMs) {
    BST_CMD_SET_VERDICT_MODE cmd{};
    cmd.Header.Command = BstCmdSetVerdictMode;
    cmd.Header.Size = sizeof(cmd);
    cmd.Enabled = enabled ? 1 : 0;
    cmd.TimeoutMs = timeoutMs;
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::Kill(uint32_t pid, uint32_t exitCode, uint32_t* ntStatus) {
    BST_CMD_KILL_PROCESS cmd{};
    cmd.Header.Command = BstCmdKillProcess;
    cmd.Header.Size = sizeof(cmd);
    cmd.ProcessId = pid;
    cmd.ExitCode = exitCode;
    HRESULT hr = S_OK;
    bool ok = Send(&cmd, sizeof(cmd), nullptr, 0, nullptr, &hr);
    if (ntStatus) *ntStatus = static_cast<uint32_t>(hr);
    return ok;
}

bool DriverClient::ProtectProcess(uint32_t pid, bool protect) {
    BST_CMD_PROTECT_PROCESS cmd{};
    cmd.Header.Command = BstCmdProtectProcess;
    cmd.Header.Size = sizeof(cmd);
    cmd.ProcessId = pid;
    cmd.Protect = protect ? 1 : 0;
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::SetScanMode(uint32_t flags, uint32_t timeoutMs, uint32_t maxSyncSizeMB) {
    BST_CMD_SET_SCAN_MODE cmd{};
    cmd.Header.Command = BstCmdSetScanMode;
    cmd.Header.Size = sizeof(cmd);
    cmd.Flags = flags;
    cmd.TimeoutMs = timeoutMs;
    cmd.MaxSyncSizeMB = maxSyncSizeMB;
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::SetScanGeneration(uint32_t generation) {
    BST_CMD_SET_SCAN_GENERATION cmd{};
    cmd.Header.Command = BstCmdSetScanGeneration;
    cmd.Header.Size = sizeof(cmd);
    cmd.Generation = generation;
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::SetTelemetry(uint32_t flags, const std::vector<uint32_t>& watchedPids) {
    BST_CMD_SET_TELEMETRY cmd{};
    cmd.Header.Command = BstCmdSetTelemetry;
    cmd.Header.Size = sizeof(cmd);
    cmd.Flags = flags;
    for (size_t i = 0; i < watchedPids.size() && i < BST_MAX_WATCHED_PIDS; ++i) cmd.WatchedPids[i] = watchedPids[i];
    return Send(&cmd, sizeof(cmd), nullptr, 0, nullptr);
}

bool DriverClient::GetStats(BST_DRIVER_STATS& stats) {
    BST_COMMAND_HEADER cmd{};
    cmd.Command = BstCmdGetStats;
    cmd.Size = sizeof(cmd);
    uint32_t ret = 0;
    return Send(&cmd, sizeof(cmd), &stats, sizeof(stats), &ret) && ret >= sizeof(stats);
}

}  // namespace bastion::agent
