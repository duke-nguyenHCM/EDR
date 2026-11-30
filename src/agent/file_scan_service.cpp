// Bastion Endpoint Security - synchronous on-access scanning.
#include "file_scan_service.h"

#include <fltuser.h>

#include <algorithm>
#include <chrono>
#include <cstring>

#include "../common/text.h"
#include "agent.h"
#include "driver_client.h"
#include "log.h"

namespace bastion::agent {

namespace {

// Requests carry a fixed header plus an NT path of at most 8 KB.
constexpr size_t kRequestBytes = 16 * 1024;

}  // namespace

struct FileScanService::Request {
    OVERLAPPED ov{};
    alignas(8) uint8_t buffer[sizeof(FILTER_MESSAGE_HEADER) + kRequestBytes];
};

FileScanService::FileScanService(Agent& agent) : agent_(agent) {}

FileScanService::~FileScanService() { Stop(); }

bool FileScanService::Start(std::string* error) {
    Stop();
    HANDLE port = INVALID_HANDLE_VALUE;
    HRESULT hr = FilterConnectCommunicationPort(BST_SCAN_PORT_NAME, 0, nullptr, 0, nullptr, &port);
    if (FAILED(hr)) {
        if (error) *error = "scan port: " + win::ErrorMessageA(HRESULT_CODE(hr));
        return false;
    }
    port_.Reset(port);
    unsigned hw = std::max(2u, std::thread::hardware_concurrency());
    unsigned threads = std::clamp(hw / 2, 2u, 8u);
    iocp_.Reset(CreateIoCompletionPort(port_.Get(), nullptr, 0, threads));
    if (!iocp_) {
        if (error) *error = "CreateIoCompletionPort failed: " + win::ErrorMessageA(GetLastError());
        port_.Reset();
        return false;
    }
    stopping_ = false;
    requests_.clear();
    for (unsigned i = 0; i < threads * 2; ++i) requests_.push_back(std::make_unique<Request>());
    for (unsigned i = 0; i < threads; ++i) workers_.emplace_back([this] { WorkerLoop(); });
    for (auto& r : requests_) PostRequest(r.get());
    running_ = true;
    LOGI("on-access scanning: %u workers", threads);
    return true;
}

void FileScanService::Stop() {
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
    running_ = false;
}

json FileScanService::Stats() const {
    uint64_t scanned = scanned_.load();
    return json{{"running", running_.load()},
                {"scanned", scanned},
                {"blocked", blocked_.load()},
                {"fallbacks", fallbacks_.load()},
                {"errors", errors_.load()},
                {"avgScanMs", scanned ? static_cast<double>(totalMicros_.load()) / scanned / 1000.0 : 0.0}};
}

bool FileScanService::PostRequest(Request* req) {
    std::memset(&req->ov, 0, sizeof(req->ov));
    HRESULT hr = FilterGetMessage(port_.Get(), reinterpret_cast<PFILTER_MESSAGE_HEADER>(req->buffer),
                                  static_cast<DWORD>(sizeof(req->buffer)), &req->ov);
    if (hr == HRESULT_FROM_WIN32(ERROR_IO_PENDING) || SUCCEEDED(hr)) return true;
    if (!stopping_) LOGW("on-access: FilterGetMessage failed 0x%08lX", static_cast<unsigned long>(hr));
    return false;
}

void FileScanService::WorkerLoop() {
    for (;;) {
        DWORD bytes = 0;
        ULONG_PTR key = 0;
        LPOVERLAPPED ov = nullptr;
        BOOL ok = GetQueuedCompletionStatus(iocp_.Get(), &bytes, &key, &ov, INFINITE);
        if (ov == nullptr) break;  // shutdown
        Request* req = CONTAINING_RECORD(ov, Request, ov);
        if (!ok) {
            if (!stopping_) LOGW("on-access: scan port closed (%lu)", GetLastError());
            running_ = false;
            break;
        }
        Handle(req);
        if (stopping_ || !PostRequest(req)) break;
    }
}

bool FileScanService::SendCommand(const void* in, uint32_t inSize, void* out, uint32_t outSize, uint32_t* returned) {
    DWORD ret = 0;
    HRESULT hr = FilterSendMessage(port_.Get(), const_cast<void*>(in), inSize, out, outSize, &ret);
    if (returned) *returned = ret;
    return SUCCEEDED(hr);
}

void FileScanService::Handle(Request* req) {
    auto* header = reinterpret_cast<FILTER_MESSAGE_HEADER*>(req->buffer);
    const uint8_t* payload = req->buffer + sizeof(FILTER_MESSAGE_HEADER);
    RawEvent ev;
    uint32_t verdict = BST_VERDICT_ALLOW;
    if (ParseDriverEvent(payload, kRequestBytes, ev) && ev.type == RawEvent::Type::FileScan) {
        auto policy = agent_.CurrentPolicy();
        int timeoutSec = std::max(1, static_cast<int>(policy->onAccessTimeoutMs / 1000));
        try {
            verdict = Scan(ev, timeoutSec);
        } catch (const std::exception& e) {
            ++errors_;
            LOGE("on-access: scan failed: %s", e.what());
        }
    }
    if (header->ReplyLength == 0) return;
    struct {
        FILTER_REPLY_HEADER header;
        BST_VERDICT_REPLY reply;
    } msg{};
    msg.header.Status = 0;
    msg.header.MessageId = header->MessageId;
    msg.reply.Verdict = verdict;
    HRESULT hr = FilterReplyMessage(port_.Get(), &msg.header,
                                    static_cast<DWORD>(sizeof(FILTER_REPLY_HEADER) + sizeof(BST_VERDICT_REPLY)));
    if (FAILED(hr)) LOGD("on-access: reply failed 0x%08lX (driver timed out)", static_cast<unsigned long>(hr));
}

uint32_t FileScanService::Scan(const RawEvent& request, int timeoutSec) {
    auto start = std::chrono::steady_clock::now();
    std::wstring path = agent_.paths().ToDos(request.filePath);
    if (agent_.IsExcluded(path)) return BST_VERDICT_ALLOW;

    std::vector<YaraMatch> matches;
    std::string error;
    bool scanned = ScanSection(request.scanId, timeoutSec, matches, &error);
    if (!scanned) {
        // No section (volume not registered for data scans, file locked for
        // sections): read it by path. The agent's own opens are never scanned.
        ++fallbacks_;
        scanned = agent_.yara().ScanFile(path, timeoutSec, matches, &error);
    }
    auto micros = std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now() - start);
    ++scanned_;
    totalMicros_ += static_cast<uint64_t>(micros.count());
    if (!scanned) {
        ++errors_;
        LOGD("on-access: could not scan %s: %s", text::Narrow(path).c_str(), error.c_str());
        return BST_VERDICT_ALLOW;  // fail open
    }
    if (matches.empty()) {
        // Archives open at once; their members are scanned in the background.
        if (agent_.CurrentPolicy()->archiveScanning && ArchiveScanner::LooksLikeArchiveFile(path))
            agent_.scanner().QueueFile(path, request.pid, "on-access");
        return BST_VERDICT_ALLOW;
    }

    ++blocked_;
    LOGW("on-access: blocked %s (%s)", text::Narrow(path).c_str(), matches.front().rule.c_str());
    // The open fails once we reply; delete the file afterwards.
    agent_.scanner().QueueDetection(path, std::move(matches), request.pid, "on-access", true);
    return BST_VERDICT_BLOCK;
}

bool FileScanService::ScanSection(uint64_t scanId, int timeoutSec, std::vector<YaraMatch>& matches,
                                  std::string* error) {
    BST_CMD_SCAN_SECTION cmd{};
    cmd.Header.Command = BstCmdCreateScanSection;
    cmd.Header.Size = sizeof(cmd);
    cmd.ScanId = scanId;
    BST_SCAN_SECTION_REPLY reply{};
    uint32_t returned = 0;
    if (!SendCommand(&cmd, sizeof(cmd), &reply, sizeof(reply), &returned) || returned < sizeof(reply) ||
        reply.SectionHandle == 0) {
        if (error) *error = "no scan section";
        return false;
    }
    HANDLE section = reinterpret_cast<HANDLE>(static_cast<uintptr_t>(reply.SectionHandle));
    bool ok = false;
    void* view = MapViewOfFile(section, FILE_MAP_READ, 0, 0, 0);
    if (view != nullptr) {
        MEMORY_BASIC_INFORMATION mbi{};
        size_t size = static_cast<size_t>(reply.FileSize);
        if (VirtualQuery(view, &mbi, sizeof(mbi)) != 0) size = std::min(size, static_cast<size_t>(mbi.RegionSize));
        ok = agent_.yara().ScanMemory(static_cast<const uint8_t*>(view), size, timeoutSec, matches, error);
        UnmapViewOfFile(view);
    } else if (error) {
        *error = "MapViewOfFile: " + win::ErrorMessageA(GetLastError());
    }
    // Order required by the driver: unmap, close our handle, then release.
    CloseHandle(section);
    cmd.Header.Command = BstCmdCloseScanSection;
    SendCommand(&cmd, sizeof(cmd), nullptr, 0, nullptr);
    return ok;
}

}  // namespace bastion::agent
