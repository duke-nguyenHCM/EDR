// Bastion Endpoint Security - user-mode side of the kernel communication port.
#pragma once

#include "../common/winutil.h"

#include <atomic>
#include <functional>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../common/bastion_protocol.h"
#include "raw_event.h"

namespace bastion::agent {

class DriverClient {
public:
    using EventCallback = std::function<void(RawEvent&&)>;
    // Synchronous verdict for a process-create event; returns BST_VERDICT_*.
    using VerdictCallback = std::function<uint32_t(RawEvent&&)>;

    DriverClient();
    ~DriverClient();

    bool Connect(std::string* error);
    void Start(EventCallback onEvent, VerdictCallback onVerdict, std::function<void()> onDisconnect);
    void Disconnect();
    bool Connected() const { return connected_.load(); }

    bool Hello(BST_HELLO_REPLY& reply);
    bool SetProtection(uint32_t flags, bool persist);
    bool SetVerdictMode(bool enabled, uint32_t timeoutMs);
    bool Kill(uint32_t pid, uint32_t exitCode, uint32_t* ntStatus);
    bool ProtectProcess(uint32_t pid, bool protect);
    bool GetStats(BST_DRIVER_STATS& stats);
    bool SetScanMode(uint32_t flags, uint32_t timeoutMs, uint32_t maxSyncSizeMB);
    bool SetScanGeneration(uint32_t generation);
    bool SetTelemetry(uint32_t flags, const std::vector<uint32_t>& watchedPids);

private:
    struct Request;
    bool Send(const void* in, uint32_t inSize, void* out, uint32_t outSize, uint32_t* returned, HRESULT* hr = nullptr);
    bool PostRequest(Request* req);
    void WorkerLoop();
    void Dispatch(Request* req);

    win::Handle port_;
    win::Handle iocp_;
    std::vector<std::unique_ptr<Request>> requests_;
    std::vector<std::thread> workers_;
    std::atomic<bool> connected_{false};
    std::atomic<bool> stopping_{false};
    std::atomic<int> activeWorkers_{0};
    EventCallback onEvent_;
    VerdictCallback onVerdict_;
    std::function<void()> onDisconnect_;
    std::mutex sendMu_;
};

// Parses a driver message into a RawEvent. Returns false for malformed input.
bool ParseDriverEvent(const uint8_t* data, size_t size, RawEvent& out);

}  // namespace bastion::agent
