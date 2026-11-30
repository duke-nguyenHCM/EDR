// Bastion Endpoint Security - synchronous on-access scanning.
//
// The kernel sensor holds an open of a file whose content has no current
// verdict and asks for one on its scan port (BST_SCAN_PORT_NAME). This
// service answers those requests on a small thread pool: it obtains a
// read-only section for the file from the driver (no reopen, no sharing
// violations), scans the mapped view with YARA and replies allow or block.
// Blocked files are then deleted in the background (ScanManager).
#pragma once

#include "../common/winutil.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <memory>
#include <string>
#include <thread>
#include <vector>

#include "../common/bastion_protocol.h"
#include "raw_event.h"
#include "yara_engine.h"

namespace bastion::agent {

class Agent;
using json = nlohmann::json;

class FileScanService {
public:
    explicit FileScanService(Agent& agent);
    ~FileScanService();

    // Connects to the driver's scan port. Requires the main port to be held
    // by this process already.
    bool Start(std::string* error);
    void Stop();
    bool Running() const { return running_.load(); }
    json Stats() const;

private:
    struct Request;
    bool PostRequest(Request* req);
    void WorkerLoop();
    void Handle(Request* req);
    uint32_t Scan(const RawEvent& request, int timeoutSec);
    bool ScanSection(uint64_t scanId, int timeoutSec, std::vector<YaraMatch>& matches, std::string* error);
    bool SendCommand(const void* in, uint32_t inSize, void* out, uint32_t outSize, uint32_t* returned);

    Agent& agent_;
    win::Handle port_;
    win::Handle iocp_;
    std::vector<std::unique_ptr<Request>> requests_;
    std::vector<std::thread> workers_;
    std::atomic<bool> running_{false};
    std::atomic<bool> stopping_{false};

    std::atomic<uint64_t> scanned_{0};
    std::atomic<uint64_t> blocked_{0};
    std::atomic<uint64_t> fallbacks_{0};   // section unavailable: read by path
    std::atomic<uint64_t> errors_{0};      // could not scan: allowed
    std::atomic<uint64_t> totalMicros_{0};
};

}  // namespace bastion::agent
