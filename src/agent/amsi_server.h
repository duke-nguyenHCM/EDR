// Bastion Endpoint Security - agent side of the AMSI provider.
//
// Serves BST_AMSI_PIPE_NAME for BastionAmsi.dll. The pipe must be reachable
// from every process that runs scripts (standard users, low integrity, app
// containers), so requests are untrusted: sizes are validated, content is
// capped, the caller is identified by the kernel (GetNamedPipeClientProcessId)
// and a fixed number of worker threads bounds the work any client can cause.
// Detections block the content (AMSI_RESULT_DETECTED) and raise a threat.
#pragma once

#include "../common/winutil.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

namespace bastion::agent {

class Agent;
using json = nlohmann::json;

class AmsiServer {
public:
    explicit AmsiServer(Agent& agent) : agent_(agent) {}
    ~AmsiServer();
    bool Start(std::string* error);
    void Stop();
    json Stats() const;

private:
    void Worker(bool first);
    void Serve(HANDLE pipe, HANDLE event);
    uint32_t Evaluate(uint32_t pid, const std::wstring& app, const std::wstring& contentName, const uint8_t* content,
                      size_t size, uint32_t total);

    Agent& agent_;
    std::vector<std::thread> workers_;
    std::atomic<bool> stopping_{false};
    win::Handle stopEvent_;
    std::atomic<uint64_t> scans_{0}, detections_{0}, rejected_{0};
    std::mutex recentMu_;
    std::map<std::string, int64_t> recentThreats_;  // (pid, rule) -> last report
};

}  // namespace bastion::agent
