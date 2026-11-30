// Bastion Endpoint Security - network connection and DNS query telemetry from
// ETW (Microsoft-Windows-Kernel-Network, Microsoft-Windows-DNS-Client).
//
// Only TCP connect/accept events (IPv4 and IPv6) and completed DNS queries
// are enabled, filtered by event ID in the providers themselves, so the
// per-packet send/receive events never reach the agent. DNS queries made by
// applications with their own resolver (DNS over HTTPS in browsers) are not
// visible.
#pragma once

#include "../common/winutil.h"

#include <evntrace.h>

#include <atomic>
#include <functional>
#include <string>
#include <thread>

#include "raw_event.h"

namespace bastion::agent {

class EtwNetworkMonitor {
public:
    using Callback = std::function<void(RawEvent&&)>;

    ~EtwNetworkMonitor();
    bool Start(bool network, bool dns, Callback cb, std::string* error);
    void Stop();
    bool Running() const { return running_.load(); }

private:
    static void WINAPI OnEventRecord(PEVENT_RECORD record);
    void Handle(PEVENT_RECORD record);
    void HandleTcp(PEVENT_RECORD record, bool connect, bool ipv6);
    void HandleDns(PEVENT_RECORD record);

    Callback callback_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread thread_;
    std::atomic<bool> running_{false};
};

}  // namespace bastion::agent
