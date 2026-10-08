// Bastion Endpoint Security - degraded-mode process sensor based on the
// Microsoft-Windows-Kernel-Process ETW provider. Used only while the kernel
// driver is unavailable (e.g. test signing not enabled); it cannot block
// process creation and provides no self-protection.
#pragma once

#include "../common/winutil.h"

#include <evntrace.h>

#include <atomic>
#include <functional>
#include <string>
#include <thread>

#include "raw_event.h"

namespace bastion::agent {

class EtwProcessMonitor {
public:
    using Callback = std::function<void(RawEvent&&)>;

    ~EtwProcessMonitor();
    bool Start(Callback cb, std::string* error);
    void Stop();
    bool Running() const { return running_.load(); }

    // Reads the command line of a live process (empty if it already exited).
    static std::wstring QueryCommandLine(HANDLE process);

private:
    static void WINAPI OnEventRecord(PEVENT_RECORD record);
    void Handle(PEVENT_RECORD record);

    Callback callback_;
    TRACEHANDLE session_ = 0;
    TRACEHANDLE trace_ = INVALID_PROCESSTRACE_HANDLE;
    std::thread thread_;
    std::atomic<bool> running_{false};
};

}  // namespace bastion::agent
