// Bastion Endpoint Security - process memory scanning.
//
// Scans the memory of running processes with the YARA rules to find code
// that never touches the disk or is only decrypted at run time: reflectively
// loaded DLLs, injected shellcode, unpacked payloads.
//
// Regions read: committed private or mapped memory that is executable (where
// injected and unpacked code lives). A "deep" scan, used for on-demand scans
// of one process, also reads writable private memory (heaps).
//
// Triggers: on demand (one process or all), quick/full scans, a remote thread
// created in a process, and re-scans shortly after start of programs that
// look packed or run from user-writable folders. Packers unpack the real code
// into memory, where these re-scans see it; this is Bastion's form of dynamic
// unpacking (there is no CPU emulator).
#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <chrono>
#include <condition_variable>
#include <cstdint>
#include <deque>
#include <map>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "yara_engine.h"

namespace bastion::agent {

class Agent;
using json = nlohmann::json;

struct MemoryScanResult {
    bool scanned = false;        // the process could be opened
    std::string error;
    uint32_t regions = 0;
    uint64_t bytes = 0;
    std::vector<YaraMatch> matches;
};

struct PackerInfo {
    bool packed = false;
    std::string reason;          // section name or entropy finding
};

class MemoryScanner {
public:
    explicit MemoryScanner(Agent& agent);
    ~MemoryScanner();
    void Shutdown();

    // Reads and scans one process now (caller's thread).
    MemoryScanResult ScanProcess(uint32_t pid, bool deep, int timeoutSec);
    // Scans and remediates in the background after `delayMs`.
    void Queue(uint32_t pid, const std::string& reason, bool deep, int delayMs);
    // Queues every running process; returns how many were queued.
    size_t QueueAll(const std::string& reason);
    // Raises threats for a finished scan and terminates the process when a
    // rule asks for remediation. Returns the action taken.
    std::string Remediate(uint32_t pid, const MemoryScanResult& result, const std::string& reason);
    json Stats() const;

    // PE heuristics: known packer section names, or an executable section with
    // near-random content (entropy > 7.2). Cached by path, size and mtime.
    PackerInfo AnalyzePe(const std::wstring& path);
    // Programs worth re-scanning after start (packed, or outside Windows and
    // Program Files folders).
    bool IsUnpackCandidate(const std::wstring& image);

private:
    struct Item {
        uint32_t pid = 0;
        std::string reason;
        bool deep = false;
        std::chrono::steady_clock::time_point due;
    };
    void Worker();
    bool Skip(uint32_t pid, std::wstring* image);

    Agent& agent_;
    std::thread worker_;
    std::mutex mu_;
    std::condition_variable cv_;
    std::deque<Item> queue_;
    bool stopping_ = false;

    std::mutex packMu_;
    std::map<std::wstring, PackerInfo> packCache_;

    std::atomic<uint64_t> processesScanned_{0}, bytesScanned_{0}, detections_{0}, failures_{0};
};

}  // namespace bastion::agent
