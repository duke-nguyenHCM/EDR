// Bastion Endpoint Security - EPP file scanning (on-demand, scheduled and
// on-execute). Designed to stay out of the user's way: background I/O and CPU
// priority, bounded work queue, size limits, placeholder (OneDrive) skipping
// and a verdict cache keyed by (path, size, mtime, rule generation).
#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <mutex>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>

#include "storage.h"
#include "yara_engine.h"

namespace bastion::agent {

class Agent;
using json = nlohmann::json;

class ScanManager {
public:
    explicit ScanManager(Agent& agent);
    ~ScanManager();

    bool StartScan(const std::string& type, const std::vector<std::wstring>& paths, const std::string& trigger,
                   std::string* error);
    void Cancel();
    bool Running() const { return running_.load(); }
    json Status() const;
    void Shutdown();

    // ---- on-execute scanning
    enum class ImageVerdict { Clean, Malicious, Unknown };
    // Uses the cache; scans inline when allowed and the file is small enough.
    ImageVerdict CheckImage(const std::wstring& path, bool allowInlineScan, uint64_t inlineMaxBytes,
                            std::vector<YaraMatch>* matches);
    void QueueImage(const std::wstring& path, uint32_t pid);
    void ResetCache();

private:
    struct WorkItem {
        std::wstring path;
    };
    void RunScan(ScanRecord record, std::vector<std::pair<std::wstring, int>> roots);
    void Worker();
    void ScanOne(const std::wstring& path);
    void Enumerate(const std::wstring& root, int maxDepth);
    std::vector<std::pair<std::wstring, int>> QuickScanRoots();
    std::vector<std::pair<std::wstring, int>> FullScanRoots();
    void PublishProgress(bool final);
    void ExecWorker();

    static bool CacheKey(const std::wstring& path, uint64_t& key, uint64_t* size);

    Agent& agent_;

    // on-demand scan state
    std::thread scanThread_;
    std::atomic<bool> running_{false};
    std::atomic<bool> cancel_{false};
    mutable std::mutex stateMu_;
    ScanRecord current_;
    std::wstring currentPath_;
    std::atomic<uint64_t> files_{0}, skipped_{0}, detections_{0}, errors_{0}, bytes_{0};
    uint64_t maxFileBytes_ = 64ull << 20;

    std::mutex queueMu_;
    std::condition_variable queueCv_;
    std::condition_variable spaceCv_;
    std::deque<WorkItem> queue_;
    bool enumerationDone_ = false;

    // verdict cache
    std::mutex cacheMu_;
    uint64_t cacheGeneration_ = 0;
    std::unordered_set<uint64_t> clean_;
    std::unordered_map<uint64_t, std::vector<YaraMatch>> malicious_;

    // on-execute background queue
    std::thread execThread_;
    std::mutex execMu_;
    std::condition_variable execCv_;
    std::deque<std::pair<std::wstring, uint32_t>> execQueue_;
    std::unordered_set<std::wstring> execPending_;
    bool stopping_ = false;
};

}  // namespace bastion::agent
