// Bastion Endpoint Security - live process table (lineage, parent lookups,
// kill-tree support). Seeded from a snapshot at startup, then maintained from
// sensor events.
#pragma once

#include <atomic>
#include <cstdint>
#include <deque>
#include <memory>
#include <shared_mutex>
#include <string>
#include <unordered_map>
#include <vector>

#include "../sigma/sigma.h"

namespace bastion::agent {

class PathConverter;
class SidResolver;
class FileInfoCache;

struct ProcessInfo {
    uint32_t pid = 0;
    uint32_t ppid = 0;
    uint32_t creatorPid = 0;
    uint32_t sessionId = 0;
    uint32_t integrityRid = 0xFFFFFFFF;
    int64_t createTime = 0;      // FILETIME
    uint64_t logonId = 0;
    bool elevated = false;
    std::wstring image;          // DOS path
    std::wstring commandLine;
    std::wstring parentImage;
    std::wstring parentCommandLine;
    std::wstring user;           // DOMAIN\name
    std::wstring parentUser;
    std::string sid;             // S-1-5-...
    int64_t eventId = 0;         // id of the stored process event
    bool blockDecision = false;  // policy decided to prevent this process
    std::atomic<bool> exited{false};      // mutated after insertion, read concurrently
    std::atomic<int64_t> exitTimeMs{0};
};

using ProcessPtr = std::shared_ptr<ProcessInfo>;

class ProcessTable {
public:
    void Snapshot(PathConverter& paths, SidResolver& sids);

    // Inserts a new process. Returns false if (pid, createTime) is already known.
    bool Insert(const ProcessPtr& p);
    void MarkExited(uint32_t pid, int64_t createTime, int64_t whenMs);
    ProcessPtr Find(uint32_t pid) const;
    std::vector<ProcessPtr> Running() const;
    std::vector<uint32_t> Descendants(uint32_t pid) const;
    std::vector<uint32_t> FindByImage(const std::wstring& image) const;
    void Prune(int64_t nowMs);
    size_t Count() const;

private:
    mutable std::shared_mutex mu_;
    std::unordered_map<uint32_t, ProcessPtr> byPid_;
    std::deque<std::pair<uint32_t, int64_t>> earlyExits_;  // exits seen before their create
};

// Adapts a ProcessInfo to the Sigma engine. Expensive fields (hashes, version
// resources) are computed on first access only.
class ProcessSigmaEvent : public sigma::IEvent {
public:
    ProcessSigmaEvent(const ProcessInfo& p, FileInfoCache& files) : p_(p), files_(files) {}
    const std::wstring* Get(sigma::Field field) const override;

private:
    const std::wstring* Str(const std::wstring& s) const { return s.empty() ? nullptr : &s; }
    const ProcessInfo& p_;
    FileInfoCache& files_;
    mutable bool computed_[sigma::kFieldCount] = {};
    mutable std::wstring values_[sigma::kFieldCount];
    mutable bool present_[sigma::kFieldCount] = {};
};

}  // namespace bastion::agent
