// Bastion Endpoint Security - event enrichment helpers (all thread-safe, cached).
#pragma once

#include "../common/winutil.h"

#include <cstdint>
#include <list>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace bastion::agent {

// Converts kernel NT paths (\Device\HarddiskVolume3\...) to DOS paths (C:\...).
class PathConverter {
public:
    std::wstring ToDos(const std::wstring& ntPath);
    // DOS -> NT device form, used to compare with kernel paths.
    std::wstring ToNt(const std::wstring& dosPath);

private:
    void RefreshLocked();
    std::mutex mu_;
    std::vector<std::pair<std::wstring, std::wstring>> devices_;  // "\Device\HarddiskVolume3" -> "C:"
    uint64_t lastRefresh_ = 0;
};

// Binary or string SID -> "DOMAIN\user" (falls back to the SID string).
class SidResolver {
public:
    std::wstring Resolve(const std::vector<uint8_t>& sid, std::string* sidString = nullptr);

private:
    std::mutex mu_;
    std::unordered_map<std::string, std::wstring> cache_;
};

struct FileVersionInfo {
    std::wstring originalFileName;
    std::wstring description;
    std::wstring product;
    std::wstring company;
    std::wstring fileVersion;
};

struct FileHashes {
    std::string md5;
    std::string sha1;
    std::string sha256;
};

// Version resources and hashes keyed by (path, size, last write time) so a
// replaced binary is re-examined. Bounded LRU.
class FileInfoCache {
public:
    std::shared_ptr<const FileVersionInfo> Version(const std::wstring& path);
    std::shared_ptr<const FileHashes> Hashes(const std::wstring& path);

    static bool ComputeHashes(const std::wstring& path, FileHashes& out, uint64_t maxBytes = 512ull << 20);
    static bool ReadVersionInfo(const std::wstring& path, FileVersionInfo& out);

private:
    struct Entry {
        std::shared_ptr<const FileVersionInfo> version;
        std::shared_ptr<const FileHashes> hashes;
        std::list<std::wstring>::iterator lru;
    };
    std::wstring Key(const std::wstring& path);
    Entry& Slot(const std::wstring& key);

    std::mutex mu_;
    std::unordered_map<std::wstring, Entry> entries_;
    std::list<std::wstring> lru_;
};

std::wstring IntegrityName(uint32_t rid);
std::string SidToString(const std::vector<uint8_t>& sid);

}  // namespace bastion::agent
