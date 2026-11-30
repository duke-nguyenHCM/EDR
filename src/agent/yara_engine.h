// Bastion Endpoint Security - YARA engine wrapper (thread-safe scanning,
// atomic rule reload, per-file compile diagnostics).
#pragma once

#include <atomic>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

struct YR_RULES;

namespace bastion::agent {

struct YaraMatch {
    std::string rule;
    std::string ns;
    std::string description;
    std::string severity;      // from meta "severity", default "high"
    std::string mitre;         // from meta "mitre"
};

struct YaraFileReport {
    std::wstring path;
    bool builtin = false;
    bool ok = false;
    std::string error;
    std::vector<std::string> rules;
};

struct YaraLoadReport {
    std::vector<YaraFileReport> files;
    size_t ruleCount = 0;
};

class YaraEngine {
public:
    YaraEngine();
    ~YaraEngine();

    // dirs: (directory, builtin)
    YaraLoadReport Load(const std::vector<std::pair<std::wstring, bool>>& dirs,
                        const std::vector<std::string>& disabledRules);
    // Compiles `source` in isolation; used to validate imports.
    static bool Validate(const std::string& source, std::string* error, std::vector<std::string>* rules = nullptr);

    // Scans a file. Returns false if the file could not be scanned.
    bool ScanFile(const std::wstring& path, int timeoutSec, std::vector<YaraMatch>& matches, std::string* error) const;
    // Scans a mapped view (on-access scanning). An in-page error while reading
    // the view (file on failing or removed media) is reported as a failure.
    bool ScanMemory(const uint8_t* data, size_t size, int timeoutSec, std::vector<YaraMatch>& matches,
                    std::string* error) const;

    uint64_t Generation() const { return generation_.load(); }
    size_t RuleCount() const { return ruleCount_.load(); }
    YaraLoadReport LastReport() const;

private:
    std::shared_ptr<YR_RULES> Current() const;

    mutable std::mutex mu_;
    std::shared_ptr<YR_RULES> rules_;
    YaraLoadReport report_;
    std::atomic<uint64_t> generation_{0};
    std::atomic<size_t> ruleCount_{0};
};

}  // namespace bastion::agent
