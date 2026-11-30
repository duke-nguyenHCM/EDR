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
    std::string response;      // from meta "response": "alert" (no remediation) or "remediate" (default)
    std::string scope;         // from meta "scope": "memory" rules only apply to process memory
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
    // Scans a buffer: a mapped file view (on-access scanning) or, with
    // processMemory, a region of a process (memory-scope rules included). An
    // in-page error while reading a mapped view is reported as a failure.
    bool ScanMemory(const uint8_t* data, size_t size, int timeoutSec, std::vector<YaraMatch>& matches,
                    std::string* error, bool processMemory = false) const;

    uint64_t Generation() const { return generation_.load(); }
    size_t RuleCount() const { return ruleCount_.load(); }
    YaraLoadReport LastReport() const;

private:
    bool ScanBuffer(const uint8_t* data, size_t size, int timeoutSec, std::vector<YaraMatch>& matches,
                    std::string* error) const;
    std::shared_ptr<YR_RULES> Current() const;

    mutable std::mutex mu_;
    std::shared_ptr<YR_RULES> rules_;
    YaraLoadReport report_;
    std::atomic<uint64_t> generation_{0};
    std::atomic<size_t> ruleCount_{0};
};

}  // namespace bastion::agent
