// Bastion Endpoint Security - local event / threat store (SQLite, WAL mode).
// Process events are written in batches by a background thread; threats and
// scans are written synchronously.
#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <cstdint>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

struct sqlite3;

namespace bastion::agent {

using json = nlohmann::json;

struct EventRecord {
    int64_t id = 0;
    int64_t ts = 0;            // unix ms
    uint32_t pid = 0;
    uint32_t ppid = 0;
    uint32_t session = 0;
    std::string image;
    std::string commandLine;
    std::string parentImage;
    std::string user;
    std::string integrity;
    std::string verdict;       // "allowed", "blocked", "killed", "alert"
    std::string sensor;        // "kernel" | "etw" | "snapshot"
    int threats = 0;
};

struct ThreatRecord {
    int64_t id = 0;
    int64_t ts = 0;
    std::string engine;        // "sigma" | "yara" | "tamper"
    std::string ruleId;
    std::string ruleName;
    std::string severity;      // informational | low | medium | high | critical
    std::string status = "active";  // active | mitigated | resolved
    std::string action;        // blocked | killed | deleted | alert | pending_reboot | failed | prevented
    std::string path;
    uint32_t pid = 0;
    std::string commandLine;
    std::string user;
    std::string parentImage;
    std::string sha256;
    std::string description;
    std::string mitre;         // comma separated ATT&CK tags
    std::string details;       // JSON text
    int64_t eventId = 0;
    int64_t resolvedTs = 0;
};

struct ScanRecord {
    int64_t id = 0;
    std::string type;          // quick | full | custom | scheduled
    std::string target;
    std::string trigger;       // user | schedule
    int64_t started = 0;
    int64_t finished = 0;
    uint64_t files = 0;
    uint64_t detections = 0;
    uint64_t errors = 0;
    uint64_t skipped = 0;
    uint64_t bytes = 0;
    std::string status;        // running | completed | cancelled | failed
};

// One telemetry event (file, registry, network, DNS, image/driver load,
// remote thread, process access). Fields are Sysmon-named, stored as JSON.
struct TelemetryRecord {
    int64_t id = 0;
    int64_t ts = 0;            // unix ms
    std::string category;      // Sigma logsource category
    uint32_t pid = 0;
    std::string image;         // acting process
    std::string target;        // main object: file, key, destination, query, loaded image, target process
    std::string user;
    std::string fields;        // JSON object of Sysmon fields
    std::string verdict;       // "", "alert", "killed"
    int threats = 0;
};

json ToJson(const TelemetryRecord& t);
json ToJson(const EventRecord& e);
json ToJson(const ThreatRecord& t);
json ToJson(const ScanRecord& s);

class Storage {
public:
    ~Storage();
    bool Open(const std::wstring& path, std::string* error);
    void Close();

    int64_t NextEventId() { return nextEventId_++; }
    void QueueEvent(EventRecord e);
    void UpdateEventVerdict(int64_t id, const std::string& verdict, int threats);

    int64_t InsertThreat(ThreatRecord& t);
    bool UpdateThreat(int64_t id, const std::string& status, const std::string& action);
    bool GetThreat(int64_t id, ThreatRecord& out);
    std::vector<ThreatRecord> ListThreats(int limit, int offset, const std::string& status, const std::string& search,
                                          int64_t* total);
    int ResolveAllThreats();
    int64_t CountThreats(const std::string& status, int64_t sinceMs = 0);

    std::vector<EventRecord> ListEvents(int limit, int64_t beforeId, const std::string& search);

    void QueueTelemetry(TelemetryRecord t);
    std::vector<TelemetryRecord> ListTelemetry(int limit, int64_t beforeId, const std::string& category,
                                               const std::string& search);
    json TelemetryCounts(int64_t sinceMs);
    int64_t CountEvents(int64_t sinceMs);

    int64_t InsertScan(ScanRecord& s);
    void UpdateScan(const ScanRecord& s);
    std::vector<ScanRecord> ListScans(int limit);
    bool LastScan(ScanRecord& out);

    json Dashboard(int days);
    void Prune(int eventRetentionDays, int threatRetentionDays);

private:
    void WriterLoop();
    void FlushPending(std::vector<EventRecord>& batch);
    bool Exec(const char* sql);

    sqlite3* db_ = nullptr;
    std::mutex dbMu_;
    std::atomic<int64_t> nextEventId_{1};

    std::mutex queueMu_;
    std::condition_variable queueCv_;
    std::vector<EventRecord> pending_;
    std::vector<TelemetryRecord> pendingTelemetry_;
    std::atomic<int64_t> nextTelemetryId_{1};
    std::vector<std::pair<int64_t, std::pair<std::string, int>>> pendingVerdicts_;
    std::thread writer_;
    bool stop_ = false;
};

}  // namespace bastion::agent
