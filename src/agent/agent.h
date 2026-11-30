// Bastion Endpoint Security - agent core: owns every subsystem, runs the
// detection pipeline and serves the control channel.
#pragma once

#include <nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <deque>
#include <functional>
#include <map>
#include <memory>
#include <mutex>
#include <string>
#include <thread>
#include <vector>

#include "../sigma/sigma.h"
#include "config.h"
#include "driver_client.h"
#include "enrich.h"
#include "etw_monitor.h"
#include "etw_network.h"
#include "amsi_server.h"
#include "file_scan_service.h"
#include "memory_scanner.h"
#include "ipc_server.h"
#include "process_table.h"
#include "raw_event.h"
#include "remediation.h"
#include "scanner.h"
#include "storage.h"
#include "telemetry.h"
#include "yara_engine.h"

namespace bastion::agent {

using json = nlohmann::json;

class Agent {
public:
    Agent();
    ~Agent();

    bool Start(std::string* error);
    void Stop();

    // Service control: stop is only accepted when tamper protection is off or
    // during an authorized maintenance window (uninstall / upgrade).
    bool AcceptsStop() const;
    void SetControlsChangedCallback(std::function<void()> cb) { onControlsChanged_ = std::move(cb); }

    // ---- subsystem access (used by components)
    Config& config() { return config_; }
    Storage& storage() { return storage_; }
    ProcessTable& processes() { return processes_; }
    PathConverter& paths() { return paths_; }
    SidResolver& sids() { return sids_; }
    FileInfoCache& files() { return files_; }
    YaraEngine& yara() { return yara_; }
    Remediator& remediator() { return remediator_; }
    ScanManager& scanner() { return *scanner_; }
    MemoryScanner& memory() { return *memory_; }
    // Image path of a process (process table, else queried from the system).
    std::wstring ProcessImagePath(uint32_t pid) { return ProcessImage(pid); }
    std::shared_ptr<const sigma::RuleSet> sigmaRules() const;
    std::shared_ptr<sigma::Correlator> correlator() const;
    std::shared_ptr<const Policy> CurrentPolicy() const;

    void Broadcast(const std::string& topic, const json& data);
    bool IsExcluded(const std::wstring& path) const;

    // Raises a threat (rate limited per rule), stores and publishes it.
    void RaiseThreat(ThreatRecord& threat);
    // EPP response: kill processes using the file, delete it, raise a threat.
    // archiveMember: the member of an archive that matched ("a.zip>dir/x.exe").
    void HandleMaliciousFile(const std::wstring& path, const std::vector<YaraMatch>& matches, uint32_t pid,
                             const std::string& source, bool executionBlocked, const std::string& archiveMember = "");

private:
    // ---- sensors
    void ConnectSensors();
    bool ConnectDriver();
    void OnDriverDisconnected();
    void ApplyDriverPolicy();

    // ---- pipeline
    struct Analysis {
        ProcessPtr process;
        std::vector<sigma::Match> sigmaMatches;
        std::vector<YaraMatch> yaraMatches;
        bool imageUnknown = false;
        bool block = false;          // policy says prevent
        bool verdictApplied = false; // kernel blocked creation
        bool duplicate = false;
        std::string sensor;
    };
    void SubmitRaw(RawEvent&& ev);
    uint32_t OnVerdict(RawEvent&& ev);
    Analysis Analyze(RawEvent& ev, bool synchronous);
    void Commit(Analysis& a);
    void PipelineLoop();
    void HandleTamper(const RawEvent& ev);
    void HandleExit(const RawEvent& ev);
    void HandleFileScanEvent(const RawEvent& ev);
    // File, registry, network, DNS, image/driver load, remote thread and
    // process access events: Sigma + correlation, response, storage.
    void HandleTelemetry(RawEvent& ev);
    bool DuplicateTelemetry(const std::string& key, int64_t nowMs);
    std::wstring ProcessImage(uint32_t pid, std::wstring* user = nullptr);
    std::wstring KernelPathToDos(const std::wstring& path);
    void ApplyTelemetryPolicy();
    void ApplyExploitProtection();
    uint32_t FindLsassPid();

    // ---- rules
    void LoadRules();
    void RuleWatcherLoop();

    // ---- control channel
    json HandleRequest(const std::string& cmd, const json& args, bool trusted);
    json StatusJson();
    json RulesJson();
    json ProcessJson(const ProcessInfo& p) const;
    void SetTamperProtection(bool enabled);
    void EnterMaintenance(int minutes);
    void LeaveMaintenance();

    void SchedulerLoop();
    void AppendAlertLog(const ThreatRecord& t);
    void UpdatePolicy(const Policy& p, bool persist);
    void ConfigureServiceRecovery();

    Config config_;
    Storage storage_;
    ProcessTable processes_;
    PathConverter paths_;
    SidResolver sids_;
    FileInfoCache files_;
    YaraEngine yara_;
    DriverClient driver_;
    EtwProcessMonitor etw_;
    EtwNetworkMonitor network_;
    Remediator remediator_;
    std::unique_ptr<ScanManager> scanner_;
    std::unique_ptr<FileScanService> fileScan_;
    std::unique_ptr<MemoryScanner> memory_;
    std::unique_ptr<AmsiServer> amsi_;
    std::atomic<uint32_t> scanGeneration_{1};   // driver verdict cache generation
    IpcServer ipc_;

    mutable std::mutex rulesMu_;
    std::shared_ptr<const sigma::RuleSet> sigma_;
    std::shared_ptr<sigma::Correlator> correlator_;
    // telemetry: dedupe of chatty events, DNS answers for connection hostnames
    std::mutex telemetryMu_;
    std::map<std::string, int64_t> recentTelemetry_;
    std::map<std::wstring, std::wstring> dnsNames_;   // ip -> last query name
    std::map<std::string, uint64_t> telemetryCounts_;
    bool networkTelemetry_ = false, dnsTelemetry_ = false;
    mutable std::mutex policyMu_;
    std::shared_ptr<const Policy> policy_;
    std::mutex recentFilesMu_;
    std::map<std::wstring, int64_t> recentMaliciousFiles_;  // dedupe concurrent detections
    int64_t lastDriverAttemptMs_ = 0;

    // pipeline queue
    std::mutex pipeMu_;
    std::condition_variable pipeCv_;
    std::deque<RawEvent> rawQueue_;
    std::deque<Analysis> commitQueue_;
    std::thread pipeline_;

    std::thread scheduler_;
    std::thread ruleWatcher_;
    win::Handle stopEvent_;
    std::atomic<bool> stopping_{false};
    std::atomic<bool> driverConnected_{false};
    std::atomic<bool> reconnectDriver_{false};
    BST_HELLO_REPLY driverInfo_{};
    std::string driverError_;
    std::atomic<int64_t> maintenanceUntil_{0};
    std::function<void()> onControlsChanged_;
    int64_t startedMs_ = 0;

    // threat rate limiting
    std::mutex rateMu_;
    std::map<std::string, std::deque<int64_t>> threatTimes_;
    std::atomic<uint64_t> suppressedThreats_{0};

    std::atomic<uint64_t> eventsProcessed_{0};
    std::atomic<uint64_t> processesBlocked_{0};
    std::mutex alertLogMu_;
};

}  // namespace bastion::agent
