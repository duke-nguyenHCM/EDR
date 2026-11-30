// Bastion Endpoint Security - agent configuration / policy.
#pragma once

#include <nlohmann/json.hpp>

#include <cstdint>
#include <mutex>
#include <string>
#include <vector>

#include "../common/exploit_protection.h"
#include "../sigma/sigma.h"

namespace bastion::agent {

using json = nlohmann::json;

struct Policy {
    // EDR
    bool protectMode = true;                              // block/kill on detection, otherwise alert only
    sigma::Level responseLevel = sigma::Level::High;      // minimum rule level that triggers prevention
    bool preventionVerdicts = true;                       // block before the process runs (kernel verdicts)

    // EPP
    bool onExecuteScan = true;                            // YARA-scan images when processes start
    uint32_t syncScanMaxMB = 4;                           // images up to this size are scanned before they run
    uint32_t maxScanFileMB = 64;                          // larger files are skipped by scans
    uint32_t scanThreads = 0;                             // 0 = automatic (half the cores, max 4)
    bool scheduledScan = true;
    int scheduledScanHour = 12;
    int scheduledScanMinute = 30;
    std::string scheduledScanType = "quick";
    bool onAccessScan = true;                             // scan files when opened / loaded (blocks until verdict)
    bool onWriteScan = true;                              // scan files after they are written (asynchronous)
    std::string onAccessScope = "risky";                  // "risky": executable/script/document/archive types, "all"
    uint32_t onAccessTimeoutMs = 2000;                    // longer scans fail open
    uint32_t onAccessMaxMB = 16;                          // larger files are scanned asynchronously
    std::vector<std::wstring> exclusions;                 // path prefixes never scanned / remediated

    // EDR telemetry beyond process creation (Sysmon-like event types)
    bool telemetryFile = true;                            // file create / overwrite / rename / delete
    bool telemetryRegistry = true;                        // persistence and defense-evasion locations
    bool telemetryImageLoad = true;                       // DLL loads (stored only when a rule matches)
    bool telemetryDriverLoad = true;
    bool telemetryThreads = true;                         // threads created in other processes
    bool telemetryProcessAccess = true;                   // handles opened to LSASS
    bool telemetryNetwork = true;                         // TCP connections
    bool telemetryDns = true;                             // DNS queries
    bool amsiScanning = true;                             // scan scripts and in-memory content handed to AMSI
    bool exploitProtection = true;                        // Windows exploit mitigations for exploit-prone apps
    std::vector<std::wstring> exploitProtectionApps = exploit::DefaultApplications();  // image names
    bool archiveScanning = true;                          // look inside zip/7z/rar/tar/gz/cab/iso and Office files
    bool memoryScanning = true;                           // automatic memory scans (after injection, of packed programs)

    // Agent
    bool tamperProtection = true;
    int eventRetentionDays = 14;
    std::vector<std::string> disabledSigmaRules;          // rule ids
    std::vector<std::string> disabledYaraRules;           // rule identifiers
};

json PolicyToJson(const Policy& p);
// Applies the keys present in `j` onto `p`; unknown keys are ignored.
void PolicyFromJson(const json& j, Policy& p);

class Config {
public:
    bool Load(const std::wstring& path);
    bool Save();

    Policy GetPolicy() const;
    void SetPolicy(const Policy& p);

    bool HasPassphrase() const;
    bool VerifyPassphrase(const std::string& passphrase) const;
    void SetPassphrase(const std::string& passphrase);  // empty clears

private:
    mutable std::mutex mu_;
    std::wstring path_;
    Policy policy_;
    std::string passSalt_;   // hex
    std::string passHash_;   // hex, PBKDF2-HMAC-SHA256
    uint32_t passIterations_ = 200000;
};

}  // namespace bastion::agent
