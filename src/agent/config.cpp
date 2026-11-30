// Bastion Endpoint Security - agent configuration / policy.
#include "config.h"

#include "../common/winutil.h"

#include <bcrypt.h>

#include "../common/text.h"
#include "log.h"

#ifdef _MSC_VER
#pragma comment(lib, "bcrypt.lib")
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

namespace bastion::agent {

json PolicyToJson(const Policy& p) {
    json ex = json::array();
    for (const auto& e : p.exclusions) ex.push_back(text::Narrow(e));
    return json{
        {"protectMode", p.protectMode},
        {"responseLevel", sigma::LevelName(p.responseLevel)},
        {"preventionVerdicts", p.preventionVerdicts},
        {"onExecuteScan", p.onExecuteScan},
        {"syncScanMaxMB", p.syncScanMaxMB},
        {"onAccessScan", p.onAccessScan},
        {"onWriteScan", p.onWriteScan},
        {"onAccessScope", p.onAccessScope},
        {"onAccessTimeoutMs", p.onAccessTimeoutMs},
        {"onAccessMaxMB", p.onAccessMaxMB},
        {"maxScanFileMB", p.maxScanFileMB},
        {"scanThreads", p.scanThreads},
        {"scheduledScan", p.scheduledScan},
        {"scheduledScanHour", p.scheduledScanHour},
        {"scheduledScanMinute", p.scheduledScanMinute},
        {"scheduledScanType", p.scheduledScanType},
        {"exclusions", ex},
        {"telemetryFile", p.telemetryFile},
        {"telemetryRegistry", p.telemetryRegistry},
        {"telemetryImageLoad", p.telemetryImageLoad},
        {"telemetryDriverLoad", p.telemetryDriverLoad},
        {"telemetryThreads", p.telemetryThreads},
        {"telemetryProcessAccess", p.telemetryProcessAccess},
        {"telemetryNetwork", p.telemetryNetwork},
        {"telemetryDns", p.telemetryDns},
        {"memoryScanning", p.memoryScanning},
        {"archiveScanning", p.archiveScanning},
        {"amsiScanning", p.amsiScanning},
        {"exploitProtection", p.exploitProtection},
        {"exploitProtectionApps", [&] {
             json a = json::array();
             for (const auto& x : p.exploitProtectionApps) a.push_back(text::Narrow(x));
             return a;
         }()},
        {"tamperProtection", p.tamperProtection},
        {"eventRetentionDays", p.eventRetentionDays},
        {"disabledSigmaRules", p.disabledSigmaRules},
        {"disabledYaraRules", p.disabledYaraRules},
    };
}

void PolicyFromJson(const json& j, Policy& p) {
    if (!j.is_object()) return;
    auto getBool = [&](const char* k, bool& v) {
        if (j.contains(k) && j[k].is_boolean()) v = j[k].get<bool>();
    };
    auto getInt = [&](const char* k, auto& v, long long lo, long long hi) {
        if (j.contains(k) && j[k].is_number_integer()) {
            long long x = j[k].get<long long>();
            if (x >= lo && x <= hi) v = static_cast<std::remove_reference_t<decltype(v)>>(x);
        }
    };
    getBool("protectMode", p.protectMode);
    if (j.contains("responseLevel") && j["responseLevel"].is_string())
        p.responseLevel = sigma::LevelFromName(j["responseLevel"].get<std::string>());
    getBool("preventionVerdicts", p.preventionVerdicts);
    getBool("onExecuteScan", p.onExecuteScan);
    getInt("syncScanMaxMB", p.syncScanMaxMB, 0, 64);
    getBool("onAccessScan", p.onAccessScan);
    getBool("onWriteScan", p.onWriteScan);
    if (j.contains("onAccessScope") && j["onAccessScope"].is_string()) {
        std::string s = j["onAccessScope"].get<std::string>();
        if (s == "risky" || s == "all") p.onAccessScope = s;
    }
    getInt("onAccessTimeoutMs", p.onAccessTimeoutMs, 100, 10000);
    getInt("onAccessMaxMB", p.onAccessMaxMB, 1, 1024);
    getInt("maxScanFileMB", p.maxScanFileMB, 1, 4096);
    getInt("scanThreads", p.scanThreads, 0, 16);
    getBool("scheduledScan", p.scheduledScan);
    getInt("scheduledScanHour", p.scheduledScanHour, 0, 23);
    getInt("scheduledScanMinute", p.scheduledScanMinute, 0, 59);
    if (j.contains("scheduledScanType") && j["scheduledScanType"].is_string()) {
        std::string t = j["scheduledScanType"].get<std::string>();
        if (t == "quick" || t == "full") p.scheduledScanType = t;
    }
    if (j.contains("exclusions") && j["exclusions"].is_array()) {
        p.exclusions.clear();
        for (const auto& e : j["exclusions"])
            if (e.is_string() && !e.get<std::string>().empty()) p.exclusions.push_back(text::Widen(e.get<std::string>()));
    }
    getBool("telemetryFile", p.telemetryFile);
    getBool("telemetryRegistry", p.telemetryRegistry);
    getBool("telemetryImageLoad", p.telemetryImageLoad);
    getBool("telemetryDriverLoad", p.telemetryDriverLoad);
    getBool("telemetryThreads", p.telemetryThreads);
    getBool("telemetryProcessAccess", p.telemetryProcessAccess);
    getBool("telemetryNetwork", p.telemetryNetwork);
    getBool("telemetryDns", p.telemetryDns);
    getBool("memoryScanning", p.memoryScanning);
    getBool("archiveScanning", p.archiveScanning);
    getBool("amsiScanning", p.amsiScanning);
    getBool("exploitProtection", p.exploitProtection);
    if (j.contains("exploitProtectionApps")) {
        json list = j["exploitProtectionApps"];
        if (list.is_string()) {  // "a.exe,b.exe" (command line friendly form)
            std::string v = list.get<std::string>();
            list = json::array();
            for (size_t start = 0; start <= v.size();) {
                size_t end = v.find(',', start);
                if (end == std::string::npos) end = v.size();
                std::string item(text::Trim(v.substr(start, end - start)));
                if (!item.empty()) list.push_back(item);
                start = end + 1;
            }
        }
        if (list.is_array()) {
            p.exploitProtectionApps.clear();
            for (const auto& e : list)
                if (e.is_string() && !e.get<std::string>().empty() &&
                    e.get<std::string>().find_first_of("\\/") == std::string::npos)
                    p.exploitProtectionApps.push_back(text::Widen(e.get<std::string>()));
        }
    }
    getBool("tamperProtection", p.tamperProtection);
    getInt("eventRetentionDays", p.eventRetentionDays, 1, 365);
    auto getList = [&](const char* k, std::vector<std::string>& v) {
        if (j.contains(k) && j[k].is_array()) {
            v.clear();
            for (const auto& e : j[k])
                if (e.is_string()) v.push_back(e.get<std::string>());
        }
    };
    getList("disabledSigmaRules", p.disabledSigmaRules);
    getList("disabledYaraRules", p.disabledYaraRules);
}

namespace {

std::string FromHex(const std::string& hex) {
    std::string out;
    for (size_t i = 0; i + 1 < hex.size(); i += 2) out.push_back(static_cast<char>(std::stoi(hex.substr(i, 2), nullptr, 16)));
    return out;
}

std::string Pbkdf2(const std::string& password, const std::string& salt, uint32_t iterations) {
    BCRYPT_ALG_HANDLE alg = nullptr;
    std::string out(32, '\0');
    if (!NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg, BCRYPT_SHA256_ALGORITHM, nullptr, BCRYPT_ALG_HANDLE_HMAC_FLAG)))
        return {};
    NTSTATUS st = BCryptDeriveKeyPBKDF2(alg, reinterpret_cast<PUCHAR>(const_cast<char*>(password.data())),
                                        static_cast<ULONG>(password.size()),
                                        reinterpret_cast<PUCHAR>(const_cast<char*>(salt.data())),
                                        static_cast<ULONG>(salt.size()), iterations,
                                        reinterpret_cast<PUCHAR>(out.data()), static_cast<ULONG>(out.size()), 0);
    BCryptCloseAlgorithmProvider(alg, 0);
    return NT_SUCCESS(st) ? out : std::string();
}

bool ConstantTimeEquals(const std::string& a, const std::string& b) {
    if (a.size() != b.size()) return false;
    unsigned char diff = 0;
    for (size_t i = 0; i < a.size(); ++i) diff |= static_cast<unsigned char>(a[i] ^ b[i]);
    return diff == 0;
}

}  // namespace

bool Config::Load(const std::wstring& path) {
    std::lock_guard<std::mutex> lock(mu_);
    path_ = path;
    std::string raw;
    if (!win::ReadFileBytes(path, raw, 4u << 20)) {
        LOGI("config: %s not found, using defaults", text::Narrow(path).c_str());
        return false;
    }
    json j = json::parse(raw, nullptr, false);
    if (j.is_discarded() || !j.is_object()) {
        LOGW("config: %s is corrupt, using defaults", text::Narrow(path).c_str());
        return false;
    }
    if (j.contains("policy")) PolicyFromJson(j["policy"], policy_);
    if (j.contains("security") && j["security"].is_object()) {
        const json& s = j["security"];
        passSalt_ = s.value("salt", "");
        passHash_ = s.value("hash", "");
        passIterations_ = s.value("iterations", 200000u);
    }
    return true;
}

bool Config::Save() {
    std::lock_guard<std::mutex> lock(mu_);
    json j;
    j["version"] = 1;
    j["policy"] = PolicyToJson(policy_);
    j["security"] = {{"salt", passSalt_}, {"hash", passHash_}, {"iterations", passIterations_}};
    bool ok = win::WriteFileAtomic(path_, j.dump(2));
    if (!ok) LOGE("config: failed to save %s (%lu)", text::Narrow(path_).c_str(), GetLastError());
    return ok;
}

Policy Config::GetPolicy() const {
    std::lock_guard<std::mutex> lock(mu_);
    return policy_;
}

void Config::SetPolicy(const Policy& p) {
    std::lock_guard<std::mutex> lock(mu_);
    policy_ = p;
}

bool Config::HasPassphrase() const {
    std::lock_guard<std::mutex> lock(mu_);
    return !passHash_.empty();
}

bool Config::VerifyPassphrase(const std::string& passphrase) const {
    std::lock_guard<std::mutex> lock(mu_);
    if (passHash_.empty()) return true;
    std::string derived = Pbkdf2(passphrase, FromHex(passSalt_), passIterations_);
    return !derived.empty() && ConstantTimeEquals(text::Hex(reinterpret_cast<const uint8_t*>(derived.data()), derived.size()), passHash_);
}

void Config::SetPassphrase(const std::string& passphrase) {
    std::lock_guard<std::mutex> lock(mu_);
    if (passphrase.empty()) {
        passSalt_.clear();
        passHash_.clear();
        return;
    }
    uint8_t salt[16];
    BCryptGenRandom(nullptr, salt, sizeof(salt), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    std::string saltStr(reinterpret_cast<char*>(salt), sizeof(salt));
    passIterations_ = 200000;
    std::string derived = Pbkdf2(passphrase, saltStr, passIterations_);
    passSalt_ = text::Hex(salt, sizeof(salt));
    passHash_ = text::Hex(reinterpret_cast<const uint8_t*>(derived.data()), derived.size());
}

}  // namespace bastion::agent
