// Bastion Endpoint Security - agent core.
#include "agent.h"

#include <psapi.h>

#include <algorithm>
#include <chrono>
#include <cwctype>

#include "../common/bastion_version.h"
#include "../common/text.h"
#include "log.h"

namespace bastion::agent {

namespace {

constexpr wchar_t kServiceName[] = L"BastionAgent";
constexpr uint32_t kVerdictTimeoutMs = 1500;
constexpr size_t kMaxThreatsPerRuleWindow = 20;
constexpr int64_t kThreatWindowMs = 10 * 60 * 1000;

std::string Hex32(uint32_t v) {
    char buf[16];
    snprintf(buf, sizeof(buf), "0x%08X", v);
    return buf;
}

// "attack.t1059.001" -> "T1059.001"; tactics are returned separately.
void SplitAttackTags(const std::vector<std::string>& tags, std::string& techniques, json& tactics) {
    tactics = json::array();
    for (const auto& tag : tags) {
        std::string t = text::LowerAscii(tag);
        if (t.rfind("attack.", 0) != 0) continue;
        std::string rest = t.substr(7);
        if (rest.size() > 1 && rest[0] == 't' && std::isdigit(static_cast<unsigned char>(rest[1]))) {
            std::string id = rest;
            std::transform(id.begin(), id.end(), id.begin(), ::toupper);
            if (!techniques.empty()) techniques += ",";
            techniques += id;
        } else {
            tactics.push_back(rest);
        }
    }
}

int SeverityRank(const std::string& s) {
    if (s == "critical") return 4;
    if (s == "high") return 3;
    if (s == "medium") return 2;
    if (s == "low") return 1;
    return 0;
}

bool ValidRuleFileName(const std::string& name, const std::string& kind) {
    if (name.empty() || name.size() > 128) return false;
    for (char c : name) {
        if (!(std::isalnum(static_cast<unsigned char>(c)) || c == '.' || c == '_' || c == '-')) return false;
    }
    if (name[0] == '.') return false;
    std::string lower = text::LowerAscii(name);
    auto endsWith = [&](const char* ext) {
        size_t n = strlen(ext);
        return lower.size() > n && lower.compare(lower.size() - n, n, ext) == 0;
    };
    if (kind == "yara") return endsWith(".yar") || endsWith(".yara");
    return endsWith(".yml") || endsWith(".yaml");
}

std::vector<std::wstring> ListFiles(const std::wstring& dir, std::initializer_list<const wchar_t*> patterns) {
    std::vector<std::wstring> out;
    for (const wchar_t* pattern : patterns) {
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileW(win::JoinPath(dir, pattern).c_str(), &fd);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY)) out.push_back(fd.cFileName);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::sort(out.begin(), out.end());
    return out;
}

}  // namespace

Agent::Agent() : remediator_(driver_, processes_) {}

Agent::~Agent() { Stop(); }

std::shared_ptr<const sigma::RuleSet> Agent::sigmaRules() const {
    std::lock_guard<std::mutex> lock(rulesMu_);
    return sigma_;
}

std::shared_ptr<sigma::Correlator> Agent::correlator() const {
    std::lock_guard<std::mutex> lock(rulesMu_);
    return correlator_;
}

std::shared_ptr<const Policy> Agent::CurrentPolicy() const {
    std::lock_guard<std::mutex> lock(policyMu_);
    return policy_;
}

void Agent::UpdatePolicy(const Policy& p, bool persist) {
    config_.SetPolicy(p);
    {
        std::lock_guard<std::mutex> lock(policyMu_);
        policy_ = std::make_shared<const Policy>(p);
    }
    if (persist) config_.Save();
}

bool Agent::IsExcluded(const std::wstring& path) const {
    if (path.empty()) return false;
    const auto& paths = win::Paths();
    // The product never scans or remediates itself (rule files contain signatures!).
    if (win::PathStartsWith(path, paths.installDir) || win::PathStartsWith(path, paths.dataDir)) return true;
    auto policy = CurrentPolicy();
    if (policy) {
        for (const auto& ex : policy->exclusions)
            if (win::PathStartsWith(path, win::ExpandEnv(ex))) return true;
    }
    return false;
}

void Agent::Broadcast(const std::string& topic, const json& data) { ipc_.Broadcast(topic, data); }

// ======================================================================= lifecycle

bool Agent::Start(std::string* error) {
    startedMs_ = win::NowUnixMs();
    stopEvent_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    const auto& paths = win::Paths();
    for (const auto& dir : {paths.dataDir, paths.customYara, paths.customSigma, paths.logDir,
                            win::JoinPath(paths.dataDir, L"Data")})
        win::EnsureDirectory(dir);
    LOGI("Bastion agent %s starting (pid %lu)", BST_VERSION_STRING, GetCurrentProcessId());
    LOGI("install dir: %s, data dir: %s", text::Narrow(paths.installDir).c_str(), text::Narrow(paths.dataDir).c_str());

    if (!config_.Load(paths.configFile)) config_.Save();
    UpdatePolicy(config_.GetPolicy(), false);

    std::string err;
    if (!storage_.Open(paths.database, &err)) {
        if (error) *error = "cannot open database: " + err;
        return false;
    }
    processes_.Snapshot(paths_, sids_);
    scanner_ = std::make_unique<ScanManager>(*this);
    memory_ = std::make_unique<MemoryScanner>(*this);
    LoadRules();

    pipeline_ = std::thread([this] { PipelineLoop(); });
    ConfigureServiceRecovery();
    ConnectSensors();

    DWORD devMode = 0;
    win::RegReadDword(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Bastion", L"DevMode", devMode);
    if (!ipc_.Start([this](const std::string& cmd, const json& args, bool trusted) {
            return HandleRequest(cmd, args, trusted);
        },
                    devMode == 0, &err)) {
        if (error) *error = "cannot start control channel: " + err;
        return false;
    }
    amsi_ = std::make_unique<AmsiServer>(*this);
    if (!amsi_->Start(&err)) LOGW("AMSI channel unavailable: %s", err.c_str());
    ApplyExploitProtection();
    scheduler_ = std::thread([this] { SchedulerLoop(); });
    ruleWatcher_ = std::thread([this] { RuleWatcherLoop(); });
    LOGI("agent started");
    return true;
}

void Agent::Stop() {
    if (stopping_.exchange(true)) return;
    LOGI("agent stopping");
    if (stopEvent_) SetEvent(stopEvent_.Get());
    ipc_.Stop();
    if (amsi_) amsi_->Stop();
    if (scheduler_.joinable()) scheduler_.join();
    if (ruleWatcher_.joinable()) ruleWatcher_.join();
    if (driver_.Connected()) {
        driver_.SetVerdictMode(false, 0);
        driver_.SetScanMode(0, 0, 0);
    }
    if (fileScan_) fileScan_->Stop();
    driver_.Disconnect();
    etw_.Stop();
    network_.Stop();
    pipeCv_.notify_all();
    if (pipeline_.joinable()) pipeline_.join();
    if (scanner_) scanner_->Shutdown();
    if (memory_) memory_->Shutdown();
    storage_.Close();
    config_.Save();
    LOGI("agent stopped");
}

bool Agent::AcceptsStop() const {
    auto policy = CurrentPolicy();
    if (policy && !policy->tamperProtection) return true;
    if (maintenanceUntil_.load() > win::NowUnixMs()) return true;
    return !driverConnected_.load();  // without the driver there is nothing to protect with
}

void Agent::ConfigureServiceRecovery() {
    // Restart the agent automatically if it ever crashes. Configured once, on
    // the first start after installation: later the service key is
    // tamper-protected from boot on, and the SCM's write would be blocked
    // (and reported as a tamper attempt).
    SC_HANDLE scm = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_CONNECT);
    if (!scm) return;
    SC_HANDLE svc = OpenServiceW(scm, kServiceName, SERVICE_CHANGE_CONFIG | SERVICE_QUERY_CONFIG | SERVICE_START);
    if (svc) {
        DWORD needed = 0;
        QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, nullptr, 0, &needed);
        std::vector<BYTE> current(needed);
        if (needed && QueryServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, current.data(), needed, &needed) &&
            reinterpret_cast<const SERVICE_FAILURE_ACTIONSW*>(current.data())->cActions > 0) {
            CloseServiceHandle(svc);
            CloseServiceHandle(scm);
            return;  // already configured
        }
        SC_ACTION actions[3] = {{SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 5000}, {SC_ACTION_RESTART, 30000}};
        SERVICE_FAILURE_ACTIONSW fa{};
        fa.dwResetPeriod = 24 * 60 * 60;
        fa.cActions = 3;
        fa.lpsaActions = actions;
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS, &fa);
        SERVICE_FAILURE_ACTIONS_FLAG flag{TRUE};
        ChangeServiceConfig2W(svc, SERVICE_CONFIG_FAILURE_ACTIONS_FLAG, &flag);
        CloseServiceHandle(svc);
    }
    CloseServiceHandle(scm);
}

// ======================================================================= sensors

void Agent::ApplyTelemetryPolicy() {
    auto policy = CurrentPolicy();
    if (driverConnected_) {
        uint32_t flags = 0;
        if (policy->telemetryFile) flags |= BST_TEL_FILE;
        if (policy->telemetryRegistry) flags |= BST_TEL_REGISTRY;
        if (policy->telemetryImageLoad) flags |= BST_TEL_IMAGE;
        if (policy->telemetryDriverLoad) flags |= BST_TEL_DRIVER;
        if (policy->telemetryThreads) flags |= BST_TEL_THREAD;
        if (policy->telemetryProcessAccess) flags |= BST_TEL_ACCESS;
        uint32_t lsass = FindLsassPid();
        driver_.SetTelemetry(flags, lsass ? std::vector<uint32_t>{lsass} : std::vector<uint32_t>{});
        LOGI("telemetry flags 0x%X (lsass pid %u)", flags, lsass);
    }
    // Network and DNS telemetry come from ETW and work without the driver too.
    bool net = policy->telemetryNetwork, dns = policy->telemetryDns;
    if (net != networkTelemetry_ || dns != dnsTelemetry_ || (net || dns) != network_.Running()) {
        std::string err;
        network_.Stop();
        if ((net || dns) && !network_.Start(net, dns, [this](RawEvent&& ev) { SubmitRaw(std::move(ev)); }, &err))
            LOGW("network/DNS telemetry unavailable: %s", err.c_str());
        networkTelemetry_ = net;
        dnsTelemetry_ = dns;
    }
}

// Mitigations persist in the registry: they stay in force while the agent is
// stopped and are reverted by policy or uninstall (bastionctl mitigations reset).
void Agent::ApplyExploitProtection() {
    auto policy = CurrentPolicy();
    std::string err;
    bool ok = policy->exploitProtection
                  ? exploit::Apply(policy->exploitProtectionApps, exploit::kDefaultMitigations, &err)
                  : exploit::Remove(&err);
    if (!ok) LOGW("exploit protection: %s", err.c_str());
    else LOGI("exploit protection %s for %zu applications", policy->exploitProtection ? "applied" : "removed",
              policy->exploitProtection ? policy->exploitProtectionApps.size() : 0);
}

uint32_t Agent::FindLsassPid() {
    for (const auto& p : processes_.Running()) {
        const std::wstring& img = p->image;
        if (img.size() > 10 && _wcsicmp(img.c_str() + img.size() - 10, L"\\lsass.exe") == 0 &&
            text::Lower(img).find(L"\\windows\\system32\\") != std::wstring::npos)
            return p->pid;
    }
    return 0;
}

void Agent::ConnectSensors() {
    if (!ConnectDriver()) {
        ApplyTelemetryPolicy();  // network and DNS telemetry still work
        LOGW("kernel sensor unavailable (%s); starting degraded ETW sensor", driverError_.c_str());
        std::string err;
        if (!etw_.Start([this](RawEvent&& ev) { SubmitRaw(std::move(ev)); }, &err))
            LOGE("ETW sensor failed: %s", err.c_str());
    }
}

bool Agent::ConnectDriver() {
    lastDriverAttemptMs_ = win::NowUnixMs();
    std::string err;
    if (!driver_.Connect(&err)) {
        driverError_ = err;
        return false;
    }
    BST_HELLO_REPLY hello{};
    if (!driver_.Hello(hello)) {
        driverError_ = "driver handshake failed";
        driver_.Disconnect();
        return false;
    }
    if (hello.ProtocolVersion != BST_PROTOCOL_VERSION) {
        driverError_ = "driver protocol mismatch (driver " + std::to_string(hello.ProtocolVersion) + ", agent " +
                       std::to_string(BST_PROTOCOL_VERSION) + ")";
        driver_.Disconnect();
        return false;
    }
    driverInfo_ = hello;
    driverError_.clear();
    driver_.Start([this](RawEvent&& ev) { SubmitRaw(std::move(ev)); },
                  [this](RawEvent&& ev) { return OnVerdict(std::move(ev)); },
                  [this] {
                      // Called on a driver worker thread: only flag, the scheduler reconnects.
                      driverConnected_ = false;
                      reconnectDriver_ = true;
                  });
    driverConnected_ = true;
    ApplyDriverPolicy();
    ApplyTelemetryPolicy();
    if (hello.Capabilities & BST_CAP_FILE_SCAN) {
        std::string scanErr;
        if (!fileScan_) fileScan_ = std::make_unique<FileScanService>(*this);
        if (!fileScan_->Start(&scanErr)) LOGW("on-access scanning unavailable: %s", scanErr.c_str());
    }
    if (etw_.Running()) etw_.Stop();
    LOGI("kernel sensor connected (driver 0x%08X, capabilities 0x%X)", hello.DriverVersion, hello.Capabilities);
    if (onControlsChanged_) onControlsChanged_();
    return true;
}

void Agent::ApplyDriverPolicy() {
    if (!driverConnected_) return;
    auto policy = CurrentPolicy();
    bool maintenance = maintenanceUntil_.load() > win::NowUnixMs();
    uint32_t flags = (policy->tamperProtection && !maintenance) ? BST_PROTECT_ALL : 0;
    if (!driver_.SetProtection(flags, !maintenance)) LOGW("failed to apply tamper protection flags");
    bool verdicts = policy->preventionVerdicts && !maintenance;
    driver_.SetVerdictMode(verdicts, kVerdictTimeoutMs);
    // On-access scanning blocks opens, so it pauses during maintenance like
    // prevention verdicts; on-write scanning only reports and keeps running.
    uint32_t scanFlags = 0;
    if (policy->onAccessScan && !maintenance) scanFlags |= BST_SCAN_ON_ACCESS;
    if (policy->onWriteScan) scanFlags |= BST_SCAN_ON_WRITE;
    if (policy->onAccessScope == "all") scanFlags |= BST_SCAN_SCOPE_ALL;
    driver_.SetScanGeneration(scanGeneration_.load());
    driver_.SetScanMode(scanFlags, policy->onAccessTimeoutMs, policy->onAccessMaxMB);
    LOGI("driver policy: protection 0x%X, prevention verdicts %s, file scanning 0x%X", flags, verdicts ? "on" : "off",
         scanFlags);
}

void Agent::OnDriverDisconnected() {
    LOGW("kernel sensor disconnected");
    if (fileScan_) fileScan_->Stop();
    driver_.Disconnect();
    driverConnected_ = false;
    if (!etw_.Running()) {
        std::string err;
        etw_.Start([this](RawEvent&& ev) { SubmitRaw(std::move(ev)); }, &err);
    }
    if (onControlsChanged_) onControlsChanged_();
}

// ======================================================================= pipeline

void Agent::SubmitRaw(RawEvent&& ev) {
    {
        std::lock_guard<std::mutex> lock(pipeMu_);
        if (rawQueue_.size() > 50000) return;  // overload protection
        rawQueue_.push_back(std::move(ev));
    }
    pipeCv_.notify_one();
}

uint32_t Agent::OnVerdict(RawEvent&& ev) {
    Analysis a = Analyze(ev, true);
    if (a.duplicate) return BST_VERDICT_ALLOW;
    uint32_t verdict = a.block ? BST_VERDICT_BLOCK : BST_VERDICT_ALLOW;
    a.verdictApplied = a.block;
    {
        std::lock_guard<std::mutex> lock(pipeMu_);
        commitQueue_.push_back(std::move(a));
    }
    pipeCv_.notify_one();
    return verdict;
}

Agent::Analysis Agent::Analyze(RawEvent& ev, bool synchronous) {
    Analysis a;
    a.sensor = ev.fromDriver ? "kernel" : "etw";
    auto p = std::make_shared<ProcessInfo>();
    p->pid = ev.pid;
    p->ppid = ev.ppid;
    p->creatorPid = ev.creatorPid;
    p->sessionId = ev.sessionId;
    p->integrityRid = ev.integrityRid;
    p->createTime = ev.createTime;
    p->logonId = ev.logonId;
    p->elevated = (ev.flags & BST_PROC_FLAG_ELEVATED) != 0;
    p->image = paths_.ToDos(ev.image);
    p->commandLine = std::move(ev.commandLine);
    if (!ev.parentImage.empty()) p->parentImage = paths_.ToDos(ev.parentImage);
    if (auto parent = processes_.Find(ev.ppid)) {
        if (p->parentImage.empty()) p->parentImage = parent->image;
        p->parentCommandLine = parent->commandLine;
        p->parentUser = parent->user;
    }
    p->user = sids_.Resolve(ev.sid, &p->sid);
    p->eventId = storage_.NextEventId();

    if (!processes_.Insert(p)) {
        a.duplicate = true;
        // The driver gave up waiting for our verdict and re-delivered the event:
        // the process is running although policy wanted it blocked.
        if (ev.flags & BST_PROC_FLAG_VERDICT_TIMEOUT) {
            auto existing = processes_.Find(ev.pid);
            if (existing && existing->blockDecision) remediator_.Kill(ev.pid, false);
        }
        return a;
    }
    a.process = p;

    auto policy = CurrentPolicy();
    if (!IsExcluded(p->image)) {
        if (auto rules = sigmaRules()) {
            ProcessSigmaEvent sigmaEvent(*p, files_);
            auto all = rules->Evaluate(sigmaEvent);
            std::vector<sigma::Match> correlations;
            if (auto corr = correlator()) correlations = corr->Process(sigmaEvent, all);
            // Rules marked "generate: false" only feed correlation rules.
            for (const auto& m : all)
                if (m.rule->standalone) a.sigmaMatches.push_back(m);
            a.sigmaMatches.insert(a.sigmaMatches.end(), correlations.begin(), correlations.end());
        }
        if (policy->onExecuteScan && !p->image.empty()) {
            auto verdict = scanner_->CheckImage(p->image, synchronous && policy->syncScanMaxMB > 0,
                                                static_cast<uint64_t>(policy->syncScanMaxMB) << 20, &a.yaraMatches);
            a.imageUnknown = verdict == ScanManager::ImageVerdict::Unknown;
            if (verdict != ScanManager::ImageVerdict::Malicious) a.yaraMatches.clear();
        }
    }
    // EPP: a known-malicious image never runs. EDR: Protect mode prevents
    // processes matching rules at or above the configured level.
    if (!a.yaraMatches.empty()) a.block = true;
    if (policy->protectMode) {
        for (const auto& m : a.sigmaMatches)
            if (m.rule->level >= policy->responseLevel) a.block = true;
    }
    p->blockDecision = a.block;
    return a;
}

void Agent::Commit(Analysis& a) {
    if (!a.process) return;
    ProcessInfo& p = *a.process;
    ++eventsProcessed_;
    auto policy = CurrentPolicy();

    std::string verdict = "allowed";
    std::string responseAction;
    std::string killError;
    if (a.block) {
        if (a.verdictApplied) {
            verdict = "blocked";
            responseAction = "blocked";
            ++processesBlocked_;
            p.exited = true;
            p.exitTimeMs = win::NowUnixMs();
        } else {
            KillResult kr = remediator_.Kill(p.pid, false);
            verdict = kr.ok ? "killed" : "kill_failed";
            responseAction = verdict;
            killError = kr.error;
        }
    } else if (!a.sigmaMatches.empty()) {
        verdict = "alert";
    }

    EventRecord e;
    e.id = p.eventId;
    e.ts = p.createTime ? win::FileTimeToUnixMs(p.createTime) : win::NowUnixMs();
    e.pid = p.pid;
    e.ppid = p.ppid;
    e.session = p.sessionId;
    e.image = text::Narrow(p.image);
    e.commandLine = text::Narrow(p.commandLine);
    e.parentImage = text::Narrow(p.parentImage);
    e.user = text::Narrow(p.user);
    e.integrity = text::Narrow(IntegrityName(p.integrityRid));
    e.verdict = verdict;
    e.sensor = a.sensor;
    e.threats = static_cast<int>(a.sigmaMatches.size() + (a.yaraMatches.empty() ? 0 : 1));
    storage_.QueueEvent(e);

    std::string sha256;
    if (!a.sigmaMatches.empty()) {
        if (auto h = files_.Hashes(p.image)) sha256 = h->sha256;
    }
    for (const auto& m : a.sigmaMatches) {
        const sigma::RuleInfo& r = *m.rule;
        bool responded = a.block && r.level >= policy->responseLevel && policy->protectMode;
        ThreatRecord t;
        t.ts = win::NowUnixMs();
        t.engine = "sigma";
        t.ruleId = r.id;
        t.ruleName = r.title;
        t.severity = sigma::LevelName(r.level);
        t.action = responded ? responseAction : "alert";
        t.status = (responded && (responseAction == "blocked" || responseAction == "killed")) ? "mitigated" : "active";
        t.path = e.image;
        t.pid = p.pid;
        t.commandLine = e.commandLine;
        t.user = e.user;
        t.parentImage = e.parentImage;
        t.sha256 = sha256;
        t.description = r.description;
        json tactics;
        SplitAttackTags(r.tags, t.mitre, tactics);
        json details = {{"ruleSource", r.source},
                        {"tactics", tactics},
                        {"tags", r.tags},
                        {"references", r.references},
                        {"falsepositives", r.falsepositives},
                        {"sensor", a.sensor},
                        {"integrity", e.integrity},
                        {"parentCommandLine", text::Narrow(p.parentCommandLine)},
                        {"ppid", p.ppid},
                        {"verdict", verdict}};
        if (!killError.empty()) details["killError"] = killError;
        t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
        t.eventId = p.eventId;
        RaiseThreat(t);
    }

    if (!a.yaraMatches.empty()) {
        HandleMaliciousFile(p.image, a.yaraMatches, p.pid, "on-execute", a.verdictApplied);
    } else if (a.imageUnknown && policy->onExecuteScan) {
        scanner_->QueueImage(p.image, p.pid);
    }

    // Dynamic unpacking: packed programs and programs from user-writable
    // folders are re-scanned in memory once they had time to unpack.
    if (policy->memoryScanning && (verdict == "allowed" || verdict == "alert") && !IsExcluded(p.image) &&
        memory_->IsUnpackCandidate(p.image)) {
        memory_->Queue(p.pid, "post-execution", false, 3000);
        memory_->Queue(p.pid, "post-execution", false, 15000);
    }

    json pj = ProcessJson(p);
    pj["verdict"] = verdict;
    pj["eventId"] = p.eventId;
    pj["threats"] = e.threats;
    Broadcast("process", pj);
}

void Agent::HandleExit(const RawEvent& ev) {
    processes_.MarkExited(ev.pid, ev.createTime, win::NowUnixMs());
}

// Asynchronous file scan requests from the driver: files closed after a
// write, and files opened while too large to scan inline.
void Agent::HandleFileScanEvent(const RawEvent& ev) {
    std::wstring path = paths_.ToDos(ev.filePath);
    const char* source = ev.scanReason == BstScanReasonWrite ? "on-write" : "on-access";
    scanner_->QueueFile(path, ev.pid, source);
}

// ======================================================================= telemetry

std::wstring Agent::ProcessImage(uint32_t pid, std::wstring* user) {
    if (auto p = processes_.Find(pid)) {
        if (user) *user = p->user;
        return p->image;
    }
    win::Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pid));
    wchar_t path[MAX_PATH * 2];
    DWORD len = static_cast<DWORD>(std::size(path));
    if (h && QueryFullProcessImageNameW(h.Get(), 0, path, &len)) return std::wstring(path, len);
    return {};
}

// Kernel image paths: \Device\HarddiskVolumeN\..., \SystemRoot\..., \??\C:\...
std::wstring Agent::KernelPathToDos(const std::wstring& path) {
    static const std::wstring kSystemRoot = L"\\SystemRoot\\";
    if (path.size() > kSystemRoot.size() && _wcsnicmp(path.c_str(), kSystemRoot.c_str(), kSystemRoot.size()) == 0)
        return win::JoinPath(win::ExpandEnv(L"%SystemRoot%"), path.substr(kSystemRoot.size()));
    if (path.size() > 4 && path.compare(0, 4, L"\\??\\") == 0) return path.substr(4);
    if (path.size() > 9 && _wcsnicmp(path.c_str(), L"system32\\", 9) == 0)
        return win::JoinPath(win::ExpandEnv(L"%SystemRoot%"), path);
    return paths_.ToDos(path);
}

// Network connections and DNS queries repeat constantly (keep-alive, retries):
// one event per (process, endpoint) per minute is enough for detection.
bool Agent::DuplicateTelemetry(const std::string& key, int64_t nowMs) {
    std::lock_guard<std::mutex> lock(telemetryMu_);
    auto it = recentTelemetry_.find(key);
    if (it != recentTelemetry_.end() && nowMs - it->second < 60000) return true;
    if (recentTelemetry_.size() > 20000) {
        for (auto i = recentTelemetry_.begin(); i != recentTelemetry_.end();)
            i = nowMs - i->second >= 60000 ? recentTelemetry_.erase(i) : std::next(i);
        if (recentTelemetry_.size() > 20000) recentTelemetry_.clear();
    }
    recentTelemetry_[key] = nowMs;
    return false;
}

namespace {

// Module of `pid` that contains `address` (empty: not inside any module,
// i.e. injected code).
std::wstring ModuleContaining(uint32_t pid, uint64_t address) {
    if (!address) return {};
    win::Handle h(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!h) return {};
    HMODULE modules[1024];
    DWORD needed = 0;
    if (!EnumProcessModulesEx(h.Get(), modules, sizeof(modules), &needed, LIST_MODULES_ALL)) return {};
    size_t count = std::min<size_t>(needed / sizeof(HMODULE), std::size(modules));
    for (size_t i = 0; i < count; ++i) {
        MODULEINFO mi{};
        if (!GetModuleInformation(h.Get(), modules[i], &mi, sizeof(mi))) continue;
        uint64_t base = reinterpret_cast<uint64_t>(mi.lpBaseOfDll);
        if (address >= base && address < base + mi.SizeOfImage) {
            wchar_t path[MAX_PATH * 2];
            DWORD n = GetModuleFileNameExW(h.Get(), modules[i], path, static_cast<DWORD>(std::size(path)));
            return n ? std::wstring(path, n) : std::wstring();
        }
    }
    return {};
}

const char* RegistryEventType(uint32_t kind) {
    switch (kind) {
        case BstRegistryCreateKey: return "CreateKey";
        case BstRegistrySetValue: return "SetValue";
        case BstRegistryDeleteKey: return "DeleteKey";
        case BstRegistryDeleteValue: return "DeleteValue";
        case BstRegistryRenameKey: return "RenameKey";
        default: return "";
    }
}

}  // namespace

void Agent::HandleTelemetry(RawEvent& ev) {
    using sigma::Category;
    using sigma::Field;
    const int64_t now = win::NowUnixMs();
    auto policy = CurrentPolicy();

    Category category = Category::FileEvent;
    uint32_t actorPid = 0;     // process a response would terminate
    std::wstring target;       // main object, for storage and threats
    bool storeOnlyOnMatch = false;

    switch (ev.type) {
        case RawEvent::Type::ImageLoad:
            category = (ev.flags & BST_IMAGE_FLAG_KERNEL) ? Category::DriverLoad : Category::ImageLoad;
            break;
        case RawEvent::Type::RemoteThread: category = Category::CreateRemoteThread; break;
        case RawEvent::Type::ProcessAccess: category = Category::ProcessAccess; break;
        case RawEvent::Type::FileActivity:
            category = ev.kind == BstFileActivityRename   ? Category::FileRename
                       : ev.kind == BstFileActivityDelete ? Category::FileDelete
                                                          : Category::FileEvent;
            break;
        case RawEvent::Type::Registry:
            category = ev.kind == BstRegistryCreateKey                                         ? Category::RegistryAdd
                       : (ev.kind == BstRegistrySetValue || ev.kind == BstRegistryRenameKey) ? Category::RegistrySet
                                                                                               : Category::RegistryDelete;
            break;
        case RawEvent::Type::Network: category = Category::NetworkConnection; break;
        case RawEvent::Type::Dns: category = Category::DnsQuery; break;
        default: return;
    }

    TelemetryEvent te(category, now, files_);
    std::wstring image, user;
    switch (ev.type) {
        case RawEvent::Type::ImageLoad: {
            std::wstring loaded = KernelPathToDos(ev.filePath);
            te.Set(Field::ImageLoaded, loaded);
            te.SetPeFile(loaded);
            if (ev.signatureLevel != 0) {
                bool signedImage = ev.signatureLevel >= 4;  // SE_SIGNING_LEVEL_AUTHENTICODE and above
                te.Set(Field::Signed, signedImage ? L"true" : L"false");
                te.Set(Field::SignatureStatus, signedImage ? L"Valid" : L"Unavailable");
            }
            target = loaded;
            if (category == Category::ImageLoad) {
                actorPid = ev.pid;
                image = ProcessImage(ev.pid, &user);
                if (!image.empty() && _wcsicmp(image.c_str(), loaded.c_str()) == 0) return;  // the program itself
                te.Set(Field::Image, image);
                te.Set(Field::ProcessId, std::to_wstring(ev.pid));
                te.Set(Field::User, user);
                storeOnlyOnMatch = true;  // hundreds per process start
            }
            break;
        }
        case RawEvent::Type::RemoteThread: {
            std::wstring targetUser;
            image = ProcessImage(ev.sourcePid, &user);
            std::wstring targetImage = ProcessImage(ev.targetPid, &targetUser);
            actorPid = ev.sourcePid;
            te.Set(Field::SourceImage, image);
            te.Set(Field::TargetImage, targetImage);
            te.Set(Field::SourceProcessId, std::to_wstring(ev.sourcePid));
            te.Set(Field::TargetProcessId, std::to_wstring(ev.targetPid));
            te.Set(Field::SourceUser, user);
            te.Set(Field::TargetUser, targetUser);
            te.Set(Field::StartAddress, Hex(ev.startAddress, false));
            te.Set(Field::StartModule, ModuleContaining(ev.targetPid, ev.startAddress));
            target = targetImage;
            break;
        }
        case RawEvent::Type::ProcessAccess: {
            std::wstring targetUser;
            image = ProcessImage(ev.sourcePid, &user);
            std::wstring targetImage = ProcessImage(ev.targetPid, &targetUser);
            actorPid = ev.sourcePid;
            te.Set(Field::SourceImage, image);
            te.Set(Field::TargetImage, targetImage);
            te.Set(Field::SourceProcessId, std::to_wstring(ev.sourcePid));
            te.Set(Field::TargetProcessId, std::to_wstring(ev.targetPid));
            te.Set(Field::SourceUser, user);
            te.Set(Field::TargetUser, targetUser);
            te.Set(Field::GrantedAccess, Hex(ev.access));
            target = targetImage;
            break;
        }
        case RawEvent::Type::FileActivity:
            actorPid = ev.pid;
            image = ProcessImage(ev.pid, &user);
            target = paths_.ToDos(ev.filePath);
            te.Set(Field::Image, image);
            te.Set(Field::ProcessId, std::to_wstring(ev.pid));
            te.Set(Field::User, user);
            te.Set(Field::TargetFilename, target);
            if (!ev.sourcePath.empty()) te.Set(Field::SourceFilename, paths_.ToDos(ev.sourcePath));
            break;
        case RawEvent::Type::Registry: {
            actorPid = ev.pid;
            image = ProcessImage(ev.pid, &user);
            std::wstring key = RegistryPathToSysmon(ev.regKey);
            target = key;
            if (ev.kind == BstRegistrySetValue || ev.kind == BstRegistryDeleteValue)
                target += L"\\" + (ev.regValue.empty() ? std::wstring(L"(Default)") : ev.regValue);
            te.Set(Field::Image, image);
            te.Set(Field::ProcessId, std::to_wstring(ev.pid));
            te.Set(Field::User, user);
            te.Set(Field::EventType, text::Widen(RegistryEventType(ev.kind)));
            te.Set(Field::TargetObject, target);
            if (ev.kind == BstRegistrySetValue) te.Set(Field::Details, RegistryDetails(ev.regType, ev.regData, ev.regDataSize));
            if (ev.kind == BstRegistryRenameKey) te.Set(Field::Details, ev.regValue);
            break;
        }
        case RawEvent::Type::Network: {
            if (DuplicateTelemetry("net|" + std::to_string(ev.pid) + "|" + text::Narrow(ev.remoteIp) + "|" +
                                       std::to_string(ev.remotePort) + "|" + (ev.initiated ? "o" : "i"),
                                   now))
                return;
            actorPid = ev.pid;
            image = ProcessImage(ev.pid, &user);
            te.Set(Field::Image, image);
            te.Set(Field::ProcessId, std::to_wstring(ev.pid));
            te.Set(Field::User, user);
            te.Set(Field::Protocol, ev.protocol);
            te.Set(Field::Initiated, ev.initiated ? L"true" : L"false");
            te.Set(Field::SourceIp, ev.localIp);
            te.Set(Field::SourcePort, std::to_wstring(ev.localPort));
            te.Set(Field::DestinationIp, ev.remoteIp);
            te.Set(Field::DestinationPort, std::to_wstring(ev.remotePort));
            te.Set(Field::DestinationIsIpv6, ev.ipv6 ? L"true" : L"false");
            {
                std::lock_guard<std::mutex> lock(telemetryMu_);
                auto it = dnsNames_.find(ev.remoteIp);
                if (it != dnsNames_.end()) te.Set(Field::DestinationHostname, it->second);
            }
            target = ev.remoteIp + L":" + std::to_wstring(ev.remotePort);
            break;
        }
        case RawEvent::Type::Dns: {
            // Remember answers so connections can be attributed to host names.
            {
                std::lock_guard<std::mutex> lock(telemetryMu_);
                std::wstring results = ev.queryResults;
                size_t start = 0;
                while (start < results.size()) {
                    size_t end = results.find(L';', start);
                    std::wstring ip = results.substr(start, end == std::wstring::npos ? std::wstring::npos : end - start);
                    if (ip.rfind(L"::ffff:", 0) == 0) ip = ip.substr(7);
                    if (!ip.empty() && ip.find_first_not_of(L"0123456789abcdefABCDEF.:") == std::wstring::npos) {
                        if (dnsNames_.size() > 8192) dnsNames_.clear();
                        dnsNames_[ip] = ev.queryName;
                    }
                    if (end == std::wstring::npos) break;
                    start = end + 1;
                }
            }
            if (DuplicateTelemetry("dns|" + std::to_string(ev.pid) + "|" + text::Narrow(text::Lower(ev.queryName)), now))
                return;
            actorPid = ev.pid;
            image = ProcessImage(ev.pid, &user);
            te.Set(Field::Image, image);
            te.Set(Field::ProcessId, std::to_wstring(ev.pid));
            te.Set(Field::User, user);
            te.Set(Field::QueryName, ev.queryName);
            te.Set(Field::QueryStatus, std::to_wstring(ev.queryStatus));
            te.Set(Field::QueryResults, ev.queryResults);
            target = ev.queryName;
            break;
        }
        default:
            return;
    }

    // ---- detection
    std::vector<sigma::Match> matches;
    if (auto rules = sigmaRules()) {
        auto all = rules->Evaluate(te);
        std::vector<sigma::Match> correlations;
        if (auto corr = correlator()) correlations = corr->Process(te, all);
        for (const auto& m : all)
            if (m.rule->standalone) matches.push_back(m);
        matches.insert(matches.end(), correlations.begin(), correlations.end());
    }

    // ---- response: terminate the acting process for rules at or above the
    // response level (detection happens after the fact: nothing to block).
    std::string verdict = matches.empty() ? "" : "alert";
    std::string killError;
    bool respond = false;
    if (policy->protectMode && actorPid > 4 && !IsExcluded(image)) {
        for (const auto& m : matches)
            if (m.rule->level >= policy->responseLevel) respond = true;
    }
    if (respond) {
        KillResult kr = remediator_.Kill(actorPid, false);
        verdict = kr.ok ? "killed" : "kill_failed";
        killError = kr.error;
    }

    json fields = te.ToJson();
    const std::string categoryName = sigma::CategoryName(category);
    {
        std::lock_guard<std::mutex> lock(telemetryMu_);
        ++telemetryCounts_[categoryName];
    }
    for (const auto& m : matches) {
        const sigma::RuleInfo& r = *m.rule;
        bool responded = respond && r.level >= policy->responseLevel;
        ThreatRecord t;
        t.ts = now;
        t.engine = "sigma";
        t.ruleId = r.id;
        t.ruleName = r.title;
        t.severity = sigma::LevelName(r.level);
        t.action = responded ? verdict : "alert";
        t.status = (responded && verdict == "killed") ? "mitigated" : "active";
        t.path = text::Narrow(image.empty() ? target : image);
        t.pid = actorPid;
        t.user = text::Narrow(user);
        if (auto p = processes_.Find(actorPid)) {
            t.commandLine = text::Narrow(p->commandLine);
            t.parentImage = text::Narrow(p->parentImage);
        }
        t.description = r.description;
        json tactics;
        SplitAttackTags(r.tags, t.mitre, tactics);
        json details = {{"ruleSource", r.source},     {"tactics", tactics},
                        {"tags", r.tags},             {"references", r.references},
                        {"falsepositives", r.falsepositives},
                        {"category", categoryName},   {"target", text::Narrow(target)},
                        {"fields", fields},           {"verdict", verdict},
                        {"correlation", r.correlation}};
        if (!killError.empty()) details["killError"] = killError;
        t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
        RaiseThreat(t);
    }

    // Code injected into another process: look at the target's memory.
    if (ev.type == RawEvent::Type::RemoteThread && policy->memoryScanning)
        memory_->Queue(ev.targetPid, "remote thread from " + text::Narrow(image), false, 1500);

    // ---- storage
    if (storeOnlyOnMatch && matches.empty()) return;
    TelemetryRecord rec;
    rec.ts = now;
    rec.category = categoryName;
    rec.pid = actorPid;
    rec.image = text::Narrow(image);
    rec.target = text::Narrow(target);
    rec.user = text::Narrow(user);
    rec.fields = fields.dump(-1, ' ', false, json::error_handler_t::replace);
    rec.verdict = verdict;
    rec.threats = static_cast<int>(matches.size());
    if (!matches.empty()) Broadcast("telemetry", ToJson(rec));
    storage_.QueueTelemetry(std::move(rec));
}

void Agent::HandleTamper(const RawEvent& ev) {
    static const char* kNames[] = {"",
                                   "Attempt to terminate or inject into the Bastion agent",
                                   "Attempt to tamper with a Bastion agent thread",
                                   "Attempt to modify protected Bastion files",
                                   "Attempt to modify protected Bastion registry keys",
                                   "Attempt to unload the Bastion kernel sensor"};
    ThreatRecord t;
    t.ts = win::NowUnixMs();
    t.engine = "tamper";
    uint32_t kind = ev.tamperKind < 6 ? ev.tamperKind : 0;
    t.ruleId = "bastion.tamper." + std::to_string(kind);
    t.ruleName = kind ? kNames[kind] : "Tamper attempt blocked";
    t.severity = "high";
    t.status = "mitigated";
    t.action = "blocked";
    t.pid = ev.sourcePid;
    t.mitre = "T1562.001";
    t.description = "Bastion anti-tamper protection blocked an operation against the security agent.";
    if (auto src = processes_.Find(ev.sourcePid)) {
        t.path = text::Narrow(src->image);
        t.commandLine = text::Narrow(src->commandLine);
        t.user = text::Narrow(src->user);
        t.parentImage = text::Narrow(src->parentImage);
    } else {
        win::Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, ev.sourcePid));
        wchar_t path[MAX_PATH * 2];
        DWORD len = static_cast<DWORD>(std::size(path));
        if (h && QueryFullProcessImageNameW(h.Get(), 0, path, &len)) t.path = text::Narrow(std::wstring(path, len));
    }
    json details = {{"kind", kind},
                    {"targetPid", ev.targetPid},
                    {"access", Hex32(ev.access)},
                    {"target", text::Narrow(paths_.ToDos(ev.target))}};
    t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
    RaiseThreat(t);
}

void Agent::PipelineLoop() {
    auto lastPrune = std::chrono::steady_clock::now();
    for (;;) {
        std::deque<RawEvent> raws;
        std::deque<Analysis> commits;
        {
            std::unique_lock<std::mutex> lock(pipeMu_);
            pipeCv_.wait_for(lock, std::chrono::seconds(5),
                             [&] { return stopping_ || !rawQueue_.empty() || !commitQueue_.empty(); });
            if (stopping_ && rawQueue_.empty() && commitQueue_.empty()) break;
            raws.swap(rawQueue_);
            commits.swap(commitQueue_);
        }
        for (auto& a : commits) {
            try {
                Commit(a);
            } catch (const std::exception& e) {
                LOGE("pipeline: commit failed: %s", e.what());
            }
        }
        for (auto& ev : raws) {
            try {
                switch (ev.type) {
                    case RawEvent::Type::ProcessCreate: {
                        Analysis a = Analyze(ev, false);
                        if (!a.duplicate) Commit(a);
                        break;
                    }
                    case RawEvent::Type::ProcessExit:
                        HandleExit(ev);
                        break;
                    case RawEvent::Type::Tamper:
                        HandleTamper(ev);
                        break;
                    case RawEvent::Type::FileScan:
                        HandleFileScanEvent(ev);
                        break;
                    case RawEvent::Type::ImageLoad:
                    case RawEvent::Type::RemoteThread:
                    case RawEvent::Type::ProcessAccess:
                    case RawEvent::Type::FileActivity:
                    case RawEvent::Type::Registry:
                    case RawEvent::Type::Network:
                    case RawEvent::Type::Dns:
                        HandleTelemetry(ev);
                        break;
                }
            } catch (const std::exception& e) {
                LOGE("pipeline: event failed: %s", e.what());
            }
        }
        auto now = std::chrono::steady_clock::now();
        if (now - lastPrune > std::chrono::seconds(30)) {
            processes_.Prune(win::NowUnixMs());
            lastPrune = now;
        }
    }
}

// ======================================================================= threats

void Agent::RaiseThreat(ThreatRecord& t) {
    const int64_t now = win::NowUnixMs();
    {
        std::lock_guard<std::mutex> lock(rateMu_);
        auto& times = threatTimes_[t.ruleId];
        while (!times.empty() && now - times.front() > kThreatWindowMs) times.pop_front();
        if (times.size() >= kMaxThreatsPerRuleWindow) {
            ++suppressedThreats_;
            LOGW("threat suppressed (rate limit): %s pid %u", t.ruleName.c_str(), t.pid);
            return;
        }
        times.push_back(now);
    }
    if (t.ts == 0) t.ts = now;
    storage_.InsertThreat(t);
    LOGW("THREAT [%s/%s] %s | %s | pid %u | action %s", t.engine.c_str(), t.severity.c_str(), t.ruleName.c_str(),
         t.path.c_str(), t.pid, t.action.c_str());
    AppendAlertLog(t);
    Broadcast("threat", ToJson(t));
}

void Agent::AppendAlertLog(const ThreatRecord& t) {
    // JSON lines for SIEM forwarders (Splunk UF, Elastic Agent, Wazuh, ...).
    json j = ToJson(t);
    j["timestamp"] = win::FormatUtcIso8601(t.ts);
    j["host"] = text::Narrow(win::ComputerName());
    j["product"] = BST_PRODUCT_NAME;
    std::string line = j.dump(-1, ' ', false, json::error_handler_t::replace) + "\n";
    std::lock_guard<std::mutex> lock(alertLogMu_);
    std::wstring path = win::JoinPath(win::Paths().logDir, L"alerts.jsonl");
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data) && data.nFileSizeLow > (32u << 20))
        MoveFileExW(path.c_str(), (path + L".1").c_str(), MOVEFILE_REPLACE_EXISTING);
    win::Handle f(CreateFileW(path.c_str(), FILE_APPEND_DATA, FILE_SHARE_READ, nullptr, OPEN_ALWAYS,
                              FILE_ATTRIBUTE_NORMAL, nullptr));
    if (f) {
        DWORD written = 0;
        WriteFile(f.Get(), line.data(), static_cast<DWORD>(line.size()), &written, nullptr);
    }
}

void Agent::HandleMaliciousFile(const std::wstring& path, const std::vector<YaraMatch>& matches, uint32_t pid,
                                const std::string& source, bool executionBlocked, const std::string& archiveMember) {
    if (matches.empty() || IsExcluded(path)) return;
    const int64_t now = win::NowUnixMs();
    {
        std::lock_guard<std::mutex> lock(recentFilesMu_);
        std::wstring key = text::Lower(path);
        for (auto it = recentMaliciousFiles_.begin(); it != recentMaliciousFiles_.end();)
            it = now - it->second > 60000 ? recentMaliciousFiles_.erase(it) : std::next(it);
        if (recentMaliciousFiles_.count(key)) return;  // already being handled
        recentMaliciousFiles_[key] = now;
    }

    const YaraMatch* top = &matches[0];
    for (const auto& m : matches)
        if (SeverityRank(m.severity) > SeverityRank(top->severity)) top = &m;

    FileHashes hashes;
    FileInfoCache::ComputeHashes(path, hashes);

    std::vector<uint32_t> killed;
    std::vector<uint32_t> targets = processes_.FindByImage(path);
    // For on-execute detections `pid` is the process running the file. For
    // on-write / on-access it is the process that wrote or opened the file
    // (a browser, mail client, Explorer...), which must not be killed.
    if (source == "on-execute" && pid && !executionBlocked &&
        std::find(targets.begin(), targets.end(), pid) == targets.end())
        targets.push_back(pid);
    for (uint32_t target : targets) {
        if (remediator_.Kill(target, false).ok) killed.push_back(target);
    }

    std::string deleteError;
    DeleteOutcome outcome = remediator_.RemoveFile(path, &deleteError);

    ThreatRecord t;
    t.ts = now;
    t.engine = "yara";
    t.ruleId = top->ns + ":" + top->rule;
    t.ruleName = top->rule;
    if (matches.size() > 1) t.ruleName += " (+" + std::to_string(matches.size() - 1) + " more)";
    t.severity = top->severity.empty() ? "high" : top->severity;
    t.action = DeleteOutcomeName(outcome);
    if (executionBlocked) t.action = std::string("blocked, ") + t.action;
    t.status = (outcome == DeleteOutcome::Deleted || outcome == DeleteOutcome::NotFound ||
                outcome == DeleteOutcome::PendingReboot)
                   ? "mitigated"
                   : "active";
    t.path = text::Narrow(path);
    t.pid = pid;
    t.sha256 = hashes.sha256;
    t.description = top->description;
    t.mitre = top->mitre;
    if (pid) {
        if (auto p = processes_.Find(pid)) {
            t.commandLine = text::Narrow(p->commandLine);
            t.user = text::Narrow(p->user);
            t.parentImage = text::Narrow(p->parentImage);
        }
    }
    json m = json::array();
    for (const auto& x : matches)
        m.push_back({{"rule", x.rule}, {"namespace", x.ns}, {"severity", x.severity}, {"description", x.description}});
    json details = {{"source", source},       {"matches", m},       {"killedPids", killed},
                    {"md5", hashes.md5},      {"sha1", hashes.sha1}, {"executionBlocked", executionBlocked}};
    if (!deleteError.empty()) details["deleteError"] = deleteError;
    if (!archiveMember.empty()) {
        details["archiveMember"] = archiveMember;
        t.description = (t.description.empty() ? std::string("Malicious file") : t.description) + " inside archive member " +
                        archiveMember;
    }
    t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
    RaiseThreat(t);
}

// ======================================================================= rules

void Agent::LoadRules() {
    const auto& paths = win::Paths();
    auto policy = CurrentPolicy();
    auto rules = std::make_shared<sigma::RuleSet>();
    for (const auto& [dir, label] : {std::pair<std::wstring, std::string>{paths.builtinSigma, "builtin"},
                                     std::pair<std::wstring, std::string>{paths.customSigma, "custom"}}) {
        for (const auto& name : ListFiles(dir, {L"*.yml", L"*.yaml"})) {
            std::string content;
            if (!win::ReadFileBytes(win::JoinPath(dir, name), content, 4u << 20)) continue;
            rules->AddYaml(content, label + "/" + text::Narrow(name));
        }
    }
    rules->Finalize();
    rules->SetDisabled(policy->disabledSigmaRules);
    size_t supported = rules->SupportedCount();
    size_t total = rules->Rules().size();
    {
        std::lock_guard<std::mutex> lock(rulesMu_);
        sigma_ = rules;
        correlator_ = std::make_shared<sigma::Correlator>(rules);
    }
    LOGI("sigma: %zu of %zu rules active", supported, total);
    yara_.Load({{paths.builtinYara, true}, {paths.customYara, false}}, policy->disabledYaraRules);
    // New rules invalidate every cached on-access verdict in the driver. A
    // value unrelated to earlier agent runs avoids trusting their verdicts.
    uint32_t generation = static_cast<uint32_t>(GetTickCount64() ^ (yara_.Generation() * 0x9E3779B97F4A7C15ull));
    scanGeneration_ = generation == 0 ? 1 : generation;
    if (driverConnected_) driver_.SetScanGeneration(scanGeneration_.load());
    Broadcast("rules", json{{"sigma", supported}, {"yara", yara_.RuleCount()}});
}

void Agent::RuleWatcherLoop() {
    const auto& paths = win::Paths();
    std::vector<win::Handle> owned;
    std::vector<HANDLE> waits{stopEvent_.Get()};
    for (const auto& dir : {paths.customYara, paths.customSigma}) {
        HANDLE h = FindFirstChangeNotificationW(dir.c_str(), FALSE,
                                                FILE_NOTIFY_CHANGE_FILE_NAME | FILE_NOTIFY_CHANGE_LAST_WRITE);
        if (h != INVALID_HANDLE_VALUE) {
            waits.push_back(h);
        }
    }
    for (;;) {
        DWORD w = WaitForMultipleObjects(static_cast<DWORD>(waits.size()), waits.data(), FALSE, INFINITE);
        if (w == WAIT_OBJECT_0 || w == WAIT_FAILED) break;
        // Debounce bursts of changes (copying several files at once).
        if (WaitForSingleObject(stopEvent_.Get(), 2000) == WAIT_OBJECT_0) break;
        for (size_t i = 1; i < waits.size(); ++i) FindNextChangeNotification(waits[i]);
        LOGI("rule directory changed, reloading rules");
        LoadRules();
    }
    for (size_t i = 1; i < waits.size(); ++i) FindCloseChangeNotification(waits[i]);
}

// ======================================================================= scheduler

void Agent::SchedulerLoop() {
    int lastScheduledDay = -1;
    auto lastPrune = std::chrono::steady_clock::now() - std::chrono::hours(5);
    while (WaitForSingleObject(stopEvent_.Get(), 1000) == WAIT_TIMEOUT) {
        const int64_t now = win::NowUnixMs();

        if (reconnectDriver_.exchange(false)) OnDriverDisconnected();
        if (!driverConnected_ && now - lastDriverAttemptMs_ > 30000) {
            if (ConnectDriver())
                LOGI("kernel sensor reconnected");
        }

        int64_t until = maintenanceUntil_.load();
        if (until != 0 && now > until) {
            LOGI("maintenance window expired");
            LeaveMaintenance();
        }

        auto policy = CurrentPolicy();
        SYSTEMTIME lt;
        GetLocalTime(&lt);
        if (policy->scheduledScan && lt.wDay != lastScheduledDay &&
            (lt.wHour > policy->scheduledScanHour ||
             (lt.wHour == policy->scheduledScanHour && lt.wMinute >= policy->scheduledScanMinute))) {
            if (lastScheduledDay == -1 && (now - startedMs_) < 60000) {
                // Do not fire a missed schedule immediately at boot; wait for the next day.
                lastScheduledDay = lt.wDay;
            } else if (!scanner_->Running()) {
                std::string err;
                if (scanner_->StartScan(policy->scheduledScanType, {}, "schedule", &err)) lastScheduledDay = lt.wDay;
            }
        }

        auto steadyNow = std::chrono::steady_clock::now();
        if (steadyNow - lastPrune > std::chrono::hours(6)) {
            storage_.Prune(policy->eventRetentionDays, 90);
            lastPrune = steadyNow;
        }
    }
}

// ======================================================================= tamper / maintenance

void Agent::SetTamperProtection(bool enabled) {
    Policy p = *CurrentPolicy();
    p.tamperProtection = enabled;
    UpdatePolicy(p, true);
    ApplyDriverPolicy();
    if (onControlsChanged_) onControlsChanged_();
    LOGW("tamper protection %s", enabled ? "enabled" : "DISABLED");
}

void Agent::EnterMaintenance(int minutes) {
    minutes = std::clamp(minutes, 1, 120);
    maintenanceUntil_ = win::NowUnixMs() + int64_t(minutes) * 60000;
    if (driverConnected_) {
        driver_.SetProtection(0, false);
        driver_.SetVerdictMode(false, 0);
    }
    LOGW("maintenance mode for %d minutes: self-protection suspended, service stop allowed", minutes);
    if (onControlsChanged_) onControlsChanged_();
}

void Agent::LeaveMaintenance() {
    maintenanceUntil_ = 0;
    ApplyDriverPolicy();
    if (onControlsChanged_) onControlsChanged_();
}

// ======================================================================= control channel

json Agent::ProcessJson(const ProcessInfo& p) const {
    return json{{"pid", p.pid},
                {"ppid", p.ppid},
                {"image", text::Narrow(p.image)},
                {"commandLine", text::Narrow(p.commandLine)},
                {"parentImage", text::Narrow(p.parentImage)},
                {"user", text::Narrow(p.user)},
                {"integrity", text::Narrow(IntegrityName(p.integrityRid))},
                {"session", p.sessionId},
                {"elevated", p.elevated},
                {"ts", p.createTime ? win::FileTimeToUnixMs(p.createTime) : 0},
                {"exited", p.exited.load()}};
}

json Agent::StatusJson() {
    auto policy = CurrentPolicy();
    auto rules = sigmaRules();
    json driver = {{"connected", driverConnected_.load()}, {"error", driverError_}};
    if (driverConnected_) {
        driver["version"] = driverInfo_.DriverVersion;
        driver["protocol"] = driverInfo_.ProtocolVersion;
        driver["capabilities"] = driverInfo_.Capabilities;
        BST_DRIVER_STATS stats{};
        if (driver_.GetStats(stats)) {
            driver["protectionFlags"] = stats.ProtectionFlags;
            driver["eventsSent"] = stats.EventsSent;
            driver["eventsDropped"] = stats.EventsDropped;
            driver["tamperBlocked"] = stats.TamperBlocked;
            driver["processesBlocked"] = stats.ProcessesBlocked;
            driver["verdictTimeouts"] = stats.VerdictTimeouts;
            driver["queueDepth"] = stats.QueueDepth;
            driver["capabilities"] = stats.Capabilities;
            driver["fileScansRequested"] = stats.FileScansRequested;
            driver["fileScanCacheHits"] = stats.FileScanCacheHits;
            driver["fileScanTimeouts"] = stats.FileScanTimeouts;
            driver["filesBlocked"] = stats.FilesBlocked;
            driver["fileScansQueued"] = stats.FileScansQueued;
        }
        if (fileScan_) driver["onAccess"] = fileScan_->Stats();
    }
    std::string sensor = driverConnected_ ? "kernel" : (etw_.Running() ? "etw" : "none");
    int64_t now = win::NowUnixMs();
    ScanRecord last;
    json lastScan = storage_.LastScan(last) ? ToJson(last) : json(nullptr);
    int64_t until = maintenanceUntil_.load();
    return json{
        {"version", BST_VERSION_STRING},
        {"product", BST_PRODUCT_NAME},
        {"computer", text::Narrow(win::ComputerName())},
        {"os", win::OsVersionString()},
        {"uptimeMs", now - startedMs_},
        {"sensor", sensor},
        {"driver", driver},
        {"protected", driverConnected_ && policy->tamperProtection && until <= now},
        {"policy", PolicyToJson(*policy)},
        {"maintenance", {{"active", until > now}, {"until", until > now ? until : 0}}},
        {"hasPassphrase", config_.HasPassphrase()},
        {"rules",
         {{"sigma", rules ? rules->SupportedCount() : 0},
          {"sigmaTotal", rules ? rules->Rules().size() : 0},
          {"yara", yara_.RuleCount()}}},
        {"counters",
         {{"eventsProcessed", eventsProcessed_.load()},
          {"processesBlocked", processesBlocked_.load()},
          {"threatsActive", storage_.CountThreats("active")},
          {"threats24h", storage_.CountThreats("", now - 24LL * 3600 * 1000)},
          {"eventsToday", storage_.CountEvents(now - 24LL * 3600 * 1000)},
          {"runningProcesses", processes_.Running().size()},
          {"suppressedThreats", suppressedThreats_.load()}}},
        {"scan", scanner_->Status()},
        {"memory", memory_->Stats()},
        {"amsi", amsi_ ? amsi_->Stats() : json::object()},
        {"exploitProtection", [&] {
             json a = json::array();
             for (const auto& s : exploit::Status())
                 a.push_back({{"image", text::Narrow(s.image)}, {"applied", s.applied}, {"effective", s.effective}});
             return a;
         }()},
        {"telemetry", [&] {
             std::lock_guard<std::mutex> lock(telemetryMu_);
             json t = json::object();
             for (const auto& [k, v] : telemetryCounts_) t[k] = v;
             return t;
         }()},
        {"lastScan", lastScan},
        {"clients", ipc_.ClientCount()},
    };
}

json Agent::RulesJson() {
    auto rules = sigmaRules();
    auto policy = CurrentPolicy();
    json sigmaArr = json::array();
    if (rules) {
        for (const auto& r : rules->Rules()) {
            bool builtin = r->source.rfind("builtin/", 0) == 0;
            sigmaArr.push_back({{"id", r->id},
                                {"title", r->title},
                                {"level", sigma::LevelName(r->level)},
                                {"status", r->status},
                                {"description", r->description},
                                {"author", r->author},
                                {"tags", r->tags},
                                {"source", r->source},
                                {"builtin", builtin},
                                {"supported", r->supported},
                                {"error", r->error},
                                {"enabled", !rules->IsDisabled(r->id)}});
        }
    }
    json files = json::array();
    YaraLoadReport report = yara_.LastReport();
    for (const auto& f : report.files) {
        json rulesArr = json::array();
        for (const auto& name : f.rules) {
            bool disabled = std::find(policy->disabledYaraRules.begin(), policy->disabledYaraRules.end(), name) !=
                            policy->disabledYaraRules.end();
            rulesArr.push_back({{"name", name}, {"enabled", !disabled}});
        }
        std::wstring name = f.path.substr(f.path.find_last_of(L'\\') + 1);
        files.push_back({{"name", text::Narrow(name)},
                         {"path", text::Narrow(f.path)},
                         {"builtin", f.builtin},
                         {"ok", f.ok},
                         {"error", f.error},
                         {"rules", rulesArr}});
    }
    return json{{"sigma", sigmaArr},
                {"yara", {{"files", files}, {"ruleCount", report.ruleCount}}},
                {"paths",
                 {{"customSigma", text::Narrow(win::Paths().customSigma)},
                  {"customYara", text::Narrow(win::Paths().customYara)},
                  {"builtinSigma", text::Narrow(win::Paths().builtinSigma)},
                  {"builtinYara", text::Narrow(win::Paths().builtinYara)}}}};
}

json Agent::HandleRequest(const std::string& cmd, const json& args, bool trusted) {
    // Clients outside the install directory (e.g. the installer's temporary
    // copy of bastionctl) may only query status and request maintenance, which
    // is itself gated by the passphrase.
    if (!trusted && cmd != "ping" && cmd != "status" && cmd != "maintenance")
        throw IpcError("access denied: client is not part of the Bastion installation");

    auto argInt = [&](const char* k, int64_t def) -> int64_t {
        return args.contains(k) && args[k].is_number_integer() ? args[k].get<int64_t>() : def;
    };
    auto argStr = [&](const char* k) -> std::string {
        return args.contains(k) && args[k].is_string() ? args[k].get<std::string>() : std::string();
    };
    auto argBool = [&](const char* k, bool def) -> bool {
        return args.contains(k) && args[k].is_boolean() ? args[k].get<bool>() : def;
    };
    auto requirePassphrase = [&]() {
        if (config_.HasPassphrase() && !config_.VerifyPassphrase(argStr("passphrase")))
            throw IpcError("incorrect passphrase");
    };

    if (cmd == "ping") return json{{"pong", true}};
    if (cmd == "status") return StatusJson();
    if (cmd == "dashboard") return storage_.Dashboard(static_cast<int>(std::clamp<int64_t>(argInt("days", 14), 1, 90)));

    // ---- threats
    if (cmd == "threats.list") {
        int64_t total = 0;
        auto items = storage_.ListThreats(static_cast<int>(std::clamp<int64_t>(argInt("limit", 100), 1, 1000)),
                                          static_cast<int>(std::max<int64_t>(argInt("offset", 0), 0)),
                                          argStr("status"), argStr("search"), &total);
        json arr = json::array();
        for (const auto& t : items) arr.push_back(ToJson(t));
        return json{{"items", arr}, {"total", total}};
    }
    if (cmd == "threats.get") {
        ThreatRecord t;
        if (!storage_.GetThreat(argInt("id", 0), t)) throw IpcError("threat not found");
        return ToJson(t);
    }
    if (cmd == "threats.resolve") {
        if (argBool("all", false)) return json{{"resolved", storage_.ResolveAllThreats()}};
        if (!storage_.UpdateThreat(argInt("id", 0), "resolved", "")) throw IpcError("threat not found");
        return json{{"resolved", 1}};
    }
    if (cmd == "threats.mitigate") {
        ThreatRecord t;
        if (!storage_.GetThreat(argInt("id", 0), t)) throw IpcError("threat not found");
        json result = json::object();
        if (t.engine == "sigma" && t.pid) {
            auto p = processes_.Find(t.pid);
            if (p && !p->exited && text::Narrow(p->image) == t.path) {
                KillResult kr = remediator_.Kill(t.pid, argBool("tree", true));
                result["killed"] = kr.killed;
                if (!kr.ok) throw IpcError("kill failed: " + kr.error);
            }
        } else if (t.engine == "yara" && !t.path.empty()) {
            std::string err;
            DeleteOutcome o = remediator_.RemoveFile(text::Widen(t.path), &err);
            result["file"] = DeleteOutcomeName(o);
            if (o == DeleteOutcome::Failed) throw IpcError("delete failed: " + err);
        }
        storage_.UpdateThreat(t.id, "mitigated", "manual");
        return result;
    }

    // ---- telemetry
    if (cmd == "scan.memory") {
        // One process: scanned now (deep), result returned. All: queued.
        int64_t pid = argInt("pid", 0);
        if (pid <= 0) return json{{"queued", memory_->QueueAll("user")}};
        auto result = memory_->ScanProcess(static_cast<uint32_t>(pid), argBool("deep", true), 60);
        if (!result.scanned) throw IpcError("cannot read process memory: " + result.error);
        std::string action = memory_->Remediate(static_cast<uint32_t>(pid), result, "user");
        json m = json::array();
        for (const auto& x : result.matches) m.push_back({{"rule", x.rule}, {"severity", x.severity}});
        return json{{"pid", pid}, {"regions", result.regions}, {"bytes", result.bytes},
                    {"matches", m}, {"action", action}, {"note", result.error}};
    }
    if (cmd == "telemetry.list") {
        auto items = storage_.ListTelemetry(static_cast<int>(std::clamp<int64_t>(argInt("limit", 200), 1, 2000)),
                                            argInt("beforeId", 0), argStr("category"), argStr("search"));
        json arr = json::array();
        for (const auto& t : items) arr.push_back(ToJson(t));
        return json{{"items", arr}};
    }
    if (cmd == "events.list") {
        auto items = storage_.ListEvents(static_cast<int>(std::clamp<int64_t>(argInt("limit", 200), 1, 2000)),
                                         argInt("beforeId", 0), argStr("search"));
        json arr = json::array();
        for (const auto& e : items) arr.push_back(ToJson(e));
        return json{{"items", arr}};
    }
    if (cmd == "processes.list") {
        auto running = processes_.Running();
        std::sort(running.begin(), running.end(),
                  [](const ProcessPtr& a, const ProcessPtr& b) { return a->createTime > b->createTime; });
        json arr = json::array();
        for (const auto& p : running) arr.push_back(ProcessJson(*p));
        return json{{"items", arr}};
    }
    if (cmd == "process.details") {
        auto p = processes_.Find(static_cast<uint32_t>(argInt("pid", 0)));
        if (!p) throw IpcError("process not found");
        json j = ProcessJson(*p);
        if (auto v = files_.Version(p->image)) {
            j["originalFileName"] = text::Narrow(v->originalFileName);
            j["description"] = text::Narrow(v->description);
            j["company"] = text::Narrow(v->company);
            j["product"] = text::Narrow(v->product);
            j["fileVersion"] = text::Narrow(v->fileVersion);
        }
        if (auto h = files_.Hashes(p->image)) {
            j["sha256"] = h->sha256;
            j["sha1"] = h->sha1;
            j["md5"] = h->md5;
        }
        j["parentCommandLine"] = text::Narrow(p->parentCommandLine);
        j["sid"] = p->sid;
        return j;
    }
    if (cmd == "process.kill") {
        uint32_t pid = static_cast<uint32_t>(argInt("pid", 0));
        if (pid == 0) throw IpcError("pid required");
        KillResult kr = remediator_.Kill(pid, argBool("tree", false));
        if (!kr.ok) throw IpcError(kr.error.empty() ? "kill failed" : kr.error);
        LOGW("operator killed pid %u (%zu processes)", pid, kr.killed.size());
        return json{{"killed", kr.killed}};
    }

    // ---- scans
    if (cmd == "scan.start") {
        std::vector<std::wstring> paths;
        if (args.contains("paths") && args["paths"].is_array())
            for (const auto& p : args["paths"])
                if (p.is_string()) paths.push_back(text::Widen(p.get<std::string>()));
        std::string err;
        if (!scanner_->StartScan(argStr("type"), paths, "user", &err)) throw IpcError(err);
        return scanner_->Status();
    }
    if (cmd == "scan.cancel") {
        scanner_->Cancel();
        return json::object();
    }
    if (cmd == "scan.status") return scanner_->Status();
    if (cmd == "scan.history") {
        json arr = json::array();
        for (const auto& s : storage_.ListScans(static_cast<int>(std::clamp<int64_t>(argInt("limit", 50), 1, 500))))
            arr.push_back(ToJson(s));
        return json{{"items", arr}};
    }

    // ---- rules
    if (cmd == "rules.list") return RulesJson();
    if (cmd == "rules.reload") {
        LoadRules();
        return RulesJson();
    }
    if (cmd == "rules.import") {
        std::string kind = argStr("kind");
        std::string name = argStr("name");
        std::string content = argStr("content");
        if (kind != "yara" && kind != "sigma") throw IpcError("kind must be 'yara' or 'sigma'");
        if (!ValidRuleFileName(name, kind))
            throw IpcError("invalid file name (letters, digits, '.', '_', '-'; extension .yar/.yara or .yml/.yaml)");
        if (content.empty() || content.size() > (2u << 20)) throw IpcError("rule file is empty or larger than 2 MB");
        json result;
        if (kind == "yara") {
            std::string err;
            std::vector<std::string> names;
            if (!YaraEngine::Validate(content, &err, &names)) throw IpcError("YARA compilation failed: " + err);
            result["rules"] = names;
        } else {
            sigma::RuleSet probe;
            size_t ok = probe.AddYaml(content, name);
            json errors = json::array();
            for (const auto& r : probe.Rules())
                if (!r->supported) errors.push_back(r->title + ": " + r->error);
            if (ok == 0) throw IpcError("no supported Sigma rule in file" + (errors.empty() ? "" : (": " + errors[0].get<std::string>())));
            result["rules"] = ok;
            result["warnings"] = errors;
        }
        const auto& paths = win::Paths();
        std::wstring dir = kind == "yara" ? paths.customYara : paths.customSigma;
        win::EnsureDirectory(dir);
        if (!win::WriteFileAtomic(win::JoinPath(dir, text::Widen(name)), content))
            throw IpcError("cannot write rule file: " + win::ErrorMessageA(GetLastError()));
        LOGI("imported %s rule file %s", kind.c_str(), name.c_str());
        LoadRules();
        return result;
    }
    if (cmd == "rules.delete") {
        std::string kind = argStr("kind");
        std::string name = argStr("name");
        if ((kind != "yara" && kind != "sigma") || !ValidRuleFileName(name, kind)) throw IpcError("invalid rule file");
        const auto& paths = win::Paths();
        std::wstring file = win::JoinPath(kind == "yara" ? paths.customYara : paths.customSigma, text::Widen(name));
        if (!DeleteFileW(file.c_str())) throw IpcError("cannot delete (only custom rule files can be deleted)");
        LoadRules();
        return json::object();
    }
    if (cmd == "rules.setEnabled") {
        std::string kind = argStr("kind");
        std::string id = argStr("id");
        bool enabled = argBool("enabled", true);
        if (id.empty()) throw IpcError("id required");
        Policy p = *CurrentPolicy();
        auto& list = kind == "yara" ? p.disabledYaraRules : p.disabledSigmaRules;
        list.erase(std::remove(list.begin(), list.end(), id), list.end());
        if (!enabled) list.push_back(id);
        UpdatePolicy(p, true);
        LoadRules();
        return json::object();
    }

    // ---- policy & protection
    if (cmd == "config.get") return json{{"policy", PolicyToJson(*CurrentPolicy())}, {"hasPassphrase", config_.HasPassphrase()}};
    if (cmd == "config.set") {
        Policy current = *CurrentPolicy();
        Policy next = current;
        PolicyFromJson(args.contains("policy") ? args["policy"] : json::object(), next);
        if (current.tamperProtection && !next.tamperProtection) requirePassphrase();
        bool rulesChanged = next.disabledSigmaRules != current.disabledSigmaRules ||
                            next.disabledYaraRules != current.disabledYaraRules;
        UpdatePolicy(next, true);
        ApplyDriverPolicy();
        ApplyTelemetryPolicy();
        if (current.exploitProtection != next.exploitProtection ||
            current.exploitProtectionApps != next.exploitProtectionApps)
            ApplyExploitProtection();
        if (rulesChanged) LoadRules();
        if (current.tamperProtection != next.tamperProtection && onControlsChanged_) onControlsChanged_();
        LOGI("policy updated");
        return json{{"policy", PolicyToJson(next)}};
    }
    if (cmd == "tamper.set") {
        bool enabled = argBool("enabled", true);
        if (!enabled) requirePassphrase();
        SetTamperProtection(enabled);
        return json::object();
    }
    if (cmd == "passphrase.set") {
        if (config_.HasPassphrase() && !config_.VerifyPassphrase(argStr("current")))
            throw IpcError("current passphrase is incorrect");
        std::string next = argStr("new");
        if (!next.empty() && next.size() < 8) throw IpcError("passphrase must be at least 8 characters");
        config_.SetPassphrase(next);
        config_.Save();
        LOGW("agent passphrase %s", next.empty() ? "cleared" : "changed");
        return json::object();
    }
    if (cmd == "maintenance") {
        // Extending an active window is not an escalation (protection is already off).
        if (maintenanceUntil_.load() <= win::NowUnixMs()) requirePassphrase();
        EnterMaintenance(static_cast<int>(argInt("minutes", 15)));
        return json{{"until", maintenanceUntil_.load()}};
    }
    if (cmd == "maintenance.end") {
        LeaveMaintenance();
        return json::object();
    }
    if (cmd == "driver.reconnect") {
        if (!driverConnected_) ConnectDriver();
        return json{{"connected", driverConnected_.load()}, {"error", driverError_}};
    }
    throw IpcError("unknown command '" + cmd + "'");
}

}  // namespace bastion::agent
