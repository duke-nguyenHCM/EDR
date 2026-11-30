// Bastion Endpoint Security - EPP file scanning.
#include "scanner.h"

#include "../common/winutil.h"

#include <knownfolders.h>

#include <algorithm>

#include "../common/text.h"
#include "agent.h"
#include "log.h"

namespace bastion::agent {

namespace {

constexpr size_t kQueueCapacity = 2048;
constexpr int kScanTimeoutSec = 30;

uint64_t Fnv1a(const std::wstring& s) {
    uint64_t h = 1469598103934665603ULL;
    for (wchar_t c : s) {
        h ^= static_cast<uint64_t>(c);
        h *= 1099511628211ULL;
    }
    return h;
}

// Files we never open: cloud placeholders (would trigger downloads), devices.
bool SkipAttributes(DWORD attrs) {
    return (attrs & (FILE_ATTRIBUTE_OFFLINE | FILE_ATTRIBUTE_RECALL_ON_DATA_ACCESS | FILE_ATTRIBUTE_RECALL_ON_OPEN |
                     FILE_ATTRIBUTE_DEVICE)) != 0;
}

bool IsSkippedDirectory(const std::wstring& path) {
    static const wchar_t* kSkip[] = {L"\\Windows\\WinSxS", L"\\System Volume Information", L"\\Windows\\Installer\\$PatchCache$"};
    for (const wchar_t* s : kSkip) {
        size_t n = wcslen(s);
        if (path.size() >= n && _wcsicmp(path.c_str() + path.size() - n, s) == 0) return true;
    }
    return false;
}

}  // namespace

ScanManager::ScanManager(Agent& agent) : agent_(agent) {
    execThread_ = std::thread([this] { ExecWorker(); });
}

ScanManager::~ScanManager() { Shutdown(); }

void ScanManager::Shutdown() {
    Cancel();
    if (scanThread_.joinable()) scanThread_.join();
    {
        std::lock_guard<std::mutex> lock(execMu_);
        stopping_ = true;
    }
    execCv_.notify_all();
    if (execThread_.joinable()) execThread_.join();
}

bool ScanManager::CacheKey(const std::wstring& path, uint64_t& key, uint64_t* size) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) return false;
    uint64_t sz = (static_cast<uint64_t>(data.nFileSizeHigh) << 32) | data.nFileSizeLow;
    if (size) *size = sz;
    std::wstring k = text::Lower(path);
    k += L'|' + std::to_wstring(sz) + L'|' + std::to_wstring(data.ftLastWriteTime.dwLowDateTime) + L'|' +
         std::to_wstring(data.ftLastWriteTime.dwHighDateTime);
    key = Fnv1a(k);
    return true;
}

void ScanManager::ResetCache() {
    std::lock_guard<std::mutex> lock(cacheMu_);
    clean_.clear();
    malicious_.clear();
    cacheGeneration_ = agent_.yara().Generation();
}

// ------------------------------------------------------------------ on-execute

ScanManager::ImageVerdict ScanManager::CheckImage(const std::wstring& path, bool allowInlineScan,
                                                  uint64_t inlineMaxBytes, std::vector<YaraMatch>* matches) {
    if (path.empty() || agent_.IsExcluded(path)) return ImageVerdict::Clean;
    uint64_t key = 0, size = 0;
    if (!CacheKey(path, key, &size)) return ImageVerdict::Unknown;
    {
        std::lock_guard<std::mutex> lock(cacheMu_);
        if (cacheGeneration_ != agent_.yara().Generation()) {
            clean_.clear();
            malicious_.clear();
            cacheGeneration_ = agent_.yara().Generation();
        }
        if (clean_.count(key)) return ImageVerdict::Clean;
        auto it = malicious_.find(key);
        if (it != malicious_.end()) {
            if (matches) *matches = it->second;
            return ImageVerdict::Malicious;
        }
    }
    if (!allowInlineScan || size > inlineMaxBytes) return ImageVerdict::Unknown;

    std::vector<YaraMatch> found;
    std::string error;
    if (!agent_.yara().ScanFile(path, 5, found, &error)) return ImageVerdict::Unknown;
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (found.empty()) {
        if (clean_.size() > 500000) clean_.clear();
        clean_.insert(key);
        return ImageVerdict::Clean;
    }
    malicious_[key] = found;
    if (matches) *matches = std::move(found);
    return ImageVerdict::Malicious;
}

// Archives found clean are remembered by (path, size, mtime, rules) so a
// repeatedly opened archive is not extracted every time.
bool ScanManager::ArchiveChecked(const std::wstring& path) {
    uint64_t key = 0;
    if (!CacheKey(path, key, nullptr)) return false;
    std::lock_guard<std::mutex> lock(cacheMu_);
    if (archiveGeneration_ != agent_.yara().Generation()) {
        archiveClean_.clear();
        archiveGeneration_ = agent_.yara().Generation();
    }
    if (archiveClean_.count(key)) return true;
    if (archiveClean_.size() > 100000) archiveClean_.clear();
    archiveClean_.insert(key);  // optimistic: a detection deletes the file anyway
    return false;
}

void ScanManager::QueueFile(const std::wstring& path, uint32_t pid, const std::string& source) {
    if (path.empty() || agent_.IsExcluded(path)) return;
    std::lock_guard<std::mutex> lock(execMu_);
    std::wstring key = text::Lower(path);
    if (execPending_.count(key) || execQueue_.size() > 1000) return;  // bursts of writes collapse into one scan
    execPending_.insert(key);
    BackgroundItem item;
    item.path = path;
    item.pid = pid;
    item.source = source;
    // Files reported after a write often get written again right away
    // (installers, downloads): wait briefly so one scan covers the burst.
    item.notBefore = std::chrono::steady_clock::now() +
                     std::chrono::milliseconds(source == "on-write" ? 500 : 0);
    execQueue_.push_back(std::move(item));
    execCv_.notify_one();
}

void ScanManager::QueueDetection(const std::wstring& path, std::vector<YaraMatch> matches, uint32_t pid,
                                 const std::string& source, bool executionBlocked) {
    if (path.empty() || matches.empty()) return;
    {
        // Remember the verdict so background scans of the same file are free.
        uint64_t key = 0;
        if (CacheKey(path, key, nullptr)) {
            std::lock_guard<std::mutex> lock(cacheMu_);
            malicious_[key] = matches;
        }
    }
    std::lock_guard<std::mutex> lock(execMu_);
    BackgroundItem item;
    item.path = path;
    item.pid = pid;
    item.source = source;
    item.matches = std::move(matches);
    item.executionBlocked = executionBlocked;
    item.notBefore = std::chrono::steady_clock::now();
    execQueue_.push_front(std::move(item));  // remediation goes first
    execCv_.notify_one();
}

void ScanManager::ExecWorker() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (;;) {
        BackgroundItem item;
        {
            std::unique_lock<std::mutex> lock(execMu_);
            execCv_.wait(lock, [&] { return stopping_ || !execQueue_.empty(); });
            if (stopping_) return;
            auto notBefore = execQueue_.front().notBefore;
            if (notBefore > std::chrono::steady_clock::now()) {
                execCv_.wait_until(lock, notBefore, [&] { return stopping_; });
                if (stopping_) return;
                continue;  // re-check the head: remediation may have been queued in front
            }
            item = std::move(execQueue_.front());
            execQueue_.pop_front();
        }
        if (!item.matches.empty()) {
            agent_.HandleMaliciousFile(item.path, item.matches, item.pid, item.source, item.executionBlocked);
            continue;
        }
        uint64_t maxBytes = item.source == "on-execute"
                                ? (512ull << 20)
                                : static_cast<uint64_t>(agent_.CurrentPolicy()->maxScanFileMB) << 20;
        std::vector<YaraMatch> matches;
        auto verdict = CheckImage(item.path, true, maxBytes, &matches);
        std::string member;
        if (verdict == ImageVerdict::Clean && item.source != "on-execute" && !ArchiveChecked(item.path) &&
            ScanArchive(item.path, matches, member))
            verdict = ImageVerdict::Malicious;
        {
            std::lock_guard<std::mutex> lock(execMu_);
            execPending_.erase(text::Lower(item.path));
        }
        if (verdict == ImageVerdict::Malicious)
            agent_.HandleMaliciousFile(item.path, matches, item.pid, item.source, false, member);
    }
}

// ------------------------------------------------------------------ on-demand

std::vector<std::pair<std::wstring, int>> ScanManager::QuickScanRoots() {
    std::vector<std::pair<std::wstring, int>> roots;
    // Images of every running process.
    for (const auto& p : agent_.processes().Running()) {
        if (p->image.size() > 2 && p->image[1] == L':') roots.emplace_back(p->image, 0);
    }
    std::wstring usersDir = win::KnownFolder(FOLDERID_UserProfiles);
    if (usersDir.empty()) usersDir = L"C:\\Users";
    WIN32_FIND_DATAW fd;
    HANDLE h = FindFirstFileExW(win::JoinPath(usersDir, L"*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch,
                                nullptr, 0);
    if (h != INVALID_HANDLE_VALUE) {
        do {
            if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) || (fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT))
                continue;
            std::wstring name = fd.cFileName;
            if (name == L"." || name == L"..") continue;
            std::wstring profile = win::JoinPath(usersDir, name);
            roots.emplace_back(win::JoinPath(profile, L"Desktop"), 3);
            roots.emplace_back(win::JoinPath(profile, L"Downloads"), 3);
            roots.emplace_back(win::JoinPath(profile, L"AppData\\Local\\Temp"), 4);
            roots.emplace_back(win::JoinPath(profile, L"AppData\\Local"), 1);
            roots.emplace_back(win::JoinPath(profile, L"AppData\\Roaming"), 2);
            roots.emplace_back(win::JoinPath(profile, L"AppData\\Roaming\\Microsoft\\Windows\\Start Menu\\Programs\\Startup"), 2);
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
    std::wstring programData = win::KnownFolder(FOLDERID_ProgramData);
    if (!programData.empty()) {
        roots.emplace_back(programData, 1);
        roots.emplace_back(win::JoinPath(programData, L"Microsoft\\Windows\\Start Menu\\Programs\\StartUp"), 2);
    }
    roots.emplace_back(win::ExpandEnv(L"%SystemRoot%\\Temp"), 3);
    roots.emplace_back(win::ExpandEnv(L"%SystemRoot%\\Tasks"), 1);
    return roots;
}

std::vector<std::pair<std::wstring, int>> ScanManager::FullScanRoots() {
    std::vector<std::pair<std::wstring, int>> roots;
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        std::wstring root = std::wstring(1, static_cast<wchar_t>(L'A' + i)) + L":\\";
        if (GetDriveTypeW(root.c_str()) == DRIVE_FIXED) roots.emplace_back(root, 64);
    }
    return roots;
}

bool ScanManager::StartScan(const std::string& type, const std::vector<std::wstring>& paths, const std::string& trigger,
                            std::string* error) {
    if (running_.exchange(true)) {
        if (error) *error = "a scan is already running";
        return false;
    }
    if (scanThread_.joinable()) scanThread_.join();

    std::vector<std::pair<std::wstring, int>> roots;
    std::string target;
    if (type == "quick") {
        roots = QuickScanRoots();
        target = "Quick scan locations";
    } else if (type == "full") {
        roots = FullScanRoots();
        target = "All fixed drives";
    } else if (type == "custom") {
        for (const auto& p : paths) {
            roots.emplace_back(p, 64);
            if (!target.empty()) target += "; ";
            target += text::Narrow(p);
        }
        if (roots.empty()) {
            running_ = false;
            if (error) *error = "no paths given for custom scan";
            return false;
        }
    } else {
        running_ = false;
        if (error) *error = "unknown scan type '" + type + "'";
        return false;
    }

    ScanRecord rec;
    rec.type = type;
    rec.target = target;
    rec.trigger = trigger;
    rec.started = win::NowUnixMs();
    rec.status = "running";
    agent_.storage().InsertScan(rec);

    cancel_ = false;
    files_ = skipped_ = detections_ = errors_ = bytes_ = 0;
    {
        std::lock_guard<std::mutex> lock(stateMu_);
        current_ = rec;
        currentPath_.clear();
    }
    maxFileBytes_ = static_cast<uint64_t>(agent_.config().GetPolicy().maxScanFileMB) << 20;
    LOGI("scan %lld started: %s (%zu roots, trigger %s)", static_cast<long long>(rec.id), type.c_str(), roots.size(),
         trigger.c_str());
    scanThread_ = std::thread([this, rec, roots = std::move(roots)]() mutable { RunScan(rec, std::move(roots)); });
    PublishProgress(false);
    return true;
}

void ScanManager::Cancel() {
    cancel_ = true;
    queueCv_.notify_all();
    spaceCv_.notify_all();
}

void ScanManager::Enumerate(const std::wstring& root, int maxDepth) {
    DWORD attrs = GetFileAttributesW(root.c_str());
    if (attrs == INVALID_FILE_ATTRIBUTES) return;
    auto push = [&](std::wstring path) {
        std::unique_lock<std::mutex> lock(queueMu_);
        spaceCv_.wait(lock, [&] { return cancel_ || queue_.size() < kQueueCapacity; });
        if (cancel_) return;
        queue_.push_back(WorkItem{std::move(path)});
        queueCv_.notify_one();
    };
    if (!(attrs & FILE_ATTRIBUTE_DIRECTORY)) {
        if (!SkipAttributes(attrs)) push(root);
        return;
    }

    std::vector<std::pair<std::wstring, int>> stack{{root, 0}};
    while (!stack.empty() && !cancel_) {
        auto [dir, depth] = stack.back();
        stack.pop_back();
        if (agent_.IsExcluded(dir) || IsSkippedDirectory(dir)) continue;
        WIN32_FIND_DATAW fd;
        HANDLE h = FindFirstFileExW(win::JoinPath(dir, L"*").c_str(), FindExInfoBasic, &fd, FindExSearchNameMatch,
                                    nullptr, FIND_FIRST_EX_LARGE_FETCH);
        if (h == INVALID_HANDLE_VALUE) continue;
        do {
            if (cancel_) break;
            const wchar_t* name = fd.cFileName;
            if (name[0] == L'.' && (name[1] == 0 || (name[1] == L'.' && name[2] == 0))) continue;
            std::wstring full = win::JoinPath(dir, name);
            if (fd.dwFileAttributes & FILE_ATTRIBUTE_DIRECTORY) {
                // Do not follow junctions/symlinks (loops, double scanning).
                if (!(fd.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) && depth < maxDepth)
                    stack.emplace_back(std::move(full), depth + 1);
                continue;
            }
            uint64_t size = (static_cast<uint64_t>(fd.nFileSizeHigh) << 32) | fd.nFileSizeLow;
            if (SkipAttributes(fd.dwFileAttributes) || size == 0 || size > maxFileBytes_) {
                ++skipped_;
                continue;
            }
            push(std::move(full));
        } while (FindNextFileW(h, &fd));
        FindClose(h);
    }
}

void ScanManager::Worker() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (;;) {
        WorkItem item;
        {
            std::unique_lock<std::mutex> lock(queueMu_);
            queueCv_.wait(lock, [&] { return cancel_ || !queue_.empty() || enumerationDone_; });
            if (cancel_) return;
            if (queue_.empty()) {
                if (enumerationDone_) return;
                continue;
            }
            item = std::move(queue_.front());
            queue_.pop_front();
            spaceCv_.notify_one();
        }
        ScanOne(item.path);
    }
}

void ScanManager::ScanOne(const std::wstring& path) {
    if (agent_.IsExcluded(path)) {
        ++skipped_;
        return;
    }
    uint64_t key = 0, size = 0;
    bool keyed = CacheKey(path, key, &size);
    if (keyed) {
        std::lock_guard<std::mutex> lock(cacheMu_);
        if (cacheGeneration_ == agent_.yara().Generation() && clean_.count(key)) {
            ++files_;
            return;
        }
    }
    {
        std::lock_guard<std::mutex> lock(stateMu_);
        currentPath_ = path;
    }
    std::vector<YaraMatch> matches;
    std::string error;
    if (!agent_.yara().ScanFile(path, kScanTimeoutSec, matches, &error)) {
        ++errors_;
        return;
    }
    ++files_;
    bytes_ += size;
    std::string member;
    if (matches.empty() && ScanArchive(path, matches, member)) {
        ++detections_;
        agent_.HandleMaliciousFile(path, matches, 0, "scan", false, member);
        return;
    }
    if (matches.empty()) {
        if (keyed) {
            std::lock_guard<std::mutex> lock(cacheMu_);
            if (cacheGeneration_ == agent_.yara().Generation() && clean_.size() < 500000) clean_.insert(key);
        }
        return;
    }
    ++detections_;
    agent_.HandleMaliciousFile(path, matches, 0, "scan", false);
}

bool ScanManager::ScanArchive(const std::wstring& path, std::vector<YaraMatch>& matches, std::string& member) {
    if (!agent_.CurrentPolicy()->archiveScanning || !ArchiveScanner::LooksLikeArchiveFile(path)) return false;
    ArchiveLimits limits;
    limits.maxEntryBytes = static_cast<uint64_t>(agent_.CurrentPolicy()->maxScanFileMB) << 20;
    ArchiveScanner scanner(agent_.yara());
    ArchiveScanResult r = scanner.ScanFile(path, kScanTimeoutSec, limits);
    if (r.bombSuspected) LOGW("archive %s: %s", text::Narrow(path).c_str(), r.error.c_str());
    if (r.matches.empty()) return false;
    matches = std::move(r.matches);
    member = r.detectedEntry;
    return true;
}

void ScanManager::PublishProgress(bool final) {
    agent_.Broadcast("scan", Status());
    (void)final;
}

json ScanManager::Status() const {
    std::lock_guard<std::mutex> lock(stateMu_);
    json j = ToJson(current_);
    j["running"] = running_.load();
    j["files"] = files_.load();
    j["skipped"] = skipped_.load();
    j["detections"] = detections_.load();
    j["errors"] = errors_.load();
    j["bytes"] = bytes_.load();
    j["currentPath"] = text::Narrow(currentPath_);
    if (running_) j["status"] = "running";
    return j;
}

void ScanManager::RunScan(ScanRecord rec, std::vector<std::pair<std::wstring, int>> roots) {
    // Quick and full scans also look at the memory of running processes.
    if ((rec.type == "quick" || rec.type == "full") && agent_.CurrentPolicy()->memoryScanning)
        agent_.memory().QueueAll(rec.type + " scan");
    const Policy policy = agent_.config().GetPolicy();
    unsigned threads = policy.scanThreads;
    if (threads == 0) threads = std::clamp(std::thread::hardware_concurrency() / 2, 1u, 4u);
    {
        std::lock_guard<std::mutex> lock(queueMu_);
        queue_.clear();
        enumerationDone_ = false;
    }
    std::vector<std::thread> workers;
    for (unsigned i = 0; i < threads; ++i) workers.emplace_back([this] { Worker(); });

    std::thread progress([this] {
        while (running_ && !cancel_) {
            for (int i = 0; i < 10 && running_ && !cancel_; ++i) Sleep(100);
            PublishProgress(false);
        }
    });

    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (const auto& [root, depth] : roots) {
        if (cancel_) break;
        Enumerate(root, depth);
    }
    {
        std::lock_guard<std::mutex> lock(queueMu_);
        enumerationDone_ = true;
    }
    queueCv_.notify_all();
    for (auto& w : workers) w.join();
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_END);

    rec.finished = win::NowUnixMs();
    rec.files = files_;
    rec.skipped = skipped_;
    rec.detections = detections_;
    rec.errors = errors_;
    rec.bytes = bytes_;
    rec.status = cancel_ ? "cancelled" : "completed";
    agent_.storage().UpdateScan(rec);
    {
        std::lock_guard<std::mutex> lock(stateMu_);
        current_ = rec;
        currentPath_.clear();
    }
    running_ = false;
    progress.join();
    PublishProgress(true);
    LOGI("scan %lld %s: %llu files, %llu detections, %llu skipped, %llu errors", static_cast<long long>(rec.id),
         rec.status.c_str(), static_cast<unsigned long long>(rec.files), static_cast<unsigned long long>(rec.detections),
         static_cast<unsigned long long>(rec.skipped), static_cast<unsigned long long>(rec.errors));
}

}  // namespace bastion::agent
