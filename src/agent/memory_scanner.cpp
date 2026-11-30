// Bastion Endpoint Security - process memory scanning.
#include "memory_scanner.h"

#include <algorithm>
#include <cmath>
#include <cstring>

#include "../common/text.h"
#include "../common/winutil.h"
#include "agent.h"
#include "log.h"

namespace bastion::agent {

namespace {

constexpr size_t kMaxRegionBytes = 64ull << 20;    // larger regions are scanned in their first 64 MB
constexpr uint64_t kMaxProcessBytes = 512ull << 20;
constexpr size_t kMaxQueue = 1024;

constexpr DWORD kExecuteMask = PAGE_EXECUTE | PAGE_EXECUTE_READ | PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;
constexpr DWORD kReadableMask = PAGE_READONLY | PAGE_READWRITE | PAGE_WRITECOPY | PAGE_EXECUTE_READ |
                                PAGE_EXECUTE_READWRITE | PAGE_EXECUTE_WRITECOPY;

// Processes that are never touched: system-critical, or the security
// subsystem itself (reading LSASS memory is what credential thieves do).
const wchar_t* const kSkipImages[] = {L"\\csrss.exe", L"\\smss.exe", L"\\wininit.exe", L"\\services.exe",
                                      L"\\lsass.exe", L"\\lsaiso.exe", L"\\winlogon.exe", L"\\MsMpEng.exe",
                                      L"\\Registry", L"\\MemCompression"};

int SeverityRankOf(const std::string& s) {
    if (s == "critical") return 4;
    if (s == "high") return 3;
    if (s == "medium") return 2;
    if (s == "low") return 1;
    return 0;
}

bool EndsWithI(const std::wstring& s, const wchar_t* suffix) {
    size_t n = wcslen(suffix);
    return s.size() >= n && _wcsicmp(s.c_str() + s.size() - n, suffix) == 0;
}

double Entropy(const uint8_t* data, size_t size) {
    if (size == 0) return 0;
    size_t counts[256] = {};
    for (size_t i = 0; i < size; ++i) ++counts[data[i]];
    double h = 0;
    for (size_t c : counts) {
        if (!c) continue;
        double p = static_cast<double>(c) / size;
        h -= p * std::log2(p);
    }
    return h;
}

}  // namespace

MemoryScanner::MemoryScanner(Agent& agent) : agent_(agent) {
    worker_ = std::thread([this] { Worker(); });
}

MemoryScanner::~MemoryScanner() { Shutdown(); }

void MemoryScanner::Shutdown() {
    {
        std::lock_guard<std::mutex> lock(mu_);
        stopping_ = true;
    }
    cv_.notify_all();
    if (worker_.joinable()) worker_.join();
}

json MemoryScanner::Stats() const {
    return json{{"processesScanned", processesScanned_.load()},
                {"bytesScanned", bytesScanned_.load()},
                {"detections", detections_.load()},
                {"failures", failures_.load()}};
}

bool MemoryScanner::Skip(uint32_t pid, std::wstring* image) {
    if (pid <= 4 || pid == GetCurrentProcessId()) return true;
    std::wstring img = agent_.ProcessImagePath(pid);
    if (image) *image = img;
    if (img.empty()) return false;  // unknown image: still scan
    for (const wchar_t* s : kSkipImages)
        if (EndsWithI(img, s)) return true;
    return agent_.IsExcluded(img);
}

MemoryScanResult MemoryScanner::ScanProcess(uint32_t pid, bool deep, int timeoutSec) {
    MemoryScanResult result;
    win::Handle process(OpenProcess(PROCESS_QUERY_INFORMATION | PROCESS_VM_READ, FALSE, pid));
    if (!process) {
        result.error = win::ErrorMessageA(GetLastError());
        ++failures_;
        return result;
    }
    result.scanned = true;
    auto deadline = std::chrono::steady_clock::now() + std::chrono::seconds(std::max(1, timeoutSec));
    std::vector<uint8_t> buffer;
    uint8_t* address = nullptr;
    MEMORY_BASIC_INFORMATION mbi{};
    while (VirtualQueryEx(process.Get(), address, &mbi, sizeof(mbi)) == sizeof(mbi)) {
        uint8_t* next = static_cast<uint8_t*>(mbi.BaseAddress) + mbi.RegionSize;
        if (next <= address) break;
        address = next;
        if (std::chrono::steady_clock::now() > deadline) {
            result.error = "time limit reached";
            break;
        }
        if (mbi.State != MEM_COMMIT || (mbi.Protect & (PAGE_GUARD | PAGE_NOACCESS)) || !(mbi.Protect & kReadableMask))
            continue;
        bool executable = (mbi.Protect & kExecuteMask) != 0;
        bool wanted = false;
        if (mbi.Type == MEM_PRIVATE || mbi.Type == MEM_MAPPED) wanted = executable || deep;
        // Image sections are the program's own files on disk (scanned by the
        // file scanner) unless their protection was changed to writable code.
        if (mbi.Type == MEM_IMAGE) wanted = (mbi.Protect & PAGE_EXECUTE_READWRITE) != 0;
        if (!wanted) continue;

        size_t size = std::min<size_t>(mbi.RegionSize, kMaxRegionBytes);
        if (result.bytes + size > kMaxProcessBytes) {
            result.error = "size limit reached";
            break;
        }
        buffer.resize(size);
        SIZE_T read = 0;
        if (!ReadProcessMemory(process.Get(), mbi.BaseAddress, buffer.data(), size, &read) || read == 0) {
            if (GetLastError() != ERROR_PARTIAL_COPY || read == 0) continue;
        }
        std::vector<YaraMatch> matches;
        std::string error;
        int left = static_cast<int>(
            std::chrono::duration_cast<std::chrono::seconds>(deadline - std::chrono::steady_clock::now()).count());
        agent_.yara().ScanMemory(buffer.data(), read, std::max(1, left), matches, &error, ScanContent::ProcessMemory);
        ++result.regions;
        result.bytes += read;
        for (auto& m : matches) {
            bool known = std::any_of(result.matches.begin(), result.matches.end(),
                                     [&](const YaraMatch& x) { return x.rule == m.rule && x.ns == m.ns; });
            if (!known) result.matches.push_back(std::move(m));
        }
    }
    ++processesScanned_;
    bytesScanned_ += result.bytes;
    return result;
}

std::string MemoryScanner::Remediate(uint32_t pid, const MemoryScanResult& result, const std::string& reason) {
    if (result.matches.empty()) return "";
    ++detections_;
    bool kill = std::any_of(result.matches.begin(), result.matches.end(),
                            [](const YaraMatch& m) { return m.response != "alert"; });
    std::wstring image = agent_.ProcessImagePath(pid);
    std::string action = "alert";
    std::string killError;
    if (kill) {
        KillResult kr = agent_.remediator().Kill(pid, false);
        action = kr.ok ? "killed" : "kill_failed";
        killError = kr.error;
    }
    const YaraMatch* top = &result.matches[0];
    for (const auto& m : result.matches)
        if (SeverityRankOf(m.severity) > SeverityRankOf(top->severity)) top = &m;

    ThreatRecord t;
    t.ts = win::NowUnixMs();
    t.engine = "memory";
    t.ruleId = top->ns + ":" + top->rule;
    t.ruleName = top->rule;
    if (result.matches.size() > 1) t.ruleName += " (+" + std::to_string(result.matches.size() - 1) + " more)";
    t.severity = top->severity.empty() ? "high" : top->severity;
    t.action = action;
    t.status = action == "killed" ? "mitigated" : "active";
    t.path = text::Narrow(image);
    t.pid = pid;
    t.description = top->description.empty() ? "Malicious code found in process memory" : top->description;
    t.mitre = top->mitre.empty() ? "T1055" : top->mitre;
    if (auto p = agent_.processes().Find(pid)) {
        t.commandLine = text::Narrow(p->commandLine);
        t.user = text::Narrow(p->user);
        t.parentImage = text::Narrow(p->parentImage);
    }
    json m = json::array();
    for (const auto& x : result.matches)
        m.push_back({{"rule", x.rule}, {"namespace", x.ns}, {"severity", x.severity}, {"response", x.response}});
    json details = {{"source", "memory"},    {"trigger", reason},          {"matches", m},
                    {"regions", result.regions}, {"bytes", result.bytes}};
    if (!killError.empty()) details["killError"] = killError;
    t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
    agent_.RaiseThreat(t);
    LOGW("memory: %s in pid %u (%s), %s", top->rule.c_str(), pid, reason.c_str(), action.c_str());
    return action;
}

void MemoryScanner::Queue(uint32_t pid, const std::string& reason, bool deep, int delayMs) {
    std::lock_guard<std::mutex> lock(mu_);
    if (stopping_ || queue_.size() >= kMaxQueue) return;
    auto due = std::chrono::steady_clock::now() + std::chrono::milliseconds(delayMs);
    for (const auto& i : queue_)
        if (i.pid == pid && i.due == due) return;
    Item item{pid, reason, deep, due};
    auto pos = std::upper_bound(queue_.begin(), queue_.end(), item,
                                [](const Item& a, const Item& b) { return a.due < b.due; });
    queue_.insert(pos, std::move(item));
    cv_.notify_one();
}

size_t MemoryScanner::QueueAll(const std::string& reason) {
    size_t n = 0;
    for (const auto& p : agent_.processes().Running()) {
        if (p->pid <= 4) continue;
        Queue(p->pid, reason, false, 0);
        ++n;
    }
    return n;
}

void MemoryScanner::Worker() {
    SetThreadPriority(GetCurrentThread(), THREAD_MODE_BACKGROUND_BEGIN);
    for (;;) {
        Item item;
        {
            std::unique_lock<std::mutex> lock(mu_);
            cv_.wait(lock, [&] { return stopping_ || !queue_.empty(); });
            if (stopping_) return;
            auto due = queue_.front().due;
            if (due > std::chrono::steady_clock::now()) {
                cv_.wait_until(lock, due, [&] { return stopping_; });
                continue;
            }
            item = std::move(queue_.front());
            queue_.pop_front();
        }
        try {
            if (Skip(item.pid, nullptr)) continue;
            auto result = ScanProcess(item.pid, item.deep, 30);
            if (result.scanned) Remediate(item.pid, result, item.reason);
        } catch (const std::exception& e) {
            LOGE("memory: scan of pid %u failed: %s", item.pid, e.what());
        }
    }
}

PackerInfo MemoryScanner::AnalyzePe(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    if (!GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) return {};
    std::wstring key = text::Lower(path) + L"|" + std::to_wstring(data.nFileSizeLow) + L"|" +
                       std::to_wstring(data.ftLastWriteTime.dwLowDateTime);
    {
        std::lock_guard<std::mutex> lock(packMu_);
        auto it = packCache_.find(key);
        if (it != packCache_.end()) return it->second;
    }
    PackerInfo info;
    std::string file;
    if (win::ReadFileBytes(path, file, 32u << 20) && file.size() > 0x200) {
        auto u16 = [&](size_t o) -> uint16_t { uint16_t v = 0; if (o + 2 <= file.size()) std::memcpy(&v, &file[o], 2); return v; };
        auto u32 = [&](size_t o) -> uint32_t { uint32_t v = 0; if (o + 4 <= file.size()) std::memcpy(&v, &file[o], 4); return v; };
        if (u16(0) == 0x5A4D) {
            uint32_t nt = u32(0x3C);
            if (nt > 0 && nt + 24 < file.size() && u32(nt) == 0x00004550) {
                uint16_t sections = u16(nt + 6);
                uint16_t optSize = u16(nt + 20);
                size_t table = nt + 24 + optSize;
                static const char* kPackerSections[] = {"UPX0", "UPX1", "UPX2", ".aspack", ".adata", ".MPRESS1",
                                                        ".MPRESS2", ".petite", ".nsp0", ".nsp1", ".themida",
                                                        ".winlice", ".vmp0", ".vmp1", ".enigma1", "PEC2", "pec1"};
                for (uint16_t i = 0; i < sections && i < 96; ++i) {
                    size_t h = table + i * 40;
                    if (h + 40 > file.size()) break;
                    char name[9] = {};
                    std::memcpy(name, &file[h], 8);
                    for (const char* p : kPackerSections) {
                        if (_stricmp(name, p) == 0) {
                            info.packed = true;
                            info.reason = std::string("packer section ") + name;
                        }
                    }
                    uint32_t rawSize = u32(h + 16), rawPtr = u32(h + 20), chars = u32(h + 36);
                    bool exec = (chars & 0x20000000) != 0;  // IMAGE_SCN_MEM_EXECUTE
                    if (!info.packed && exec && rawSize >= 4096 && rawPtr < file.size()) {
                        size_t n = std::min<size_t>(rawSize, file.size() - rawPtr);
                        double e = Entropy(reinterpret_cast<const uint8_t*>(&file[rawPtr]), n);
                        if (e > 7.2) {
                            info.packed = true;
                            char buf[64];
                            snprintf(buf, sizeof(buf), "code section %s entropy %.2f", name, e);
                            info.reason = buf;
                        }
                    }
                    if (info.packed) break;
                }
            }
        }
    }
    std::lock_guard<std::mutex> lock(packMu_);
    if (packCache_.size() > 4096) packCache_.clear();
    packCache_[key] = info;
    return info;
}

bool MemoryScanner::IsUnpackCandidate(const std::wstring& image) {
    if (image.empty()) return false;
    std::wstring lower = text::Lower(image);
    std::wstring windows = text::Lower(win::ExpandEnv(L"%SystemRoot%")) + L"\\";
    bool systemPath = lower.rfind(windows, 0) == 0 || lower.find(L":\\program files\\") == 1 ||
                      lower.find(L":\\program files (x86)\\") == 1;
    if (!systemPath) return true;
    return AnalyzePe(image).packed;
}

}  // namespace bastion::agent
