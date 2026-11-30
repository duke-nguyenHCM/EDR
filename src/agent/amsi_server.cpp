// Bastion Endpoint Security - agent side of the AMSI provider.
#include "amsi_server.h"

#include <sddl.h>

#include <algorithm>
#include <cstring>

#include "../common/bastion_amsi.h"
#include "../common/text.h"
#include "agent.h"
#include "log.h"

namespace bastion::agent {

namespace {

constexpr int kWorkers = 8;
constexpr DWORD kMaxMessage = sizeof(BST_AMSI_REQUEST) + 2 * BST_AMSI_MAX_NAME_BYTES + BST_AMSI_MAX_CONTENT;

// Everyone, all app containers: read/write. SYSTEM, Administrators: full.
// Low integrity processes may write (no-write-up label at low).
constexpr wchar_t kPipeSddl[] = L"D:P(A;;GRGW;;;WD)(A;;GRGW;;;AC)(A;;GA;;;SY)(A;;GA;;;BA)S:(ML;;NW;;;LW)";

// Text preview of script content for the threat (UTF-16 or 8-bit).
std::string Preview(const uint8_t* data, size_t size) {
    std::string out;
    bool utf16 = size >= 4 && data[1] == 0 && data[3] == 0;
    size_t step = utf16 ? 2 : 1;
    for (size_t i = 0; i + step <= size && out.size() < 400; i += step) {
        uint8_t c = data[i];
        if (utf16 && data[i + 1] != 0) c = '?';
        out.push_back((c >= 0x20 && c < 0x7F) || c == '\n' || c == '\t' ? static_cast<char>(c) : '.');
    }
    return out;
}

}  // namespace

AmsiServer::~AmsiServer() { Stop(); }

bool AmsiServer::Start(std::string* error) {
    Stop();
    stopping_ = false;
    stopEvent_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stopEvent_) {
        if (error) *error = win::ErrorMessageA(GetLastError());
        return false;
    }
    for (int i = 0; i < kWorkers; ++i) workers_.emplace_back([this, i] { Worker(i == 0); });
    LOGI("amsi: provider channel listening");
    return true;
}

void AmsiServer::Stop() {
    if (workers_.empty()) return;
    stopping_ = true;
    SetEvent(stopEvent_.Get());
    for (auto& t : workers_)
        if (t.joinable()) t.join();
    workers_.clear();
}

json AmsiServer::Stats() const {
    return json{{"scans", scans_.load()}, {"detections", detections_.load()}, {"rejected", rejected_.load()}};
}

namespace {

// Waits for overlapped I/O, the stop event or the timeout; cancels the I/O
// unless it completed.
bool WaitIo(HANDLE pipe, OVERLAPPED& ov, HANDLE stop, DWORD timeoutMs, DWORD& bytes, DWORD& error) {
    HANDLE waits[2] = {ov.hEvent, stop};
    DWORD w = WaitForMultipleObjects(2, waits, FALSE, timeoutMs);
    if (w != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &bytes, TRUE);
        return false;
    }
    error = GetOverlappedResult(pipe, &ov, &bytes, FALSE) ? ERROR_SUCCESS : GetLastError();
    return true;
}

}  // namespace

void AmsiServer::Worker(bool first) {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kPipeSddl, SDDL_REVISION_1, &sd, nullptr)) {
        LOGE("amsi: security descriptor: %s", win::ErrorMessageA(GetLastError()).c_str());
        return;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    win::Handle event(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    bool firstInstance = first;
    while (!stopping_ && event) {
        DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (firstInstance ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
        HANDLE pipe = CreateNamedPipeW(BST_AMSI_PIPE_NAME, openMode,
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                       PIPE_UNLIMITED_INSTANCES, 4096, 64 * 1024, 0, &sa);
        if (pipe == INVALID_HANDLE_VALUE) {
            if (firstInstance && GetLastError() == ERROR_ACCESS_DENIED) {
                LOGE("amsi: pipe already owned by another process; provider channel disabled");
                break;
            }
            WaitForSingleObject(stopEvent_.Get(), 500);
            continue;
        }
        firstInstance = false;
        OVERLAPPED ov{};
        ov.hEvent = event.Get();
        ResetEvent(event.Get());
        bool connected = ConnectNamedPipe(pipe, &ov) != FALSE;
        if (!connected) {
            DWORD err = GetLastError();
            if (err == ERROR_PIPE_CONNECTED) {
                connected = true;
            } else if (err == ERROR_IO_PENDING) {
                DWORD bytes = 0, ioError = 0;
                connected = WaitIo(pipe, ov, stopEvent_.Get(), INFINITE, bytes, ioError) && ioError == ERROR_SUCCESS;
            }
        }
        if (connected && !stopping_) {
            try {
                Serve(pipe, event.Get());
            } catch (const std::exception& e) {
                LOGE("amsi: request failed: %s", e.what());
            }
        }
        DisconnectNamedPipe(pipe);
        CloseHandle(pipe);
    }
    LocalFree(sd);
}

void AmsiServer::Serve(HANDLE pipe, HANDLE event) {
    // A client gets 2 seconds to send its request: a connection that sends
    // nothing must not be able to tie up a worker.
    std::vector<uint8_t> message;
    std::vector<uint8_t> chunk(64 * 1024);
    for (;;) {
        OVERLAPPED ov{};
        ov.hEvent = event;
        ResetEvent(event);
        if (!ReadFile(pipe, chunk.data(), static_cast<DWORD>(chunk.size()), nullptr, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING && err != ERROR_MORE_DATA) return;
        }
        DWORD read = 0, err = 0;
        if (!WaitIo(pipe, ov, stopEvent_.Get(), 2000, read, err)) {
            ++rejected_;
            return;
        }
        if (err != ERROR_SUCCESS && err != ERROR_MORE_DATA) return;
        message.insert(message.end(), chunk.begin(), chunk.begin() + read);
        if (message.size() > kMaxMessage) {
            ++rejected_;
            return;
        }
        if (err == ERROR_SUCCESS) break;
    }
    BST_AMSI_REQUEST req{};
    if (message.size() < sizeof(req)) {
        ++rejected_;
        return;
    }
    std::memcpy(&req, message.data(), sizeof(req));
    uint64_t need = uint64_t(sizeof(req)) + req.AppNameBytes + req.ContentNameBytes + req.ContentBytes;
    if (req.Magic != BST_AMSI_MAGIC || req.Version != BST_AMSI_VERSION || req.AppNameBytes > BST_AMSI_MAX_NAME_BYTES ||
        req.ContentNameBytes > BST_AMSI_MAX_NAME_BYTES || req.ContentBytes > BST_AMSI_MAX_CONTENT ||
        ((req.AppNameBytes | req.ContentNameBytes) & 1) != 0 || need != message.size()) {
        ++rejected_;
        return;
    }
    const uint8_t* cursor = message.data() + sizeof(req);
    std::wstring app(reinterpret_cast<const wchar_t*>(cursor), req.AppNameBytes / 2);
    cursor += req.AppNameBytes;
    std::wstring contentName(reinterpret_cast<const wchar_t*>(cursor), req.ContentNameBytes / 2);
    cursor += req.ContentNameBytes;

    ULONG pid = 0;
    GetNamedPipeClientProcessId(pipe, &pid);
    BST_AMSI_REPLY reply{BST_AMSI_MAGIC, BST_AMSI_VERDICT_CLEAN};
    reply.Verdict = Evaluate(pid, app, contentName, cursor, req.ContentBytes, req.ContentTotal);
    OVERLAPPED ov{};
    ov.hEvent = event;
    ResetEvent(event);
    if (!WriteFile(pipe, &reply, sizeof(reply), nullptr, &ov) && GetLastError() != ERROR_IO_PENDING) return;
    DWORD written = 0, err = 0;
    WaitIo(pipe, ov, stopEvent_.Get(), 2000, written, err);
}

uint32_t AmsiServer::Evaluate(uint32_t pid, const std::wstring& app, const std::wstring& contentName,
                              const uint8_t* content, size_t size, uint32_t total) {
    ++scans_;
    auto policy = agent_.CurrentPolicy();
    if (!policy->amsiScanning || size == 0) return BST_AMSI_VERDICT_CLEAN;
    std::wstring image = agent_.ProcessImagePath(pid);
    if (!image.empty() && agent_.IsExcluded(image)) return BST_AMSI_VERDICT_CLEAN;

    std::vector<YaraMatch> matches;
    std::string error;
    agent_.yara().ScanMemory(content, size, 2, matches, &error, ScanContent::Script);
    if (matches.empty()) return BST_AMSI_VERDICT_CLEAN;
    // Blocking matches first; when only response = "alert" rules match, the
    // script runs and an alert is raised.
    std::stable_partition(matches.begin(), matches.end(), [](const YaraMatch& m) { return m.response != "alert"; });
    const bool block = matches.front().response != "alert" && policy->protectMode;
    const uint32_t verdict = block ? BST_AMSI_VERDICT_DETECTED : BST_AMSI_VERDICT_CLEAN;
    ++detections_;

    const YaraMatch& top = matches.front();
    const int64_t now = win::NowUnixMs();
    {
        // One threat per process and rule per minute (scripts retry, loops).
        std::lock_guard<std::mutex> lock(recentMu_);
        std::string key = std::to_string(pid) + "|" + top.rule;
        auto it = recentThreats_.find(key);
        if (it != recentThreats_.end() && now - it->second < 60000) return verdict;
        if (recentThreats_.size() > 4096) recentThreats_.clear();
        recentThreats_[key] = now;
    }
    ThreatRecord t;
    t.ts = now;
    t.engine = "amsi";
    t.ruleId = top.ns + ":" + top.rule;
    t.ruleName = top.rule;
    if (matches.size() > 1) t.ruleName += " (+" + std::to_string(matches.size() - 1) + " more)";
    t.severity = top.severity.empty() ? "high" : top.severity;
    t.action = block ? "blocked" : "alert";
    t.status = block ? "mitigated" : "active";
    t.path = text::Narrow(image);
    t.pid = pid;
    t.description = !top.description.empty() ? top.description
                    : block                  ? "Malicious script content blocked"
                                             : "Suspicious script content";
    t.mitre = top.mitre.empty() ? "T1059" : top.mitre;
    if (auto p = agent_.processes().Find(pid)) {
        t.commandLine = text::Narrow(p->commandLine);
        t.user = text::Narrow(p->user);
        t.parentImage = text::Narrow(p->parentImage);
    }
    json m = json::array();
    for (const auto& x : matches)
        m.push_back({{"rule", x.rule}, {"namespace", x.ns}, {"severity", x.severity}, {"response", x.response}});
    json details = {{"source", "amsi"},
                    {"application", text::Narrow(app)},
                    {"contentName", text::Narrow(contentName)},
                    {"contentSize", total},
                    {"preview", Preview(content, size)},
                    {"matches", m}};
    t.details = details.dump(-1, ' ', false, json::error_handler_t::replace);
    agent_.RaiseThreat(t);
    LOGW("amsi: %s %s in %s (pid %u)", block ? "blocked" : "alert", top.rule.c_str(), text::Narrow(app).c_str(), pid);
    return verdict;
}

}  // namespace bastion::agent
