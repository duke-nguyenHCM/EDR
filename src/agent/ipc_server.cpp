// Bastion Endpoint Security - control channel server.
#include "ipc_server.h"

#include <sddl.h>

#include "../common/ipc.h"
#include "../common/text.h"
#include "log.h"

namespace bastion::agent {

namespace {
constexpr size_t kMaxOutbox = 4000;
// SYSTEM and Administrators only (non-elevated admins hold Administrators as deny-only).
constexpr wchar_t kPipeSddl[] = L"D:P(A;;GA;;;SY)(A;;GA;;;BA)";
}  // namespace

IpcServer::~IpcServer() { Stop(); }

bool IpcServer::Start(Handler handler, bool verifyClients, std::string* error) {
    handler_ = std::move(handler);
    verifyClients_ = verifyClients;
    stop_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    if (!stop_) {
        if (error) *error = "CreateEvent failed";
        return false;
    }
    acceptThread_ = std::thread([this] { AcceptLoop(); });
    return true;
}

void IpcServer::Stop() {
    if (stop_) SetEvent(stop_.Get());
    if (acceptThread_.joinable()) acceptThread_.join();
    ReapSessions(true);
}

size_t IpcServer::ClientCount() const {
    std::lock_guard<std::mutex> lock(sessionsMu_);
    size_t n = 0;
    for (const auto& s : sessions_)
        if (!s->done) ++n;
    return n;
}

void IpcServer::ReapSessions(bool all) {
    std::vector<std::unique_ptr<Session>> dead;
    {
        std::lock_guard<std::mutex> lock(sessionsMu_);
        for (auto it = sessions_.begin(); it != sessions_.end();) {
            if (all || (*it)->done) {
                dead.push_back(std::move(*it));
                it = sessions_.erase(it);
            } else {
                ++it;
            }
        }
    }
    for (auto& s : dead) {
        if (s->thread.joinable()) s->thread.join();
    }
}

bool IpcServer::IdentifyClient(HANDLE pipe, uint32_t* pid, std::wstring* image, bool* trusted) {
    *trusted = false;
    ULONG clientPid = 0;
    if (!GetNamedPipeClientProcessId(pipe, &clientPid)) return false;
    *pid = clientPid;
    win::Handle h(OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, clientPid));
    if (!h) return false;
    wchar_t path[MAX_PATH * 4];
    DWORD len = static_cast<DWORD>(std::size(path));
    if (!QueryFullProcessImageNameW(h.Get(), 0, path, &len)) return false;
    image->assign(path, len);
    // Only binaries from the (tamper-protected) install directory get the full API.
    *trusted = !verifyClients_ || win::PathStartsWith(*image, win::Paths().installDir);
    return true;
}

void IpcServer::AcceptLoop() {
    PSECURITY_DESCRIPTOR sd = nullptr;
    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(kPipeSddl, SDDL_REVISION_1, &sd, nullptr)) {
        LOGE("ipc: cannot build pipe security descriptor (%lu)", GetLastError());
        return;
    }
    SECURITY_ATTRIBUTES sa{sizeof(sa), sd, FALSE};
    win::Handle connectEvent(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    bool first = true;

    while (WaitForSingleObject(stop_.Get(), 0) != WAIT_OBJECT_0) {
        ReapSessions(false);
        DWORD openMode = PIPE_ACCESS_DUPLEX | FILE_FLAG_OVERLAPPED | (first ? FILE_FLAG_FIRST_PIPE_INSTANCE : 0);
        HANDLE pipe = CreateNamedPipeW(ipc::kPipeName, openMode,
                                       PIPE_TYPE_MESSAGE | PIPE_READMODE_MESSAGE | PIPE_WAIT | PIPE_REJECT_REMOTE_CLIENTS,
                                       PIPE_UNLIMITED_INSTANCES, 256 * 1024, 64 * 1024, 0, &sa);
        if (pipe == INVALID_HANDLE_VALUE) {
            DWORD err = GetLastError();
            if (first && err == ERROR_ACCESS_DENIED)
                LOGE("ipc: pipe name already owned by another process (possible squatting)");
            else
                LOGE("ipc: CreateNamedPipe failed (%lu)", err);
            if (WaitForSingleObject(stop_.Get(), 2000) == WAIT_OBJECT_0) break;
            continue;
        }
        first = false;
        win::Handle pipeHandle(pipe);

        OVERLAPPED ov{};
        ov.hEvent = connectEvent.Get();
        ResetEvent(connectEvent.Get());
        BOOL connected = ConnectNamedPipe(pipe, &ov);
        DWORD err = connected ? ERROR_SUCCESS : GetLastError();
        if (!connected && err == ERROR_IO_PENDING) {
            HANDLE waits[2] = {connectEvent.Get(), stop_.Get()};
            DWORD w = WaitForMultipleObjects(2, waits, FALSE, INFINITE);
            if (w != WAIT_OBJECT_0) {
                CancelIoEx(pipe, &ov);
                DWORD dummy;
                GetOverlappedResult(pipe, &ov, &dummy, TRUE);
                break;
            }
            DWORD dummy;
            connected = GetOverlappedResult(pipe, &ov, &dummy, FALSE);
        } else if (!connected && err == ERROR_PIPE_CONNECTED) {
            connected = TRUE;
        }
        if (!connected) continue;

        uint32_t pid = 0;
        std::wstring image;
        bool trusted = false;
        if (!IdentifyClient(pipe, &pid, &image, &trusted)) {
            LOGW("ipc: rejected unidentifiable client pid %u", pid);
            DisconnectNamedPipe(pipe);
            continue;
        }
        LOGI("ipc: client connected pid %u (%s)%s", pid, text::Narrow(image).c_str(), trusted ? "" : " [restricted]");

        auto session = std::make_unique<Session>();
        session->pipe = std::move(pipeHandle);
        session->readEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        session->writeEvent.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
        session->outboxEvent.Reset(CreateEventW(nullptr, FALSE, FALSE, nullptr));
        session->pid = pid;
        session->trusted = trusted;
        Session* raw = session.get();
        {
            std::lock_guard<std::mutex> lock(sessionsMu_);
            sessions_.push_back(std::move(session));
        }
        raw->thread = std::thread([this, raw] { SessionLoop(raw); });
    }
    LocalFree(sd);
}

std::string IpcServer::Dispatch(Session* s, const std::string& request) {
    json req = json::parse(request, nullptr, false);
    json resp = json::object();
    if (req.is_discarded() || !req.is_object() || !req.contains("cmd")) {
        resp = {{"id", 0}, {"ok", false}, {"error", "malformed request"}};
        return resp.dump();
    }
    resp["id"] = req.value("id", 0);
    std::string cmd = req.value("cmd", "");
    json args = req.contains("args") ? req["args"] : json::object();
    try {
        if (cmd == "subscribe") {
            if (!s->trusted) throw IpcError("access denied: client is not part of the Bastion installation");
            std::lock_guard<std::mutex> lock(s->outboxMu);
            s->topics.clear();
            if (args.contains("topics") && args["topics"].is_array())
                for (const auto& t : args["topics"])
                    if (t.is_string()) s->topics.insert(t.get<std::string>());
            resp["ok"] = true;
            resp["data"] = json::object();
        } else {
            resp["data"] = handler_(cmd, args, s->trusted);
            resp["ok"] = true;
        }
    } catch (const IpcError& e) {
        resp["ok"] = false;
        resp["error"] = e.what();
    } catch (const std::exception& e) {
        LOGE("ipc: handler for '%s' threw: %s", cmd.c_str(), e.what());
        resp["ok"] = false;
        resp["error"] = std::string("internal error: ") + e.what();
    }
    return resp.dump(-1, ' ', false, json::error_handler_t::replace);
}

void IpcServer::SessionLoop(Session* s) {
    std::string message;
    std::vector<char> buffer(64 * 1024);
    OVERLAPPED readOv{};
    bool readPending = false;

    auto writeMsg = [&](const std::string& msg) {
        return ipc::WriteMessage(s->pipe.Get(), s->writeEvent.Get(), msg, stop_.Get(), 10000);
    };

    for (;;) {
        if (!readPending) {
            ZeroMemory(&readOv, sizeof(readOv));
            readOv.hEvent = s->readEvent.Get();
            ResetEvent(s->readEvent.Get());
            DWORD read = 0;
            BOOL ok = ReadFile(s->pipe.Get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read, &readOv);
            DWORD err = ok ? ERROR_SUCCESS : GetLastError();
            if (!ok && err != ERROR_IO_PENDING && err != ERROR_MORE_DATA) break;
            readPending = true;
        }
        HANDLE waits[3] = {s->readEvent.Get(), s->outboxEvent.Get(), stop_.Get()};
        DWORD w = WaitForMultipleObjects(3, waits, FALSE, INFINITE);
        if (w == WAIT_OBJECT_0 + 2 || w == WAIT_FAILED) break;

        if (w == WAIT_OBJECT_0) {
            DWORD read = 0;
            BOOL ok = GetOverlappedResult(s->pipe.Get(), &readOv, &read, FALSE);
            DWORD err = ok ? ERROR_SUCCESS : GetLastError();
            readPending = false;
            if (!ok && err != ERROR_MORE_DATA) break;  // client went away
            message.append(buffer.data(), read);
            if (message.size() > ipc::kMaxMessage) break;
            if (!ok) continue;  // ERROR_MORE_DATA: keep reading the same message
            std::string response = Dispatch(s, message);
            message.clear();
            if (!writeMsg(response)) break;
            continue;
        }

        // Outbox: published events.
        std::deque<std::string> pending;
        {
            std::lock_guard<std::mutex> lock(s->outboxMu);
            pending.swap(s->outbox);
        }
        bool failed = false;
        for (const auto& msg : pending) {
            if (!writeMsg(msg)) {
                failed = true;
                break;
            }
        }
        if (failed) break;
    }
    if (readPending) {
        CancelIoEx(s->pipe.Get(), &readOv);
        DWORD dummy;
        GetOverlappedResult(s->pipe.Get(), &readOv, &dummy, TRUE);
    }
    DisconnectNamedPipe(s->pipe.Get());
    LOGI("ipc: client pid %u disconnected", s->pid);
    s->done = true;
}

void IpcServer::Broadcast(const std::string& topic, const json& data) {
    std::string msg;
    std::lock_guard<std::mutex> lock(sessionsMu_);
    for (auto& s : sessions_) {
        if (s->done) continue;
        std::lock_guard<std::mutex> olock(s->outboxMu);
        if (!s->topics.count(topic)) continue;
        if (msg.empty()) msg = json{{"event", topic}, {"data", data}}.dump(-1, ' ', false, json::error_handler_t::replace);
        if (s->outbox.size() >= kMaxOutbox) continue;  // slow client: drop live events
        s->outbox.push_back(msg);
        SetEvent(s->outboxEvent.Get());
    }
}

}  // namespace bastion::agent
