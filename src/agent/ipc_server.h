// Bastion Endpoint Security - control channel server (named pipe).
#pragma once

#include "../common/winutil.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <deque>
#include <functional>
#include <memory>
#include <mutex>
#include <set>
#include <string>
#include <thread>
#include <vector>

namespace bastion::agent {

using json = nlohmann::json;

// Thrown by request handlers to return {"ok": false, "error": ...}.
class IpcError : public std::runtime_error {
public:
    using std::runtime_error::runtime_error;
};

class IpcServer {
public:
    // `trusted` is true when the client binary lives in the protected install
    // directory; untrusted (but administrative) clients get a restricted API.
    using Handler = std::function<json(const std::string& cmd, const json& args, bool trusted)>;

    ~IpcServer();
    bool Start(Handler handler, bool verifyClients, std::string* error);
    void Stop();
    void Broadcast(const std::string& topic, const json& data);
    size_t ClientCount() const;

private:
    struct Session {
        win::Handle pipe;
        win::Handle readEvent;
        win::Handle writeEvent;
        win::Handle outboxEvent;
        std::mutex outboxMu;
        std::deque<std::string> outbox;
        std::set<std::string> topics;
        std::atomic<bool> done{false};
        uint32_t pid = 0;
        bool trusted = false;
        std::thread thread;
    };

    void AcceptLoop();
    void SessionLoop(Session* s);
    bool IdentifyClient(HANDLE pipe, uint32_t* pid, std::wstring* image, bool* trusted);
    std::string Dispatch(Session* s, const std::string& request);
    void ReapSessions(bool all);

    Handler handler_;
    bool verifyClients_ = true;
    win::Handle stop_;
    std::thread acceptThread_;
    mutable std::mutex sessionsMu_;
    std::vector<std::unique_ptr<Session>> sessions_;
};

}  // namespace bastion::agent
