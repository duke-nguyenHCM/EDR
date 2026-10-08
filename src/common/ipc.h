// Bastion Endpoint Security - agent control channel (named pipe, JSON messages).
//
// Protocol (UTF-8 JSON, one JSON object per pipe message):
//   request : {"id": 7, "cmd": "threats.list", "args": {...}}
//   response: {"id": 7, "ok": true, "data": {...}} | {"id": 7, "ok": false, "error": "..."}
//   event   : {"event": "process" | "threat" | "scan" | "status", "data": {...}}
// The pipe ACL admits SYSTEM and Administrators only; the agent additionally
// verifies that the client binary lives in the protected install directory.
#pragma once

#include "winutil.h"

#include <nlohmann/json.hpp>

#include <atomic>
#include <condition_variable>
#include <functional>
#include <map>
#include <mutex>
#include <string>
#include <thread>

namespace bastion::ipc {

using json = nlohmann::json;

inline constexpr wchar_t kPipeName[] = L"\\\\.\\pipe\\BastionAgent.Control";
inline constexpr size_t kMaxMessage = 16u << 20;

// Overlapped message-mode helpers. `stopEvent` (optional) aborts the wait.
bool ReadMessage(HANDLE pipe, HANDLE ioEvent, std::string& out, HANDLE stopEvent = nullptr);
bool WriteMessage(HANDLE pipe, HANDLE ioEvent, const std::string& msg, HANDLE stopEvent = nullptr,
                  DWORD timeoutMs = INFINITE);

class Client {
public:
    using EventHandler = std::function<void(const std::string& topic, const json& data)>;

    Client();
    ~Client();
    Client(const Client&) = delete;
    Client& operator=(const Client&) = delete;

    bool Connect(DWORD timeoutMs, std::string* error = nullptr);
    void Close();
    bool Connected() const { return connected_.load(); }

    // Synchronous call. On success `data` holds the "data" member; on an
    // agent-side error returns false and `error` holds the message.
    bool Call(const std::string& cmd, const json& args, json& data, std::string* error = nullptr,
              DWORD timeoutMs = 30000);

    // Called on the reader thread.
    void SetEventHandler(EventHandler h);
    void SetDisconnectHandler(std::function<void()> h);

private:
    void ReaderLoop();

    win::Handle pipe_;
    win::Handle stop_;
    win::Handle readEvent_;
    win::Handle writeEvent_;
    std::thread reader_;
    std::atomic<bool> connected_{false};
    std::atomic<int64_t> nextId_{1};

    std::mutex mu_;
    std::condition_variable cv_;
    std::map<int64_t, json> responses_;
    std::mutex writeMu_;
    std::mutex handlerMu_;
    EventHandler onEvent_;
    std::function<void()> onDisconnect_;
};

}  // namespace bastion::ipc
