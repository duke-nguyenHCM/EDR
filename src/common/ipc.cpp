// Bastion Endpoint Security - agent control channel client.
#include "ipc.h"

#include <chrono>
#include <vector>

namespace bastion::ipc {

// For overlapped handles the byte counts returned directly by ReadFile /
// WriteFile are unreliable (documented as "should be NULL"); always take them
// from GetOverlappedResult, including when the call completed synchronously.
static bool WaitIo(HANDLE pipe, OVERLAPPED& ov, HANDLE ioEvent, HANDLE stopEvent, DWORD timeoutMs, DWORD& bytes,
                   DWORD& error) {
    HANDLE waits[2] = {ioEvent, stopEvent};
    DWORD w = WaitForMultipleObjects(stopEvent ? 2 : 1, waits, FALSE, timeoutMs);
    if (w != WAIT_OBJECT_0) {
        CancelIoEx(pipe, &ov);
        GetOverlappedResult(pipe, &ov, &bytes, TRUE);
        error = ERROR_OPERATION_ABORTED;
        return false;
    }
    BOOL ok = GetOverlappedResult(pipe, &ov, &bytes, FALSE);
    error = ok ? ERROR_SUCCESS : GetLastError();
    return true;
}

bool ReadMessage(HANDLE pipe, HANDLE ioEvent, std::string& out, HANDLE stopEvent) {
    out.clear();
    std::vector<char> buffer(64 * 1024);
    for (;;) {
        OVERLAPPED ov{};
        ov.hEvent = ioEvent;
        ResetEvent(ioEvent);
        if (!ReadFile(pipe, buffer.data(), static_cast<DWORD>(buffer.size()), nullptr, &ov)) {
            DWORD err = GetLastError();
            if (err != ERROR_IO_PENDING && err != ERROR_MORE_DATA) return false;
        }
        DWORD read = 0, err = 0;
        if (!WaitIo(pipe, ov, ioEvent, stopEvent, INFINITE, read, err)) return false;
        if (err != ERROR_SUCCESS && err != ERROR_MORE_DATA) return false;
        out.append(buffer.data(), read);
        if (out.size() > kMaxMessage) return false;
        if (err == ERROR_SUCCESS) return true;  // message complete
    }
}

bool WriteMessage(HANDLE pipe, HANDLE ioEvent, const std::string& msg, HANDLE stopEvent, DWORD timeoutMs) {
    if (msg.size() > kMaxMessage) return false;
    OVERLAPPED ov{};
    ov.hEvent = ioEvent;
    ResetEvent(ioEvent);
    if (!WriteFile(pipe, msg.data(), static_cast<DWORD>(msg.size()), nullptr, &ov) &&
        GetLastError() != ERROR_IO_PENDING)
        return false;
    DWORD written = 0, err = 0;
    if (!WaitIo(pipe, ov, ioEvent, stopEvent, timeoutMs, written, err)) return false;
    return err == ERROR_SUCCESS && written == msg.size();
}

Client::Client() {
    stop_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    readEvent_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
    writeEvent_.Reset(CreateEventW(nullptr, TRUE, FALSE, nullptr));
}

Client::~Client() { Close(); }

bool Client::Connect(DWORD timeoutMs, std::string* error) {
    Close();
    ResetEvent(stop_.Get());
    auto deadline = std::chrono::steady_clock::now() + std::chrono::milliseconds(timeoutMs);
    for (;;) {
        HANDLE h = CreateFileW(kPipeName, GENERIC_READ | GENERIC_WRITE, 0, nullptr, OPEN_EXISTING,
                               FILE_FLAG_OVERLAPPED | SECURITY_SQOS_PRESENT | SECURITY_IDENTIFICATION, nullptr);
        if (h != INVALID_HANDLE_VALUE) {
            pipe_.Reset(h);
            break;
        }
        DWORD err = GetLastError();
        auto now = std::chrono::steady_clock::now();
        if ((err != ERROR_PIPE_BUSY && err != ERROR_FILE_NOT_FOUND) || now >= deadline) {
            if (error) {
                if (err == ERROR_FILE_NOT_FOUND)
                    *error = "Bastion agent service is not running";
                else if (err == ERROR_ACCESS_DENIED)
                    *error = "Access denied: run as Administrator";
                else
                    *error = win::ErrorMessageA(err);
            }
            return false;
        }
        auto left = std::chrono::duration_cast<std::chrono::milliseconds>(deadline - now).count();
        if (err == ERROR_PIPE_BUSY)
            WaitNamedPipeW(kPipeName, static_cast<DWORD>(std::min<long long>(left, 1000)));
        else
            Sleep(static_cast<DWORD>(std::min<long long>(left, 250)));
    }
    DWORD mode = PIPE_READMODE_MESSAGE;
    if (!SetNamedPipeHandleState(pipe_.Get(), &mode, nullptr, nullptr)) {
        if (error) *error = win::ErrorMessageA(GetLastError());
        pipe_.Reset();
        return false;
    }
    connected_ = true;
    reader_ = std::thread([this] { ReaderLoop(); });
    return true;
}

void Client::Close() {
    if (reader_.joinable()) {
        SetEvent(stop_.Get());
        reader_.join();
    }
    pipe_.Reset();
    connected_ = false;
    std::lock_guard<std::mutex> lock(mu_);
    responses_.clear();
    cv_.notify_all();
}

void Client::SetEventHandler(EventHandler h) {
    std::lock_guard<std::mutex> lock(handlerMu_);
    onEvent_ = std::move(h);
}

void Client::SetDisconnectHandler(std::function<void()> h) {
    std::lock_guard<std::mutex> lock(handlerMu_);
    onDisconnect_ = std::move(h);
}

void Client::ReaderLoop() {
    std::string msg;
    while (ReadMessage(pipe_.Get(), readEvent_.Get(), msg, stop_.Get())) {
        json j = json::parse(msg, nullptr, false);
        if (j.is_discarded() || !j.is_object()) continue;
        if (j.contains("event")) {
            EventHandler handler;
            {
                std::lock_guard<std::mutex> lock(handlerMu_);
                handler = onEvent_;
            }
            if (handler && j["event"].is_string()) {
                try {
                    handler(j["event"].get<std::string>(), j.contains("data") ? j["data"] : json::object());
                } catch (const std::exception&) {
                    // a faulty handler must not kill the reader thread
                }
            }
            continue;
        }
        if (j.contains("id") && j["id"].is_number_integer()) {
            int64_t id = j["id"].get<int64_t>();
            std::lock_guard<std::mutex> lock(mu_);
            responses_[id] = std::move(j);
            cv_.notify_all();
        }
    }
    connected_ = false;
    {
        std::lock_guard<std::mutex> lock(mu_);
        cv_.notify_all();
    }
    if (WaitForSingleObject(stop_.Get(), 0) != WAIT_OBJECT_0) {
        std::function<void()> handler;
        {
            std::lock_guard<std::mutex> lock(handlerMu_);
            handler = onDisconnect_;
        }
        if (handler) handler();
    }
}

bool Client::Call(const std::string& cmd, const json& args, json& data, std::string* error, DWORD timeoutMs) {
    if (!connected_) {
        if (error) *error = "not connected to the agent";
        return false;
    }
    int64_t id = nextId_++;
    json req = {{"id", id}, {"cmd", cmd}, {"args", args.is_null() ? json::object() : args}};
    {
        std::lock_guard<std::mutex> lock(writeMu_);
        if (!WriteMessage(pipe_.Get(), writeEvent_.Get(), req.dump(-1, ' ', false, json::error_handler_t::replace),
                          stop_.Get(), 10000)) {
            if (error) *error = "failed to send request to the agent";
            return false;
        }
    }
    std::unique_lock<std::mutex> lock(mu_);
    bool got = cv_.wait_for(lock, std::chrono::milliseconds(timeoutMs),
                            [&] { return responses_.count(id) > 0 || !connected_; });
    if (!got || !responses_.count(id)) {
        if (error) *error = connected_ ? "timed out waiting for the agent" : "connection to the agent was lost";
        return false;
    }
    json resp = std::move(responses_[id]);
    responses_.erase(id);
    lock.unlock();
    if (!resp.value("ok", false)) {
        if (error) *error = resp.value("error", std::string("request failed"));
        return false;
    }
    data = resp.contains("data") ? resp["data"] : json::object();
    return true;
}

}  // namespace bastion::ipc
