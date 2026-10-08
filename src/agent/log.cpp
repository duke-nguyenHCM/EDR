// Bastion Endpoint Security - agent logging.
#include "log.h"

#include <cstdio>
#include <mutex>

#include "../common/winutil.h"

namespace bastion::log {

namespace {

constexpr uint64_t kMaxFileSize = 8ull << 20;  // rotate at 8 MB
constexpr int kKeepFiles = 3;

std::mutex g_mutex;
std::wstring g_dir;
win::Handle g_file;
uint64_t g_size = 0;
bool g_console = false;
Level g_level = Level::Info;

std::wstring LogPath(int index) {
    std::wstring name = index == 0 ? L"agent.log" : L"agent." + std::to_wstring(index) + L".log";
    return win::JoinPath(g_dir, name);
}

void OpenFile() {
    g_file.Reset(CreateFileW(LogPath(0).c_str(), FILE_APPEND_DATA, FILE_SHARE_READ | FILE_SHARE_DELETE, nullptr,
                             OPEN_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
    LARGE_INTEGER size{};
    if (g_file && GetFileSizeEx(g_file.Get(), &size)) g_size = static_cast<uint64_t>(size.QuadPart);
}

void Rotate() {
    g_file.Reset();
    DeleteFileW(LogPath(kKeepFiles).c_str());
    for (int i = kKeepFiles - 1; i >= 0; --i) MoveFileExW(LogPath(i).c_str(), LogPath(i + 1).c_str(), MOVEFILE_REPLACE_EXISTING);
    g_size = 0;
    OpenFile();
}

const char* LevelTag(Level l) {
    switch (l) {
        case Level::Debug: return "DEBUG";
        case Level::Info: return "INFO ";
        case Level::Warn: return "WARN ";
        case Level::Error: return "ERROR";
    }
    return "INFO ";
}

}  // namespace

void Init(const std::wstring& directory, bool console) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_dir = directory;
    g_console = console;
    win::EnsureDirectory(g_dir);
    OpenFile();
}

void SetLevel(Level level) {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_level = level;
}

void Write(Level level, const char* fmt, ...) {
    if (level < g_level) return;
    char message[2048];
    va_list args;
    va_start(args, fmt);
    vsnprintf(message, sizeof(message), fmt, args);
    va_end(args);

    SYSTEMTIME st;
    GetLocalTime(&st);
    char line[2200];
    int n = snprintf(line, sizeof(line), "%04u-%02u-%02u %02u:%02u:%02u.%03u [%s] [%5lu] %s\r\n", st.wYear, st.wMonth,
                     st.wDay, st.wHour, st.wMinute, st.wSecond, st.wMilliseconds, LevelTag(level),
                     GetCurrentThreadId(), message);
    if (n < 0) return;
    if (n >= static_cast<int>(sizeof(line))) n = static_cast<int>(sizeof(line)) - 1;

    std::lock_guard<std::mutex> lock(g_mutex);
    if (g_file) {
        DWORD written = 0;
        WriteFile(g_file.Get(), line, static_cast<DWORD>(n), &written, nullptr);
        g_size += written;
        if (g_size > kMaxFileSize) Rotate();
    }
    if (g_console) {
        fwrite(line, 1, static_cast<size_t>(n), stdout);
        fflush(stdout);
    }
    OutputDebugStringA(line);
}

void Shutdown() {
    std::lock_guard<std::mutex> lock(g_mutex);
    g_file.Reset();
}

}  // namespace bastion::log
