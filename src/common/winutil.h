// Bastion Endpoint Security - Windows helpers shared by agent, CLI and console.
#pragma once

#ifndef WIN32_LEAN_AND_MEAN
#define WIN32_LEAN_AND_MEAN
#endif
#ifndef NOMINMAX
#define NOMINMAX
#endif
#include <windows.h>

#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace bastion::win {

// RAII wrapper for kernel handles (INVALID_HANDLE_VALUE and NULL both mean empty).
class Handle {
public:
    Handle() = default;
    explicit Handle(HANDLE h) : h_(h) {}
    ~Handle() { Reset(); }
    Handle(const Handle&) = delete;
    Handle& operator=(const Handle&) = delete;
    Handle(Handle&& o) noexcept : h_(std::exchange(o.h_, nullptr)) {}
    Handle& operator=(Handle&& o) noexcept {
        if (this != &o) {
            Reset();
            h_ = std::exchange(o.h_, nullptr);
        }
        return *this;
    }
    void Reset(HANDLE h = nullptr) {
        if (Valid()) CloseHandle(h_);
        h_ = h;
    }
    HANDLE Get() const { return h_; }
    HANDLE Release() { return std::exchange(h_, nullptr); }
    bool Valid() const { return h_ != nullptr && h_ != INVALID_HANDLE_VALUE; }
    explicit operator bool() const { return Valid(); }

private:
    HANDLE h_ = nullptr;
};

std::wstring ErrorMessage(DWORD error);
std::string ErrorMessageA(DWORD error);

std::wstring ModulePath();
std::wstring ModuleDir();

// Product locations. Install dir comes from HKLM\SOFTWARE\Bastion\InstallDir
// (written by the MSI) and falls back to the directory of the running binary.
struct ProductPaths {
    std::wstring installDir;     // C:\Program Files\Bastion
    std::wstring dataDir;        // C:\ProgramData\Bastion
    std::wstring builtinYara;    // <install>\Rules\yara
    std::wstring builtinSigma;   // <install>\Rules\sigma
    std::wstring customYara;     // <data>\Rules\yara
    std::wstring customSigma;    // <data>\Rules\sigma
    std::wstring database;       // <data>\Data\bastion.db
    std::wstring logDir;         // <data>\Logs
    std::wstring configFile;     // <data>\config.json
};
const ProductPaths& Paths();

std::wstring JoinPath(const std::wstring& a, const std::wstring& b);
bool EnsureDirectory(const std::wstring& path);
bool FileExists(const std::wstring& path);
bool DirectoryExists(const std::wstring& path);
std::wstring ExpandEnv(const std::wstring& s);
std::wstring KnownFolder(const GUID& id);

// Case-insensitive path prefix test on directory boundaries.
bool PathStartsWith(const std::wstring& path, const std::wstring& prefix);

// Time helpers. FILETIME values are 100ns ticks since 1601-01-01 UTC.
int64_t NowUnixMs();
int64_t FileTimeToUnixMs(int64_t fileTime);
std::string FormatUtcIso8601(int64_t unixMs);
std::string FormatLocalTime(int64_t unixMs);  // "2026-10-08 14:03:11"

bool ReadFileBytes(const std::wstring& path, std::string& out, uint64_t maxBytes = 64ull << 20);
bool WriteFileAtomic(const std::wstring& path, const std::string& data);

// Registry convenience (HKLM, 64-bit view).
bool RegReadString(HKEY root, const std::wstring& key, const std::wstring& value, std::wstring& out);
bool RegReadDword(HKEY root, const std::wstring& key, const std::wstring& value, DWORD& out);

std::string OsVersionString();
std::wstring ComputerName();

}  // namespace bastion::win
