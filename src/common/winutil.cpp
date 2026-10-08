// Bastion Endpoint Security - Windows helpers.
#include "winutil.h"

#include <knownfolders.h>
#include <shlobj.h>

#include <algorithm>
#include <cwctype>

#include "text.h"

#ifdef _MSC_VER
#pragma comment(lib, "shell32.lib")
#pragma comment(lib, "ole32.lib")
#pragma comment(lib, "advapi32.lib")
#endif

namespace bastion::win {

std::wstring ErrorMessage(DWORD error) {
    wchar_t* buffer = nullptr;
    DWORD len = FormatMessageW(FORMAT_MESSAGE_ALLOCATE_BUFFER | FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS,
                               nullptr, error, 0, reinterpret_cast<wchar_t*>(&buffer), 0, nullptr);
    std::wstring msg;
    if (len && buffer) {
        msg.assign(buffer, len);
        while (!msg.empty() && (msg.back() == L'\r' || msg.back() == L'\n' || msg.back() == L' ' || msg.back() == L'.'))
            msg.pop_back();
    } else {
        msg = L"error " + std::to_wstring(error);
    }
    if (buffer) LocalFree(buffer);
    return msg;
}

std::string ErrorMessageA(DWORD error) { return text::Narrow(ErrorMessage(error)); }

std::wstring ModulePath() {
    std::wstring path(MAX_PATH, L'\0');
    for (;;) {
        DWORD n = GetModuleFileNameW(nullptr, path.data(), static_cast<DWORD>(path.size()));
        if (n == 0) return {};
        if (n < path.size()) {
            path.resize(n);
            return path;
        }
        path.resize(path.size() * 2);
    }
}

std::wstring ModuleDir() {
    std::wstring p = ModulePath();
    size_t slash = p.find_last_of(L"\\/");
    return slash == std::wstring::npos ? p : p.substr(0, slash);
}

std::wstring JoinPath(const std::wstring& a, const std::wstring& b) {
    if (a.empty()) return b;
    if (a.back() == L'\\' || a.back() == L'/') return a + b;
    return a + L"\\" + b;
}

bool DirectoryExists(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && (attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool FileExists(const std::wstring& path) {
    DWORD attr = GetFileAttributesW(path.c_str());
    return attr != INVALID_FILE_ATTRIBUTES && !(attr & FILE_ATTRIBUTE_DIRECTORY);
}

bool EnsureDirectory(const std::wstring& path) {
    if (path.empty()) return false;
    if (DirectoryExists(path)) return true;
    int rc = SHCreateDirectoryExW(nullptr, path.c_str(), nullptr);
    return rc == ERROR_SUCCESS || rc == ERROR_ALREADY_EXISTS || rc == ERROR_FILE_EXISTS;
}

std::wstring ExpandEnv(const std::wstring& s) {
    DWORD n = ExpandEnvironmentStringsW(s.c_str(), nullptr, 0);
    if (n == 0) return s;
    std::wstring out(n, L'\0');
    ExpandEnvironmentStringsW(s.c_str(), out.data(), n);
    if (!out.empty() && out.back() == L'\0') out.pop_back();
    return out;
}

std::wstring KnownFolder(const GUID& id) {
    PWSTR p = nullptr;
    std::wstring out;
    if (SUCCEEDED(SHGetKnownFolderPath(id, KF_FLAG_DEFAULT, nullptr, &p)) && p) out = p;
    if (p) CoTaskMemFree(p);
    return out;
}

bool PathStartsWith(const std::wstring& path, const std::wstring& prefixIn) {
    std::wstring prefix = prefixIn;
    while (!prefix.empty() && (prefix.back() == L'\\' || prefix.back() == L'/')) prefix.pop_back();
    if (prefix.empty() || path.size() < prefix.size()) return false;
    if (CompareStringOrdinal(path.c_str(), static_cast<int>(prefix.size()), prefix.c_str(),
                             static_cast<int>(prefix.size()), TRUE) != CSTR_EQUAL)
        return false;
    return path.size() == prefix.size() || path[prefix.size()] == L'\\' || path[prefix.size()] == L'/';
}

bool RegReadString(HKEY root, const std::wstring& key, const std::wstring& value, std::wstring& out) {
    DWORD type = 0, size = 0;
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
                     &type, nullptr, &size) != ERROR_SUCCESS)
        return false;
    std::wstring buf(size / sizeof(wchar_t) + 1, L'\0');
    if (RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_SUBKEY_WOW6464KEY,
                     &type, buf.data(), &size) != ERROR_SUCCESS)
        return false;
    buf.resize(wcsnlen(buf.c_str(), buf.size()));
    out = buf;
    return true;
}

bool RegReadDword(HKEY root, const std::wstring& key, const std::wstring& value, DWORD& out) {
    DWORD size = sizeof(DWORD);
    return RegGetValueW(root, key.c_str(), value.c_str(), RRF_RT_REG_DWORD | RRF_SUBKEY_WOW6464KEY, nullptr, &out,
                        &size) == ERROR_SUCCESS;
}

const ProductPaths& Paths() {
    static const ProductPaths paths = [] {
        ProductPaths p;
        std::wstring install;
        if (!RegReadString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Bastion", L"InstallDir", install) || install.empty())
            install = ModuleDir();
        while (!install.empty() && install.back() == L'\\') install.pop_back();
        p.installDir = install;

        std::wstring programData = KnownFolder(FOLDERID_ProgramData);
        if (programData.empty()) programData = ExpandEnv(L"%ProgramData%");
        p.dataDir = JoinPath(programData, L"Bastion");
        // Development override: run from a build tree without installing.
        wchar_t env[MAX_PATH];
        if (GetEnvironmentVariableW(L"BASTION_DATA_DIR", env, MAX_PATH) > 0) p.dataDir = env;

        p.builtinYara = JoinPath(p.installDir, L"Rules\\yara");
        p.builtinSigma = JoinPath(p.installDir, L"Rules\\sigma");
        p.customYara = JoinPath(p.dataDir, L"Rules\\yara");
        p.customSigma = JoinPath(p.dataDir, L"Rules\\sigma");
        p.database = JoinPath(p.dataDir, L"Data\\bastion.db");
        p.logDir = JoinPath(p.dataDir, L"Logs");
        p.configFile = JoinPath(p.dataDir, L"config.json");
        return p;
    }();
    return paths;
}

int64_t NowUnixMs() {
    FILETIME ft;
    GetSystemTimeAsFileTime(&ft);
    ULARGE_INTEGER u;
    u.LowPart = ft.dwLowDateTime;
    u.HighPart = ft.dwHighDateTime;
    return FileTimeToUnixMs(static_cast<int64_t>(u.QuadPart));
}

int64_t FileTimeToUnixMs(int64_t fileTime) {
    constexpr int64_t kEpochDiff = 116444736000000000LL;  // 1601 -> 1970 in 100ns
    if (fileTime <= kEpochDiff) return 0;
    return (fileTime - kEpochDiff) / 10000;
}

static SYSTEMTIME UnixMsToSystemTime(int64_t unixMs) {
    ULARGE_INTEGER u;
    u.QuadPart = static_cast<ULONGLONG>(unixMs) * 10000ULL + 116444736000000000ULL;
    FILETIME ft;
    ft.dwLowDateTime = u.LowPart;
    ft.dwHighDateTime = u.HighPart;
    SYSTEMTIME st{};
    FileTimeToSystemTime(&ft, &st);
    return st;
}

std::string FormatUtcIso8601(int64_t unixMs) {
    SYSTEMTIME st = UnixMsToSystemTime(unixMs);
    char buf[40];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02uT%02u:%02u:%02u.%03uZ", st.wYear, st.wMonth, st.wDay, st.wHour,
             st.wMinute, st.wSecond, st.wMilliseconds);
    return buf;
}

std::string FormatLocalTime(int64_t unixMs) {
    SYSTEMTIME utc = UnixMsToSystemTime(unixMs);
    SYSTEMTIME local{};
    if (!SystemTimeToTzSpecificLocalTime(nullptr, &utc, &local)) local = utc;
    char buf[40];
    snprintf(buf, sizeof(buf), "%04u-%02u-%02u %02u:%02u:%02u", local.wYear, local.wMonth, local.wDay, local.wHour,
             local.wMinute, local.wSecond);
    return buf;
}

bool ReadFileBytes(const std::wstring& path, std::string& out, uint64_t maxBytes) {
    Handle h(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, nullptr,
                         OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!h) return false;
    LARGE_INTEGER size;
    if (!GetFileSizeEx(h.Get(), &size) || static_cast<uint64_t>(size.QuadPart) > maxBytes) return false;
    out.resize(static_cast<size_t>(size.QuadPart));
    size_t done = 0;
    while (done < out.size()) {
        DWORD chunk = static_cast<DWORD>(std::min<size_t>(out.size() - done, 1u << 20));
        DWORD read = 0;
        if (!ReadFile(h.Get(), out.data() + done, chunk, &read, nullptr) || read == 0) return false;
        done += read;
    }
    return true;
}

bool WriteFileAtomic(const std::wstring& path, const std::string& data) {
    std::wstring tmp = path + L".tmp";
    {
        Handle h(CreateFileW(tmp.c_str(), GENERIC_WRITE, 0, nullptr, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, nullptr));
        if (!h) return false;
        DWORD written = 0;
        if (!data.empty() &&
            (!WriteFile(h.Get(), data.data(), static_cast<DWORD>(data.size()), &written, nullptr) ||
             written != data.size()))
            return false;
        FlushFileBuffers(h.Get());
    }
    return MoveFileExW(tmp.c_str(), path.c_str(), MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH) != FALSE;
}

std::string OsVersionString() {
    using RtlGetVersionFn = LONG(WINAPI*)(PRTL_OSVERSIONINFOW);
    RTL_OSVERSIONINFOW vi{};
    vi.dwOSVersionInfoSize = sizeof(vi);
    if (HMODULE ntdll = GetModuleHandleW(L"ntdll.dll")) {
        auto fn = reinterpret_cast<RtlGetVersionFn>(reinterpret_cast<void*>(GetProcAddress(ntdll, "RtlGetVersion")));
        if (fn) fn(&vi);
    }
    std::wstring product;
    RegReadString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"ProductName", product);
    std::wstring display;
    RegReadString(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion", L"DisplayVersion", display);
    // ProductName still says "Windows 10" on Windows 11; the build number tells them apart.
    if (vi.dwBuildNumber >= 22000) {
        size_t pos = product.find(L"Windows 10");
        if (pos != std::wstring::npos) product.replace(pos, 10, L"Windows 11");
    }
    std::string s = text::Narrow(product.empty() ? L"Windows" : product);
    if (!display.empty()) s += " " + text::Narrow(display);
    s += " (build " + std::to_string(vi.dwBuildNumber) + ")";
    return s;
}

std::wstring ComputerName() {
    wchar_t buf[MAX_COMPUTERNAME_LENGTH + 1];
    DWORD n = MAX_COMPUTERNAME_LENGTH + 1;
    if (GetComputerNameW(buf, &n)) return std::wstring(buf, n);
    return L"localhost";
}

}  // namespace bastion::win
