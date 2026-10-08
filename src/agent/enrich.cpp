// Bastion Endpoint Security - event enrichment helpers.
#include "enrich.h"

#include <bcrypt.h>
#include <sddl.h>

#include <algorithm>

#include "../common/text.h"
#include "log.h"

#ifdef _MSC_VER
#pragma comment(lib, "version.lib")
#pragma comment(lib, "bcrypt.lib")
#endif

#ifndef NT_SUCCESS
#define NT_SUCCESS(s) (((NTSTATUS)(s)) >= 0)
#endif

namespace bastion::agent {

// ---------------------------------------------------------------- PathConverter

void PathConverter::RefreshLocked() {
    devices_.clear();
    wchar_t drive[3] = L"A:";
    wchar_t target[1024];
    DWORD mask = GetLogicalDrives();
    for (int i = 0; i < 26; ++i) {
        if (!(mask & (1u << i))) continue;
        drive[0] = static_cast<wchar_t>(L'A' + i);
        if (QueryDosDeviceW(drive, target, 1024)) devices_.emplace_back(target, drive);
    }
    // Longest device names first so "\Device\HarddiskVolume1" does not shadow "...Volume12".
    std::sort(devices_.begin(), devices_.end(),
              [](const auto& a, const auto& b) { return a.first.size() > b.first.size(); });
    lastRefresh_ = GetTickCount64();
}

std::wstring PathConverter::ToDos(const std::wstring& nt) {
    if (nt.empty()) return nt;
    if (nt.size() >= 4 && (nt.compare(0, 4, L"\\??\\") == 0 || nt.compare(0, 4, L"\\\\?\\") == 0)) {
        std::wstring rest = nt.substr(4);
        if (rest.size() >= 4 && _wcsnicmp(rest.c_str(), L"UNC\\", 4) == 0) return L"\\\\" + rest.substr(4);
        return rest;
    }
    if (nt.size() >= 2 && nt[1] == L':') return nt;  // already DOS
    if (_wcsnicmp(nt.c_str(), L"\\SystemRoot\\", 12) == 0) return win::ExpandEnv(L"%SystemRoot%") + nt.substr(11);
    if (_wcsnicmp(nt.c_str(), L"\\Device\\Mup\\", 12) == 0) return L"\\\\" + nt.substr(12);
    if (_wcsnicmp(nt.c_str(), L"\\Device\\LanmanRedirector\\", 25) == 0) {
        // \Device\LanmanRedirector\;Z:000...\server\share -> \\server\share
        std::wstring rest = nt.substr(25);
        if (!rest.empty() && rest[0] == L';') {
            size_t slash = rest.find(L'\\');
            rest = slash == std::wstring::npos ? L"" : rest.substr(slash + 1);
        }
        return L"\\\\" + rest;
    }

    std::lock_guard<std::mutex> lock(mu_);
    for (int attempt = 0; attempt < 2; ++attempt) {
        if (devices_.empty() || attempt == 1) {
            if (attempt == 1 && GetTickCount64() - lastRefresh_ < 5000) break;
            RefreshLocked();
        }
        for (const auto& [device, letter] : devices_) {
            if (nt.size() >= device.size() && _wcsnicmp(nt.c_str(), device.c_str(), device.size()) == 0 &&
                (nt.size() == device.size() || nt[device.size()] == L'\\'))
                return letter + nt.substr(device.size());
        }
    }
    return nt;
}

std::wstring PathConverter::ToNt(const std::wstring& dos) {
    if (dos.size() < 2 || dos[1] != L':') return dos;
    std::lock_guard<std::mutex> lock(mu_);
    if (devices_.empty()) RefreshLocked();
    std::wstring letter = dos.substr(0, 2);
    for (const auto& [device, l] : devices_) {
        if (_wcsicmp(l.c_str(), letter.c_str()) == 0) return device + dos.substr(2);
    }
    return dos;
}

// ---------------------------------------------------------------- SidResolver

std::string SidToString(const std::vector<uint8_t>& sid) {
    if (sid.empty() || !IsValidSid(const_cast<uint8_t*>(sid.data()))) return {};
    LPWSTR str = nullptr;
    std::string out;
    if (ConvertSidToStringSidW(const_cast<uint8_t*>(sid.data()), &str) && str) {
        out = text::Narrow(str);
        LocalFree(str);
    }
    return out;
}

std::wstring SidResolver::Resolve(const std::vector<uint8_t>& sid, std::string* sidString) {
    std::string key = SidToString(sid);
    if (sidString) *sidString = key;
    if (key.empty()) return {};
    {
        std::lock_guard<std::mutex> lock(mu_);
        auto it = cache_.find(key);
        if (it != cache_.end()) return it->second;
    }
    wchar_t name[256], domain[256];
    DWORD nameLen = 256, domainLen = 256;
    SID_NAME_USE use;
    std::wstring result;
    if (LookupAccountSidW(nullptr, const_cast<uint8_t*>(sid.data()), name, &nameLen, domain, &domainLen, &use)) {
        result = domainLen ? std::wstring(domain) + L"\\" + name : std::wstring(name);
    } else {
        result = text::Widen(key);
    }
    std::lock_guard<std::mutex> lock(mu_);
    if (cache_.size() > 4096) cache_.clear();
    cache_[key] = result;
    return result;
}

std::wstring IntegrityName(uint32_t rid) {
    if (rid == 0xFFFFFFFF) return L"";
    if (rid < SECURITY_MANDATORY_LOW_RID) return L"Untrusted";
    if (rid < SECURITY_MANDATORY_MEDIUM_RID) return L"Low";
    if (rid < SECURITY_MANDATORY_HIGH_RID) return L"Medium";
    if (rid < SECURITY_MANDATORY_SYSTEM_RID) return L"High";
    return L"System";
}

// ---------------------------------------------------------------- FileInfoCache

std::wstring FileInfoCache::Key(const std::wstring& path) {
    WIN32_FILE_ATTRIBUTE_DATA data{};
    std::wstring key = text::Lower(path);
    if (GetFileAttributesExW(path.c_str(), GetFileExInfoStandard, &data)) {
        key += L"|" + std::to_wstring(data.nFileSizeLow) + L"|" + std::to_wstring(data.nFileSizeHigh) + L"|" +
               std::to_wstring(data.ftLastWriteTime.dwLowDateTime) + L"|" +
               std::to_wstring(data.ftLastWriteTime.dwHighDateTime);
    }
    return key;
}

FileInfoCache::Entry& FileInfoCache::Slot(const std::wstring& key) {
    auto it = entries_.find(key);
    if (it != entries_.end()) {
        lru_.splice(lru_.begin(), lru_, it->second.lru);
        return it->second;
    }
    if (entries_.size() >= 4096) {
        entries_.erase(lru_.back());
        lru_.pop_back();
    }
    lru_.push_front(key);
    Entry& e = entries_[key];
    e.lru = lru_.begin();
    return e;
}

bool FileInfoCache::ReadVersionInfo(const std::wstring& path, FileVersionInfo& out) {
    DWORD handle = 0;
    DWORD size = GetFileVersionInfoSizeExW(FILE_VER_GET_NEUTRAL, path.c_str(), &handle);
    if (size == 0) return false;
    std::vector<BYTE> data(size);
    if (!GetFileVersionInfoExW(FILE_VER_GET_NEUTRAL, path.c_str(), 0, size, data.data())) return false;

    struct LangCodePage {
        WORD lang;
        WORD codepage;
    }* translations = nullptr;
    UINT len = 0;
    std::vector<std::wstring> prefixes;
    if (VerQueryValueW(data.data(), L"\\VarFileInfo\\Translation", reinterpret_cast<LPVOID*>(&translations), &len) &&
        translations) {
        for (UINT i = 0; i < len / sizeof(LangCodePage) && i < 4; ++i) {
            wchar_t p[64];
            swprintf(p, 64, L"\\StringFileInfo\\%04x%04x\\", translations[i].lang, translations[i].codepage);
            prefixes.emplace_back(p);
        }
    }
    prefixes.emplace_back(L"\\StringFileInfo\\040904b0\\");
    prefixes.emplace_back(L"\\StringFileInfo\\040904e4\\");

    auto query = [&](const wchar_t* name) -> std::wstring {
        for (const auto& prefix : prefixes) {
            LPVOID value = nullptr;
            UINT vlen = 0;
            std::wstring q = prefix + name;
            if (VerQueryValueW(data.data(), q.c_str(), &value, &vlen) && value && vlen > 0) {
                std::wstring s(static_cast<const wchar_t*>(value), vlen);
                while (!s.empty() && s.back() == L'\0') s.pop_back();
                if (!s.empty()) return s;
            }
        }
        return {};
    };
    out.originalFileName = query(L"OriginalFilename");
    out.description = query(L"FileDescription");
    out.product = query(L"ProductName");
    out.company = query(L"CompanyName");
    out.fileVersion = query(L"FileVersion");
    return true;
}

std::shared_ptr<const FileVersionInfo> FileInfoCache::Version(const std::wstring& path) {
    if (path.empty()) return nullptr;
    std::wstring key = Key(path);
    {
        std::lock_guard<std::mutex> lock(mu_);
        Entry& e = Slot(key);
        if (e.version) return e.version;
    }
    auto info = std::make_shared<FileVersionInfo>();
    ReadVersionInfo(path, *info);
    std::lock_guard<std::mutex> lock(mu_);
    Slot(key).version = info;
    return info;
}

namespace {

class HashContext {
public:
    explicit HashContext(LPCWSTR algorithm) {
        if (NT_SUCCESS(BCryptOpenAlgorithmProvider(&alg_, algorithm, nullptr, 0)))
            BCryptCreateHash(alg_, &hash_, nullptr, 0, nullptr, 0, 0);
        if (alg_) {
            DWORD len = 0, got = 0;
            BCryptGetProperty(alg_, BCRYPT_HASH_LENGTH, reinterpret_cast<PUCHAR>(&len), sizeof(len), &got, 0);
            size_ = len;
        }
    }
    ~HashContext() {
        if (hash_) BCryptDestroyHash(hash_);
        if (alg_) BCryptCloseAlgorithmProvider(alg_, 0);
    }
    bool Ok() const { return hash_ != nullptr; }
    void Update(const uint8_t* data, size_t size) {
        BCryptHashData(hash_, const_cast<PUCHAR>(data), static_cast<ULONG>(size), 0);
    }
    std::string FinishHex() {
        std::vector<uint8_t> digest(size_);
        BCryptFinishHash(hash_, digest.data(), static_cast<ULONG>(digest.size()), 0);
        std::string hex = text::Hex(digest.data(), digest.size());
        std::transform(hex.begin(), hex.end(), hex.begin(), ::toupper);
        return hex;
    }

private:
    BCRYPT_ALG_HANDLE alg_ = nullptr;
    BCRYPT_HASH_HANDLE hash_ = nullptr;
    DWORD size_ = 0;
};

}  // namespace

bool FileInfoCache::ComputeHashes(const std::wstring& path, FileHashes& out, uint64_t maxBytes) {
    win::Handle file(CreateFileW(path.c_str(), GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                                 nullptr, OPEN_EXISTING, FILE_FLAG_SEQUENTIAL_SCAN, nullptr));
    if (!file) return false;
    LARGE_INTEGER size{};
    if (!GetFileSizeEx(file.Get(), &size) || static_cast<uint64_t>(size.QuadPart) > maxBytes) return false;
    HashContext md5(BCRYPT_MD5_ALGORITHM), sha1(BCRYPT_SHA1_ALGORITHM), sha256(BCRYPT_SHA256_ALGORITHM);
    if (!md5.Ok() || !sha1.Ok() || !sha256.Ok()) return false;
    std::vector<uint8_t> buffer(1u << 20);
    for (;;) {
        DWORD read = 0;
        if (!ReadFile(file.Get(), buffer.data(), static_cast<DWORD>(buffer.size()), &read, nullptr)) return false;
        if (read == 0) break;
        md5.Update(buffer.data(), read);
        sha1.Update(buffer.data(), read);
        sha256.Update(buffer.data(), read);
    }
    out.md5 = md5.FinishHex();
    out.sha1 = sha1.FinishHex();
    out.sha256 = sha256.FinishHex();
    return true;
}

std::shared_ptr<const FileHashes> FileInfoCache::Hashes(const std::wstring& path) {
    if (path.empty()) return nullptr;
    std::wstring key = Key(path);
    {
        std::lock_guard<std::mutex> lock(mu_);
        Entry& e = Slot(key);
        if (e.hashes) return e.hashes;
    }
    auto hashes = std::make_shared<FileHashes>();
    if (!ComputeHashes(path, *hashes)) return nullptr;
    std::lock_guard<std::mutex> lock(mu_);
    Slot(key).hashes = hashes;
    return hashes;
}

}  // namespace bastion::agent
