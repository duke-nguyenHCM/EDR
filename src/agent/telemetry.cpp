// Bastion Endpoint Security - telemetry events.
#include "telemetry.h"

#include <cstring>
#include <cwctype>

#include "../common/text.h"

namespace bastion::agent {

using sigma::Field;

void TelemetryEvent::Set(Field field, std::wstring value) {
    size_t i = static_cast<size_t>(field);
    computed_[i] = true;
    present_[i] = !value.empty();
    values_[i] = std::move(value);
}

const std::wstring* TelemetryEvent::Get(Field field) const {
    size_t i = static_cast<size_t>(field);
    if (!computed_[i]) {
        computed_[i] = true;
        if (!peFile_.empty()) {
            std::wstring& v = values_[i];
            switch (field) {
                case Field::Hashes:
                case Field::Md5:
                case Field::Sha1:
                case Field::Sha256:
                    if (auto h = files_.Hashes(peFile_)) {
                        if (field == Field::Hashes)
                            v = text::Widen("MD5=" + h->md5 + ",SHA1=" + h->sha1 + ",SHA256=" + h->sha256);
                        else if (field == Field::Md5)
                            v = text::Widen(h->md5);
                        else if (field == Field::Sha1)
                            v = text::Widen(h->sha1);
                        else
                            v = text::Widen(h->sha256);
                    }
                    break;
                case Field::OriginalFileName:
                case Field::Description:
                case Field::Product:
                case Field::Company:
                case Field::FileVersion:
                    if (auto info = files_.Version(peFile_)) {
                        if (field == Field::OriginalFileName) v = info->originalFileName;
                        else if (field == Field::Description) v = info->description;
                        else if (field == Field::Product) v = info->product;
                        else if (field == Field::Company) v = info->company;
                        else v = info->fileVersion;
                    }
                    break;
                default:
                    break;
            }
            present_[i] = !v.empty();
        }
    }
    return present_[i] ? &values_[i] : nullptr;
}

std::wstring TelemetryEvent::Value(Field field) const {
    const std::wstring* v = Get(field);
    return v ? *v : std::wstring();
}

json TelemetryEvent::ToJson() const {
    json out = json::object();
    for (size_t i = 0; i < kCount; ++i)
        if (computed_[i] && present_[i]) out[sigma::FieldName(static_cast<Field>(i))] = text::Narrow(values_[i]);
    return out;
}

std::wstring RegistryPathToSysmon(const std::wstring& kernelPath) {
    static const std::pair<const wchar_t*, const wchar_t*> kRoots[] = {
        {L"\\REGISTRY\\MACHINE", L"HKLM"},
        {L"\\REGISTRY\\USER", L"HKU"},
        {L"\\REGISTRY\\A", L"HKA"},  // application hives
    };
    std::wstring out = kernelPath;
    for (const auto& [prefix, root] : kRoots) {
        size_t n = wcslen(prefix);
        if (out.size() >= n && _wcsnicmp(out.c_str(), prefix, n) == 0 &&
            (out.size() == n || out[n] == L'\\')) {
            out = std::wstring(root) + out.substr(n);
            break;
        }
    }
    // HKLM\SYSTEM\ControlSet001\... -> HKLM\SYSTEM\CurrentControlSet\...
    std::wstring lower = text::Lower(out);
    size_t pos = lower.find(L"\\system\\controlset00");
    if (pos != std::wstring::npos) {
        size_t start = pos + wcslen(L"\\system\\");
        size_t end = start + wcslen(L"controlset00");
        while (end < out.size() && iswdigit(out[end])) ++end;
        out.replace(start, end - start, L"CurrentControlSet");
    }
    return out;
}

std::wstring Hex(uint64_t value, bool lower) {
    wchar_t buf[32];
    swprintf(buf, 32, lower ? L"0x%llx" : L"0x%llX", static_cast<unsigned long long>(value));
    return buf;
}

std::wstring RegistryDetails(uint32_t type, const std::vector<uint8_t>& data, uint32_t fullSize) {
    constexpr uint32_t kSz = 1, kExpandSz = 2, kBinary = 3, kDword = 4, kMultiSz = 7, kQword = 11;
    wchar_t buf[64];
    switch (type) {
        case kDword:
            if (data.size() >= 4) {
                uint32_t v;
                std::memcpy(&v, data.data(), 4);
                swprintf(buf, 64, L"DWORD (0x%08x)", v);
                return buf;
            }
            return L"DWORD";
        case kQword:
            if (data.size() >= 8) {
                uint64_t v;
                std::memcpy(&v, data.data(), 8);
                swprintf(buf, 64, L"QWORD (0x%08x-0x%08x)", static_cast<uint32_t>(v >> 32), static_cast<uint32_t>(v));
                return buf;
            }
            return L"QWORD";
        case kSz:
        case kExpandSz:
        case kMultiSz: {
            std::wstring s(reinterpret_cast<const wchar_t*>(data.data()), data.size() / sizeof(wchar_t));
            if (type == kMultiSz) {
                for (auto& c : s)
                    if (c == L'\0') c = L' ';
            }
            while (!s.empty() && (s.back() == L'\0' || s.back() == L' ')) s.pop_back();
            if (fullSize > data.size()) s += L"...";
            return s;
        }
        case kBinary:
            return L"Binary Data";
        default:
            return L"";
    }
}

}  // namespace bastion::agent
