// Bastion Endpoint Security - helpers for reading ETW event properties (TDH).
#pragma once

#include "../common/winutil.h"

#include <evntcons.h>
#include <tdh.h>

#include <cstdint>
#include <cstring>
#include <string>
#include <vector>

namespace bastion::agent {

inline bool GetProperty(PEVENT_RECORD record, const wchar_t* name, std::vector<BYTE>& out) {
    PROPERTY_DATA_DESCRIPTOR desc{};
    desc.PropertyName = reinterpret_cast<ULONGLONG>(name);
    desc.ArrayIndex = ULONG_MAX;
    ULONG size = 0;
    if (TdhGetPropertySize(record, 0, nullptr, 1, &desc, &size) != ERROR_SUCCESS || size == 0) return false;
    out.resize(size);
    return TdhGetProperty(record, 0, nullptr, 1, &desc, size, out.data()) == ERROR_SUCCESS;
}

inline uint32_t GetU32(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 4) return 0;
    uint32_t v;
    memcpy(&v, data.data(), 4);
    return v;
}

inline int64_t GetI64(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 8) return 0;
    int64_t v;
    memcpy(&v, data.data(), 8);
    return v;
}

inline std::wstring GetString(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 2) return {};
    std::wstring s(reinterpret_cast<const wchar_t*>(data.data()), data.size() / sizeof(wchar_t));
    while (!s.empty() && s.back() == L'\0') s.pop_back();
    return s;
}

inline uint16_t GetU16(PEVENT_RECORD record, const wchar_t* name) {
    std::vector<BYTE> data;
    if (!GetProperty(record, name, data) || data.size() < 2) return 0;
    uint16_t v;
    memcpy(&v, data.data(), 2);
    return v;
}

}  // namespace bastion::agent
