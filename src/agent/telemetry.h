// Bastion Endpoint Security - telemetry events (file, registry, network, DNS,
// image/driver load, remote thread, process access) as Sigma events with
// Sysmon field names, plus the formatting helpers that make kernel data look
// like Sysmon output (registry paths and values, access masks, addresses).
#pragma once

#include <nlohmann/json.hpp>

#include <array>
#include <cstdint>
#include <string>
#include <vector>

#include "../sigma/sigma.h"
#include "enrich.h"

namespace bastion::agent {

using json = nlohmann::json;

class TelemetryEvent : public sigma::IEvent {
public:
    TelemetryEvent(sigma::Category category, int64_t timeMs, FileInfoCache& files)
        : category_(category), time_(timeMs), files_(files) {}

    void Set(sigma::Field field, std::wstring value);
    // Image/driver load: hashes and version resources of this file are
    // computed on first access, only if a rule needs them.
    void SetPeFile(std::wstring path) { peFile_ = std::move(path); }

    const std::wstring* Get(sigma::Field field) const override;
    sigma::Category GetCategory() const override { return category_; }
    int64_t TimeMs() const override { return time_; }

    // Value of a field ("" if absent).
    std::wstring Value(sigma::Field field) const;
    // Fields set or computed so far, for storage and threat details.
    json ToJson() const;

private:
    static constexpr size_t kCount = sigma::kFieldCount;
    sigma::Category category_;
    int64_t time_;
    FileInfoCache& files_;
    std::wstring peFile_;
    mutable std::array<std::wstring, kCount> values_{};
    mutable std::array<bool, kCount> present_{};
    mutable std::array<bool, kCount> computed_{};
};

// \REGISTRY\MACHINE\... -> HKLM\..., \REGISTRY\USER\... -> HKU\..., and
// ControlSet00N -> CurrentControlSet, as Sysmon reports registry paths.
std::wstring RegistryPathToSysmon(const std::wstring& kernelPath);
// Sysmon "Details" of a registry value: "DWORD (0x00000001)", string data, ...
std::wstring RegistryDetails(uint32_t type, const std::vector<uint8_t>& data, uint32_t fullSize);
std::wstring Hex(uint64_t value, bool lower = true);

}  // namespace bastion::agent
