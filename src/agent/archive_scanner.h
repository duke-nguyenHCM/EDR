// Bastion Endpoint Security - archive scanning (libarchive).
//
// Looks inside ZIP (including Office Open XML documents), 7z, RAR, TAR, GZIP,
// BZIP2, XZ, CAB and ISO files and scans every member with the YARA rules,
// recursing into nested archives. Protected against decompression bombs by
// limits on depth, member count, member size, total extracted bytes and
// compression ratio. Encrypted members cannot be read and are reported as
// skipped. A detection anywhere inside makes the whole archive malicious.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

#include "yara_engine.h"

namespace bastion::agent {

struct ArchiveLimits {
    int maxDepth = 3;
    uint32_t maxEntries = 10000;
    uint64_t maxEntryBytes = 64ull << 20;
    uint64_t maxTotalBytes = 512ull << 20;
    uint32_t maxRatio = 250;           // extracted / compressed, beyond which extraction stops
};

struct ArchiveScanResult {
    bool archive = false;              // recognised and opened as an archive
    uint32_t entries = 0;              // members scanned
    uint32_t skipped = 0;              // encrypted, too large, unreadable
    uint64_t bytes = 0;                // extracted bytes scanned
    bool bombSuspected = false;        // a limit on ratio or total size was hit
    std::string error;
    std::string detectedEntry;         // member path ("outer.zip>inner/evil.exe") of the first detection
    std::vector<YaraMatch> matches;
};

class ArchiveScanner {
public:
    explicit ArchiveScanner(const YaraEngine& yara) : yara_(yara) {}

    // Cheap check of the first bytes: is this a container worth opening?
    static bool LooksLikeArchive(const uint8_t* data, size_t size);
    static bool LooksLikeArchiveFile(const std::wstring& path);

    ArchiveScanResult ScanFile(const std::wstring& path, int timeoutSec, const ArchiveLimits& limits = {}) const;

private:
    bool ScanBuffer(const uint8_t* data, size_t size, const std::string& prefix, int depth,
                    const ArchiveLimits& limits, ArchiveScanResult& result, int timeoutSec) const;

    const YaraEngine& yara_;
};

}  // namespace bastion::agent
