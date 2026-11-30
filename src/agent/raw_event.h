// Bastion Endpoint Security - telemetry events as received from the sensor
// (kernel driver or the ETW fallback), before enrichment.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace bastion::agent {

struct RawEvent {
    enum class Type { ProcessCreate, ProcessExit, Tamper, FileScan };

    Type type = Type::ProcessCreate;
    uint64_t sequence = 0;
    int64_t timestamp = 0;        // FILETIME (UTC)
    bool fromDriver = true;

    // process create / exit
    uint32_t pid = 0;
    uint32_t ppid = 0;
    uint32_t creatorPid = 0;
    uint32_t sessionId = 0;
    uint32_t integrityRid = 0xFFFFFFFF;
    uint32_t flags = 0;           // BST_PROC_FLAG_*
    int64_t createTime = 0;       // FILETIME
    uint64_t logonId = 0;
    std::wstring image;           // NT or DOS path
    std::wstring commandLine;
    std::wstring parentImage;     // NT or DOS path
    std::vector<uint8_t> sid;     // binary SID

    // tamper
    uint32_t tamperKind = 0;      // BST_TAMPER_KIND
    uint32_t sourcePid = 0;
    uint32_t targetPid = 0;
    uint32_t access = 0;
    std::wstring target;

    // file scan request (asynchronous: modified or large file)
    uint64_t scanId = 0;
    uint64_t fileSize = 0;
    uint32_t scanReason = 0;      // BST_SCAN_REASON
    uint32_t scanFlags = 0;       // BST_SCAN_FLAG_*
    std::wstring filePath;        // NT path
};

}  // namespace bastion::agent
