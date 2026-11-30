// Bastion Endpoint Security - telemetry events as received from the sensor
// (kernel driver or the ETW fallback), before enrichment.
#pragma once

#include <cstdint>
#include <string>
#include <vector>

namespace bastion::agent {

struct RawEvent {
    enum class Type {
        ProcessCreate,
        ProcessExit,
        Tamper,
        FileScan,
        // telemetry
        ImageLoad,       // pid (0: kernel driver), filePath, imageBase/imageSize, signatureLevel
        RemoteThread,    // sourcePid -> targetPid, startAddress
        ProcessAccess,   // sourcePid -> targetPid, access
        FileActivity,    // pid, kind (BST_FILE_ACTIVITY_KIND), filePath, sourcePath
        Registry,        // pid, kind (BST_REGISTRY_KIND), regKey, regValue, regType, regData
        Network,         // pid, protocol, local/remote address and port, initiated
        Dns,             // pid, queryName, queryStatus, queryResults
    };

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

    // telemetry
    uint32_t kind = 0;
    std::wstring sourcePath;      // rename: old name (NT path)
    uint64_t imageBase = 0;
    uint64_t imageSize = 0;
    uint32_t signatureLevel = 0;
    uint64_t startAddress = 0;
    std::wstring regKey;          // \REGISTRY\... path
    std::wstring regValue;
    uint32_t regType = 0;
    uint32_t regDataSize = 0;
    std::vector<uint8_t> regData;
    std::wstring protocol;        // "tcp"
    bool initiated = false;
    bool ipv6 = false;
    std::wstring localIp, remoteIp;
    uint16_t localPort = 0, remotePort = 0;
    std::wstring queryName, queryResults;
    uint32_t queryStatus = 0;
};

}  // namespace bastion::agent
