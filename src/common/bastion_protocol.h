/*
 * Bastion Endpoint Security
 * Kernel <-> user-mode protocol shared by BastionDrv.sys and BastionAgent.exe.
 *
 * Transport: Filter Manager communication port (FltCreateCommunicationPort /
 * FilterConnectCommunicationPort).
 *   - driver -> agent : event messages (FltSendMessage, no reply)
 *   - agent  -> driver: commands (FilterSendMessage, synchronous reply)
 *
 * All structures are fixed-layout, 8-byte packed and contain only plain
 * integer types so that the same header compiles in kernel and user mode.
 * Variable-length strings follow the fixed part and are addressed by
 * (offset from the start of the structure, length in bytes). Strings are
 * UTF-16LE and are NOT null terminated.
 */
#pragma once

#define BST_PORT_NAME               L"\\BastionPort"
#define BST_SCAN_PORT_NAME          L"\\BastionScanPort" /* synchronous file scan requests */
#define BST_DRIVER_SERVICE_NAME     L"BastionDrv"
#define BST_DRIVER_ALTITUDE         L"328919"
#define BST_PROTOCOL_VERSION        6u
#define BST_DRIVER_VERSION          0x00010000u /* 1.0 */

/* Largest message the driver will ever send (fixed part + strings). */
#define BST_MAX_MESSAGE_SIZE        (64u * 1024u)

/* String caps applied by the driver (in characters). */
#define BST_MAX_IMAGE_CHARS         1024u
#define BST_MAX_CMDLINE_CHARS       8192u
#define BST_MAX_SID_BYTES           68u

/* Protection flags (BST_CMD_SET_PROTECTION, registry value TamperProtection). */
#define BST_PROTECT_PROCESS         0x00000001u /* strip dangerous handle rights   */
#define BST_PROTECT_FILES           0x00000002u /* block writes to product files   */
#define BST_PROTECT_REGISTRY        0x00000004u /* block writes to product keys    */
#define BST_PROTECT_ALL             (BST_PROTECT_PROCESS | BST_PROTECT_FILES | BST_PROTECT_REGISTRY)

/* ------------------------------------------------------------------ */
/* Events: driver -> agent                                             */
/* ------------------------------------------------------------------ */

typedef enum _BST_EVENT_TYPE {
    BstEventProcessCreate = 1,
    BstEventProcessExit   = 2,
    BstEventTamper        = 3,
    BstEventFileScan      = 4,  /* BST_FILE_SCAN_EVENT: async (event queue) or sync (scan port, with reply) */
    BstEventImageLoad     = 5,  /* BST_IMAGE_LOAD_EVENT: DLL or kernel driver mapped */
    BstEventRemoteThread  = 6,  /* BST_REMOTE_THREAD_EVENT: thread created in another process */
    BstEventProcessAccess = 7,  /* BST_PROCESS_ACCESS_EVENT: handle to a watched process */
    BstEventFileActivity  = 8,  /* BST_FILE_ACTIVITY_EVENT: create / overwrite / rename / delete */
    BstEventRegistry      = 9,  /* BST_REGISTRY_EVENT: change of a watched registry location */
} BST_EVENT_TYPE;

typedef enum _BST_TAMPER_KIND {
    BstTamperProcessOpen  = 1,  /* someone requested terminate/inject rights on a protected process */
    BstTamperThreadOpen   = 2,  /* same, for a thread of a protected process */
    BstTamperFile         = 3,  /* write/delete/rename of a protected file was blocked */
    BstTamperRegistry     = 4,  /* write/delete of a protected registry key was blocked */
    BstTamperUnload       = 5,  /* attempt to unload/detach the filter was refused */
} BST_TAMPER_KIND;

#pragma pack(push, 8)

typedef struct _BST_EVENT_HEADER {
    unsigned int        Size;       /* total size of the event incl. this header */
    unsigned int        Type;       /* BST_EVENT_TYPE */
    unsigned long long  Sequence;   /* monotonically increasing per driver load */
    long long           Timestamp;  /* UTC FILETIME when the event was generated */
} BST_EVENT_HEADER;

typedef struct _BST_PROCESS_CREATE_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        ProcessId;
    unsigned int        ParentProcessId;   /* may be spoofed via PROC_THREAD_ATTRIBUTE_PARENT_PROCESS */
    unsigned int        CreatorProcessId;  /* real creator (cannot be spoofed) */
    unsigned int        CreatorThreadId;
    unsigned int        SessionId;
    unsigned int        IntegrityRid;      /* SECURITY_MANDATORY_*_RID, 0xFFFFFFFF if unknown */
    unsigned int        Flags;             /* BST_PROC_FLAG_* */
    unsigned int        Reserved;
    long long           CreateTime;        /* FILETIME, used with ProcessId as a unique key */
    unsigned long long  LogonId;           /* token AuthenticationId (LUID) */
    unsigned int        ImageOffset;       /* NT path, e.g. \Device\HarddiskVolume3\Windows\System32\cmd.exe */
    unsigned int        ImageLength;
    unsigned int        CommandLineOffset;
    unsigned int        CommandLineLength;
    unsigned int        ParentImageOffset; /* NT path of ParentProcessId image */
    unsigned int        ParentImageLength;
    unsigned int        UserSidOffset;     /* binary SID */
    unsigned int        UserSidLength;
} BST_PROCESS_CREATE_EVENT;

#define BST_PROC_FLAG_CMDLINE_TRUNCATED  0x00000001u
#define BST_PROC_FLAG_IMAGE_TRUNCATED    0x00000002u
#define BST_PROC_FLAG_ELEVATED           0x00000004u
#define BST_PROC_FLAG_PROTECTED_AGENT    0x00000008u /* new process is a trusted agent instance */
#define BST_PROC_FLAG_VERDICT_REQUESTED  0x00000010u /* driver waits for a BST_VERDICT_REPLY */
#define BST_PROC_FLAG_VERDICT_TIMEOUT    0x00000020u /* a verdict was requested but not applied */

typedef struct _BST_PROCESS_EXIT_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        ProcessId;
    unsigned int        Reserved;
    long long           CreateTime;
} BST_PROCESS_EXIT_EVENT;

typedef struct _BST_TAMPER_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        Kind;            /* BST_TAMPER_KIND */
    unsigned int        SourceProcessId; /* process that attempted the operation */
    unsigned int        TargetProcessId; /* for process/thread kinds */
    unsigned int        DesiredAccess;   /* original requested access */
    unsigned int        TargetOffset;    /* file or registry path (may be empty) */
    unsigned int        TargetLength;
} BST_TAMPER_EVENT;

/* File scanning. Synchronous requests (Flags & BST_SCAN_FLAG_SYNC) arrive on
 * BST_SCAN_PORT_NAME and expect a BST_VERDICT_REPLY; the agent may read the
 * file through a section obtained with BstCmdCreateScanSection(ScanId).
 * Asynchronous requests (modified files, files too large to scan inline)
 * arrive on the event port without a reply. */
typedef enum _BST_SCAN_REASON {
    BstScanReasonOpen    = 1,   /* opened for read */
    BstScanReasonExecute = 2,   /* opened for execute (process image, DLL) */
    BstScanReasonWrite   = 3,   /* closed after modification */
    BstScanReasonLarge   = 4,   /* opened, but too large to scan inline */
} BST_SCAN_REASON;

#define BST_SCAN_FLAG_SYNC   0x00000001u

typedef struct _BST_FILE_SCAN_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned long long  ScanId;      /* sync requests: key for the section commands */
    unsigned long long  FileSize;
    unsigned int        Reason;      /* BST_SCAN_REASON */
    unsigned int        ProcessId;   /* process that opened / wrote the file */
    unsigned int        Flags;       /* BST_SCAN_FLAG_* */
    unsigned int        Reserved;
    unsigned int        PathOffset;  /* NT path */
    unsigned int        PathLength;
} BST_FILE_SCAN_EVENT;

/* ---- telemetry (enabled per kind with BstCmdSetTelemetry) ---- */

#define BST_IMAGE_FLAG_KERNEL        0x00000001u /* kernel driver (ProcessId is 0) */

typedef struct _BST_IMAGE_LOAD_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        ProcessId;
    unsigned int        Flags;           /* BST_IMAGE_FLAG_* */
    unsigned long long  ImageBase;
    unsigned long long  ImageSize;
    unsigned int        SignatureLevel;  /* SE_SIGNING_LEVEL_* (Windows 8.1+), 0 unknown */
    unsigned int        SignatureType;   /* SE_IMAGE_SIGNATURE_TYPE */
    unsigned int        PathOffset;      /* NT path */
    unsigned int        PathLength;
} BST_IMAGE_LOAD_EVENT;

typedef struct _BST_REMOTE_THREAD_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        SourceProcessId;
    unsigned int        TargetProcessId;
    unsigned int        ThreadId;
    unsigned int        Reserved;
    unsigned long long  StartAddress;    /* Win32 start address, 0 if unknown */
} BST_REMOTE_THREAD_EVENT;

#define BST_ACCESS_FLAG_DUPLICATE    0x00000001u

typedef struct _BST_PROCESS_ACCESS_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        SourceProcessId;
    unsigned int        TargetProcessId;
    unsigned int        DesiredAccess;
    unsigned int        Flags;           /* BST_ACCESS_FLAG_* */
} BST_PROCESS_ACCESS_EVENT;

typedef enum _BST_FILE_ACTIVITY_KIND {
    BstFileActivityCreate    = 1,
    BstFileActivityOverwrite = 2,
    BstFileActivityRename    = 3,
    BstFileActivityDelete    = 4,
} BST_FILE_ACTIVITY_KIND;

typedef struct _BST_FILE_ACTIVITY_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        Kind;            /* BST_FILE_ACTIVITY_KIND */
    unsigned int        ProcessId;
    unsigned int        PathOffset;      /* NT path (rename: new name) */
    unsigned int        PathLength;
    unsigned int        SourceOffset;    /* rename: old name */
    unsigned int        SourceLength;
} BST_FILE_ACTIVITY_EVENT;

typedef enum _BST_REGISTRY_KIND {
    BstRegistryCreateKey   = 1,
    BstRegistrySetValue    = 2,
    BstRegistryDeleteKey   = 3,
    BstRegistryDeleteValue = 4,
    BstRegistryRenameKey   = 5,
} BST_REGISTRY_KIND;

#define BST_MAX_REGISTRY_DATA        512u

typedef struct _BST_REGISTRY_EVENT {
    BST_EVENT_HEADER    Header;
    unsigned int        Kind;            /* BST_REGISTRY_KIND */
    unsigned int        ProcessId;
    unsigned int        ValueType;       /* REG_* (set value) */
    unsigned int        DataSize;        /* full size of the value data */
    unsigned int        KeyOffset;       /* \REGISTRY\... key path */
    unsigned int        KeyLength;
    unsigned int        ValueOffset;     /* value name (set/delete value), new name (rename) */
    unsigned int        ValueLength;
    unsigned int        DataOffset;      /* first BST_MAX_REGISTRY_DATA bytes of the data */
    unsigned int        DataLength;
} BST_REGISTRY_EVENT;

/* ------------------------------------------------------------------ */
/* Commands: agent -> driver                                           */
/* ------------------------------------------------------------------ */

typedef enum _BST_COMMAND_CODE {
    BstCmdHello          = 1, /* in: BST_CMD_HELLO,          out: BST_HELLO_REPLY */
    BstCmdSetProtection  = 2, /* in: BST_CMD_SET_PROTECTION, out: none */
    BstCmdKillProcess    = 3, /* in: BST_CMD_KILL_PROCESS,   out: none */
    BstCmdProtectProcess = 4, /* in: BST_CMD_PROTECT_PROCESS,out: none */
    BstCmdGetStats       = 5, /* in: BST_COMMAND_HEADER,     out: BST_DRIVER_STATS */
    BstCmdSetVerdictMode = 6, /* in: BST_CMD_SET_VERDICT_MODE, out: none */
    BstCmdSetScanMode    = 7, /* in: BST_CMD_SET_SCAN_MODE,  out: none */
    BstCmdSetScanGeneration = 8, /* in: BST_CMD_SET_SCAN_GENERATION, out: none */
    BstCmdCreateScanSection = 9, /* in: BST_CMD_SCAN_SECTION, out: BST_SCAN_SECTION_REPLY */
    BstCmdCloseScanSection  = 10,/* in: BST_CMD_SCAN_SECTION, out: none */
    BstCmdSetTelemetry   = 11, /* in: BST_CMD_SET_TELEMETRY,   out: none */
} BST_COMMAND_CODE;

typedef struct _BST_COMMAND_HEADER {
    unsigned int        Command;   /* BST_COMMAND_CODE */
    unsigned int        Size;      /* size of the full command structure */
} BST_COMMAND_HEADER;

typedef struct _BST_CMD_HELLO {
    BST_COMMAND_HEADER  Header;
    unsigned int        ProtocolVersion;
    unsigned int        Reserved;
} BST_CMD_HELLO;

typedef struct _BST_HELLO_REPLY {
    unsigned int        DriverVersion;
    unsigned int        ProtocolVersion;
    unsigned int        ProtectionFlags;
    unsigned int        Capabilities;   /* BST_CAP_* */
} BST_HELLO_REPLY;

#define BST_CAP_PROCESS_NOTIFY   0x00000001u
#define BST_CAP_OB_CALLBACKS     0x00000002u
#define BST_CAP_REGISTRY_FILTER  0x00000004u
#define BST_CAP_FILE_FILTER      0x00000008u
#define BST_CAP_FILE_SCAN        0x00000010u
#define BST_CAP_IMAGE_NOTIFY     0x00000020u
#define BST_CAP_THREAD_NOTIFY    0x00000040u

typedef struct _BST_CMD_SET_PROTECTION {
    BST_COMMAND_HEADER  Header;
    unsigned int        Flags;      /* BST_PROTECT_* */
    unsigned int        Persist;    /* non-zero: also store in the driver Parameters key */
} BST_CMD_SET_PROTECTION;

typedef struct _BST_CMD_KILL_PROCESS {
    BST_COMMAND_HEADER  Header;
    unsigned int        ProcessId;
    unsigned int        ExitCode;
} BST_CMD_KILL_PROCESS;

typedef struct _BST_CMD_PROTECT_PROCESS {
    BST_COMMAND_HEADER  Header;
    unsigned int        ProcessId;
    unsigned int        Protect;    /* non-zero add, zero remove */
} BST_CMD_PROTECT_PROCESS;

/* Synchronous process-creation verdicts (Protect mode). When enabled the
 * driver sends process-create events with a reply buffer and blocks the new
 * process (STATUS_ACCESS_DENIED) if the agent answers BST_VERDICT_BLOCK.
 * After 3 consecutive timeouts verdicts are suspended for 30 seconds. */
typedef struct _BST_CMD_SET_VERDICT_MODE {
    BST_COMMAND_HEADER  Header;
    unsigned int        Enabled;
    unsigned int        TimeoutMs;  /* 50..5000, default 1000 */
} BST_CMD_SET_VERDICT_MODE;

/* On-access / on-write file scanning. Verdicts are cached per file (stream
 * context) until the file is modified or the generation changes. */
#define BST_SCAN_ON_ACCESS   0x00000001u /* scan files opened for read/execute (synchronous) */
#define BST_SCAN_ON_WRITE    0x00000002u /* report files closed after modification (asynchronous) */
#define BST_SCAN_SCOPE_ALL   0x00000004u /* all file types; otherwise only risky extensions */

typedef struct _BST_CMD_SET_SCAN_MODE {
    BST_COMMAND_HEADER  Header;
    unsigned int        Flags;          /* BST_SCAN_* */
    unsigned int        TimeoutMs;      /* 100..10000, default 2000 */
    unsigned int        MaxSyncSizeMB;  /* larger files are reported asynchronously */
    unsigned int        Reserved;
} BST_CMD_SET_SCAN_MODE;

typedef struct _BST_CMD_SET_SCAN_GENERATION {
    BST_COMMAND_HEADER  Header;
    unsigned int        Generation;     /* cached verdicts of other generations are ignored */
    unsigned int        Reserved;
} BST_CMD_SET_SCAN_GENERATION;

typedef struct _BST_CMD_SCAN_SECTION {
    BST_COMMAND_HEADER  Header;
    unsigned long long  ScanId;
} BST_CMD_SCAN_SECTION;

/* The section handle is valid in the agent process. The agent maps it,
 * unmaps it, closes the handle, then sends BstCmdCloseScanSection. */
typedef struct _BST_SCAN_SECTION_REPLY {
    unsigned long long  SectionHandle;
    unsigned long long  FileSize;
} BST_SCAN_SECTION_REPLY;

/* Telemetry beyond process creation. Each kind can be switched off; the
 * registry kind only reports changes to persistence and defense-evasion
 * locations, process access only handles to the watched processes (LSASS). */
#define BST_TEL_FILE             0x00000001u
#define BST_TEL_REGISTRY         0x00000002u
#define BST_TEL_IMAGE            0x00000004u
#define BST_TEL_DRIVER           0x00000008u
#define BST_TEL_THREAD           0x00000010u
#define BST_TEL_ACCESS           0x00000020u
#define BST_MAX_WATCHED_PIDS     4u

typedef struct _BST_CMD_SET_TELEMETRY {
    BST_COMMAND_HEADER  Header;
    unsigned int        Flags;                            /* BST_TEL_* */
    unsigned int        WatchedPids[BST_MAX_WATCHED_PIDS]; /* process_access targets, 0 = unused */
    unsigned int        Reserved;
} BST_CMD_SET_TELEMETRY;

#define BST_VERDICT_ALLOW 0u
#define BST_VERDICT_BLOCK 1u

typedef struct _BST_VERDICT_REPLY {
    unsigned int        Verdict;    /* BST_VERDICT_* */
    unsigned int        Reserved;
} BST_VERDICT_REPLY;

typedef struct _BST_DRIVER_STATS {
    unsigned long long  EventsQueued;
    unsigned long long  EventsSent;
    unsigned long long  EventsDropped;
    unsigned long long  TamperBlocked;
    unsigned long long  ProcessesBlocked;
    unsigned long long  VerdictTimeouts;
    unsigned int        QueueDepth;
    unsigned int        ProtectionFlags;
    unsigned int        Capabilities;
    unsigned int        ProtectedProcessCount;
    unsigned long long  FileScansRequested;  /* synchronous scans sent to the agent */
    unsigned long long  FileScanCacheHits;   /* opens answered from the verdict cache */
    unsigned long long  FileScanTimeouts;
    unsigned long long  FilesBlocked;
    unsigned long long  FileScansQueued;     /* asynchronous (on-write / large) */
    unsigned long long  TelemetryEvents;     /* image, thread, access, file and registry events queued */
    unsigned long long  TelemetryDropped;    /* telemetry dropped to keep room for process events */
} BST_DRIVER_STATS;

#pragma pack(pop)
