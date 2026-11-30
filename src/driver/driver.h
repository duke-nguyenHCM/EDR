/*
 * Bastion Endpoint Security - kernel minifilter (BastionDrv.sys)
 *
 * Responsibilities
 *   1. Process telemetry: PsSetCreateProcessNotifyRoutineEx -> queued events
 *      delivered to the agent service through a filter communication port.
 *   2. Self protection (anti-tamper):
 *        - ObRegisterCallbacks strips terminate/inject rights from handles to
 *          protected processes (the agent service).
 *        - File system minifilter blocks modification of product files.
 *        - CmRegisterCallbackEx blocks modification of product registry keys.
 *        - The filter refuses unload/detach while protection is enabled.
 *   3. Response: kernel-mode process termination on request of the agent.
 *   4. On-access / on-write file scanning (scan.c): opens of unknown files
 *      wait for an agent verdict, modified files are reported after close.
 *   5. Telemetry (telemetry.c): image and driver loads, remote threads,
 *      access to watched processes, file activity and registry changes.
 */
#pragma once

#include <fltKernel.h>
#include <ntstrsafe.h>
#include "bastion_protocol.h"

#define BST_POOL_TAG            'tsaB'
#define BST_MAX_QUEUE_DEPTH     8192
#define BST_MAX_PROTECTED_PIDS  16
#define BST_MAX_TRUST_CANDIDATES 8
#define BST_MAX_PROTECTED_PATHS 16
#define BST_MAX_INFLIGHT_SCANS  128
#define BST_NEW_PROCESS_SLOTS   64
#define BST_MAX_SCAN_PATH_BYTES (8u * 1024u)

#ifndef STATUS_VIRUS_INFECTED
#define STATUS_VIRUS_INFECTED   ((NTSTATUS)0xC0000906L)
#endif

#define BST_LOG(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[BastionDrv] " fmt "\n", __VA_ARGS__)
#define BST_ERR(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[BastionDrv] " fmt "\n", __VA_ARGS__)

/* Access rights (defined locally so we do not depend on which WDK header exports them). */
#define BST_PROCESS_TERMINATE           0x0001
#define BST_PROCESS_VM_READ             0x0010
#define BST_PROCESS_DUP_HANDLE          0x0040
#define BST_PROCESS_CREATE_THREAD       0x0002
#define BST_PROCESS_VM_OPERATION        0x0008
#define BST_PROCESS_VM_WRITE            0x0020
#define BST_PROCESS_SET_INFORMATION     0x0200
#define BST_PROCESS_SUSPEND_RESUME      0x0800
#define BST_PROCESS_QUERY_LIMITED       0x1000

#define BST_THREAD_TERMINATE            0x0001
#define BST_THREAD_QUERY_INFORMATION    0x0040
#define BST_THREAD_SUSPEND_RESUME       0x0002
#define BST_THREAD_SET_CONTEXT          0x0010
#define BST_THREAD_SET_INFORMATION      0x0020
#define BST_THREAD_SET_THREAD_TOKEN     0x0080
#define BST_THREAD_IMPERSONATE          0x0100
#define BST_THREAD_DIRECT_IMPERSONATION 0x0200

#define BST_PROCESS_DENY_MASK (BST_PROCESS_TERMINATE | BST_PROCESS_CREATE_THREAD | \
                               BST_PROCESS_VM_OPERATION | BST_PROCESS_VM_WRITE | \
                               BST_PROCESS_SET_INFORMATION | BST_PROCESS_SUSPEND_RESUME)

#define BST_THREAD_DENY_MASK  (BST_THREAD_TERMINATE | BST_THREAD_SUSPEND_RESUME | \
                               BST_THREAD_SET_CONTEXT | BST_THREAD_SET_INFORMATION | \
                               BST_THREAD_SET_THREAD_TOKEN | BST_THREAD_IMPERSONATE | \
                               BST_THREAD_DIRECT_IMPERSONATION)

/* A protected path. When the drive letter could be resolved, Full holds the
 * NT path (\Device\HarddiskVolumeN\...). Relative always holds the
 * volume-relative part (\Program Files\Bastion) and is used as a fallback
 * when resolution failed (matched on every volume -> fail safe). */
typedef struct _BST_PATH_ENTRY {
    UNICODE_STRING Dos;       /* as configured, e.g. C:\Program Files\Bastion */
    UNICODE_STRING Full;      /* resolved NT path, Buffer == NULL if unresolved */
    UNICODE_STRING Relative;  /* volume relative part */
} BST_PATH_ENTRY, *PBST_PATH_ENTRY;

typedef struct _BST_TRUST_CANDIDATE {
    HANDLE   ProcessId;
    LONGLONG CreateTime;
} BST_TRUST_CANDIDATE;

typedef struct _BST_QUEUE_ENTRY {
    LIST_ENTRY Link;
    ULONG      Size;
    ULONG      Reserved;
    UCHAR      Data[1];       /* BST_EVENT_HEADER + payload, 8-byte aligned */
} BST_QUEUE_ENTRY, *PBST_QUEUE_ENTRY;

/* Per-file verdict cache (stream context). A verdict is trusted while
 * Generation matches g_Bst.ScanGeneration and Modified is 0. */
typedef enum _BST_FILE_STATE {
    BstFileUnknown  = 0,
    BstFileClean    = 1,
    BstFileInfected = 2,
} BST_FILE_STATE;

typedef struct _BST_STREAM_CONTEXT {
    KEVENT          ScanDone;    /* notification event, signaled while no scan is running */
    volatile LONG   Busy;        /* 1 while a scan of this file is in progress */
    volatile LONG   State;       /* BST_FILE_STATE */
    volatile LONG   Generation;
    volatile LONG   Modified;
} BST_STREAM_CONTEXT, *PBST_STREAM_CONTEXT;

/* Section handed to the agent for one scan (FltCreateSectionForDataScan). */
typedef struct _BST_SECTION_CONTEXT {
    HANDLE          SectionHandle;   /* valid in the agent process */
    PVOID           SectionObject;
} BST_SECTION_CONTEXT, *PBST_SECTION_CONTEXT;

/* A synchronous scan waiting for the agent. Orphaned: the requester gave up
 * (timeout) while the agent still had the section; the agent's close command
 * releases it. */
typedef struct _BST_SCAN_ENTRY {
    ULONG64              ScanId;
    PFLT_INSTANCE        Instance;
    PFILE_OBJECT         FileObject;     /* referenced */
    PBST_SECTION_CONTEXT Section;
    LONGLONG             FileSize;
    BOOLEAN              InUse;
    BOOLEAN              Orphaned;
} BST_SCAN_ENTRY, *PBST_SCAN_ENTRY;

typedef struct _BST_GLOBALS {
    PDRIVER_OBJECT  DriverObject;
    PFLT_FILTER     Filter;
    PFLT_PORT       ServerPort;
    PFLT_PORT       ClientPort;
    HANDLE          ClientProcessId;
    PFLT_PORT       ScanServerPort;
    PFLT_PORT       ScanClientPort;

    volatile LONG   ProtectionFlags;
    ULONG           Capabilities;
    BOOLEAN         DevMode;          /* accept any admin client (development only) */
    LONGLONG        LoadTime;         /* FILETIME when DriverEntry ran */

    /* event queue */
    KSPIN_LOCK      QueueLock;
    LIST_ENTRY      QueueHead;
    ULONG           QueueDepth;
    KEVENT          QueueEvent;       /* synchronization event: work available */
    KEVENT          StopEvent;        /* notification event: driver unloading */
    PETHREAD        WorkerThread;
    volatile LONG64 Sequence;
    volatile LONG64 EventsQueued;
    volatile LONG64 EventsSent;
    volatile LONG64 EventsDropped;
    volatile LONG64 TamperBlocked;
    volatile LONG64 ProcessesBlocked;
    volatile LONG64 VerdictTimeoutsTotal;

    /* synchronous verdicts */
    volatile LONG   VerdictEnabled;
    volatile LONG   VerdictTimeoutMs;
    volatile LONG   VerdictConsecutiveTimeouts;
    volatile LONG64 VerdictSuspendedUntil;   /* interrupt time */

    /* file scanning (scan.c) */
    volatile LONG   ScanFlags;               /* BST_SCAN_* */
    volatile LONG   ScanTimeoutMs;
    volatile LONG   ScanMaxSyncMB;
    volatile LONG   ScanGeneration;
    volatile LONG   ScanConsecutiveTimeouts;
    volatile LONG64 ScanSuspendedUntil;      /* interrupt time */
    volatile LONG64 ScanIdNext;
    volatile LONG64 FileScansRequested;
    volatile LONG64 FileScanCacheHits;
    volatile LONG64 FileScanTimeouts;
    volatile LONG64 FilesBlocked;
    volatile LONG64 FileScansQueued;
    EX_PUSH_LOCK    ScanLock;
    BOOLEAN         ScanLockInitialized;
    BST_SCAN_ENTRY  Scans[BST_MAX_INFLIGHT_SCANS];

    /* telemetry (telemetry.c) */
    volatile LONG   TelemetryFlags;          /* BST_TEL_* */
    volatile LONG   WatchedPids[BST_MAX_WATCHED_PIDS];
    volatile LONG64 TelemetryEvents;
    volatile LONG64 TelemetryDropped;
    BOOLEAN         ImageNotifyRegistered;
    BOOLEAN         ThreadNotifyRegistered;
    KSPIN_LOCK      NewProcessLock;
    ULONG           NewProcessNext;
    struct {
        HANDLE ProcessId;
        HANDLE CreatorPid;
    } NewProcesses[BST_NEW_PROCESS_SLOTS];
    KSPIN_LOCK      AccessRateLock;
    ULONG           RecentAccessNext;
    struct {
        HANDLE      Source;
        HANDLE      Target;
        ACCESS_MASK Access;
        ULONGLONG   Time;
    } RecentAccess[32];

    /* protected processes (lock-free reads, interlocked writes) */
    volatile LONG   ProtectedPids[BST_MAX_PROTECTED_PIDS];

    /* agent processes started by services.exe (eligible to connect) */
    KSPIN_LOCK          TrustLock;
    BST_TRUST_CANDIDATE TrustCandidates[BST_MAX_TRUST_CANDIDATES];

    /* configuration (protected paths, agent image) */
    ERESOURCE       ConfigLock;
    BOOLEAN         ConfigLockInitialized;
    BST_PATH_ENTRY  ProtectedPaths[BST_MAX_PROTECTED_PATHS];
    ULONG           ProtectedPathCount;
    BST_PATH_ENTRY  AgentImage;
    UNICODE_STRING  RegistryPath;

    /* tamper report rate limiting */
    KSPIN_LOCK      RateLock;
    struct {
        ULONG     ProcessId;
        ULONG     Kind;
        ULONGLONG Time;
    } RecentTamper[16];
    ULONG           RecentTamperNext;

    /* registrations */
    PVOID           ObRegistrationHandle;
    LARGE_INTEGER   CmCookie;
    BOOLEAN         ProcessNotifyRegistered;
    BOOLEAN         CmRegistered;
} BST_GLOBALS;

extern BST_GLOBALS g_Bst;

/* driver.c */
NTSTATUS BstLoadConfiguration(VOID);
VOID     BstResolveConfiguredPaths(VOID);
NTSTATUS BstPersistProtectionFlags(_In_ ULONG Flags);

/* util.c */
PVOID    BstAlloc(_In_ SIZE_T Size);
VOID     BstFree(_In_opt_ PVOID Ptr);
NTSTATUS BstDuplicateString(_Out_ PUNICODE_STRING Dest, _In_ PCUNICODE_STRING Source);
VOID     BstFreeString(_Inout_ PUNICODE_STRING Str);
NTSTATUS BstGetProcessImageName(_In_ PEPROCESS Process, _Outptr_ PUNICODE_STRING *Name);
NTSTATUS BstGetProcessImageNameById(_In_ HANDLE ProcessId, _Outptr_ PUNICODE_STRING *Name);
BOOLEAN  BstIsPathPrefix(_In_ PCUNICODE_STRING Prefix, _In_ PCUNICODE_STRING Path);
BOOLEAN  BstEndsWithInsensitive(_In_ PCUNICODE_STRING Str, _In_ PCWSTR Suffix);
BOOLEAN  BstContainsInsensitive(_In_ PCUNICODE_STRING Str, _In_ PCWSTR NeedleLower);
NTSTATUS BstResolveDosPath(_In_ PCUNICODE_STRING DosPath, _Inout_ PBST_PATH_ENTRY Entry);
VOID     BstFreePathEntry(_Inout_ PBST_PATH_ENTRY Entry);
BOOLEAN  BstPathEntryMatches(_In_ const BST_PATH_ENTRY *Entry, _In_ PCUNICODE_STRING FullName, _In_opt_ PCUNICODE_STRING RelativeName);
LONGLONG BstNow(VOID);

/* comm.c */
NTSTATUS BstCommInitialize(VOID);
VOID     BstCommShutdown(VOID);
VOID     BstEnqueueEvent(_In_ PBST_QUEUE_ENTRY Entry);
PBST_QUEUE_ENTRY BstAllocateEvent(_In_ ULONG PayloadSize, _In_ BST_EVENT_TYPE Type);
VOID     BstReportTamper(_In_ BST_TAMPER_KIND Kind, _In_ HANDLE SourcePid, _In_ HANDLE TargetPid,
                         _In_ ACCESS_MASK Access, _In_opt_ PCUNICODE_STRING Target);

/* process.c */
NTSTATUS BstProcessInitialize(VOID);
VOID     BstProcessShutdown(VOID);
NTSTATUS BstKillProcess(_In_ HANDLE ProcessId, _In_ NTSTATUS ExitCode);
BOOLEAN  BstIsTrustedClient(_In_ HANDLE ProcessId);

/* protect.c */
NTSTATUS BstObInitialize(VOID);
VOID     BstObShutdown(VOID);
BOOLEAN  BstIsProtectedPid(_In_ HANDLE ProcessId);
BOOLEAN  BstAddProtectedPid(_In_ HANDLE ProcessId);
VOID     BstRemoveProtectedPid(_In_ HANDLE ProcessId);
ULONG    BstProtectedPidCount(VOID);

/* registry.c */
NTSTATUS BstRegistryInitialize(VOID);
VOID     BstRegistryShutdown(VOID);

/* fsfilter.c */
extern CONST FLT_REGISTRATION BstFilterRegistration;
BOOLEAN  BstIsProtectedName(_In_ PFLT_FILE_NAME_INFORMATION NameInfo);

/* telemetry.c */
NTSTATUS BstTelemetryInitialize(VOID);
VOID     BstTelemetryShutdown(VOID);
VOID     BstTelemetryNoteNewProcess(_In_ HANDLE ProcessId, _In_ HANDLE CreatorPid);
BOOLEAN  BstIsWatchedPid(_In_ HANDLE ProcessId);
VOID     BstReportProcessAccess(_In_ HANDLE SourcePid, _In_ HANDLE TargetPid, _In_ ACCESS_MASK Access,
                                _In_ BOOLEAN Duplicate);
VOID     BstReportFileActivity(_In_ BST_FILE_ACTIVITY_KIND Kind, _In_ HANDLE ProcessId, _In_ PCUNICODE_STRING Path,
                               _In_opt_ PCUNICODE_STRING Source);
BOOLEAN  BstIsWatchedRegistryKey(_In_ PCUNICODE_STRING KeyName);
VOID     BstReportRegistry(_In_ BST_REGISTRY_KIND Kind, _In_ HANDLE ProcessId, _In_ PCUNICODE_STRING KeyName,
                           _In_opt_ PCUNICODE_STRING ValueName, _In_ ULONG ValueType,
                           _In_reads_bytes_opt_(DataSize) PVOID Data, _In_ ULONG DataSize);

/* scan.c */
extern CONST FLT_CONTEXT_REGISTRATION BstContextRegistration[];
VOID     BstScanInitialize(VOID);
VOID     BstScanShutdown(VOID);
BOOLEAN  BstScanWantsOpen(_In_ PFLT_CALLBACK_DATA Data);
VOID     BstScanPostCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects);
VOID     BstScanMarkModified(_In_ PCFLT_RELATED_OBJECTS FltObjects);
VOID     BstScanPreCleanup(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects);
NTSTATUS BstScanCreateSection(_In_ ULONG64 ScanId, _Out_ BST_SCAN_SECTION_REPLY *Reply);
NTSTATUS BstScanCloseSection(_In_ ULONG64 ScanId);
VOID     BstScanClientDisconnected(VOID);
