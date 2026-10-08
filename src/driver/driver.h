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

#define BST_LOG(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_INFO_LEVEL, "[BastionDrv] " fmt "\n", __VA_ARGS__)
#define BST_ERR(fmt, ...) \
    DbgPrintEx(DPFLTR_IHVDRIVER_ID, DPFLTR_ERROR_LEVEL, "[BastionDrv] " fmt "\n", __VA_ARGS__)

/* Access rights (defined locally so we do not depend on which WDK header exports them). */
#define BST_PROCESS_TERMINATE           0x0001
#define BST_PROCESS_CREATE_THREAD       0x0002
#define BST_PROCESS_VM_OPERATION        0x0008
#define BST_PROCESS_VM_WRITE            0x0020
#define BST_PROCESS_SET_INFORMATION     0x0200
#define BST_PROCESS_SUSPEND_RESUME      0x0800
#define BST_PROCESS_QUERY_LIMITED       0x1000

#define BST_THREAD_TERMINATE            0x0001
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

typedef struct _BST_GLOBALS {
    PDRIVER_OBJECT  DriverObject;
    PFLT_FILTER     Filter;
    PFLT_PORT       ServerPort;
    PFLT_PORT       ClientPort;
    HANDLE          ClientProcessId;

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
