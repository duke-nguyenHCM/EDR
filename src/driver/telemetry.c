/*
 * Bastion Endpoint Security - kernel minifilter
 * Telemetry beyond process creation:
 *   - image loads (DLLs) and kernel driver loads (PsSetLoadImageNotifyRoutine)
 *   - threads created in another process (PsSetCreateThreadNotifyRoutine)
 *   - handles opened to watched processes such as LSASS (from protect.c)
 *   - file create / overwrite / rename / delete (from fsfilter.c)
 *   - changes to persistence and defense-evasion registry locations (registry.c)
 *
 * All of these only enqueue. Telemetry may fill at most a share of the event
 * queue so that a burst (a process loading hundreds of DLLs) can never push
 * process events out; beyond that, telemetry is dropped and counted.
 */
#include "driver.h"

#define BST_TELEMETRY_QUEUE_LIMIT ((BST_MAX_QUEUE_DEPTH * 3) / 4)

/* Not in every WDK header set. */
NTSYSAPI NTSTATUS NTAPI ZwQueryInformationThread(_In_ HANDLE ThreadHandle, _In_ THREADINFOCLASS ThreadInformationClass,
                                                 _Out_writes_bytes_(ThreadInformationLength) PVOID ThreadInformation,
                                                 _In_ ULONG ThreadInformationLength, _Out_opt_ PULONG ReturnLength);

static VOID BstImageNotify(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo);
static VOID BstThreadNotify(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create);

NTSTATUS BstTelemetryInitialize(VOID)
{
    NTSTATUS status;

    KeInitializeSpinLock(&g_Bst.NewProcessLock);
    KeInitializeSpinLock(&g_Bst.AccessRateLock);

    status = PsSetLoadImageNotifyRoutine(BstImageNotify);
    if (NT_SUCCESS(status)) {
        g_Bst.ImageNotifyRegistered = TRUE;
        g_Bst.Capabilities |= BST_CAP_IMAGE_NOTIFY;
    } else {
        BST_ERR("PsSetLoadImageNotifyRoutine failed 0x%08X", status);
    }
    status = PsSetCreateThreadNotifyRoutine(BstThreadNotify);
    if (NT_SUCCESS(status)) {
        g_Bst.ThreadNotifyRegistered = TRUE;
        g_Bst.Capabilities |= BST_CAP_THREAD_NOTIFY;
    } else {
        BST_ERR("PsSetCreateThreadNotifyRoutine failed 0x%08X", status);
    }
    return STATUS_SUCCESS;
}

VOID BstTelemetryShutdown(VOID)
{
    InterlockedExchange(&g_Bst.TelemetryFlags, 0);
    if (g_Bst.ImageNotifyRegistered) {
        PsRemoveLoadImageNotifyRoutine(BstImageNotify);
        g_Bst.ImageNotifyRegistered = FALSE;
    }
    if (g_Bst.ThreadNotifyRegistered) {
        PsRemoveCreateThreadNotifyRoutine(BstThreadNotify);
        g_Bst.ThreadNotifyRegistered = FALSE;
    }
}

/* Queues a telemetry event unless the queue is already mostly full. */
static VOID BstEnqueueTelemetry(_In_ PBST_QUEUE_ENTRY Entry)
{
    if (g_Bst.QueueDepth >= BST_TELEMETRY_QUEUE_LIMIT) {
        InterlockedIncrement64(&g_Bst.TelemetryDropped);
        BstFree(Entry);
        return;
    }
    InterlockedIncrement64(&g_Bst.TelemetryEvents);
    BstEnqueueEvent(Entry);
}

static ULONG BstClampBytes(_In_opt_ PCUNICODE_STRING Str, _In_ ULONG MaxChars)
{
    if (Str == NULL || Str->Buffer == NULL) {
        return 0;
    }
    return min((ULONG)Str->Length, MaxChars * sizeof(WCHAR)) & ~1UL;
}

/* ------------------------------------------------------------ new processes */

/* The first thread of a new process is created by the parent, which would
 * otherwise look like a remote thread. Process creation records the pair. */
VOID BstTelemetryNoteNewProcess(_In_ HANDLE ProcessId, _In_ HANDLE CreatorPid)
{
    KIRQL irql;
    ULONG slot;

    KeAcquireSpinLock(&g_Bst.NewProcessLock, &irql);
    slot = g_Bst.NewProcessNext++ % BST_NEW_PROCESS_SLOTS;
    g_Bst.NewProcesses[slot].ProcessId = ProcessId;
    g_Bst.NewProcesses[slot].CreatorPid = CreatorPid;
    KeReleaseSpinLock(&g_Bst.NewProcessLock, irql);
}

/* TRUE (once) if ThreadId is the initial thread of a process CreatorPid just created. */
static BOOLEAN BstConsumeInitialThread(_In_ HANDLE ProcessId, _In_ HANDLE CreatorPid)
{
    KIRQL irql;
    ULONG i;
    BOOLEAN found = FALSE;

    KeAcquireSpinLock(&g_Bst.NewProcessLock, &irql);
    for (i = 0; i < BST_NEW_PROCESS_SLOTS; i++) {
        if (g_Bst.NewProcesses[i].ProcessId == ProcessId && g_Bst.NewProcesses[i].CreatorPid == CreatorPid) {
            g_Bst.NewProcesses[i].ProcessId = NULL;
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Bst.NewProcessLock, irql);
    return found;
}

/* ------------------------------------------------------------- image loads */

static VOID BstImageNotify(_In_opt_ PUNICODE_STRING FullImageName, _In_ HANDLE ProcessId, _In_ PIMAGE_INFO ImageInfo)
{
    LONG flags = g_Bst.TelemetryFlags;
    BOOLEAN kernel = ImageInfo->SystemModeImage != 0;
    ULONG pathBytes;
    PBST_QUEUE_ENTRY entry;
    BST_IMAGE_LOAD_EVENT *ev;

    if (FullImageName == NULL || FullImageName->Buffer == NULL) {
        return;
    }
    if (kernel ? !(flags & BST_TEL_DRIVER) : !(flags & BST_TEL_IMAGE)) {
        return;
    }
    if (!kernel && BstIsProtectedPid(ProcessId)) {
        return;
    }
    pathBytes = BstClampBytes(FullImageName, BST_MAX_IMAGE_CHARS);
    entry = BstAllocateEvent(sizeof(BST_IMAGE_LOAD_EVENT) + pathBytes, BstEventImageLoad);
    if (entry == NULL) {
        return;
    }
    ev = (BST_IMAGE_LOAD_EVENT *)entry->Data;
    ev->ProcessId = kernel ? 0 : (unsigned int)(ULONG_PTR)ProcessId;
    ev->Flags = kernel ? BST_IMAGE_FLAG_KERNEL : 0;
    ev->ImageBase = (unsigned long long)(ULONG_PTR)ImageInfo->ImageBase;
    ev->ImageSize = (unsigned long long)ImageInfo->ImageSize;
    ev->SignatureLevel = ImageInfo->ImageSignatureLevel;
    ev->SignatureType = ImageInfo->ImageSignatureType;
    ev->PathOffset = sizeof(BST_IMAGE_LOAD_EVENT);
    ev->PathLength = pathBytes;
    RtlCopyMemory((PUCHAR)ev + sizeof(BST_IMAGE_LOAD_EVENT), FullImageName->Buffer, pathBytes);
    BstEnqueueTelemetry(entry);
}

/* ----------------------------------------------------------- remote threads */

static ULONG64 BstThreadStartAddress(_In_ HANDLE ThreadId)
{
    PETHREAD thread = NULL;
    HANDLE handle = NULL;
    PVOID start = NULL;

    if (!NT_SUCCESS(PsLookupThreadByThreadId(ThreadId, &thread))) {
        return 0;
    }
    if (NT_SUCCESS(ObOpenObjectByPointer(thread, OBJ_KERNEL_HANDLE, NULL, BST_THREAD_QUERY_INFORMATION, *PsThreadType,
                                         KernelMode, &handle))) {
        (VOID)ZwQueryInformationThread(handle, ThreadQuerySetWin32StartAddress, &start, sizeof(start), NULL);
        ZwClose(handle);
    }
    ObDereferenceObject(thread);
    return (ULONG64)(ULONG_PTR)start;
}

/* Runs in the context of the creating thread. */
static VOID BstThreadNotify(_In_ HANDLE ProcessId, _In_ HANDLE ThreadId, _In_ BOOLEAN Create)
{
    HANDLE creator = PsGetCurrentProcessId();
    PBST_QUEUE_ENTRY entry;
    BST_REMOTE_THREAD_EVENT *ev;

    if (!Create || !(g_Bst.TelemetryFlags & BST_TEL_THREAD)) {
        return;
    }
    if (creator == ProcessId || (ULONG_PTR)creator <= 4 || ExGetPreviousMode() == KernelMode) {
        return;
    }
    if (BstIsProtectedPid(creator) || BstConsumeInitialThread(ProcessId, creator)) {
        return;
    }
    entry = BstAllocateEvent(sizeof(BST_REMOTE_THREAD_EVENT), BstEventRemoteThread);
    if (entry == NULL) {
        return;
    }
    ev = (BST_REMOTE_THREAD_EVENT *)entry->Data;
    ev->SourceProcessId = (unsigned int)(ULONG_PTR)creator;
    ev->TargetProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    ev->ThreadId = (unsigned int)(ULONG_PTR)ThreadId;
    ev->Reserved = 0;
    ev->StartAddress = BstThreadStartAddress(ThreadId);
    BstEnqueueTelemetry(entry);
}

/* ---------------------------------------------------------- process access */

BOOLEAN BstIsWatchedPid(_In_ HANDLE ProcessId)
{
    ULONG i;
    for (i = 0; i < BST_MAX_WATCHED_PIDS; i++) {
        if (g_Bst.WatchedPids[i] != 0 && (HANDLE)(ULONG_PTR)(ULONG)g_Bst.WatchedPids[i] == ProcessId) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Called from the process handle pre-operation callback. Reports each
 * (source, target) pair at most every 5 seconds. */
VOID BstReportProcessAccess(_In_ HANDLE SourcePid, _In_ HANDLE TargetPid, _In_ ACCESS_MASK Access,
                            _In_ BOOLEAN Duplicate)
{
    ULONGLONG now = KeQueryInterruptTime();
    KIRQL irql;
    ULONG i;
    BOOLEAN suppress = FALSE;
    PBST_QUEUE_ENTRY entry;
    BST_PROCESS_ACCESS_EVENT *ev;

    KeAcquireSpinLock(&g_Bst.AccessRateLock, &irql);
    for (i = 0; i < ARRAYSIZE(g_Bst.RecentAccess); i++) {
        if (g_Bst.RecentAccess[i].Source == SourcePid && g_Bst.RecentAccess[i].Target == TargetPid &&
            g_Bst.RecentAccess[i].Access == Access && now - g_Bst.RecentAccess[i].Time < 5ULL * 10000000ULL) {
            suppress = TRUE;
            break;
        }
    }
    if (!suppress) {
        i = g_Bst.RecentAccessNext++ % ARRAYSIZE(g_Bst.RecentAccess);
        g_Bst.RecentAccess[i].Source = SourcePid;
        g_Bst.RecentAccess[i].Target = TargetPid;
        g_Bst.RecentAccess[i].Access = Access;
        g_Bst.RecentAccess[i].Time = now;
    }
    KeReleaseSpinLock(&g_Bst.AccessRateLock, irql);
    if (suppress) {
        return;
    }

    entry = BstAllocateEvent(sizeof(BST_PROCESS_ACCESS_EVENT), BstEventProcessAccess);
    if (entry == NULL) {
        return;
    }
    ev = (BST_PROCESS_ACCESS_EVENT *)entry->Data;
    ev->SourceProcessId = (unsigned int)(ULONG_PTR)SourcePid;
    ev->TargetProcessId = (unsigned int)(ULONG_PTR)TargetPid;
    ev->DesiredAccess = Access;
    ev->Flags = Duplicate ? BST_ACCESS_FLAG_DUPLICATE : 0;
    BstEnqueueTelemetry(entry);
}

/* ------------------------------------------------------------ file activity */

VOID BstReportFileActivity(_In_ BST_FILE_ACTIVITY_KIND Kind, _In_ HANDLE ProcessId, _In_ PCUNICODE_STRING Path,
                           _In_opt_ PCUNICODE_STRING Source)
{
    ULONG pathBytes = BstClampBytes(Path, BST_MAX_IMAGE_CHARS);
    ULONG sourceBytes = BstClampBytes(Source, BST_MAX_IMAGE_CHARS);
    PBST_QUEUE_ENTRY entry;
    BST_FILE_ACTIVITY_EVENT *ev;
    PUCHAR cursor;

    if (pathBytes == 0) {
        return;
    }
    entry = BstAllocateEvent(sizeof(BST_FILE_ACTIVITY_EVENT) + pathBytes + sourceBytes, BstEventFileActivity);
    if (entry == NULL) {
        return;
    }
    ev = (BST_FILE_ACTIVITY_EVENT *)entry->Data;
    ev->Kind = (unsigned int)Kind;
    ev->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    cursor = (PUCHAR)ev + sizeof(BST_FILE_ACTIVITY_EVENT);
    ev->PathOffset = sizeof(BST_FILE_ACTIVITY_EVENT);
    ev->PathLength = pathBytes;
    RtlCopyMemory(cursor, Path->Buffer, pathBytes);
    ev->SourceOffset = sourceBytes ? sizeof(BST_FILE_ACTIVITY_EVENT) + pathBytes : 0;
    ev->SourceLength = sourceBytes;
    if (sourceBytes) {
        RtlCopyMemory(cursor + pathBytes, Source->Buffer, sourceBytes);
    }
    BstEnqueueTelemetry(entry);
}

/* ---------------------------------------------------------------- registry */

/* Persistence and defense-evasion locations (lower case substrings of the
 * kernel key path). Everything else is too chatty to report. */
static const PCWSTR BstWatchedRegistryPaths[] = {
    L"\\currentversion\\run",                       /* Run, RunOnce, RunServices... */
    L"\\currentversion\\policies\\explorer\\run",
    L"\\currentversion\\image file execution options\\",
    L"\\currentversion\\silentprocessexit\\",
    L"\\currentversion\\winlogon",
    L"\\currentversion\\windows",                   /* AppInit_DLLs, Load */
    L"\\currentversion\\explorer\\shell folders",
    L"\\microsoft\\windows defender",
    L"\\policies\\microsoft\\windows defender",
    L"\\classes\\ms-settings\\shell\\",
    L"\\classes\\exefile\\shell\\",
    L"\\classes\\folder\\shell\\",
    L"\\classes\\mscfile\\shell\\",
    L"\\classes\\clsid\\",                          /* COM hijacking */
    L"\\control\\session manager",
    L"\\control\\lsa",
    L"\\control\\safeboot",
    L"\\control\\terminal server",
    L"\\currentcontrolset\\services\\",
    L"\\environment",                               /* UserInitMprLogonScript */
    L"\\microsoft\\office\\",                       /* VBA security settings, add-ins */
    L"\\software\\microsoft\\netsh",
    L"\\microsoft\\windows\\currentversion\\shell extensions",
};

BOOLEAN BstIsWatchedRegistryKey(_In_ PCUNICODE_STRING KeyName)
{
    ULONG i;
    for (i = 0; i < ARRAYSIZE(BstWatchedRegistryPaths); i++) {
        if (BstContainsInsensitive(KeyName, BstWatchedRegistryPaths[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

/* Data and ValueName may be user-mode buffers: captured under SEH. */
VOID BstReportRegistry(_In_ BST_REGISTRY_KIND Kind, _In_ HANDLE ProcessId, _In_ PCUNICODE_STRING KeyName,
                       _In_opt_ PCUNICODE_STRING ValueName, _In_ ULONG ValueType,
                       _In_reads_bytes_opt_(DataSize) PVOID Data, _In_ ULONG DataSize)
{
    ULONG keyBytes = BstClampBytes(KeyName, BST_MAX_IMAGE_CHARS);
    ULONG valueBytes = 0;
    ULONG dataBytes = (Data != NULL) ? min(DataSize, BST_MAX_REGISTRY_DATA) : 0;
    PBST_QUEUE_ENTRY entry;
    BST_REGISTRY_EVENT *ev;
    PUCHAR base;

    if (ValueName != NULL && ValueName->Buffer != NULL) {
        valueBytes = min((ULONG)ValueName->Length, 512UL * sizeof(WCHAR)) & ~1UL;
    }
    entry = BstAllocateEvent(sizeof(BST_REGISTRY_EVENT) + keyBytes + valueBytes + dataBytes, BstEventRegistry);
    if (entry == NULL) {
        return;
    }
    ev = (BST_REGISTRY_EVENT *)entry->Data;
    base = (PUCHAR)ev;
    ev->Kind = (unsigned int)Kind;
    ev->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    ev->ValueType = ValueType;
    ev->DataSize = DataSize;
    ev->KeyOffset = sizeof(BST_REGISTRY_EVENT);
    ev->KeyLength = keyBytes;
    RtlCopyMemory(base + ev->KeyOffset, KeyName->Buffer, keyBytes);
    ev->ValueOffset = ev->KeyOffset + keyBytes;
    ev->ValueLength = 0;
    ev->DataOffset = ev->ValueOffset + valueBytes;
    ev->DataLength = 0;
    __try {
        if (valueBytes != 0) {
            if ((ULONG_PTR)ValueName->Buffer < (ULONG_PTR)MmUserProbeAddress) {
                ProbeForRead(ValueName->Buffer, valueBytes, sizeof(WCHAR));
            }
            RtlCopyMemory(base + ev->ValueOffset, ValueName->Buffer, valueBytes);
            ev->ValueLength = valueBytes;
        }
        if (dataBytes != 0) {
            if ((ULONG_PTR)Data < (ULONG_PTR)MmUserProbeAddress) {
                ProbeForRead(Data, dataBytes, 1);
            }
            RtlCopyMemory(base + ev->DataOffset, Data, dataBytes);
            ev->DataLength = dataBytes;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        /* keep whatever was captured */
    }
    BstEnqueueTelemetry(entry);
}
