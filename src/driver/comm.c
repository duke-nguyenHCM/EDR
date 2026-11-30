/*
 * Bastion Endpoint Security - kernel minifilter
 * Communication port, bounded event queue and the delivery worker thread.
 *
 * Process creation must never wait on user mode, so notify routines only
 * enqueue (spinlock + list insert). A dedicated system thread drains the
 * queue and delivers messages with FltSendMessage. While the agent is not
 * connected events are retained (bounded, oldest dropped first) so the agent
 * receives a backlog after a restart.
 *
 * A second port (BST_SCAN_PORT_NAME) carries synchronous file scan requests
 * so that scans can never delay process events and verdicts. Both ports
 * accept only the trusted agent and share the command dispatcher.
 */
#include "driver.h"

static NTSTATUS BstPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                               _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                               _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID *ConnectionCookie);
static VOID     BstPortDisconnect(_In_opt_ PVOID ConnectionCookie);
static NTSTATUS BstScanPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                                   _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                                   _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID *ConnectionCookie);
static VOID     BstScanPortDisconnect(_In_opt_ PVOID ConnectionCookie);
static NTSTATUS BstPortMessage(_In_opt_ PVOID PortCookie,
                               _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                               _In_ ULONG InputBufferLength,
                               _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                               _In_ ULONG OutputBufferLength,
                               _Out_ PULONG ReturnOutputBufferLength);
static KSTART_ROUTINE BstWorkerRoutine;

PBST_QUEUE_ENTRY BstAllocateEvent(_In_ ULONG PayloadSize, _In_ BST_EVENT_TYPE Type)
{
    PBST_QUEUE_ENTRY entry;
    BST_EVENT_HEADER *header;

    if (PayloadSize < sizeof(BST_EVENT_HEADER) || PayloadSize > BST_MAX_MESSAGE_SIZE) {
        return NULL;
    }
    entry = (PBST_QUEUE_ENTRY)BstAlloc(FIELD_OFFSET(BST_QUEUE_ENTRY, Data) + PayloadSize);
    if (entry == NULL) {
        return NULL;
    }
    entry->Size = PayloadSize;
    header = (BST_EVENT_HEADER *)entry->Data;
    header->Size = PayloadSize;
    header->Type = (unsigned int)Type;
    header->Sequence = (unsigned long long)InterlockedIncrement64(&g_Bst.Sequence);
    header->Timestamp = BstNow();
    return entry;
}

VOID BstEnqueueEvent(_In_ PBST_QUEUE_ENTRY Entry)
{
    KIRQL irql;
    PLIST_ENTRY dropped = NULL;

    KeAcquireSpinLock(&g_Bst.QueueLock, &irql);
    if (g_Bst.QueueDepth >= BST_MAX_QUEUE_DEPTH) {
        dropped = RemoveHeadList(&g_Bst.QueueHead);
        g_Bst.QueueDepth--;
    }
    InsertTailList(&g_Bst.QueueHead, &Entry->Link);
    g_Bst.QueueDepth++;
    KeReleaseSpinLock(&g_Bst.QueueLock, irql);

    InterlockedIncrement64(&g_Bst.EventsQueued);
    if (dropped != NULL) {
        InterlockedIncrement64(&g_Bst.EventsDropped);
        BstFree(CONTAINING_RECORD(dropped, BST_QUEUE_ENTRY, Link));
    }
    KeSetEvent(&g_Bst.QueueEvent, IO_NO_INCREMENT, FALSE);
}

static PBST_QUEUE_ENTRY BstDequeue(VOID)
{
    KIRQL irql;
    PBST_QUEUE_ENTRY entry = NULL;

    KeAcquireSpinLock(&g_Bst.QueueLock, &irql);
    if (!IsListEmpty(&g_Bst.QueueHead)) {
        entry = CONTAINING_RECORD(RemoveHeadList(&g_Bst.QueueHead), BST_QUEUE_ENTRY, Link);
        g_Bst.QueueDepth--;
    }
    KeReleaseSpinLock(&g_Bst.QueueLock, irql);
    return entry;
}

static VOID BstRequeueHead(_In_ PBST_QUEUE_ENTRY Entry)
{
    KIRQL irql;
    KeAcquireSpinLock(&g_Bst.QueueLock, &irql);
    InsertHeadList(&g_Bst.QueueHead, &Entry->Link);
    g_Bst.QueueDepth++;
    KeReleaseSpinLock(&g_Bst.QueueLock, irql);
}

static VOID BstFlushQueue(VOID)
{
    PBST_QUEUE_ENTRY entry;
    while ((entry = BstDequeue()) != NULL) {
        BstFree(entry);
    }
}

/*
 * Rate limited tamper reporting: identical (source pid, kind) pairs are
 * reported at most once every 2 seconds so a looping attacker cannot flood
 * the agent or the event store.
 */
VOID BstReportTamper(_In_ BST_TAMPER_KIND Kind, _In_ HANDLE SourcePid, _In_ HANDLE TargetPid,
                     _In_ ACCESS_MASK Access, _In_opt_ PCUNICODE_STRING Target)
{
    KIRQL irql;
    ULONGLONG now = KeQueryInterruptTime();
    ULONG i;
    BOOLEAN suppress = FALSE;
    ULONG source = (ULONG)(ULONG_PTR)SourcePid;
    ULONG targetLength;
    PBST_QUEUE_ENTRY entry;
    BST_TAMPER_EVENT *ev;

    InterlockedIncrement64(&g_Bst.TamperBlocked);

    KeAcquireSpinLock(&g_Bst.RateLock, &irql);
    for (i = 0; i < ARRAYSIZE(g_Bst.RecentTamper); i++) {
        if (g_Bst.RecentTamper[i].ProcessId == source &&
            g_Bst.RecentTamper[i].Kind == (ULONG)Kind &&
            now - g_Bst.RecentTamper[i].Time < 2ULL * 10000000ULL) {
            suppress = TRUE;
            break;
        }
    }
    if (!suppress) {
        i = g_Bst.RecentTamperNext++ % ARRAYSIZE(g_Bst.RecentTamper);
        g_Bst.RecentTamper[i].ProcessId = source;
        g_Bst.RecentTamper[i].Kind = (ULONG)Kind;
        g_Bst.RecentTamper[i].Time = now;
    }
    KeReleaseSpinLock(&g_Bst.RateLock, irql);
    if (suppress) {
        return;
    }

    targetLength = 0;
    if (Target != NULL && Target->Buffer != NULL) {
        targetLength = min(Target->Length, (ULONG)(BST_MAX_IMAGE_CHARS * sizeof(WCHAR)));
    }
    entry = BstAllocateEvent(sizeof(BST_TAMPER_EVENT) + targetLength, BstEventTamper);
    if (entry == NULL) {
        return;
    }
    ev = (BST_TAMPER_EVENT *)entry->Data;
    ev->Kind = (unsigned int)Kind;
    ev->SourceProcessId = source;
    ev->TargetProcessId = (unsigned int)(ULONG_PTR)TargetPid;
    ev->DesiredAccess = Access;
    if (targetLength != 0) {
        ev->TargetOffset = sizeof(BST_TAMPER_EVENT);
        ev->TargetLength = targetLength;
        RtlCopyMemory((PUCHAR)ev + sizeof(BST_TAMPER_EVENT), Target->Buffer, targetLength);
    }
    BstEnqueueEvent(entry);
}

NTSTATUS BstCommInitialize(VOID)
{
    NTSTATUS status;
    PSECURITY_DESCRIPTOR sd = NULL;
    OBJECT_ATTRIBUTES oa;
    UNICODE_STRING portName;
    HANDLE threadHandle = NULL;

    KeInitializeSpinLock(&g_Bst.QueueLock);
    KeInitializeSpinLock(&g_Bst.RateLock);
    InitializeListHead(&g_Bst.QueueHead);
    KeInitializeEvent(&g_Bst.QueueEvent, SynchronizationEvent, FALSE);
    KeInitializeEvent(&g_Bst.StopEvent, NotificationEvent, FALSE);

    /* Only SYSTEM and Administrators may open the port; BstPortConnect
     * additionally verifies the identity of the connecting process. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&portName, BST_PORT_NAME);
    InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);
    status = FltCreateCommunicationPort(g_Bst.Filter, &g_Bst.ServerPort, &oa, NULL,
                                        BstPortConnect, BstPortDisconnect, BstPortMessage, 1);
    FltFreeSecurityDescriptor(sd);
    if (!NT_SUCCESS(status)) {
        BST_ERR("FltCreateCommunicationPort failed 0x%08X", status);
        return status;
    }

    /* Scan port: optional; without it the driver simply never blocks opens. */
    status = FltBuildDefaultSecurityDescriptor(&sd, FLT_PORT_ALL_ACCESS);
    if (NT_SUCCESS(status)) {
        RtlInitUnicodeString(&portName, BST_SCAN_PORT_NAME);
        InitializeObjectAttributes(&oa, &portName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, sd);
        status = FltCreateCommunicationPort(g_Bst.Filter, &g_Bst.ScanServerPort, &oa, NULL,
                                            BstScanPortConnect, BstScanPortDisconnect, BstPortMessage, 1);
        FltFreeSecurityDescriptor(sd);
        if (!NT_SUCCESS(status)) {
            BST_ERR("scan port creation failed 0x%08X", status);
            g_Bst.ScanServerPort = NULL;
            g_Bst.Capabilities &= ~BST_CAP_FILE_SCAN;
        }
    }

    status = PsCreateSystemThread(&threadHandle, THREAD_ALL_ACCESS, NULL, NULL, NULL,
                                  BstWorkerRoutine, NULL);
    if (!NT_SUCCESS(status)) {
        if (g_Bst.ScanServerPort != NULL) {
            FltCloseCommunicationPort(g_Bst.ScanServerPort);
            g_Bst.ScanServerPort = NULL;
        }
        FltCloseCommunicationPort(g_Bst.ServerPort);
        g_Bst.ServerPort = NULL;
        return status;
    }
    status = ObReferenceObjectByHandle(threadHandle, THREAD_ALL_ACCESS, *PsThreadType, KernelMode,
                                       (PVOID *)&g_Bst.WorkerThread, NULL);
    ZwClose(threadHandle);
    if (!NT_SUCCESS(status)) {
        /* The thread is running but we cannot wait for it; signal stop and bail. */
        KeSetEvent(&g_Bst.StopEvent, IO_NO_INCREMENT, FALSE);
        if (g_Bst.ScanServerPort != NULL) {
            FltCloseCommunicationPort(g_Bst.ScanServerPort);
            g_Bst.ScanServerPort = NULL;
        }
        FltCloseCommunicationPort(g_Bst.ServerPort);
        g_Bst.ServerPort = NULL;
        return status;
    }
    return STATUS_SUCCESS;
}

VOID BstCommShutdown(VOID)
{
    if (g_Bst.ScanServerPort != NULL) {
        FltCloseCommunicationPort(g_Bst.ScanServerPort);
        g_Bst.ScanServerPort = NULL;
    }
    if (g_Bst.ServerPort != NULL) {
        FltCloseCommunicationPort(g_Bst.ServerPort);
        g_Bst.ServerPort = NULL;
    }
    KeSetEvent(&g_Bst.StopEvent, IO_NO_INCREMENT, FALSE);
    if (g_Bst.WorkerThread != NULL) {
        KeWaitForSingleObject(g_Bst.WorkerThread, Executive, KernelMode, FALSE, NULL);
        ObDereferenceObject(g_Bst.WorkerThread);
        g_Bst.WorkerThread = NULL;
    }
    BstFlushQueue();
}

static VOID BstWorkerRoutine(_In_ PVOID Context)
{
    PVOID waitObjects[2];
    LARGE_INTEGER pollInterval;
    LARGE_INTEGER sendTimeout;
    LARGE_INTEGER backoff;
    NTSTATUS status;
    PBST_QUEUE_ENTRY entry;

    UNREFERENCED_PARAMETER(Context);

    waitObjects[0] = &g_Bst.StopEvent;
    waitObjects[1] = &g_Bst.QueueEvent;
    pollInterval.QuadPart = -5LL * 1000 * 1000;   /* 500 ms */
    sendTimeout.QuadPart = -20LL * 1000 * 1000;   /* 2 s */
    backoff.QuadPart = -2LL * 1000 * 1000;        /* 200 ms */

    for (;;) {
        status = KeWaitForMultipleObjects(2, waitObjects, WaitAny, Executive, KernelMode, FALSE,
                                          &pollInterval, NULL);
        if (status == STATUS_WAIT_0) {
            break;
        }

        while (g_Bst.ClientPort != NULL) {
            if (KeReadStateEvent(&g_Bst.StopEvent)) {
                break;
            }
            entry = BstDequeue();
            if (entry == NULL) {
                break;
            }
            /* Passing &g_Bst.ClientPort lets Filter Manager synchronize with
             * FltCloseClientPort in the disconnect callback. */
            status = FltSendMessage(g_Bst.Filter, &g_Bst.ClientPort, entry->Data, entry->Size,
                                    NULL, NULL, &sendTimeout);
            if (status == STATUS_SUCCESS) {
                InterlockedIncrement64(&g_Bst.EventsSent);
                BstFree(entry);
                continue;
            }
            /* Timeout or disconnect: keep the event and retry later. */
            BstRequeueHead(entry);
            KeWaitForSingleObject(&g_Bst.StopEvent, Executive, KernelMode, FALSE, &backoff);
            break;
        }
    }
    PsTerminateSystemThread(STATUS_SUCCESS);
}

static NTSTATUS BstPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                               _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                               _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    HANDLE pid = PsGetCurrentProcessId();

    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    /* Drive letters may not have existed at boot; refresh before validating. */
    BstResolveConfiguredPaths();

    if (!BstIsTrustedClient(pid)) {
        BST_ERR("rejected untrusted client pid %u", (ULONG)(ULONG_PTR)pid);
        BstReportTamper(BstTamperProcessOpen, pid, NULL, 0, NULL);
        return STATUS_ACCESS_DENIED;
    }

    g_Bst.ClientProcessId = pid;
    g_Bst.ClientPort = ClientPort;
    BstAddProtectedPid(pid);
    BST_LOG("agent connected, pid %u", (ULONG)(ULONG_PTR)pid);
    KeSetEvent(&g_Bst.QueueEvent, IO_NO_INCREMENT, FALSE);
    return STATUS_SUCCESS;
}

static VOID BstPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(g_Bst.Filter, &g_Bst.ClientPort);
    BST_LOG("agent disconnected, pid %u", (ULONG)(ULONG_PTR)g_Bst.ClientProcessId);
    /* The agent stays protected until its process exits. Verdicts are tied to
     * the session: a reconnecting agent re-enables them explicitly. */
    InterlockedExchange(&g_Bst.VerdictEnabled, 0);
    InterlockedExchange(&g_Bst.ScanFlags, 0);
    InterlockedExchange(&g_Bst.TelemetryFlags, 0);
    g_Bst.ClientProcessId = NULL;
}

static NTSTATUS BstScanPortConnect(_In_ PFLT_PORT ClientPort, _In_opt_ PVOID ServerPortCookie,
                                   _In_reads_bytes_opt_(SizeOfContext) PVOID ConnectionContext,
                                   _In_ ULONG SizeOfContext, _Outptr_result_maybenull_ PVOID *ConnectionCookie)
{
    HANDLE pid = PsGetCurrentProcessId();

    UNREFERENCED_PARAMETER(ServerPortCookie);
    UNREFERENCED_PARAMETER(ConnectionContext);
    UNREFERENCED_PARAMETER(SizeOfContext);
    *ConnectionCookie = NULL;

    /* Only the agent instance that holds the main port may scan. */
    if (g_Bst.ClientPort == NULL || pid != g_Bst.ClientProcessId) {
        BST_ERR("rejected scan client pid %u", (ULONG)(ULONG_PTR)pid);
        return STATUS_ACCESS_DENIED;
    }
    g_Bst.ScanClientPort = ClientPort;
    BST_LOG("scan client connected, pid %u", (ULONG)(ULONG_PTR)pid);
    return STATUS_SUCCESS;
}

static VOID BstScanPortDisconnect(_In_opt_ PVOID ConnectionCookie)
{
    UNREFERENCED_PARAMETER(ConnectionCookie);
    FltCloseClientPort(g_Bst.Filter, &g_Bst.ScanClientPort);
    BstScanClientDisconnected();
    BST_LOG("scan client disconnected");
}

static NTSTATUS BstHandleCommand(_In_reads_bytes_(InputLength) PUCHAR Input, _In_ ULONG InputLength,
                                 _Out_writes_bytes_to_opt_(OutputLength, *Returned) PUCHAR Output,
                                 _In_ ULONG OutputLength, _Out_ PULONG Returned)
{
    BST_COMMAND_HEADER *header = (BST_COMMAND_HEADER *)Input;
    *Returned = 0;

    switch (header->Command) {
    case BstCmdHello: {
        BST_HELLO_REPLY reply;
        if (Output == NULL || OutputLength < sizeof(reply)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        reply.DriverVersion = BST_DRIVER_VERSION;
        reply.ProtocolVersion = BST_PROTOCOL_VERSION;
        reply.ProtectionFlags = (unsigned int)g_Bst.ProtectionFlags;
        reply.Capabilities = g_Bst.Capabilities;
        RtlCopyMemory(Output, &reply, sizeof(reply));
        *Returned = sizeof(reply);
        return STATUS_SUCCESS;
    }

    case BstCmdSetProtection: {
        BST_CMD_SET_PROTECTION *cmd = (BST_CMD_SET_PROTECTION *)Input;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        InterlockedExchange(&g_Bst.ProtectionFlags, (LONG)(cmd->Flags & BST_PROTECT_ALL));
        BST_LOG("protection flags set to 0x%X", cmd->Flags & BST_PROTECT_ALL);
        if (cmd->Persist) {
            return BstPersistProtectionFlags(cmd->Flags & BST_PROTECT_ALL);
        }
        return STATUS_SUCCESS;
    }

    case BstCmdKillProcess: {
        BST_CMD_KILL_PROCESS *cmd = (BST_CMD_KILL_PROCESS *)Input;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        return BstKillProcess((HANDLE)(ULONG_PTR)cmd->ProcessId, (NTSTATUS)cmd->ExitCode);
    }

    case BstCmdProtectProcess: {
        BST_CMD_PROTECT_PROCESS *cmd = (BST_CMD_PROTECT_PROCESS *)Input;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        if (cmd->Protect) {
            return BstAddProtectedPid((HANDLE)(ULONG_PTR)cmd->ProcessId) ? STATUS_SUCCESS
                                                                          : STATUS_INSUFFICIENT_RESOURCES;
        }
        BstRemoveProtectedPid((HANDLE)(ULONG_PTR)cmd->ProcessId);
        return STATUS_SUCCESS;
    }

    case BstCmdSetVerdictMode: {
        BST_CMD_SET_VERDICT_MODE *cmd = (BST_CMD_SET_VERDICT_MODE *)Input;
        ULONG timeout;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        timeout = cmd->TimeoutMs == 0 ? 1000 : cmd->TimeoutMs;
        timeout = max(50UL, min(timeout, 5000UL));
        InterlockedExchange(&g_Bst.VerdictTimeoutMs, (LONG)timeout);
        InterlockedExchange(&g_Bst.VerdictConsecutiveTimeouts, 0);
        InterlockedExchange64(&g_Bst.VerdictSuspendedUntil, 0);
        InterlockedExchange(&g_Bst.VerdictEnabled, cmd->Enabled ? 1 : 0);
        BST_LOG("verdict mode %u, timeout %u ms", cmd->Enabled ? 1 : 0, timeout);
        return STATUS_SUCCESS;
    }

    case BstCmdSetScanMode: {
        BST_CMD_SET_SCAN_MODE *cmd = (BST_CMD_SET_SCAN_MODE *)Input;
        ULONG timeout;
        ULONG maxMb;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        timeout = cmd->TimeoutMs == 0 ? 2000 : cmd->TimeoutMs;
        timeout = max(100UL, min(timeout, 10000UL));
        maxMb = cmd->MaxSyncSizeMB == 0 ? 16 : min(cmd->MaxSyncSizeMB, 1024UL);
        InterlockedExchange(&g_Bst.ScanTimeoutMs, (LONG)timeout);
        InterlockedExchange(&g_Bst.ScanMaxSyncMB, (LONG)maxMb);
        InterlockedExchange(&g_Bst.ScanConsecutiveTimeouts, 0);
        InterlockedExchange64(&g_Bst.ScanSuspendedUntil, 0);
        InterlockedExchange(&g_Bst.ScanFlags,
                            (LONG)(cmd->Flags & (BST_SCAN_ON_ACCESS | BST_SCAN_ON_WRITE | BST_SCAN_SCOPE_ALL)));
        BST_LOG("scan mode 0x%X, timeout %u ms, inline limit %u MB", cmd->Flags, timeout, maxMb);
        return STATUS_SUCCESS;
    }

    case BstCmdSetScanGeneration: {
        BST_CMD_SET_SCAN_GENERATION *cmd = (BST_CMD_SET_SCAN_GENERATION *)Input;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        InterlockedExchange(&g_Bst.ScanGeneration, (LONG)cmd->Generation);
        return STATUS_SUCCESS;
    }

    case BstCmdCreateScanSection: {
        BST_CMD_SCAN_SECTION *cmd = (BST_CMD_SCAN_SECTION *)Input;
        BST_SCAN_SECTION_REPLY reply;
        NTSTATUS status;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        if (Output == NULL || OutputLength < sizeof(reply)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        status = BstScanCreateSection(cmd->ScanId, &reply);
        if (NT_SUCCESS(status)) {
            RtlCopyMemory(Output, &reply, sizeof(reply));
            *Returned = sizeof(reply);
        }
        return status;
    }

    case BstCmdCloseScanSection: {
        BST_CMD_SCAN_SECTION *cmd = (BST_CMD_SCAN_SECTION *)Input;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        return BstScanCloseSection(cmd->ScanId);
    }

    case BstCmdSetTelemetry: {
        BST_CMD_SET_TELEMETRY *cmd = (BST_CMD_SET_TELEMETRY *)Input;
        ULONG i;
        if (InputLength < sizeof(*cmd)) {
            return STATUS_INVALID_PARAMETER;
        }
        for (i = 0; i < BST_MAX_WATCHED_PIDS; i++) {
            InterlockedExchange(&g_Bst.WatchedPids[i], (LONG)cmd->WatchedPids[i]);
        }
        InterlockedExchange(&g_Bst.TelemetryFlags, (LONG)(cmd->Flags & (BST_TEL_FILE | BST_TEL_REGISTRY | BST_TEL_IMAGE |
                                                                       BST_TEL_DRIVER | BST_TEL_THREAD | BST_TEL_ACCESS)));
        BST_LOG("telemetry flags 0x%X", cmd->Flags);
        return STATUS_SUCCESS;
    }

    case BstCmdGetStats: {
        BST_DRIVER_STATS stats;
        if (Output == NULL || OutputLength < sizeof(stats)) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        RtlZeroMemory(&stats, sizeof(stats));
        stats.EventsQueued = (unsigned long long)g_Bst.EventsQueued;
        stats.EventsSent = (unsigned long long)g_Bst.EventsSent;
        stats.EventsDropped = (unsigned long long)g_Bst.EventsDropped;
        stats.TamperBlocked = (unsigned long long)g_Bst.TamperBlocked;
        stats.ProcessesBlocked = (unsigned long long)g_Bst.ProcessesBlocked;
        stats.VerdictTimeouts = (unsigned long long)g_Bst.VerdictTimeoutsTotal;
        stats.QueueDepth = g_Bst.QueueDepth;
        stats.ProtectionFlags = (unsigned int)g_Bst.ProtectionFlags;
        stats.Capabilities = g_Bst.Capabilities;
        stats.ProtectedProcessCount = BstProtectedPidCount();
        stats.FileScansRequested = (unsigned long long)g_Bst.FileScansRequested;
        stats.FileScanCacheHits = (unsigned long long)g_Bst.FileScanCacheHits;
        stats.FileScanTimeouts = (unsigned long long)g_Bst.FileScanTimeouts;
        stats.FilesBlocked = (unsigned long long)g_Bst.FilesBlocked;
        stats.FileScansQueued = (unsigned long long)g_Bst.FileScansQueued;
        stats.TelemetryEvents = (unsigned long long)g_Bst.TelemetryEvents;
        stats.TelemetryDropped = (unsigned long long)g_Bst.TelemetryDropped;
        RtlCopyMemory(Output, &stats, sizeof(stats));
        *Returned = sizeof(stats);
        return STATUS_SUCCESS;
    }

    default:
        return STATUS_INVALID_DEVICE_REQUEST;
    }
}

static NTSTATUS BstPortMessage(_In_opt_ PVOID PortCookie,
                               _In_reads_bytes_opt_(InputBufferLength) PVOID InputBuffer,
                               _In_ ULONG InputBufferLength,
                               _Out_writes_bytes_to_opt_(OutputBufferLength, *ReturnOutputBufferLength) PVOID OutputBuffer,
                               _In_ ULONG OutputBufferLength,
                               _Out_ PULONG ReturnOutputBufferLength)
{
    UCHAR input[64];
    UCHAR output[sizeof(BST_DRIVER_STATS) + 16];
    ULONG returned = 0;
    NTSTATUS status;
    BST_COMMAND_HEADER *header;

    UNREFERENCED_PARAMETER(PortCookie);
    *ReturnOutputBufferLength = 0;

    if (InputBuffer == NULL || InputBufferLength < sizeof(BST_COMMAND_HEADER) ||
        InputBufferLength > sizeof(input)) {
        return STATUS_INVALID_PARAMETER;
    }

    /* Buffers are raw user-mode addresses: capture under SEH. */
    __try {
        ProbeForRead(InputBuffer, InputBufferLength, 1);
        RtlCopyMemory(input, InputBuffer, InputBufferLength);
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return GetExceptionCode();
    }

    header = (BST_COMMAND_HEADER *)input;
    if (header->Size > InputBufferLength) {
        return STATUS_INVALID_PARAMETER;
    }

    status = BstHandleCommand(input, InputBufferLength, output,
                              min(OutputBufferLength, (ULONG)sizeof(output)), &returned);
    if (NT_SUCCESS(status) && returned != 0) {
        if (OutputBuffer == NULL || OutputBufferLength < returned) {
            return STATUS_BUFFER_TOO_SMALL;
        }
        __try {
            ProbeForWrite(OutputBuffer, returned, 1);
            RtlCopyMemory(OutputBuffer, output, returned);
            *ReturnOutputBufferLength = returned;
        } __except (EXCEPTION_EXECUTE_HANDLER) {
            return GetExceptionCode();
        }
    }
    return status;
}
