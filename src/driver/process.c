/*
 * Bastion Endpoint Security - kernel minifilter
 * Process creation/exit telemetry, trusted agent tracking and process kill.
 */
#include "driver.h"

#define BST_PROCESS_QUERY_FLAGS (BST_PROCESS_QUERY_LIMITED)

typedef struct _BST_TOKEN_INFO {
    UCHAR    Sid[BST_MAX_SID_BYTES];
    ULONG    SidLength;
    ULONG    IntegrityRid;
    ULONG    SessionId;
    ULONG64  LogonId;
    BOOLEAN  Elevated;
} BST_TOKEN_INFO;

static VOID BstProcessNotify(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId,
                             _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo);

NTSTATUS BstProcessInitialize(VOID)
{
    NTSTATUS status = PsSetCreateProcessNotifyRoutineEx(BstProcessNotify, FALSE);
    if (NT_SUCCESS(status)) {
        g_Bst.ProcessNotifyRegistered = TRUE;
        g_Bst.Capabilities |= BST_CAP_PROCESS_NOTIFY;
    } else {
        BST_ERR("PsSetCreateProcessNotifyRoutineEx failed 0x%08X", status);
    }
    return status;
}

VOID BstProcessShutdown(VOID)
{
    if (g_Bst.ProcessNotifyRegistered) {
        PsSetCreateProcessNotifyRoutineEx(BstProcessNotify, TRUE);
        g_Bst.ProcessNotifyRegistered = FALSE;
    }
}

/* Collects user SID, integrity level, session and logon id from the primary token. */
static VOID BstQueryTokenInfo(_In_ PEPROCESS Process, _Out_ BST_TOKEN_INFO *Info)
{
    NTSTATUS status;
    HANDLE processHandle = NULL;
    HANDLE tokenHandle = NULL;
    ULONG returned = 0;
    ULONG_PTR buffer[(sizeof(TOKEN_USER) + SECURITY_MAX_SID_SIZE) / sizeof(ULONG_PTR) + 1];
    TOKEN_STATISTICS statistics;
    TOKEN_ELEVATION elevation;
    ULONG sessionId = 0;

    RtlZeroMemory(Info, sizeof(*Info));
    Info->IntegrityRid = 0xFFFFFFFF;

    status = ObOpenObjectByPointer(Process, OBJ_KERNEL_HANDLE, NULL, BST_PROCESS_QUERY_FLAGS,
                                   *PsProcessType, KernelMode, &processHandle);
    if (!NT_SUCCESS(status)) {
        return;
    }
    status = ZwOpenProcessTokenEx(processHandle, TOKEN_QUERY, OBJ_KERNEL_HANDLE, &tokenHandle);
    ZwClose(processHandle);
    if (!NT_SUCCESS(status)) {
        return;
    }

    status = ZwQueryInformationToken(tokenHandle, TokenUser, buffer, sizeof(buffer), &returned);
    if (NT_SUCCESS(status)) {
        PTOKEN_USER user = (PTOKEN_USER)buffer;
        ULONG length = RtlLengthSid(user->User.Sid);
        if (length <= sizeof(Info->Sid)) {
            RtlCopyMemory(Info->Sid, user->User.Sid, length);
            Info->SidLength = length;
        }
    }

    status = ZwQueryInformationToken(tokenHandle, TokenIntegrityLevel, buffer, sizeof(buffer), &returned);
    if (NT_SUCCESS(status)) {
        PTOKEN_MANDATORY_LABEL label = (PTOKEN_MANDATORY_LABEL)buffer;
        PSID sid = label->Label.Sid;
        UCHAR count = *RtlSubAuthorityCountSid(sid);
        if (count > 0) {
            Info->IntegrityRid = *RtlSubAuthoritySid(sid, count - 1);
        }
    }

    status = ZwQueryInformationToken(tokenHandle, TokenStatistics, &statistics, sizeof(statistics), &returned);
    if (NT_SUCCESS(status)) {
        Info->LogonId = ((ULONG64)(ULONG)statistics.AuthenticationId.HighPart << 32) |
                        statistics.AuthenticationId.LowPart;
    }

    status = ZwQueryInformationToken(tokenHandle, TokenSessionId, &sessionId, sizeof(sessionId), &returned);
    if (NT_SUCCESS(status)) {
        Info->SessionId = sessionId;
    }

    status = ZwQueryInformationToken(tokenHandle, TokenElevation, &elevation, sizeof(elevation), &returned);
    if (NT_SUCCESS(status)) {
        Info->Elevated = (BOOLEAN)(elevation.TokenIsElevated != 0);
    }

    ZwClose(tokenHandle);
}

static BOOLEAN BstIsAgentImage(_In_ PCUNICODE_STRING ImageName)
{
    BOOLEAN match;

    if (ImageName == NULL || ImageName->Buffer == NULL) {
        return FALSE;
    }
    /* AgentImage names a file, so a successful prefix match is an exact match
     * (an executable image cannot be "<file>\..." or an alternate stream). */
    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&g_Bst.ConfigLock, TRUE);
    match = BstPathEntryMatches(&g_Bst.AgentImage, ImageName, NULL);
    ExReleaseResourceLite(&g_Bst.ConfigLock);
    KeLeaveCriticalRegion();
    return match;
}

static BOOLEAN BstIsServicesExe(_In_ HANDLE ProcessId)
{
    PUNICODE_STRING name = NULL;
    BOOLEAN result = FALSE;

    if (NT_SUCCESS(BstGetProcessImageNameById(ProcessId, &name)) && name != NULL) {
        result = BstEndsWithInsensitive(name, L"\\Windows\\System32\\services.exe");
        ExFreePool(name);
    }
    return result;
}

static VOID BstAddTrustCandidate(_In_ HANDLE ProcessId, _In_ LONGLONG CreateTime)
{
    KIRQL irql;
    ULONG i, slot = 0;
    LONGLONG oldest = MAXLONGLONG;

    KeAcquireSpinLock(&g_Bst.TrustLock, &irql);
    for (i = 0; i < BST_MAX_TRUST_CANDIDATES; i++) {
        if (g_Bst.TrustCandidates[i].ProcessId == NULL) {
            slot = i;
            break;
        }
        if (g_Bst.TrustCandidates[i].CreateTime < oldest) {
            oldest = g_Bst.TrustCandidates[i].CreateTime;
            slot = i;
        }
    }
    g_Bst.TrustCandidates[slot].ProcessId = ProcessId;
    g_Bst.TrustCandidates[slot].CreateTime = CreateTime;
    KeReleaseSpinLock(&g_Bst.TrustLock, irql);
}

static VOID BstRemoveTrustCandidate(_In_ HANDLE ProcessId)
{
    KIRQL irql;
    ULONG i;

    KeAcquireSpinLock(&g_Bst.TrustLock, &irql);
    for (i = 0; i < BST_MAX_TRUST_CANDIDATES; i++) {
        if (g_Bst.TrustCandidates[i].ProcessId == ProcessId) {
            g_Bst.TrustCandidates[i].ProcessId = NULL;
            g_Bst.TrustCandidates[i].CreateTime = 0;
        }
    }
    KeReleaseSpinLock(&g_Bst.TrustLock, irql);
}

static BOOLEAN BstIsTrustCandidate(_In_ HANDLE ProcessId, _In_ LONGLONG CreateTime)
{
    KIRQL irql;
    ULONG i;
    BOOLEAN found = FALSE;

    KeAcquireSpinLock(&g_Bst.TrustLock, &irql);
    for (i = 0; i < BST_MAX_TRUST_CANDIDATES; i++) {
        if (g_Bst.TrustCandidates[i].ProcessId == ProcessId &&
            g_Bst.TrustCandidates[i].CreateTime == CreateTime) {
            found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&g_Bst.TrustLock, irql);
    return found;
}

/*
 * A client is trusted when:
 *   - its image is exactly the configured agent image (a protected file), and
 *   - it was started by services.exe after this driver loaded (we observed
 *     the creation and the real creator), or it already existed when the
 *     driver loaded (creation time older than our load time).
 * DevMode (registry, development only) accepts any client the port ACL
 * admits (SYSTEM / Administrators).
 */
BOOLEAN BstIsTrustedClient(_In_ HANDLE ProcessId)
{
    PEPROCESS process = NULL;
    PUNICODE_STRING image = NULL;
    BOOLEAN trusted = FALSE;
    LONGLONG createTime;

    if (g_Bst.DevMode) {
        return TRUE;
    }
    if (!NT_SUCCESS(PsLookupProcessByProcessId(ProcessId, &process))) {
        return FALSE;
    }
    createTime = PsGetProcessCreateTimeQuadPart(process);
    if (NT_SUCCESS(BstGetProcessImageName(process, &image)) && image != NULL) {
        if (BstIsAgentImage(image)) {
            trusted = BstIsTrustCandidate(ProcessId, createTime) || createTime < g_Bst.LoadTime;
        }
        ExFreePool(image);
    }
    ObDereferenceObject(process);
    return trusted;
}

static ULONG BstCopyString(_Inout_ PUCHAR Base, _Inout_ PULONG Cursor, _In_opt_ PCUNICODE_STRING Source,
                           _In_ ULONG MaxBytes, _Out_ unsigned int *Offset, _Out_ unsigned int *Length)
{
    ULONG bytes = 0;
    *Offset = 0;
    *Length = 0;
    if (Source != NULL && Source->Buffer != NULL && Source->Length != 0) {
        bytes = min((ULONG)Source->Length, MaxBytes) & ~1UL;
        RtlCopyMemory(Base + *Cursor, Source->Buffer, bytes);
        *Offset = *Cursor;
        *Length = bytes;
        *Cursor += bytes;
    }
    return bytes;
}

/* Synchronous verdicts are requested only while an agent is connected, the
 * mode is enabled, the circuit breaker is closed and the creator is not the
 * agent itself (which would deadlock on its own verdict). */
static BOOLEAN BstShouldRequestVerdict(_In_ HANDLE CreatorPid)
{
    if (!g_Bst.VerdictEnabled || g_Bst.ClientPort == NULL) {
        return FALSE;
    }
    if (CreatorPid == g_Bst.ClientProcessId || BstIsProtectedPid(CreatorPid)) {
        return FALSE;
    }
    if ((LONG64)KeQueryInterruptTime() < g_Bst.VerdictSuspendedUntil) {
        return FALSE;
    }
    return TRUE;
}

/* Returns TRUE if the agent received the event and answered in time. */
static BOOLEAN BstRequestVerdict(_In_ PBST_QUEUE_ENTRY Entry, _Inout_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    BST_PROCESS_CREATE_EVENT *ev = (BST_PROCESS_CREATE_EVENT *)Entry->Data;
    BST_VERDICT_REPLY reply;
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;

    RtlZeroMemory(&reply, sizeof(reply));
    ev->Flags |= BST_PROC_FLAG_VERDICT_REQUESTED;
    timeout.QuadPart = -10000LL * (LONGLONG)g_Bst.VerdictTimeoutMs;

    status = FltSendMessage(g_Bst.Filter, &g_Bst.ClientPort, Entry->Data, Entry->Size,
                            &reply, &replyLength, &timeout);
    if (status == STATUS_SUCCESS) {
        InterlockedExchange(&g_Bst.VerdictConsecutiveTimeouts, 0);
        InterlockedIncrement64(&g_Bst.EventsSent);
        if (replyLength >= sizeof(ULONG) && reply.Verdict == BST_VERDICT_BLOCK) {
            CreateInfo->CreationStatus = STATUS_ACCESS_DENIED;
            InterlockedIncrement64(&g_Bst.ProcessesBlocked);
            BST_LOG("blocked process creation, pid %u", ev->ProcessId);
        }
        BstFree(Entry);
        return TRUE;
    }

    ev->Flags &= ~BST_PROC_FLAG_VERDICT_REQUESTED;
    if (status == STATUS_TIMEOUT) {
        InterlockedIncrement64(&g_Bst.VerdictTimeoutsTotal);
        if (InterlockedIncrement(&g_Bst.VerdictConsecutiveTimeouts) >= 3) {
            InterlockedExchange(&g_Bst.VerdictConsecutiveTimeouts, 0);
            InterlockedExchange64(&g_Bst.VerdictSuspendedUntil,
                                  (LONG64)KeQueryInterruptTime() + 30LL * 10000000LL);
            BST_ERR("verdict timeouts: synchronous verdicts suspended for 30 s");
        }
    }
    return FALSE;
}

static VOID BstOnProcessCreate(_In_ PEPROCESS Process, _In_ HANDLE ProcessId,
                               _In_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    PUNICODE_STRING image = NULL;
    PUNICODE_STRING parentImage = NULL;
    PCUNICODE_STRING imageName = NULL;
    BST_TOKEN_INFO token;
    ULONG imageBytes, cmdBytes, parentBytes, payload, cursor;
    PBST_QUEUE_ENTRY entry;
    BST_PROCESS_CREATE_EVENT *ev;
    HANDLE creatorPid = CreateInfo->CreatingThreadId.UniqueProcess;
    LONGLONG createTime = PsGetProcessCreateTimeQuadPart(Process);
    ULONG flags = 0;

    BstTelemetryNoteNewProcess(ProcessId, creatorPid);

    if (NT_SUCCESS(BstGetProcessImageName(Process, &image)) && image != NULL) {
        imageName = image;
    } else if (CreateInfo->FileOpenNameAvailable && CreateInfo->ImageFileName != NULL) {
        imageName = CreateInfo->ImageFileName;
    }
    BstGetProcessImageNameById(CreateInfo->ParentProcessId, &parentImage);
    BstQueryTokenInfo(Process, &token);

    /* An agent instance started by the Service Control Manager becomes a
     * trust candidate and is protected from the very first moment. */
    if (imageName != NULL && BstIsAgentImage(imageName) && BstIsServicesExe(creatorPid)) {
        BstAddTrustCandidate(ProcessId, createTime);
        BstAddProtectedPid(ProcessId);
        flags |= BST_PROC_FLAG_PROTECTED_AGENT;
    }

    imageBytes = imageName != NULL ? min((ULONG)imageName->Length, BST_MAX_IMAGE_CHARS * sizeof(WCHAR)) : 0;
    cmdBytes = CreateInfo->CommandLine != NULL
                   ? min((ULONG)CreateInfo->CommandLine->Length, BST_MAX_CMDLINE_CHARS * sizeof(WCHAR))
                   : 0;
    parentBytes = parentImage != NULL ? min((ULONG)parentImage->Length, BST_MAX_IMAGE_CHARS * sizeof(WCHAR)) : 0;
    if (imageName != NULL && imageBytes < imageName->Length) {
        flags |= BST_PROC_FLAG_IMAGE_TRUNCATED;
    }
    if (CreateInfo->CommandLine != NULL && cmdBytes < CreateInfo->CommandLine->Length) {
        flags |= BST_PROC_FLAG_CMDLINE_TRUNCATED;
    }
    if (token.Elevated) {
        flags |= BST_PROC_FLAG_ELEVATED;
    }

    payload = sizeof(BST_PROCESS_CREATE_EVENT) + imageBytes + cmdBytes + parentBytes + token.SidLength;
    entry = BstAllocateEvent(payload, BstEventProcessCreate);
    if (entry != NULL) {
        ev = (BST_PROCESS_CREATE_EVENT *)entry->Data;
        ev->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
        ev->ParentProcessId = (unsigned int)(ULONG_PTR)CreateInfo->ParentProcessId;
        ev->CreatorProcessId = (unsigned int)(ULONG_PTR)creatorPid;
        ev->CreatorThreadId = (unsigned int)(ULONG_PTR)CreateInfo->CreatingThreadId.UniqueThread;
        ev->SessionId = token.SessionId;
        ev->IntegrityRid = token.IntegrityRid;
        ev->Flags = flags;
        ev->CreateTime = createTime;
        ev->LogonId = token.LogonId;

        cursor = sizeof(BST_PROCESS_CREATE_EVENT);
        BstCopyString(entry->Data, &cursor, imageName, imageBytes, &ev->ImageOffset, &ev->ImageLength);
        BstCopyString(entry->Data, &cursor, CreateInfo->CommandLine, cmdBytes,
                      &ev->CommandLineOffset, &ev->CommandLineLength);
        BstCopyString(entry->Data, &cursor, parentImage, parentBytes,
                      &ev->ParentImageOffset, &ev->ParentImageLength);
        if (token.SidLength != 0) {
            RtlCopyMemory(entry->Data + cursor, token.Sid, token.SidLength);
            ev->UserSidOffset = cursor;
            ev->UserSidLength = token.SidLength;
            cursor += token.SidLength;
        }
        if (BstShouldRequestVerdict(creatorPid)) {
            if (BstRequestVerdict(entry, CreateInfo)) {
                entry = NULL; /* delivered synchronously */
            } else {
                ev->Flags |= BST_PROC_FLAG_VERDICT_TIMEOUT;
            }
        }
        if (entry != NULL) {
            BstEnqueueEvent(entry);
        }
    } else {
        InterlockedIncrement64(&g_Bst.EventsDropped);
    }

    if (image != NULL) {
        ExFreePool(image);
    }
    if (parentImage != NULL) {
        ExFreePool(parentImage);
    }
}

static VOID BstOnProcessExit(_In_ PEPROCESS Process, _In_ HANDLE ProcessId)
{
    PBST_QUEUE_ENTRY entry;
    BST_PROCESS_EXIT_EVENT *ev;

    BstRemoveProtectedPid(ProcessId);
    BstRemoveTrustCandidate(ProcessId);

    entry = BstAllocateEvent(sizeof(BST_PROCESS_EXIT_EVENT), BstEventProcessExit);
    if (entry == NULL) {
        InterlockedIncrement64(&g_Bst.EventsDropped);
        return;
    }
    ev = (BST_PROCESS_EXIT_EVENT *)entry->Data;
    ev->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    ev->CreateTime = PsGetProcessCreateTimeQuadPart(Process);
    BstEnqueueEvent(entry);
}

static VOID BstProcessNotify(_Inout_ PEPROCESS Process, _In_ HANDLE ProcessId,
                             _Inout_opt_ PPS_CREATE_NOTIFY_INFO CreateInfo)
{
    if (CreateInfo != NULL) {
        BstOnProcessCreate(Process, ProcessId, CreateInfo);
    } else {
        BstOnProcessExit(Process, ProcessId);
    }
}

/* Processes the system cannot survive losing, regardless of who asks. */
static BOOLEAN BstIsCriticalImage(_In_ PCUNICODE_STRING Image)
{
    static const PCWSTR critical[] = {
        L"\\Windows\\System32\\csrss.exe",
        L"\\Windows\\System32\\smss.exe",
        L"\\Windows\\System32\\wininit.exe",
        L"\\Windows\\System32\\winlogon.exe",
        L"\\Windows\\System32\\services.exe",
        L"\\Windows\\System32\\lsass.exe",
        L"\\Windows\\System32\\lsaiso.exe",
    };
    ULONG i;
    for (i = 0; i < ARRAYSIZE(critical); i++) {
        if (BstEndsWithInsensitive(Image, critical[i])) {
            return TRUE;
        }
    }
    return FALSE;
}

NTSTATUS BstKillProcess(_In_ HANDLE ProcessId, _In_ NTSTATUS ExitCode)
{
    NTSTATUS status;
    PEPROCESS process = NULL;
    PUNICODE_STRING image = NULL;
    HANDLE handle = NULL;
    BOOLEAN critical = FALSE;

    if ((ULONG_PTR)ProcessId <= 4 || BstIsProtectedPid(ProcessId)) {
        return STATUS_ACCESS_DENIED;
    }
    status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    if (NT_SUCCESS(BstGetProcessImageName(process, &image)) && image != NULL) {
        critical = BstIsCriticalImage(image);
        ExFreePool(image);
    }
    if (critical) {
        ObDereferenceObject(process);
        return STATUS_ACCESS_DENIED;
    }
    status = ObOpenObjectByPointer(process, OBJ_KERNEL_HANDLE, NULL, BST_PROCESS_TERMINATE,
                                   *PsProcessType, KernelMode, &handle);
    ObDereferenceObject(process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = ZwTerminateProcess(handle, ExitCode);
    ZwClose(handle);
    BST_LOG("kill pid %u -> 0x%08X", (ULONG)(ULONG_PTR)ProcessId, status);
    return status;
}
