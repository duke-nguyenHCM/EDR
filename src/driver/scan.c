/*
 * Bastion Endpoint Security - kernel minifilter
 * On-access and on-write file scanning.
 *
 * On-access: a user-mode open for read or execute of a file whose content
 * has no current verdict waits (post-create, passive level) for the agent's
 * verdict on the scan port. The agent reads the file through a section the
 * driver creates for it (FltCreateSectionForDataScan), so it never reopens
 * the file. Infected files fail to open with STATUS_VIRUS_INFECTED.
 *
 * On-write: when a handle that modified a file is cleaned up, the file is
 * reported asynchronously through the event queue; the writer never waits.
 *
 * Performance: verdicts are cached per file in a stream context and stay
 * valid until the file is written to or the agent changes the generation
 * (rule reload), so a repeat open costs one context lookup. With the default
 * "risky" scope, opens are filtered by extension on the raw name before any
 * name query. Scans fail open: on timeout, without an agent, for files above
 * the inline size limit (reported asynchronously instead), and for 30 s after
 * 3 consecutive timeouts.
 */
#include "driver.h"

CONST FLT_CONTEXT_REGISTRATION BstContextRegistration[] = {
    { FLT_STREAM_CONTEXT, 0, NULL, sizeof(BST_STREAM_CONTEXT), BST_POOL_TAG },
    { FLT_SECTION_CONTEXT, 0, NULL, sizeof(BST_SECTION_CONTEXT), BST_POOL_TAG },
    { FLT_CONTEXT_END }
};

/* File types that can carry executable content or exploits. */
static const PCWSTR BstRiskyExtensions[] = {
    L"exe", L"dll", L"sys", L"scr", L"com", L"cpl", L"ocx", L"drv", L"efi",
    L"msi", L"msp", L"msix", L"appx", L"appxbundle", L"application",
    L"ps1", L"psm1", L"psd1", L"bat", L"cmd", L"vbs", L"vbe", L"js", L"jse", L"wsf", L"wsh",
    L"hta", L"lnk", L"url", L"chm", L"jar", L"reg", L"inf",
    L"doc", L"docm", L"docx", L"dot", L"dotm", L"xls", L"xlsm", L"xlsx", L"xlsb", L"xlam",
    L"xlt", L"ppt", L"pptm", L"pptx", L"ppam", L"rtf", L"one", L"pdf",
    L"zip", L"7z", L"rar", L"cab", L"iso", L"img", L"vhd", L"vhdx", L"gz", L"tar",
};

#define BST_SCAN_VERDICT_UNKNOWN  0
#define BST_SCAN_VERDICT_CLEAN    1
#define BST_SCAN_VERDICT_INFECTED 2

VOID BstScanInitialize(VOID)
{
    FltInitializePushLock(&g_Bst.ScanLock);
    g_Bst.ScanLockInitialized = TRUE;
    g_Bst.ScanTimeoutMs = 2000;
    g_Bst.ScanMaxSyncMB = 16;
    g_Bst.ScanGeneration = 1;
    g_Bst.Capabilities |= BST_CAP_FILE_SCAN;
}

VOID BstScanShutdown(VOID)
{
    BstScanClientDisconnected();
    if (g_Bst.ScanLockInitialized) {
        FltDeletePushLock(&g_Bst.ScanLock);
        g_Bst.ScanLockInitialized = FALSE;
    }
}

/* Extension of the last path component; FALSE for alternate data streams
 * ("file.exe:Zone.Identifier") and names without an extension. */
static BOOLEAN BstGetExtension(_In_ PCUNICODE_STRING Name, _Out_ PUNICODE_STRING Extension)
{
    USHORT chars = Name->Length / sizeof(WCHAR);
    USHORT i;

    Extension->Buffer = NULL;
    Extension->Length = 0;
    Extension->MaximumLength = 0;
    if (Name->Buffer == NULL || chars == 0) {
        return FALSE;
    }
    for (i = chars; i > 0; i--) {
        WCHAR c = Name->Buffer[i - 1];
        if (c == L'\\') {
            return FALSE;
        }
        if (c == L':') {
            return FALSE; /* stream or attribute name */
        }
        if (c == L'.') {
            if (i == chars) {
                return FALSE;
            }
            Extension->Buffer = &Name->Buffer[i];
            Extension->Length = (USHORT)((chars - i) * sizeof(WCHAR));
            Extension->MaximumLength = Extension->Length;
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN BstIsRiskyExtension(_In_ PCUNICODE_STRING Extension)
{
    UNICODE_STRING candidate;
    ULONG i;

    if (Extension->Length == 0 || Extension->Length > 12 * sizeof(WCHAR)) {
        return FALSE;
    }
    for (i = 0; i < ARRAYSIZE(BstRiskyExtensions); i++) {
        RtlInitUnicodeString(&candidate, BstRiskyExtensions[i]);
        if (candidate.Length == Extension->Length && RtlEqualUnicodeString(&candidate, Extension, TRUE)) {
            return TRUE;
        }
    }
    return FALSE;
}

static BOOLEAN BstIsRiskyName(_In_ PCUNICODE_STRING Name)
{
    UNICODE_STRING ext;
    return BstGetExtension(Name, &ext) && BstIsRiskyExtension(&ext);
}

/* Pre-create: does this open need a scan decision in post-create? Cheap
 * checks only; no name queries. */
BOOLEAN BstScanWantsOpen(_In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_IO_PARAMETER_BLOCK iopb = Data->Iopb;
    PFILE_OBJECT fileObject = iopb->TargetFileObject;
    ULONG options = iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    LONG flags = g_Bst.ScanFlags;
    ACCESS_MASK access;

    if (!(flags & BST_SCAN_ON_ACCESS) || g_Bst.ScanClientPort == NULL) {
        return FALSE;
    }
    if (Data->RequestorMode == KernelMode) {
        return FALSE;
    }
    if (FlagOn(iopb->OperationFlags, SL_OPEN_PAGING_FILE) || FlagOn(options, FILE_DIRECTORY_FILE)) {
        return FALSE;
    }
    if (fileObject == NULL || FlagOn(fileObject->Flags, FO_VOLUME_OPEN)) {
        return FALSE;
    }
    /* New or truncated content: nothing to scan yet; writes are covered on close. */
    if (disposition == FILE_CREATE || disposition == FILE_SUPERSEDE || disposition == FILE_OVERWRITE ||
        disposition == FILE_OVERWRITE_IF) {
        return FALSE;
    }
    access = iopb->Parameters.Create.SecurityContext != NULL
                 ? iopb->Parameters.Create.SecurityContext->DesiredAccess
                 : 0;
    if ((access & (FILE_READ_DATA | FILE_EXECUTE | GENERIC_READ | GENERIC_EXECUTE | GENERIC_ALL |
                   MAXIMUM_ALLOWED)) == 0) {
        return FALSE;
    }
    if (BstIsProtectedPid(PsGetCurrentProcessId())) {
        return FALSE;
    }
    if (!(flags & BST_SCAN_SCOPE_ALL) && !FlagOn(options, FILE_OPEN_BY_FILE_ID) &&
        !BstIsRiskyName(&fileObject->FileName)) {
        return FALSE;
    }
    return TRUE;
}

/* Returns a referenced stream context, creating one if requested. */
static PBST_STREAM_CONTEXT BstGetStreamContext(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ BOOLEAN Create)
{
    PBST_STREAM_CONTEXT ctx = NULL;
    PBST_STREAM_CONTEXT existing = NULL;
    NTSTATUS status;

    status = FltGetStreamContext(FltObjects->Instance, FltObjects->FileObject, (PFLT_CONTEXT *)&ctx);
    if (NT_SUCCESS(status)) {
        return ctx;
    }
    if (!Create || status != STATUS_NOT_FOUND) {
        return NULL;
    }
    status = FltAllocateContext(g_Bst.Filter, FLT_STREAM_CONTEXT, sizeof(BST_STREAM_CONTEXT), NonPagedPoolNx,
                                (PFLT_CONTEXT *)&ctx);
    if (!NT_SUCCESS(status)) {
        return NULL;
    }
    RtlZeroMemory(ctx, sizeof(*ctx));
    KeInitializeEvent(&ctx->ScanDone, NotificationEvent, TRUE);
    status = FltSetStreamContext(FltObjects->Instance, FltObjects->FileObject, FLT_SET_CONTEXT_KEEP_IF_EXISTS,
                                 ctx, (PFLT_CONTEXT *)&existing);
    FltReleaseContext(ctx);
    if (status == STATUS_FLT_CONTEXT_ALREADY_DEFINED) {
        return existing; /* someone else won the race; existing is referenced */
    }
    if (!NT_SUCCESS(status)) {
        return NULL; /* e.g. stream contexts not supported on this volume */
    }
    FltReferenceContext(ctx);
    return ctx;
}

static int BstCachedVerdict(_In_ PBST_STREAM_CONTEXT Ctx, _In_ LONG Generation)
{
    LONG state = InterlockedCompareExchange(&Ctx->State, 0, 0);
    if (Ctx->Generation != Generation || InterlockedCompareExchange(&Ctx->Modified, 0, 0) != 0) {
        return BST_SCAN_VERDICT_UNKNOWN;
    }
    if (state == BstFileClean) {
        return BST_SCAN_VERDICT_CLEAN;
    }
    if (state == BstFileInfected) {
        return BST_SCAN_VERDICT_INFECTED;
    }
    return BST_SCAN_VERDICT_UNKNOWN;
}

VOID BstScanMarkModified(_In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PBST_STREAM_CONTEXT ctx;

    if (g_Bst.ScanFlags == 0 || FltObjects->FileObject == NULL) {
        return;
    }
    ctx = BstGetStreamContext(FltObjects, FALSE);
    if (ctx != NULL) {
        InterlockedExchange(&ctx->Modified, 1);
        FltReleaseContext(ctx);
    }
}

/* Reports a file to the agent through the event queue (no reply). */
static VOID BstScanQueueAsync(_In_ PCUNICODE_STRING Path, _In_ BST_SCAN_REASON Reason, _In_ HANDLE ProcessId,
                              _In_ LONGLONG FileSize)
{
    ULONG pathLength = min((ULONG)Path->Length, BST_MAX_SCAN_PATH_BYTES) & ~1UL;
    PBST_QUEUE_ENTRY entry;
    BST_FILE_SCAN_EVENT *ev;

    entry = BstAllocateEvent(sizeof(BST_FILE_SCAN_EVENT) + pathLength, BstEventFileScan);
    if (entry == NULL) {
        return;
    }
    ev = (BST_FILE_SCAN_EVENT *)entry->Data;
    ev->ScanId = 0;
    ev->FileSize = (unsigned long long)FileSize;
    ev->Reason = (unsigned int)Reason;
    ev->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    ev->Flags = 0;
    ev->PathOffset = sizeof(BST_FILE_SCAN_EVENT);
    ev->PathLength = pathLength;
    RtlCopyMemory((PUCHAR)ev + sizeof(BST_FILE_SCAN_EVENT), Path->Buffer, pathLength);
    InterlockedIncrement64(&g_Bst.FileScansQueued);
    BstEnqueueEvent(entry);
}

/* ---------------------------------------------------------------- sections */

static VOID BstReleaseSection(_Inout_ PBST_SECTION_CONTEXT Section)
{
    if (Section->SectionObject != NULL) {
        ObDereferenceObject(Section->SectionObject);
        Section->SectionObject = NULL;
    }
    FltCloseSectionForDataScan((PFLT_CONTEXT)Section);
    /* The handle belongs to the agent process, which closes it. */
    Section->SectionHandle = NULL;
    FltReleaseContext(Section);
}

static VOID BstFreeScanEntryLocked(_Inout_ PBST_SCAN_ENTRY Entry)
{
    if (Entry->Section != NULL) {
        BstReleaseSection(Entry->Section);
        Entry->Section = NULL;
    }
    if (Entry->FileObject != NULL) {
        ObDereferenceObject(Entry->FileObject);
        Entry->FileObject = NULL;
    }
    Entry->Instance = NULL;
    Entry->ScanId = 0;
    Entry->Orphaned = FALSE;
    Entry->InUse = FALSE;
}

static PBST_SCAN_ENTRY BstFindScanLocked(_In_ ULONG64 ScanId)
{
    ULONG i;
    for (i = 0; i < BST_MAX_INFLIGHT_SCANS; i++) {
        if (g_Bst.Scans[i].InUse && g_Bst.Scans[i].ScanId == ScanId) {
            return &g_Bst.Scans[i];
        }
    }
    return NULL;
}

/* Called in the agent's context (message callback): the section handle is
 * created in the agent's handle table. */
NTSTATUS BstScanCreateSection(_In_ ULONG64 ScanId, _Out_ BST_SCAN_SECTION_REPLY *Reply)
{
    PBST_SCAN_ENTRY entry;
    PBST_SECTION_CONTEXT section = NULL;
    NTSTATUS status;

    RtlZeroMemory(Reply, sizeof(*Reply));
    if (!g_Bst.ScanLockInitialized) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    FltAcquirePushLockExclusive(&g_Bst.ScanLock);
    entry = BstFindScanLocked(ScanId);
    if (entry == NULL || entry->Orphaned) {
        status = STATUS_NOT_FOUND;
        goto Done;
    }
    if (entry->Section != NULL) {
        status = STATUS_INVALID_DEVICE_STATE;
        goto Done;
    }
    status = FltAllocateContext(g_Bst.Filter, FLT_SECTION_CONTEXT, sizeof(BST_SECTION_CONTEXT), NonPagedPoolNx,
                                (PFLT_CONTEXT *)&section);
    if (!NT_SUCCESS(status)) {
        goto Done;
    }
    RtlZeroMemory(section, sizeof(*section));
    status = FltCreateSectionForDataScan(entry->Instance, entry->FileObject, section, SECTION_MAP_READ, NULL, NULL,
                                         PAGE_READONLY, SEC_COMMIT, 0, &section->SectionHandle,
                                         &section->SectionObject, NULL);
    if (!NT_SUCCESS(status)) {
        FltReleaseContext(section);
        goto Done;
    }
    entry->Section = section;
    Reply->SectionHandle = (unsigned long long)(ULONG_PTR)section->SectionHandle;
    Reply->FileSize = (unsigned long long)entry->FileSize;
Done:
    FltReleasePushLock(&g_Bst.ScanLock);
    return status;
}

/* Called in the agent's context after it unmapped the view and closed the handle. */
NTSTATUS BstScanCloseSection(_In_ ULONG64 ScanId)
{
    PBST_SCAN_ENTRY entry;

    if (!g_Bst.ScanLockInitialized) {
        return STATUS_INVALID_DEVICE_STATE;
    }
    FltAcquirePushLockExclusive(&g_Bst.ScanLock);
    entry = BstFindScanLocked(ScanId);
    if (entry != NULL) {
        if (entry->Section != NULL) {
            BstReleaseSection(entry->Section);
            entry->Section = NULL;
        }
        if (entry->Orphaned) {
            BstFreeScanEntryLocked(entry);
        }
    }
    FltReleasePushLock(&g_Bst.ScanLock);
    return entry != NULL ? STATUS_SUCCESS : STATUS_NOT_FOUND;
}

/* The scan port closed: release scans the agent can no longer finish. */
VOID BstScanClientDisconnected(VOID)
{
    ULONG i;

    if (!g_Bst.ScanLockInitialized) {
        return;
    }
    FltAcquirePushLockExclusive(&g_Bst.ScanLock);
    for (i = 0; i < BST_MAX_INFLIGHT_SCANS; i++) {
        if (g_Bst.Scans[i].InUse && g_Bst.Scans[i].Orphaned) {
            BstFreeScanEntryLocked(&g_Bst.Scans[i]);
        }
    }
    FltReleasePushLock(&g_Bst.ScanLock);
}

/* ------------------------------------------------------------- scan request */

static int BstRequestScan(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ PCUNICODE_STRING Path,
                          _In_ BST_SCAN_REASON Reason, _In_ HANDLE ProcessId, _In_ LONGLONG FileSize)
{
    PBST_SCAN_ENTRY entry = NULL;
    ULONG64 scanId;
    ULONG i;
    ULONG pathLength = min((ULONG)Path->Length, BST_MAX_SCAN_PATH_BYTES) & ~1UL;
    ULONG messageSize = sizeof(BST_FILE_SCAN_EVENT) + pathLength;
    BST_FILE_SCAN_EVENT *msg;
    BST_VERDICT_REPLY reply;
    ULONG replyLength = sizeof(reply);
    LARGE_INTEGER timeout;
    NTSTATUS status;
    int verdict = BST_SCAN_VERDICT_UNKNOWN;

    if (g_Bst.ScanClientPort == NULL || (LONG64)KeQueryInterruptTime() < g_Bst.ScanSuspendedUntil) {
        return BST_SCAN_VERDICT_UNKNOWN;
    }
    msg = (BST_FILE_SCAN_EVENT *)BstAlloc(messageSize);
    if (msg == NULL) {
        return BST_SCAN_VERDICT_UNKNOWN;
    }

    scanId = (ULONG64)InterlockedIncrement64(&g_Bst.ScanIdNext);
    FltAcquirePushLockExclusive(&g_Bst.ScanLock);
    for (i = 0; i < BST_MAX_INFLIGHT_SCANS; i++) {
        if (!g_Bst.Scans[i].InUse) {
            entry = &g_Bst.Scans[i];
            entry->InUse = TRUE;
            entry->Orphaned = FALSE;
            entry->ScanId = scanId;
            entry->Instance = FltObjects->Instance;
            entry->FileObject = FltObjects->FileObject;
            ObReferenceObject(entry->FileObject);
            entry->Section = NULL;
            entry->FileSize = FileSize;
            break;
        }
    }
    FltReleasePushLock(&g_Bst.ScanLock);
    if (entry == NULL) {
        BstFree(msg);
        return BST_SCAN_VERDICT_UNKNOWN; /* too many concurrent scans: fail open */
    }

    msg->Header.Size = messageSize;
    msg->Header.Type = BstEventFileScan;
    msg->Header.Sequence = (unsigned long long)InterlockedIncrement64(&g_Bst.Sequence);
    msg->Header.Timestamp = BstNow();
    msg->ScanId = scanId;
    msg->FileSize = (unsigned long long)FileSize;
    msg->Reason = (unsigned int)Reason;
    msg->ProcessId = (unsigned int)(ULONG_PTR)ProcessId;
    msg->Flags = BST_SCAN_FLAG_SYNC;
    msg->Reserved = 0;
    msg->PathOffset = sizeof(BST_FILE_SCAN_EVENT);
    msg->PathLength = pathLength;
    RtlCopyMemory((PUCHAR)msg + sizeof(BST_FILE_SCAN_EVENT), Path->Buffer, pathLength);

    RtlZeroMemory(&reply, sizeof(reply));
    timeout.QuadPart = -10000LL * (LONGLONG)g_Bst.ScanTimeoutMs;
    InterlockedIncrement64(&g_Bst.FileScansRequested);
    status = FltSendMessage(g_Bst.Filter, &g_Bst.ScanClientPort, msg, messageSize, &reply, &replyLength, &timeout);
    BstFree(msg);

    if (status == STATUS_SUCCESS && replyLength >= sizeof(ULONG)) {
        InterlockedExchange(&g_Bst.ScanConsecutiveTimeouts, 0);
        verdict = reply.Verdict == BST_VERDICT_BLOCK ? BST_SCAN_VERDICT_INFECTED : BST_SCAN_VERDICT_CLEAN;
    } else if (status == STATUS_TIMEOUT) {
        InterlockedIncrement64(&g_Bst.FileScanTimeouts);
        if (InterlockedIncrement(&g_Bst.ScanConsecutiveTimeouts) >= 3) {
            InterlockedExchange(&g_Bst.ScanConsecutiveTimeouts, 0);
            InterlockedExchange64(&g_Bst.ScanSuspendedUntil,
                                  (LONG64)KeQueryInterruptTime() + 30LL * 10000000LL);
            BST_ERR("file scan timeouts: synchronous scanning suspended for 30 s");
        }
    }

    FltAcquirePushLockExclusive(&g_Bst.ScanLock);
    if (entry->Section != NULL) {
        /* The agent still holds the section (timeout): it releases it with
         * its close command. */
        entry->Orphaned = TRUE;
    } else {
        BstFreeScanEntryLocked(entry);
    }
    FltReleasePushLock(&g_Bst.ScanLock);
    return verdict;
}

/* Post-create (passive level, opener's context). May fail the open. */
VOID BstScanPostCreate(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PBST_STREAM_CONTEXT ctx = NULL;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    FILE_STANDARD_INFORMATION standard;
    BOOLEAN isDirectory = FALSE;
    BOOLEAN scanning = FALSE;
    LONG generation = g_Bst.ScanGeneration;
    LONGLONG fileSize;
    ACCESS_MASK access;
    BST_SCAN_REASON reason;
    HANDLE pid;
    int verdict = BST_SCAN_VERDICT_UNKNOWN;
    NTSTATUS status;

    if (Data->IoStatus.Information == FILE_CREATED || FltObjects->FileObject == NULL) {
        return;
    }
    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDirectory)) && isDirectory) {
        return;
    }

    /* Fast path: cached verdict. */
    ctx = BstGetStreamContext(FltObjects, TRUE);
    if (ctx != NULL) {
        verdict = BstCachedVerdict(ctx, generation);
        if (verdict != BST_SCAN_VERDICT_UNKNOWN) {
            InterlockedIncrement64(&g_Bst.FileScanCacheHits);
            goto Apply;
        }
    }

    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, &nameInfo);
    if (!NT_SUCCESS(status)) {
        goto Done;
    }
    if (!NT_SUCCESS(FltParseFileNameInformation(nameInfo)) || nameInfo->Stream.Length != 0) {
        goto Done; /* alternate data streams are not scanned */
    }
    if (!(g_Bst.ScanFlags & BST_SCAN_SCOPE_ALL) && !BstIsRiskyExtension(&nameInfo->Extension)) {
        goto Done; /* opened by file id: extension known only now */
    }
    if (BstIsProtectedName(nameInfo)) {
        goto Done; /* product files (rules contain signatures) */
    }

    status = FltQueryInformationFile(FltObjects->Instance, FltObjects->FileObject, &standard, sizeof(standard),
                                     FileStandardInformation, NULL);
    if (!NT_SUCCESS(status)) {
        goto Done;
    }
    fileSize = standard.EndOfFile.QuadPart;
    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    access = Data->Iopb->Parameters.Create.SecurityContext != NULL
                 ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                 : 0;
    reason = ((access & (FILE_EXECUTE | GENERIC_EXECUTE)) != 0 &&
              (access & (FILE_READ_DATA | GENERIC_READ | GENERIC_ALL)) == 0)
                 ? BstScanReasonExecute
                 : BstScanReasonOpen;

    if (fileSize == 0) {
        verdict = BST_SCAN_VERDICT_CLEAN;
        if (ctx != NULL) {
            InterlockedExchange(&ctx->Generation, generation);
            InterlockedExchange(&ctx->State, BstFileClean);
        }
        goto Done;
    }
    if (fileSize > (LONGLONG)g_Bst.ScanMaxSyncMB * 1024 * 1024) {
        BstScanQueueAsync(&nameInfo->Name, BstScanReasonLarge, pid, fileSize);
        goto Done;
    }

    /* One scan per file at a time; concurrent openers wait for its result. */
    if (ctx != NULL) {
        while (InterlockedCompareExchange(&ctx->Busy, 1, 0) != 0) {
            LARGE_INTEGER wait;
            wait.QuadPart = -10000LL * (LONGLONG)g_Bst.ScanTimeoutMs;
            status = KeWaitForSingleObject(&ctx->ScanDone, Executive, KernelMode, FALSE, &wait);
            verdict = BstCachedVerdict(ctx, generation);
            if (status == STATUS_TIMEOUT || verdict != BST_SCAN_VERDICT_UNKNOWN) {
                goto Apply; /* unknown after a timeout: fail open */
            }
        }
        scanning = TRUE;
        KeClearEvent(&ctx->ScanDone);
        InterlockedExchange(&ctx->Modified, 0);
    }

    verdict = BstRequestScan(FltObjects, &nameInfo->Name, reason, pid, fileSize);

    if (ctx != NULL) {
        InterlockedExchange(&ctx->Generation, generation);
        InterlockedExchange(&ctx->State, verdict == BST_SCAN_VERDICT_CLEAN      ? BstFileClean
                                         : verdict == BST_SCAN_VERDICT_INFECTED ? BstFileInfected
                                                                                : BstFileUnknown);
    }

Apply:
    if (verdict == BST_SCAN_VERDICT_INFECTED) {
        InterlockedIncrement64(&g_Bst.FilesBlocked);
        FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        Data->IoStatus.Status = STATUS_VIRUS_INFECTED;
        Data->IoStatus.Information = 0;
    }
Done:
    if (scanning) {
        InterlockedExchange(&ctx->Busy, 0);
        KeSetEvent(&ctx->ScanDone, IO_NO_INCREMENT, FALSE);
    }
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    if (ctx != NULL) {
        FltReleaseContext(ctx);
    }
}

/* Pre-cleanup: report files modified through this handle (on-write scan). */
VOID BstScanPreCleanup(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PFILE_OBJECT fileObject = FltObjects->FileObject;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN isDirectory = FALSE;
    HANDLE pid;

    if (!(g_Bst.ScanFlags & BST_SCAN_ON_WRITE) || fileObject == NULL ||
        !FlagOn(fileObject->Flags, FO_FILE_MODIFIED)) {
        return;
    }
    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (BstIsProtectedPid(pid)) {
        return; /* the agent's own database, logs and rule files */
    }
    if (NT_SUCCESS(FltIsDirectory(fileObject, FltObjects->Instance, &isDirectory)) && isDirectory) {
        return;
    }
    BstScanMarkModified(FltObjects);

    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                              &nameInfo))) {
        return;
    }
    if (NT_SUCCESS(FltParseFileNameInformation(nameInfo)) && nameInfo->Stream.Length == 0 &&
        ((g_Bst.ScanFlags & BST_SCAN_SCOPE_ALL) || BstIsRiskyExtension(&nameInfo->Extension)) &&
        !BstIsProtectedName(nameInfo)) {
        BstScanQueueAsync(&nameInfo->Name, BstScanReasonWrite, pid, 0);
    }
    FltReleaseFileNameInformation(nameInfo);
}
