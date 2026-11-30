/*
 * Bastion Endpoint Security - kernel minifilter
 * File system self-protection.
 *
 * Product directories (install dir, data dir with rules/config/database) and
 * the driver binary may only be modified by the agent service (a protected
 * process) or kernel-mode callers. Everything else gets STATUS_ACCESS_DENIED
 * for: opens with write/delete intent, file creation inside the protected
 * tree, delete-on-close, delete/rename/hard-link via SetInformation, and
 * renaming or linking a foreign file *into* the protected tree (DLL planting).
 *
 * Performance: IRP_MJ_CREATE is the hottest path in the system. We bail out
 * before any name query when protection is off, the caller is kernel mode or
 * trusted, the open is read-only, or the raw name cannot possibly refer to a
 * protected path (does not contain "bastion" and is not a relative, short
 * name or by-id open).
 *
 * The same callbacks drive on-access / on-write scanning (scan.c).
 */
#include "driver.h"

#define BST_FILE_MODIFY_ACCESS (FILE_WRITE_DATA | FILE_APPEND_DATA | FILE_WRITE_EA | \
                                FILE_WRITE_ATTRIBUTES | DELETE | WRITE_DAC | WRITE_OWNER | \
                                GENERIC_WRITE | GENERIC_ALL | MAXIMUM_ALLOWED)

#define BST_NAME_TAG L"bastion"

/* Post-create work requested by pre-create (completion context bits). */
#define BST_POST_CHECK_PROTECT 0x1   /* by-id open: protection check needs the name */
#define BST_POST_SCAN          0x2   /* on-access scan */
#define BST_POST_FILE_EVENT    0x4   /* file create / overwrite / delete-on-close telemetry */

typedef enum _BST_PROTECT_DECISION {
    BstProtectAllow = 0,
    BstProtectDeny,
    BstProtectCheckPost,
} BST_PROTECT_DECISION;

static NTSTATUS FLTAPI BstFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags);
static NTSTATUS FLTAPI BstInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                        _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType);
static NTSTATUS FLTAPI BstInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags);
static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                                     _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                     _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
static FLT_POSTOP_CALLBACK_STATUS FLTAPI BstPostCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                                       _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                       _In_opt_ PVOID CompletionContext,
                                                       _In_ FLT_POST_OPERATION_FLAGS Flags);
static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                                    _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);
static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                                      _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                      _Flt_CompletionContext_Outptr_ PVOID *CompletionContext);

static CONST FLT_OPERATION_REGISTRATION BstCallbacks[] = {
    { IRP_MJ_CREATE, 0, BstPreCreate, BstPostCreate },
    { IRP_MJ_SET_INFORMATION, FLTFL_OPERATION_REGISTRATION_SKIP_PAGING_IO, BstPreSetInformation, NULL },
    { IRP_MJ_WRITE, 0, BstPreWrite, NULL },          /* paging writes included: mapped-file changes */
    { IRP_MJ_CLEANUP, 0, BstPreCleanup, NULL },
    { IRP_MJ_OPERATION_END }
};

CONST FLT_REGISTRATION BstFilterRegistration = {
    sizeof(FLT_REGISTRATION),
    FLT_REGISTRATION_VERSION,
    FLTFL_REGISTRATION_DO_NOT_SUPPORT_SERVICE_STOP,
    BstContextRegistration,     /* contexts (scan.c) */
    BstCallbacks,
    BstFilterUnload,
    BstInstanceSetup,
    BstInstanceQueryTeardown,
    NULL,                       /* InstanceTeardownStart */
    NULL,                       /* InstanceTeardownComplete */
    NULL, NULL, NULL            /* name provider callbacks */
};

/* Quick reject: can this raw (not normalized) name refer to a protected path? */
static BOOLEAN BstNameMightBeProtected(_In_ PCUNICODE_STRING Name)
{
    USHORT i;

    if (Name->Buffer == NULL || Name->Length == 0) {
        return TRUE; /* volume-relative / unusual open: be conservative */
    }
    if (BstContainsInsensitive(Name, BST_NAME_TAG)) {
        return TRUE;
    }
    /* 8.3 short names (PROGRA~1\BASTIO~1) defeat the substring check. */
    for (i = 0; i < Name->Length / sizeof(WCHAR); i++) {
        if (Name->Buffer[i] == L'~') {
            return TRUE;
        }
    }
    return FALSE;
}

/* Returns TRUE if the normalized name lies inside a protected path. */
BOOLEAN BstIsProtectedName(_In_ PFLT_FILE_NAME_INFORMATION NameInfo)
{
    UNICODE_STRING relative;
    BOOLEAN match = FALSE;
    ULONG i;

    relative.Buffer = NULL;
    relative.Length = 0;
    relative.MaximumLength = 0;
    if (NameInfo->Volume.Length != 0 && NameInfo->Name.Length > NameInfo->Volume.Length) {
        relative.Buffer = (PWCH)((PUCHAR)NameInfo->Name.Buffer + NameInfo->Volume.Length);
        relative.Length = NameInfo->Name.Length - NameInfo->Volume.Length;
        relative.MaximumLength = relative.Length;
    }

    KeEnterCriticalRegion();
    ExAcquireResourceSharedLite(&g_Bst.ConfigLock, TRUE);
    for (i = 0; i < g_Bst.ProtectedPathCount; i++) {
        if (BstPathEntryMatches(&g_Bst.ProtectedPaths[i], &NameInfo->Name,
                                relative.Buffer != NULL ? &relative : NULL)) {
            match = TRUE;
            break;
        }
    }
    ExReleaseResourceLite(&g_Bst.ConfigLock);
    KeLeaveCriticalRegion();
    return match;
}

static BOOLEAN BstCheckDataName(_In_ PFLT_CALLBACK_DATA Data, _Out_ PFLT_FILE_NAME_INFORMATION *NameInfo)
{
    NTSTATUS status;

    *NameInfo = NULL;
    status = FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT, NameInfo);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    status = FltParseFileNameInformation(*NameInfo);
    if (!NT_SUCCESS(status)) {
        FltReleaseFileNameInformation(*NameInfo);
        *NameInfo = NULL;
        return FALSE;
    }
    return BstIsProtectedName(*NameInfo);
}

static BOOLEAN BstCallerIsExempt(_In_ PFLT_CALLBACK_DATA Data)
{
    if (!(g_Bst.ProtectionFlags & BST_PROTECT_FILES)) {
        return TRUE;
    }
    if (Data->RequestorMode == KernelMode) {
        return TRUE;
    }
    return BstIsProtectedPid(PsGetCurrentProcessId());
}

/* file_event telemetry: user-mode opens that create, overwrite or delete a file. */
static BOOLEAN BstFileEventWanted(_In_ PFLT_CALLBACK_DATA Data)
{
    PFLT_IO_PARAMETER_BLOCK iopb = Data->Iopb;
    PFILE_OBJECT fileObject = iopb->TargetFileObject;
    ULONG options = iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;

    if (!(g_Bst.TelemetryFlags & BST_TEL_FILE) || Data->RequestorMode == KernelMode) {
        return FALSE;
    }
    if (disposition == FILE_OPEN && !FlagOn(options, FILE_DELETE_ON_CLOSE)) {
        return FALSE;
    }
    if (FlagOn(options, FILE_DIRECTORY_FILE) || FlagOn(iopb->OperationFlags, SL_OPEN_PAGING_FILE)) {
        return FALSE;
    }
    if (fileObject == NULL || FlagOn(fileObject->Flags, FO_VOLUME_OPEN)) {
        return FALSE;
    }
    return !BstIsProtectedPid(PsGetCurrentProcessId());
}

static VOID BstFileEventPostCreate(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN isDirectory = FALSE;
    BST_FILE_ACTIVITY_KIND kind;

    switch (Data->IoStatus.Information) {
    case FILE_CREATED:
        kind = BstFileActivityCreate;
        break;
    case FILE_OVERWRITTEN:
    case FILE_SUPERSEDED:
        kind = BstFileActivityOverwrite;
        break;
    default:
        if (!FlagOn(Data->Iopb->Parameters.Create.Options, FILE_DELETE_ON_CLOSE)) {
            return;
        }
        kind = BstFileActivityDelete;
        break;
    }
    if (NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDirectory)) && isDirectory) {
        return;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                              &nameInfo))) {
        return;
    }
    if (NT_SUCCESS(FltParseFileNameInformation(nameInfo)) && nameInfo->Stream.Length == 0 &&
        !BstIsProtectedName(nameInfo)) {
        BstReportFileActivity(kind, (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data), &nameInfo->Name, NULL);
    }
    FltReleaseFileNameInformation(nameInfo);
}

static VOID BstPostCreateWork(_Inout_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ ULONG Post)
{
    if (Post & BST_POST_SCAN) {
        BstScanPostCreate(Data, FltObjects);
        if (!NT_SUCCESS(Data->IoStatus.Status)) {
            return; /* blocked as infected */
        }
    }
    if (Post & BST_POST_FILE_EVENT) {
        BstFileEventPostCreate(Data, FltObjects);
    }
}

static BST_PROTECT_DECISION BstProtectPreCreate(_Inout_ PFLT_CALLBACK_DATA Data)
{
    PFLT_IO_PARAMETER_BLOCK iopb = Data->Iopb;
    PFILE_OBJECT fileObject = iopb->TargetFileObject;
    ULONG options = iopb->Parameters.Create.Options;
    ULONG disposition = (options >> 24) & 0xFF;
    ACCESS_MASK access;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN deny;

    if (BstCallerIsExempt(Data)) {
        return BstProtectAllow;
    }
    if (FlagOn(iopb->OperationFlags, SL_OPEN_PAGING_FILE)) {
        return BstProtectAllow;
    }
    if (fileObject == NULL || FlagOn(fileObject->Flags, FO_VOLUME_OPEN)) {
        return BstProtectAllow;
    }

    access = iopb->Parameters.Create.SecurityContext != NULL
                 ? iopb->Parameters.Create.SecurityContext->DesiredAccess
                 : 0;
    if ((access & BST_FILE_MODIFY_ACCESS) == 0 &&
        disposition == FILE_OPEN &&
        !FlagOn(options, FILE_DELETE_ON_CLOSE)) {
        return BstProtectAllow; /* read-only open */
    }

    if (FlagOn(options, FILE_OPEN_BY_FILE_ID)) {
        return BstProtectCheckPost; /* no usable name before the open */
    }
    if (fileObject->RelatedFileObject == NULL && !BstNameMightBeProtected(&fileObject->FileName)) {
        return BstProtectAllow;
    }

    deny = BstCheckDataName(Data, &nameInfo);
    if (deny) {
        BstReportTamper(BstTamperFile, PsGetCurrentProcessId(), NULL, access, &nameInfo->Name);
    }
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    return deny ? BstProtectDeny : BstProtectAllow;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                                     _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                     _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    ULONG post = 0;

    UNREFERENCED_PARAMETER(FltObjects);
    *CompletionContext = NULL;

    switch (BstProtectPreCreate(Data)) {
    case BstProtectDeny:
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    case BstProtectCheckPost:
        post |= BST_POST_CHECK_PROTECT;
        break;
    default:
        break;
    }
    if (BstScanWantsOpen(Data)) {
        post |= BST_POST_SCAN;
    }
    if (BstFileEventWanted(Data)) {
        post |= BST_POST_FILE_EVENT;
    }
    if (post == 0) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    *CompletionContext = (PVOID)(ULONG_PTR)post;
    /* Post-create then runs at passive level in the opener's thread, where
     * it may query names and wait for a scan verdict. */
    return FLT_PREOP_SYNCHRONIZE;
}

static FLT_POSTOP_CALLBACK_STATUS FLTAPI BstPostCreate(_Inout_ PFLT_CALLBACK_DATA Data,
                                                       _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                       _In_opt_ PVOID CompletionContext,
                                                       _In_ FLT_POST_OPERATION_FLAGS Flags)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN deny;
    ULONG post = (ULONG)(ULONG_PTR)CompletionContext;

    if (FlagOn(Flags, FLTFL_POST_OPERATION_DRAINING)) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!NT_SUCCESS(Data->IoStatus.Status) || Data->IoStatus.Status == STATUS_REPARSE) {
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    if (!(post & BST_POST_CHECK_PROTECT)) {
        BstPostCreateWork(Data, FltObjects, post);
        return FLT_POSTOP_FINISHED_PROCESSING;
    }

    deny = BstCheckDataName(Data, &nameInfo);
    if (deny) {
        BstReportTamper(BstTamperFile, PsGetCurrentProcessId(), NULL,
                        Data->Iopb->Parameters.Create.SecurityContext != NULL
                            ? Data->Iopb->Parameters.Create.SecurityContext->DesiredAccess
                            : 0,
                        &nameInfo->Name);
    }
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }
    if (deny) {
        FltCancelFileOpen(FltObjects->Instance, FltObjects->FileObject);
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_POSTOP_FINISHED_PROCESSING;
    }
    BstPostCreateWork(Data, FltObjects, post);
    return FLT_POSTOP_FINISHED_PROCESSING;
}

/* Checks the destination of a rename / hard link. */
static BOOLEAN BstIsProtectedDestination(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                         _In_ HANDLE RootDirectory, _In_reads_bytes_(NameLength) PWSTR Name,
                                         _In_ ULONG NameLength)
{
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    NTSTATUS status;
    BOOLEAN protectedDest = FALSE;
    UNICODE_STRING raw;

    UNREFERENCED_PARAMETER(Data);

    raw.Buffer = Name;
    raw.Length = (USHORT)min(NameLength, 0xFFFEUL);
    raw.MaximumLength = raw.Length;
    /* Fast reject: absolute destination that cannot be ours. */
    if (RootDirectory == NULL && raw.Length > 0 && raw.Buffer[0] == L'\\' && !BstNameMightBeProtected(&raw)) {
        return FALSE;
    }

    status = FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject, RootDirectory,
                                                  Name, NameLength,
                                                  FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                                  &nameInfo);
    if (!NT_SUCCESS(status)) {
        return FALSE;
    }
    if (NT_SUCCESS(FltParseFileNameInformation(nameInfo))) {
        protectedDest = BstIsProtectedName(nameInfo);
        if (protectedDest) {
            BstReportTamper(BstTamperFile, PsGetCurrentProcessId(), NULL, 0, &nameInfo->Name);
        }
    }
    FltReleaseFileNameInformation(nameInfo);
    return protectedDest;
}

/* file_rename / file_delete telemetry (reported when requested). */
static VOID BstFileEventSetInformation(_In_ PFLT_CALLBACK_DATA Data, _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                       _In_ FILE_INFORMATION_CLASS InfoClass, _In_opt_ PVOID Buffer)
{
    PFLT_FILE_NAME_INFORMATION source = NULL;
    PFLT_FILE_NAME_INFORMATION target = NULL;
    BOOLEAN isDelete = FALSE;
    BOOLEAN isRename = FALSE;
    HANDLE pid;

    if (!(g_Bst.TelemetryFlags & BST_TEL_FILE) || Data->RequestorMode == KernelMode || Buffer == NULL) {
        return;
    }
    switch (InfoClass) {
    case FileDispositionInformation:
        isDelete = ((PFILE_DISPOSITION_INFORMATION)Buffer)->DeleteFile != FALSE;
        break;
    case FileDispositionInformationEx:
        isDelete = FlagOn(((PFILE_DISPOSITION_INFORMATION_EX)Buffer)->Flags, FILE_DISPOSITION_DELETE);
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
        isRename = TRUE;
        break;
    default:
        return;
    }
    if (!isDelete && !isRename) {
        return;
    }
    pid = (HANDLE)(ULONG_PTR)FltGetRequestorProcessId(Data);
    if (BstIsProtectedPid(pid)) {
        return;
    }
    if (!NT_SUCCESS(FltGetFileNameInformation(Data, FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                              &source))) {
        return;
    }
    if (!NT_SUCCESS(FltParseFileNameInformation(source)) || source->Stream.Length != 0 || BstIsProtectedName(source)) {
        goto Done;
    }
    if (isDelete) {
        BOOLEAN isDirectory = FALSE;
        if (!(NT_SUCCESS(FltIsDirectory(FltObjects->FileObject, FltObjects->Instance, &isDirectory)) && isDirectory)) {
            BstReportFileActivity(BstFileActivityDelete, pid, &source->Name, NULL);
        }
        goto Done;
    }
    {
        PFILE_RENAME_INFORMATION rename = (PFILE_RENAME_INFORMATION)Buffer;
        if (NT_SUCCESS(FltGetDestinationFileNameInformation(FltObjects->Instance, FltObjects->FileObject,
                                                            rename->RootDirectory, rename->FileName,
                                                            rename->FileNameLength,
                                                            FLT_FILE_NAME_NORMALIZED | FLT_FILE_NAME_QUERY_DEFAULT,
                                                            &target))) {
            BstReportFileActivity(BstFileActivityRename, pid, &target->Name, &source->Name);
            FltReleaseFileNameInformation(target);
        }
    }
Done:
    FltReleaseFileNameInformation(source);
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreSetInformation(_Inout_ PFLT_CALLBACK_DATA Data,
                                                             _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                             _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    FILE_INFORMATION_CLASS infoClass = Data->Iopb->Parameters.SetFileInformation.FileInformationClass;
    PVOID buffer = Data->Iopb->Parameters.SetFileInformation.InfoBuffer;
    PFLT_FILE_NAME_INFORMATION nameInfo = NULL;
    BOOLEAN deny = FALSE;
    BOOLEAN isLinkOrRename = FALSE;

    *CompletionContext = NULL;

    if (infoClass == FileEndOfFileInformation || infoClass == FileAllocationInformation) {
        BstScanMarkModified(FltObjects); /* size change invalidates the cached verdict */
    }
    BstFileEventSetInformation(Data, FltObjects, infoClass, buffer);

    switch (infoClass) {
    case FileDispositionInformation:
    case FileDispositionInformationEx:
    case FileEndOfFileInformation:
    case FileAllocationInformation:
        break;
    case FileRenameInformation:
    case FileRenameInformationEx:
    case FileLinkInformation:
    case FileLinkInformationEx:
        isLinkOrRename = TRUE;
        break;
    default:
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }
    if (BstCallerIsExempt(Data)) {
        return FLT_PREOP_SUCCESS_NO_CALLBACK;
    }

    /* Source: is the file being deleted/renamed/truncated one of ours? */
    deny = BstCheckDataName(Data, &nameInfo);
    if (deny) {
        BstReportTamper(BstTamperFile, PsGetCurrentProcessId(), NULL, 0, &nameInfo->Name);
    }
    if (nameInfo != NULL) {
        FltReleaseFileNameInformation(nameInfo);
    }

    /* Destination: is a foreign file being moved/linked into our tree? */
    if (!deny && isLinkOrRename && buffer != NULL) {
        HANDLE root;
        PWSTR name;
        ULONG nameLength;
        if (infoClass == FileRenameInformation || infoClass == FileRenameInformationEx) {
            PFILE_RENAME_INFORMATION rename = (PFILE_RENAME_INFORMATION)buffer;
            root = rename->RootDirectory;
            name = rename->FileName;
            nameLength = rename->FileNameLength;
        } else {
            PFILE_LINK_INFORMATION link = (PFILE_LINK_INFORMATION)buffer;
            root = link->RootDirectory;
            name = link->FileName;
            nameLength = link->FileNameLength;
        }
        deny = BstIsProtectedDestination(Data, FltObjects, root, name, nameLength);
    }

    if (deny) {
        Data->IoStatus.Status = STATUS_ACCESS_DENIED;
        Data->IoStatus.Information = 0;
        return FLT_PREOP_COMPLETE;
    }
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreWrite(_Inout_ PFLT_CALLBACK_DATA Data,
                                                    _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                    _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    UNREFERENCED_PARAMETER(Data);
    *CompletionContext = NULL;
    BstScanMarkModified(FltObjects);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static FLT_PREOP_CALLBACK_STATUS FLTAPI BstPreCleanup(_Inout_ PFLT_CALLBACK_DATA Data,
                                                      _In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                      _Flt_CompletionContext_Outptr_ PVOID *CompletionContext)
{
    *CompletionContext = NULL;
    BstScanPreCleanup(Data, FltObjects);
    return FLT_PREOP_SUCCESS_NO_CALLBACK;
}

static NTSTATUS FLTAPI BstInstanceSetup(_In_ PCFLT_RELATED_OBJECTS FltObjects, _In_ FLT_INSTANCE_SETUP_FLAGS Flags,
                                        _In_ DEVICE_TYPE VolumeDeviceType, _In_ FLT_FILESYSTEM_TYPE VolumeFilesystemType)
{
    UNREFERENCED_PARAMETER(Flags);

    if (VolumeDeviceType != FILE_DEVICE_DISK_FILE_SYSTEM || VolumeFilesystemType == FLT_FSTYPE_RAW) {
        return STATUS_FLT_DO_NOT_ATTACH;
    }
    /* Required for FltCreateSectionForDataScan; without it the agent falls
     * back to reading the file by path. */
    (VOID)FltRegisterForDataScan(FltObjects->Instance);
    g_Bst.Capabilities |= BST_CAP_FILE_FILTER;
    return STATUS_SUCCESS;
}

static NTSTATUS FLTAPI BstInstanceQueryTeardown(_In_ PCFLT_RELATED_OBJECTS FltObjects,
                                                _In_ FLT_INSTANCE_QUERY_TEARDOWN_FLAGS Flags)
{
    UNREFERENCED_PARAMETER(FltObjects);
    UNREFERENCED_PARAMETER(Flags);

    /* Refuse manual detach (fltmc detach) while files are protected. */
    if (g_Bst.ProtectionFlags & BST_PROTECT_FILES) {
        BstReportTamper(BstTamperUnload, PsGetCurrentProcessId(), NULL, 0, NULL);
        return STATUS_FLT_DO_NOT_DETACH;
    }
    return STATUS_SUCCESS;
}

static NTSTATUS FLTAPI BstFilterUnload(_In_ FLT_FILTER_UNLOAD_FLAGS Flags)
{
    if (!FlagOn(Flags, FLTFL_FILTER_UNLOAD_MANDATORY) && g_Bst.ProtectionFlags != 0) {
        BST_ERR("unload refused: protection is enabled (flags 0x%X)", g_Bst.ProtectionFlags);
        BstReportTamper(BstTamperUnload, PsGetCurrentProcessId(), NULL, 0, NULL);
        return STATUS_FLT_DO_NOT_DETACH;
    }

    BST_LOG("unloading");
    BstRegistryShutdown();
    BstObShutdown();
    BstProcessShutdown();
    BstCommShutdown();
    BstTelemetryShutdown();
    BstScanClientDisconnected();      /* contexts must be released before unregistering */
    FltUnregisterFilter(g_Bst.Filter);
    g_Bst.Filter = NULL;
    BstScanShutdown();

    {
        ULONG i;
        for (i = 0; i < g_Bst.ProtectedPathCount; i++) {
            BstFreePathEntry(&g_Bst.ProtectedPaths[i]);
        }
        g_Bst.ProtectedPathCount = 0;
        BstFreePathEntry(&g_Bst.AgentImage);
        BstFreeString(&g_Bst.RegistryPath);
        if (g_Bst.ConfigLockInitialized) {
            ExDeleteResourceLite(&g_Bst.ConfigLock);
            g_Bst.ConfigLockInitialized = FALSE;
        }
    }
    return STATUS_SUCCESS;
}
