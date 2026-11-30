/*
 * Bastion Endpoint Security - kernel minifilter
 * Protected process set and object callbacks (handle right stripping).
 *
 * The callbacks run for every process/thread handle opened on the system, so
 * the common path is a lock-free scan of a tiny array and an early return.
 */
#include "driver.h"

static OB_PREOP_CALLBACK_STATUS BstPreProcessHandle(_In_ PVOID Context, _Inout_ POB_PRE_OPERATION_INFORMATION Info);
static OB_PREOP_CALLBACK_STATUS BstPreThreadHandle(_In_ PVOID Context, _Inout_ POB_PRE_OPERATION_INFORMATION Info);

BOOLEAN BstIsProtectedPid(_In_ HANDLE ProcessId)
{
    LONG pid = (LONG)(ULONG_PTR)ProcessId;
    ULONG i;

    if (pid == 0) {
        return FALSE;
    }
    for (i = 0; i < BST_MAX_PROTECTED_PIDS; i++) {
        if (g_Bst.ProtectedPids[i] == pid) {
            return TRUE;
        }
    }
    return FALSE;
}

BOOLEAN BstAddProtectedPid(_In_ HANDLE ProcessId)
{
    LONG pid = (LONG)(ULONG_PTR)ProcessId;
    ULONG i;

    if (pid == 0) {
        return FALSE;
    }
    if (BstIsProtectedPid(ProcessId)) {
        return TRUE;
    }
    for (i = 0; i < BST_MAX_PROTECTED_PIDS; i++) {
        if (InterlockedCompareExchange(&g_Bst.ProtectedPids[i], pid, 0) == 0) {
            return TRUE;
        }
    }
    return FALSE;
}

VOID BstRemoveProtectedPid(_In_ HANDLE ProcessId)
{
    LONG pid = (LONG)(ULONG_PTR)ProcessId;
    ULONG i;

    if (pid == 0) {
        return;
    }
    for (i = 0; i < BST_MAX_PROTECTED_PIDS; i++) {
        InterlockedCompareExchange(&g_Bst.ProtectedPids[i], 0, pid);
    }
}

ULONG BstProtectedPidCount(VOID)
{
    ULONG i, count = 0;
    for (i = 0; i < BST_MAX_PROTECTED_PIDS; i++) {
        if (g_Bst.ProtectedPids[i] != 0) {
            count++;
        }
    }
    return count;
}

static PACCESS_MASK BstDesiredAccess(_In_ POB_PRE_OPERATION_INFORMATION Info, _Out_ PACCESS_MASK Original)
{
    if (Info->Operation == OB_OPERATION_HANDLE_CREATE) {
        *Original = Info->Parameters->CreateHandleInformation.OriginalDesiredAccess;
        return &Info->Parameters->CreateHandleInformation.DesiredAccess;
    }
    *Original = Info->Parameters->DuplicateHandleInformation.OriginalDesiredAccess;
    return &Info->Parameters->DuplicateHandleInformation.DesiredAccess;
}

/* process_access telemetry: handles to watched processes (LSASS) that allow
 * reading or changing their memory or threads. */
static VOID BstObserveProcessAccess(_In_ POB_PRE_OPERATION_INFORMATION Info)
{
    HANDLE targetPid;
    HANDLE sourcePid;
    ACCESS_MASK wanted;

    if (Info->KernelHandle || !(g_Bst.TelemetryFlags & BST_TEL_ACCESS)) {
        return;
    }
    targetPid = PsGetProcessId((PEPROCESS)Info->Object);
    if (!BstIsWatchedPid(targetPid)) {
        return;
    }
    sourcePid = PsGetCurrentProcessId();
    if (sourcePid == targetPid || BstIsProtectedPid(sourcePid)) {
        return;
    }
    wanted = Info->Operation == OB_OPERATION_HANDLE_CREATE
                 ? Info->Parameters->CreateHandleInformation.OriginalDesiredAccess
                 : Info->Parameters->DuplicateHandleInformation.OriginalDesiredAccess;
    if ((wanted & (BST_PROCESS_VM_READ | BST_PROCESS_VM_WRITE | BST_PROCESS_VM_OPERATION |
                   BST_PROCESS_CREATE_THREAD | BST_PROCESS_DUP_HANDLE)) == 0) {
        return;
    }
    BstReportProcessAccess(sourcePid, targetPid, wanted, Info->Operation != OB_OPERATION_HANDLE_CREATE);
}

static OB_PREOP_CALLBACK_STATUS BstPreProcessHandle(_In_ PVOID Context, _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    HANDLE targetPid;
    HANDLE currentPid;
    PACCESS_MASK access;
    ACCESS_MASK original;

    UNREFERENCED_PARAMETER(Context);

    BstObserveProcessAccess(Info);
    if (Info->KernelHandle || !(g_Bst.ProtectionFlags & BST_PROTECT_PROCESS)) {
        return OB_PREOP_SUCCESS;
    }
    targetPid = PsGetProcessId((PEPROCESS)Info->Object);
    if (!BstIsProtectedPid(targetPid)) {
        return OB_PREOP_SUCCESS;
    }
    currentPid = PsGetCurrentProcessId();
    if (currentPid == targetPid || BstIsProtectedPid(currentPid)) {
        return OB_PREOP_SUCCESS;
    }

    access = BstDesiredAccess(Info, &original);
    if ((*access & BST_PROCESS_DENY_MASK) != 0) {
        *access &= ~(ACCESS_MASK)BST_PROCESS_DENY_MASK;
        /* Only report explicit terminate/inject requests; generic
         * PROCESS_ALL_ACCESS opens (task managers, csrss, ...) are routine. */
        if ((original & (BST_PROCESS_TERMINATE | BST_PROCESS_VM_WRITE | BST_PROCESS_CREATE_THREAD)) != 0 &&
            original != PROCESS_ALL_ACCESS && original != MAXIMUM_ALLOWED) {
            BstReportTamper(BstTamperProcessOpen, currentPid, targetPid, original, NULL);
        }
    }
    return OB_PREOP_SUCCESS;
}

static OB_PREOP_CALLBACK_STATUS BstPreThreadHandle(_In_ PVOID Context, _Inout_ POB_PRE_OPERATION_INFORMATION Info)
{
    HANDLE targetPid;
    HANDLE currentPid;
    PACCESS_MASK access;
    ACCESS_MASK original;

    UNREFERENCED_PARAMETER(Context);

    if (Info->KernelHandle || !(g_Bst.ProtectionFlags & BST_PROTECT_PROCESS)) {
        return OB_PREOP_SUCCESS;
    }
    targetPid = PsGetThreadProcessId((PETHREAD)Info->Object);
    if (!BstIsProtectedPid(targetPid)) {
        return OB_PREOP_SUCCESS;
    }
    currentPid = PsGetCurrentProcessId();
    if (currentPid == targetPid || BstIsProtectedPid(currentPid)) {
        return OB_PREOP_SUCCESS;
    }

    access = BstDesiredAccess(Info, &original);
    if ((*access & BST_THREAD_DENY_MASK) != 0) {
        *access &= ~(ACCESS_MASK)BST_THREAD_DENY_MASK;
        if ((original & (BST_THREAD_TERMINATE | BST_THREAD_SET_CONTEXT)) != 0 &&
            original != THREAD_ALL_ACCESS && original != MAXIMUM_ALLOWED) {
            BstReportTamper(BstTamperThreadOpen, currentPid, targetPid, original, NULL);
        }
    }
    return OB_PREOP_SUCCESS;
}

NTSTATUS BstObInitialize(VOID)
{
    NTSTATUS status;
    OB_OPERATION_REGISTRATION operations[2];
    OB_CALLBACK_REGISTRATION registration;

    RtlZeroMemory(operations, sizeof(operations));
    operations[0].ObjectType = PsProcessType;
    operations[0].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[0].PreOperation = BstPreProcessHandle;
    operations[1].ObjectType = PsThreadType;
    operations[1].Operations = OB_OPERATION_HANDLE_CREATE | OB_OPERATION_HANDLE_DUPLICATE;
    operations[1].PreOperation = BstPreThreadHandle;

    RtlZeroMemory(&registration, sizeof(registration));
    registration.Version = OB_FLT_REGISTRATION_VERSION;
    registration.OperationRegistrationCount = ARRAYSIZE(operations);
    RtlInitUnicodeString(&registration.Altitude, BST_DRIVER_ALTITUDE);
    registration.RegistrationContext = NULL;
    registration.OperationRegistration = operations;

    status = ObRegisterCallbacks(&registration, &g_Bst.ObRegistrationHandle);
    if (NT_SUCCESS(status)) {
        g_Bst.Capabilities |= BST_CAP_OB_CALLBACKS;
    } else {
        /* STATUS_ACCESS_DENIED here means the image lacks /INTEGRITYCHECK or a valid signature. */
        BST_ERR("ObRegisterCallbacks failed 0x%08X", status);
        g_Bst.ObRegistrationHandle = NULL;
    }
    return status;
}

VOID BstObShutdown(VOID)
{
    if (g_Bst.ObRegistrationHandle != NULL) {
        ObUnRegisterCallbacks(g_Bst.ObRegistrationHandle);
        g_Bst.ObRegistrationHandle = NULL;
    }
}
