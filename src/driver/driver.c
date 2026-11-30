/*
 * Bastion Endpoint Security - kernel minifilter
 * Driver entry, configuration and teardown.
 *
 * Configuration lives in HKLM\SYSTEM\CurrentControlSet\Services\BastionDrv\Parameters
 * (written by "bastionctl driver install", protected afterwards):
 *   ProtectedPaths   REG_MULTI_SZ  DOS paths (directories or files) to protect
 *   AgentImage       REG_SZ        DOS path of BastionAgent.exe
 *   TamperProtection REG_DWORD     BST_PROTECT_* flags applied at load
 *   DevMode          REG_DWORD     1 = accept any admin client (development only)
 */
#include "driver.h"

BST_GLOBALS g_Bst;

DRIVER_INITIALIZE DriverEntry;

#ifdef ALLOC_PRAGMA
#pragma alloc_text(INIT, DriverEntry)
#endif

static NTSTATUS BstOpenParametersKey(_In_ ACCESS_MASK Access, _Out_ PHANDLE Key)
{
    NTSTATUS status;
    UNICODE_STRING path;
    OBJECT_ATTRIBUTES oa;
    static const WCHAR suffix[] = L"\\Parameters";
    USHORT length = (USHORT)(g_Bst.RegistryPath.Length + sizeof(suffix));

    *Key = NULL;
    path.Buffer = (PWCH)BstAlloc(length);
    if (path.Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    path.Length = 0;
    path.MaximumLength = length;
    RtlAppendUnicodeStringToString(&path, &g_Bst.RegistryPath);
    RtlAppendUnicodeToString(&path, suffix);

    InitializeObjectAttributes(&oa, &path, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);
    status = ZwOpenKey(Key, Access, &oa);
    BstFree(path.Buffer);
    return status;
}

/* Reads a value into a pool buffer the caller frees with BstFree. */
static NTSTATUS BstQueryValue(_In_ HANDLE Key, _In_ PCWSTR Name, _Outptr_ PKEY_VALUE_PARTIAL_INFORMATION *Info)
{
    NTSTATUS status;
    UNICODE_STRING valueName;
    ULONG length = 0;
    PKEY_VALUE_PARTIAL_INFORMATION info;

    *Info = NULL;
    RtlInitUnicodeString(&valueName, Name);
    status = ZwQueryValueKey(Key, &valueName, KeyValuePartialInformation, NULL, 0, &length);
    if (status != STATUS_BUFFER_TOO_SMALL && status != STATUS_BUFFER_OVERFLOW) {
        return NT_SUCCESS(status) ? STATUS_UNSUCCESSFUL : status;
    }
    if (length == 0 || length > 64 * 1024) {
        return STATUS_INVALID_PARAMETER;
    }
    info = (PKEY_VALUE_PARTIAL_INFORMATION)BstAlloc(length + sizeof(WCHAR));
    if (info == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    status = ZwQueryValueKey(Key, &valueName, KeyValuePartialInformation, info, length, &length);
    if (!NT_SUCCESS(status)) {
        BstFree(info);
        return status;
    }
    *Info = info;
    return STATUS_SUCCESS;
}

static ULONG BstQueryDword(_In_ HANDLE Key, _In_ PCWSTR Name, _In_ ULONG Default)
{
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    ULONG value = Default;

    if (NT_SUCCESS(BstQueryValue(Key, Name, &info))) {
        if (info->Type == REG_DWORD && info->DataLength >= sizeof(ULONG)) {
            value = *(PULONG)info->Data;
        }
        BstFree(info);
    }
    return value;
}

static VOID BstAddProtectedPath(_In_ PCWSTR Path, _In_ ULONG Chars)
{
    UNICODE_STRING dos;
    PBST_PATH_ENTRY entry;
    NTSTATUS status;

    if (g_Bst.ProtectedPathCount >= BST_MAX_PROTECTED_PATHS || Chars < 3 || Chars > 1024) {
        return;
    }
    dos.Buffer = (PWCH)Path;
    dos.Length = (USHORT)(Chars * sizeof(WCHAR));
    dos.MaximumLength = dos.Length;

    entry = &g_Bst.ProtectedPaths[g_Bst.ProtectedPathCount];
    RtlZeroMemory(entry, sizeof(*entry));
    status = BstResolveDosPath(&dos, entry);
    if (entry->Relative.Buffer != NULL) {
        g_Bst.ProtectedPathCount++;
        BST_LOG("protected path %wZ (%s)", &entry->Dos, NT_SUCCESS(status) ? "resolved" : "relative");
    } else {
        BstFreePathEntry(entry);
    }
}

NTSTATUS BstLoadConfiguration(VOID)
{
    NTSTATUS status;
    HANDLE key = NULL;
    PKEY_VALUE_PARTIAL_INFORMATION info = NULL;
    ULONG protection;

    status = BstOpenParametersKey(KEY_READ, &key);
    if (!NT_SUCCESS(status)) {
        BST_ERR("Parameters key missing (0x%08X); defaults applied", status);
        InterlockedExchange(&g_Bst.ProtectionFlags, (LONG)BST_PROTECT_ALL);
        return status;
    }

    protection = BstQueryDword(key, L"TamperProtection", BST_PROTECT_ALL) & BST_PROTECT_ALL;
    InterlockedExchange(&g_Bst.ProtectionFlags, (LONG)protection);
    g_Bst.DevMode = (BOOLEAN)(BstQueryDword(key, L"DevMode", 0) != 0);

    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_Bst.ConfigLock, TRUE);

    if (NT_SUCCESS(BstQueryValue(key, L"ProtectedPaths", &info))) {
        if (info->Type == REG_MULTI_SZ) {
            PCWSTR cursor = (PCWSTR)info->Data;
            PCWSTR end = (PCWSTR)(info->Data + info->DataLength);
            while (cursor < end && *cursor != L'\0') {
                ULONG chars = 0;
                while (cursor + chars < end && cursor[chars] != L'\0') {
                    chars++;
                }
                BstAddProtectedPath(cursor, chars);
                cursor += chars + 1;
            }
        }
        BstFree(info);
        info = NULL;
    }

    if (NT_SUCCESS(BstQueryValue(key, L"AgentImage", &info))) {
        if (info->Type == REG_SZ && info->DataLength >= 4 * sizeof(WCHAR)) {
            UNICODE_STRING image;
            image.Buffer = (PWCH)info->Data;
            image.Length = (USHORT)(info->DataLength - sizeof(WCHAR));
            while (image.Length > 0 && image.Buffer[image.Length / sizeof(WCHAR) - 1] == L'\0') {
                image.Length -= sizeof(WCHAR);
            }
            image.MaximumLength = image.Length;
            BstResolveDosPath(&image, &g_Bst.AgentImage);
        }
        BstFree(info);
        info = NULL;
    }

    ExReleaseResourceLite(&g_Bst.ConfigLock);
    KeLeaveCriticalRegion();
    ZwClose(key);

    BST_LOG("configuration loaded: protection 0x%X, %u protected paths, devmode %u",
            protection, g_Bst.ProtectedPathCount, g_Bst.DevMode);
    return STATUS_SUCCESS;
}

/* Re-resolves drive letters (they may not exist yet when we load at boot). */
VOID BstResolveConfiguredPaths(VOID)
{
    ULONG i;

    KeEnterCriticalRegion();
    ExAcquireResourceExclusiveLite(&g_Bst.ConfigLock, TRUE);
    for (i = 0; i < g_Bst.ProtectedPathCount; i++) {
        if (g_Bst.ProtectedPaths[i].Dos.Buffer != NULL) {
            BstResolveDosPath(&g_Bst.ProtectedPaths[i].Dos, &g_Bst.ProtectedPaths[i]);
        }
    }
    if (g_Bst.AgentImage.Dos.Buffer != NULL) {
        BstResolveDosPath(&g_Bst.AgentImage.Dos, &g_Bst.AgentImage);
    }
    ExReleaseResourceLite(&g_Bst.ConfigLock);
    KeLeaveCriticalRegion();
}

NTSTATUS BstPersistProtectionFlags(_In_ ULONG Flags)
{
    NTSTATUS status;
    HANDLE key = NULL;
    UNICODE_STRING valueName;

    status = BstOpenParametersKey(KEY_SET_VALUE, &key);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    RtlInitUnicodeString(&valueName, L"TamperProtection");
    status = ZwSetValueKey(key, &valueName, 0, REG_DWORD, &Flags, sizeof(Flags));
    ZwClose(key);
    return status;
}

NTSTATUS DriverEntry(_In_ PDRIVER_OBJECT DriverObject, _In_ PUNICODE_STRING RegistryPath)
{
    NTSTATUS status;

    ExInitializeDriverRuntime(DrvRtPoolNxOptIn);

    RtlZeroMemory(&g_Bst, sizeof(g_Bst));
    g_Bst.DriverObject = DriverObject;
    g_Bst.LoadTime = BstNow();
    KeInitializeSpinLock(&g_Bst.TrustLock);
    KeInitializeSpinLock(&g_Bst.QueueLock);
    KeInitializeSpinLock(&g_Bst.RateLock);
    InitializeListHead(&g_Bst.QueueHead);

    status = ExInitializeResourceLite(&g_Bst.ConfigLock);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    g_Bst.ConfigLockInitialized = TRUE;

    status = BstDuplicateString(&g_Bst.RegistryPath, RegistryPath);
    if (!NT_SUCCESS(status)) {
        goto Fail;
    }
    BstLoadConfiguration();
    BstScanInitialize();

    status = FltRegisterFilter(DriverObject, &BstFilterRegistration, &g_Bst.Filter);
    if (!NT_SUCCESS(status)) {
        BST_ERR("FltRegisterFilter failed 0x%08X", status);
        goto Fail;
    }

    status = BstCommInitialize();
    if (!NT_SUCCESS(status)) {
        goto FailFilter;
    }

    /* Telemetry and protection sources are individually optional: a failure
     * degrades capabilities (reported to the agent) instead of failing load. */
    BstProcessInitialize();
    BstTelemetryInitialize();
    BstObInitialize();
    BstRegistryInitialize();

    status = FltStartFiltering(g_Bst.Filter);
    if (!NT_SUCCESS(status)) {
        BST_ERR("FltStartFiltering failed 0x%08X", status);
        BstRegistryShutdown();
        BstObShutdown();
        BstTelemetryShutdown();
        BstProcessShutdown();
        BstCommShutdown();
        goto FailFilter;
    }

    BST_LOG("loaded, version 0x%08X, capabilities 0x%X", BST_DRIVER_VERSION, g_Bst.Capabilities);
    return STATUS_SUCCESS;

FailFilter:
    FltUnregisterFilter(g_Bst.Filter);
    g_Bst.Filter = NULL;
Fail:
    {
        ULONG i;
        for (i = 0; i < g_Bst.ProtectedPathCount; i++) {
            BstFreePathEntry(&g_Bst.ProtectedPaths[i]);
        }
        BstFreePathEntry(&g_Bst.AgentImage);
        BstFreeString(&g_Bst.RegistryPath);
        ExDeleteResourceLite(&g_Bst.ConfigLock);
        g_Bst.ConfigLockInitialized = FALSE;
    }
    return status;
}
