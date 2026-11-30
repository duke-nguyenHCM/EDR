/*
 * Bastion Endpoint Security - kernel minifilter
 * Registry self-protection: blocks modification of the product's service
 * keys and configuration key by anyone except the agent and the kernel.
 * This defeats "sc config BastionAgent start= disabled", "sc delete", and
 * direct registry tampering with the driver's Parameters/Instances keys.
 * Reads are never affected.
 */
#include "driver.h"

/* AMSI provider CLSID: keep in sync with BST_AMSI_CLSID_STRING in
   bastion_amsi.h (not included here: it uses user-mode headers). */
#define BST_AMSI_CLSID_W L"{5B3E2A9C-7D41-4F2E-9C3A-6E8B1D0F4A27}"

static EX_CALLBACK_FUNCTION BstRegistryCallback;

static BOOLEAN BstStartsWithInsensitive(_In_ PCUNICODE_STRING Str, _In_ PCWSTR Prefix)
{
    UNICODE_STRING prefix;
    UNICODE_STRING head;

    RtlInitUnicodeString(&prefix, Prefix);
    if (Str->Length < prefix.Length) {
        return FALSE;
    }
    head.Buffer = Str->Buffer;
    head.Length = prefix.Length;
    head.MaximumLength = prefix.Length;
    return RtlEqualUnicodeString(&head, &prefix, TRUE);
}

/* Finds Needle (case-insensitive) such that it is followed by '\' or end of string. */
static BOOLEAN BstContainsComponent(_In_ PCUNICODE_STRING Str, _In_ PCWSTR Needle)
{
    UNICODE_STRING needle;
    UNICODE_STRING window;
    USHORT chars, needleChars, i;

    RtlInitUnicodeString(&needle, Needle);
    chars = Str->Length / sizeof(WCHAR);
    needleChars = needle.Length / sizeof(WCHAR);
    if (chars < needleChars) {
        return FALSE;
    }
    for (i = 0; i + needleChars <= chars; i++) {
        window.Buffer = Str->Buffer + i;
        window.Length = needle.Length;
        window.MaximumLength = needle.Length;
        if (RtlEqualUnicodeString(&window, &needle, TRUE)) {
            if (i + needleChars == chars || Str->Buffer[i + needleChars] == L'\\') {
                return TRUE;
            }
        }
    }
    return FALSE;
}

static BOOLEAN BstIsProtectedKey(_In_ PCUNICODE_STRING Name)
{
    if (Name == NULL || Name->Buffer == NULL) {
        return FALSE;
    }
    if (BstStartsWithInsensitive(Name, L"\\REGISTRY\\MACHINE\\SYSTEM\\")) {
        return BstContainsComponent(Name, L"\\Services\\BastionAgent") ||
               BstContainsComponent(Name, L"\\Services\\BastionDrv");
    }
    if (BstStartsWithInsensitive(Name, L"\\REGISTRY\\MACHINE\\SOFTWARE\\")) {
        /* Product settings and the AMSI provider registration (removing it
           would silently switch off script inspection). */
        return BstContainsComponent(Name, L"\\REGISTRY\\MACHINE\\SOFTWARE\\Bastion") ||
               BstContainsComponent(Name, L"\\Microsoft\\AMSI\\Providers\\" BST_AMSI_CLSID_W) ||
               BstContainsComponent(Name, L"\\Classes\\CLSID\\" BST_AMSI_CLSID_W);
    }
    return FALSE;
}

/* registry_add telemetry: report keys that were actually created. */
static VOID BstObserveCreateKey(_In_ PREG_POST_OPERATION_INFORMATION Post)
{
    PREG_CREATE_KEY_INFORMATION pre;
    PCUNICODE_STRING keyName = NULL;
    ULONG disposition = 0;
    HANDLE pid;

    if (!NT_SUCCESS(Post->Status) || Post->Object == NULL || Post->PreInformation == NULL) {
        return;
    }
    pre = (PREG_CREATE_KEY_INFORMATION)Post->PreInformation;
    __try {
        if (pre->Disposition != NULL) {
            if ((ULONG_PTR)pre->Disposition < (ULONG_PTR)MmUserProbeAddress) {
                ProbeForRead(pre->Disposition, sizeof(ULONG), sizeof(ULONG));
            }
            disposition = *pre->Disposition;
        }
    } __except (EXCEPTION_EXECUTE_HANDLER) {
        return;
    }
    if (disposition != REG_CREATED_NEW_KEY) {
        return;
    }
    pid = PsGetCurrentProcessId();
    if (BstIsProtectedPid(pid)) {
        return;
    }
    if (!NT_SUCCESS(CmCallbackGetKeyObjectIDEx(&g_Bst.CmCookie, Post->Object, NULL, &keyName, 0)) || keyName == NULL) {
        return;
    }
    if (BstIsWatchedRegistryKey(keyName)) {
        BstReportRegistry(BstRegistryCreateKey, pid, keyName, NULL, 0, NULL, 0);
    }
    CmCallbackReleaseKeyObjectIDEx(keyName);
}

static NTSTATUS BstRegistryCallback(_In_ PVOID CallbackContext, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID object = NULL;
    PCUNICODE_STRING keyName = NULL;
    HANDLE currentPid;
    NTSTATUS status;
    BOOLEAN protect = (g_Bst.ProtectionFlags & BST_PROTECT_REGISTRY) != 0;
    BOOLEAN observe = (g_Bst.TelemetryFlags & BST_TEL_REGISTRY) != 0;
    BOOLEAN deny = FALSE;
    BST_REGISTRY_KIND kind = BstRegistrySetValue;
    PCUNICODE_STRING valueName = NULL;
    ULONG valueType = 0;
    PVOID data = NULL;
    ULONG dataSize = 0;

    UNREFERENCED_PARAMETER(CallbackContext);

    if (Argument2 == NULL || (!protect && !observe)) {
        return STATUS_SUCCESS;
    }
    if (ExGetPreviousMode() == KernelMode) {
        return STATUS_SUCCESS;
    }

    /* RegNtPreSetInformationKey is deliberately not filtered: its classes
     * (last-write time, handle tags, WOW64/virtualization flags) cannot change
     * values, keys or security, and advapi32 issues it on plain reads that use
     * KEY_WOW64_64KEY, so filtering it breaks and alerts on legitimate readers. */
    switch (notifyClass) {
    case RegNtPreSetValueKey: {
        PREG_SET_VALUE_KEY_INFORMATION info = (PREG_SET_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        kind = BstRegistrySetValue;
        valueName = info->ValueName;
        valueType = info->Type;
        data = info->Data;
        dataSize = info->DataSize;
        break;
    }
    case RegNtPreDeleteValueKey: {
        PREG_DELETE_VALUE_KEY_INFORMATION info = (PREG_DELETE_VALUE_KEY_INFORMATION)Argument2;
        object = info->Object;
        kind = BstRegistryDeleteValue;
        valueName = info->ValueName;
        break;
    }
    case RegNtPreDeleteKey:
        object = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        kind = BstRegistryDeleteKey;
        break;
    case RegNtPreRenameKey: {
        PREG_RENAME_KEY_INFORMATION info = (PREG_RENAME_KEY_INFORMATION)Argument2;
        object = info->Object;
        kind = BstRegistryRenameKey;
        valueName = info->NewName;
        break;
    }
    case RegNtPreSetKeySecurity:
        object = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
        observe = FALSE;
        break;
    case RegNtPreRestoreKey:
        object = ((PREG_RESTORE_KEY_INFORMATION)Argument2)->Object;
        observe = FALSE;
        break;
    case RegNtPreReplaceKey:
        object = ((PREG_REPLACE_KEY_INFORMATION)Argument2)->Object;
        observe = FALSE;
        break;
    case RegNtPostCreateKeyEx:
        if (observe) {
            BstObserveCreateKey((PREG_POST_OPERATION_INFORMATION)Argument2);
        }
        return STATUS_SUCCESS;
    default:
        return STATUS_SUCCESS;
    }

    currentPid = PsGetCurrentProcessId();
    if (BstIsProtectedPid(currentPid)) {
        return STATUS_SUCCESS;
    }

    status = CmCallbackGetKeyObjectIDEx(&g_Bst.CmCookie, object, NULL, &keyName, 0);
    if (!NT_SUCCESS(status) || keyName == NULL) {
        return STATUS_SUCCESS;
    }
    deny = protect && BstIsProtectedKey(keyName);
    if (deny) {
        BstReportTamper(BstTamperRegistry, currentPid, NULL, 0, keyName);
    } else if (observe && BstIsWatchedRegistryKey(keyName)) {
        BstReportRegistry(kind, currentPid, keyName, valueName, valueType, data, dataSize);
    }
    CmCallbackReleaseKeyObjectIDEx(keyName);
    return deny ? STATUS_ACCESS_DENIED : STATUS_SUCCESS;
}

NTSTATUS BstRegistryInitialize(VOID)
{
    NTSTATUS status;
    UNICODE_STRING altitude;

    RtlInitUnicodeString(&altitude, BST_DRIVER_ALTITUDE);
    status = CmRegisterCallbackEx(BstRegistryCallback, &altitude, g_Bst.DriverObject, NULL,
                                  &g_Bst.CmCookie, NULL);
    if (NT_SUCCESS(status)) {
        g_Bst.CmRegistered = TRUE;
        g_Bst.Capabilities |= BST_CAP_REGISTRY_FILTER;
    } else {
        BST_ERR("CmRegisterCallbackEx failed 0x%08X", status);
    }
    return status;
}

VOID BstRegistryShutdown(VOID)
{
    if (g_Bst.CmRegistered) {
        CmUnRegisterCallback(g_Bst.CmCookie);
        g_Bst.CmRegistered = FALSE;
    }
}
