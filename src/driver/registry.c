/*
 * Bastion Endpoint Security - kernel minifilter
 * Registry self-protection: blocks modification of the product's service
 * keys and configuration key by anyone except the agent and the kernel.
 * This defeats "sc config BastionAgent start= disabled", "sc delete", and
 * direct registry tampering with the driver's Parameters/Instances keys.
 * Reads are never affected.
 */
#include "driver.h"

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
        return BstContainsComponent(Name, L"\\REGISTRY\\MACHINE\\SOFTWARE\\Bastion");
    }
    return FALSE;
}

static NTSTATUS BstRegistryCallback(_In_ PVOID CallbackContext, _In_opt_ PVOID Argument1, _In_opt_ PVOID Argument2)
{
    REG_NOTIFY_CLASS notifyClass = (REG_NOTIFY_CLASS)(ULONG_PTR)Argument1;
    PVOID object = NULL;
    PCUNICODE_STRING keyName = NULL;
    HANDLE currentPid;
    NTSTATUS status;
    BOOLEAN deny;

    UNREFERENCED_PARAMETER(CallbackContext);

    if (Argument2 == NULL || !(g_Bst.ProtectionFlags & BST_PROTECT_REGISTRY)) {
        return STATUS_SUCCESS;
    }

    /* RegNtPreSetInformationKey is deliberately not filtered: its classes
     * (last-write time, handle tags, WOW64/virtualization flags) cannot change
     * values, keys or security, and advapi32 issues it on plain reads that use
     * KEY_WOW64_64KEY, so filtering it breaks and alerts on legitimate readers. */
    switch (notifyClass) {
    case RegNtPreSetValueKey:
        object = ((PREG_SET_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteValueKey:
        object = ((PREG_DELETE_VALUE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreDeleteKey:
        object = ((PREG_DELETE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreRenameKey:
        object = ((PREG_RENAME_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreSetKeySecurity:
        object = ((PREG_SET_KEY_SECURITY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreRestoreKey:
        object = ((PREG_RESTORE_KEY_INFORMATION)Argument2)->Object;
        break;
    case RegNtPreReplaceKey:
        object = ((PREG_REPLACE_KEY_INFORMATION)Argument2)->Object;
        break;
    default:
        return STATUS_SUCCESS;
    }

    if (ExGetPreviousMode() == KernelMode) {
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
    deny = BstIsProtectedKey(keyName);
    if (deny) {
        BstReportTamper(BstTamperRegistry, currentPid, NULL, 0, keyName);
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
