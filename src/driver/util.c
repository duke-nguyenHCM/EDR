/*
 * Bastion Endpoint Security - kernel minifilter
 * Small helpers: pool, strings, path resolution and matching.
 */
#include "driver.h"

PVOID BstAlloc(_In_ SIZE_T Size)
{
    /* ExAllocatePoolZero works down-level thanks to POOL_ZERO_DOWN_LEVEL_SUPPORT
     * and ExInitializeDriverRuntime() in DriverEntry. */
    return ExAllocatePoolZero(NonPagedPoolNx, Size, BST_POOL_TAG);
}

VOID BstFree(_In_opt_ PVOID Ptr)
{
    if (Ptr != NULL) {
        ExFreePoolWithTag(Ptr, BST_POOL_TAG);
    }
}

NTSTATUS BstDuplicateString(_Out_ PUNICODE_STRING Dest, _In_ PCUNICODE_STRING Source)
{
    Dest->Length = 0;
    Dest->MaximumLength = 0;
    Dest->Buffer = NULL;
    if (Source == NULL || Source->Length == 0) {
        return STATUS_SUCCESS;
    }
    Dest->Buffer = (PWCH)BstAlloc((SIZE_T)Source->Length + sizeof(WCHAR));
    if (Dest->Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlCopyMemory(Dest->Buffer, Source->Buffer, Source->Length);
    Dest->Length = Source->Length;
    Dest->MaximumLength = Source->Length + sizeof(WCHAR);
    return STATUS_SUCCESS;
}

VOID BstFreeString(_Inout_ PUNICODE_STRING Str)
{
    if (Str->Buffer != NULL) {
        BstFree(Str->Buffer);
    }
    Str->Buffer = NULL;
    Str->Length = 0;
    Str->MaximumLength = 0;
}

LONGLONG BstNow(VOID)
{
    LARGE_INTEGER now;
    KeQuerySystemTime(&now);
    return now.QuadPart;
}

/*
 * Returns the NT image path of a process. The returned string is allocated by
 * SeLocateProcessImageName and must be released with ExFreePool.
 */
NTSTATUS BstGetProcessImageName(_In_ PEPROCESS Process, _Outptr_ PUNICODE_STRING *Name)
{
    *Name = NULL;
    return SeLocateProcessImageName(Process, Name);
}

NTSTATUS BstGetProcessImageNameById(_In_ HANDLE ProcessId, _Outptr_ PUNICODE_STRING *Name)
{
    PEPROCESS process = NULL;
    NTSTATUS status;

    *Name = NULL;
    status = PsLookupProcessByProcessId(ProcessId, &process);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    status = BstGetProcessImageName(process, Name);
    ObDereferenceObject(process);
    return status;
}

/* TRUE if Path equals Prefix or starts with Prefix followed by '\' or ':' (stream). */
BOOLEAN BstIsPathPrefix(_In_ PCUNICODE_STRING Prefix, _In_ PCUNICODE_STRING Path)
{
    UNICODE_STRING head;
    WCHAR next;

    if (Prefix->Length == 0 || Path->Length < Prefix->Length) {
        return FALSE;
    }
    head.Buffer = Path->Buffer;
    head.Length = Prefix->Length;
    head.MaximumLength = Prefix->Length;
    if (!RtlEqualUnicodeString(&head, Prefix, TRUE)) {
        return FALSE;
    }
    if (Path->Length == Prefix->Length) {
        return TRUE;
    }
    next = Path->Buffer[Prefix->Length / sizeof(WCHAR)];
    return (BOOLEAN)(next == L'\\' || next == L':');
}

BOOLEAN BstEndsWithInsensitive(_In_ PCUNICODE_STRING Str, _In_ PCWSTR Suffix)
{
    UNICODE_STRING suffix;
    UNICODE_STRING tail;

    RtlInitUnicodeString(&suffix, Suffix);
    if (Str == NULL || Str->Buffer == NULL || Str->Length < suffix.Length) {
        return FALSE;
    }
    tail.Buffer = (PWCH)((PUCHAR)Str->Buffer + (Str->Length - suffix.Length));
    tail.Length = suffix.Length;
    tail.MaximumLength = suffix.Length;
    return RtlEqualUnicodeString(&tail, &suffix, TRUE);
}

/* Case-insensitive substring search. NeedleLower must already be lower case. */
BOOLEAN BstContainsInsensitive(_In_ PCUNICODE_STRING Str, _In_ PCWSTR NeedleLower)
{
    SIZE_T needleLen = wcslen(NeedleLower);
    SIZE_T hayLen;
    SIZE_T i, j;

    if (Str == NULL || Str->Buffer == NULL || needleLen == 0) {
        return FALSE;
    }
    hayLen = Str->Length / sizeof(WCHAR);
    if (hayLen < needleLen) {
        return FALSE;
    }
    for (i = 0; i + needleLen <= hayLen; i++) {
        for (j = 0; j < needleLen; j++) {
            WCHAR c = Str->Buffer[i + j];
            if (c >= L'A' && c <= L'Z') {
                c = (WCHAR)(c + (L'a' - L'A'));
            }
            if (c != NeedleLower[j]) {
                break;
            }
        }
        if (j == needleLen) {
            return TRUE;
        }
    }
    return FALSE;
}

VOID BstFreePathEntry(_Inout_ PBST_PATH_ENTRY Entry)
{
    BstFreeString(&Entry->Dos);
    BstFreeString(&Entry->Full);
    BstFreeString(&Entry->Relative);
}

static VOID BstTrimTrailingSlash(_Inout_ PUNICODE_STRING Str)
{
    while (Str->Length > 3 * sizeof(WCHAR) &&
           Str->Buffer[(Str->Length / sizeof(WCHAR)) - 1] == L'\\') {
        Str->Length -= sizeof(WCHAR);
    }
}

/*
 * Resolves "C:\Some\Path" into "\Device\HarddiskVolumeN\Some\Path" using the
 * \??\C: symbolic link. Entry->Dos is set (or kept) and Entry->Relative is
 * always populated, so the entry stays usable even if resolution fails
 * (e.g. drive letters not yet assigned early during boot).
 */
NTSTATUS BstResolveDosPath(_In_ PCUNICODE_STRING DosPath, _Inout_ PBST_PATH_ENTRY Entry)
{
    NTSTATUS status;
    UNICODE_STRING dos;
    UNICODE_STRING relative;
    WCHAR linkBuffer[8];
    UNICODE_STRING linkName;
    OBJECT_ATTRIBUTES oa;
    HANDLE linkHandle = NULL;
    WCHAR targetBuffer[128];
    UNICODE_STRING target;
    ULONG returned = 0;
    USHORT fullLength;

    dos = *DosPath;
    BstTrimTrailingSlash(&dos);
    if (dos.Length < 3 * sizeof(WCHAR) || dos.Buffer[1] != L':' || dos.Buffer[2] != L'\\') {
        return STATUS_OBJECT_PATH_SYNTAX_BAD;
    }

    if (Entry->Dos.Buffer == NULL) {
        status = BstDuplicateString(&Entry->Dos, &dos);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }
    if (Entry->Relative.Buffer == NULL) {
        relative.Buffer = dos.Buffer + 2;
        relative.Length = dos.Length - 2 * sizeof(WCHAR);
        relative.MaximumLength = relative.Length;
        status = BstDuplicateString(&Entry->Relative, &relative);
        if (!NT_SUCCESS(status)) {
            return status;
        }
    }

    linkBuffer[0] = L'\\';
    linkBuffer[1] = L'?';
    linkBuffer[2] = L'?';
    linkBuffer[3] = L'\\';
    linkBuffer[4] = dos.Buffer[0];
    linkBuffer[5] = L':';
    linkBuffer[6] = L'\0';
    linkBuffer[7] = L'\0';
    RtlInitUnicodeString(&linkName, linkBuffer);
    InitializeObjectAttributes(&oa, &linkName, OBJ_CASE_INSENSITIVE | OBJ_KERNEL_HANDLE, NULL, NULL);

    status = ZwOpenSymbolicLinkObject(&linkHandle, GENERIC_READ, &oa);
    if (!NT_SUCCESS(status)) {
        return status;
    }
    target.Buffer = targetBuffer;
    target.Length = 0;
    target.MaximumLength = sizeof(targetBuffer);
    status = ZwQuerySymbolicLinkObject(linkHandle, &target, &returned);
    ZwClose(linkHandle);
    if (!NT_SUCCESS(status)) {
        return status;
    }

    fullLength = (USHORT)(target.Length + Entry->Relative.Length);
    BstFreeString(&Entry->Full);
    Entry->Full.Buffer = (PWCH)BstAlloc((SIZE_T)fullLength + sizeof(WCHAR));
    if (Entry->Full.Buffer == NULL) {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    Entry->Full.MaximumLength = fullLength + sizeof(WCHAR);
    Entry->Full.Length = 0;
    RtlAppendUnicodeStringToString(&Entry->Full, &target);
    RtlAppendUnicodeStringToString(&Entry->Full, &Entry->Relative);
    return STATUS_SUCCESS;
}

/*
 * Matches a file/image name against a protected path entry. FullName is the
 * NT name (with volume). RelativeName (optional) is the volume-relative part;
 * when absent it is derived by stripping "\Device\<Volume>".
 */
BOOLEAN BstPathEntryMatches(_In_ const BST_PATH_ENTRY *Entry, _In_ PCUNICODE_STRING FullName,
                            _In_opt_ PCUNICODE_STRING RelativeName)
{
    UNICODE_STRING derived;
    USHORT i, slashes = 0;

    if (Entry->Full.Buffer != NULL) {
        return BstIsPathPrefix(&Entry->Full, FullName);
    }
    if (Entry->Relative.Buffer == NULL) {
        return FALSE;
    }
    if (RelativeName != NULL) {
        return BstIsPathPrefix(&Entry->Relative, RelativeName);
    }
    /* "\Device\HarddiskVolume3\Program Files\..." -> "\Program Files\..." */
    for (i = 0; i < FullName->Length / sizeof(WCHAR); i++) {
        if (FullName->Buffer[i] == L'\\') {
            slashes++;
            if (slashes == 3) {
                derived.Buffer = FullName->Buffer + i;
                derived.Length = FullName->Length - i * sizeof(WCHAR);
                derived.MaximumLength = derived.Length;
                return BstIsPathPrefix(&Entry->Relative, &derived);
            }
        }
    }
    return FALSE;
}
