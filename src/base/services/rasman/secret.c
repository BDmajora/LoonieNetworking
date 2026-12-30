/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Saved passwords, kept as secrets of the Local Security Authority
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#include <ntsecapi.h>
#include <sddl.h>

#define SECRET_VERSION 1

typedef struct _SECRET
{
    ULONG Version;
    ULONG Mask;                 /* RASCM_* */
    WCHAR User[257];
    WCHAR Password[257];
    WCHAR Domain[257];
    WCHAR PreSharedKey[257];
} SECRET, *PSECRET;

/* Without an owner it is what an administrator saved for everybody */
static
DWORD
OpenSecret(
    _In_opt_ PSID Owner,
    _In_ const GUID *Entry,
    _Out_writes_(Count) PWSTR Name,
    _In_ ULONG Count,
    _Out_ LSA_HANDLE *Policy)
{
    LSA_OBJECT_ATTRIBUTES Attributes = {sizeof(Attributes)};
    PWSTR Sid = NULL;

    if (Owner && !ConvertSidToStringSidW(Owner, &Sid))
        return GetLastError();
    _snwprintf(Name, Count, L"RasEntry!%s!%08lX%04X%04X%02X%02X%02X%02X%02X%02X%02X%02X", Sid ? Sid : L"Default", Entry->Data1, Entry->Data2, Entry->Data3,
               Entry->Data4[0], Entry->Data4[1], Entry->Data4[2], Entry->Data4[3], Entry->Data4[4], Entry->Data4[5], Entry->Data4[6], Entry->Data4[7]);
    Name[Count - 1] = 0;
    LocalFree(Sid);
    return LsaNtStatusToWinError(LsaOpenPolicy(NULL, &Attributes, POLICY_CREATE_SECRET | POLICY_GET_PRIVATE_INFORMATION, Policy));
}

static
DWORD
WriteSecret(
    _In_opt_ PSID Owner,
    _In_ const GUID *Entry,
    _In_opt_ const SECRET *Secret)
{
    LSA_UNICODE_STRING Name, Value;
    LSA_HANDLE Policy;
    WCHAR Text[256];
    DWORD Error;

    Error = OpenSecret(Owner, Entry, Text, ARRAYSIZE(Text), &Policy);
    if (Error != ERROR_SUCCESS)
        return Error;
    RtlInitUnicodeString((PUNICODE_STRING)&Name, Text);
    C_ASSERT(sizeof(*Secret) <= MAXUSHORT);
    Value.Buffer = (PWSTR)Secret;
    Value.Length = Value.MaximumLength = sizeof(*Secret);
    Error = LsaNtStatusToWinError(LsaStorePrivateData(Policy, &Name, Secret ? &Value : NULL));
    LsaClose(Policy);
    return !Secret && Error == ERROR_FILE_NOT_FOUND ? ERROR_SUCCESS : Error;
}

static
BOOL
ReadSecret(
    _In_opt_ PSID Owner,
    _In_ const GUID *Entry,
    _Out_ PSECRET Secret)
{
    LSA_UNICODE_STRING Name, *Value = NULL;
    LSA_HANDLE Policy;
    WCHAR Text[256];
    BOOL Found = FALSE;

    RtlZeroMemory(Secret, sizeof(*Secret));
    if (OpenSecret(Owner, Entry, Text, ARRAYSIZE(Text), &Policy) != ERROR_SUCCESS)
        return FALSE;
    RtlInitUnicodeString((PUNICODE_STRING)&Name, Text);
    if (LsaRetrievePrivateData(Policy, &Name, &Value) == STATUS_SUCCESS && Value)
    {
        if (Value->Length == sizeof(*Secret))
        {
            RtlCopyMemory(Secret, Value->Buffer, sizeof(*Secret));
            Found = Secret->Version == SECRET_VERSION;
        }
        SecureZeroMemory(Value->Buffer, Value->Length);
        LsaFreeMemory(Value);
    }
    LsaClose(Policy);
    if (!Found)
        RtlZeroMemory(Secret, sizeof(*Secret));
    return Found;
}

DWORD
SecretSet(
    PSID Caller,
    BOOL Administrator,
    const GUID *Entry,
    const RASRPC_CREDENTIALS *Credentials,
    BOOL Clear)
{
    ULONG Mask = Credentials->Mask;
    SECRET Secret;
    PSID Owner = Mask & RASCM_DefaultCreds ? NULL : Caller;
    DWORD Error;

    if (Mask & RASCM_DefaultCreds && !Administrator)
        return ERROR_ACCESS_DENIED;
    ReadSecret(Owner, Entry, &Secret);
    Secret.Version = SECRET_VERSION;
    if (Mask & RASCM_UserName)
        wcscpy(Secret.User, Clear ? L"" : Credentials->User);
    if (Mask & RASCM_Domain)
        wcscpy(Secret.Domain, Clear ? L"" : Credentials->Domain);
    /* The stars stand for what is saved already */
    if (Mask & RASCM_Password && (Clear || wcscmp(Credentials->Password, RASRPC_HIDDEN)))
        wcscpy(Secret.Password, Clear ? L"" : Credentials->Password);
    if (Mask & RASCM_PreSharedKey && (Clear || wcscmp(Credentials->Password, RASRPC_HIDDEN)))
        wcscpy(Secret.PreSharedKey, Clear ? L"" : Credentials->Password);
    Mask &= RASCM_UserName | RASCM_Password | RASCM_Domain | RASCM_PreSharedKey;
    Secret.Mask = Clear ? Secret.Mask & ~Mask : Secret.Mask | Mask;
    if (Clear && !Secret.Mask && !(Credentials->Mask & RASRPC_CREDENTIALS_EXIST))
        Error = WriteSecret(Owner, Entry, NULL);
    else
        Error = WriteSecret(Owner, Entry, &Secret);
    SecureZeroMemory(&Secret, sizeof(Secret));
    return Error;
}

DWORD
SecretGet(
    PSID Caller,
    const GUID *Entry,
    RASRPC_CREDENTIALS *Credentials)
{
    const ULONG Logon = RASCM_UserName | RASCM_Password | RASCM_Domain;
    ULONG Mask = Credentials->Mask;
    SECRET Secret;

    RtlZeroMemory(Credentials, sizeof(*Credentials));
    if (!ReadSecret(Mask & RASCM_DefaultCreds ? NULL : Caller, Entry, &Secret))
        return NO_ERROR;
    Credentials->Mask = Secret.Mask & Mask & (Logon | RASCM_PreSharedKey);
    if (Mask & Logon)
        Credentials->Mask |= RASRPC_CREDENTIALS_EXIST;
    if (Credentials->Mask & RASCM_UserName)
        wcscpy(Credentials->User, Secret.User);
    if (Credentials->Mask & RASCM_Domain)
        wcscpy(Credentials->Domain, Secret.Domain);
    if (Credentials->Mask & (RASCM_Password | RASCM_PreSharedKey))
        wcscpy(Credentials->Password, RASRPC_HIDDEN);
    SecureZeroMemory(&Secret, sizeof(Secret));
    return NO_ERROR;
}

/* Puts the saved values where the program that dials passed only the stars */
VOID
SecretFill(
    PSID Caller,
    RASRPC_DIAL *Dial)
{
    SECRET Mine, Shared;

    ReadSecret(Caller, &Dial->EntryId, &Mine);
    ReadSecret(NULL, &Dial->EntryId, &Shared);
    if (!wcscmp(Dial->Password, RASRPC_HIDDEN))
        wcscpy(Dial->Password, Mine.Mask & RASCM_Password ? Mine.Password : Shared.Password);
    wcscpy(Dial->PreSharedKey, Mine.Mask & RASCM_PreSharedKey ? Mine.PreSharedKey : Shared.PreSharedKey);
    SecureZeroMemory(&Mine, sizeof(Mine));
    SecureZeroMemory(&Shared, sizeof(Shared));
}
