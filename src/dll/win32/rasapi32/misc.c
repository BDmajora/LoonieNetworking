/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Error texts, automatic dialing and what opens a dialog
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

#include <rasdlg.h>

DWORD
APIENTRY
RasGetErrorStringW(
    UINT Error,
    LPWSTR Text,
    DWORD Size)
{
    PCWSTR String;
    INT Length;

    if (!Text || Error < RASBASE || Error > MAXUSHORT)
        return ERROR_INVALID_PARAMETER;
    Length = LoadStringW(Instance, Error, (PWSTR)&String, 0);
    if (Length <= 0)
        return ERROR_INVALID_PARAMETER;
    if ((DWORD)Length >= Size)
        return ERROR_INSUFFICIENT_BUFFER;
    RtlCopyMemory(Text, String, Length * sizeof(WCHAR));
    Text[Length] = 0;
    return NO_ERROR;
}

static
DWORD
EditEntry(
    _In_opt_ HWND Window,
    _In_opt_ PCWSTR Path,
    _In_opt_ PCWSTR Entry)
{
    BOOL (APIENTRY *Dialog)(LPWSTR, LPWSTR, LPRASENTRYDLGW);
    RASENTRYDLGW Parameters = {sizeof(Parameters)};
    HMODULE Library = LoadLibraryW(L"rasdlg.dll");
    DWORD Error = NO_ERROR;

    if (!Library)
        return GetLastError();
    Dialog = (PVOID)GetProcAddress(Library, "RasEntryDlgW");
    Parameters.hwndOwner = Window;
    Parameters.dwFlags = Entry ? 0 : RASEDFLAG_NewEntry;
    if (!Dialog)
        Error = ERROR_PROC_NOT_FOUND;
    else if (!Dialog((PWSTR)Path, (PWSTR)Entry, &Parameters))
        Error = Parameters.dwError ? Parameters.dwError : ERROR_CANCELLED;
    FreeLibrary(Library);
    return Error;
}

DWORD
APIENTRY
RasCreatePhonebookEntryW(
    HWND Window,
    LPCWSTR Path)
{
    return EditEntry(Window, Path, NULL);
}

DWORD
APIENTRY
RasEditPhonebookEntryW(
    HWND Window,
    LPCWSTR Path,
    LPCWSTR Entry)
{
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Found;

    if (!Entry)
        return ERROR_INVALID_PARAMETER;
    Error = PhonebookLocate(Path, Entry, &Phonebook, &Found);
    PhonebookClose(Phonebook);
    return Error == NO_ERROR ? EditEntry(Window, Path, Entry) : Error;
}

DWORD
APIENTRY
RasCreatePhonebookEntryA(
    HWND Window,
    LPCSTR Path)
{
    WCHAR Wide[MAX_PATH];

    if (Path && !MultiByteToWideChar(CP_ACP, 0, Path, -1, Wide, ARRAYSIZE(Wide)))
        return ERROR_CANNOT_OPEN_PHONEBOOK;
    return RasCreatePhonebookEntryW(Window, Path ? Wide : NULL);
}

DWORD
APIENTRY
RasEditPhonebookEntryA(
    HWND Window,
    LPCSTR Path,
    LPCSTR Entry)
{
    WCHAR Wide[MAX_PATH], Name[RAS_MaxEntryName + 1];

    if (!Entry)
        return ERROR_INVALID_PARAMETER;
    if (Path && !MultiByteToWideChar(CP_ACP, 0, Path, -1, Wide, ARRAYSIZE(Wide)))
        return ERROR_CANNOT_OPEN_PHONEBOOK;
    if (!MultiByteToWideChar(CP_ACP, 0, Entry, -1, Name, ARRAYSIZE(Name)))
        return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    return RasEditPhonebookEntryW(Window, Path ? Wide : NULL, Name);
}

/* TODO: automatic dialing. Until then it is off, no address has an entry and nothing can turn it on */

DWORD
APIENTRY
RasGetAutodialEnableA(
    DWORD Location,
    LPBOOL Enabled)
{
    if (!Enabled)
        return ERROR_INVALID_PARAMETER;
    *Enabled = FALSE;
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetAutodialEnableA(
    DWORD Location,
    BOOL Enabled)
{
    return Enabled ? ERROR_RASAUTO_CANNOT_INITIALIZE : NO_ERROR;
}

DWORD
APIENTRY
RasGetAutodialAddressA(
    LPCSTR Address,
    LPDWORD Reserved,
    LPRASAUTODIALENTRYA Entries,
    LPDWORD Size,
    LPDWORD Count)
{
    if (!Address || !Size || !Count)
        return ERROR_INVALID_PARAMETER;
    *Size = *Count = 0;
    return ERROR_FILE_NOT_FOUND;
}

DWORD
APIENTRY
RasSetAutodialAddressA(
    LPCSTR Address,
    DWORD Reserved,
    LPRASAUTODIALENTRYA Entries,
    DWORD Size,
    DWORD Count)
{
    if (!Address)
        return ERROR_INVALID_PARAMETER;
    return Entries ? ERROR_RASAUTO_CANNOT_INITIALIZE : NO_ERROR;
}

DWORD
APIENTRY
RasEnumAutodialAddressesA(
    LPSTR *Addresses,
    LPDWORD Size,
    LPDWORD Count)
{
    if (!Size || !Count)
        return ERROR_INVALID_PARAMETER;
    *Size = *Count = 0;
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetAutodialParamA(
    DWORD Key,
    LPVOID Value,
    LPDWORD Size)
{
    return ERROR_RASAUTO_CANNOT_INITIALIZE;
}

DWORD
APIENTRY
RasSetAutodialParamA(
    DWORD Key,
    LPVOID Value,
    DWORD Size)
{
    return ERROR_RASAUTO_CANNOT_INITIALIZE;
}

DWORD
APIENTRY
RasGetAutodialEnableW(
    DWORD Location,
    LPBOOL Enabled)
{
    if (!Enabled)
        return ERROR_INVALID_PARAMETER;
    *Enabled = FALSE;
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetAutodialEnableW(
    DWORD Location,
    BOOL Enabled)
{
    return Enabled ? ERROR_RASAUTO_CANNOT_INITIALIZE : NO_ERROR;
}

DWORD
APIENTRY
RasGetAutodialAddressW(
    LPCWSTR Address,
    LPDWORD Reserved,
    LPRASAUTODIALENTRYW Entries,
    LPDWORD Size,
    LPDWORD Count)
{
    if (!Address || !Size || !Count)
        return ERROR_INVALID_PARAMETER;
    *Size = *Count = 0;
    return ERROR_FILE_NOT_FOUND;
}

DWORD
APIENTRY
RasSetAutodialAddressW(
    LPCWSTR Address,
    DWORD Reserved,
    LPRASAUTODIALENTRYW Entries,
    DWORD Size,
    DWORD Count)
{
    if (!Address)
        return ERROR_INVALID_PARAMETER;
    return Entries ? ERROR_RASAUTO_CANNOT_INITIALIZE : NO_ERROR;
}

DWORD
APIENTRY
RasEnumAutodialAddressesW(
    LPWSTR *Addresses,
    LPDWORD Size,
    LPDWORD Count)
{
    if (!Size || !Count)
        return ERROR_INVALID_PARAMETER;
    *Size = *Count = 0;
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetAutodialParamW(
    DWORD Key,
    LPVOID Value,
    LPDWORD Size)
{
    return ERROR_RASAUTO_CANNOT_INITIALIZE;
}

DWORD
APIENTRY
RasSetAutodialParamW(
    DWORD Key,
    LPVOID Value,
    DWORD Size)
{
    return ERROR_RASAUTO_CANNOT_INITIALIZE;
}
