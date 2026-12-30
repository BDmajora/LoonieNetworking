/*
 * PROJECT:     LiberNT Dial Utility
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Connects and disconnects network connections of the phonebook
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdarg.h>
#include <stdlib.h>
#include <windef.h>
#include <winbase.h>
#include <winuser.h>
#include <ras.h>
#include <raserror.h>
#include <conutils.h>

#include "resource.h"

static HANDLE Finished;
static DWORD Result;
static RASCONNSTATE Shown;

static
VOID
WINAPI
Progress(
    HRASCONN Connection,
    UINT Message,
    RASCONNSTATE State,
    DWORD Error,
    DWORD ExtendedError)
{
    if (Error)
    {
        Result = Error;
        SetEvent(Finished);
        return;
    }
    if (State > Shown && (State == RASCS_Authenticate || State == RASCS_Projected))
    {
        Shown = State;
        ConResPuts(StdOut, State == RASCS_Authenticate ? IDS_VERIFYING : IDS_REGISTERING);
    }
    if (State == RASCS_Connected)
        SetEvent(Finished);
}

static
int
ShowError(
    _In_ DWORD Error)
{
    WCHAR Text[1024];

    if (RasGetErrorStringW(Error, Text, ARRAYSIZE(Text)) != ERROR_SUCCESS &&
        !FormatMessageW(FORMAT_MESSAGE_FROM_SYSTEM | FORMAT_MESSAGE_IGNORE_INSERTS, NULL, Error, 0, Text, ARRAYSIZE(Text), NULL))
        Text[0] = 0;
    ConResPrintf(StdOut, IDS_ERROR, Error, Text);
    return Error;
}

/* NULL when there are none. The caller frees them */
static
LPRASCONNW
GetConnections(
    _Out_ DWORD *Count)
{
    LPRASCONNW Rows = NULL;
    DWORD Size = sizeof(*Rows), Error;

    do
    {
        free(Rows);
        Rows = calloc(1, Size);
        if (!Rows)
            break;
        Rows->dwSize = sizeof(*Rows);
        Error = RasEnumConnectionsW(Rows, &Size, Count);
    } while (Error == ERROR_BUFFER_TOO_SMALL);
    if (Rows && (Error != ERROR_SUCCESS || !*Count))
    {
        free(Rows);
        Rows = NULL;
    }
    return Rows;
}

static
int
List(VOID)
{
    DWORD Count, i;
    LPRASCONNW Rows = GetConnections(&Count);

    ConResPuts(StdOut, Rows ? IDS_CONNECTED_TO : IDS_NO_CONNECTIONS);
    for (i = 0; Rows && i < Count; i++)
        ConPrintf(StdOut, L"%s\n", Rows[i].szEntryName);
    free(Rows);
    ConResPuts(StdOut, IDS_COMPLETED);
    return 0;
}

/* Everything without a name */
static
int
Disconnect(
    _In_opt_ PCWSTR Name)
{
    DWORD Count, i, Error = ERROR_SUCCESS;
    LPRASCONNW Rows = GetConnections(&Count);
    RASCONNSTATUSW Status = {sizeof(Status)};
    BOOL Found = FALSE;

    for (i = 0; Rows && i < Count; i++)
    {
        if (Name && lstrcmpiW(Name, Rows[i].szEntryName))
            continue;
        Found = TRUE;
        Error = RasHangUpW(Rows[i].hrasconn);
        if (Error != ERROR_SUCCESS)
            break;
        /* The port is free again only when the handle is gone */
        while (RasGetConnectStatusW(Rows[i].hrasconn, &Status) != ERROR_INVALID_HANDLE)
            Sleep(50);
    }
    free(Rows);
    if (Error != ERROR_SUCCESS)
        return ShowError(Error);
    if (!Found)
        ConResPuts(StdOut, IDS_NO_CONNECTIONS);
    ConResPuts(StdOut, IDS_COMPLETED);
    return 0;
}

static
BOOL
ReadPassword(
    _Out_writes_(Size) PWSTR Password,
    _In_ DWORD Size)
{
    HANDLE Input = GetStdHandle(STD_INPUT_HANDLE);
    DWORD Mode, Length = 0;
    BOOL Console = GetConsoleMode(Input, &Mode), Good;

    ConResPuts(StdOut, IDS_PASSWORD);
    if (!Console)
        return FALSE;
    SetConsoleMode(Input, (Mode & ~ENABLE_ECHO_INPUT) | ENABLE_LINE_INPUT | ENABLE_PROCESSED_INPUT);
    Good = ReadConsoleW(Input, Password, Size - 1, &Length, NULL);
    SetConsoleMode(Input, Mode);
    ConPuts(StdOut, L"\n");
    while (Length && (Password[Length - 1] == L'\r' || Password[Length - 1] == L'\n'))
        Length--;
    Password[Length] = 0;
    return Good;
}

static
int
Connect(
    _In_opt_ PCWSTR Phonebook,
    _Inout_ LPRASDIALPARAMSW Params,
    _In_ BOOL HasUser,
    _In_ BOOL Suffix)
{
    RASDIALPARAMSW Saved = {sizeof(Saved)};
    RASDIALEXTENSIONS Extensions = {sizeof(Extensions)};
    HRASCONN Connection = NULL;
    LPRASCONNW Rows;
    BOOL Password, Connected = FALSE;
    DWORD Count, i, Error;

    Rows = GetConnections(&Count);
    for (i = 0; Rows && i < Count; i++)
        Connected |= !lstrcmpiW(Params->szEntryName, Rows[i].szEntryName);
    free(Rows);
    if (Connected)
    {
        ConResPrintf(StdOut, IDS_ALREADY, Params->szEntryName);
        ConResPuts(StdOut, IDS_COMPLETED);
        return 0;
    }

    lstrcpyW(Saved.szEntryName, Params->szEntryName);
    Error = RasGetEntryDialParamsW(Phonebook, &Saved, &Password);
    if (Error != ERROR_SUCCESS)
        return ShowError(Error == ERROR_CANNOT_OPEN_PHONEBOOK ? ERROR_CANNOT_FIND_PHONEBOOK_ENTRY : Error);
    if (!HasUser)
    {
        lstrcpyW(Params->szUserName, Saved.szUserName);
        lstrcpyW(Params->szPassword, Password ? Saved.szPassword : L"");
        if (!Params->szDomain[0])
            lstrcpyW(Params->szDomain, Saved.szDomain);
    }
    SecureZeroMemory(&Saved, sizeof(Saved));
    if (Suffix)
        Extensions.dwfOptions = RDEOPT_UsePrefixSuffix;

    ConResPrintf(StdOut, IDS_CONNECTING, Params->szEntryName);
    Finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!Finished)
        return ShowError(GetLastError());
    Error = RasDialW(&Extensions, Phonebook, Params, 1, Progress, &Connection);
    SecureZeroMemory(Params->szPassword, sizeof(Params->szPassword));
    if (Error == ERROR_SUCCESS)
    {
        WaitForSingleObject(Finished, INFINITE);
        Error = Result;
    }
    if (Error != ERROR_SUCCESS)
    {
        if (Connection)
            RasHangUpW(Connection);
        return ShowError(Error);
    }
    ConResPrintf(StdOut, IDS_SUCCESS, Params->szEntryName);
    ConResPuts(StdOut, IDS_COMPLETED);
    return 0;
}

static
int
Usage(VOID)
{
    ConResPuts(StdOut, IDS_USAGE);
    return 0;
}

/* The value of a switch such as /PHONE:value. FALSE when it is another switch or too long */
static
BOOL
TakeValue(
    _In_ PCWSTR Argument,
    _In_ PCWSTR Switch,
    _Out_writes_(Size) PWSTR Value,
    _In_ SIZE_T Size)
{
    SIZE_T Length = wcslen(Switch);

    if (_wcsnicmp(Argument, Switch, Length) || wcslen(Argument + Length) >= Size)
        return FALSE;
    lstrcpyW(Value, Argument + Length);
    return TRUE;
}

int
wmain(
    int argc,
    WCHAR *argv[])
{
    RASDIALPARAMSW Params = {sizeof(Params)};
    WCHAR Phonebook[MAX_PATH] = L"";
    PCWSTR Names[3], Argument;
    BOOL Leave = FALSE, Suffix = FALSE;
    ULONG Count = 0;
    int i;

    ConInitStdStreams();
    if (argc == 1)
        return List();
    for (i = 1; i < argc; i++)
    {
        Argument = argv[i];
        if (Argument[0] != L'/' && Argument[0] != L'-')
        {
            if (Count == ARRAYSIZE(Names))
                return Usage();
            Names[Count++] = Argument;
            continue;
        }
        Argument++;
        if (!_wcsicmp(Argument, L"DISCONNECT"))
            Leave = TRUE;
        else if (!_wcsicmp(Argument, L"PREFIXSUFFIX"))
            Suffix = TRUE;
        else if (!TakeValue(Argument, L"DOMAIN:", Params.szDomain, ARRAYSIZE(Params.szDomain)) &&
                 !TakeValue(Argument, L"PHONE:", Params.szPhoneNumber, ARRAYSIZE(Params.szPhoneNumber)) &&
                 !TakeValue(Argument, L"CALLBACK:", Params.szCallbackNumber, ARRAYSIZE(Params.szCallbackNumber)) &&
                 !TakeValue(Argument, L"PHONEBOOK:", Phonebook, ARRAYSIZE(Phonebook)))
            return Usage();
    }
    if (Leave)
        return Count > 1 ? Usage() : Disconnect(Count ? Names[0] : NULL);
    if (!Count || wcslen(Names[0]) >= ARRAYSIZE(Params.szEntryName) || (Count > 1 && wcslen(Names[1]) >= ARRAYSIZE(Params.szUserName)) ||
        (Count > 2 && wcslen(Names[2]) >= ARRAYSIZE(Params.szPassword)))
        return Usage();
    lstrcpyW(Params.szEntryName, Names[0]);
    if (Count > 1)
        lstrcpyW(Params.szUserName, Names[1]);
    if (Count > 2 && wcscmp(Names[2], L"*"))
        lstrcpyW(Params.szPassword, Names[2]);
    else if (Count > 2 && !ReadPassword(Params.szPassword, ARRAYSIZE(Params.szPassword)))
        return ShowError(ERROR_INVALID_PARAMETER);
    return Connect(Phonebook[0] ? Phonebook : NULL, &Params, Count > 1, Suffix);
}
