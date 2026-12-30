/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Phonebook files
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

#define NDEBUG
#include <debug.h>

#define MAX_FILE_SIZE (16 * 1024 * 1024)

static HANDLE PhonebookMutex;

/* What Windows 11 writes for a new entry, in its order; other programs read these files */
static const WCHAR EntryTemplate[] =
    L"Encoding=1\0PBVersion=8\0Type=2\0AutoLogon=0\0UseRasCredentials=1\0LowDateTime=0\0HighDateTime=0\0DialParamsUID=0\0Guid=\0"
    L"VpnStrategy=0\0ExcludedProtocols=0\0LcpExtensions=1\0DataEncryption=8\0SwCompression=0\0NegotiateMultilinkAlways=0\0"
    L"SkipDoubleDialDialog=0\0DialMode=0\0OverridePref=15\0RedialAttempts=0\0RedialSeconds=0\0IdleDisconnectSeconds=0\0"
    L"RedialOnLinkFailure=0\0CallbackMode=0\0CustomDialDll=\0CustomDialFunc=\0CustomRasDialDll=\0ForceSecureCompartment=0\0"
    L"DisableIKENameEkuCheck=0\0AuthenticateServer=0\0ShareMsFilePrint=1\0BindMsNetClient=1\0SharedPhoneNumbers=0\0"
    L"GlobalDeviceSettings=0\0PrerequisiteEntry=\0PrerequisitePbk=\0PreferredPort=VPN1-0\0PreferredDevice=\0PreferredBps=0\0"
    L"PreferredHwFlow=0\0PreferredProtocol=0\0PreferredCompression=0\0PreferredSpeaker=0\0PreferredMdmProtocol=0\0"
    L"PreviewUserPw=0\0PreviewDomain=0\0PreviewPhoneNumber=0\0ShowDialingProgress=0\0ShowMonitorIconInTaskBar=0\0"
    L"CustomAuthKey=0\0AuthRestrictions=552\0IpPrioritizeRemote=0\0IpInterfaceMetric=0\0IpHeaderCompression=0\0"
    L"IpAddress=0.0.0.0\0IpDnsAddress=0.0.0.0\0IpDns2Address=0.0.0.0\0IpWinsAddress=0.0.0.0\0IpWins2Address=0.0.0.0\0"
    L"IpAssign=1\0IpNameAssign=1\0IpDnsFlags=0\0IpNBTFlags=1\0TcpWindowSize=0\0UseFlags=2\0IpSecFlags=0\0IpDnsSuffix=\0"
    L"Ipv6Assign=1\0Ipv6Address=::\0Ipv6PrefixLength=0\0Ipv6PrioritizeRemote=0\0Ipv6InterfaceMetric=0\0Ipv6NameAssign=1\0"
    L"Ipv6DnsAddress=::\0Ipv6Dns2Address=::\0Ipv6Prefix=0000000000000000\0Ipv6InterfaceId=0000000000000000\0"
    L"DisableClassBasedDefaultRoute=0\0DisableMobility=0\0NetworkOutageTime=0\0IDI=\0IDR=\0ImsConfig=0\0IdiType=0\0IdrType=0\0"
    L"ProvisionType=0\0PreSharedKey=\0CacheCredentials=0\0NumCustomPolicy=0\0NumEku=0\0UseMachineRootCert=0\0"
    L"Disable_IKEv2_Fragmentation=0\0PlumbIKEv2TSAsRoutes=0\0NumServers=0\0RouteVersion=1\0NumRoutes=0\0NumNrptRules=0\0"
    L"AutoTiggerCapable=0\0NumAppIds=0\0NumClassicAppIds=0\0SecurityDescriptor=\0ApnInfoProviderId=\0ApnInfoUsername=\0"
    L"ApnInfoPassword=\0ApnInfoAccessPoint=\0ApnInfoAuthentication=1\0ApnInfoCompression=0\0DeviceComplianceEnabled=0\0"
    L"DeviceComplianceSsoEnabled=0\0DeviceComplianceSsoEku=\0DeviceComplianceSsoIssuer=\0FlagsSet=0\0Options=0\0"
    L"DisableDefaultDnsSuffixes=0\0NumTrustedNetworks=0\0NumDnsSearchSuffixes=0\0PowershellCreatedProfile=0\0ProxyFlags=0\0"
    L"ProxySettingsModified=0\0ProvisioningAuthority=\0AuthTypeOTP=0\0GREKeyDefined=0\0NumPerAppTrafficFilters=0\0"
    L"AlwaysOnCapable=0\0DeviceTunnel=0\0PrivateNetwork=0\0ManagementApp=\0"
    L"\n\0NETCOMPONENTS=\0ms_msclient=1\0ms_server=1\0"
    L"\n\0MEDIA=rastapi\0Port=VPN1-0\0Device=\0"
    L"\n\0DEVICE=vpn\0PhoneNumber=\0AreaCode=\0CountryCode=0\0CountryID=0\0UseDialingRules=0\0Comment=\0FriendlyName=\0"
    L"LastSelectedPhone=0\0PromoteAlternates=0\0TryNextAlternateOnFail=1\0";

/* Programs of one logon change the same files */
VOID
PhonebookLock(VOID)
{
    HANDLE Mutex = PhonebookMutex;

    if (!Mutex)
    {
        Mutex = CreateMutexW(NULL, FALSE, L"Local\\LiberNT RAS phonebook");
        if (Mutex && InterlockedCompareExchangePointer(&PhonebookMutex, Mutex, NULL))
        {
            CloseHandle(Mutex);
            Mutex = PhonebookMutex;
        }
    }
    if (Mutex)
        WaitForSingleObject(Mutex, INFINITE);
}

VOID
PhonebookUnlock(VOID)
{
    if (PhonebookMutex)
        ReleaseMutex(PhonebookMutex);
}

DWORD
PhonebookPath(
    BOOL AllUsers,
    PWSTR Path)
{
    static const WCHAR Tail[] = L"\\Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk";

    if (!GetEnvironmentVariableW(AllUsers ? L"ProgramData" : L"APPDATA", Path, MAX_PATH - ARRAYSIZE(Tail)))
        return ERROR_CANNOT_OPEN_PHONEBOOK;
    wcscat(Path, Tail);
    return NO_ERROR;
}

static
PLINE
CreateLine(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length)
{
    PLINE Line = malloc(FIELD_OFFSET(LINE, Text[Length + 1]));

    if (!Line)
        return NULL;
    RtlCopyMemory(Line->Text, Text, Length * sizeof(WCHAR));
    Line->Text[Length] = 0;
    Line->Value = wcschr(Line->Text, '=');
    if (Line->Value)
        Line->Value++;
    return Line;
}

VOID
PhonebookRemove(
    PENTRY Entry)
{
    while (!IsListEmpty(&Entry->Lines))
        free(CONTAINING_RECORD(RemoveHeadList(&Entry->Lines), LINE, ListEntry));
    RemoveEntryList(&Entry->ListEntry);
    free(Entry);
}

VOID
PhonebookClose(
    PPHONEBOOK Phonebook)
{
    if (!Phonebook)
        return;
    while (!IsListEmpty(&Phonebook->Entries))
        PhonebookRemove(CONTAINING_RECORD(Phonebook->Entries.Flink, ENTRY, ListEntry));
    free(Phonebook);
}

static
PENTRY
CreateEntry(
    _Inout_ PPHONEBOOK Phonebook,
    _In_reads_(Length) PCWSTR Name,
    _In_ SIZE_T Length)
{
    PENTRY Entry = malloc(sizeof(*Entry));

    if (!Entry)
        return NULL;
    Length = min(Length, RAS_MaxEntryName);
    RtlCopyMemory(Entry->Name, Name, Length * sizeof(WCHAR));
    Entry->Name[Length] = 0;
    InitializeListHead(&Entry->Lines);
    InsertTailList(&Phonebook->Entries, &Entry->ListEntry);
    return Entry;
}

static
DWORD
Parse(
    _Inout_ PPHONEBOOK Phonebook,
    _In_ PCWSTR Text)
{
    PENTRY Entry = NULL;
    PCWSTR End;
    PLINE Line;

    for (; *Text; Text = End)
    {
        End = Text + wcscspn(Text, L"\r\n");
        if (*Text == '[' && End - Text > 2 && End[-1] == ']')
        {
            Entry = CreateEntry(Phonebook, Text + 1, End - Text - 2);
            if (!Entry)
                return ERROR_NOT_ENOUGH_MEMORY;
        }
        else if (Entry)
        {
            Line = CreateLine(Text, End - Text);
            if (!Line)
                return ERROR_NOT_ENOUGH_MEMORY;
            InsertTailList(&Entry->Lines, &Line->ListEntry);
        }
        if (*End == '\r')
            End++;
        if (*End == '\n')
            End++;
    }
    return NO_ERROR;
}

/* A phonebook that does not exist has no entries */
DWORD
PhonebookOpen(
    PCWSTR Path,
    BOOL AllUsers,
    PPHONEBOOK *Result)
{
    PPHONEBOOK Phonebook;
    DWORD Error = NO_ERROR, Read;
    LARGE_INTEGER Size;
    PWSTR Text = NULL;
    PCHAR Data = NULL;
    UINT CodePage;
    ULONG Skip;
    HANDLE File;
    INT Count;

    *Result = NULL;
    if (wcslen(Path) >= MAX_PATH)
        return ERROR_CANNOT_OPEN_PHONEBOOK;
    Phonebook = calloc(1, sizeof(*Phonebook));
    if (!Phonebook)
        return ERROR_NOT_ENOUGH_MEMORY;
    InitializeListHead(&Phonebook->Entries);
    wcscpy(Phonebook->Path, Path);
    Phonebook->AllUsers = AllUsers;

    File = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE, NULL, OPEN_EXISTING, 0, NULL);
    if (File == INVALID_HANDLE_VALUE)
    {
        Error = GetLastError();
        if (Error == ERROR_FILE_NOT_FOUND || Error == ERROR_PATH_NOT_FOUND)
        {
            *Result = Phonebook;
            return NO_ERROR;
        }
        PhonebookClose(Phonebook);
        return ERROR_CANNOT_OPEN_PHONEBOOK;
    }

    if (!GetFileSizeEx(File, &Size) || Size.QuadPart > MAX_FILE_SIZE)
        Error = ERROR_CANNOT_LOAD_PHONEBOOK;
    if (Error == NO_ERROR)
    {
        Data = malloc(Size.LowPart + 1);
        Text = malloc((Size.LowPart + 1) * sizeof(WCHAR));
        if (!Data || !Text)
            Error = ERROR_NOT_ENOUGH_MEMORY;
        else if (!ReadFile(File, Data, Size.LowPart, &Read, NULL))
            Error = ERROR_CANNOT_LOAD_PHONEBOOK;
    }
    CloseHandle(File);
    if (Error == NO_ERROR)
    {
        Data[Read] = 0;
        Skip = Read >= 3 && !memcmp(Data, "\xEF\xBB\xBF", 3) ? 3 : 0;
        /* Old files are in the code page of the system */
        CodePage = Skip || strstr(Data, "Encoding=1") ? CP_UTF8 : CP_ACP;
        Count = Read > Skip ? MultiByteToWideChar(CodePage, 0, Data + Skip, Read - Skip, Text, Read) : 0;
        Text[Count] = 0;
        Error = Parse(Phonebook, Text);
    }
    if (Data)
        SecureZeroMemory(Data, Size.LowPart);
    free(Data);
    free(Text);
    if (Error != NO_ERROR)
    {
        PhonebookClose(Phonebook);
        return Error;
    }
    *Result = Phonebook;
    return NO_ERROR;
}

static
BOOL
WriteText(
    _In_ HANDLE File,
    _In_ PCWSTR Text)
{
    INT Length = WideCharToMultiByte(CP_UTF8, 0, Text, -1, NULL, 0, NULL, NULL);
    PCHAR Data = malloc(Length);
    BOOL Result = FALSE;
    DWORD Count;

    if (Data)
    {
        WideCharToMultiByte(CP_UTF8, 0, Text, -1, Data, Length, NULL, NULL);
        Result = WriteFile(File, Data, Length - 1, &Count, NULL);
        free(Data);
    }
    return Result;
}

/* The new file takes the place of the old one only when it is complete */
DWORD
PhonebookSave(
    PPHONEBOOK Phonebook)
{
    WCHAR Temporary[MAX_PATH + 8], Directory[MAX_PATH];
    PLIST_ENTRY Entry, Line;
    PENTRY Section;
    BOOL Good = TRUE;
    HANDLE File;
    PWSTR Slash;

    wcscpy(Directory, Phonebook->Path);
    Slash = wcsrchr(Directory, '\\');
    if (Slash)
    {
        *Slash = 0;
        SHCreateDirectoryExW(NULL, Directory, NULL);
    }
    _snwprintf(Temporary, ARRAYSIZE(Temporary), L"%s.new", Phonebook->Path);
    File = CreateFileW(Temporary, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    if (File == INVALID_HANDLE_VALUE)
        return ERROR_CANNOT_WRITE_PHONEBOOK;
    for (Entry = Phonebook->Entries.Flink; Entry != &Phonebook->Entries; Entry = Entry->Flink)
    {
        Section = CONTAINING_RECORD(Entry, ENTRY, ListEntry);
        Good = Good && WriteText(File, L"[") && WriteText(File, Section->Name) && WriteText(File, L"]\r\n");
        for (Line = Section->Lines.Flink; Line != &Section->Lines; Line = Line->Flink)
            Good = Good && WriteText(File, CONTAINING_RECORD(Line, LINE, ListEntry)->Text) && WriteText(File, L"\r\n");
    }
    Good = Good && FlushFileBuffers(File);
    CloseHandle(File);
    if (!Good || !MoveFileExW(Temporary, Phonebook->Path, MOVEFILE_REPLACE_EXISTING))
    {
        DeleteFileW(Temporary);
        return ERROR_CANNOT_WRITE_PHONEBOOK;
    }
    return NO_ERROR;
}

PENTRY
PhonebookFind(
    PPHONEBOOK Phonebook,
    PCWSTR Name)
{
    PLIST_ENTRY Entry;

    for (Entry = Phonebook->Entries.Flink; Entry != &Phonebook->Entries; Entry = Entry->Flink)
    {
        if (!_wcsicmp(CONTAINING_RECORD(Entry, ENTRY, ListEntry)->Name, Name))
            return CONTAINING_RECORD(Entry, ENTRY, ListEntry);
    }
    return NULL;
}

PENTRY
PhonebookAdd(
    PPHONEBOOK Phonebook,
    PCWSTR Name)
{
    PENTRY Entry = CreateEntry(Phonebook, Name, wcslen(Name));
    WCHAR Text[33];
    FILETIME Time;
    PCWSTR Next;
    PLINE Line;
    GUID Guid;
    ULONG i;

    if (!Entry)
        return NULL;
    for (Next = EntryTemplate; *Next; Next += wcslen(Next) + 1)
    {
        Line = CreateLine(Next, *Next == '\n' ? 0 : wcslen(Next));
        if (!Line)
        {
            PhonebookRemove(Entry);
            return NULL;
        }
        InsertTailList(&Entry->Lines, &Line->ListEntry);
    }
    /* An empty line stands between two entries */
    Line = CreateLine(L"", 0);
    if (Line)
        InsertTailList(&Entry->Lines, &Line->ListEntry);

    CoCreateGuid(&Guid);
    for (i = 0; i < sizeof(Guid); i++)
        _snwprintf(Text + 2 * i, 3, L"%02X", ((const UCHAR *)&Guid)[i]);
    GetSystemTimeAsFileTime(&Time);
    if (!Line || !EntrySetText(Entry, L"Guid", Text) || !EntrySetNumber(Entry, L"LowDateTime", Time.dwLowDateTime) ||
        !EntrySetNumber(Entry, L"HighDateTime", Time.dwHighDateTime) || !EntrySetNumber(Entry, L"DialParamsUID", GetTickCount() & 0x7FFFFFFF))
    {
        PhonebookRemove(Entry);
        return NULL;
    }
    return Entry;
}

DWORD
PhonebookLocate(
    PCWSTR Path,
    PCWSTR Name,
    PPHONEBOOK *Phonebook,
    PENTRY *Entry)
{
    WCHAR Default[MAX_PATH];
    DWORD Error;
    ULONG i;

    *Entry = NULL;
    *Phonebook = NULL;
    for (i = 0; i < (Path ? 1 : 2); i++)
    {
        if (!Path)
        {
            Error = PhonebookPath(i, Default);
            if (Error != NO_ERROR)
                continue;
        }
        Error = PhonebookOpen(Path ? Path : Default, i, Phonebook);
        if (Error != NO_ERROR)
        {
            if (Path)
                return Error;
            continue;
        }
        *Entry = PhonebookFind(*Phonebook, Name);
        if (*Entry)
            return NO_ERROR;
        PhonebookClose(*Phonebook);
        *Phonebook = NULL;
    }
    return ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
}

/* The keys differ in case only: "Device" is a name and "DEVICE" begins a group */
static
PLINE
FindKey(
    _In_ PENTRY Entry,
    _In_ PCWSTR Key)
{
    SIZE_T Length = wcslen(Key);
    PLIST_ENTRY Item;
    PLINE Line;

    for (Item = Entry->Lines.Flink; Item != &Entry->Lines; Item = Item->Flink)
    {
        Line = CONTAINING_RECORD(Item, LINE, ListEntry);
        if (Line->Value && Line->Value == Line->Text + Length + 1 && !wcsncmp(Line->Text, Key, Length))
            return Line;
    }
    return NULL;
}

PCWSTR
EntryText(
    PENTRY Entry,
    PCWSTR Key)
{
    PLINE Line = FindKey(Entry, Key);

    return Line ? Line->Value : L"";
}

ULONG
EntryNumber(
    PENTRY Entry,
    PCWSTR Key,
    ULONG Default)
{
    PLINE Line = FindKey(Entry, Key);

    if (!Line || !*Line->Value)
        return Default;
    return *Line->Value == '-' ? (ULONG)wcstol(Line->Value, NULL, 10) : wcstoul(Line->Value, NULL, 10);
}

GUID
EntryGuid(
    PENTRY Entry)
{
    PCWSTR Text = EntryText(Entry, L"Guid");
    GUID Guid = {0};
    WCHAR Byte[3] = {0};
    ULONG i;

    if (wcslen(Text) == 2 * sizeof(Guid))
    {
        for (i = 0; i < sizeof(Guid); i++)
        {
            Byte[0] = Text[2 * i];
            Byte[1] = Text[2 * i + 1];
            ((PUCHAR)&Guid)[i] = (UCHAR)wcstoul(Byte, NULL, 16);
        }
    }
    return Guid;
}

BOOL
EntrySetText(
    PENTRY Entry,
    PCWSTR Key,
    PCWSTR Value)
{
    SIZE_T Length = wcslen(Key) + 1 + wcslen(Value);
    PLINE Old = FindKey(Entry, Key), Line;
    PLIST_ENTRY Item;
    PWSTR Text = malloc((Length + 1) * sizeof(WCHAR));

    if (!Text)
        return FALSE;
    wcscpy(Text, Key);
    wcscat(Text, L"=");
    wcscat(Text, Value);
    /* A value cannot begin a line of its own */
    Length = wcscspn(Text, L"\r\n");
    Line = CreateLine(Text, Length);
    free(Text);
    if (!Line)
        return FALSE;
    if (Old)
    {
        InsertTailList(&Old->ListEntry, &Line->ListEntry);
        RemoveEntryList(&Old->ListEntry);
        free(Old);
        return TRUE;
    }
    /* Before the groups */
    for (Item = Entry->Lines.Flink; Item != &Entry->Lines && CONTAINING_RECORD(Item, LINE, ListEntry)->Text[0]; Item = Item->Flink);
    InsertTailList(Item, &Line->ListEntry);
    return TRUE;
}

BOOL
EntrySetNumber(
    PENTRY Entry,
    PCWSTR Key,
    ULONG Value)
{
    WCHAR Text[16];

    _snwprintf(Text, ARRAYSIZE(Text), L"%ld", (LONG)Value);
    return EntrySetText(Entry, Key, Text);
}
