/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The functions for programs with ANSI strings
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

#define TO_ANSI(To, From) \
    (WideCharToMultiByte(CP_ACP, 0, (From), -1, (To), sizeof(To), NULL, NULL) ? 0 : ((To)[sizeof(To) - 1] = 0))
#define TO_WIDE(To, From) \
    (MultiByteToWideChar(CP_ACP, 0, (From), -1, (To), ARRAYSIZE(To)) ? 0 : ((To)[ARRAYSIZE(To) - 1] = 0))

typedef struct
{
    WCHAR Text[MAX_PATH + 1];
} NAME;

static
PCWSTR
Widen(
    _In_opt_ PCSTR Text,
    _Out_ NAME *Name)
{
    if (!Text)
        return NULL;
    /* What does not fit is too long for a path and for a name */
    if (!MultiByteToWideChar(CP_ACP, 0, Text, -1, Name->Text, ARRAYSIZE(Name->Text)))
        Name->Text[MAX_PATH] = 0;
    return Name->Text;
}

#define WIDEN(Text, Buffer) Widen(Text, &(Buffer))

/* The numbers of the two kinds of a structure are the same */
#define ENTRY_NUMBERS(Do) \
    Do(dwfOptions) Do(dwCountryID) Do(dwCountryCode) Do(ipaddr) Do(ipaddrDns) Do(ipaddrDnsAlt) Do(ipaddrWins) Do(ipaddrWinsAlt) \
    Do(dwFrameSize) Do(dwfNetProtocols) Do(dwFramingProtocol) Do(dwChannels) Do(dwReserved1) Do(dwReserved2) Do(dwSubEntries) \
    Do(dwDialMode) Do(dwDialExtraPercent) Do(dwDialExtraSampleSeconds) Do(dwHangUpExtraPercent) Do(dwHangUpExtraSampleSeconds) \
    Do(dwIdleDisconnectSeconds) Do(dwType) Do(dwEncryptionType) Do(dwCustomAuthKey) Do(guidId) Do(dwVpnStrategy) Do(dwfOptions2) \
    Do(dwfOptions3) Do(dwTcpWindowSize) Do(dwRedialCount) Do(dwRedialPause) Do(ipv6addrDns) Do(ipv6addrDnsAlt) \
    Do(dwIPv4InterfaceMetric) Do(dwIPv6InterfaceMetric) Do(ipv6addr) Do(dwIPv6PrefixLength) Do(dwNetworkOutageTime) \
    Do(fIsImsConfig) Do(IdiType) Do(IdrType) Do(fDisableIKEv2Fragmentation)
#define ENTRY_STRINGS(Do) \
    Do(szAreaCode) Do(szLocalPhoneNumber) Do(szScript) Do(szAutodialDll) Do(szAutodialFunc) Do(szDeviceType) Do(szDeviceName) \
    Do(szX25PadType) Do(szX25Address) Do(szX25Facilities) Do(szX25UserData) Do(szCustomDialDll) Do(szDnsSuffix) \
    Do(szPrerequisitePbk) Do(szPrerequisiteEntry) Do(szIDi) Do(szIDr)

DWORD
APIENTRY
RasGetEntryPropertiesA(
    LPCSTR Path,
    LPCSTR Entry,
    LPRASENTRYA Row,
    LPDWORD Size,
    LPBYTE DeviceInfo,
    LPDWORD DeviceSize)
{
    DWORD Error, Given, WideSize = sizeof(RASENTRYW);
    NAME PathName, EntryName;
    RASENTRYW Wide;

    if (!Size)
        return ERROR_INVALID_PARAMETER;
    Given = *Size;
    if (Row && Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    *Size = sizeof(*Row);
    Wide.dwSize = sizeof(Wide);
    Error = RasGetEntryPropertiesW(WIDEN(Path, PathName), WIDEN(Entry, EntryName), &Wide, &WideSize, DeviceInfo, DeviceSize);
    if (Error != NO_ERROR)
        return Error;
    if (!Row || Given < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    RtlZeroMemory(Row, sizeof(*Row));
    Row->dwSize = sizeof(*Row);
#define NUMBER(Field) Row->Field = Wide.Field;
#define STRING(Field) TO_ANSI(Row->Field, Wide.Field);
    ENTRY_NUMBERS(NUMBER)
    ENTRY_STRINGS(STRING)
#undef NUMBER
#undef STRING
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetEntryPropertiesA(
    LPCSTR Path,
    LPCSTR Entry,
    LPRASENTRYA Row,
    DWORD Size,
    LPBYTE DeviceInfo,
    DWORD DeviceSize)
{
    NAME PathName, EntryName;
    RASENTRYW Wide;

    if (!Row)
        return ERROR_INVALID_PARAMETER;
    if (Size < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    RtlZeroMemory(&Wide, sizeof(Wide));
    Wide.dwSize = sizeof(Wide);
#define NUMBER(Field) Wide.Field = Row->Field;
#define STRING(Field) TO_WIDE(Wide.Field, Row->Field);
    ENTRY_NUMBERS(NUMBER)
    ENTRY_STRINGS(STRING)
#undef NUMBER
#undef STRING
    return RasSetEntryPropertiesW(WIDEN(Path, PathName), WIDEN(Entry, EntryName), &Wide, sizeof(Wide), DeviceInfo, DeviceSize);
}

DWORD
APIENTRY
RasValidateEntryNameA(
    LPCSTR Path,
    LPCSTR Name)
{
    NAME PathName, EntryName;

    return RasValidateEntryNameW(WIDEN(Path, PathName), WIDEN(Name, EntryName));
}

DWORD
APIENTRY
RasRenameEntryA(
    LPCSTR Path,
    LPCSTR Old,
    LPCSTR New)
{
    NAME PathName, OldName, NewName;

    return RasRenameEntryW(WIDEN(Path, PathName), WIDEN(Old, OldName), WIDEN(New, NewName));
}

DWORD
APIENTRY
RasDeleteEntryA(
    LPCSTR Path,
    LPCSTR Name)
{
    NAME PathName, EntryName;

    return RasDeleteEntryW(WIDEN(Path, PathName), WIDEN(Name, EntryName));
}

/* Enumerations: asks for all rows, then gives what fits */
#define ENUMERATE(WideRow, Call, Convert)                                   \
    WideRow *Wide = NULL;                                                   \
    DWORD Error, Given, WideSize = 0, Total = 0, i;                         \
                                                                            \
    if (!Size || !Count)                                                    \
        return ERROR_INVALID_PARAMETER;                                     \
    if (Rows && Rows->dwSize != sizeof(*Rows))                              \
        return ERROR_INVALID_SIZE;                                          \
    while ((Error = Call) == ERROR_BUFFER_TOO_SMALL)                        \
    {                                                                       \
        free(Wide);                                                         \
        Wide = calloc(1, WideSize);                                         \
        if (!Wide)                                                          \
            return ERROR_NOT_ENOUGH_MEMORY;                                 \
        Wide->dwSize = sizeof(*Wide);                                       \
    }                                                                       \
    if (Error == NO_ERROR)                                                  \
    {                                                                       \
        Given = *Size;                                                      \
        *Size = Total * sizeof(*Rows);                                      \
        *Count = Total;                                                     \
        if (Total && (!Rows || Given < *Size))                              \
            Error = ERROR_BUFFER_TOO_SMALL;                                 \
        for (i = 0; i < Total && Error == NO_ERROR; i++)                    \
        {                                                                   \
            RtlZeroMemory(&Rows[i], sizeof(*Rows));                         \
            Rows[i].dwSize = sizeof(*Rows);                                 \
            Convert                                                         \
        }                                                                   \
    }                                                                       \
    free(Wide);                                                             \
    return Error

DWORD
APIENTRY
RasEnumDevicesA(
    LPRASDEVINFOA Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    if (Rows && Size && Count && Rows->dwSize == sizeof(*Rows) && !*Size)
        return ERROR_INVALID_SIZE;
    ENUMERATE(RASDEVINFOW, RasEnumDevicesW(Wide, &WideSize, &Total),
              TO_ANSI(Rows[i].szDeviceType, Wide[i].szDeviceType);
              TO_ANSI(Rows[i].szDeviceName, Wide[i].szDeviceName););
}

DWORD
APIENTRY
RasEnumEntriesA(
    LPCSTR Reserved,
    LPCSTR Path,
    LPRASENTRYNAMEA Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    NAME PathName;

    ENUMERATE(RASENTRYNAMEW, RasEnumEntriesW(NULL, WIDEN(Path, PathName), Wide, &WideSize, &Total),
              TO_ANSI(Rows[i].szEntryName, Wide[i].szEntryName);
              TO_ANSI(Rows[i].szPhonebookPath, Wide[i].szPhonebookPath);
              Rows[i].dwFlags = Wide[i].dwFlags;);
}

DWORD
APIENTRY
RasEnumConnectionsA(
    LPRASCONNA Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    ENUMERATE(RASCONNW, RasEnumConnectionsW(Wide, &WideSize, &Total),
              Rows[i].hrasconn = Wide[i].hrasconn;
              TO_ANSI(Rows[i].szEntryName, Wide[i].szEntryName);
              TO_ANSI(Rows[i].szDeviceType, Wide[i].szDeviceType);
              TO_ANSI(Rows[i].szDeviceName, Wide[i].szDeviceName);
              TO_ANSI(Rows[i].szPhonebook, Wide[i].szPhonebook);
              Rows[i].dwSubEntry = Wide[i].dwSubEntry;
              Rows[i].guidEntry = Wide[i].guidEntry;
              Rows[i].dwFlags = Wide[i].dwFlags;
              Rows[i].luid = Wide[i].luid;
              Rows[i].guidCorrelationId = Wide[i].guidCorrelationId;);
}

DWORD
APIENTRY
RasGetConnectStatusA(
    HRASCONN Handle,
    LPRASCONNSTATUSA Row)
{
    RASCONNSTATUSW Wide = {sizeof(Wide)};
    DWORD Error;

    if (!Row)
        return ERROR_INVALID_PARAMETER;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    Error = RasGetConnectStatusW(Handle, &Wide);
    if (Error != NO_ERROR)
        return Error;
    Row->rasconnstate = Wide.rasconnstate;
    Row->dwError = Wide.dwError;
    TO_ANSI(Row->szDeviceType, Wide.szDeviceType);
    TO_ANSI(Row->szDeviceName, Wide.szDeviceName);
    TO_ANSI(Row->szPhoneNumber, Wide.szPhoneNumber);
    Row->localEndPoint = Wide.localEndPoint;
    Row->remoteEndPoint = Wide.remoteEndPoint;
    Row->rasconnsubstate = Wide.rasconnsubstate;
    return NO_ERROR;
}

DWORD
APIENTRY
RasHangUpA(
    HRASCONN Handle)
{
    return RasHangUpW(Handle);
}

DWORD
APIENTRY
RasDialA(
    LPRASDIALEXTENSIONS Extensions,
    LPCSTR Path,
    LPRASDIALPARAMSA Parameters,
    DWORD NotifierType,
    LPVOID Notifier,
    LPHRASCONN Handle)
{
    RASDIALPARAMSW Wide = {sizeof(Wide)};
    NAME PathName;
    DWORD Error;

    if (!Parameters)
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    TO_WIDE(Wide.szEntryName, Parameters->szEntryName);
    TO_WIDE(Wide.szPhoneNumber, Parameters->szPhoneNumber);
    TO_WIDE(Wide.szCallbackNumber, Parameters->szCallbackNumber);
    TO_WIDE(Wide.szUserName, Parameters->szUserName);
    TO_WIDE(Wide.szPassword, Parameters->szPassword);
    TO_WIDE(Wide.szDomain, Parameters->szDomain);
    Wide.dwSubEntry = Parameters->dwSubEntry;
    Wide.dwCallbackId = Parameters->dwCallbackId;
    Wide.dwIfIndex = Parameters->dwIfIndex;
    Error = RasDialW(Extensions, WIDEN(Path, PathName), &Wide, NotifierType, Notifier, Handle);
    SecureZeroMemory(&Wide, sizeof(Wide));
    return Error;
}

DWORD
APIENTRY
RasGetEntryDialParamsA(
    LPCSTR Path,
    LPRASDIALPARAMSA Parameters,
    LPBOOL HavePassword)
{
    RASDIALPARAMSW Wide = {sizeof(Wide)};
    NAME PathName;
    DWORD Error;

    if (!Parameters)
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    TO_WIDE(Wide.szEntryName, Parameters->szEntryName);
    Error = RasGetEntryDialParamsW(WIDEN(Path, PathName), &Wide, HavePassword);
    if (Error != NO_ERROR)
        return Error;
    TO_ANSI(Parameters->szPhoneNumber, Wide.szPhoneNumber);
    TO_ANSI(Parameters->szCallbackNumber, Wide.szCallbackNumber);
    TO_ANSI(Parameters->szUserName, Wide.szUserName);
    TO_ANSI(Parameters->szPassword, Wide.szPassword);
    TO_ANSI(Parameters->szDomain, Wide.szDomain);
    Parameters->dwSubEntry = Wide.dwSubEntry;
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetEntryDialParamsA(
    LPCSTR Path,
    LPRASDIALPARAMSA Parameters,
    BOOL RemovePassword)
{
    RASDIALPARAMSW Wide = {sizeof(Wide)};
    NAME PathName;

    if (!Parameters)
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    TO_WIDE(Wide.szEntryName, Parameters->szEntryName);
    TO_WIDE(Wide.szUserName, Parameters->szUserName);
    TO_WIDE(Wide.szDomain, Parameters->szDomain);
    return RasSetEntryDialParamsW(WIDEN(Path, PathName), &Wide, RemovePassword);
}

DWORD
APIENTRY
RasGetCredentialsA(
    LPCSTR Path,
    LPCSTR Name,
    LPRASCREDENTIALSA Credentials)
{
    RASCREDENTIALSW Wide = {sizeof(Wide)};
    NAME PathName, EntryName;
    DWORD Error;

    if (!Credentials)
        return ERROR_INVALID_PARAMETER;
    if (Credentials->dwSize != sizeof(*Credentials))
        return ERROR_INVALID_SIZE;
    Wide.dwMask = Credentials->dwMask;
    Error = RasGetCredentialsW(WIDEN(Path, PathName), WIDEN(Name, EntryName), &Wide);
    if (Error != NO_ERROR)
        return Error;
    Credentials->dwMask = Wide.dwMask;
    TO_ANSI(Credentials->szUserName, Wide.szUserName);
    TO_ANSI(Credentials->szPassword, Wide.szPassword);
    TO_ANSI(Credentials->szDomain, Wide.szDomain);
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetCredentialsA(
    LPCSTR Path,
    LPCSTR Name,
    LPRASCREDENTIALSA Credentials,
    BOOL Clear)
{
    RASCREDENTIALSW Wide = {sizeof(Wide)};
    NAME PathName, EntryName;
    DWORD Error;

    if (!Credentials)
        return ERROR_INVALID_PARAMETER;
    if (Credentials->dwSize != sizeof(*Credentials))
        return ERROR_INVALID_SIZE;
    Wide.dwMask = Credentials->dwMask;
    if (!Clear)
    {
        TO_WIDE(Wide.szUserName, Credentials->szUserName);
        TO_WIDE(Wide.szPassword, Credentials->szPassword);
        TO_WIDE(Wide.szDomain, Credentials->szDomain);
    }
    Error = RasSetCredentialsW(WIDEN(Path, PathName), WIDEN(Name, EntryName), &Wide, Clear);
    SecureZeroMemory(&Wide, sizeof(Wide));
    return Error;
}

DWORD
APIENTRY
RasGetSubEntryPropertiesA(
    LPCSTR Path,
    LPCSTR Name,
    DWORD SubEntry,
    LPRASSUBENTRYA Row,
    LPDWORD Size,
    LPBYTE DeviceInfo,
    LPDWORD DeviceSize)
{
    RASSUBENTRYW Wide = {sizeof(Wide)};
    DWORD Error, Given, WideSize = sizeof(Wide);
    NAME PathName, EntryName;

    if (!Size)
        return ERROR_INVALID_PARAMETER;
    if (Row && Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    Given = *Size;
    *Size = sizeof(*Row);
    Error = RasGetSubEntryPropertiesW(WIDEN(Path, PathName), WIDEN(Name, EntryName), SubEntry, &Wide, &WideSize, DeviceInfo, DeviceSize);
    if (Error != NO_ERROR)
        return Error;
    if (!Row || Given < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    RtlZeroMemory(Row, sizeof(*Row));
    Row->dwSize = sizeof(*Row);
    TO_ANSI(Row->szDeviceType, Wide.szDeviceType);
    TO_ANSI(Row->szDeviceName, Wide.szDeviceName);
    TO_ANSI(Row->szLocalPhoneNumber, Wide.szLocalPhoneNumber);
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetSubEntryPropertiesA(
    LPCSTR Path,
    LPCSTR Name,
    DWORD SubEntry,
    LPRASSUBENTRYA Row,
    DWORD Size,
    LPBYTE DeviceInfo,
    DWORD DeviceSize)
{
    RASSUBENTRYW Wide = {sizeof(Wide)};
    NAME PathName, EntryName;

    if (!Row)
        return ERROR_INVALID_PARAMETER;
    if (Size < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    TO_WIDE(Wide.szDeviceType, Row->szDeviceType);
    TO_WIDE(Wide.szDeviceName, Row->szDeviceName);
    TO_WIDE(Wide.szLocalPhoneNumber, Row->szLocalPhoneNumber);
    return RasSetSubEntryPropertiesW(WIDEN(Path, PathName), WIDEN(Name, EntryName), SubEntry, &Wide, sizeof(Wide), DeviceInfo, DeviceSize);
}

DWORD
APIENTRY
RasDeleteSubEntryA(
    LPCSTR Path,
    LPCSTR Name,
    DWORD SubEntry)
{
    NAME PathName, EntryName;

    return RasDeleteSubEntryW(WIDEN(Path, PathName), WIDEN(Name, EntryName), SubEntry);
}

DWORD
APIENTRY
RasGetCustomAuthDataA(
    LPCSTR Path,
    LPCSTR Name,
    BYTE *Data,
    DWORD *Size)
{
    NAME PathName, EntryName;

    return RasGetCustomAuthDataW(WIDEN(Path, PathName), WIDEN(Name, EntryName), Data, Size);
}

DWORD
APIENTRY
RasSetCustomAuthDataA(
    LPCSTR Path,
    LPCSTR Name,
    BYTE *Data,
    DWORD Size)
{
    NAME PathName, EntryName;

    return RasSetCustomAuthDataW(WIDEN(Path, PathName), WIDEN(Name, EntryName), Data, Size);
}

DWORD
APIENTRY
RasGetErrorStringA(
    UINT Error,
    LPSTR Text,
    DWORD Size)
{
    WCHAR Wide[1024];
    CHAR Ansi[2048];
    DWORD Result;

    if (!Text)
        return ERROR_INVALID_PARAMETER;
    Result = RasGetErrorStringW(Error, Wide, ARRAYSIZE(Wide));
    if (Result != NO_ERROR)
        return Result;
    TO_ANSI(Ansi, Wide);
    if (strlen(Ansi) >= Size)
        return ERROR_INSUFFICIENT_BUFFER;
    strcpy(Text, Ansi);
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetProjectionInfoA(
    HRASCONN Handle,
    RASPROJECTION Projection,
    LPVOID Row,
    LPDWORD Size)
{
    RASPPPLCPW WideLcp = {sizeof(WideLcp)};
    RASPPPIPW WideIp = {sizeof(WideIp)};
    DWORD Error, Given, WideSize;
    RASPPPLCPA *Lcp = Row;
    RASPPPIPA *Ip = Row;

    if (Projection != RASP_PppIp && Projection != RASP_PppLcp)
        return RasGetProjectionInfoW(Handle, Projection, Row, Size);
    if (!Size)
        return ERROR_INVALID_PARAMETER;
    Given = *Size;
    if (Projection == RASP_PppIp)
    {
        WideSize = sizeof(WideIp);
        Error = RasGetProjectionInfoW(Handle, Projection, &WideIp, &WideSize);
        if (Error != NO_ERROR)
            return Error;
        *Size = sizeof(*Ip);
        if (!Ip || Given < sizeof(*Ip))
            return ERROR_BUFFER_TOO_SMALL;
        if (Ip->dwSize != sizeof(*Ip))
            return ERROR_INVALID_SIZE;
        Ip->dwError = WideIp.dwError;
        TO_ANSI(Ip->szIpAddress, WideIp.szIpAddress);
        TO_ANSI(Ip->szServerIpAddress, WideIp.szServerIpAddress);
        Ip->dwOptions = WideIp.dwOptions;
        Ip->dwServerOptions = WideIp.dwServerOptions;
        return NO_ERROR;
    }

    WideSize = sizeof(WideLcp);
    Error = RasGetProjectionInfoW(Handle, Projection, &WideLcp, &WideSize);
    if (Error != NO_ERROR)
        return Error;
    *Size = sizeof(*Lcp);
    if (!Lcp || Given < sizeof(*Lcp))
        return ERROR_BUFFER_TOO_SMALL;
    if (Lcp->dwSize != sizeof(*Lcp))
        return ERROR_INVALID_SIZE;
    RtlZeroMemory(Lcp, sizeof(*Lcp));
    Lcp->dwSize = sizeof(*Lcp);
    Lcp->dwServerAuthenticationProtocol = WideLcp.dwServerAuthenticationProtocol;
    Lcp->dwServerAuthenticationData = WideLcp.dwServerAuthenticationData;
    Lcp->dwServerEapTypeId = WideLcp.dwServerEapTypeId;
    Lcp->dwOptions = WideLcp.dwOptions;
    Lcp->dwServerOptions = WideLcp.dwServerOptions;
    TO_ANSI(Lcp->szReplyMessage, WideLcp.szReplyMessage);
    return NO_ERROR;
}
