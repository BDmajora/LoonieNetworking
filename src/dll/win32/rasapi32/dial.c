/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Dialing and looking at connections
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

#define NDEBUG
#include <debug.h>

typedef struct _DIAL
{
    ULONG Id;
    ULONG Index;
    DWORD NotifierType;
    PVOID Notifier;
    ULONG_PTR CallbackId;
    BOOL Learns;                /* the entry leaves the choice of the protocol open */
    WCHAR Path[MAX_PATH];
    WCHAR Entry[RAS_MaxEntryName + 1];
} DIAL, *PDIAL;

typedef struct _NOTIFICATION
{
    ULONG Id;
    HANDLE Event;
    DWORD Flags;
    ULONG Connected;
    ULONG Disconnected;
} NOTIFICATION, *PNOTIFICATION;

static
DWORD
FromHandle(
    _In_ HRASCONN Handle,
    _Out_ ULONG *Id)
{
    *Id = HANDLE_TO_ID(Handle);
    return *Id ? NO_ERROR : ERROR_INVALID_HANDLE;
}

/* A connection is over for the caller once its thread has nothing more to tell */
static
BOOL
Notify(
    _In_ const DIAL *Dial,
    _In_ const RASRPC_EVENT *Event)
{
    HRASCONN Handle = ID_TO_HANDLE(Dial->Id);

    switch (Dial->NotifierType)
    {
        case 0:
            ((RASDIALFUNC)Dial->Notifier)(WM_RASDIALEVENT, Event->State, Event->Error);
            return TRUE;
        case 1:
            ((RASDIALFUNC1)Dial->Notifier)(Handle, WM_RASDIALEVENT, Event->State, Event->Error, 0);
            return TRUE;
        case 2:
            return ((RASDIALFUNC2)Dial->Notifier)(Dial->CallbackId, 1, Handle, WM_RASDIALEVENT, Event->State, Event->Error, 0) != 0;
    }
    ASSERT(Dial->NotifierType == 0xFFFFFFFF);
    SendMessageW((HWND)Dial->Notifier, WM_RASDIALEVENT, Event->State, Event->Error);
    return TRUE;
}

/* The protocol that worked is the first to try from now on */
static
VOID
Learn(
    _In_ const DIAL *Dial)
{
    RASRPC_STATUS Status;
    PPHONEBOOK Phonebook;
    PENTRY Entry;
    DWORD Error;

    CLIENT_CALL(Error, RasRpcStatus(Binding, Dial->Id, &Status));
    if (Error != NO_ERROR)
        return;
    ASSERT(Status.Protocol == VS_PptpOnly || Status.Protocol == VS_L2tpOnly || Status.Protocol == VS_SstpOnly || Status.Protocol == VS_Ikev2Only);
    PhonebookLock();
    if (PhonebookLocate(Dial->Path, Dial->Entry, &Phonebook, &Entry) == NO_ERROR)
    {
        /* Each *First follows its *Only. Who may not write the phonebook goes without */
        if (EntryNumber(Entry, L"VpnStrategy", VS_Default) != Status.Protocol + 1 && EntrySetNumber(Entry, L"VpnStrategy", Status.Protocol + 1))
            PhonebookSave(Phonebook);
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
}

/* Follows a connection until it stands or has failed */
static
DWORD
Follow(
    _In_ PDIAL Dial)
{
    RASRPC_EVENT Event;
    DWORD Error;

    for (;;)
    {
        CLIENT_CALL(Error, RasRpcEvent(Binding, Dial->Id, Dial->Index, &Event));
        if (Error == WAIT_TIMEOUT)
            continue;
        if (Error != NO_ERROR)
        {
            Event.State = RASCS_Disconnected;
            Event.Error = Error = ERROR_DISCONNECTION;
        }
        if (Event.State == RASCS_Connected && !Event.Error && Dial->Learns)
            Learn(Dial);
        if (Dial->Notifier && !Notify(Dial, &Event))
            Dial->Notifier = NULL;
        if (Event.Error)
            return Event.Error;
        if (Event.State == RASCS_Connected)
            return NO_ERROR;
        Dial->Index++;
    }
}

static
DWORD
WINAPI
DialThread(
    _In_ PVOID Parameter)
{
    PDIAL Dial = Parameter;

    Follow(Dial);
    free(Dial);
    FreeLibraryAndExitThread(GetModuleHandleW(L"rasapi32"), 0);
}

DWORD
APIENTRY
RasDialW(
    LPRASDIALEXTENSIONS Extensions,
    LPCWSTR Path,
    LPRASDIALPARAMSW Parameters,
    DWORD NotifierType,
    LPVOID Notifier,
    LPHRASCONN Handle)
{
    PPHONEBOOK Phonebook;
    RASRPC_DIAL *Request;
    HANDLE Thread;
    HMODULE Module;
    PDIAL Dial;
    PENTRY Entry;
    DWORD Error;

    if (!Parameters || !Handle || (Notifier && NotifierType > 2 && NotifierType != 0xFFFFFFFF))
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    /* TODO: a handle of a connection that is paused goes on with it */
    if (*Handle)
        return ERROR_NO_CONNECTION;

    Request = calloc(1, sizeof(*Request));
    Dial = calloc(1, sizeof(*Dial));
    if (!Request || !Dial)
    {
        free(Request);
        free(Dial);
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    if (Parameters->szEntryName[0])
    {
        Error = PhonebookLocate(Path, Parameters->szEntryName, &Phonebook, &Entry);
        if (Error == NO_ERROR)
        {
            Error = EntryToDial(Phonebook, Entry, Request);
            Dial->Learns = Request->Strategy == VS_Default || Request->Strategy == VS_PptpFirst || Request->Strategy == VS_L2tpFirst ||
                           Request->Strategy == VS_SstpFirst || Request->Strategy == VS_Ikev2First;
            wcscpy(Dial->Path, Phonebook->Path);
            wcscpy(Dial->Entry, Entry->Name);
            PhonebookClose(Phonebook);
        }
    }
    else
    {
        /* A number without an entry is for a modem */
        Error = ERROR_DEVICE_DOES_NOT_EXIST;
    }
    if (Error == NO_ERROR)
    {
        if (Parameters->szPhoneNumber[0])
            wcscpy(Request->Server, Parameters->szPhoneNumber);
        wcscpy(Request->User, Parameters->szUserName);
        wcscpy(Request->Password, Parameters->szPassword);
        wcscpy(Request->Domain, Parameters->szDomain);
        CLIENT_CALL(Error, RasRpcDial(Binding, Request, &Dial->Id, &Dial->Index));
    }
    SecureZeroMemory(Request, sizeof(*Request));
    free(Request);
    if (Error != NO_ERROR)
    {
        free(Dial);
        return Error;
    }

    *Handle = ID_TO_HANDLE(Dial->Id);
    Dial->NotifierType = NotifierType;
    Dial->Notifier = Notifier;
    Dial->CallbackId = Parameters->dwCallbackId;
    if (!Notifier)
    {
        Error = Follow(Dial);
        free(Dial);
        return Error;
    }

    /* The library stays as long as the thread runs its code */
    GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (PCWSTR)DialThread, &Module);
    Thread = CreateThread(NULL, 0, DialThread, Dial, 0, NULL);
    if (!Thread)
    {
        Error = GetLastError();
        RasHangUpW(*Handle);
        *Handle = NULL;
        FreeLibrary(Module);
        free(Dial);
        return Error;
    }
    CloseHandle(Thread);
    return NO_ERROR;
}

DWORD
APIENTRY
RasHangUpW(
    HRASCONN Handle)
{
    DWORD Error;
    ULONG Id;

    Error = FromHandle(Handle, &Id);
    if (Error == NO_ERROR)
        CLIENT_CALL(Error, RasRpcHangUp(Binding, Id));
    return Error;
}

DWORD
APIENTRY
RasEnumConnectionsW(
    LPRASCONNW Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    RASRPC_CONNECTION *List = NULL;
    ULONG Total = 0, i;
    DWORD Error = NO_ERROR, Given;

    if (!Size || !Count)
        return ERROR_INVALID_PARAMETER;
    if (Rows && Rows->dwSize != sizeof(*Rows))
        return ERROR_INVALID_SIZE;
    if (ClientServiceRuns())
        CLIENT_CALL(Error, RasRpcEnumerate(Binding, &Total, &List));
    if (Error != NO_ERROR)
        return Error;
    Given = *Size;
    *Size = Total * sizeof(*Rows);
    *Count = Total;
    if (Total && (!Rows || Given < *Size))
        Error = ERROR_BUFFER_TOO_SMALL;
    for (i = 0; i < Total && Error == NO_ERROR; i++)
    {
        RtlZeroMemory(&Rows[i], sizeof(*Rows));
        Rows[i].dwSize = sizeof(*Rows);
        Rows[i].hrasconn = ID_TO_HANDLE(List[i].Id);
        wcscpy(Rows[i].szEntryName, List[i].Entry);
        wcscpy(Rows[i].szDeviceType, L"VPN");
        wcscpy(Rows[i].szDeviceName, List[i].DeviceName);
        wcsncpy(Rows[i].szPhonebook, List[i].Phonebook, ARRAYSIZE(Rows[i].szPhonebook) - 1);
        Rows[i].dwSubEntry = 1;
        Rows[i].guidEntry = List[i].EntryId;
        Rows[i].dwFlags = List[i].Flags;
        Rows[i].luid.LowPart = (ULONG)List[i].LogonId;
        Rows[i].luid.HighPart = (LONG)(List[i].LogonId >> 32);
        Rows[i].guidCorrelationId = List[i].CorrelationId;
    }
    if (List)
        MIDL_user_free(List);
    return Error;
}

static
DWORD
GetStatus(
    _In_ HRASCONN Handle,
    _Out_ RASRPC_STATUS *Status)
{
    DWORD Error;
    ULONG Id;

    Error = FromHandle(Handle, &Id);
    if (Error == NO_ERROR)
        CLIENT_CALL(Error, RasRpcStatus(Binding, Id, Status));
    return Error;
}

static
VOID
ToEndpoint(
    _In_ const BYTE *Address,
    _Out_ RASTUNNELENDPOINT *Endpoint)
{
    const SOCKADDR_INET *Socket = (const SOCKADDR_INET *)Address;

    RtlZeroMemory(Endpoint, sizeof(*Endpoint));
    if (Socket->si_family == AF_INET)
    {
        Endpoint->dwType = RASTUNNELENDPOINT_IPv4;
        Endpoint->ipv4 = Socket->Ipv4.sin_addr;
    }
    else if (Socket->si_family == AF_INET6)
    {
        Endpoint->dwType = RASTUNNELENDPOINT_IPv6;
        Endpoint->ipv6 = Socket->Ipv6.sin6_addr;
    }
}

DWORD
APIENTRY
RasGetConnectStatusW(
    HRASCONN Handle,
    LPRASCONNSTATUSW Row)
{
    RASRPC_STATUS Status;
    DWORD Error;

    if (!Row)
        return ERROR_INVALID_PARAMETER;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    Error = GetStatus(Handle, &Status);
    if (Error != NO_ERROR)
        return Error == ERROR_NO_CONNECTION ? ERROR_INVALID_HANDLE : Error;
    RtlZeroMemory(Row, sizeof(*Row));
    Row->dwSize = sizeof(*Row);
    Row->rasconnstate = Status.State;
    Row->dwError = Status.Error;
    wcscpy(Row->szDeviceType, RASDT_Vpn);
    wcscpy(Row->szDeviceName, Status.DeviceName);
    wcsncpy(Row->szPhoneNumber, Status.Server, ARRAYSIZE(Row->szPhoneNumber) - 1);
    Row->rasconnsubstate = Status.SubState;
    /* Windows 11 names the ends of an IKEv2 tunnel only */
    if (Status.Protocol == VS_Ikev2Only)
    {
        ToEndpoint(Status.Local, &Row->localEndPoint);
        ToEndpoint(Status.Remote, &Row->remoteEndPoint);
    }
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetConnectionStatistics(
    HRASCONN Handle,
    RAS_STATS *Statistics)
{
    RASRPC_STATUS Status;
    DWORD Error;

    if (!Statistics)
        return ERROR_INVALID_PARAMETER;
    if (Statistics->dwSize != sizeof(*Statistics))
        return ERROR_INVALID_SIZE;
    Error = GetStatus(Handle, &Status);
    if (Error != NO_ERROR)
        return ERROR_NO_CONNECTION;
    RtlZeroMemory(Statistics, sizeof(*Statistics));
    Statistics->dwSize = sizeof(*Statistics);
    Statistics->dwBytesXmited = (DWORD)Status.BytesSent;
    Statistics->dwBytesRcved = (DWORD)Status.BytesReceived;
    Statistics->dwFramesXmited = (DWORD)Status.PacketsSent;
    Statistics->dwFramesRcved = (DWORD)Status.PacketsReceived;
    Statistics->dwBps = (DWORD)min(Status.LinkSpeed, MAXDWORD);
    Statistics->dwConnectDuration = Status.Duration;
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetLinkStatistics(
    HRASCONN Handle,
    DWORD SubEntry,
    RAS_STATS *Statistics)
{
    if (SubEntry != 1)
        return ERROR_INVALID_PARAMETER;
    return RasGetConnectionStatistics(Handle, Statistics);
}

DWORD
APIENTRY
RasClearConnectionStatistics(
    HRASCONN Handle)
{
    DWORD Error;
    ULONG Id;

    if (FromHandle(Handle, &Id) != NO_ERROR)
        return ERROR_PORT_NOT_FOUND;
    CLIENT_CALL(Error, RasRpcClearStatistics(Binding, Id));
    return Error;
}

DWORD
APIENTRY
RasClearLinkStatistics(
    HRASCONN Handle,
    DWORD SubEntry)
{
    return SubEntry == 1 ? RasClearConnectionStatistics(Handle) : ERROR_INVALID_PARAMETER;
}

DWORD
APIENTRY
RasGetSubEntryHandleW(
    HRASCONN Handle,
    DWORD SubEntry,
    LPHRASCONN Result)
{
    RASRPC_STATUS Status;
    DWORD Error;

    if (!Result)
        return ERROR_INVALID_PARAMETER;
    Error = GetStatus(Handle, &Status);
    if (Error != NO_ERROR)
        return ERROR_INVALID_HANDLE;
    if (SubEntry != 1)
        return ERROR_PORT_NOT_FOUND;
    *Result = Handle;
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetSubEntryHandleA(
    HRASCONN Handle,
    DWORD SubEntry,
    LPHRASCONN Result)
{
    return RasGetSubEntryHandleW(Handle, SubEntry, Result);
}

static
DWORD
WINAPI
NotificationThread(
    _In_ PVOID Parameter)
{
    PNOTIFICATION Notification = Parameter;
    ULONG Connected, Disconnected;
    DWORD Error;

    for (;;)
    {
        Connected = Notification->Connected;
        Disconnected = Notification->Disconnected;
        CLIENT_CALL(Error, RasRpcChanges(Binding, Notification->Id, &Connected, &Disconnected));
        if (Error == WAIT_TIMEOUT)
            continue;
        if (Error != NO_ERROR)
            break;
        if ((Connected != Notification->Connected && Notification->Flags & RASCN_Connection) ||
            (Disconnected != Notification->Disconnected && Notification->Flags & RASCN_Disconnection))
            SetEvent(Notification->Event);
        Notification->Connected = Connected;
        Notification->Disconnected = Disconnected;
        if (Notification->Id != RASRPC_ALL && Disconnected)
            break;
    }
    CloseHandle(Notification->Event);
    free(Notification);
    FreeLibraryAndExitThread(GetModuleHandleW(L"rasapi32"), 0);
}

DWORD
APIENTRY
RasConnectionNotificationW(
    HRASCONN Handle,
    HANDLE Event,
    DWORD Flags)
{
    PNOTIFICATION Notification;
    HMODULE Module;
    HANDLE Thread;
    DWORD Error;

    Notification = calloc(1, sizeof(*Notification));
    if (!Notification)
        return ERROR_NOT_ENOUGH_MEMORY;
    Notification->Id = Handle == INVALID_HANDLE_VALUE ? RASRPC_ALL : HANDLE_TO_ID(Handle);
    Notification->Flags = Flags;
    Notification->Connected = Notification->Disconnected = RASRPC_ALL;
    Error = ERROR_PORT_NOT_FOUND;
    if (Notification->Id)
        CLIENT_CALL(Error, RasRpcChanges(Binding, Notification->Id, &Notification->Connected, &Notification->Disconnected));
    /* The program may close its handle while the connection still stands */
    if (Error == NO_ERROR && !DuplicateHandle(GetCurrentProcess(), Event, GetCurrentProcess(), &Notification->Event, 0, FALSE, DUPLICATE_SAME_ACCESS))
        Error = GetLastError();
    if (Error == NO_ERROR)
    {
        GetModuleHandleExW(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS, (PCWSTR)NotificationThread, &Module);
        Thread = CreateThread(NULL, 0, NotificationThread, Notification, 0, NULL);
        if (Thread)
        {
            CloseHandle(Thread);
            return NO_ERROR;
        }
        Error = GetLastError();
        FreeLibrary(Module);
        CloseHandle(Notification->Event);
    }
    free(Notification);
    return Error;
}

DWORD
APIENTRY
RasConnectionNotificationA(
    HRASCONN Handle,
    HANDLE Event,
    DWORD Flags)
{
    return RasConnectionNotificationW(Handle, Event, Flags);
}

static
DWORD
CheckProjection(
    _In_opt_ const DWORD *Row,
    _In_ DWORD Needed,
    _Inout_ DWORD *Size)
{
    DWORD Given = *Size;

    *Size = Needed;
    if (!Row || Given < Needed)
        return ERROR_BUFFER_TOO_SMALL;
    return *Row == Needed ? NO_ERROR : ERROR_INVALID_SIZE;
}

DWORD
APIENTRY
RasGetProjectionInfoW(
    HRASCONN Handle,
    RASPROJECTION Projection,
    LPVOID Row,
    LPDWORD Size)
{
    RASRPC_STATUS Status;
    LPRASPPPIPV6 Ipv6 = Row;
    RASPPPLCPW *Lcp = Row;
    RASPPPCCP *Ccp = Row;
    RASPPPIPW *Ip = Row;
    BOOL Ikev2;
    DWORD Error;

    if (!Size)
        return ERROR_INVALID_PARAMETER;
    Error = GetStatus(Handle, &Status);
    if (Error != NO_ERROR)
        return ERROR_INVALID_HANDLE;
    if (Status.State != RASCS_Connected)
        return ERROR_PROJECTION_NOT_COMPLETE;
    Ikev2 = Status.Protocol == VS_Ikev2Only;

    switch (Projection)
    {
        case RASP_PppIp:
            Error = CheckProjection(Row, sizeof(*Ip), Size);
            if (Error != NO_ERROR)
                return Error;
            RtlZeroMemory(Ip, sizeof(*Ip));
            Ip->dwSize = sizeof(*Ip);
            Ip->dwError = Status.Ipv4Error;
            if (!Status.Ipv4Error)
            {
                RtlIpv4AddressToStringW((const IN_ADDR *)&Status.Address, Ip->szIpAddress);
                RtlIpv4AddressToStringW((const IN_ADDR *)&Status.PeerAddress, Ip->szServerIpAddress);
            }
            return NO_ERROR;

        case RASP_PppIpv6:
            Error = CheckProjection(Row, sizeof(*Ipv6), Size);
            if (Error != NO_ERROR)
                return Error;
            RtlZeroMemory(Ipv6, sizeof(*Ipv6));
            Ipv6->dwSize = sizeof(*Ipv6);
            Ipv6->dwError = Status.Ipv6Error;
            if (!Status.Ipv6Error)
            {
                RtlCopyMemory(Ipv6->bLocalInterfaceIdentifier, Status.InterfaceId, 8);
                RtlCopyMemory(Ipv6->bPeerInterfaceIdentifier, Status.PeerInterfaceId, 8);
            }
            return NO_ERROR;

        case RASP_PppLcp:
            if (Ikev2)
                return ERROR_INVALID_HANDLE;
            Error = CheckProjection(Row, sizeof(*Lcp), Size);
            if (Error != NO_ERROR)
                return Error;
            RtlZeroMemory(Lcp, sizeof(*Lcp));
            Lcp->dwSize = sizeof(*Lcp);
            Lcp->dwServerAuthenticationProtocol = Status.AuthProtocol;
            Lcp->dwServerAuthenticationData = Status.AuthData;
            Lcp->dwServerEapTypeId = Status.EapType;
            Lcp->dwOptions = Status.LcpOptions;
            Lcp->dwServerOptions = Status.PeerLcpOptions;
            MultiByteToWideChar(CP_ACP, 0, Status.Reply, -1, Lcp->szReplyMessage, ARRAYSIZE(Lcp->szReplyMessage));
            return NO_ERROR;

        case RASP_PppCcp:
            if (Ikev2)
                return ERROR_INVALID_HANDLE;
            Error = CheckProjection(Row, sizeof(*Ccp), Size);
            if (Error != NO_ERROR)
                return Error;
            RtlZeroMemory(Ccp, sizeof(*Ccp));
            Ccp->dwSize = sizeof(*Ccp);
            Ccp->dwError = Status.CcpError;
            Ccp->dwCompressionAlgorithm = Ccp->dwServerCompressionAlgorithm = Status.CcpAlgorithm;
            Ccp->dwOptions = Ccp->dwServerOptions = Status.CcpOptions;
            return NO_ERROR;

        default:
            return ERROR_PROTOCOL_NOT_CONFIGURED;
    }
}

DWORD
APIENTRY
RasGetProjectionInfoEx(
    HRASCONN Handle,
    struct _RAS_PROJECTION_INFO *Row,
    LPDWORD Size)
{
    RASPPP_PROJECTION_INFO *Ppp = Row ? &Row->ppp : NULL;
    RASIKEV2_PROJECTION_INFO *Ike = Row ? &Row->ikev2 : NULL;
    RASRPC_STATUS Status;
    DWORD Error, Given, Needed;

    if (!Size)
        return ERROR_INVALID_PARAMETER;
    Error = GetStatus(Handle, &Status);
    if (Error != NO_ERROR)
        return ERROR_INVALID_HANDLE;
    if (Status.State != RASCS_Connected)
        return ERROR_PROJECTION_NOT_COMPLETE;
    Given = *Size;
    Needed = sizeof(*Row);
    if (Status.Protocol == VS_Ikev2Only)
        Needed += Status.Remote[0] == AF_INET ? sizeof(RASIPV4ADDR) : sizeof(RASIPV6ADDR);
    if (!Row || Given < Needed)
    {
        *Size = Needed;
        return ERROR_BUFFER_TOO_SMALL;
    }
    if (Row->version < RASAPIVERSION_500 || Row->version > RASAPIVERSION_601)
        return ERROR_INVALID_PARAMETER;
    RtlZeroMemory((PUCHAR)Row + sizeof(Row->version), sizeof(*Row) - sizeof(Row->version));

    if (Status.Protocol == VS_Ikev2Only)
    {
        Row->type = PROJECTION_INFO_TYPE_IKEv2;
        Ike->dwIPv4NegotiationError = Status.Ipv4Error;
        Ike->ipv4Address.s_addr = Status.Address;
        Ike->ipv4ServerAddress.s_addr = Status.PeerAddress;
        Ike->dwIPv6NegotiationError = Status.Ipv6Error;
        RtlCopyMemory(&Ike->ipv6Address, Status.Address6, 16);
        RtlCopyMemory(&Ike->ipv6ServerAddress, Status.PeerAddress6, 16);
        Ike->dwPrefixLength = 64;
        Ike->dwAuthenticationProtocol = Status.AuthProtocol;
        Ike->dwEapTypeId = Status.EapType;
        Ike->dwFlags = Status.LcpOptions;
        Ike->dwEncryptionMethod = Status.Encryption;
        /* The outer address of the server follows the structure */
        if (Status.Remote[0] == AF_INET)
        {
            Ike->numIPv4ServerAddresses = 1;
            Ike->ipv4ServerAddresses = (RASIPV4ADDR *)(Row + 1);
            RtlCopyMemory(Row + 1, &((const SOCKADDR_IN *)Status.Remote)->sin_addr, sizeof(RASIPV4ADDR));
        }
        else
        {
            Ike->numIPv6ServerAddresses = 1;
            Ike->ipv6ServerAddresses = (RASIPV6ADDR *)(Row + 1);
            RtlCopyMemory(Row + 1, &((const SOCKADDR_IN6 *)Status.Remote)->sin6_addr, sizeof(RASIPV6ADDR));
        }
        return NO_ERROR;
    }
    Row->type = PROJECTION_INFO_TYPE_PPP;
    Ppp->dwIPv4NegotiationError = Status.Ipv4Error;
    Ppp->ipv4Address.s_addr = Status.Address;
    Ppp->ipv4ServerAddress.s_addr = Status.PeerAddress;
    Ppp->dwIPv6NegotiationError = Status.Ipv6Error;
    RtlCopyMemory(Ppp->bInterfaceIdentifier, Status.InterfaceId, 8);
    RtlCopyMemory(Ppp->bServerInterfaceIdentifier, Status.PeerInterfaceId, 8);
    Ppp->dwServerAuthenticationProtocol = Status.AuthProtocol;
    Ppp->dwServerAuthenticationData = Status.AuthData;
    Ppp->dwServerEapTypeId = Status.EapType;
    Ppp->dwLcpOptions = Status.LcpOptions;
    Ppp->dwLcpServerOptions = Status.PeerLcpOptions;
    Ppp->dwCcpError = Status.CcpError;
    Ppp->dwCcpCompressionAlgorithm = Ppp->dwCcpServerCompressionAlgorithm = Status.CcpAlgorithm;
    Ppp->dwCcpOptions = Ppp->dwCcpServerOptions = Status.CcpOptions;
    return NO_ERROR;
}
