/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The connections: their threads, what they report and who may see them
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

/* How long a call waits for news before the client asks again; a client that died is noticed then */
#define WAIT_FOR_NEWS 30000

/* How long the events of a connection that is over can still be read */
#define KEEP_EVENTS 60000

static CRITICAL_SECTION ConnectionLock;
static CONDITION_VARIABLE ConnectionNews;
static LIST_ENTRY Connections;
static LIST_ENTRY PastConnections;
static ULONG NextId = 1;
static ULONG ConnectedCount;
static ULONG DisconnectedCount;
static BOOL Stopping;

BOOL
ConnectionInitialize(VOID)
{
    InitializeCriticalSection(&ConnectionLock);
    InitializeConditionVariable(&ConnectionNews);
    InitializeListHead(&Connections);
    InitializeListHead(&PastConnections);
    Stopping = FALSE;
    return TRUE;
}

static
VOID
Dereference(
    _In_ PCONNECTION Connection)
{
    LONG References = InterlockedDecrement(&Connection->References);

    ASSERT(References >= 0);
    if (References)
        return;
    ASSERT(!Connection->Tunnel.Devices);
    if (Connection->Thread)
        CloseHandle(Connection->Thread);
    if (Connection->Stop)
        CloseHandle(Connection->Stop);
    free(Connection->Owner);
    SecureZeroMemory(Connection, sizeof(*Connection));
    free(Connection);
}

/* Lock held */
static
PCONNECTION
FindIn(
    _In_ PLIST_ENTRY List,
    _In_ ULONG Id)
{
    PCONNECTION Connection;
    PLIST_ENTRY Entry;

    for (Entry = List->Flink; Entry != List; Entry = Entry->Flink)
    {
        Connection = CONTAINING_RECORD(Entry, CONNECTION, ListEntry);
        if (Connection->Id == Id)
            return Connection;
    }
    return NULL;
}

/* Lock held */
static
PCONNECTION
Find(
    _In_ ULONG Id)
{
    return FindIn(&Connections, Id);
}

/* Lock held. Nobody finds the connection any more, but the program that dialed may not have read all events yet */
static
VOID
Remove(
    _Inout_ PCONNECTION Connection)
{
    ASSERT(Connection->Ended);
    ASSERT(!Connection->RemovedAt);
    RemoveEntryList(&Connection->ListEntry);
    InsertTailList(&PastConnections, &Connection->ListEntry);
    Connection->RemovedAt = GetTickCount64();
    WakeAllConditionVariable(&ConnectionNews);
}

/* Lock held. The list's reference goes with the entry */
static
VOID
ForgetPast(
    _In_ BOOL All)
{
    PCONNECTION Connection;

    while (!IsListEmpty(&PastConnections))
    {
        Connection = CONTAINING_RECORD(PastConnections.Flink, CONNECTION, ListEntry);
        if (!All && GetTickCount64() - Connection->RemovedAt < KEEP_EVENTS)
            break;
        RemoveEntryList(&Connection->ListEntry);
        Dereference(Connection);
    }
}

static
BOOL
MayUse(
    _In_ const CONNECTION *Connection,
    _In_ PSID Caller,
    _In_ BOOL Administrator)
{
    return Administrator || Connection->Dial.EntryFlags & RASCF_AllUsers || EqualSid(Connection->Owner, Caller);
}

/* Lock held */
static
VOID
AddEvent(
    _Inout_ PCONNECTION Connection,
    _In_ ULONG State,
    _In_ ULONG Error,
    _In_ ULONG Flags)
{
    RASRPC_EVENT *Event;

    ASSERT(Connection->EventCount < RASMAN_MAX_EVENTS);
    ASSERT(!Connection->EventCount || !(Connection->Events[Connection->EventCount - 1].Flags & RASRPC_EVENT_LAST));
    /* The last place is kept for the end */
    if (Connection->EventCount >= RASMAN_MAX_EVENTS - (Flags ? 0 : 1))
        return;
    Event = &Connection->Events[Connection->EventCount++];
    Event->State = State;
    Event->Error = Error;
    Event->Flags = Flags;
    Connection->Status.State = State;
    Connection->Status.Error = Error;
    WakeAllConditionVariable(&ConnectionNews);
}

VOID
ConnectionReport(
    PCONNECTION Connection,
    ULONG State,
    ULONG Error)
{
    EnterCriticalSection(&ConnectionLock);
    AddEvent(Connection, State, Error, 0);
    LeaveCriticalSection(&ConnectionLock);
}

BOOL
ConnectionStopping(
    PCONNECTION Connection)
{
    return WaitForSingleObject(Connection->Stop, 0) == WAIT_OBJECT_0;
}

VOID
ConnectionPreparePpp(
    PCONNECTION Connection)
{
    PPPP Ppp = &Connection->Ppp;
    const RASRPC_DIAL *Dial = &Connection->Dial;
    const ULONG Named = RASEO_RequirePAP | RASEO_RequireCHAP | RASEO_RequireMsCHAP2 | RASEO_RequireEAP;
    PCSTR Slash;

    PppInitialize(Ppp);
    Ppp->Random = CryptoRandom;
    if (Dial->Options & RASEO_RequirePAP)
        Ppp->Allow |= PPP_ALLOW_PAP;
    if (Dial->Options & RASEO_RequireCHAP)
        Ppp->Allow |= PPP_ALLOW_CHAP;
    if (Dial->Options & RASEO_RequireMsCHAP2)
        Ppp->Allow |= PPP_ALLOW_MSCHAP2;
    if (Dial->Options & RASEO_RequireEAP)
        Ppp->Allow |= PPP_ALLOW_EAP;
    if (!(Dial->Options & Named))
        Ppp->Allow = PPP_ALLOW_MSCHAP2 | PPP_ALLOW_CHAP | (Dial->Options & (RASEO_RequireEncryptedPw | RASEO_RequireMsEncryptedPw) ? 0 : PPP_ALLOW_PAP);
    Ppp->RequireAuth = (Dial->Options & Named) != 0;
    Ppp->WantIpv4 = (Dial->Protocols & RASNP_Ip) != 0;
    Ppp->WantIpv6 = (Dial->Protocols & RASNP_Ipv6) != 0;
    Ppp->Address = Dial->Address;
    Ppp->Dns[0] = Dial->Dns[0];
    Ppp->Dns[1] = Dial->Dns[1];
    Ppp->Wins[0] = Dial->Wins[0];
    Ppp->Wins[1] = Dial->Wins[1];

    WideCharToMultiByte(CP_ACP, 0, Dial->User, -1, Ppp->Credentials.User, sizeof(Ppp->Credentials.User), NULL, NULL);
    WideCharToMultiByte(CP_ACP, 0, Dial->Domain, -1, Ppp->Credentials.Domain, sizeof(Ppp->Credentials.Domain), NULL, NULL);
    wcscpy(Ppp->Credentials.Password, Dial->Password);
    /* The domain may come with the user's name; only the name goes into the hash of MS-CHAPv2 */
    Slash = strchr(Ppp->Credentials.User, '\\');
    if (Slash)
    {
        if (!Ppp->Credentials.Domain[0])
        {
            RtlCopyMemory(Ppp->Credentials.Domain, Ppp->Credentials.User, Slash - Ppp->Credentials.User);
            Ppp->Credentials.Domain[Slash - Ppp->Credentials.User] = 0;
        }
        RtlMoveMemory(Ppp->Credentials.User, Slash + 1, strlen(Slash));
    }
}

DWORD
ConnectionProject(
    PCONNECTION Connection,
    const TUNNEL_CONFIG *Config)
{
    static const UCHAR Steps[] = {RASCS_AuthNotify, RASCS_Projected, RASCS_AuthNotify, RASCS_Authenticated, RASCS_ApplySettings};
    DWORD Error;
    ULONG i;

    if (ConnectionStopping(Connection))
        return ERROR_USER_DISCONNECTION;
    if (!Connection->Tunnel.File)
    {
        Error = TunnelCreate(&Connection->Tunnel, Connection->Dial.Entry);
        if (Error != NO_ERROR)
            return Error;
    }
    Error = TunnelConfigure(&Connection->Tunnel, &Connection->Dial, Config, &Connection->Server);
    if (Error != NO_ERROR)
        return Error;

    EnterCriticalSection(&ConnectionLock);
    Connection->Status.Interface = Connection->Tunnel.Guid;
    Connection->Status.LinkSpeed = Config->Speed;
    Connection->ConnectedAt = GetTickCount64();
    for (i = 0; i < ARRAYSIZE(Steps); i++)
        AddEvent(Connection, Steps[i], 0, 0);
    ConnectedCount++;
    AddEvent(Connection, RASCS_Connected, 0, 0);
    LeaveCriticalSection(&ConnectionLock);
    return NO_ERROR;
}

VOID
ConnectionMoved(
    PCONNECTION Connection,
    const SOCKADDR_INET *Local)
{
    EnterCriticalSection(&ConnectionLock);
    RtlCopyMemory(Connection->Status.Local, Local, sizeof(*Local));
    LeaveCriticalSection(&ConnectionLock);
}

DWORD
ConnectionPppUp(
    PCONNECTION Connection,
    ULONG64 Speed)
{
    TUNNEL_CONFIG Config = {0};
    PPPP Ppp = &Connection->Ppp;
    RASRPC_STATUS *Status = &Connection->Status;

    ASSERT(Ppp->Up);
    Config.Mtu = max(576, min(Ppp->PeerMru, 1500));
    Config.Speed = Speed;
    Config.Ipv4 = Ppp->Ipcp.State == CpOpened;
    Config.Ipv6 = Ppp->Ipv6cp.State == CpOpened;
    /* IPv6 needs links of this size */
    if (Config.Ipv6)
        Config.Mtu = max(1280, Config.Mtu);
    Config.Address = Ppp->Address;
    Config.Peer = Ppp->PeerAddress;
    RtlCopyMemory(Config.Dns, Ppp->Dns, sizeof(Config.Dns));
    Config.LinkLocal.s6_addr[0] = 0xFE;
    Config.LinkLocal.s6_addr[1] = 0x80;
    RtlCopyMemory(Config.LinkLocal.s6_addr + 8, Ppp->InterfaceId, 8);

    EnterCriticalSection(&ConnectionLock);
    Status->Ipv4Error = Config.Ipv4 ? NO_ERROR : Ppp->WantIpv4 ? ERROR_PPP_CP_REJECTED : ERROR_PROTOCOL_NOT_CONFIGURED;
    Status->Ipv6Error = Config.Ipv6 ? NO_ERROR : Ppp->WantIpv6 ? ERROR_PPP_CP_REJECTED : ERROR_PROTOCOL_NOT_CONFIGURED;
    Status->CcpError = Ppp->Ccp.State == CpOpened ? NO_ERROR : ERROR_PROTOCOL_NOT_CONFIGURED;
    if (Ppp->Ccp.State == CpOpened)
    {
        Status->CcpAlgorithm = RASCCPCA_MPPC;
        Status->CcpOptions = RASCCPO_Encryption128bit | RASCCPO_HistoryLess;
    }
    Status->Address = Ppp->Address;
    Status->PeerAddress = Ppp->PeerAddress;
    RtlCopyMemory(Status->InterfaceId, Ppp->InterfaceId, 8);
    RtlCopyMemory(Status->PeerInterfaceId, Ppp->PeerInterfaceId, 8);
    Status->AuthProtocol = Ppp->Auth;
    Status->AuthData = Ppp->AuthAlgorithm;
    Status->EapType = Ppp->Auth == PPP_EAP ? 26 : 0;
    Status->LcpOptions = RASLCPO_PFC | RASLCPO_ACFC | Status->PeerLcpOptions;
    strcpy(Status->Reply, Ppp->Reply);
    LeaveCriticalSection(&ConnectionLock);
    return ConnectionProject(Connection, &Config);
}

typedef struct _PROTOCOL
{
    UCHAR Only;                 /* its VS_*Only */
    DWORD (*Run)(PCONNECTION);
} PROTOCOL;

/* What a strategy tries, from the safest to the weakest behind the one it names. FALSE when there is nothing left */
static
BOOL
ChooseProtocol(
    _In_ ULONG Strategy,
    _In_ ULONG Attempt,
    _Out_ PROTOCOL *Protocol)
{
    static const PROTOCOL All[] = {{VS_Ikev2Only, Ikev2Run}, {VS_SstpOnly, SstpRun}, {VS_L2tpOnly, L2tpRun}, {VS_PptpOnly, PptpRun}};
    static const struct
    {
        UCHAR First;            /* index in All */
        UCHAR Count;
    } Plans[] =
    {
        [VS_Default] = {0, 4},
        [VS_PptpOnly] = {3, 1},
        [VS_PptpFirst] = {3, 4},
        [VS_L2tpOnly] = {2, 1},
        [VS_L2tpFirst] = {2, 4},
        [VS_SstpOnly] = {1, 1},
        [VS_SstpFirst] = {1, 4},
        [VS_Ikev2Only] = {0, 1},
        [VS_Ikev2First] = {0, 4},
        [VS_PptpSstp] = {3, 2},
        [VS_L2tpSstp] = {2, 2},
        [VS_Ikev2Sstp] = {0, 2},
    };
    ULONG First;

    if (Strategy >= ARRAYSIZE(Plans) || Attempt >= Plans[Strategy].Count)
        return FALSE;
    First = Plans[Strategy].First;
    if (!Attempt)
        *Protocol = All[First];
    else if (Plans[Strategy].Count == 2)
        *Protocol = All[1];
    else
        *Protocol = All[Attempt <= First ? Attempt - 1 : Attempt];
    return TRUE;
}

/* Whether another protocol would fail for the same reason */
static
BOOL
IsFinal(
    _In_ PCONNECTION Connection,
    _In_ DWORD Error)
{
    return Connection->ConnectedAt || ConnectionStopping(Connection) || Error == ERROR_AUTHENTICATION_FAILURE ||
           (Error >= ERROR_RESTRICTED_LOGON_HOURS && Error <= ERROR_NO_DIALIN_PERMISSION);
}

static
DWORD
WINAPI
ConnectionThread(
    _In_ PVOID Parameter)
{
    PCONNECTION Connection = Parameter;
    PROTOCOL Protocol;
    BOOL Connected, Stopped;
    ULONG State, Attempt;
    DWORD Error = ERROR_DEVICE_DOES_NOT_EXIST;

    if (!Connection->Dial.Server[0])
    {
        ConnectionReport(Connection, RASCS_OpenPort, 0);
        ConnectionReport(Connection, RASCS_PortOpened, 0);
        Error = ERROR_BAD_PHONE_NUMBER;
        Connection->Linked = TRUE;
    }
    for (Attempt = 0; Connection->Dial.Server[0] && ChooseProtocol(Connection->Dial.Strategy, Attempt, &Protocol); Attempt++)
    {
        if (Attempt)
        {
            DPRINT1("Protocol %lu failed with %lu, trying %u\n", Connection->Status.Protocol, Error, Protocol.Only);
            TunnelDestroy(&Connection->Tunnel);
            SecureZeroMemory(&Connection->Ppp, sizeof(Connection->Ppp));
            Connection->Linked = FALSE;
            EnterCriticalSection(&ConnectionLock);
            RtlZeroMemory(Connection->Status.Local, sizeof(Connection->Status) - FIELD_OFFSET(RASRPC_STATUS, Local));
            LeaveCriticalSection(&ConnectionLock);
        }
        ConnectionReport(Connection, RASCS_OpenPort, 0);
        ConnectionReport(Connection, RASCS_PortOpened, 0);
        ConnectionReport(Connection, RASCS_ConnectDevice, 0);
        Connection->Status.Protocol = Protocol.Only;
        Error = Protocol.Run(Connection);
        if (IsFinal(Connection, Error))
            break;
    }
    ASSERT(Error != NO_ERROR);

    /* The adapter goes before the news, so that a program told of the end finds the network as it was */
    TunnelDestroy(&Connection->Tunnel);
    SecureZeroMemory(&Connection->Ppp, sizeof(Connection->Ppp));
    SecureZeroMemory(Connection->Dial.Password, sizeof(Connection->Dial.Password));
    SecureZeroMemory(Connection->Dial.PreSharedKey, sizeof(Connection->Dial.PreSharedKey));

    EnterCriticalSection(&ConnectionLock);
    Stopped = ConnectionStopping(Connection);
    Connected = Connection->ConnectedAt != 0;
    State = Connection->Status.State;
    if (Connected || Error == ERROR_DISCONNECTION || Stopped)
        State = RASCS_Disconnected;
    else if (State == RASCS_Authenticate)
    {
        State = RASCS_AuthNotify;
        AddEvent(Connection, State, 0, 0);
    }
    if (Stopped)
        Error = ERROR_DISCONNECTION;
    DPRINT("Connection %lu ends in state %lu: %lu\n", Connection->Id, State, Error);
    AddEvent(Connection, State, Error, RASRPC_EVENT_LAST);
    if (Connected)
        DisconnectedCount++;
    Connection->Ended = TRUE;
    /* What failed after the server was reached stays for the program that dialed to look at and hang up */
    if (Stopped || Connected || !Connection->Linked || Error == ERROR_AUTHENTICATION_FAILURE)
        Remove(Connection);
    LeaveCriticalSection(&ConnectionLock);
    WakeAllConditionVariable(&ConnectionNews);

    Dereference(Connection);
    return 0;
}

DWORD
ConnectionDial(
    const RASRPC_DIAL *Dial,
    PSID Owner,
    LUID LogonId,
    ULONG *Id,
    ULONG *Index)
{
    PCONNECTION Connection, Other;
    PLIST_ENTRY Entry, Next;
    DWORD Error;

    Connection = calloc(1, sizeof(*Connection));
    if (!Connection)
        return ERROR_NOT_ENOUGH_MEMORY;
    Connection->References = 2;
    Connection->Dials = 1;
    Connection->Dial = *Dial;
    Connection->LogonId = LogonId;
    Connection->Owner = malloc(GetLengthSid(Owner));
    Connection->Stop = CreateEventW(NULL, TRUE, FALSE, NULL);
    CryptoRandom(&Connection->CorrelationId, sizeof(Connection->CorrelationId));
    if (!Connection->Owner || !Connection->Stop)
    {
        Connection->References = 1;
        Dereference(Connection);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    CopySid(GetLengthSid(Owner), Connection->Owner, Owner);
    wcscpy(Connection->Status.DeviceName, Dial->DeviceName);
    wcscpy(Connection->Status.Server, Dial->Server);

    EnterCriticalSection(&ConnectionLock);
    ForgetPast(FALSE);
Retry:
    Error = NO_ERROR;
    for (Entry = Connections.Flink; Entry != &Connections; Entry = Next)
    {
        Next = Entry->Flink;
        Other = CONTAINING_RECORD(Entry, CONNECTION, ListEntry);
        if (!IsEqualGUID(&Other->Dial.EntryId, &Dial->EntryId) || !EqualSid(Other->Owner, Owner))
            continue;
        if (Other->Ended)
            Remove(Other);
        else if (ConnectionStopping(Other))
        {
            /* It was hung up and only has to put the network back */
            SleepConditionVariableCS(&ConnectionNews, &ConnectionLock, INFINITE);
            goto Retry;
        }
        else if (Other->Status.State == RASCS_Connected)
        {
            *Id = Other->Id;
            *Index = Other->EventCount - 1;
            Other->Dials++;
            Error = ERROR_ALREADY_EXISTS;
        }
        else
            Error = ERROR_DIAL_ALREADY_IN_PROGRESS;
    }
    if (Stopping)
        Error = ERROR_SHUTDOWN_IN_PROGRESS;
    if (Error == NO_ERROR)
    {
        Connection->Id = NextId++;
        Connection->Thread = CreateThread(NULL, 0, ConnectionThread, Connection, CREATE_SUSPENDED, NULL);
        if (!Connection->Thread)
            Error = GetLastError();
    }
    if (Error == NO_ERROR)
    {
        *Id = Connection->Id;
        InsertTailList(&Connections, &Connection->ListEntry);
        ResumeThread(Connection->Thread);
    }
    else
    {
        Connection->References = 1;
        Dereference(Connection);
    }
    LeaveCriticalSection(&ConnectionLock);
    return Error == ERROR_ALREADY_EXISTS ? NO_ERROR : Error;
}

/* An id that was given out and is not there any more is a connection that has ended */
static
DWORD
Missing(
    _In_ ULONG Id,
    _In_ DWORD Unknown)
{
    return Id && Id < NextId ? ERROR_NO_CONNECTION : Unknown;
}

DWORD
ConnectionEvent(
    ULONG Id,
    ULONG Index,
    PSID Caller,
    BOOL Administrator,
    RASRPC_EVENT *Event)
{
    PCONNECTION Connection;
    DWORD Error = NO_ERROR;

    EnterCriticalSection(&ConnectionLock);
    Connection = Find(Id);
    if (!Connection)
        Connection = FindIn(&PastConnections, Id);
    if (!Connection || !MayUse(Connection, Caller, Administrator))
    {
        LeaveCriticalSection(&ConnectionLock);
        return ERROR_INVALID_HANDLE;
    }
    /* The connection may leave the list while its last event is still to be told */
    InterlockedIncrement(&Connection->References);
    while (Index >= Connection->EventCount && !Connection->Ended && Error == NO_ERROR)
    {
        if (!SleepConditionVariableCS(&ConnectionNews, &ConnectionLock, WAIT_FOR_NEWS))
            Error = GetLastError() == ERROR_TIMEOUT ? WAIT_TIMEOUT : GetLastError();
    }
    if (Index < Connection->EventCount)
    {
        *Event = Connection->Events[Index];
        Error = NO_ERROR;
    }
    else if (Error == NO_ERROR)
    {
        Error = ERROR_NO_CONNECTION;
    }
    Dereference(Connection);
    LeaveCriticalSection(&ConnectionLock);
    return Error;
}

DWORD
ConnectionHangUp(
    ULONG Id,
    PSID Caller,
    BOOL Administrator)
{
    PCONNECTION Connection;
    DWORD Error = NO_ERROR;

    EnterCriticalSection(&ConnectionLock);
    Connection = Find(Id);
    if (!Connection)
        Error = Missing(Id, ERROR_INVALID_HANDLE);
    else if (!MayUse(Connection, Caller, Administrator))
        Error = ERROR_ACCESS_DENIED;
    else if (Connection->Ended)
        Remove(Connection);
    else if (ConnectionStopping(Connection))
        Error = ERROR_NO_CONNECTION;
    else if (!--Connection->Dials)
        SetEvent(Connection->Stop);
    LeaveCriticalSection(&ConnectionLock);
    return Error;
}

DWORD
ConnectionEnumerate(
    PSID Caller,
    BOOL Administrator,
    ULONG *Count,
    RASRPC_CONNECTION **List)
{
    PCONNECTION Connection;
    RASRPC_CONNECTION *Row;
    PLIST_ENTRY Entry;
    ULONG Total = 0;

    *Count = 0;
    *List = NULL;
    EnterCriticalSection(&ConnectionLock);
    for (Entry = Connections.Flink; Entry != &Connections; Entry = Entry->Flink)
        Total++;
    if (Total)
    {
        *List = MIDL_user_allocate(Total * sizeof(**List));
        if (!*List)
        {
            LeaveCriticalSection(&ConnectionLock);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        RtlZeroMemory(*List, Total * sizeof(**List));
    }
    for (Entry = Connections.Flink; Entry != &Connections; Entry = Entry->Flink)
    {
        Connection = CONTAINING_RECORD(Entry, CONNECTION, ListEntry);
        if (!MayUse(Connection, Caller, Administrator) || Connection->Ended)
            continue;
        Row = &(*List)[(*Count)++];
        Row->Id = Connection->Id;
        wcscpy(Row->Entry, Connection->Dial.Entry);
        wcscpy(Row->Phonebook, Connection->Dial.Phonebook);
        wcscpy(Row->DeviceName, Connection->Dial.DeviceName);
        Row->EntryId = Connection->Dial.EntryId;
        Row->LogonId = (ULONG64)Connection->LogonId.HighPart << 32 | Connection->LogonId.LowPart;
        Row->CorrelationId = Connection->CorrelationId;
        Row->Flags = Connection->Dial.EntryFlags;
    }
    LeaveCriticalSection(&ConnectionLock);
    return NO_ERROR;
}

/* Lock held */
static
BOOL
ReadCounters(
    _In_ PCONNECTION Connection,
    _Out_ PMIB_IF_ROW2 Row)
{
    RtlZeroMemory(Row, sizeof(*Row));
    if (!Connection->ConnectedAt || Connection->Ended)
        return FALSE;
    Row->InterfaceGuid = Connection->Status.Interface;
    return ConvertInterfaceGuidToLuid(&Connection->Status.Interface, &Row->InterfaceLuid) == NO_ERROR && GetIfEntry2(Row) == NO_ERROR;
}

DWORD
ConnectionStatus(
    ULONG Id,
    PSID Caller,
    BOOL Administrator,
    RASRPC_STATUS *Status)
{
    PCONNECTION Connection;
    MIB_IF_ROW2 Row;
    DWORD Error = NO_ERROR;

    EnterCriticalSection(&ConnectionLock);
    Connection = Find(Id);
    if (!Connection || !MayUse(Connection, Caller, Administrator))
    {
        Error = Missing(Id, ERROR_INVALID_HANDLE);
    }
    else
    {
        *Status = Connection->Status;
        if (ReadCounters(Connection, &Row))
        {
            Status->BytesSent = Row.OutOctets - Connection->Baseline.OutOctets;
            Status->BytesReceived = Row.InOctets - Connection->Baseline.InOctets;
            Status->PacketsSent = Row.OutUcastPkts - Connection->Baseline.OutUcastPkts;
            Status->PacketsReceived = Row.InUcastPkts - Connection->Baseline.InUcastPkts;
            Status->Duration = (ULONG)(GetTickCount64() - Connection->ConnectedAt);
        }
    }
    LeaveCriticalSection(&ConnectionLock);
    return Error;
}

DWORD
ConnectionClearStatistics(
    ULONG Id,
    PSID Caller,
    BOOL Administrator)
{
    PCONNECTION Connection;
    MIB_IF_ROW2 Row;
    DWORD Error = NO_ERROR;

    EnterCriticalSection(&ConnectionLock);
    Connection = Find(Id);
    if (!Connection || !MayUse(Connection, Caller, Administrator))
        Error = ERROR_PORT_NOT_FOUND;
    else if (ReadCounters(Connection, &Row))
        Connection->Baseline = Row;
    LeaveCriticalSection(&ConnectionLock);
    return Error;
}

DWORD
ConnectionChanges(
    ULONG Id,
    PSID Caller,
    BOOL Administrator,
    ULONG *Connected,
    ULONG *Disconnected)
{
    ULONG OldConnected = *Connected, OldDisconnected = *Disconnected;
    PCONNECTION Connection;
    DWORD Error = NO_ERROR;

    EnterCriticalSection(&ConnectionLock);
    for (;;)
    {
        if (Id == RASRPC_ALL)
        {
            *Connected = ConnectedCount;
            *Disconnected = DisconnectedCount;
        }
        else
        {
            Connection = Find(Id);
            if (Connection && !MayUse(Connection, Caller, Administrator))
                Connection = NULL;
            /* The first question of a program says whether there is such a connection */
            if (!Connection && OldConnected == RASRPC_ALL)
            {
                Error = ERROR_PORT_NOT_FOUND;
                break;
            }
            *Connected = 1;
            *Disconnected = !Connection || Connection->Ended;
        }
        if (*Connected != OldConnected || *Disconnected != OldDisconnected)
            break;
        if (!SleepConditionVariableCS(&ConnectionNews, &ConnectionLock, WAIT_FOR_NEWS))
        {
            Error = GetLastError() == ERROR_TIMEOUT ? WAIT_TIMEOUT : GetLastError();
            break;
        }
    }
    LeaveCriticalSection(&ConnectionLock);
    return Error;
}

VOID
ConnectionShutdown(VOID)
{
    PCONNECTION Connection;
    PLIST_ENTRY Entry;
    HANDLE Thread;

    EnterCriticalSection(&ConnectionLock);
    Stopping = TRUE;
    for (Entry = Connections.Flink; Entry != &Connections; Entry = Entry->Flink)
        SetEvent(CONTAINING_RECORD(Entry, CONNECTION, ListEntry)->Stop);
    while (!IsListEmpty(&Connections))
    {
        Connection = CONTAINING_RECORD(Connections.Flink, CONNECTION, ListEntry);
        if (Connection->Ended)
        {
            Remove(Connection);
            continue;
        }
        InterlockedIncrement(&Connection->References);
        Thread = Connection->Thread;
        LeaveCriticalSection(&ConnectionLock);
        WaitForSingleObject(Thread, INFINITE);
        EnterCriticalSection(&ConnectionLock);
        Dereference(Connection);
    }
    ForgetPast(TRUE);
    LeaveCriticalSection(&ConnectionLock);
}
