/*
 * PROJECT:     LiberNT DNS API
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     DNS stub resolver over IPv4 and IPv6 servers
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif193@gmail.com>
 */

#include "precomp.h"

#include <winreg.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <strsafe.h>

#define NDEBUG
#include <debug.h>

#include "message.h"
#include "resolver_core.h"

#define DNS_PORT 53
#define LLMNR_PORT 5355
#define LLMNR_RESEND 420
#define LLMNR_ROUNDS 2
#define DNS_MAX_ADAPTERS 16
#define DNS_MAX_SERVERS 32
#define DNS_MAX_CANDIDATES 8
#define DNS_UDP_SIZE 1232
#define DNS_TCP_SIZE 65535
#define DNS_TCP_TIMEOUT 10000
#define MDNS_PORT 5353

BOOLEAN WINAPI SystemFunction036(PVOID Buffer, ULONG Length);

typedef struct _RESOLVER_SERVER
{
    SOCKADDR_INET Address;
    ULONG Adapter;
    ULONG Rank;
    BOOL Sent;
    BOOL Answered;
    BOOL Failed;
} RESOLVER_SERVER, *PRESOLVER_SERVER;

typedef struct _RESOLVER_PRIORITY
{
    SOCKADDR_INET Address;
    LONG Priority;
} RESOLVER_PRIORITY, *PRESOLVER_PRIORITY;

typedef struct _RESOLVER_ADAPTER
{
    ULONG Metric;
    ULONG FirstServer;
    ULONG ServerCount;
    BOOL Negative;
    WCHAR Suffix[MAX_DNS_SUFFIX_STRING_LENGTH];
    WCHAR SearchList[1024];
} RESOLVER_ADAPTER, *PRESOLVER_ADAPTER;

typedef struct _RESOLVER_CONFIG
{
    RESOLVER_ADAPTER Adapters[DNS_MAX_ADAPTERS];
    ULONG AdapterCount;
    RESOLVER_SERVER Servers[DNS_MAX_SERVERS];
    ULONG ServerCount;
    WCHAR Candidates[DNS_MAX_CANDIDATES][DNS_MAX_NAME_BUFFER_LENGTH];
    ULONG CandidateCount;
} RESOLVER_CONFIG, *PRESOLVER_CONFIG;

typedef struct _RESOLVER_REPLY
{
    DNS_STATUS Status;
    BOOL Final;
    PDNS_RECORDW Records;
} RESOLVER_REPLY, *PRESOLVER_REPLY;

static LONG ResolverWinsockStarted;
static RTL_SRWLOCK ResolverPriorityLock = RTL_SRWLOCK_INIT;
static RESOLVER_PRIORITY ResolverPriorities[DNS_MAX_SERVERS];
static ULONG ResolverPriorityCount;
static ULONGLONG ResolverPriorityReset;

static
VOID
ResolverStartWinsock(VOID)
{
    WSADATA Data;

    if (InterlockedCompareExchange(&ResolverWinsockStarted, 1, 0) == 0)
        WSAStartup(MAKEWORD(2, 2), &Data);
}

static
int __cdecl
ResolverCompareAdapters(const void *Left, const void *Right)
{
    const RESOLVER_ADAPTER *A = Left, *B = Right;

    return A->Metric < B->Metric ? -1 : A->Metric > B->Metric;
}

static
VOID
ResolverAddCandidate(PRESOLVER_CONFIG Config, PCWSTR Name, PCWSTR Suffix)
{
    WCHAR Buffer[DNS_MAX_NAME_BUFFER_LENGTH];
    ULONG i;

    if (Config->CandidateCount == DNS_MAX_CANDIDATES)
        return;
    if (Suffix && *Suffix)
    {
        if (FAILED(StringCchPrintfW(Buffer, ARRAYSIZE(Buffer), L"%s.%s", Name, Suffix)))
            return;
    }
    else if (FAILED(StringCchCopyW(Buffer, ARRAYSIZE(Buffer), Name)))
    {
        return;
    }

    for (i = 0; i < Config->CandidateCount; i++)
    {
        if (!_wcsicmp(Config->Candidates[i], Buffer))
            return;
    }
    StringCchCopyW(Config->Candidates[Config->CandidateCount++], DNS_MAX_NAME_BUFFER_LENGTH, Buffer);
}

static
VOID
ResolverReadRegistryString(PCWSTR Value, PWSTR Buffer, DWORD Count)
{
    DWORD Size = (Count - 1) * sizeof(WCHAR), Type;
    HKEY Key;

    Buffer[0] = UNICODE_NULL;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters",
                      0, KEY_READ, &Key) != ERROR_SUCCESS)
        return;
    if (RegQueryValueExW(Key, Value, NULL, &Type, (PBYTE)Buffer, &Size) == ERROR_SUCCESS && Type == REG_SZ)
        Buffer[Size / sizeof(WCHAR)] = UNICODE_NULL;
    else
        Buffer[0] = UNICODE_NULL;
    RegCloseKey(Key);
}

static
DNS_STATUS
ResolverLoadConfig(PRESOLVER_CONFIG Config, PCWSTR Name, DWORD Options)
{
    ULONG Size = 16384, i;
    PIP_ADAPTER_ADDRESSES List, Adapter;
    DWORD Error;
    WCHAR Domain[MAX_DNS_SUFFIX_STRING_LENGTH], SearchList[1024];
    SIZE_T Length = wcslen(Name);
    BOOL Absolute = Length && Name[Length - 1] == L'.';
    BOOL SingleLabel = !wcschr(Name, L'.');

    RtlZeroMemory(Config, sizeof(*Config));

    for (;;)
    {
        List = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
        if (!List)
            return ERROR_OUTOFMEMORY;
        Error = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_FRIENDLY_NAME,
                                     NULL, List, &Size);
        if (Error != ERROR_BUFFER_OVERFLOW)
            break;
        RtlFreeHeap(RtlGetProcessHeap(), 0, List);
    }
    if (Error != ERROR_SUCCESS)
    {
        RtlFreeHeap(RtlGetProcessHeap(), 0, List);
        return Error == ERROR_NO_DATA ? DNS_ERROR_NO_DNS_SERVERS : Error;
    }

    for (Adapter = List; Adapter && Config->AdapterCount < DNS_MAX_ADAPTERS; Adapter = Adapter->Next)
    {
        PIP_ADAPTER_DNS_SERVER_ADDRESS Server;
        PIP_ADAPTER_DNS_SUFFIX Suffix;
        PRESOLVER_ADAPTER Entry;

        if (Adapter->OperStatus != IfOperStatusUp || Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK ||
            !Adapter->FirstDnsServerAddress)
            continue;

        Entry = &Config->Adapters[Config->AdapterCount];
        Entry->Metric = Adapter->Ipv4Metric;
        if (Adapter->Ipv6Metric && (!Entry->Metric || Adapter->Ipv6Metric < Entry->Metric))
            Entry->Metric = Adapter->Ipv6Metric;
        if (Adapter->DnsSuffix)
            StringCchCopyW(Entry->Suffix, ARRAYSIZE(Entry->Suffix), Adapter->DnsSuffix);
        for (Suffix = Adapter->FirstDnsSuffix; Suffix; Suffix = Suffix->Next)
        {
            if (Entry->SearchList[0])
                StringCchCatW(Entry->SearchList, ARRAYSIZE(Entry->SearchList), L",");
            StringCchCatW(Entry->SearchList, ARRAYSIZE(Entry->SearchList), Suffix->String);
        }

        Entry->FirstServer = Config->ServerCount;
        for (Server = Adapter->FirstDnsServerAddress; Server && Config->ServerCount < DNS_MAX_SERVERS; Server = Server->Next)
        {
            PRESOLVER_SERVER Slot = &Config->Servers[Config->ServerCount];
            INT Length = Server->Address.iSockaddrLength;

            if (!Server->Address.lpSockaddr || Length > (INT)sizeof(Slot->Address))
                continue;
            if (Server->Address.lpSockaddr->sa_family != AF_INET && Server->Address.lpSockaddr->sa_family != AF_INET6)
                continue;
            RtlZeroMemory(Slot, sizeof(*Slot));
            RtlCopyMemory(&Slot->Address, Server->Address.lpSockaddr, Length);
            if (Slot->Address.si_family == AF_INET6)
            {
                Slot->Address.Ipv6.sin6_port = htons(DNS_PORT);
                if (IN6_IS_ADDR_LINKLOCAL(&Slot->Address.Ipv6.sin6_addr) && !Slot->Address.Ipv6.sin6_scope_id)
                    Slot->Address.Ipv6.sin6_scope_id = Adapter->Ipv6IfIndex;
            }
            else
            {
                Slot->Address.Ipv4.sin_port = htons(DNS_PORT);
            }
            Slot->Adapter = Config->AdapterCount;
            Config->ServerCount++;
            Entry->ServerCount++;
        }
        if (Entry->ServerCount)
            Config->AdapterCount++;
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, List);

    if (!Config->AdapterCount)
        return DNS_ERROR_NO_DNS_SERVERS;

    qsort(Config->Adapters, Config->AdapterCount, sizeof(Config->Adapters[0]), ResolverCompareAdapters);
    {
        RESOLVER_SERVER Saved[DNS_MAX_SERVERS];
        ULONG j;

        RtlCopyMemory(Saved, Config->Servers, sizeof(Saved));
        Config->ServerCount = 0;
        for (i = 0; i < Config->AdapterCount; i++)
        {
            ULONG First = Config->Adapters[i].FirstServer;

            Config->Adapters[i].FirstServer = Config->ServerCount;
            for (j = 0; j < Config->Adapters[i].ServerCount; j++)
            {
                Config->Servers[Config->ServerCount] = Saved[First + j];
                Config->Servers[Config->ServerCount].Adapter = i;
                Config->ServerCount++;
            }
        }
    }

    if (Absolute)
    {
        WCHAR Trimmed[DNS_MAX_NAME_BUFFER_LENGTH];

        StringCchCopyNW(Trimmed, ARRAYSIZE(Trimmed), Name, Length - 1);
        ResolverAddCandidate(Config, Trimmed, NULL);
        return ERROR_SUCCESS;
    }

    if (!SingleLabel || (Options & DNS_QUERY_TREAT_AS_FQDN))
        ResolverAddCandidate(Config, Name, NULL);
    if (Options & DNS_QUERY_TREAT_AS_FQDN)
        return ERROR_SUCCESS;

    ResolverReadRegistryString(L"SearchList", SearchList, ARRAYSIZE(SearchList));
    if (SearchList[0])
    {
        PWSTR Context = NULL, Token = wcstok_s(SearchList, L", ", &Context);

        while (Token)
        {
            ResolverAddCandidate(Config, Name, Token);
            Token = wcstok_s(NULL, L", ", &Context);
        }
    }
    else
    {
        ResolverReadRegistryString(L"Domain", Domain, ARRAYSIZE(Domain));
        if (Domain[0])
            ResolverAddCandidate(Config, Name, Domain);
        for (i = 0; i < Config->AdapterCount; i++)
        {
            if (Config->Adapters[i].Suffix[0])
                ResolverAddCandidate(Config, Name, Config->Adapters[i].Suffix);
        }
        for (i = 0; i < Config->AdapterCount; i++)
        {
            PWSTR Context = NULL, Token = wcstok_s(Config->Adapters[i].SearchList, L", ", &Context);

            while (Token)
            {
                ResolverAddCandidate(Config, Name, Token);
                Token = wcstok_s(NULL, L", ", &Context);
            }
        }
    }

    if (!Config->CandidateCount && !SingleLabel)
        ResolverAddCandidate(Config, Name, NULL);
    return ERROR_SUCCESS;
}

static
WORD
ResolverRandomId(VOID)
{
    WORD Id = 0;
    BOOLEAN Ok = SystemFunction036(&Id, sizeof(Id));

    ASSERT(Ok);
    if (!Ok)
        Id = (WORD)(GetTickCount() ^ GetCurrentThreadId());
    return Id;
}

static
DWORD
ResolverQueryFlags(DWORD Options)
{
    return ((Options & DNS_QUERY_NO_RECURSION) ? 0 : DNS_MESSAGE_RECURSION) |
           ((Options & DNS_QUERY_DNSSEC_CHECKING_DISABLED) ? DNS_MESSAGE_CHECKING_DISABLED : 0) |
           ((Options & DNS_QUERY_DNSSEC_OK) ? DNS_MESSAGE_DNSSEC_OK : 0);
}

/* Appends the wanted records of one section; an out of place record ends the message */
static
DNS_STATUS
ResolverParseSection(const UCHAR *Packet, INT Length, INT *Offset, WORD Count, DWORD Section, WORD Type, PDNS_RECORDW **Tail)
{
    WORD i;

    for (i = 0; i < Count; i++)
    {
        PDNS_RECORDW Record;
        DNS_STATUS Status = DnsMessageReadRecord(Packet, Length, Offset, Section, &Record);

        if (Status != ERROR_SUCCESS)
            return Status;
        if (!Record)
            continue;
        if (Section == DnsSectionAuthority ||
            (Section == DnsSectionAnswer && Type != DNS_TYPE_ANY && Record->wType != Type && Record->wType != DNS_TYPE_CNAME))
        {
            DnsMessageFreeRecords(Record);
            continue;
        }
        **Tail = Record;
        *Tail = &Record->pNext;
    }
    return ERROR_SUCCESS;
}

static
VOID
ResolverParseReply(const UCHAR *Packet, INT Length, WORD Id, PCWSTR Name, WORD Type, PRESOLVER_REPLY Reply)
{
    WCHAR Owner[DNS_MAX_NAME_BUFFER_LENGTH];
    PDNS_RECORDW *Tail = &Reply->Records;
    DNS_STATUS Status;
    WORD Questions;
    INT Offset;

    Reply->Status = ERROR_SUCCESS;
    Reply->Final = FALSE;
    Reply->Records = NULL;

    if (Length < 12 || DnsMessageWord(Packet) != Id || !(Packet[2] & 0x80))
        return;

    Questions = DnsMessageWord(Packet + 4);
    Offset = 12;
    if (Questions > 1 || (Questions == 0 && !(Packet[3] & 0x0F)))
        return;
    if (Questions == 1)
    {
        Offset = DnsMessageReadName(Packet, Length, Offset, Owner, ARRAYSIZE(Owner));
        if (Offset < 0 || Offset + 4 > Length || _wcsicmp(Owner, Name) || DnsMessageWord(Packet + Offset) != Type)
            return;
        Offset += 4;
    }

    switch (Packet[3] & 0x0F)
    {
    case 0:
        break;
    case 3:
        Reply->Status = DNS_ERROR_RCODE_NAME_ERROR;
        Reply->Final = TRUE;
        return;
    case 1:
        Reply->Status = DNS_ERROR_RCODE_FORMAT_ERROR;
        return;
    case 4:
        Reply->Status = DNS_ERROR_RCODE_NOT_IMPLEMENTED;
        return;
    case 5:
        Reply->Status = DNS_ERROR_RCODE_REFUSED;
        return;
    default:
        Reply->Status = DNS_ERROR_RCODE_SERVER_FAILURE;
        return;
    }

    Status = ResolverParseSection(Packet, Length, &Offset, DnsMessageWord(Packet + 6), DnsSectionAnswer, Type, &Tail);
    Reply->Final = TRUE;
    if (!Reply->Records && Status != ERROR_SUCCESS)
    {
        Reply->Status = DNS_ERROR_RCODE_SERVER_FAILURE;
        Reply->Final = FALSE;
        return;
    }
    if (!Reply->Records)
    {
        /* Windows 11 has no layout for these types: it refuses two of them and leaves out the records of the others */
        if (!DnsMessageWord(Packet + 6))
            Reply->Status = DNS_INFO_NO_RECORDS;
        else if (Type == DNS_TYPE_WKS || Type == DNS_TYPE_KEY)
            Reply->Status = ERROR_INVALID_PARAMETER;
        else if (Type != DNS_TYPE_NULL && Type != DNS_TYPE_NXT)
            Reply->Status = DNS_INFO_NO_RECORDS;
        return;
    }
    if (Status == ERROR_SUCCESS)
        Status = ResolverParseSection(Packet, Length, &Offset, DnsMessageWord(Packet + 8), DnsSectionAuthority, Type, &Tail);
    if (Status == ERROR_SUCCESS)
        ResolverParseSection(Packet, Length, &Offset, DnsMessageWord(Packet + 10), DnsSectionAdditional, Type, &Tail);
}

static
INT
ResolverSockaddrLength(const SOCKADDR_INET *Address)
{
    return Address->si_family == AF_INET6 ? sizeof(SOCKADDR_IN6) : sizeof(SOCKADDR_IN);
}

static
BOOL
ResolverSameAddress(const SOCKADDR_INET *A, const SOCKADDR_INET *B)
{
    if (A->si_family != B->si_family)
        return FALSE;
    if (A->si_family == AF_INET)
        return A->Ipv4.sin_addr.s_addr == B->Ipv4.sin_addr.s_addr && A->Ipv4.sin_port == B->Ipv4.sin_port;
    return !memcmp(&A->Ipv6.sin6_addr, &B->Ipv6.sin6_addr, sizeof(IN6_ADDR)) && A->Ipv6.sin6_port == B->Ipv6.sin6_port;
}

static
ULONG
ResolverPriorityTimeLimit(VOID)
{
    DWORD Limit = DNS_RESOLVER_CORE_PRIORITY_TIME_LIMIT, Value, Size = sizeof(Value), Type;
    HKEY Key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\Dnscache\\Parameters",
                      0, KEY_READ, &Key) != ERROR_SUCCESS)
        return Limit;
    if (RegQueryValueExW(Key, L"ServerPriorityTimeLimit", NULL, &Type, (PBYTE)&Value, &Size) == ERROR_SUCCESS &&
        Type == REG_DWORD && Size == sizeof(Value))
    {
        Limit = Value;
    }
    RegCloseKey(Key);
    return Limit;
}

static
LONG
ResolverFindPriority(const SOCKADDR_INET *Address)
{
    ULONG i;

    for (i = 0; i < ResolverPriorityCount; i++)
    {
        if (ResolverSameAddress(&ResolverPriorities[i].Address, Address))
            return (LONG)i;
    }
    return -1;
}

static
VOID
ResolverSetPriority(const SOCKADDR_INET *Address, BOOL Answered)
{
    LONG Priority = DnsResolverCorePriorityAfter(Answered != FALSE), Slot;

    RtlAcquireSRWLockExclusive(&ResolverPriorityLock);
    Slot = ResolverFindPriority(Address);
    if (Priority == DNS_RESOLVER_CORE_PRIORITY_DEFAULT)
    {
        if (Slot >= 0)
            ResolverPriorities[Slot] = ResolverPriorities[--ResolverPriorityCount];
    }
    else
    {
        if (Slot < 0 && ResolverPriorityCount < ARRAYSIZE(ResolverPriorities))
        {
            Slot = (LONG)ResolverPriorityCount++;
            ResolverPriorities[Slot].Address = *Address;
        }
        if (Slot >= 0)
            ResolverPriorities[Slot].Priority = Priority;
    }
    ASSERT(ResolverPriorityCount <= ARRAYSIZE(ResolverPriorities));
    RtlReleaseSRWLockExclusive(&ResolverPriorityLock);
}

static
VOID
ResolverRankServers(PRESOLVER_CONFIG Config)
{
    ULONG TimeLimit = ResolverPriorityTimeLimit();
    ULONGLONG Now = GetTickCount64();
    LONG Priorities[DNS_MAX_SERVERS];
    ULONG i, j;

    RtlAcquireSRWLockExclusive(&ResolverPriorityLock);
    if (DnsResolverCorePrioritiesExpired(Now, ResolverPriorityReset, TimeLimit))
    {
        ResolverPriorityCount = 0;
        ResolverPriorityReset = Now;
    }
    for (i = 0; i < Config->ServerCount; i++)
    {
        LONG Slot = ResolverFindPriority(&Config->Servers[i].Address);

        Priorities[i] = Slot >= 0 ? ResolverPriorities[Slot].Priority : DNS_RESOLVER_CORE_PRIORITY_DEFAULT;
    }
    RtlReleaseSRWLockExclusive(&ResolverPriorityLock);

    for (i = 0; i < Config->AdapterCount; i++)
    {
        PRESOLVER_ADAPTER Adapter = &Config->Adapters[i];

        ASSERT(Adapter->FirstServer + Adapter->ServerCount <= Config->ServerCount);
        for (j = 0; j < Adapter->ServerCount; j++)
        {
            Config->Servers[Adapter->FirstServer + j].Rank =
                DnsResolverCoreServerRank(&Priorities[Adapter->FirstServer], Adapter->ServerCount, j);
        }
    }
}

static
VOID
ResolverReduceSilentServers(PRESOLVER_CONFIG Config)
{
    ULONG i;

    for (i = 0; i < Config->ServerCount; i++)
    {
        if (Config->Servers[i].Sent && !Config->Servers[i].Answered && !Config->Servers[i].Failed)
            ResolverSetPriority(&Config->Servers[i].Address, FALSE);
    }
}

static
BOOL
ResolverTcpWait(SOCKET Socket, BOOL Write, DWORD Deadline)
{
    LONG Remaining = (LONG)(Deadline - GetTickCount());
    struct timeval Wait;
    fd_set Ready, Failed;

    if (Remaining <= 0)
        return FALSE;
    FD_ZERO(&Ready);
    FD_ZERO(&Failed);
    FD_SET(Socket, &Ready);
    FD_SET(Socket, &Failed);
    Wait.tv_sec = Remaining / 1000;
    Wait.tv_usec = (Remaining % 1000) * 1000;
    return select(0, Write ? NULL : &Ready, Write ? &Ready : NULL, &Failed, &Wait) > 0 && !FD_ISSET(Socket, &Failed);
}

static
BOOL
ResolverTcpReceive(SOCKET Socket, PUCHAR Buffer, INT Length, DWORD Deadline)
{
    INT Got = 0, n;

    while (Got < Length)
    {
        if (!ResolverTcpWait(Socket, FALSE, Deadline))
            return FALSE;
        n = recv(Socket, (PCHAR)Buffer + Got, Length - Got, 0);
        if (n <= 0)
            return FALSE;
        Got += n;
    }
    return TRUE;
}

/* One deadline covers the connection, the query and the whole answer */
static
BOOL
ResolverTcpQuery(const SOCKADDR_INET *Server, const UCHAR *Query, INT QueryLength, WORD Id, PCWSTR Name, WORD Type,
                 PRESOLVER_REPLY Reply)
{
    SOCKET Socket = socket(Server->si_family, SOCK_STREAM, IPPROTO_TCP);
    DWORD Deadline = GetTickCount() + DNS_TCP_TIMEOUT;
    UCHAR Message[2 + DNS_MESSAGE_MAX_QUERY], *Buffer;
    ULONG NonBlocking = 1;
    BOOL Done = FALSE;
    INT Total;

    ASSERT(QueryLength > 0 && QueryLength <= DNS_MESSAGE_MAX_QUERY);
    if (Socket == INVALID_SOCKET)
        return FALSE;
    Message[0] = (UCHAR)(QueryLength >> 8);
    Message[1] = (UCHAR)QueryLength;
    RtlCopyMemory(Message + 2, Query, QueryLength);
    if (ioctlsocket(Socket, FIONBIO, &NonBlocking) == 0 &&
        (connect(Socket, (const SOCKADDR *)Server, ResolverSockaddrLength(Server)) == 0 ||
         WSAGetLastError() == WSAEWOULDBLOCK) &&
        ResolverTcpWait(Socket, TRUE, Deadline) &&
        send(Socket, (PCHAR)Message, QueryLength + 2, 0) == QueryLength + 2 &&
        ResolverTcpReceive(Socket, Message, 2, Deadline))
    {
        Total = (Message[0] << 8) | Message[1];
        Buffer = RtlAllocateHeap(RtlGetProcessHeap(), 0, max(Total, 1));
        if (Buffer && ResolverTcpReceive(Socket, Buffer, Total, Deadline))
        {
            ResolverParseReply(Buffer, Total, Id, Name, Type, Reply);
            Done = Reply->Final || Reply->Status != ERROR_SUCCESS;
        }
        if (Buffer)
            RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);
    }
    closesocket(Socket);
    return Done;
}

static
VOID
ResolverSendRound(PRESOLVER_CONFIG Config, SOCKET Sockets[2], const UCHAR *Query, INT QueryLength, ULONG Round)
{
    ULONG i;

    for (i = 0; i < Config->ServerCount; i++)
    {
        PRESOLVER_SERVER Server = &Config->Servers[i];
        PRESOLVER_ADAPTER Adapter = &Config->Adapters[Server->Adapter];
        SOCKET Socket = Sockets[Server->Address.si_family == AF_INET6];

        if (Adapter->Negative || Server->Failed || Socket == INVALID_SOCKET)
            continue;
        if (!DnsResolverCoreAttemptAsksServer(Round, Server->Adapter, Server->Rank, Adapter->ServerCount))
            continue;
        sendto(Socket, (PCHAR)Query, QueryLength, 0, (const SOCKADDR *)&Server->Address,
               ResolverSockaddrLength(&Server->Address));
        Server->Sent = TRUE;
    }
}

static
BOOL
ResolverFailOver(PRESOLVER_CONFIG Config, SOCKET Sockets[2], const UCHAR *Query, INT QueryLength)
{
    BOOL Pending = FALSE;
    ULONG i;

    for (i = 0; i < Config->ServerCount; i++)
    {
        PRESOLVER_SERVER Server = &Config->Servers[i];
        SOCKET Socket = Sockets[Server->Address.si_family == AF_INET6];

        if (Config->Adapters[Server->Adapter].Negative || Server->Failed || Socket == INVALID_SOCKET)
            continue;
        if (Server->Sent)
        {
            Pending = TRUE;
            continue;
        }
        sendto(Socket, (PCHAR)Query, QueryLength, 0, (const SOCKADDR *)&Server->Address,
               ResolverSockaddrLength(&Server->Address));
        Server->Sent = TRUE;
        return TRUE;
    }
    return Pending;
}

static
LONG
ResolverFindServer(PRESOLVER_CONFIG Config, const SOCKADDR_INET *From)
{
    ULONG i;

    for (i = 0; i < Config->ServerCount; i++)
    {
        if (ResolverSameAddress(&Config->Servers[i].Address, From))
            return (LONG)i;
    }
    return -1;
}

static
BOOL
ResolverAllNegative(PRESOLVER_CONFIG Config)
{
    ULONG i;

    for (i = 0; i < Config->AdapterCount; i++)
    {
        if (!Config->Adapters[i].Negative)
            return FALSE;
    }
    return TRUE;
}

static
BOOL
ResolverHasPendingAdapter(PRESOLVER_CONFIG Config)
{
    ULONG i;

    for (i = 0; i < Config->ServerCount; i++)
    {
        PRESOLVER_SERVER Server = &Config->Servers[i];

        if (Server->Sent && !Server->Failed && !Config->Adapters[Server->Adapter].Negative)
            return TRUE;
    }
    return FALSE;
}

static
DNS_STATUS
ResolverQueryStream(PRESOLVER_CONFIG Config, const UCHAR *Query, INT QueryLength, WORD Id, PCWSTR Name, WORD Type,
                    PDNS_RECORDW *Result)
{
    DNS_STATUS Status = ERROR_TIMEOUT;
    ULONG Rank, i;

    for (Rank = 0; Rank < Config->ServerCount; Rank++)
    {
        for (i = 0; i < Config->ServerCount; i++)
        {
            RESOLVER_REPLY Reply;

            if (Config->Servers[i].Rank != Rank ||
                !ResolverTcpQuery(&Config->Servers[i].Address, Query, QueryLength, Id, Name, Type, &Reply))
                continue;
            Status = Reply.Status;
            if (Reply.Final)
            {
                *Result = Reply.Records;
                return Status;
            }
        }
    }
    return Status;
}

static
DNS_STATUS
ResolverQueryName(PRESOLVER_CONFIG Config, PCWSTR Name, WORD Type, DWORD Options, PDNS_RECORDW *Result)
{
    UCHAR Query[DNS_MESSAGE_MAX_QUERY], Packet[DNS_UDP_SIZE + 256];
    SOCKET Sockets[2];
    DNS_STATUS Negative = ERROR_SUCCESS, Failure = ERROR_TIMEOUT;
    WORD Id;
    INT QueryLength;
    ULONG Round, i;

    for (i = 0; i < Config->AdapterCount; i++)
        Config->Adapters[i].Negative = FALSE;
    for (i = 0; i < Config->ServerCount; i++)
    {
        Config->Servers[i].Sent = FALSE;
        Config->Servers[i].Answered = FALSE;
        Config->Servers[i].Failed = FALSE;
    }
    ResolverRankServers(Config);

    Id = ResolverRandomId();
    QueryLength = DnsMessageWriteQuery(Name, Type, Id, ResolverQueryFlags(Options), Query, sizeof(Query));
    if (QueryLength < 0)
        return ERROR_INVALID_NAME;
    if (Options & DNS_QUERY_USE_TCP_ONLY)
        return ResolverQueryStream(Config, Query, QueryLength, Id, Name, Type, Result);

    Sockets[0] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    Sockets[1] = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);

    for (Round = 0; Round < DNS_RESOLVER_CORE_ATTEMPTS; Round++)
    {
        DWORD Deadline;

        ResolverSendRound(Config, Sockets, Query, QueryLength, Round);
        Deadline = GetTickCount() + DnsResolverCoreAttemptTimeout(Round);

        for (;;)
        {
            DWORD Now = GetTickCount();
            LONG Remaining = (LONG)(Deadline - Now);
            struct timeval Wait;
            fd_set Read;
            INT Ready;

            if (Remaining <= 0)
                break;
            FD_ZERO(&Read);
            if (Sockets[0] != INVALID_SOCKET)
                FD_SET(Sockets[0], &Read);
            if (Sockets[1] != INVALID_SOCKET)
                FD_SET(Sockets[1], &Read);
            Wait.tv_sec = Remaining / 1000;
            Wait.tv_usec = (Remaining % 1000) * 1000;
            Ready = select(0, &Read, NULL, NULL, &Wait);
            if (Ready <= 0)
                break;

            for (i = 0; i < 2; i++)
            {
                SOCKADDR_INET From;
                INT FromLength = sizeof(From), Received;
                RESOLVER_REPLY Reply;
                LONG Server;

                if (Sockets[i] == INVALID_SOCKET || !FD_ISSET(Sockets[i], &Read))
                    continue;
                Received = recvfrom(Sockets[i], (PCHAR)Packet, sizeof(Packet), 0, (SOCKADDR *)&From, &FromLength);
                if (Received <= 0 || (Server = ResolverFindServer(Config, &From)) < 0)
                    continue;

                ResolverParseReply(Packet, Received, Id, Name, Type, &Reply);
                if (Reply.Final && !Config->Servers[Server].Answered)
                {
                    Config->Servers[Server].Answered = TRUE;
                    ResolverSetPriority(&Config->Servers[Server].Address, TRUE);
                }
                if (Reply.Final && (Packet[2] & 0x02) && !(Options & DNS_QUERY_ACCEPT_TRUNCATED_RESPONSE))
                {
                    RESOLVER_REPLY Whole;

                    if (ResolverTcpQuery(&Config->Servers[Server].Address, Query, QueryLength, Id, Name, Type, &Whole))
                    {
                        DnsMessageFreeRecords(Reply.Records);
                        Reply = Whole;
                    }
                    else if (!Reply.Records)
                    {
                        Reply.Final = FALSE;
                        Reply.Status = ERROR_TIMEOUT;
                    }
                }

                if (Reply.Final && Reply.Status == ERROR_SUCCESS)
                {
                    *Result = Reply.Records;
                    closesocket(Sockets[0]);
                    closesocket(Sockets[1]);
                    return ERROR_SUCCESS;
                }
                if (Reply.Final)
                {
                    if (Negative == ERROR_SUCCESS)
                        Negative = Reply.Status;
                    Config->Adapters[Config->Servers[Server].Adapter].Negative = TRUE;
                    if (ResolverAllNegative(Config))
                    {
                        closesocket(Sockets[0]);
                        closesocket(Sockets[1]);
                        return Negative;
                    }
                    if (Round + 1 < DNS_RESOLVER_CORE_ATTEMPTS && !ResolverHasPendingAdapter(Config))
                    {
                        Deadline = Now;
                        break;
                    }
                }
                else if (Reply.Status != ERROR_SUCCESS)
                {
                    Failure = Reply.Status;
                    Config->Servers[Server].Failed = TRUE;
                    if (!ResolverFailOver(Config, Sockets, Query, QueryLength))
                    {
                        closesocket(Sockets[0]);
                        closesocket(Sockets[1]);
                        return Negative != ERROR_SUCCESS ? Negative : Failure;
                    }
                }
            }
        }
        ResolverReduceSilentServers(Config);
    }

    closesocket(Sockets[0]);
    closesocket(Sockets[1]);
    return Negative != ERROR_SUCCESS ? Negative : Failure;
}

static
ULONG
ResolverLlmnrLinks(PULONG Links4, PULONG Count4, PULONG Links6, PULONG Count6)
{
    ULONG Size = 16384;
    PIP_ADAPTER_ADDRESSES List, Adapter;
    DWORD Error;

    *Count4 = *Count6 = 0;
    for (;;)
    {
        List = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
        if (!List)
            return 0;
        Error = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                                     GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME, NULL, List, &Size);
        if (Error != ERROR_BUFFER_OVERFLOW)
            break;
        RtlFreeHeap(RtlGetProcessHeap(), 0, List);
    }
    if (Error != ERROR_SUCCESS)
    {
        RtlFreeHeap(RtlGetProcessHeap(), 0, List);
        return 0;
    }

    for (Adapter = List; Adapter; Adapter = Adapter->Next)
    {
        PIP_ADAPTER_UNICAST_ADDRESS Unicast;
        BOOL Have4 = FALSE, Have6 = FALSE;

        if (Adapter->OperStatus != IfOperStatusUp || Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        for (Unicast = Adapter->FirstUnicastAddress; Unicast; Unicast = Unicast->Next)
        {
            const SOCKADDR *Address = Unicast->Address.lpSockaddr;

            if (!Address)
                continue;
            if (Address->sa_family == AF_INET && !Have4 && *Count4 < DNS_MAX_ADAPTERS)
            {
                Links4[(*Count4)++] = ((const SOCKADDR_IN *)Address)->sin_addr.s_addr;
                Have4 = TRUE;
            }
            else if (Address->sa_family == AF_INET6 && !Have6 && Adapter->Ipv6IfIndex && *Count6 < DNS_MAX_ADAPTERS)
            {
                Links6[(*Count6)++] = Adapter->Ipv6IfIndex;
                Have6 = TRUE;
            }
        }
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, List);
    return *Count4 + *Count6;
}

static
DNS_STATUS
ResolverMulticastQuery(PCWSTR Name, WORD Type, BOOL Mdns, PDNS_RECORDW *Result)
{
    ULONG Links4[DNS_MAX_ADAPTERS], Links6[DNS_MAX_ADAPTERS], Count4, Count6, i;
    UCHAR Query[DNS_MESSAGE_MAX_QUERY], Packet[DNS_UDP_SIZE + 256];
    SOCKADDR_IN Group4;
    SOCKADDR_IN6 Group6;
    SOCKET Sockets[2];
    DWORD Start, Hops = 1;
    INT QueryLength, Round;
    WORD Id;

    if (!ResolverLlmnrLinks(Links4, &Count4, Links6, &Count6))
        return ERROR_INVALID_NAME;

    Id = ResolverRandomId();
    QueryLength = DnsMessageWriteQuery(Name, Type, Id, 0, Query, sizeof(Query));
    if (QueryLength < 0)
        return ERROR_INVALID_NAME;

    RtlZeroMemory(&Group4, sizeof(Group4));
    Group4.sin_family = AF_INET;
    Group4.sin_port = htons(Mdns ? MDNS_PORT : LLMNR_PORT);
    Group4.sin_addr.s_addr = htonl(Mdns ? 0xE00000FB : 0xE00000FC);
    RtlZeroMemory(&Group6, sizeof(Group6));
    Group6.sin6_family = AF_INET6;
    Group6.sin6_port = htons(Mdns ? MDNS_PORT : LLMNR_PORT);
    Group6.sin6_addr.s6_addr[0] = 0xFF;
    Group6.sin6_addr.s6_addr[1] = 0x02;
    Group6.sin6_addr.s6_addr[13] = Mdns ? 0x00 : 0x01;
    Group6.sin6_addr.s6_addr[15] = Mdns ? 0xFB : 0x03;

    Sockets[0] = Count4 ? socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP) : INVALID_SOCKET;
    Sockets[1] = Count6 ? socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP) : INVALID_SOCKET;
    if (Sockets[0] != INVALID_SOCKET)
        setsockopt(Sockets[0], IPPROTO_IP, IP_MULTICAST_TTL, (PCHAR)&Hops, sizeof(Hops));
    if (Sockets[1] != INVALID_SOCKET)
        setsockopt(Sockets[1], IPPROTO_IPV6, IPV6_MULTICAST_HOPS, (PCHAR)&Hops, sizeof(Hops));

    Start = GetTickCount();
    for (Round = 0; Round < LLMNR_ROUNDS; Round++)
    {
        DWORD Deadline = Start + (Round + 1) * LLMNR_RESEND;

        for (i = 0; i < Count4 && Sockets[0] != INVALID_SOCKET; i++)
        {
            setsockopt(Sockets[0], IPPROTO_IP, IP_MULTICAST_IF, (PCHAR)&Links4[i], sizeof(Links4[i]));
            sendto(Sockets[0], (PCHAR)Query, QueryLength, 0, (const SOCKADDR *)&Group4, sizeof(Group4));
        }
        for (i = 0; i < Count6 && Sockets[1] != INVALID_SOCKET; i++)
        {
            setsockopt(Sockets[1], IPPROTO_IPV6, IPV6_MULTICAST_IF, (PCHAR)&Links6[i], sizeof(Links6[i]));
            Group6.sin6_scope_id = Links6[i];
            sendto(Sockets[1], (PCHAR)Query, QueryLength, 0, (const SOCKADDR *)&Group6, sizeof(Group6));
        }

        for (;;)
        {
            LONG Remaining = (LONG)(Deadline - GetTickCount());
            struct timeval Wait;
            fd_set Read;
            ULONG s;

            if (Remaining <= 0)
                break;
            FD_ZERO(&Read);
            for (s = 0; s < 2; s++)
            {
                if (Sockets[s] != INVALID_SOCKET)
                    FD_SET(Sockets[s], &Read);
            }
            Wait.tv_sec = Remaining / 1000;
            Wait.tv_usec = (Remaining % 1000) * 1000;
            if (select(0, &Read, NULL, NULL, &Wait) <= 0)
                break;

            for (s = 0; s < 2; s++)
            {
                RESOLVER_REPLY Reply;
                INT Received;

                if (Sockets[s] == INVALID_SOCKET || !FD_ISSET(Sockets[s], &Read))
                    continue;
                Received = recvfrom(Sockets[s], (PCHAR)Packet, sizeof(Packet), 0, NULL, NULL);
                if (Received <= 0)
                    continue;
                ResolverParseReply(Packet, Received, Id, Name, Type, &Reply);
                if (Reply.Final && Reply.Status == ERROR_SUCCESS && Reply.Records)
                {
                    *Result = Reply.Records;
                    if (Sockets[0] != INVALID_SOCKET)
                        closesocket(Sockets[0]);
                    if (Sockets[1] != INVALID_SOCKET)
                        closesocket(Sockets[1]);
                    return ERROR_SUCCESS;
                }
                DnsMessageFreeRecords(Reply.Records);
            }
        }
    }

    if (Sockets[0] != INVALID_SOCKET)
        closesocket(Sockets[0]);
    if (Sockets[1] != INVALID_SOCKET)
        closesocket(Sockets[1]);
    return ERROR_INVALID_NAME;
}

static
VOID
ResolverUseServers(PRESOLVER_CONFIG Config, const DNS_ADDR_ARRAY *Servers)
{
    ULONG i;

    Config->AdapterCount = 1;
    Config->ServerCount = 0;
    RtlZeroMemory(&Config->Adapters[0], sizeof(Config->Adapters[0]));
    for (i = 0; i < Servers->AddrCount && Config->ServerCount < DNS_MAX_SERVERS; i++)
    {
        PRESOLVER_SERVER Slot = &Config->Servers[Config->ServerCount];

        RtlZeroMemory(Slot, sizeof(*Slot));
        RtlCopyMemory(&Slot->Address, Servers->AddrArray[i].MaxSa, sizeof(Slot->Address));
        if (Slot->Address.si_family == AF_INET)
            Slot->Address.Ipv4.sin_port = Slot->Address.Ipv4.sin_port ? Slot->Address.Ipv4.sin_port : htons(DNS_PORT);
        else if (Slot->Address.si_family == AF_INET6)
            Slot->Address.Ipv6.sin6_port = Slot->Address.Ipv6.sin6_port ? Slot->Address.Ipv6.sin6_port : htons(DNS_PORT);
        else
            continue;
        Config->ServerCount++;
    }
    Config->Adapters[0].ServerCount = Config->ServerCount;
}

static
BOOL
ResolverIsLocalDomain(PCWSTR Name)
{
    SIZE_T Length = wcslen(Name);

    if (Length && Name[Length - 1] == L'.')
        Length--;
    return Length > 6 && !_wcsnicmp(Name + Length - 6, L".local", 6);
}

DNS_STATUS
DnsIntResolve(LPCWSTR Name, WORD Type, DWORD Options, const DNS_ADDR_ARRAY *Servers, PDNS_RECORDW *Result)
{
    PRESOLVER_CONFIG Config;
    DNS_STATUS Status, First = ERROR_SUCCESS;
    BOOL SingleLabel = !wcschr(Name, L'.');
    ULONG i;

    *Result = NULL;
    if (Options & DNS_QUERY_NO_WIRE_QUERY)
        return DNS_ERROR_RCODE_NAME_ERROR;

    ResolverStartWinsock();
    if (Options & DNS_QUERY_MULTICAST_ONLY)
        return SingleLabel ? ResolverMulticastQuery(Name, Type, FALSE, Result) : ERROR_INVALID_NAME;
    if (!Servers && !(Options & DNS_QUERY_NO_MULTICAST) && ResolverIsLocalDomain(Name) &&
        ResolverMulticastQuery(Name, Type, TRUE, Result) == ERROR_SUCCESS)
        return ERROR_SUCCESS;

    Config = RtlAllocateHeap(RtlGetProcessHeap(), 0, sizeof(*Config));
    if (!Config)
        return ERROR_OUTOFMEMORY;

    Status = ResolverLoadConfig(Config, Name, Options);
    if (Servers && (Status == ERROR_SUCCESS || Status == DNS_ERROR_NO_DNS_SERVERS))
    {
        ResolverUseServers(Config, Servers);
        Status = Config->ServerCount ? ERROR_SUCCESS : DNS_ERROR_NO_DNS_SERVERS;
        if (!Config->CandidateCount)
            ResolverAddCandidate(Config, Name, NULL);
    }
    if (Status != ERROR_SUCCESS && (Status != DNS_ERROR_NO_DNS_SERVERS || !SingleLabel))
    {
        RtlFreeHeap(RtlGetProcessHeap(), 0, Config);
        return Status;
    }
    if (Status != ERROR_SUCCESS)
        Config->CandidateCount = 0;

    for (i = 0; i < Config->CandidateCount; i++)
    {
        Status = ResolverQueryName(Config, Config->Candidates[i], Type, Options, Result);
        DPRINT("DnsIntResolve(%S, %u) -> %lu\n", Config->Candidates[i], Type, Status);
        if (Status == ERROR_SUCCESS)
            break;
        if (First == ERROR_SUCCESS)
            First = Status;
        if (Status != DNS_ERROR_RCODE_NAME_ERROR && Status != DNS_INFO_NO_RECORDS)
            break;
    }

    if (SingleLabel && !Servers && (!Config->CandidateCount || Status != ERROR_SUCCESS))
    {
        Status = (Options & DNS_QUERY_NO_MULTICAST) ? ERROR_INVALID_NAME : ResolverMulticastQuery(Name, Type, FALSE, Result);
        if (Status != ERROR_SUCCESS && First == ERROR_SUCCESS)
            First = Status;
    }

    RtlFreeHeap(RtlGetProcessHeap(), 0, Config);
    return Status == ERROR_SUCCESS ? Status : First;
}
