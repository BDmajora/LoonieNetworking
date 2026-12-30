/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The DHCP client against a scripted server on a simulated clock; expected values measured on Windows 11
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

/* The host C library has some names of winsock2.h */
#define timeval host_timeval
#define u_char host_u_char
#define u_short host_u_short
#define u_int host_u_int
#define u_long host_u_long
#define fd_set host_fd_set
#define select host_select
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <fcntl.h>
#undef timeval
#undef u_char
#undef u_short
#undef u_int
#undef u_long
#undef fd_set
#undef select

#include "base/services/dhcpcsvc/include/rosdhcp.h"

#undef assert
#define assert(x) ASSERT(x)
#include "base/services/dhcpcsvc/dhcp/compat.c"
#include "base/services/dhcpcsvc/dhcp/retransmit.c"
#include "base/services/dhcpcsvc/dhcp/leaseopts.c"
#include "base/services/dhcpcsvc/dhcp/tables.c"
#include "base/services/dhcpcsvc/dhcp/hash.c"
#include "base/services/dhcpcsvc/dhcp/options.c"
#include "base/services/dhcpcsvc/dhcp/dhclient.c"
#include "base/services/dhcpcsvc/dhcp/util.c"
#include <hostcheck.h>

#define IP(a, b, c, d) ((ULONG)(a) | (ULONG)(b) << 8 | (ULONG)(c) << 16 | (ULONG)(d) << 24)
#define GUEST IP(10, 9, 0, 2)
#define SERVER IP(10, 9, 0, 1)

typedef struct
{
    ULONGLONG Time;
    ULONG Xid, Client, Wanted, Server, Destination;
    USHORT Flags;
    UCHAR Type, Options[32];
    ULONG OptionCount;
    int NameLength;
} SENT;

static DHCP_ADAPTER Adapter;
void (*bootp_packet_handler)(struct interface_info *, struct dhcp_packet *, int, unsigned int, struct iaddr, struct hardware *);
static SENT Sent[64];
static ULONG SentCount, RandomValue = 0x1000;
static ULONGLONG Now = 1000000;
static ULONG Address, Mask;
static NL_DAD_STATE DadState;
static MIB_IPFORWARDROW Routes[80];
static ULONG RouteCount;
static struct { ULONGLONG When; void (*Function)(void *); void *Context; } Timers[16];
static struct { CHAR Name[40]; BYTE Data[600]; DWORD Size, Type; } Values[64];

DHCP_ADAPTER *AdapterFindInfo(struct interface_info *Info) { return &Adapter; }
DHCP_ADAPTER *AdapterFindIndex(unsigned int Index) { return &Adapter; }
ULONGLONG WINAPI GetTickCount64(VOID) { return Now; }
DWORD WINAPI GetTickCount(VOID) { return (DWORD)Now; }
BOOLEAN WINAPI SystemFunction036(PVOID Buffer, ULONG Size)
{
    HOST_CHECK(Size == sizeof(ULONG));
    *(PULONG)Buffer = RandomValue += 0x01000193;
    return TRUE;
}
ULONG WINAPI RtlRandom(PULONG Seed) { return *Seed; }
VOID ApiInit(VOID) { }
VOID AdapterInit(VOID) { }
VOID ApiSignalLeaseChange(VOID) { }
char * WSAAPI inet_ntoa(struct in_addr in)
{
    static CHAR Text[16];

    RtlIpv4AddressToStringA(&in, Text);
    return Text;
}

void add_timeout_ms(ULONGLONG When, void (*Function)(void *), void *Context)
{
    ULONG Index, Free = ARRAYSIZE(Timers);

    for (Index = 0; Index < ARRAYSIZE(Timers); Index++)
    {
        if (Timers[Index].Function == Function)
            break;
        if (!Timers[Index].Function && Free == ARRAYSIZE(Timers))
            Free = Index;
    }
    if (Index == ARRAYSIZE(Timers))
        Index = Free;
    HOST_CHECK(Index < ARRAYSIZE(Timers));
    Timers[Index].When = When;
    Timers[Index].Function = Function;
    Timers[Index].Context = Context;
}

void add_timeout(time_t When, void (*Function)(void *), void *Context)
{
    add_timeout_ms((ULONGLONG)When * 1000, Function, Context);
}

void cancel_timeout(void (*Function)(void *), void *Context)
{
    ULONG Index;

    for (Index = 0; Index < ARRAYSIZE(Timers); Index++)
        if (Timers[Index].Function == Function)
            Timers[Index].Function = NULL;
}

static void Run(ULONG Milliseconds)
{
    ULONGLONG End = Now + Milliseconds;

    for (;;)
    {
        ULONG Index, First = ARRAYSIZE(Timers);
        void (*Function)(void *);

        for (Index = 0; Index < ARRAYSIZE(Timers); Index++)
            if (Timers[Index].Function && (First == ARRAYSIZE(Timers) || Timers[Index].When < Timers[First].When))
                First = Index;
        if (First == ARRAYSIZE(Timers) || Timers[First].When > End)
            break;
        if (Timers[First].When > Now)
            Now = Timers[First].When;
        Function = Timers[First].Function;
        Timers[First].Function = NULL;
        Function(Timers[First].Context);
    }
    Now = End;
}

ssize_t send_packet(struct interface_info *Info, struct dhcp_packet *Packet, size_t Length, struct in_addr From,
                    struct sockaddr_in *To, struct hardware *Hardware)
{
    SENT *Entry = &Sent[SentCount++ % ARRAYSIZE(Sent)];
    const UCHAR *p = Packet->options + 4, *End = (const UCHAR *)Packet + Length;

    memset(Entry, 0, sizeof(*Entry));
    Entry->Time = Now;
    Entry->Xid = Packet->xid;
    Entry->Client = Packet->ciaddr.s_addr;
    Entry->Flags = Packet->flags;
    Entry->Destination = To->sin_addr.s_addr;
    while (p < End && *p != 255)
    {
        if (!*p)
        {
            p++;
            continue;
        }
        Entry->Options[Entry->OptionCount++] = *p;
        if (*p == 53) Entry->Type = p[2];
        if (*p == 50) memcpy(&Entry->Wanted, p + 2, 4);
        if (*p == 54) memcpy(&Entry->Server, p + 2, 4);
        if (*p == 81) Entry->NameLength = p[1] - 3;
        p += 2 + p[1];
    }
    return Length;
}

static SENT *Last(void) { return &Sent[(SentCount - 1) % ARRAYSIZE(Sent)]; }

DWORD WINAPI AddIPAddress(IPAddr New, IPMask NewMask, DWORD Index, PULONG Context, PULONG Instance)
{
    HOST_CHECK(Address == 0);
    Address = New;
    Mask = NewMask;
    *Context = New;
    return NO_ERROR;
}

DWORD WINAPI DeleteIPAddress(ULONG Context)
{
    HOST_CHECK(Context == Address);
    Address = Mask = 0;
    return NO_ERROR;
}

static ULONG FindRoute(const MIB_IPFORWARDROW *Route)
{
    ULONG Index;

    for (Index = 0; Index < RouteCount; Index++)
        if (Routes[Index].dwForwardDest == Route->dwForwardDest && Routes[Index].dwForwardMask == Route->dwForwardMask &&
            Routes[Index].dwForwardNextHop == Route->dwForwardNextHop)
            break;
    return Index;
}

DWORD WINAPI CreateIpForwardEntry(PMIB_IPFORWARDROW Route)
{
    HOST_CHECK(FindRoute(Route) == RouteCount);
    Routes[RouteCount++] = *Route;
    return NO_ERROR;
}

DWORD WINAPI DeleteIpForwardEntry(PMIB_IPFORWARDROW Route)
{
    ULONG Index = FindRoute(Route);

    if (Index == RouteCount)
        return ERROR_NOT_FOUND;
    Routes[Index] = Routes[--RouteCount];
    return NO_ERROR;
}

static BOOL HasRoute(ULONG Destination, ULONG RouteMask, ULONG Gateway, ULONG Metric)
{
    MIB_IPFORWARDROW Route = { 0 };
    ULONG Index;

    Route.dwForwardDest = Destination;
    Route.dwForwardMask = RouteMask;
    Route.dwForwardNextHop = Gateway;
    Index = FindRoute(&Route);
    return Index < RouteCount && Routes[Index].dwForwardMetric1 == Metric;
}

NTSTATUS NTAPI NtOpenFile(PHANDLE File, ACCESS_MASK Access, POBJECT_ATTRIBUTES Attributes, PIO_STATUS_BLOCK Iosb,
                          ULONG Share, ULONG Options)
{
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI NtDeviceIoControlFile(HANDLE File, HANDLE Event, PIO_APC_ROUTINE Apc, PVOID Context, PIO_STATUS_BLOCK Iosb,
                                     ULONG Code, PVOID In, ULONG InLength, PVOID Out, ULONG OutLength)
{
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI NtClose(HANDLE File) { return STATUS_SUCCESS; }

DWORD WINAPI GetIpAddrTable(PMIB_IPADDRTABLE Table, PULONG Size, BOOL Order)
{
    if (!Table)
    {
        *Size = sizeof(*Table);
        return ERROR_INSUFFICIENT_BUFFER;
    }
    Table->dwNumEntries = Address != 0;
    Table->table[0].dwIndex = 7;
    Table->table[0].dwAddr = Address;
    Table->table[0].dwMask = Mask;
    return NO_ERROR;
}

DWORD WINAPI GetUnicastIpAddressTable(ADDRESS_FAMILY Family, PMIB_UNICASTIPADDRESS_TABLE *Table)
{
    static MIB_UNICASTIPADDRESS_TABLE Static;

    Static.NumEntries = Address != 0;
    Static.Table[0].InterfaceIndex = 7;
    Static.Table[0].Address.Ipv4.sin_addr.s_addr = Address;
    Static.Table[0].DadState = DadState;
    *Table = &Static;
    return NO_ERROR;
}

VOID WINAPI FreeMibTable(PVOID Table) { }
DWORD WINAPI GetIpInterfaceEntry(PMIB_IPINTERFACE_ROW Row) { Row->LinkLocalAddressTimeout = 6500; return NO_ERROR; }
HANDLE WINAPI GetProcessHeap(VOID) { return NULL; }
PVOID WINAPI HeapAlloc(HANDLE Heap, DWORD Flags, SIZE_T Size) { return calloc(1, Size); }
BOOL WINAPI HeapFree(HANDLE Heap, DWORD Flags, PVOID Block) { free(Block); return TRUE; }

PSTR NTAPI RtlIpv4AddressToStringA(const struct in_addr *Value, PSTR Text)
{
    const UCHAR *b = (const UCHAR *)Value;

    return Text + sprintf(Text, "%u.%u.%u.%u", b[0], b[1], b[2], b[3]);
}

static ULONG FindValue(PCSTR Name)
{
    ULONG Index;

    for (Index = 0; Index < ARRAYSIZE(Values) - 1 && Values[Index].Name[0]; Index++)
        if (!strcmp(Values[Index].Name, Name))
            break;
    return Index;
}

LONG WINAPI RegOpenKeyExA(HKEY Key, LPCSTR Name, DWORD Options, REGSAM Access, PHKEY Result) { *Result = (HKEY)1; return 0; }
LONG WINAPI RegCreateKeyExA(HKEY Key, LPCSTR Name, DWORD Reserved, LPSTR Class, DWORD Options, REGSAM Access,
                            LPSECURITY_ATTRIBUTES Security, PHKEY Result, LPDWORD Disposition) { *Result = (HKEY)1; return 0; }
LONG WINAPI RegCloseKey(HKEY Key) { return 0; }

LONG WINAPI RegQueryValueExA(HKEY Key, LPCSTR Name, LPDWORD Reserved, LPDWORD Type, LPBYTE Data, LPDWORD Size)
{
    ULONG Index = FindValue(Name);

    if (!Values[Index].Size)
        return ERROR_FILE_NOT_FOUND;
    HOST_CHECK(Values[Index].Size <= *Size);
    memcpy(Data, Values[Index].Data, Values[Index].Size);
    *Size = Values[Index].Size;
    *Type = Values[Index].Type;
    return 0;
}

LONG WINAPI RegSetValueExA(HKEY Key, LPCSTR Name, DWORD Reserved, DWORD Type, const BYTE *Data, DWORD Size)
{
    ULONG Index = FindValue(Name);

    HOST_CHECK(Size <= sizeof(Values[Index].Data));
    strcpy(Values[Index].Name, Name);
    memset(Values[Index].Data, 0xAA, sizeof(Values[Index].Data));
    memcpy(Values[Index].Data, Data, Size);
    Values[Index].Size = Size;
    Values[Index].Type = Type;
    return 0;
}

LONG WINAPI RegDeleteValueA(HKEY Key, LPCSTR Name)
{
    Values[FindValue(Name)].Size = 0;
    return 0;
}

LONG WINAPI RegDeleteValueW(HKEY Key, LPCWSTR Name)
{
    CHAR Text[40];
    ULONG Index = 0;

    while ((Text[Index] = (CHAR)Name[Index]) != 0)
        Index++;
    return RegDeleteValueA(Key, Text);
}

static BOOL IsValue(PCSTR Name, const void *Data, DWORD Size)
{
    ULONG Index = FindValue(Name);

    return Values[Index].Size == Size && !memcmp(Values[Index].Data, Data, Size);
}

typedef struct { ULONG Lease, Renewal, Rebind, Mask, Server; const UCHAR *Extra; ULONG ExtraLength; BOOL Bootp; } REPLY;
static const REPLY Normal = { 3600, 0, 0, IP(255, 255, 255, 0), SERVER };

static void Reply(UCHAR Type, ULONG Offered, const REPLY *What)
{
    static struct dhcp_packet Packet;
    struct iaddr From = { 4 };
    UCHAR *p = Packet.options + 4;

    memset(&Packet, 0, sizeof(Packet));
    Packet.op = BOOTREPLY;
    Packet.htype = 1;
    Packet.hlen = 6;
    Packet.xid = Last()->Xid;
    Packet.yiaddr.s_addr = Offered;
    memcpy(Packet.chaddr, Adapter.DhclientInfo.hw_address.haddr, 6);
    memcpy(Packet.options, DHCP_OPTIONS_COOKIE, 4);
#define OPTION(Code, Value) do { ULONG v = (Value); *p++ = (Code); *p++ = 4; memcpy(p, &v, 4); p += 4; } while (0)
    if (!What->Bootp)
    {
        *p++ = 53; *p++ = 1; *p++ = Type;
    }
    if (What->Server)
        OPTION(54, What->Server);
    if (Type != DHCPNAK)
    {
        if (What->Mask) OPTION(1, What->Mask);
        if (What->Lease) OPTION(51, htonl(What->Lease));
        if (What->Renewal) OPTION(58, htonl(What->Renewal));
        if (What->Rebind) OPTION(59, htonl(What->Rebind));
        memcpy(p, What->Extra, What->ExtraLength);
        p += What->ExtraLength;
    }
    *p++ = 255;
    memcpy(From.iabuf, &What->Server, 4);
    do_packet(&Adapter.DhclientInfo, &Packet, sizeof(Packet), 67, From, NULL);
}

static void Start(void)
{
    static const UCHAR Hardware[6] = { 0x52, 0x54, 0, 9, 0, 2 };
    struct client_config *Config = &Adapter.DhclientConfig;

    state_stop(&Adapter.DhclientInfo);
    memset(&Adapter, 0, sizeof(Adapter));
    memset(Timers, 0, sizeof(Timers));
    memset(Values, 0, sizeof(Values));
    SentCount = RouteCount = Address = Mask = 0;
    DadState = IpDadStatePreferred;
    Now += 1000000;
    Adapter.IfMib.dwIndex = 7;
    Adapter.DhclientInfo.client = &Adapter.DhclientState;
    Adapter.DhclientState.config = Config;
    Adapter.DhclientInfo.hw_address.hlen = 6;
    Adapter.DhclientInfo.hw_address.htype = 1;
    memcpy(Adapter.DhclientInfo.hw_address.haddr, Hardware, 6);
    strcpy(Adapter.DhclientInfo.name, "{guid}");
    Config->timeout = DHCP_PANIC_TIMEOUT;
    Config->retry_interval = DHCP_DISCOVER_INTERVAL;
    read_client_conf(&Adapter.DhclientInfo);
    Adapter.DhclientState.state = S_INIT;
    state_init(&Adapter.DhclientInfo);
}

static void Bind(const REPLY *What)
{
    Start();
    Reply(DHCPOFFER, GUEST, What);
    Reply(DHCPACK, GUEST, What);
    HOST_CHECK(Adapter.DhclientState.state == S_BOUND && Address == GUEST);
}

BOOL WINAPI GetComputerNameA(LPSTR Name, LPDWORD Size)
{
    strcpy(Name, "MACHINE");
    *Size = 7;
    return TRUE;
}

static void TestMessages(void)
{
    static const UCHAR Discover[] = { 53, 61, 12, 60, 55 }, Request[] = { 53, 61, 50, 54, 12, 81, 60, 55 };

    Start();
    HOST_CHECK(SentCount == 1 && Last()->Type == DHCPDISCOVER && !Last()->Wanted);
    HOST_CHECK(Last()->OptionCount == sizeof(Discover) && !memcmp(Last()->Options, Discover, sizeof(Discover)));
    Reply(DHCPOFFER, GUEST, &Normal);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST && Last()->Server == SERVER);
    HOST_CHECK(Last()->OptionCount == sizeof(Request) && !memcmp(Last()->Options, Request, sizeof(Request)));
    HOST_CHECK(Last()->NameLength == 7);
}

static void TestTimes(void)
{
    static const struct { ULONG Sent[3], Expected[3]; } Cases[] =
    {
        { { 3600, 0, 0 }, { 3600, 1800, 3150 } },
        { { 3600, 100, 200 }, { 3600, 100, 200 } },
        { { 0, 0, 0 }, { 3600, 1800, 3150 } },
        { { 3600, 3000, 100 }, { 3600, 1800, 3150 } },
        { { 24, 6, 12 }, { 24, 6, 12 } },
    };
    ULONG Index;

    for (Index = 0; Index < ARRAYSIZE(Cases); Index++)
    {
        REPLY What = Normal;
        struct client_lease *Lease;

        What.Lease = Cases[Index].Sent[0];
        What.Renewal = Cases[Index].Sent[1];
        What.Rebind = Cases[Index].Sent[2];
        Bind(&What);
        Lease = Adapter.DhclientState.active;
        HOST_CHECK_MSG(Lease->lease == Cases[Index].Expected[0] &&
                       Lease->renewal - Lease->obtained == Cases[Index].Expected[1] &&
                       Lease->rebind - Lease->obtained == Cases[Index].Expected[2] &&
                       Lease->expiry - Lease->obtained == Cases[Index].Expected[0],
                       "case %u: %u %u %u", (unsigned)Index, (unsigned)Lease->lease,
                       (unsigned)(Lease->renewal - Lease->obtained), (unsigned)(Lease->rebind - Lease->obtained));
    }
}

static void TestInfiniteLease(void)
{
    REPLY What = Normal;

    What.Lease = 0xFFFFFFFF;
    Bind(&What);
    Run(100000000);
    HOST_CHECK(Address == GUEST && SentCount == 2);
}

static void TestMask(void)
{
    REPLY What = Normal;

    What.Mask = 0;
    Bind(&What);
    HOST_CHECK(Mask == IP(255, 0, 0, 0));
}

static void TestAnswers(void)
{
    REPLY What = Normal;
    ULONG Xid;

    Start();
    What.Bootp = TRUE;
    What.Server = 0;
    Reply(0, GUEST, &What);
    HOST_CHECK(Adapter.DhclientState.state == S_SELECTING && !Address);

    What.Bootp = FALSE;
    Reply(DHCPOFFER, GUEST, &What);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->OptionCount == 7 && Last()->Wanted == GUEST);

    Start();
    Reply(DHCPOFFER, GUEST, &Normal);
    Reply(DHCPACK, GUEST + 1, &Normal);
    HOST_CHECK(Adapter.DhclientState.state == S_REQUESTING && !Address);

    Xid = Last()->Xid;
    Reply(DHCPNAK, 0, &Normal);
    HOST_CHECK(Last()->Type == DHCPDISCOVER && !Last()->Wanted && Last()->Xid != Xid);
}

static void TestRelease(void)
{
    ULONG Count;

    Bind(&Normal);
    state_release(&Adapter.DhclientInfo);
    HOST_CHECK(Last()->Type == DHCPRELEASE && Last()->Destination == SERVER && Last()->Client == GUEST);
    HOST_CHECK(!Address && !RouteCount);

    Count = SentCount;
    state_release(&Adapter.DhclientInfo);
    Run(60000);
    HOST_CHECK(SentCount == Count);

    Adapter.DhclientState.state = S_INIT;
    state_reboot(&Adapter.DhclientInfo);
    HOST_CHECK(Last()->Type == DHCPDISCOVER && Last()->Wanted == GUEST);

    Reply(DHCPOFFER, GUEST + 1, &Normal);
    HOST_CHECK(Last()->Type == DHCPDISCOVER);
    Reply(DHCPOFFER, GUEST, &Normal);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST);

    Bind(&Normal);
    state_release(&Adapter.DhclientInfo);
    Adapter.DhclientState.state = S_INIT;
    state_reboot(&Adapter.DhclientInfo);
    Reply(DHCPOFFER, GUEST + 1, &Normal);
    Run(1000);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST + 1);
}

static void TestOptions(void)
{
    static const UCHAR Extra[] = { 3, 8, 10, 9, 0, 1, 10, 9, 0, 6, 6, 8, 10, 9, 0, 1, 10, 9, 0, 7, 15, 8, 'l', 'a', 'b', '.', 't', 'e', 's', 't',
        46, 1, 2, 47, 5, 's', 'c', 'o', 'p', 'e', 33, 8, 10, 99, 1, 1, 10, 9, 0, 9, 44, 8, 10, 9, 0, 11, 10, 9, 0, 12,
        119, 15, 3, 'o', 'n', 'e', 4, 't', 'e', 's', 't', 0, 3, 't', 'w', 'o', 0xC0,
        119, 1, 4,
        121, 21, 16, 10, 77, 10, 9, 0, 1, 32, 10, 88, 1, 2, 10, 9, 0, 4, 0, 10, 9, 0, 5 };
    static const UCHAR Other[] = { 3, 4, 10, 9, 0, 6, 249, 5, 0, 10, 9, 0, 5 };
    REPLY What = Normal;

    What.Extra = Extra;
    What.ExtraLength = sizeof(Extra);
    Bind(&What);
    HOST_CHECK(RouteCount == 6);
    HOST_CHECK(HasRoute(0, 0, IP(10, 9, 0, 1), 0) && HasRoute(0, 0, IP(10, 9, 0, 6), 0) && HasRoute(0, 0, IP(10, 9, 0, 5), 1));
    HOST_CHECK(HasRoute(IP(10, 77, 0, 0), IP(255, 255, 0, 0), IP(10, 9, 0, 1), 1));
    HOST_CHECK(HasRoute(IP(10, 88, 1, 2), 0xFFFFFFFF, IP(10, 9, 0, 4), 1));
    HOST_CHECK(HasRoute(IP(10, 99, 1, 1), 0xFFFFFFFF, IP(10, 9, 0, 9), 1));
    HOST_CHECK(IsValue("DhcpNameServer", "10.9.0.1 10.9.0.7", 18));
    HOST_CHECK(IsValue("DhcpDomain", "lab.test", 9));
    HOST_CHECK(IsValue("DhcpDomainSearchList", "one.test,two.test", 18));
    HOST_CHECK(IsValue("DhcpDefaultGateway", "10.9.0.1\0" "10.9.0.6\0", 19));
    HOST_CHECK(IsValue("DhcpNameServerList", "10.9.0.11\0" "10.9.0.12\0", 21));
    HOST_CHECK(IsValue("DhcpNodeType", "\2\0\0\0", 4) && IsValue("DhcpScopeID", "scope", 6));
    HOST_CHECK(IsValue("DhcpSubnetMaskOpt", "255.255.255.0\0", 15));

    Run(1800000);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Client == GUEST && Last()->Destination == SERVER);
    What.Extra = Other;
    What.ExtraLength = sizeof(Other);
    What.Mask = IP(255, 255, 0, 0);
    Reply(DHCPACK, GUEST, &What);
    HOST_CHECK(Address == GUEST && Mask == IP(255, 255, 0, 0));
    HOST_CHECK(RouteCount == 2 && HasRoute(0, 0, IP(10, 9, 0, 6), 0) && HasRoute(0, 0, IP(10, 9, 0, 5), 1));
    HOST_CHECK(IsValue("DhcpDomainSearchList", "", 0) && IsValue("DhcpDomain", "", 0));

    Run(1800000);
    Reply(DHCPNAK, 0, &Normal);
    HOST_CHECK(!Address && !RouteCount && Last()->Type == DHCPDISCOVER && !Last()->Wanted);
}

static void TestExpiry(void)
{
    REPLY What = Normal;
    ULONGLONG End;
    ULONG Index;

    What.Lease = 24;
    What.Renewal = 6;
    What.Rebind = 12;
    Bind(&What);
    End = Now + 24000;
    Run(23900);
    HOST_CHECK(Address == GUEST);
    Run(2000);
    HOST_CHECK(!Address && !RouteCount);
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST && !Last()->Client && !Last()->Server);
    HOST_CHECK_MSG(Last()->Time >= End && Last()->Time <= End + 1000, "%lld ms after the end", (long long)(Last()->Time - End));
    Index = SentCount;
    Run(8000);
    HOST_CHECK(SentCount > Index && Sent[Index].Type == DHCPDISCOVER && Sent[Index].Wanted == GUEST);
    HOST_CHECK(Sent[Index].Time - Sent[Index - 1].Time == 6000);
    HOST_CHECK((UCHAR)Address == 169);
    Reply(DHCPOFFER, GUEST, &Normal);
    Reply(DHCPACK, GUEST, &Normal);
    HOST_CHECK(Address == GUEST && RouteCount == 0);
}

static void TestConflict(void)
{
    ULONGLONG Declined;
    ULONG Index;

    Start();
    Reply(DHCPOFFER, GUEST, &Normal);
    DadState = IpDadStateTentative;
    Reply(DHCPACK, GUEST, &Normal);
    Run(2500);
    HOST_CHECK(Address == GUEST && Last()->Type == DHCPREQUEST);
    DadState = IpDadStateDuplicate;
    Run(1000);
    HOST_CHECK(!Address && Last()->Type == DHCPDECLINE && Last()->Wanted == GUEST && Last()->Server == SERVER);
    Declined = Last()->Time;
    Index = SentCount;
    DadState = IpDadStatePreferred;
    Run(12000);
    HOST_CHECK(SentCount > Index && Sent[Index].Type == DHCPDISCOVER && !Sent[Index].Wanted);
    HOST_CHECK(Sent[Index].Time - Declined == 10000);
}

static void Relink(void)
{
    state_stop(&Adapter.DhclientInfo);
    Run(3000);
    Adapter.DhclientState.state = S_INIT;
    state_reboot(&Adapter.DhclientInfo);
}

static void TestRelink(void)
{
    ULONGLONG Start;
    ULONG Index;

    Bind(&Normal);
    Relink();
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST && !Last()->Client && !Last()->Server && Address == GUEST);
    Reply(DHCPACK, GUEST, &Normal);
    HOST_CHECK(Adapter.DhclientState.state == S_BOUND && Address == GUEST);

    Relink();
    Start = Now;
    Index = SentCount;
    Run(60000);
    HOST_CHECK(SentCount == Index + 5 && Adapter.DhclientState.state == S_BOUND && Address == GUEST);
    HOST_CHECK(Sent[Index + 1].Xid == Sent[Index].Xid && Sent[Index + 2].Xid != Sent[Index].Xid);
    HOST_CHECK(!Sent[Index + 1].Flags && Sent[Index + 2].Flags == htons(0x8000) && Sent[Index + 4].Flags == htons(0x8000));
    HOST_CHECK(Sent[Index + 2].Time - Start >= 7000 && Sent[Index + 2].Time - Start <= 13000);
    Run(1800000);
    HOST_CHECK(SentCount > Index + 5 && Sent[Index + 5].Type == DHCPREQUEST && Sent[Index + 5].Client == GUEST);

    Bind(&Normal);
    Relink();
    Reply(DHCPNAK, 0, &Normal);
    HOST_CHECK(!Address && Last()->Type == DHCPDISCOVER && !Last()->Wanted);

    Bind(&Normal);
    state_stop(&Adapter.DhclientInfo);
    Run(3700000);
    Relink();
    HOST_CHECK(!Address && Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST);
}

static void Restart(void)
{
    state_stop(&Adapter.DhclientInfo);
    memset(&Adapter.DhclientState, 0, sizeof(Adapter.DhclientState));
    Adapter.DhclientState.config = &Adapter.DhclientConfig;
    Adapter.NteContext = 0;
    memset(&Adapter.RouterMib, 0, sizeof(Adapter.RouterMib));
    Address = RouteCount = 0;
    restore_lease(&Adapter);
    Adapter.DhclientState.state = S_INIT;
    state_reboot(&Adapter.DhclientInfo);
}

static void TestRestart(void)
{
    ULONG Index;

    Bind(&Normal);
    Restart();
    HOST_CHECK(Last()->Type == DHCPREQUEST && Last()->Wanted == GUEST && !Last()->Client && !Last()->Server);
    Reply(DHCPACK, GUEST, &Normal);
    HOST_CHECK(Address == GUEST && Adapter.DhclientState.state == S_BOUND);

    Restart();
    Index = SentCount;
    Run(5999);
    HOST_CHECK(SentCount == Index);
    Run(10);
    HOST_CHECK(SentCount == Index + 1 && Last()->Type == DHCPDISCOVER && Last()->Wanted == GUEST);

    Bind(&Normal);
    state_release(&Adapter.DhclientInfo);
    Restart();
    HOST_CHECK(Last()->Type == DHCPDISCOVER && !Last()->Wanted);
}

static void TestRenew(void)
{
    ULONG Index;

    /* Windows 11 asks the server of the lease, with the address in use as source */
    Bind(&Normal);
    Index = SentCount;
    state_renew(&Adapter.DhclientInfo);
    HOST_CHECK(SentCount == Index + 1 && Last()->Type == DHCPREQUEST && Last()->Client == GUEST);
    HOST_CHECK(!Last()->Wanted && !Last()->Server && Address == GUEST);
    Reply(DHCPACK, GUEST, &Normal);
    HOST_CHECK(Address == GUEST && Adapter.DhclientState.state == S_BOUND);

    /* An answer for another address takes the lease away, and a new search starts 6 s later */
    state_renew(&Adapter.DhclientInfo);
    Index = SentCount;
    Reply(DHCPACK, GUEST + (50 << 24), &Normal);
    HOST_CHECK(!Address && Adapter.DhclientState.state == S_INIT);
    HOST_CHECK(SentCount == Index);
    Run(5900);
    HOST_CHECK(SentCount == Index);
    Run(200);
    HOST_CHECK(SentCount == Index + 1 && Last()->Type == DHCPDISCOVER && Last()->Wanted == GUEST);

    state_release(&Adapter.DhclientInfo);
    state_renew(&Adapter.DhclientInfo);
    HOST_CHECK(Last()->Type == DHCPDISCOVER);
}

int main(void)
{
    init_client();
    TestMessages();
    TestTimes();
    TestInfiniteLease();
    TestMask();
    TestAnswers();
    TestRelease();
    TestOptions();
    TestExpiry();
    TestConflict();
    TestRelink();
    TestRestart();
    TestRenew();
    return HOST_CHECK_DONE();
}
