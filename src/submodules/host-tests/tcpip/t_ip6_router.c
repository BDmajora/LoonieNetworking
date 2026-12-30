/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What router advertisements leave in the IPv6 routes and addresses, as measured on Windows 11
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/tcpip/ip/lwip_glue/ip6cfg.c"
#include "drivers/network/tcpip/ip/lwip_glue/ip.c"
#include <hostrt.h>

#define HIGH   0x08
#define LOW    0x18
#define ROWS   64
#define SECOND 10000000ULL

static struct netif Lan;
static IP_INTERFACE LanInterface;
static ULONG64 Now = 1000 * SECOND;
static ULONG Randoms;
static union { IP6_TABLE_HEADER Header; UCHAR Bytes[16384]; } Table;
static UCHAR Packet[512];
static ULONG PacketLength;

/* What the driver around the two files gives them */
u32_t sys_now(void) { return (u32_t)(Now / 10000); }
void sys_timeout(u32_t Milliseconds, sys_timeout_handler Handler, void *Argument) { }
unsigned int Random(void) { return ++Randoms; }
void TiSignalChange(void) { }
LONGLONG LibSysNowToSystemTime(u32_t Milliseconds) { return Milliseconds * 10000LL; }
void sys_arch_protect(sys_prot_t *Level) { }
void sys_arch_unprotect(sys_prot_t Level) { }
UINT IPAutomaticMetric(PIP_INTERFACE Interface) { return 25; }
err_t tcpip_callback_wait(tcpip_callback_fn Function, void *Argument) { Function(Argument); return ERR_OK; }
unsigned short LibIPChecksum(const void *Data, int Length)
{
    const UCHAR *Bytes = Data;
    ULONG Sum = 0;
    int i;

    for (i = 0; i < Length; i++)
        Sum += (i & 1) ? Bytes[i] << 8 : Bytes[i];
    while (Sum >> 16)
        Sum = (Sum & 0xFFFF) + (Sum >> 16);
    return (unsigned short)Sum;
}
unsigned short tcpip_chksum(const void *Data, int Length) { return LibIPChecksum(Data, Length); }

NTSTATUS NTAPI
BCryptGenRandom(BCRYPT_ALG_HANDLE Algorithm, PUCHAR Buffer, ULONG Length, ULONG Flags)
{
    while (Length--)
        *Buffer++ = (UCHAR)(0x11 * ++Randoms);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI
BCryptCreateHash(BCRYPT_ALG_HANDLE Algorithm, BCRYPT_HASH_HANDLE *Hash, PUCHAR Object, ULONG ObjectLength, PUCHAR Secret,
                 ULONG SecretLength, ULONG Flags)
{
    static UCHAR State[8];

    memset(State, 0x25, sizeof(State));
    *Hash = State;
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI
BCryptHashData(BCRYPT_HASH_HANDLE Hash, PUCHAR Input, ULONG Length, ULONG Flags)
{
    PUCHAR State = Hash;
    ULONG i;

    for (i = 0; i < Length; i++)
        State[i % 8] = (UCHAR)(State[i % 8] * 31 + Input[i]);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI
BCryptFinishHash(BCRYPT_HASH_HANDLE Hash, PUCHAR Output, ULONG Length, ULONG Flags)
{
    memset(Output, 0, Length);
    memcpy(Output, Hash, 8);
    return STATUS_SUCCESS;
}

NTSTATUS NTAPI BCryptDestroyHash(BCRYPT_HASH_HANDLE Hash) { return STATUS_SUCCESS; }

static err_t Output(struct netif *Netif, struct pbuf *p, const ip6_addr_t *Address) { return ERR_OK; }

static err_t
Initialize(struct netif *Netif)
{
    Netif->output_ip6 = Output;
    Netif->mtu = Netif->mtu6 = 1500;
    Netif->hwaddr_len = 6;
    Netif->flags = NETIF_FLAG_ETHERNET;
    return ERR_OK;
}

static ip6_addr_t
Address(const char *Text)
{
    ip6_addr_t Result;

    HOST_CHECK(ip6addr_aton(Text, &Result));
    ip6_addr_clear_zone(&Result);
    return Result;
}

static void
Put(const void *Data, ULONG Length)
{
    ASSERT(PacketLength + Length <= sizeof(Packet));
    memcpy(Packet + PacketLength, Data, Length);
    PacketLength += Length;
}

void
tcp_netif_ip_addr_changed(const ip_addr_t *Old, const ip_addr_t *New)
{
    (void)Old;
    (void)New;
}

void
udp_netif_ip_addr_changed(const ip_addr_t *Old, const ip_addr_t *New)
{
    (void)Old;
    (void)New;
}

static void
Begin(UCHAR Flags, USHORT Lifetime, ULONG Reachable, ULONG Retransmit)
{
    struct ra_header Ra = { ICMP6_TYPE_RA, 0, 0, 64, Flags, lwip_htons(Lifetime), lwip_htonl(Reachable), lwip_htonl(Retransmit) };

    PacketLength = 0;
    Put(&Ra, sizeof(Ra));
}

static void
Prefix(const char *Text, UCHAR Length, UCHAR Flags, ULONG Valid, ULONG Preferred)
{
    struct prefix_option Option = { ND6_OPTION_TYPE_PREFIX_INFO, 4, Length, Flags, lwip_htonl(Valid), lwip_htonl(Preferred) };
    ip6_addr_t Value = Address(Text);

    ip6_addr_copy_to_packed(Option.prefix, Value);
    Put(&Option, sizeof(Option));
}

static void
Route(const char *Text, UCHAR Length, UCHAR Flags, ULONG Lifetime)
{
    UCHAR Header[4] = { ND6_OPTION_TYPE_ROUTE_INFO, 3, Length, Flags };
    ULONG Value = lwip_htonl(Lifetime);
    ip6_addr_t Target = Address(Text);

    Put(Header, sizeof(Header));
    Put(&Value, sizeof(Value));
    Put(Target.addr, 16);
}

static void
Advertise(const char *Router)
{
    ip6_addr_t Source = Address(Router), Destination = Address("ff02::1");
    struct pbuf *p = pbuf_alloc(PBUF_RAW, (u16_t)(sizeof(struct ip6_hdr) + PacketLength), PBUF_RAM);
    struct ip6_hdr *Header = p->payload;
    u16_t Checksum;

    IP6H_VTCFL_SET(Header, 6, 0, 0);
    IP6H_PLEN_SET(Header, PacketLength);
    IP6H_NEXTH_SET(Header, IP6_NEXTH_ICMP6);
    IP6H_HOPLIM_SET(Header, 255);
    ip6_addr_copy_to_packed(Header->src, Source);
    ip6_addr_copy_to_packed(Header->dest, Destination);
    memcpy(Header + 1, Packet, PacketLength);
    pbuf_remove_header(p, sizeof(*Header));
    Checksum = ip6_chksum_pseudo(p, IP6_NEXTH_ICMP6, p->tot_len, &Source, &Destination);
    memcpy((UCHAR *)p->payload + 2, &Checksum, 2);
    pbuf_add_header(p, sizeof(*Header));
    HOST_CHECK(ip6_input(p, &Lan) == ERR_OK);
}

static void
Wait(ULONG Seconds)
{
    while (Seconds--)
    {
        Now += SECOND;
        HostSetInterruptTime(Now);
        nd6_tmr();
        nd6_fast_tmr();
    }
}

static const void *
Rows(IP6_TABLE_ID Id, ULONG Size, PULONG Count)
{
    struct lib_ip6_query Query = { 0 };

    Query.TableId = Id;
    Query.Buffer = Table.Bytes;
    Query.Length = sizeof(Table);
    LibIP6QueryCallback(&Query);
    HOST_CHECK(sizeof(IP6_TABLE_HEADER) + Query.Needed <= sizeof(Table) && Query.Needed == Query.Count * Size);
    *Count = Query.Count;
    return Table.Bytes + sizeof(IP6_TABLE_HEADER);
}

static const IP6_ROUTE_ROW *
FindRoute(const char *Text, ULONG Length, const char *NextHop)
{
    ip6_addr_t Target = Address(Text), Hop = Address(NextHop);
    const IP6_ROUTE_ROW *Row, *Found = NULL;
    ULONG Count, i;

    Row = Rows(Ip6TableRoutes, sizeof(*Row), &Count);
    for (i = 0; i < Count; i++)
    {
        if (Row[i].PrefixLength != Length || memcmp(Row[i].Prefix, Target.addr, 16) || memcmp(Row[i].NextHop, Hop.addr, 16))
            continue;
        HOST_CHECK_MSG(!Found, "%s/%u twice", Text, Length);
        Found = &Row[i];
    }
    return Found;
}

static void
CheckRoute(const char *Text, ULONG Length, const char *NextHop, ULONG Metric, ULONG Valid, ULONG Preferred)
{
    const IP6_ROUTE_ROW *Row = FindRoute(Text, Length, NextHop);

    HOST_CHECK_MSG(Row && Row->Metric == Metric && Row->ValidLifetime == Valid && Row->PreferredLifetime == Preferred &&
                   Row->Protocol == MIB_IPPROTO_NETMGMT && Row->Origin == NlroRouterAdvertisement,
                   "%s/%u via %s: %s metric %u valid %u preferred %u", Text, Length, NextHop, Row ? "found" : "missing",
                   Row ? Row->Metric : 0, Row ? Row->ValidLifetime : 0, Row ? Row->PreferredLifetime : 0);
}

/* Row of the stable or of the temporary address in a /64 */
static BOOLEAN
FindAddress(const char *Text, ULONG Suffix, IP6_ADDRESS_ROW *Result)
{
    ip6_addr_t Target = Address(Text);
    const IP6_ADDRESS_ROW *Row;
    ULONG Count, i;

    Row = Rows(Ip6TableAddresses, sizeof(*Row), &Count);
    for (i = 0; i < Count; i++)
    {
        if (!memcmp(Row[i].Address, Target.addr, 8) && (Row[i].SuffixOrigin == IpSuffixOriginRandom) == (Suffix == IpSuffixOriginRandom))
        {
            *Result = Row[i];
            return TRUE;
        }
    }
    RtlZeroMemory(Result, sizeof(*Result));
    return FALSE;
}

static void
CheckBest(const char *Text, const char *NextHop, ULONG PrefixLength, ULONG Metric, const char *SourcePrefix)
{
    IP6_BEST_ROUTE Request = { 0 };
    ip6_addr_t Target = Address(Text), Hop = Address(NextHop), Source = Address(SourcePrefix);
    NTSTATUS Status;

    memcpy(Request.Destination, Target.addr, 16);
    Status = LibIP6GetBestRoute(&Request);
    HOST_CHECK_MSG(Status == STATUS_SUCCESS && !memcmp(Request.NextHop, Hop.addr, 16) && Request.PrefixLength == PrefixLength &&
                   Request.Metric == Metric, "%s: %x via ...%02x/%u metric %u", Text, Status, Request.NextHop[15],
                   Request.PrefixLength, Request.Metric);
    HOST_CHECK_MSG(!memcmp(Request.Source, Source.addr, 8), "%s from %02x%02x:%02x%02x:%02x%02x", Text, Request.Source[0],
                   Request.Source[1], Request.Source[2], Request.Source[3], Request.Source[4], Request.Source[5]);
}

int
main(void)
{
    ip6_addr_t LinkLocal = Address("fe80::2"), Target;
    const IP6_INTERFACE_ROW *Interface;
    IP6_ADDRESS_ROW Row;
    ULONG Count;
    s8_t Slot;

    HostSetInterruptTime(Now);
    mem_init();
    memp_init();
    LanInterface.Index = 2;
    LanInterface.AddressLength = 6;
    HOST_CHECK(netif_add_noaddr(&Lan, &LanInterface, Initialize, ip6_input) == &Lan);
    netif_set_up(&Lan);
    netif_set_link_up(&Lan);
    Lan.ip6_autoconfig_enabled = 1;
    HOST_CHECK(netif_add_ip6_address(&Lan, &LinkLocal, &Slot) == ERR_OK && Slot == 0);
    LibIP6HmacAlgorithm = &Randoms;
    LibIP6RaPcb = raw_new_ip_type(IPADDR_TYPE_V6, IP6_NEXTH_ICMP6);
    HOST_CHECK(LibIP6RaPcb != NULL);
    raw_recv(LibIP6RaPcb, LibIP6RaRecv, NULL);
    Wait(3);
    HOST_CHECK(netif_ip6_addr_state(&Lan, 0) == IP6_ADDR_PREFERRED);

    /* Everything is there at once: the addresses are used while their detection runs */
    Begin(0x40, 1800, 20000, 2000);
    Prefix("2001:db8:11::", 64, 0xc0, 7200, 3600);
    Route("2001:db8:99::", 48, HIGH, 900);
    Route("2001:db8:98::", 48, 0x10, 900);
    Advertise("fe80::a");
    CheckRoute("::", 0, "fe80::a", 256, 1800, 1350);
    CheckRoute("2001:db8:11::", 64, "::", 256, 7200, 5400);
    CheckRoute("2001:db8:99::", 48, "fe80::a", 16, 900, 675);
    HOST_CHECK(!FindRoute("2001:db8:98::", 48, "fe80::a"));
    HOST_CHECK(FindAddress("2001:db8:11::", 0, &Row) && Row.DadState == IpDadStatePreferred && Row.PrefixLength == 64);
    HOST_CHECK(FindAddress("2001:db8:11::", IpSuffixOriginRandom, &Row) && Row.DadState == IpDadStatePreferred && Row.PrefixLength == 128);
    memcpy(Target.addr, Row.Address, 16);
    ip6_addr_clear_zone(&Target);
    CheckBest("2001:db8:77::1", "fe80::a", 0, 256, "2001:db8:11::");
    Slot = netif_get_ip6_addr_match(&Lan, &Target);
    HOST_CHECK(Slot > 0 && ip6_addr_istentative(netif_ip6_addr_state(&Lan, Slot)));

    Interface = Rows(Ip6TableInterfaces, sizeof(*Interface), &Count);
    HOST_CHECK_MSG(Count == 1 && Interface->BaseReachableTime == 20000 && Interface->RetransmitTime == 2000,
                   "base reachable time %u retransmit time %u", Interface->BaseReachableTime, Interface->RetransmitTime);
    HOST_CHECK(Interface->ReachableTime >= 10000 && Interface->ReachableTime < 30000);
    HOST_CHECK(Interface->OtherStatefulConfiguration && !Interface->ManagedAddressConfiguration);

    /* Lifetimes run, the preferred one ends a quarter earlier; the other-stateful flag stays */
    Wait(100);
    HOST_CHECK(netif_ip6_addr_state(&Lan, Slot) == IP6_ADDR_PREFERRED);
    CheckRoute("::", 0, "fe80::a", 256, 1700, 1250);
    CheckRoute("2001:db8:99::", 48, "fe80::a", 16, 800, 575);

    /* A better router takes over, and leaves again when it is the worse one */
    Begin(HIGH, 1800, 0, 0);
    Prefix("2001:db8:22::", 64, 0xc0, 7200, 3600);
    Advertise("fe80::b");
    CheckRoute("::", 0, "fe80::b", 16, 1800, 1350);
    CheckRoute("2001:db8:22::", 64, "::", 16, 7200, 5400);
    CheckBest("2001:db8:77::1", "fe80::b", 0, 16, "2001:db8:22::");
    CheckBest("2001:db8:99::1", "fe80::a", 48, 16, "2001:db8:11::");
    Interface = Rows(Ip6TableInterfaces, sizeof(*Interface), &Count);
    HOST_CHECK(Interface->OtherStatefulConfiguration && Interface->BaseReachableTime == 20000);

    Begin(LOW, 1800, 0, 0);
    Prefix("2001:db8:22::", 64, 0xc0, 7200, 3600);
    Advertise("fe80::b");
    CheckRoute("::", 0, "fe80::b", 4096, 1800, 1350);
    CheckRoute("2001:db8:22::", 64, "::", 4096, 7200, 5400);
    CheckBest("2001:db8:77::1", "fe80::a", 0, 256, "2001:db8:11::");

    /* Withdrawn: the route goes, the addresses keep what the two-hour rule leaves them */
    Begin(0, 0, 0, 0);
    Prefix("2001:db8:22::", 64, 0xc0, 0, 0);
    Advertise("fe80::b");
    Wait(1);
    HOST_CHECK(!FindRoute("::", 0, "fe80::b"));
    HOST_CHECK(!FindRoute("2001:db8:22::", 64, "::"));
    HOST_CHECK(FindAddress("2001:db8:22::", 0, &Row) && Row.DadState == IpDadStateDeprecated && Row.ValidLifetime == 7199);
    HOST_CHECK(FindAddress("2001:db8:22::", IpSuffixOriginRandom, &Row) && Row.DadState == IpDadStateDeprecated && Row.ValidLifetime == 7199);

    /* A prefix is on the link whatever its length */
    Begin(0, 1800, 0, 0);
    Prefix("2001:db8:55::", 56, 0xc0, 7200, 3600);
    Prefix("fe80::", 56, 0xc0, 7200, 3600);
    Advertise("fe80::a");
    CheckRoute("2001:db8:55::", 56, "::", 256, 7200, 5400);
    HOST_CHECK(!FindRoute("fe80::", 56, "::"));
    HOST_CHECK(!FindAddress("2001:db8:55::", 0, &Row));
    CheckBest("2001:db8:55:7::1", "::", 56, 256, "2001:db8:11::");
    Begin(0, 1800, 0, 0);
    Prefix("2001:db8:55::", 56, 0xc0, 0, 0);
    Advertise("fe80::a");
    HOST_CHECK(!FindRoute("2001:db8:55::", 56, "::"));

    /* A manual route stays what the administrator made it */
    {
        IP6_ROUTE_SET Set = { 0 };
        ip6_addr_t Manual = Address("2001:db8:66::"), Hop = Address("fe80::a");
        const IP6_ROUTE_ROW *Found;

        Set.Operation = Ip6SetAdd;
        Set.Index = 2;
        memcpy(Set.Prefix, Manual.addr, 16);
        Set.PrefixLength = 48;
        memcpy(Set.NextHop, Hop.addr, 16);
        Set.Metric = 7;
        Set.Protocol = MIB_IPPROTO_NETMGMT;
        Set.ValidLifetime = 1000;
        Set.PreferredLifetime = 500;
        HOST_CHECK(LibIP6SetRoute(&Set) == STATUS_SUCCESS);
        Begin(0, 1800, 0, 0);
        Route("2001:db8:66::", 48, HIGH, 900);
        Advertise("fe80::a");
        Wait(100);
        Found = FindRoute("2001:db8:66::", 48, "fe80::a");
        HOST_CHECK_MSG(Found && Found->Metric == 7 && Found->Origin == NlroManual && Found->ValidLifetime == 900 &&
                       Found->PreferredLifetime == 400, "metric %u valid %u preferred %u", Found ? Found->Metric : 0,
                       Found ? Found->ValidLifetime : 0, Found ? Found->PreferredLifetime : 0);
    }

    /* The Windows 11 capture held seven prefixes at once and gave each both of its addresses */
    {
        static const char *const Prefixes[] = { "2001:db8:a1::", "2001:db8:a2::", "2001:db8:a3::", "2001:db8:a4::", "2001:db8:a5::", "2001:db8:a6::", "2001:db8:a7::" };
        ULONG i;

        Begin(0, 1800, 0, 0);
        for (i = 0; i < 7; i++)
            Prefix(Prefixes[i], 64, 0xc0, 7200, 3600);
        Advertise("fe80::a");
        Wait(3);
        for (i = 0; i < 7; i++)
        {
            HOST_CHECK_MSG(FindRoute(Prefixes[i], 64, "::"), "no route to %s", Prefixes[i]);
            HOST_CHECK_MSG(FindAddress(Prefixes[i], 0, &Row) && Row.DadState == IpDadStatePreferred, "no stable address in %s", Prefixes[i]);
            HOST_CHECK_MSG(FindAddress(Prefixes[i], IpSuffixOriginRandom, &Row) && Row.DadState == IpDadStatePreferred, "no temporary address in %s", Prefixes[i]);
        }
    }

    return HOST_CHECK_DONE();
}
