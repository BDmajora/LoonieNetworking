/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The IPv4 route with the longest prefix is chosen, on-link networks included (RFC 1812, 5.2.4.3)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

typedef uint32_t ULONG, UINT;
typedef unsigned char UCHAR, BOOLEAN;
typedef int KIRQL;
typedef void *PVOID;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef struct { int Type; struct { ULONG IPv4Address; } Address; } IP_ADDRESS, *PIP_ADDRESS;
typedef struct { ULONG Index, Metric, Own; BOOLEAN Up, DisableDefaultRoutes, BareIp; ULONG AddressLength; } IP_INTERFACE, *PIP_INTERFACE;
typedef struct { PIP_INTERFACE Interface; IP_ADDRESS Address; UCHAR State; BOOLEAN Removed; int References; } NEIGHBOR_CACHE_ENTRY, *PNEIGHBOR_CACHE_ENTRY;
typedef struct
{
    LIST_ENTRY ListEntry;
    IP_ADDRESS NetworkAddress;
    IP_ADDRESS Netmask;
    PNEIGHBOR_CACHE_ENTRY Router;
    UINT Metric;
} FIB_ENTRY, *PFIB_ENTRY;

#define CONTAINING_RECORD(a, t, f) ((t *)((char *)(a) - offsetof(t, f)))
#define TI_DbgPrint(l, x) ((void)0)
#define A2S(a) ""
#define ASSERT(x) HOST_CHECK(x)
#define TRUE 1
#define FALSE 0
#define IP_ADDRESS_V4 4
#define NUD_INCOMPLETE 1
#define NUD_PERMANENT 2
#define NUD_STALE 4
#define IPV4(a, b, c, d) ((ULONG)(a) | (ULONG)(b) << 8 | (ULONG)(c) << 16 | (ULONG)(d) << 24)
#define AddrIsUnspecified(a) ((a)->Address.IPv4Address == 0)
#define AddrIsEqual(a, b) ((a)->Address.IPv4Address == (b)->Address.IPv4Address)
#define IPInterfaceMetric(i) ((i)->Metric)
#define IsInterfaceOperational(i) ((i)->Up)
#define IPDereferenceInterface(i) ((void)(i))
#define NBReferenceNeighbor(n) ((n)->References++)
#define NBDereferenceNeighbor(n) ((n)->References--)

unsigned int HostChecks, HostCheckFailures;
static LIST_ENTRY FIBListHead = { &FIBListHead, &FIBListHead };
static int FIBLock;
static IP_INTERFACE LoopbackInterface = { 1, 75, IPV4(127, 0, 0, 1), TRUE };
static IP_INTERFACE Lan = { 2, 25, IPV4(192, 168, 1, 10), TRUE };
static IP_INTERFACE Tunnel = { 3, 5, IPV4(10, 8, 0, 2), TRUE };
static PIP_INTERFACE Loopback = &LoopbackInterface;
static PIP_INTERFACE Interfaces[] = { &Lan, &Tunnel, &LoopbackInterface };
static FIB_ENTRY Fib[16];
static NEIGHBOR_CACHE_ENTRY Neighbors[64];
static int FibCount, NeighborCount;

static void TcpipAcquireSpinLock(int *Lock, KIRQL *Irql) { HOST_CHECK(!*Lock); *Lock = 1; *Irql = 0; }
static void TcpipReleaseSpinLock(int *Lock, KIRQL Irql) { HOST_CHECK(*Lock); *Lock = 0; (void)Irql; }

static ULONG Swap(ULONG x) { return __builtin_bswap32(x); }

static inline UINT AddrCountPrefixBits(PIP_ADDRESS Mask) { return (UINT)__builtin_popcount(Mask->Address.IPv4Address); }

static inline UINT CommonPrefixLength(PIP_ADDRESS a, PIP_ADDRESS b)
{
    ULONG Difference = Swap(a->Address.IPv4Address ^ b->Address.IPv4Address);

    return Difference ? (UINT)__builtin_clz(Difference) : 32;
}

static PNEIGHBOR_CACHE_ENTRY Neighbor(PIP_INTERFACE Interface, ULONG Address, UCHAR State)
{
    int i;

    for (i = 0; i < NeighborCount; i++)
        if (Neighbors[i].Interface == Interface && Neighbors[i].Address.Address.IPv4Address == Address)
            return &Neighbors[i];
    HOST_CHECK(NeighborCount < 64);
    Neighbors[NeighborCount].Interface = Interface;
    Neighbors[NeighborCount].Address.Type = IP_ADDRESS_V4;
    Neighbors[NeighborCount].Address.Address.IPv4Address = Address;
    Neighbors[NeighborCount].State = State;
    return &Neighbors[NeighborCount++];
}

static PNEIGHBOR_CACHE_ENTRY NBFindOrCreateNeighbor(PIP_INTERFACE Interface, PIP_ADDRESS Address, BOOLEAN NoTimeout)
{
    PNEIGHBOR_CACHE_ENTRY Entry = Neighbor(Interface, Address->Address.IPv4Address, NUD_INCOMPLETE);

    (void)NoTimeout;
    HOST_CHECK(!FIBLock);
    Entry->References++;
    return Entry;
}

static inline PNEIGHBOR_CACHE_ENTRY NBAddNeighbor(PIP_INTERFACE Interface, PIP_ADDRESS Address, PVOID Link, UINT Length, UCHAR State, UINT Timer)
{
    (void)Link; (void)Length; (void)State; (void)Timer;
    return NBFindOrCreateNeighbor(Interface, Address, FALSE);
}

static inline BOOLEAN IsInterfaceAssigned(PIP_INTERFACE Interface, PIP_ADDRESS Address) { return Interface->Own == Address->Address.IPv4Address; }

static inline PIP_INTERFACE IPLocateUnicastInterface(PIP_ADDRESS Address)
{
    int i;

    for (i = 0; i < 3; i++)
        if (Interfaces[i]->Own == Address->Address.IPv4Address)
            return Interfaces[i];
    return NULL;
}

static inline PIP_INTERFACE FindOnLinkInterface(PIP_ADDRESS Address)
{
    int i;

    for (i = 0; i < 3; i++)
        if (Interfaces[i]->Up && !((Interfaces[i]->Own ^ Address->Address.IPv4Address) & IPV4(255, 255, 255, 0)))
            return Interfaces[i];
    return NULL;
}

static inline PIP_INTERFACE GetDefaultInterface(void) { return &Lan; }
static PNEIGHBOR_CACHE_ENTRY RouterRenewNeighbor(PNEIGHBOR_CACHE_ENTRY Removed) { Removed->Removed = FALSE; return Removed; }

PNEIGHBOR_CACHE_ENTRY RouterGetRoute(PIP_ADDRESS Destination);

#include "route-select.h"

static PNEIGHBOR_CACHE_ENTRY AddRoute(PIP_INTERFACE Interface, ULONG Network, ULONG Bits, ULONG Gateway, UINT Metric, UCHAR State)
{
    PFIB_ENTRY Route = &Fib[FibCount++];

    HOST_CHECK(FibCount <= 16);
    Route->NetworkAddress.Type = Route->Netmask.Type = IP_ADDRESS_V4;
    Route->NetworkAddress.Address.IPv4Address = Network;
    Route->Netmask.Address.IPv4Address = Bits ? Swap(~0u << (32 - Bits)) : 0;
    Route->Router = Neighbor(Interface, Gateway, State);
    Route->Metric = Metric;
    Route->ListEntry.Flink = &FIBListHead;
    Route->ListEntry.Blink = FIBListHead.Blink;
    FIBListHead.Blink->Flink = &Route->ListEntry;
    FIBListHead.Blink = &Route->ListEntry;
    return Route->Router;
}

static void Reset(void)
{
    FIBListHead.Flink = FIBListHead.Blink = &FIBListHead;
    memset(Fib, 0, sizeof(Fib));
    memset(Neighbors, 0, sizeof(Neighbors));
    FibCount = NeighborCount = 0;
    Lan.Up = Tunnel.Up = TRUE;
    AddRoute(&LoopbackInterface, IPV4(127, 0, 0, 0), 8, LoopbackInterface.Own, 256, NUD_PERMANENT);
    AddRoute(&Lan, IPV4(192, 168, 1, 0), 24, Lan.Own, 256, NUD_PERMANENT);
    AddRoute(&Lan, 0, 0, IPV4(192, 168, 1, 1), 0, 0);
}

static void Expect(const char *Name, ULONG Destination, PIP_INTERFACE Interface, ULONG NextHop)
{
    IP_ADDRESS Address = { IP_ADDRESS_V4, { Destination } };
    PNEIGHBOR_CACHE_ENTRY Found = RouteGetRouteToDestination(&Address);
    int i, References = 0;

    if (!Interface)
        HOST_CHECK_MSG(!Found, "%s: a route was found", Name);
    else
        HOST_CHECK_MSG(Found && Found->Interface == Interface && Found->Address.Address.IPv4Address == NextHop,
                       "%s: interface %u next hop %08x", Name, Found ? Found->Interface->Index : 0,
                       Found ? Swap(Found->Address.Address.IPv4Address) : 0);
    if (Found)
        Found->References--;
    for (i = 0; i < NeighborCount; i++)
        References += Neighbors[i].References != 0;
    HOST_CHECK_MSG(!References, "%s: a reference leaked", Name);
    HOST_CHECK(!FIBLock);
}

int main(void)
{
    ULONG Internet = IPV4(1, 1, 1, 1), Gateway = IPV4(192, 168, 1, 1);

    Reset();
    Expect("neighbor", IPV4(192, 168, 1, 77), &Lan, IPV4(192, 168, 1, 77));
    Expect("internet", Internet, &Lan, Gateway);
    Expect("own address", Lan.Own, &Lan, Lan.Own);
    Expect("loopback", IPV4(127, 0, 0, 1), &LoopbackInterface, IPV4(127, 0, 0, 1));

    /* A VPN client replaces the default route with two halves on its tunnel and keeps a host route to the server */
    AddRoute(&Tunnel, 0, 1, IPV4(10, 8, 0, 1), 0, 0);
    AddRoute(&Tunnel, IPV4(128, 0, 0, 0), 1, IPV4(10, 8, 0, 1), 0, 0);
    AddRoute(&Lan, IPV4(203, 0, 113, 5), 32, Gateway, 0, 0);
    Expect("tunneled", Internet, &Tunnel, IPV4(10, 8, 0, 1));
    Expect("tunneled upper half", IPV4(200, 1, 1, 1), &Tunnel, IPV4(10, 8, 0, 1));
    Expect("VPN server", IPV4(203, 0, 113, 5), &Lan, Gateway);
    Expect("neighbor beside the tunnel", IPV4(192, 168, 1, 77), &Lan, IPV4(192, 168, 1, 77));

    /* Part of the local network behind the tunnel */
    AddRoute(&Tunnel, IPV4(192, 168, 1, 128), 25, IPV4(10, 8, 0, 1), 0, 0);
    Expect("more specific than on-link", IPV4(192, 168, 1, 200), &Tunnel, IPV4(10, 8, 0, 1));
    Expect("other half stays on-link", IPV4(192, 168, 1, 77), &Lan, IPV4(192, 168, 1, 77));

    /* A tunnel without a gateway: the route names no next hop */
    Reset();
    AddRoute(&Tunnel, 0, 0, 0, 0, NUD_PERMANENT);
    Expect("on-link default", Internet, &Tunnel, Internet);
    Tunnel.Up = FALSE;
    Expect("tunnel down", Internet, &Lan, Gateway);

    /* The far end of a tunnel would only send our own address back */
    Tunnel.Up = Tunnel.BareIp = TRUE;
    Expect("own tunnel address", Tunnel.Own, &LoopbackInterface, Tunnel.Own);
    Tunnel.BareIp = FALSE;

    /* A longer prefix wins although its router is not resolved yet */
    Reset();
    AddRoute(&Tunnel, IPV4(1, 1, 1, 0), 24, IPV4(10, 8, 0, 1), 0, NUD_INCOMPLETE);
    Expect("unresolved router", Internet, &Tunnel, IPV4(10, 8, 0, 1));

    /* Equal prefixes: the lowest metric, but a router that does not answer loses */
    Reset();
    AddRoute(&Tunnel, 0, 0, IPV4(10, 8, 0, 1), 0, 0);
    Expect("lowest metric", Internet, &Tunnel, IPV4(10, 8, 0, 1));
    Neighbor(&Tunnel, IPV4(10, 8, 0, 1), 0)->State = NUD_INCOMPLETE;
    Expect("dead gateway", Internet, &Lan, Gateway);
    Neighbor(&Tunnel, IPV4(10, 8, 0, 1), 0)->State = NUD_STALE;
    Expect("idle gateway", Internet, &Tunnel, IPV4(10, 8, 0, 1));
    Tunnel.DisableDefaultRoutes = TRUE;
    Expect("ignored default route", Internet, &Lan, Gateway);
    Tunnel.DisableDefaultRoutes = FALSE;

    Reset();
    Lan.Up = FALSE;
    Expect("unplugged, own address", Lan.Own, &LoopbackInterface, Lan.Own);
    Expect("unplugged, neighbor", IPV4(192, 168, 1, 77), NULL, 0);
    Expect("unplugged, internet", Internet, NULL, 0);
    return HOST_CHECK_DONE();
}
