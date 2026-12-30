/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Tests source and destination address selection for IPv6 and IPv4-mapped destinations
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>

static const char *Text(const SOCKADDR_INET *Address)
{
    static char Buffers[8][64];
    static ULONG Next;
    char *Buffer = Buffers[Next++ % 8];

    if (Address->si_family == AF_INET)
        inet_ntop(AF_INET, (void *)&Address->Ipv4.sin_addr, Buffer, 64);
    else
        inet_ntop(AF_INET6, (void *)&Address->Ipv6.sin6_addr, Buffer, 64);
    return Buffer;
}

static SOCKADDR_INET Parse(const char *String, USHORT Port)
{
    SOCKADDR_INET Address;
    ULONG V4;

    ZeroMemory(&Address, sizeof(Address));
    Address.Ipv6.sin6_family = AF_INET6;
    Address.Ipv6.sin6_port = htons(Port);
    if (strchr(String, ':'))
    {
        ok(inet_pton(AF_INET6, String, &Address.Ipv6.sin6_addr) == 1, "%s did not parse\n", String);
        return Address;
    }
    ok(inet_pton(AF_INET, String, &V4) == 1, "%s did not parse\n", String);
    Address.Ipv6.sin6_addr.s6_addr[10] = Address.Ipv6.sin6_addr.s6_addr[11] = 0xff;
    memcpy(&Address.Ipv6.sin6_addr.s6_addr[12], &V4, sizeof(V4));
    return Address;
}

static BOOL IsMapped(const SOCKADDR_INET *Address, const IN_ADDR *Expected)
{
    return Address->si_family == AF_INET6 && IN6_IS_ADDR_V4MAPPED(&Address->Ipv6.sin6_addr) &&
           !memcmp(&Address->Ipv6.sin6_addr.s6_addr[12], Expected, sizeof(*Expected));
}

static void TestMapped(const char *Destination, SOCKET Dual, SOCKET Only)
{
    MIB_IPFORWARD_ROW2 Route4, Route6;
    SOCKADDR_INET Address4, Address6 = Parse(Destination, 9), Source4, Source6, Local;
    DWORD Error4, Error6;
    int Length = sizeof(Local), Result;

    ZeroMemory(&Address4, sizeof(Address4));
    Address4.si_family = AF_INET;
    memcpy(&Address4.Ipv4.sin_addr, &Address6.Ipv6.sin6_addr.s6_addr[12], 4);
    Error4 = GetBestRoute2(NULL, 0, NULL, &Address4, 0, &Route4, &Source4);
    Error6 = GetBestRoute2(NULL, 0, NULL, &Address6, 0, &Route6, &Source6);
    ok(Error4 == Error6, "%s: IPv4 %lu, mapped %lu\n", Destination, Error4, Error6);
    if (Error4 || Error6) return;

    trace("%s: prefix %s/%u hop %s metric %lu protocol %u origin %u, IPv4 %s/%u hop %s metric %lu protocol %u origin %u\n", Destination,
          Text(&Route6.DestinationPrefix.Prefix), Route6.DestinationPrefix.PrefixLength, Text(&Route6.NextHop),
          Route6.Metric, Route6.Protocol, Route6.Origin, Text(&Route4.DestinationPrefix.Prefix),
          Route4.DestinationPrefix.PrefixLength, Text(&Route4.NextHop), Route4.Metric, Route4.Protocol, Route4.Origin);
    ok(IsMapped(&Source6, &Source4.Ipv4.sin_addr), "%s: source %s, IPv4 %s\n", Destination, Text(&Source6), Text(&Source4));
    ok(IsMapped(&Route6.NextHop, &Route4.NextHop.Ipv4.sin_addr), "%s: hop %s, IPv4 %s\n", Destination,
       Text(&Route6.NextHop), Text(&Route4.NextHop));
    ok(IsMapped(&Route6.DestinationPrefix.Prefix, &Route4.DestinationPrefix.Prefix.Ipv4.sin_addr), "%s: prefix %s, IPv4 %s\n",
       Destination, Text(&Route6.DestinationPrefix.Prefix), Text(&Route4.DestinationPrefix.Prefix));
    ok(Route6.DestinationPrefix.PrefixLength == Route4.DestinationPrefix.PrefixLength + 96, "%s: prefix length %u, IPv4 %u\n",
       Destination, Route6.DestinationPrefix.PrefixLength, Route4.DestinationPrefix.PrefixLength);
    ok(Route6.InterfaceIndex == Route4.InterfaceIndex, "%s: interface %lu, IPv4 %lu\n", Destination,
       Route6.InterfaceIndex, Route4.InterfaceIndex);
    ok(Route6.Metric == Route4.Metric, "%s: metric %lu, IPv4 %lu\n", Destination, Route6.Metric, Route4.Metric);

    WSASetLastError(0);
    Result = connect(Only, (SOCKADDR *)&Address6, sizeof(Address6.Ipv6));
    ok(Result == SOCKET_ERROR && WSAGetLastError() == WSAEADDRNOTAVAIL, "%s: IPv6-only connect %d error %d\n", Destination,
       Result, WSAGetLastError());

    Result = connect(Dual, (SOCKADDR *)&Address6, sizeof(Address6.Ipv6));
    ok(Result == 0, "%s: dual-stack connect error %d\n", Destination, WSAGetLastError());
    ZeroMemory(&Local, sizeof(Local));
    Result = getsockname(Dual, (SOCKADDR *)&Local, &Length);
    ok(Result == 0 && IsMapped(&Local, &Source4.Ipv4.sin_addr), "%s: %d local %s, IPv4 %s\n", Destination, Result,
       Text(&Local), Text(&Source4));
}

static void TestLinkLocal(void)
{
    SOCKADDR_INET Address = Parse("fe80::1234", 9), Local, Peer, Source;
    MIB_IPFORWARD_ROW2 Route;
    SOCKET Socket = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
    DWORD Error;
    int Length = sizeof(Local);

    Error = GetBestRoute2(NULL, 0, NULL, &Address, 0, &Route, &Source);
    if (Error)
    {
        skip("No link-local route, error %lu\n", Error);
        closesocket(Socket);
        return;
    }
    ok(IN6_IS_ADDR_LINKLOCAL(&Source.Ipv6.sin6_addr), "Source %s\n", Text(&Source));
    ok(connect(Socket, (SOCKADDR *)&Address, sizeof(Address.Ipv6)) == 0, "connect error %d\n", WSAGetLastError());
    ZeroMemory(&Local, sizeof(Local));
    ok(getsockname(Socket, (SOCKADDR *)&Local, &Length) == 0, "getsockname error %d\n", WSAGetLastError());
    ok(!memcmp(&Local.Ipv6.sin6_addr, &Source.Ipv6.sin6_addr, 16), "Local %s, source %s\n", Text(&Local), Text(&Source));
    ok(Local.Ipv6.sin6_scope_id == Route.InterfaceIndex, "Local scope %lu, interface %lu\n", Local.Ipv6.sin6_scope_id,
       Route.InterfaceIndex);
    Length = sizeof(Peer);
    ZeroMemory(&Peer, sizeof(Peer));
    ok(getpeername(Socket, (SOCKADDR *)&Peer, &Length) == 0, "getpeername error %d\n", WSAGetLastError());
    ok(!memcmp(&Peer.Ipv6.sin6_addr, &Address.Ipv6.sin6_addr, 16), "Peer %s\n", Text(&Peer));
    trace("link-local peer scope %lu, local %lu, source scope %lu, interface %lu\n", Peer.Ipv6.sin6_scope_id,
          Local.Ipv6.sin6_scope_id, Source.Ipv6.sin6_scope_id, Route.InterfaceIndex);
    closesocket(Socket);
}

static void TestPairs(SOCKET Dual)
{
    static const char *const Names[] = { "127.0.0.1", "fe80::1234", "8.8.8.8", "::1", "2001:db8:99::1", "fd99::1", "2002:909::1", "10.9.0.1" };
    BYTE Buffer[2048];
    SOCKET_ADDRESS_LIST *List = (void *)Buffer;
    SOCKADDR_IN6 Addresses[ARRAYSIZE(Names)];
    SOCKADDR_IN6_PAIR *Pairs = NULL;
    ULONG Count = 0, i, j, k, Distinct = 0;
    DWORD Error, Returned;

    for (i = 0; i < ARRAYSIZE(Names); i++)
        Addresses[i] = Parse(Names[i], 80).Ipv6;

    Error = CreateSortedAddressPairs(Addresses, 1, Addresses, 1, 0, &Pairs, &Count);
    ok(Error == ERROR_INVALID_PARAMETER, "A source list returned %lu\n", Error);
    Error = CreateSortedAddressPairs(NULL, 0, Addresses, 0, 0, &Pairs, &Count);
    ok(Error == NO_ERROR && Count == 0, "No destinations returned %lu, %lu pairs\n", Error, Count);
    if (!Error) FreeMibTable(Pairs);

    Pairs = NULL;
    Count = 0;
    Error = CreateSortedAddressPairs(NULL, 0, Addresses, ARRAYSIZE(Names), 0, &Pairs, &Count);
    ok(Error == NO_ERROR, "CreateSortedAddressPairs returned %lu\n", Error);
    if (Error) return;
    for (i = 0; i < Count; i++)
    {
        SOCKADDR_INET Source = { 0 }, Destination = { 0 };

        Source.Ipv6 = *Pairs[i].SourceAddress;
        Destination.Ipv6 = *Pairs[i].DestinationAddress;
        trace("pair %lu: %s%%%lu port %u from %s%%%lu port %u\n", i, Text(&Destination), Destination.Ipv6.sin6_scope_id,
              ntohs(Destination.Ipv6.sin6_port), Text(&Source), Source.Ipv6.sin6_scope_id, ntohs(Source.Ipv6.sin6_port));
        for (j = 0; j < i; j++)
        {
            ok(memcmp(&Pairs[j].SourceAddress->sin6_addr, &Source.Ipv6.sin6_addr, 16) ||
               memcmp(&Pairs[j].DestinationAddress->sin6_addr, &Destination.Ipv6.sin6_addr, 16),
               "Pair %lu repeats pair %lu\n", i, j);
        }
        for (j = 0; j < i && memcmp(&Pairs[j].DestinationAddress->sin6_addr, &Destination.Ipv6.sin6_addr, 16); j++);
        if (j == i)
        {
            ok(Distinct == i, "Destination %s first appears at %lu after %lu others\n", Text(&Destination), i, Distinct);
            Distinct++;
        }
        for (k = 0; k < ARRAYSIZE(Names) && memcmp(&Addresses[k].sin6_addr, &Destination.Ipv6.sin6_addr, 16); k++);
        ok(k < ARRAYSIZE(Names), "Unknown destination %s\n", Text(&Destination));
    }

    List->iAddressCount = ARRAYSIZE(Names);
    for (i = 0; i < ARRAYSIZE(Names); i++)
    {
        List->Address[i].lpSockaddr = (SOCKADDR *)&Addresses[i];
        List->Address[i].iSockaddrLength = sizeof(Addresses[i]);
    }
    Error = WSAIoctl(Dual, SIO_ADDRESS_LIST_SORT, List, sizeof(Buffer), List, sizeof(Buffer), &Returned, NULL, NULL);
    ok(Error == 0, "SIO_ADDRESS_LIST_SORT error %d\n", WSAGetLastError());
    for (i = 0; !Error && i < (ULONG)List->iAddressCount; i++)
        trace("sorted %lu: %s\n", i, Text((SOCKADDR_INET *)List->Address[i].lpSockaddr));
    ok(!Error && List->iAddressCount > 1 && IN6_IS_ADDR_LOOPBACK(&((SOCKADDR_IN6 *)List->Address[0].lpSockaddr)->sin6_addr),
       "::1 is not sorted first\n");
    ok(IN6_IS_ADDR_LOOPBACK(&Pairs[0].DestinationAddress->sin6_addr) && IN6_IS_ADDR_LOOPBACK(&Pairs[0].SourceAddress->sin6_addr),
       "::1 is not paired first\n");
    ok(Distinct == ARRAYSIZE(Names), "%lu destinations are paired\n", Distinct);
    for (i = 0, k = 0; !Error && i < (ULONG)List->iAddressCount; i++)
    {
        SOCKADDR_IN6 *Address = (SOCKADDR_IN6 *)List->Address[i].lpSockaddr;

        if (!IN6_IS_ADDR_V4MAPPED(&Address->sin6_addr)) continue;
        k++;
        ok(Address->sin6_addr.s6_addr[12] != 127 || k == 3, "127.0.0.1 is IPv4 destination %lu\n", k);
    }
    FreeMibTable(Pairs);
}

static void TestAdapters(void)
{
    ULONG Size = 64 * 1024;
    IP_ADAPTER_ADDRESSES *Table = malloc(Size), *Adapter;
    IP_ADAPTER_GATEWAY_ADDRESS_LH *Gateway, *Other;
    DWORD Error = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, NULL, Table, &Size);

    ok(Error == NO_ERROR, "GetAdaptersAddresses returned %lu\n", Error);
    for (Adapter = Error ? NULL : Table; Adapter; Adapter = Adapter->Next)
    {
        trace("adapter type %lu flags %#lx status %d\n", Adapter->IfType, Adapter->Flags, Adapter->OperStatus);
        ok(Adapter->Flags & IP_ADAPTER_DDNS_ENABLED, "Type %lu flags %#lx\n", Adapter->IfType, Adapter->Flags);
        if (Adapter->IfType == IF_TYPE_ETHERNET_CSMACD)
            ok(Adapter->Flags & IP_ADAPTER_NETBIOS_OVER_TCPIP_ENABLED, "Flags %#lx\n", Adapter->Flags);
        if (Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            ok(!(Adapter->Flags & IP_ADAPTER_NETBIOS_OVER_TCPIP_ENABLED), "Loopback flags %#lx\n", Adapter->Flags);
        for (Gateway = Adapter->FirstGatewayAddress; Gateway; Gateway = Gateway->Next)
        {
            for (Other = Gateway->Next; Other; Other = Other->Next)
            {
                ok(Gateway->Address.iSockaddrLength != Other->Address.iSockaddrLength ||
                   memcmp(Gateway->Address.lpSockaddr, Other->Address.lpSockaddr, Other->Address.iSockaddrLength),
                   "A gateway is listed twice\n");
            }
        }
    }
    free(Table);
}

START_TEST(AddressSelection)
{
    static const char *const Destinations[] = { "127.0.0.1", "8.8.8.8", "10.0.2.2", "224.0.0.251" };
    SOCKET Dual, Only;
    WSADATA Data;
    DWORD Off = 0, i;

    ok(WSAStartup(MAKEWORD(2, 2), &Data) == 0, "WSAStartup failed\n");
    for (i = 0; i < ARRAYSIZE(Destinations); i++)
    {
        Dual = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        Only = socket(AF_INET6, SOCK_DGRAM, IPPROTO_UDP);
        ok(Dual != INVALID_SOCKET && Only != INVALID_SOCKET, "socket error %d\n", WSAGetLastError());
        ok(setsockopt(Dual, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&Off, sizeof(Off)) == 0, "IPV6_V6ONLY error %d\n", WSAGetLastError());
        TestMapped(Destinations[i], Dual, Only);
        if (!i) TestPairs(Dual);
        closesocket(Dual);
        closesocket(Only);
    }
    TestLinkLocal();
    TestAdapters();
    WSACleanup();
}
