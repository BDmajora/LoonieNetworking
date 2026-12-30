/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Connections across a pulled cable
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Prints what programs see before, during and after the cable is pulled
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <icmpapi.h>
#include <stdio.h>

static ULONG Index;
static DWORD T0;
static SOCKET Conn, Bound;
static LONG Notes;

static char *A(void *sa, int n) { static char t[8][70]; static int i; char *o = t[i++ & 7]; if (getnameinfo(sa, n, o, 70, 0, 0, NI_NUMERICHOST)) strcpy(o, "?"); if (strchr(o, '%')) *strchr(o, '%') = 0; if (!strncmp(o, "fe80", 4)) strcpy(o, "LL"); else if (strlen(o) > 24) strcpy(o, "GLOBAL6"); return o; }
static char *V4(DWORD a) { SOCKADDR_IN s = { AF_INET }; s.sin_addr.s_addr = a; return A(&s, sizeof(s)); }
static char *I(SOCKADDR_INET *s) { return A(s, s->si_family == AF_INET6 ? sizeof(SOCKADDR_IN6) : sizeof(SOCKADDR_IN)); }

static void CALLBACK OnAddr(void *c, MIB_UNICASTIPADDRESS_ROW *r, MIB_NOTIFICATION_TYPE t) { if (r && r->InterfaceIndex == Index) { MIB_UNICASTIPADDRESS_ROW q = *r; GetUnicastIpAddressEntry(&q); printf("%6lu note address %s type %d state %d\n", GetTickCount() - T0, I(&r->Address), t, q.DadState); } InterlockedIncrement(&Notes); }
static void CALLBACK OnIf(void *c, MIB_IPINTERFACE_ROW *r, MIB_NOTIFICATION_TYPE t) { if (r && r->InterfaceIndex == Index) { MIB_IPINTERFACE_ROW q = *r; GetIpInterfaceEntry(&q); printf("%6lu note interface %d type %d connected %d\n", GetTickCount() - T0, r->Family, t, q.Connected); } }
static void CALLBACK OnRoute(void *c, MIB_IPFORWARD_ROW2 *r, MIB_NOTIFICATION_TYPE t) { if (r && r->InterfaceIndex == Index) printf("%6lu note route %s/%d via %s type %d\n", GetTickCount() - T0, I(&r->DestinationPrefix.Prefix), r->DestinationPrefix.PrefixLength, I(&r->NextHop), t); }

static int Cmp(const void *a, const void *b) { return strcmp(a, b); }

static void Show(char *title)
{
    static char l[200][100]; int n = 0, i; ULONG z = 200000, k; void *b = malloc(z); IP_ADAPTER_ADDRESSES *a;
    MIB_IPFORWARD_TABLE2 *f; MIB_IPNET_TABLE2 *m; MIB_IF_ROW2 row = { 0 }; MIB_IPFORWARDTABLE *o = malloc(z); MIB_IPADDRTABLE *p = malloc(z); PIP_ADAPTER_INFO ai = malloc(z);
    MIB_IPFORWARD_ROW2 best; SOCKADDR_INET d = { 0 }, src;
    printf("== %s %lu\n", title, GetTickCount() - T0);
    row.InterfaceIndex = Index; k = GetIfEntry2(&row); printf("if %lu oper %d media %d admin %d speed %d\n", k, row.OperStatus, row.MediaConnectState, row.AdminStatus, (int)(row.TransmitLinkSpeed / 1000000));
    if (!GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS, 0, b, &z)) for (a = b; a; a = a->Next) if (a->IfIndex == Index)
    {
        IP_ADAPTER_UNICAST_ADDRESS *u; IP_ADAPTER_GATEWAY_ADDRESS_LH *g; IP_ADAPTER_DNS_SERVER_ADDRESS *s;
        printf("gaa oper %d", a->OperStatus); for (u = a->FirstUnicastAddress; u; u = u->Next) printf(" %s:%d", A(u->Address.lpSockaddr, u->Address.iSockaddrLength), u->DadState);
        for (g = a->FirstGatewayAddress; g; g = g->Next) printf(" gw %s", A(g->Address.lpSockaddr, g->Address.iSockaddrLength)); for (s = a->FirstDnsServerAddress; s; s = s->Next) printf(" dns %s", A(s->Address.lpSockaddr, s->Address.iSockaddrLength)); printf("\n");
    }
    z = 200000; if (!GetAdaptersInfo(ai, &z)) { PIP_ADAPTER_INFO x; for (x = ai; x; x = x->Next) if (x->Index == Index) printf("gai %s gw %s dhcp %s\n", x->IpAddressList.IpAddress.String, x->GatewayList.IpAddress.String, x->DhcpServer.IpAddress.String); }
    if (!GetIpForwardTable2(AF_UNSPEC, &f)) { for (k = 0; k < f->NumEntries && n < 200; k++) if (f->Table[k].InterfaceIndex == Index) sprintf(l[n++], "route %s/%d via %s metric %lu", I(&f->Table[k].DestinationPrefix.Prefix), f->Table[k].DestinationPrefix.PrefixLength, I(&f->Table[k].NextHop), f->Table[k].Metric); FreeMibTable(f); }
    qsort(l, n, 100, Cmp); for (i = 0; i < n; i++) printf("%s\n", l[i]); n = 0;
    z = 200000; if (!GetIpForwardTable(o, &z, TRUE)) for (k = 0; k < o->dwNumEntries && n < 200; k++) if (o->table[k].dwForwardIfIndex == Index) sprintf(l[n++], "old route %s/%s via %s metric %lu", V4(o->table[k].dwForwardDest), V4(o->table[k].dwForwardMask), V4(o->table[k].dwForwardNextHop), o->table[k].dwForwardMetric1);
    for (i = 0; i < n; i++) printf("%s\n", l[i]); n = 0;
    z = 200000; if (!GetIpAddrTable(p, &z, TRUE)) for (k = 0; k < p->dwNumEntries; k++) if (p->table[k].dwIndex == Index) printf("ipaddr %s type %x\n", V4(p->table[k].dwAddr), p->table[k].wType);
    if (!GetIpNetTable2(AF_INET, &m)) { for (k = 0; k < m->NumEntries; k++) if (m->Table[k].InterfaceIndex == Index && (m->Table[k].Address.Ipv4.sin_addr.s_addr & 0xff) == 10) printf("neighbor %s state %d mac %lu\n", I(&m->Table[k].Address), m->Table[k].State, m->Table[k].PhysicalAddressLength); FreeMibTable(m); }
    d.Ipv4.sin_family = AF_INET; d.Ipv4.sin_addr.s_addr = inet_addr("10.9.0.1"); k = GetBestRoute2(0, 0, 0, &d, 0, &best, &src); printf("best route 10.9.0.1: %lu", k); if (!k) printf(" %s if %s src %s", I(&best.NextHop), best.InterfaceIndex == Index ? "lab" : "other", I(&src)); printf("\n");
    d.Ipv4.sin_addr.s_addr = inet_addr("10.55.0.1"); k = GetBestRoute2(0, 0, 0, &d, 0, &best, &src); printf("best route 10.55.0.1: %lu", k); if (!k) printf(" %s if %s", I(&best.NextHop), best.InterfaceIndex == Index ? "lab" : "other"); printf("\n");
    free(b); free(o); free(p); free(ai);
}

static void Try(DWORD me)
{
    SOCKET s; SOCKADDR_IN a = { AF_INET }; int r; u_long nb = 1; char b[100]; HANDLE h;
    a.sin_addr.s_addr = me; s = socket(AF_INET, SOCK_DGRAM, 0); r = bind(s, (void *)&a, sizeof(a)); printf("bind own address: %d\n", r ? WSAGetLastError() : 0);
    a.sin_addr.s_addr = inet_addr("10.9.0.1"); a.sin_port = htons(6101); r = sendto(s, "hi", 2, 0, (void *)&a, sizeof(a)); printf("bound send: %d\n", r < 0 ? WSAGetLastError() : 0); closesocket(s);
    s = socket(AF_INET, SOCK_DGRAM, 0); r = sendto(s, "hi", 2, 0, (void *)&a, sizeof(a)); printf("free send: %d\n", r < 0 ? WSAGetLastError() : 0); closesocket(s);
    r = sendto(Bound, "hi", 2, 0, (void *)&a, sizeof(a)); printf("old socket send: %d\n", r < 0 ? WSAGetLastError() : 0);
    s = socket(AF_INET, SOCK_STREAM, 0); ioctlsocket(s, FIONBIO, &nb); a.sin_port = htons(6100); r = connect(s, (void *)&a, sizeof(a)); r = r ? WSAGetLastError() : 0; printf("connect: %d", r);
    if (r == WSAEWOULDBLOCK) { fd_set w, x; struct timeval tv = { 2 }; int e = 0, l = 4; FD_ZERO(&w); FD_SET(s, &w); x = w; r = select(0, 0, &w, &x, &tv); if (r) getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &l); printf(" then %s %d", r ? "" : "waiting", e); } printf("\n"); closesocket(s);
    h = IcmpCreateFile(); r = IcmpSendEcho(h, me, "abcd", 4, 0, b, 100, 1000); printf("ping own address: %d %lu\n", r, r ? ((ICMP_ECHO_REPLY *)b)->Status : GetLastError());
    r = IcmpSendEcho(h, inet_addr("10.9.0.1"), "abcd", 4, 0, b, 100, 1000); printf("ping peer: %d %lu\n", r, r ? ((ICMP_ECHO_REPLY *)b)->Status : GetLastError()); IcmpCloseHandle(h);
}

static void Ask(char *q) { SOCKADDR_IN a = { AF_INET }; char b[10]; DWORD ms = 1000; SOCKET s = socket(AF_INET, SOCK_DGRAM, 0); int i; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4); a.sin_addr.s_addr = inet_addr("10.9.0.1"); a.sin_port = htons(6101); for (i = 0; i < 5; i++) { sendto(s, q, (int)strlen(q), 0, (void *)&a, sizeof(a)); if (recv(s, b, 10, 0) > 0) break; } printf("asked '%s' after %d\n", q, i); closesocket(s); }
static void Echo(char *t) { char b[10]; int r; DWORD t0 = GetTickCount(); r = send(Conn, "x", 1, 0); if (r > 0) r = recv(Conn, b, 10, 0); r = r > 0 ? 0 : r ? WSAGetLastError() : -1; printf("connection %s: %d %s\n", t, r, GetTickCount() - t0 < 300 ? "quick" : GetTickCount() - t0 < 4000 ? "seconds" : "slow"); }

int main(int c, char **v)
{
    WSADATA d; int i; DWORD me = 0, ms = 8000; ULONG z = 200000; IP_ADAPTER_ADDRESSES *b = malloc(z), *a; SOCKADDR_IN p = { AF_INET }; HANDLE n1 = 0, n2 = 0, n3 = 0;
    setvbuf(stdout, 0, _IONBF, 0); WSAStartup(0x202, &d); T0 = GetTickCount();
    for (i = 0; i < 60 && !Index; i++, Sleep(500)) { z = 200000; if (!GetAdaptersAddresses(AF_INET, 0, 0, b, &z)) for (a = b; a; a = a->Next) if (a->FirstUnicastAddress && (((SOCKADDR_IN *)a->FirstUnicastAddress->Address.lpSockaddr)->sin_addr.s_addr & 0xffffff) == 0x00090a) { Index = a->IfIndex; me = ((SOCKADDR_IN *)a->FirstUnicastAddress->Address.lpSockaddr)->sin_addr.s_addr; } }
    if (!Index) { printf("no lab interface\n"); return 1; }
    Sleep(8000); printf("me %s\n", V4(me));
    Conn = socket(AF_INET, SOCK_STREAM, 0); p.sin_addr.s_addr = inet_addr("10.9.0.1"); p.sin_port = htons(6100); printf("connected %d\n", connect(Conn, (void *)&p, sizeof(p)) ? WSAGetLastError() : 0); setsockopt(Conn, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4);
    Bound = socket(AF_INET, SOCK_DGRAM, 0); p.sin_addr.s_addr = me; p.sin_port = 0; bind(Bound, (void *)&p, sizeof(p));
    { struct ip_mreq m; SOCKET g = socket(AF_INET, SOCK_DGRAM, 0); m.imr_multiaddr.s_addr = inet_addr("239.8.8.8"); m.imr_interface.s_addr = me; printf("join %d\n", setsockopt(g, IPPROTO_IP, IP_ADD_MEMBERSHIP, (char *)&m, sizeof(m)) ? WSAGetLastError() : 0); }
    Echo("before"); Show("before"); Try(me);
    NotifyUnicastIpAddressChange(AF_UNSPEC, OnAddr, 0, FALSE, &n1); NotifyIpInterfaceChange(AF_UNSPEC, OnIf, 0, FALSE, &n2); NotifyRouteChange2(AF_UNSPEC, OnRoute, 0, FALSE, &n3);
    Ask("cut 500 14000"); Sleep(3000); Show("unplugged"); Try(me); Sleep(1000);
    Echo("across the gap"); Sleep(1000); Show("back"); Try(me); Sleep(6000); Show("settled"); Echo("after"); Try(me);
    Ask("cut 500 1500"); Sleep(4000); Echo("after a one second gap"); Sleep(5000);
    /* a fixed address too */
    { ULONG x, y; printf("add fixed address %lu\n", AddIPAddress(inet_addr("10.9.0.200"), inet_addr("255.255.255.0"), Index, &x, &y)); } Sleep(5000); Ask("cut 500 6000"); Sleep(3000); Show("unplugged with a fixed address"); Sleep(9000); Show("end");
    CancelMibChangeNotify2(n1); CancelMibChangeNotify2(n2); CancelMibChangeNotify2(n3); return 0;
}
