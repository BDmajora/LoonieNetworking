/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     IPv6 addresses, routes and connections
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Prints what programs see of the IPv6 configuration while a router changes it
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#define WIN32_LEAN_AND_MEAN
#define _WIN32_WINNT 0x0a00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static ULONG Index;
static DWORD T0;

static char *Raw(void *sa) { static char t[8][60]; static int i; char *o = t[i++ & 7]; SOCKADDR_IN6 *s = sa; if (s->sin6_family == AF_INET) inet_ntop(AF_INET, &((SOCKADDR_IN *)sa)->sin_addr, o, 60); else inet_ntop(AF_INET6, &s->sin6_addr, o, 60); return o; }
/* interface identifiers differ from run to run: print the prefix and how the identifier was made */
static char *A(SOCKADDR_INET *s)
{
    static char t[8][90]; static int n; char *o = t[n++ & 7], p[60]; SOCKADDR_IN6 q; MIB_UNICASTIPADDRESS_ROW r;
    if (s->si_family != AF_INET6) return strcpy(o, Raw(s));
    InitializeUnicastIpAddressEntry(&r); r.Address = *s; r.Address.Ipv6.sin6_port = 0; r.Address.Ipv6.sin6_scope_id = 0; r.InterfaceIndex = Index;
    if (GetUnicastIpAddressEntry(&r)) return strcpy(o, Raw(s));
    q = s->Ipv6; memset(q.sin6_addr.s6_addr + 8, 0, 8); strcpy(p, Raw(&q)); sprintf(o, "%s<%s>", p, r.SuffixOrigin == IpSuffixOriginRandom ? "tmp" : r.SuffixOrigin == IpSuffixOriginLinkLayerAddress ? "stable" : "other"); return o;
}
static int Cmp(const void *a, const void *b) { return strcmp(a, b); }
static char *L(ULONG v) { static char t[4][20]; static int i; char *o = t[i++ & 3]; if (v == ~0u) strcpy(o, "inf"); else sprintf(o, "%lu", (v + 5) / 10 * 10); return o; }

static void Show(char *title)
{
    static char l[200][200]; int n = 0, i; ULONG z = 100000, k; void *b = malloc(z); IP_ADAPTER_ADDRESSES *a; MIB_UNICASTIPADDRESS_TABLE *u; MIB_IPFORWARD_TABLE2 *f; MIB_IPINTERFACE_ROW r;
    printf("== %s\n", title);
    InitializeIpInterfaceEntry(&r); r.Family = AF_INET6; r.InterfaceIndex = Index; k = GetIpInterfaceEntry(&r);
    printf("if %lu mtu %lu metric %lu auto %d reach %lu retr %lu dad %lu rd %d managed %d other %d advdef %d\n", k, r.NlMtu, r.Metric, r.UseAutomaticMetric, r.BaseReachableTime, r.RetransmitTime, r.DadTransmits, r.RouterDiscoveryBehavior, r.ManagedAddressConfigurationSupported, r.OtherStatefulConfigurationSupported, r.AdvertiseDefaultRoute);
    if (!GetUnicastIpAddressTable(AF_INET6, &u)) { for (k = 0; k < u->NumEntries && n < 200; k++) if (u->Table[k].InterfaceIndex == Index) { MIB_UNICASTIPADDRESS_ROW *q = &u->Table[k]; sprintf(l[n++], "addr %s/%d origin %d/%d dad %d skip %d valid %s pref %s", A(&q->Address), q->OnLinkPrefixLength, q->PrefixOrigin, q->SuffixOrigin, q->DadState, q->SkipAsSource, L(q->ValidLifetime), L(q->PreferredLifetime)); } FreeMibTable(u); }
    if (!GetIpForwardTable2(AF_INET6, &f)) { for (k = 0; k < f->NumEntries && n < 200; k++) if (f->Table[k].InterfaceIndex == Index) { MIB_IPFORWARD_ROW2 *q = &f->Table[k]; sprintf(l[n++], "route %s/%d via %s metric %lu proto %d origin %d valid %s pref %s pub %d imm %d auto %d loop %d", A(&q->DestinationPrefix.Prefix), q->DestinationPrefix.PrefixLength, A(&q->NextHop), q->Metric, q->Protocol, q->Origin, L(q->ValidLifetime), L(q->PreferredLifetime), q->Publish, q->Immortal, q->AutoconfigureAddress, q->Loopback); } FreeMibTable(f); }
    qsort(l, n, 200, Cmp); for (i = 0; i < n; i++) printf("%s\n", l[i]);
    if (!GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_PREFIX, 0, b, &z)) for (a = b; a; a = a->Next) if (a->IfIndex == Index)
    {
        IP_ADAPTER_GATEWAY_ADDRESS_LH *g; IP_ADAPTER_DNS_SERVER_ADDRESS *s; IP_ADAPTER_DNS_SUFFIX *x; IP_ADAPTER_PREFIX *p;
        printf("gaa flags %lx suffix '%S'", a->Flags & 0x3fff, a->DnsSuffix); for (g = a->FirstGatewayAddress; g; g = g->Next) printf(" gw %s", Raw(g->Address.lpSockaddr)); for (s = a->FirstDnsServerAddress; s; s = s->Next) printf(" dns %s", Raw(s->Address.lpSockaddr)); for (x = a->FirstDnsSuffix; x; x = x->Next) printf(" search %S", x->String);
        for (p = a->FirstPrefix; p; p = p->Next) if (p->Address.lpSockaddr->sa_family == AF_INET6 && p->PrefixLength < 128) printf(" pfx %s/%lu", Raw(p->Address.lpSockaddr), p->PrefixLength); printf("\n");
    }
    free(b);
}
static void Dest(char *d)
{
    SOCKADDR_INET t = { 0 }, src = { 0 }; MIB_IPFORWARD_ROW2 best; ULONG k; SOCKET s; int n = sizeof(src);
    t.Ipv6.sin6_family = AF_INET6; inet_pton(AF_INET6, d, &t.Ipv6.sin6_addr); k = GetBestRoute2(0, 0, 0, &t, 0, &best, &src); printf("to %s: %lu", d, k); if (!k) printf(" via %s if %s src %s", A(&best.NextHop), best.InterfaceIndex == Index ? "lab" : "other", A(&src));
    t.Ipv6.sin6_port = htons(9); s = socket(AF_INET6, SOCK_DGRAM, 0); if (connect(s, (void *)&t, sizeof(t.Ipv6))) printf(" udp %d\n", WSAGetLastError()); else { getsockname(s, (void *)&src, &n); src.Ipv6.sin6_scope_id = 0; printf(" udp %s\n", A(&src)); } closesocket(s);
}
static void Conn(char *d, int port)
{
    SOCKADDR_IN6 a = { AF_INET6 }; SOCKADDR_INET me; int n = sizeof(me); DWORD t = GetTickCount(); char b[100] = ""; SOCKET s = socket(AF_INET6, SOCK_STREAM, 0); DWORD off = 0, to = 5000;
    setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (void *)&off, 4); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (void *)&to, 4);
    if (strchr(d, ':')) inet_pton(AF_INET6, d, &a.sin6_addr); else { a.sin6_addr.s6_addr[10] = a.sin6_addr.s6_addr[11] = 255; inet_pton(AF_INET, d, a.sin6_addr.s6_addr + 12); } a.sin6_port = htons(port);
    if (connect(s, (void *)&a, sizeof(a))) printf("connect %s %d: %d after %lu s\n", d, port, WSAGetLastError(), (GetTickCount() - t + 500) / 1000);
    else { getsockname(s, (void *)&me, &n); me.Ipv6.sin6_port = 0; me.Ipv6.sin6_scope_id = 0; n = recv(s, b, 99, 0); printf("connect %s %d: ok from %s got %d\n", d, port, A(&me), n > 0); } closesocket(s);
}
static void Sort(int c, char **v)
{
    char b[2000]; SOCKET_ADDRESS_LIST *l = (void *)b; SOCKADDR_IN6 a[16] = { { 0 } }; int i; DWORD n; SOCKET s = socket(AF_INET6, SOCK_DGRAM, 0); SOCKADDR_IN6 *f; SOCKADDR_IN6_PAIR *p; ULONG np = 0;
    l->iAddressCount = c; for (i = 0; i < c; i++) { a[i].sin6_family = AF_INET6; if (strchr(v[i], ':')) inet_pton(AF_INET6, v[i], &a[i].sin6_addr); else { a[i].sin6_addr.s6_addr[10] = a[i].sin6_addr.s6_addr[11] = 255; inet_pton(AF_INET, v[i], a[i].sin6_addr.s6_addr + 12); } l->Address[i].lpSockaddr = (void *)&a[i]; l->Address[i].iSockaddrLength = sizeof(a[i]); }
    printf("pairs"); i = CreateSortedAddressPairs(NULL, 0, a, c, 0, &p, &np); if (i) printf(" %d", i); else { ULONG k; for (k = 0; k < np; k++) { SOCKADDR_INET q; memset(&q, 0, sizeof(q)); q.Ipv6 = *p[k].SourceAddress; q.Ipv6.sin6_scope_id = 0; printf(" %s(%s)", Raw(p[k].DestinationAddress), A(&q)); } FreeMibTable(p); } printf("\n");
    if (WSAIoctl(s, SIO_ADDRESS_LIST_SORT, l, sizeof(b), l, sizeof(b), &n, 0, 0)) printf("sort %d\n", WSAGetLastError()); else { printf("sort"); for (i = 0; i < l->iAddressCount; i++) { f = (void *)l->Address[i].lpSockaddr; printf(" %s", Raw(f)); } printf("\n"); } closesocket(s);
}
static void Peer(char *q)
{
    SOCKADDR_IN a = { AF_INET }; SOCKET s = socket(AF_INET, SOCK_DGRAM, 0); DWORD to = 1000; char b[10]; int i; a.sin_addr.s_addr = inet_addr("10.9.0.1"); a.sin_port = htons(6101); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (void *)&to, 4);
    for (i = 0; i < 3; i++) { sendto(s, q, (int)strlen(q), 0, (void *)&a, sizeof(a)); if (recv(s, b, 10, 0) == 2) { if (b[0] != 'o') printf("peer refused: %s\n", q); closesocket(s); return; } } printf("no peer\n"); closesocket(s);
}
int main(int argc, char **argv)
{
    WSADATA w; SOCKADDR_INET d = { 0 }; char l[1000]; FILE *f; WSAStartup(0x202, &w); setvbuf(stdout, 0, _IONBF, 0); T0 = GetTickCount(); d.Ipv4.sin_family = AF_INET; d.Ipv4.sin_addr.s_addr = inet_addr("10.9.0.1"); GetBestInterfaceEx((void *)&d, &Index);
    if (!(f = fopen(argv[1], "r"))) return 1;
    while (fgets(l, sizeof(l), f))
    {
        char *a = l + 2; l[strcspn(l, "\r\n")] = 0; if (!l[0] || l[0] == '#') continue;
        if (l[0] == 'p') { printf("> %s\n", a); Peer(a); } else if (l[0] == 'w') Sleep(atoi(a)); else if (l[0] == 's') Show(a); else if (l[0] == 'd') Dest(a); else if (l[0] == 'c') { char *q = strchr(a, ' '); *q = 0; Conn(a, atoi(q + 1)); }
        else if (l[0] == 'o') { char *v[16]; int c = 0; for (a = strtok(a, " "); a && c < 16; a = strtok(0, " ")) v[c++] = a; Sort(c, v); }
    }
    return 0;
}
