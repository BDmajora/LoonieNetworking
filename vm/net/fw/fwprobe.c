/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Firewall cases from a script
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Runs a script of firewall rules and prints what gets through, seen from the machine and from the peer
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#define COBJMACROS
#define WIN32_LEAN_AND_MEAN
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <icmpapi.h>
#include <windows.h>
#include <initguid.h>
#include <netfw.h>
#include <stdio.h>

static INetFwPolicy2 *Policy;
static INetFwRules *Rules;
static char Names[100][60], Self[MAX_PATH], Me4[40], Me6[60], Me6l[60];
static int NameCount;
static SOCKET Peer;

static BSTR B(const char *s) { WCHAR w[1000]; MultiByteToWideChar(CP_ACP, 0, s, -1, w, 1000); return SysAllocString(w); }

static DWORD WINAPI Tcp(void *p)
{
    SOCKET l = (SOCKET)p, c;
    char b[100]; int n;
    while ((c = accept(l, NULL, NULL)) != INVALID_SOCKET)
        while ((n = recv(c, b, 100, 0)) > 0) send(c, "tcp", 3, 0);
    return 0;
}

static DWORD WINAPI Udp(void *p)
{
    char b[100]; SOCKADDR_STORAGE f; int n = sizeof(f);
    for (;;) { n = sizeof(f); if (recvfrom((SOCKET)p, b, 100, 0, (SOCKADDR *)&f, &n) >= 0) sendto((SOCKET)p, "udp", 3, 0, (SOCKADDR *)&f, n); }
}

static void Listen(int family, int type, int port)
{
    SOCKADDR_STORAGE a = { 0 };
    SOCKET s = socket(family, type, 0); DWORD on = 1;
    a.ss_family = family; ((SOCKADDR_IN *)&a)->sin_port = htons(port);
    if (family == AF_INET6) setsockopt(s, IPPROTO_IPV6, IPV6_V6ONLY, (char *)&on, 4);
    if (bind(s, (SOCKADDR *)&a, family == AF_INET ? sizeof(SOCKADDR_IN) : sizeof(SOCKADDR_IN6))) printf("bind %d: %d\n", port, WSAGetLastError());
    if (type == SOCK_STREAM && listen(s, 20)) printf("listen %d: %d\n", port, WSAGetLastError());
    CloseHandle(CreateThread(0, 0, type == SOCK_STREAM ? Tcp : Udp, (void *)s, 0, 0));
}

static void FindMe(void)
{
    ULONG l = 65536; IP_ADAPTER_ADDRESSES *z = malloc(l), *a; IP_ADAPTER_UNICAST_ADDRESS *u;
    if (GetAdaptersAddresses(AF_UNSPEC, 0, 0, z, &l)) return;
    for (a = z; a; a = a->Next)
    {
        int lab = 0;
        for (u = a->FirstUnicastAddress; u; u = u->Next)
            if (u->Address.lpSockaddr->sa_family == AF_INET && (((SOCKADDR_IN *)u->Address.lpSockaddr)->sin_addr.s_addr & 0xffffff) == 0x00090a) lab = 1;
        if (!lab) continue;
        for (u = a->FirstUnicastAddress; u; u = u->Next)
        {
            char t[60]; DWORD n = 60;
            getnameinfo(u->Address.lpSockaddr, u->Address.iSockaddrLength, t, n, NULL, 0, NI_NUMERICHOST);
            if (strchr(t, '%')) *strchr(t, '%') = 0;
            if (!strchr(t, ':')) strcpy(Me4, t);
            else if (!strncmp(t, "fe80", 4)) sprintf(Me6l, "%s%%v1", t);
            else strcpy(Me6, t);
        }
    }
    free(z);
}

static void Ask(char *q)
{
    char b[300], c[300], *p; int n = 0;
    strcpy(c, q);
    while ((p = strstr(c, "ME6L")) || (p = strstr(c, "ME6")) || (p = strstr(c, "ME")))
    {
        int k = !strncmp(p, "ME6L", 4) ? 4 : !strncmp(p, "ME6", 3) ? 3 : 2;
        strcpy(b, p + k); strcpy(p, k == 4 ? Me6l : k == 3 ? Me6 : Me4); strcat(p, b);
    }
    strcat(c, "\n"); send(Peer, c, (int)strlen(c), 0);
    while (n < 299 && recv(Peer, b + n, 1, 0) == 1 && b[n] != '\n') n++;
    b[n] = 0; printf("    in  %-28s %s\n", q, b);
}

static char *Value(char *line, const char *key)
{
    static char v[8][300]; static int i; char k[40], *p, *o = v[i++ & 7];
    sprintf(k, " %s=", key); if (!(p = strstr(line, k))) return NULL;
    p += strlen(k); while (*p && *p != ' ') *o++ = *p++ == '_' ? ' ' : p[-1]; *o = 0;
    return v[(i - 1) & 7];
}

static void AddRule(char *l)
{
    INetFwRule *r; HRESULT h; char *v, n[60]; long mask;
    if ((h = CoCreateInstance(&CLSID_NetFwRule, 0, CLSCTX_INPROC_SERVER, &IID_INetFwRule, (void **)&r)) != S_OK) { printf("    rule object %lx\n", h); return; }
#define DO(x) do { HRESULT q = x; if (q != S_OK) printf("    %s: %08lx\n", #x, q); } while (0)
    sprintf(n, "fwprobe%d", NameCount); strcpy(Names[NameCount++], n);
    DO(INetFwRule_put_Name(r, B(n)));
    DO(INetFwRule_put_Direction(r, (v = Value(l, "dir")) && !strcmp(v, "out") ? NET_FW_RULE_DIR_OUT : NET_FW_RULE_DIR_IN));
    DO(INetFwRule_put_Action(r, (v = Value(l, "act")) && !strcmp(v, "block") ? NET_FW_ACTION_BLOCK : NET_FW_ACTION_ALLOW));
    if ((v = Value(l, "proto"))) DO(INetFwRule_put_Protocol(r, atoi(v)));
    if ((v = Value(l, "lp"))) DO(INetFwRule_put_LocalPorts(r, B(v)));
    if ((v = Value(l, "rp"))) DO(INetFwRule_put_RemotePorts(r, B(v)));
    if ((v = Value(l, "la"))) DO(INetFwRule_put_LocalAddresses(r, B(v)));
    if ((v = Value(l, "ra"))) DO(INetFwRule_put_RemoteAddresses(r, B(v)));
    if ((v = Value(l, "icmp"))) DO(INetFwRule_put_IcmpTypesAndCodes(r, B(v)));
    if ((v = Value(l, "app"))) DO(INetFwRule_put_ApplicationName(r, B(strcmp(v, "self") ? v : Self)));
    if ((v = Value(l, "svc"))) DO(INetFwRule_put_ServiceName(r, B(v)));
    if ((v = Value(l, "iftype"))) DO(INetFwRule_put_InterfaceTypes(r, B(v)));
    if ((v = Value(l, "prof")))
    {
        INetFwPolicy2_get_CurrentProfileTypes(Policy, &mask);
        DO(INetFwRule_put_Profiles(r, !strcmp(v, "cur") ? mask : !strcmp(v, "other") ? 7 & ~mask : atoi(v)));
    }
    DO(INetFwRule_put_Enabled(r, (v = Value(l, "en")) && *v == '0' ? VARIANT_FALSE : VARIANT_TRUE));
    DO(INetFwRules_Add(Rules, r));
    INetFwRule_Release(r);
}

static void Set(char *w, int v)
{
    int p; HRESULT h = S_OK;
    for (p = 1; p <= 4; p <<= 1)
    {
        VARIANT_BOOL b = v ? VARIANT_TRUE : VARIANT_FALSE;
        if (!strcmp(w, "enabled")) h = INetFwPolicy2_put_FirewallEnabled(Policy, p, b);
        else if (!strcmp(w, "in")) h = INetFwPolicy2_put_DefaultInboundAction(Policy, p, v);
        else if (!strcmp(w, "out")) h = INetFwPolicy2_put_DefaultOutboundAction(Policy, p, v);
        else if (!strcmp(w, "blockall")) h = INetFwPolicy2_put_BlockAllInboundTraffic(Policy, p, b);
        else if (!strcmp(w, "nouni")) h = INetFwPolicy2_put_UnicastResponsesToMulticastBroadcastDisabled(Policy, p, b);
        else if (!strcmp(w, "nonotify")) h = INetFwPolicy2_put_NotificationsDisabled(Policy, p, b);
        else printf("    ? %s\n", w);
        if (h != S_OK) printf("    set %s: %08lx\n", w, h);
    }
}

static void Dump(void)
{
    long m = 0, n = 0; int p; NET_FW_MODIFY_STATE ms = 0;
    INetFwPolicy2_get_CurrentProfileTypes(Policy, &m); INetFwRules_get_Count(Rules, &n); INetFwPolicy2_get_LocalPolicyModifyState(Policy, &ms);
    printf("    profiles %ld, %ld rules, modify state %d, me %s %s %s\n", m, n, ms, Me4, Me6, Me6l);
    for (p = 1; p <= 4; p <<= 1)
    {
        VARIANT_BOOL e = 9, b = 9, d = 9, u = 9; NET_FW_ACTION i = 9, o = 9;
        INetFwPolicy2_get_FirewallEnabled(Policy, p, &e); INetFwPolicy2_get_BlockAllInboundTraffic(Policy, p, &b);
        INetFwPolicy2_get_NotificationsDisabled(Policy, p, &d); INetFwPolicy2_get_UnicastResponsesToMulticastBroadcastDisabled(Policy, p, &u);
        INetFwPolicy2_get_DefaultInboundAction(Policy, p, &i); INetFwPolicy2_get_DefaultOutboundAction(Policy, p, &o);
        printf("    profile %d enabled %d blockall %d nonotify %d nouni %d in %d out %d\n", p, e, b, d, u, i, o);
    }
}

static void Mine(int all)
{
    IUnknown *u; IEnumVARIANT *e; VARIANT v; ULONG n;
    if (INetFwRules_get__NewEnum(Rules, &u) != S_OK || IUnknown_QueryInterface(u, &IID_IEnumVARIANT, (void **)&e) != S_OK) { printf("    no list\n"); return; }
    for (VariantInit(&v); IEnumVARIANT_Next(e, 1, &v, &n) == S_OK; VariantClear(&v))
    {
        INetFwRule *r; BSTR sv = NULL, rp = NULL, la = NULL, ic = NULL, a = NULL, m = NULL, lp = NULL, ra = NULL, g = NULL; NET_FW_ACTION act; NET_FW_RULE_DIRECTION d; long pr = 0, pf = 0; VARIANT_BOOL en = 0, et = 0;
        if (IDispatch_QueryInterface(V_DISPATCH(&v), &IID_INetFwRule, (void **)&r) != S_OK) continue;
        INetFwRule_get_ApplicationName(r, &a); if (a) CharLowerW(a);
        INetFwRule_get_Enabled(r, &en); INetFwRule_get_Direction(r, &d);
        if (all ? en && d == NET_FW_RULE_DIR_IN : a && wcsstr(a, L"fwprobe"))
        {
            INetFwRule_get_Name(r, &m); INetFwRule_get_LocalPorts(r, &lp); INetFwRule_get_RemoteAddresses(r, &ra); INetFwRule_get_Grouping(r, &g); INetFwRule_get_Action(r, &act); INetFwRule_get_Direction(r, &d); INetFwRule_get_Protocol(r, &pr); INetFwRule_get_Profiles(r, &pf); INetFwRule_get_Enabled(r, &en); INetFwRule_get_EdgeTraversal(r, &et);
            INetFwRule_get_ServiceName(r, &sv); INetFwRule_get_RemotePorts(r, &rp); INetFwRule_get_LocalAddresses(r, &la); INetFwRule_get_IcmpTypesAndCodes(r, &ic);
            printf("    app %ls svc %ls rp %ls la %ls icmp %ls\n", a ? a : L"-", sv ? sv : L"-", rp ? rp : L"-", la ? la : L"-", ic ? ic : L"-");
            printf("    has '%ls' action %d dir %d proto %ld profiles %ld enabled %d ports %ls from %ls group '%ls' edge %d\n", m, act, d, pr, pf, en, lp ? lp : L"-", ra ? ra : L"-", g ? g : L"", et);
        }
        INetFwRule_Release(r);
    }
}

static void Out(char *kind, char *ip, int port, char *extra)
{
    ADDRINFOA h = { AI_NUMERICHOST }, *a; char t[10]; SOCKET s; int r, e = 0; DWORD t0 = GetTickCount(), ms = 2500; u_long nb = 1;
    sprintf(t, "%d", port); if (getaddrinfo(ip, t, &h, &a)) { printf("    out %s %s ?\n", kind, ip); return; }
    printf("    out %s %s %d %s ", kind, ip, port, extra ? extra : "");
    if (!strcmp(kind, "tcp"))
    {
        fd_set w, x; struct timeval tv = { 3 };
        s = socket(a->ai_family, SOCK_STREAM, 0); ioctlsocket(s, FIONBIO, &nb);
        r = connect(s, a->ai_addr, (int)a->ai_addrlen); if (r) e = WSAGetLastError();
        if (e == WSAEWOULDBLOCK)
        {
            int l = 4; FD_ZERO(&w); FD_SET(s, &w); x = w;
            r = select(0, 0, &w, &x, &tv); if (!r) e = WSAETIMEDOUT; else getsockopt(s, SOL_SOCKET, SO_ERROR, (char *)&e, &l);
            printf("%s", FD_ISSET(s, &x) ? "async " : "");
        }
        printf("error %d %s\n", e, GetTickCount() - t0 < 1500 ? "quick" : "slow"); closesocket(s);
    }
    else if (!strcmp(kind, "udp"))
    {
        char b[100]; int l = 0;
        s = socket(a->ai_family, SOCK_DGRAM, 0); setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4); setsockopt(s, SOL_SOCKET, SO_BROADCAST, (char *)&nb, 4);
        if (!strncmp(ip, "239", 3)) { DWORD m = inet_addr(Me4); setsockopt(s, IPPROTO_IP, IP_MULTICAST_IF, (char *)&m, 4); }
        if (!extra) extra = "0 - 0";
        ms = atoi(extra) + 1500; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&ms, 4);
        r = sendto(s, extra, (int)strlen(extra), 0, a->ai_addr, (int)a->ai_addrlen);
        if (r < 0) printf("send error %d\n", WSAGetLastError());
        else { r = recvfrom(s, b, 100, 0, 0, 0); if (r < 0) printf("no answer, error %d\n", WSAGetLastError()); else printf("answer\n"); }
        closesocket(s); (void)l;
    }
    else if (!strcmp(kind, "ping"))
    {
        char b[200]; HANDLE i = a->ai_family == AF_INET ? IcmpCreateFile() : Icmp6CreateFile(); DWORD n;
        if (a->ai_family == AF_INET) n = IcmpSendEcho(i, ((SOCKADDR_IN *)a->ai_addr)->sin_addr.s_addr, "abcd", 4, 0, b, 200, 1500);
        else { SOCKADDR_IN6 any = { AF_INET6 }; n = Icmp6SendEcho2(i, 0, 0, 0, &any, (SOCKADDR_IN6 *)a->ai_addr, "abcd", 4, 0, b, 200, 1500); }
        if (n) printf("status %lu\n", a->ai_family == AF_INET ? ((ICMP_ECHO_REPLY *)b)->Status : ((ICMPV6_ECHO_REPLY *)b)->Status); else printf("error %lu\n", GetLastError());
        IcmpCloseHandle(i);
    }
    freeaddrinfo(a);
}

int main(int c, char **v)
{
    char l[600], w[4][300]; FILE *f = fopen(v[1], "r"); WSADATA d; SOCKADDR_IN p = { AF_INET }; int i, n; HRESULT h;
    setvbuf(stdout, 0, _IONBF, 0); WSAStartup(0x202, &d); CoInitializeEx(0, COINIT_APARTMENTTHREADED); GetModuleFileNameA(0, Self, MAX_PATH);
    for (i = 0; i < 40 && !*Me4; i++) { FindMe(); Sleep(500); }
    for (i = 0; i < 40 && !*Me6; i++) { FindMe(); Sleep(250); }
    if ((h = CoCreateInstance(&CLSID_NetFwPolicy2, 0, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&Policy)) != S_OK) printf("policy %lx\n", h);
    else if ((h = INetFwPolicy2_get_Rules(Policy, &Rules)) != S_OK) printf("rules %lx\n", h);
    if (h != S_OK) return 1;
    p.sin_port = htons(9000); p.sin_addr.s_addr = inet_addr("10.9.0.1");
    for (i = 0; i < 10; i++) { Peer = socket(AF_INET, SOCK_STREAM, 0); if (!connect(Peer, (SOCKADDR *)&p, sizeof(p))) break; printf("peer: %d\n", WSAGetLastError()); closesocket(Peer); Sleep(1000); }
    while (fgets(l, 600, f))
    {
        l[strcspn(l, "\r\n")] = 0; memset(w, 0, sizeof(w)); n = sscanf(l, "%299s %299s %299s %299[^\n]", w[0], w[1], w[2], w[3]);
        if (n < 1 || *l == '#') continue;
        if (!strcmp(w[0], "==")) printf("%s\n", l);
        else if (!strcmp(w[0], "listen")) for (i = 0; i < 2; i++) { Listen(i ? AF_INET6 : AF_INET, SOCK_STREAM, atoi(w[1])); Listen(i ? AF_INET6 : AF_INET, SOCK_DGRAM, atoi(w[1])); }
        else if (!strcmp(w[0], "rule")) { AddRule(l); }
        else if (!strcmp(w[0], "del")) { while (NameCount) INetFwRules_Remove(Rules, B(Names[--NameCount])); }
        else if (!strcmp(w[0], "set")) Set(w[1], atoi(w[2]));
        else if (!strcmp(w[0], "dump")) Dump();
        else if (!strcmp(w[0], "mine")) Mine(0);
        else if (!strcmp(w[0], "inbound")) Mine(1);
        else if (!strcmp(w[0], "p")) Ask(strchr(l, ' ') + 1);
        else if (!strcmp(w[0], "out")) Out(w[1], w[2], atoi(w[3]), strchr(w[3], ' ') ? strchr(w[3], ' ') + 1 : NULL);
        else if (!strcmp(w[0], "w")) Sleep(atoi(w[1]));
        else if (!strcmp(w[0], "sh")) { fflush(stdout); system(strchr(l, ' ') + 1); }
        else printf("? %s\n", l);
    }
    return 0;
}
