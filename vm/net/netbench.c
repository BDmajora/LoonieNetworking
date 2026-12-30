/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Speed, delay, loss and connection numbers from the guest
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/* netbench <peer> <test> ...: the client half of the network measurements, one line per test. Builds with MinGW-w64. */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <iphlpapi.h>
#include <stdio.h>
#include <stdlib.h>
static const char *Peer; static LARGE_INTEGER F;
static double Now(void) { LARGE_INTEGER t; QueryPerformanceCounter(&t); return (double)t.QuadPart / F.QuadPart; }
static ULONGLONG U(FILETIME f) { return ((ULONGLONG)f.dwHighDateTime << 32) | f.dwLowDateTime; }
static ULONGLONG Idle0, Total0;
static void CpuStart(void) { FILETIME i, k, u; GetSystemTimes(&i, &k, &u); Idle0 = U(i); Total0 = U(k) + U(u); }
static double Cpu(void) { FILETIME i, k, u; GetSystemTimes(&i, &k, &u); double t = (double)(U(k) + U(u) - Total0); return t ? 100.0 * (1 - (double)(U(i) - Idle0) / t) : 0; }
static void Addr(struct sockaddr_in *a, const char *ip, int port) { memset(a, 0, sizeof(*a)); a->sin_family = AF_INET; a->sin_port = htons(port); inet_pton(AF_INET, ip, &a->sin_addr); }
static SOCKET Conn(const char *ip, int port)
{
    struct sockaddr_in a; Addr(&a, ip, port); SOCKET s = socket(AF_INET, SOCK_STREAM, 0); int on = 1;
    setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&on, sizeof(on));
    if (connect(s, (struct sockaddr *)&a, sizeof(a))) { printf("connect: %d\n", WSAGetLastError()); closesocket(s); return INVALID_SOCKET; }
    return s;
}
static char Buf[1 << 18];
/* Where datagrams go missing: seen by the driver, delivered by UDP, refused by UDP */
static void Counts(DWORD *c)
{
    static char b[1 << 17]; ULONG n = sizeof(b); MIB_IFTABLE *t = (void *)b; MIB_UDPSTATS u; DWORD i; memset(c, 0, 24);
    if (!GetIfTable(t, &n, FALSE)) for (i = 0; i < t->dwNumEntries; i++) if (t->table[i].dwType == 6 && t->table[i].dwPhysAddrLen == 6 && t->table[i].bPhysAddr[0] == 0x52 && t->table[i].dwInUcastPkts > c[0]) c[0] = t->table[i].dwInUcastPkts, c[1] = t->table[i].dwInDiscards + t->table[i].dwInErrors;
    if (!GetUdpStatistics(&u)) c[2] = u.dwInDatagrams, c[3] = u.dwInErrors, c[4] = u.dwNoPorts;
}
/* The request is "<letter> <number>\n" */
static double Get(const char *ip, char kind, double secs, double *mb)
{
    char q[64]; SOCKET s = Conn(ip, 7100); if (s == INVALID_SOCKET) return 0;
    double t = Now(), e; ULONGLONG n = 0; int r;
    sprintf(q, "%c %d\n", kind, (int)(secs * 1000)); send(s, q, (int)strlen(q), 0);
    if (kind == 'd') while ((r = recv(s, Buf, sizeof(Buf), 0)) > 0) n += r;
    else { while (Now() - t < secs && (r = send(s, Buf, sizeof(Buf), 0)) > 0) n += r; shutdown(s, SD_SEND); if (recv(s, (char *)&n, 8, MSG_WAITALL) != 8) n = 0; }
    e = Now() - t; closesocket(s); *mb = n / 1e6; return n * 8 / e / 1e6;
}
static int Cmp(const void *a, const void *b) { double d = *(double *)a - *(double *)b; return d < 0 ? -1 : d > 0; }
static void Print(const char *name, double *v, int n) { qsort(v, n, sizeof(*v), Cmp); double s = 0; for (int i = 0; i < n; i++) s += v[i]; printf("%s: %d times, median %.0f us, 99%% %.0f us, mean %.0f us, cpu %.0f%%\n", name, n, v[n / 2] * 1e6, v[n * 99 / 100] * 1e6, s / n * 1e6, Cpu()); }
/* Like a browser: a few hundred objects over up to 6 connections per host, 5 hosts, new non-blocking connections, WSAPoll */
typedef struct { SOCKET s; int state, left; } C;
static double Tm[8]; static int Tc[8];
#define TM(k, e) ({ double t0_ = Now(); __typeof__(e) r_ = (e); Tm[k] += Now() - t0_; Tc[k]++; r_; })
static void Page(int objects, int size, int keep)
{
    enum { N = 30 }; C c[N]; WSAPOLLFD p[N]; int started = 0, done = 0, i, err = 0, polls = 0; double t = Now(), first = 0; memset(c, 0, sizeof(c)); memset(Tm, 0, sizeof(Tm)); memset(Tc, 0, sizeof(Tc)); CpuStart();
    for (i = 0; i < N; i++) c[i].s = INVALID_SOCKET;
    while (done < objects && Now() - t < 40)
    {
        int n = 0, map[N];
        for (i = 0; i < N; i++)
        {
            if (c[i].s == INVALID_SOCKET && started < objects)
            {
                struct sockaddr_in a; u_long nb = 1; int on = 1; Addr(&a, Peer, 7100); c[i].s = TM(0, socket(AF_INET, SOCK_STREAM, 0)); TM(1, ioctlsocket(c[i].s, FIONBIO, &nb));
                TM(2, setsockopt(c[i].s, IPPROTO_TCP, TCP_NODELAY, (char *)&on, sizeof(on)));
                if (TM(3, connect(c[i].s, (struct sockaddr *)&a, sizeof(a))) && WSAGetLastError() != WSAEWOULDBLOCK) { err++; closesocket(c[i].s); c[i].s = INVALID_SOCKET; continue; }
                c[i].state = 1; started++;
            }
            if (c[i].s != INVALID_SOCKET) { p[n].fd = c[i].s; p[n].events = c[i].state == 1 ? POLLOUT : POLLIN; p[n].revents = 0; map[n++] = i; }
        }
        polls++; if (TM(4, WSAPoll(p, n, 1000)) < 0) { err++; break; }
        for (int k = 0; k < n; k++)
        {
            C *x = &c[map[k]]; if (!p[k].revents) continue;
            if (x->state == 1) { char q[64]; sprintf(q, "o %d\n", size); if (TM(5, send(x->s, q, (int)strlen(q), 0)) <= 0) { err++; done++; closesocket(x->s); x->s = INVALID_SOCKET; continue; } x->state = 2; x->left = size; continue; }
            int r = TM(6, recv(x->s, Buf, 32768, 0));
            if (r > 0) { if (!first) first = Now() - t; x->left -= r; if (x->left > 0) continue; }
            else if (r < 0 && WSAGetLastError() == WSAEWOULDBLOCK) continue;
            else err++;
            done++;
            if (keep && started < objects && x->left <= 0) { started++; x->state = 1; } else { TM(7, closesocket(x->s)); x->s = INVALID_SOCKET; }
        }
    }
    printf("page%s: %d objects of %d bytes in %.0f ms, first data %.1f ms, %d errors, %d polls, cpu %.0f%%\n", keep ? "-keep" : "", done, size, (Now() - t) * 1000, first * 1000, err, polls, Cpu());
    { static const char *nm[] = {"socket","nonblock","nodelay","connect","poll","send","recv","close"}; for (i = 0; i < 8; i++) printf("  %s %d x %.0f us", nm[i], Tc[i], Tc[i] ? Tm[i] * 1e6 / Tc[i] : 0.0); printf("\n"); }
}
static DWORD WINAPI LoopServer(void *arg)
{
    SOCKET l = (SOCKET)arg, s = accept(l, 0, 0); char q[64]; int r; ULONGLONG n = 0; int on = 1; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (char *)&on, sizeof(on)); r = recv(s, q, 1, 0);
    if (r == 1 && q[0] == 'r') while ((r = recv(s, q, 64, 0)) > 0) send(s, q, r, 0);
    else { static char b[1 << 18]; while ((r = recv(s, b, sizeof(b), 0)) > 0) n += r; send(s, (char *)&n, 8, 0); }
    closesocket(s); return 0;
}
static void Loop(int rr)
{
    struct sockaddr_in a; int al = sizeof(a); SOCKET l = socket(AF_INET, SOCK_STREAM, 0); Addr(&a, "127.0.0.1", 0); bind(l, (struct sockaddr *)&a, sizeof(a)); listen(l, 5); getsockname(l, (struct sockaddr *)&a, &al);
    HANDLE t = CreateThread(0, 0, LoopServer, (void *)l, 0, 0); SOCKET s = Conn("127.0.0.1", ntohs(a.sin_port)); CpuStart();
    if (rr) { static double v[20000]; char c = 'r'; send(s, &c, 1, 0); double b = Now(); int n = 0; for (; n < 20000 && Now() - b < 3; n++) { double x = Now(); send(s, &c, 1, 0); if (recv(s, &c, 1, 0) != 1) break; v[n] = Now() - x; } if (n) Print("loop-rr", v, n); }
    else { ULONGLONG n = 0; double b = Now(); int r; while (Now() - b < 3 && (r = send(s, Buf, sizeof(Buf), 0)) > 0) n += r; shutdown(s, SD_SEND); recv(s, (char *)&n, 8, MSG_WAITALL); printf("loop: %.0f Mbit/s, cpu %.0f%%\n", n * 8 / (Now() - b) / 1e6, Cpu()); }
    closesocket(s); WaitForSingleObject(t, 3000); closesocket(l);
}
static DWORD WINAPI Par(void *arg) { double mb; double r = Get(Peer, *(char *)arg, 4, &mb); *(double *)arg = r; return 0; }
int main(int argc, char **argv)
{
    WSADATA w; int i; double mb, r; static double v[20000]; setvbuf(stdout, 0, _IONBF, 0); QueryPerformanceFrequency(&F); WSAStartup(0x202, &w); if (argc < 3) return 1; Peer = argv[1];
    for (i = 0; i < (int)sizeof(Buf); i++) Buf[i] = (char)i;
    for (int k = 2; k < argc; k++)
    {
        char *t = argv[k];
        if (!strncmp(t, "net:", 4)) { char q[64]; SOCKET s = Conn(Peer, 7100); if (s == INVALID_SOCKET) continue; sprintf(q, "n %s\n", t + 4); for (i = 0; q[i]; i++) if (q[i] == ',') q[i] = ' '; send(s, q, (int)strlen(q), 0); recv(s, q, 1, 0); closesocket(s); printf("== delay and loss: %s\n", t + 4); }
        else if (!strcmp(t, "down") || !strcmp(t, "up")) { CpuStart(); r = Get(Peer, *t, 4, &mb); printf("%s: %.0f Mbit/s, %.0f MB, cpu %.0f%%\n", t, r, mb, Cpu()); }
        else if (!strcmp(t, "down8") || !strcmp(t, "up8")) { double a[8], s = 0; HANDLE h[8]; CpuStart(); for (i = 0; i < 8; i++) { *(char *)&a[i] = *t; h[i] = CreateThread(0, 0, Par, &a[i], 0, 0); } WaitForMultipleObjects(8, h, TRUE, 30000); for (i = 0; i < 8; i++) s += a[i]; printf("%s: %.0f Mbit/s, cpu %.0f%%\n", t, s, Cpu()); }
        else if (!strcmp(t, "rr")) { SOCKET s = Conn(Peer, 7100); int n = 0; char c = 'x'; if (s == INVALID_SOCKET) continue; send(s, "r 0\n", 4, 0); CpuStart(); double b = Now(); for (; n < 5000 && Now() - b < 3; n++) { double x = Now(); send(s, &c, 1, 0); if (recv(s, &c, 1, 0) != 1) break; v[n] = Now() - x; } if (n) Print("rr", v, n); closesocket(s); }
        else if (!strcmp(t, "urr")) { SOCKET s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a; Addr(&a, Peer, 7101); connect(s, (struct sockaddr *)&a, sizeof(a)); DWORD to = 1000; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, 4); int n = 0; char c = 'x'; CpuStart(); double b = Now(); for (; n < 5000 && Now() - b < 3; n++) { double x = Now(); send(s, &c, 1, 0); if (recv(s, &c, 1, 0) != 1) { printf("urr: lost, %d\n", WSAGetLastError()); break; } v[n] = Now() - x; } if (n) Print("urr", v, n); closesocket(s); }
        else if (!strcmp(t, "conn")) { int n = 0; CpuStart(); double b = Now(); for (; n < 1000 && Now() - b < 3; n++) { double x = Now(); SOCKET s = Conn(Peer, 7100); if (s == INVALID_SOCKET) break; v[n] = Now() - x; closesocket(s); } if (n) Print("conn", v, n); }
        else if (!strcmp(t, "udp")) { /* the peer sends numbered datagrams at 1 Gbit/s for 2 s, like a QUIC download */
            SOCKET s = socket(AF_INET, SOCK_DGRAM, 0); struct sockaddr_in a; Addr(&a, Peer, 7101); connect(s, (struct sockaddr *)&a, sizeof(a)); DWORD to = 1000; int rb = 4 << 20; setsockopt(s, SOL_SOCKET, SO_RCVTIMEO, (char *)&to, 4); setsockopt(s, SOL_SOCKET, SO_RCVBUF, (char *)&rb, 4);
            int got = 0, x; unsigned total = 0; DWORD c0[6], c1[6]; Counts(c0); CpuStart(); send(s, "flood 1000", 10, 0); double b = Now(); while ((x = recv(s, Buf, 2000, 0)) >= 8) { if (x == 9) { total = *(unsigned *)Buf; break; } got++; } printf("udp: %d of %u datagrams, %.1f%% lost, %.2f s, cpu %.0f%%\n", got, total, total ? 100.0 * (total - got) / total : -1, Now() - b, Cpu()); Counts(c1); printf("  card %lu, card lost %lu, udp %lu, udp refused %lu, no port %lu\n", c1[0] - c0[0], c1[1] - c0[1], c1[2] - c0[2], c1[3] - c0[3], c1[4] - c0[4]); closesocket(s); }
        else if (!strncmp(t, "syn:", 4)) { double b; struct { unsigned short r; unsigned char n; } q; int x = 0, y = 0; DWORD k; struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); sscanf(t + 4, "%i,%i", &x, &y); q.r = (unsigned short)x; q.n = (unsigned char)y; r = WSAIoctl(s, _WSAIOW(IOC_VENDOR, 17), &q, 4, 0, 0, &k, 0, 0); Addr(&a, Peer, 7999); b = Now(); connect(s, (struct sockaddr *)&a, sizeof(a)); printf("%s: ioctl %g, error %d after %.0f ms\n", t, r, WSAGetLastError(), (Now() - b) * 1000); closesocket(s); }
        else if (!strcmp(t, "syn")) { double b = Now(); struct sockaddr_in a; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); Addr(&a, Peer, 7999); r = connect(s, (struct sockaddr *)&a, sizeof(a)); printf("syn: %g, error %d after %.0f ms\n", r, WSAGetLastError(), (Now() - b) * 1000); closesocket(s); }
        else if (!strcmp(t, "rto")) { SOCKET s = Conn(Peer, 7997); char c[100] = {0}; if (s == INVALID_SOCKET) continue; double b = Now(); send(s, c, 100, 0); r = recv(s, c, 1, 0); printf("rto: %g, error %d after %.0f ms\n", r, WSAGetLastError(), (Now() - b) * 1000); closesocket(s); }
        else if (!strcmp(t, "page")) Page(300, 30000, 0);
        else if (!strcmp(t, "page-keep")) Page(300, 30000, 1);
        else if (!strcmp(t, "loop")) Loop(0);
        else if (!strcmp(t, "loop-rr")) Loop(1);
        else if (!strcmp(t, "dns")) { int n = 0, bad = 0; CpuStart(); for (i = 0; i < 40; i++) { char h[64]; struct addrinfo hi = { 0 }, *res; hi.ai_socktype = SOCK_STREAM; sprintf(h, "n%lu-%d.test.example", GetTickCount(), i); double x = Now(); if (getaddrinfo(h, "443", &hi, &res)) bad++; else { freeaddrinfo(res); v[n++] = Now() - x; } } printf("dns: %d failed\n", bad); if (n) Print("dns", v, n); }
        Sleep(200);
    }
    return 0;
}
