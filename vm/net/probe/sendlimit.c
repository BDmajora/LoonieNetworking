/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     How much a socket takes before it blocks
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     How much a non-blocking stream socket takes while nobody reads
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
static char *Data;
static void Pair(SOCKET *c, SOCKET *s, int sb, int rb)
{
    struct sockaddr_in a = {0}; int l = sizeof(a); u_long one = 1; SOCKET k = socket(AF_INET, SOCK_STREAM, 0);
    a.sin_family = AF_INET; a.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    if (rb >= 0) setsockopt(k, SOL_SOCKET, SO_RCVBUF, (char *)&rb, 4);
    bind(k, (void *)&a, l); listen(k, 1); getsockname(k, (void *)&a, &l);
    *c = socket(AF_INET, SOCK_STREAM, 0); if (sb >= 0) setsockopt(*c, SOL_SOCKET, SO_SNDBUF, (char *)&sb, 4);
    connect(*c, (void *)&a, sizeof(a)); *s = accept(k, 0, 0); closesocket(k); ioctlsocket(*c, FIONBIO, &one);
}
static int Writable(SOCKET c) { fd_set f; struct timeval t = {0, 0}; FD_ZERO(&f); FD_SET(c, &f); return select(0, 0, &f, 0, &t); }
static void Run(int sb, int rb, int first, int next)
{
    SOCKET c, s; int r, n = 0, v = 0, l = 4, w; long long total = 0; setvbuf(stdout, 0, _IONBF, 0); Pair(&c, &s, sb, rb);
    getsockopt(c, SOL_SOCKET, SO_SNDBUF, (char *)&v, &l);
    printf("sndbuf %d (%d) rcvbuf %d: first %d ->", sb, v, rb, first);
    r = first ? send(c, Data, first, 0) : 0; w = Writable(c); printf(" %d w%d;", r, w);
    while ((r = send(c, Data, next, 0)) > 0 && n < 30000 && total < 300000000) { total += r; n++; if (n <= 3) printf(" %d(w%d)", r, Writable(c)); }
    printf(" ... %d sends of %d took %lld, error %d, w%d;", n, next, total, r < 0 ? WSAGetLastError() : 0, Writable(c));
    Sleep(500); n = 0; total = 0; w = Writable(c); while ((r = send(c, Data, next, 0)) > 0 && n < 30000 && total < 300000000) { total += r; n++; }
    printf(" after 1.5 s w%d, %d more took %lld\n", w, n, total); fflush(stdout); closesocket(c); closesocket(s);
}
static DWORD WINAPI Dog(void *p) { Sleep(40000); printf("\ntime is up\n"); fflush(stdout); ExitProcess(1); }
int main(void)
{
    WSADATA w; int i; static const int sizes[] = {1, 100, 1000, 10000, 65535, 65536, 65537, 100000, 1000000};
    WSAStartup(0x202, &w); CreateThread(0, 0, Dog, 0, 0, 0); Data = calloc(1, 64000000);
    for (i = 0; i < 9; i++) Run(-1, -1, 0, sizes[i]);
    Run(-1, -1, 1000000, 1000); Run(-1, -1, 8000000, 1000); Run(-1, -1, 64000000, 1000); Run(-1, -1, 64000000, 1000000);
    for (i = 0; i < 4; i++) { static const int sb[] = {0, 1000, 8192, 200000}; Run(sb[i], 8192, 0, 100); Run(sb[i], 8192, 0, 1000); Run(sb[i], 8192, 0, 100000); Run(sb[i], 8192, 1000000, 1000); }
    Run(-1, 8192, 0, 1000); Run(-1, 8192, 0, 100000); Run(-1, 8192, 1000000, 1000);
    return 0;
}
