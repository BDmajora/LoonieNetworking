/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     The peer: echo, discard, source and web page servers
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
// netpeer: the other half of netbench, runs on the Linux side. TCP 7100, UDP 7101, DNS 53
#define _GNU_SOURCE
#include <arpa/inet.h>
#include <netinet/tcp.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>
static double now(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }
static char data[1 << 20];
static int line(int s, char *b, int n) { int i = 0; while (i < n - 1) { if (recv(s, b + i, 1, 0) != 1) return 0; if (b[i] == '\n') break; i++; } b[i] = 0; return i; }
static void *serve(void *arg)
{
    int s = (int)(intptr_t)arg, on = 1; char q[64]; ssize_t r; char b[1 << 17]; setsockopt(s, IPPROTO_TCP, TCP_NODELAY, &on, 4);
    while (line(s, q, sizeof q))
    {
        int n = atoi(q + 2);
        if (q[0] == 'd') { double t = now(); while (now() - t < n / 1e3 && send(s, data, 1 << 17, 0) > 0); break; }
        if (q[0] == 'u') { uint64_t c = 0; while ((r = recv(s, b, sizeof b, 0)) > 0) c += r; send(s, &c, 8, 0); break; }
        if (q[0] == 'r') { while ((r = recv(s, b, 64, 0)) > 0) send(s, b, r, 0); break; }
        if (q[0] == 'o') { while (n > 0 && (r = send(s, data, n, 0)) > 0) n -= r; continue; }
        if (q[0] == 'n') { FILE *f = fopen("ctl", "w"); fprintf(f, "%s\n", q + 2); fclose(f); for (int i = 0; i < 40 && access("ctl.done", F_OK); i++) usleep(50000); unlink("ctl.done"); send(s, "k", 1, 0); continue; }
        break;
    }
    close(s); return 0;
}
static int udp(int port) { int s = socket(AF_INET, SOCK_DGRAM, 0), on = 1, sz = 8 << 20; struct sockaddr_in a = { AF_INET, htons(port) }; setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &on, 4); setsockopt(s, SOL_SOCKET, SO_SNDBUFFORCE, &sz, 4); if (bind(s, (void *)&a, sizeof a)) perror("udp"); return s; }
static void *echo(void *x)
{
    int s = udp(7101); char b[2048]; struct sockaddr_in f; socklen_t l;
    for (;;)
    {
        l = sizeof f; ssize_t r = recvfrom(s, b, sizeof b, 0, (void *)&f, &l); if (r <= 0) continue;
        if (r > 6 && !memcmp(b, "flood ", 6)) { b[r] = 0; double rate = atof(b + 6) * 1e6, t = now(); uint32_t n = 0; while (now() - t < 2) { while (n * 1250.0 * 8 < (now() - t) * rate) { memcpy(data, &n, 4); sendto(s, data, 1250, 0, (void *)&f, l); n++; } usleep(200); } usleep(100000); char e[9]; memcpy(e, &n, 4); for (int i = 0; i < 3; i++) sendto(s, e, 9, 0, (void *)&f, l); }
        else sendto(s, b, r, 0, (void *)&f, l);
    }
}
static void *dns(void *x)
{
    int s = udp(53); unsigned char b[1500]; struct sockaddr_in f; socklen_t l;
    for (;;)
    {
        l = sizeof f; ssize_t r = recvfrom(s, b, 512, 0, (void *)&f, &l); if (r < 17) continue; int i = 12; while (i < r && b[i]) i += b[i] + 1; int type = b[i + 1] << 8 | b[i + 2], e = i + 5; b[2] = 0x81; b[3] = 0x80; b[6] = 0; b[7] = 0; b[8] = b[9] = b[10] = b[11] = 0;
        if (type == 1) { static const unsigned char a[] = { 0xC0, 12, 0, 1, 0, 1, 0, 0, 1, 0, 0, 4, 10, 9, 0, 1 }; b[7] = 1; memcpy(b + e, a, 16); e += 16; } sendto(s, b, e, 0, (void *)&f, l);
    }
}
static void *dhcp(void *x)
{
    int s = udp(67), on = 1; unsigned char b[1500], o[400]; struct sockaddr_in to = { AF_INET, htons(68), { 0xFFFFFFFF } }; setsockopt(s, SOL_SOCKET, SO_BROADCAST, &on, 4); setsockopt(s, SOL_SOCKET, 25, "v1", 3);
    for (;;)
    {
        ssize_t r = recv(s, b, sizeof b, 0); int type = 0, i = 240; if (r < 244) continue; while (i + 1 < r && b[i] != 255) { if (!b[i]) { i++; continue; } if (b[i] == 53) type = b[i + 2]; i += b[i + 1] + 2; }
        if (type != 1 && type != 3) continue; memset(o, 0, sizeof o); memcpy(o, b, 44); o[0] = 2; o[8] = o[9] = 0; unsigned char ip[] = { 10, 9, 0, 2 }; memcpy(o + 16, ip, 4); ip[3] = 1; memcpy(o + 20, ip, 4); memcpy(o + 236, b + 236, 4); i = 240;
        unsigned char t[] = { 53, 1, type == 1 ? 2 : 5, 54, 4, 10, 9, 0, 1, 51, 4, 0, 1, 0, 0, 1, 4, 255, 255, 255, 0, 6, 4, 10, 9, 0, 1, 255 }; memcpy(o + i, t, sizeof t); if (getenv("LABDNS")) { static const unsigned char d[] = { 6, 8, 10, 9, 0, 12, 10, 9, 0, 13, 255 }; memcpy(o + i + sizeof t - 7, d, sizeof d); } if (getenv("LABGW")) { static const unsigned char g[] = { 3, 4, 10, 9, 0, 1, 255 }; i = 240; while (o[i] != 255) i += o[i + 1] + 2; memcpy(o + i, g, sizeof g); } sendto(s, o, 300, 0, (void *)&to, sizeof to);
    }
}
int main(void)
{
    signal(SIGPIPE, SIG_IGN); pthread_t t; pthread_create(&t, 0, echo, 0); pthread_create(&t, 0, dns, 0); if (!getenv("NODHCP")) pthread_create(&t, 0, dhcp, 0); int l = socket(AF_INET, SOCK_STREAM, 0), on = 1; struct sockaddr_in a = { AF_INET, htons(7100) }; setsockopt(l, SOL_SOCKET, SO_REUSEADDR, &on, 4); if (bind(l, (void *)&a, sizeof a) || listen(l, 500)) { perror("tcp"); return 1; }
    for (;;) { int s = accept(l, 0, 0); if (s >= 0) { pthread_create(&t, 0, serve, (void *)(intptr_t)s); pthread_detach(t); } }
}
