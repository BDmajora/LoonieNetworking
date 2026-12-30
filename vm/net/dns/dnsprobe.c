/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Look names up from a script
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Run a script of name lookups: result, records and time of each
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <windns.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
static double Now(void) { LARGE_INTEGER c, f; QueryPerformanceCounter(&c); QueryPerformanceFrequency(&f); return c.QuadPart * 1000.0 / f.QuadPart; }
static void Show(PDNS_RECORDA r)
{
    int n = 0;
    for (; r; r = r->pNext, n++)
    {
        if (n >= 6) continue;
        printf(" | %s t%u ttl%lu s%lu len%u", r->pName, r->wType, r->dwTtl, (DWORD)r->Flags.S.Section, r->wDataLength);
        if (r->wType == DNS_TYPE_A) printf(" %s", inet_ntoa(*(struct in_addr *)&r->Data.A.IpAddress));
        else if (r->wType == DNS_TYPE_AAAA) printf(" ..%02x", ((unsigned char *)&r->Data.AAAA.Ip6Address)[15]);
        else if (r->wType == DNS_TYPE_CNAME || r->wType == DNS_TYPE_PTR) printf(" %s", r->Data.CNAME.pNameHost);
        if (r->wType != DNS_TYPE_A && r->wType != DNS_TYPE_AAAA && r->wType != DNS_TYPE_CNAME) { int i; unsigned long long *q = (void *)&r->Data; printf(" rel%lu [", (DWORD)(r->Flags.DW)); for (i = 0; i < r->wDataLength && i < 96; i++) printf("%02x%s", ((unsigned char *)&r->Data)[i], i % 8 == 7 ? " " : ""); printf("] at %p", (void *)&r->Data); for (i = 0; i < r->wDataLength / 8 && i < 12; i++) if (q[i] - (unsigned long long)r < 4096) { int k; printf(" @%d+%lld:", i * 8, (long long)(q[i] - (unsigned long long)&r->Data)); for (k = 0; k < 24; k++) printf("%02x", ((unsigned char *)q[i])[k]); } }
        if (r->wType == DNS_TYPE_SOA) printf(" min%lu", r->Data.SOA.dwDefaultTtl);
    }
    printf(" (%d)\n", n);
}
static void Lookup(char *name, int type, DWORD options)
{
    PDNS_RECORDA r = NULL; double t = Now(); DNS_STATUS s = DnsQuery_A(name, (WORD)type, options, NULL, (void *)&r, NULL);
    printf("q %s %d %lx: %ld in %.0f ms", name, type, options, s, Now() - t); Show(r); if (r) DnsRecordListFree(r, DnsFreeRecordList);
}
static void Info(char *name, int family)
{
    struct addrinfo h = {0}, *l = NULL, *a; double t = Now(); int e; h.ai_family = family; h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    e = getaddrinfo(name, "80", &h, &l); printf("g %s %d: %d in %.0f ms", name, family, e, Now() - t);
    for (a = l; a; a = a->ai_next) { char b[80]; getnameinfo(a->ai_addr, (int)a->ai_addrlen, b, 80, 0, 0, NI_NUMERICHOST); printf(" %s%s%s", b, a->ai_canonname ? " canon " : "", a->ai_canonname ? a->ai_canonname : ""); }
    printf("\n"); if (l) freeaddrinfo(l);
}
typedef struct { ULONG Version; LONG Status; ULONG64 Options; PDNS_RECORDA Records; void *Reserved; } RESULT;
typedef struct { ULONG Version; const WCHAR *Name; WORD Type; ULONG64 Options; void *Servers; ULONG Interface; void (WINAPI *Done)(void *, RESULT *); void *Context; } REQUEST;
typedef struct { DWORD Max, Count, Tag; WORD Family, W; DWORD Flags, Match, R1, R2; struct { char Sa[32]; DWORD User[8]; } Addr[2]; } SERVERS;
static HANDLE Fired; static double Began;
static void Dump(PDNS_RECORDA r) { for (; r; r = r->pNext) { int i; unsigned char *d = (unsigned char *)&r->Data; printf("\n    %ls t%u len%u flags%lx ttl%lu res%lx:", (WCHAR *)r->pName, r->wType, r->wDataLength, r->Flags.DW, r->dwTtl, r->dwReserved); for (i = 0; i < r->wDataLength && i < 112; i++) printf("%s%02x", i % 8 ? "" : " ", d[i]); for (i = 0; i + 8 <= r->wDataLength && i < 112; i += 8) { WCHAR *p = *(WCHAR **)(d + i); MEMORY_BASIC_INFORMATION m; if (((ULONG_PTR)p >> 40) == ((ULONG_PTR)r >> 40) && VirtualQuery(p, &m, sizeof(m)) && m.State == MEM_COMMIT) { int k; printf(" @%d \"%.40ls\"=", i, p); for (k = 0; k < 32; k++) printf("%02x", ((unsigned char *)p)[k]); } } } printf("\n"); }
static void WINAPI Done(void *c, RESULT *r) { printf("  callback ctx%p ver%lu status%ld options%llx after %.0f ms, records", c, r->Version, r->Status, r->Options, Now() - Began); Dump(r->Records); SetEvent(Fired); }
static void Ex(char mode, char *name, int type, ULONG64 options)
{
    LONG (WINAPI *query)(REQUEST *, RESULT *, void *) = (void *)GetProcAddress(LoadLibraryA("dnsapi"), "DnsQueryEx"); LONG (WINAPI *cancel)(void *) = (void *)GetProcAddress(LoadLibraryA("dnsapi"), "DnsCancelQuery");
    WCHAR wide[300]; REQUEST q = {1}; RESULT r = {1}; SERVERS v = {0}; char c[32] = {0}; LONG s; struct sockaddr_in *a = (void *)v.Addr[0].Sa;
    MultiByteToWideChar(CP_UTF8, 0, name, -1, wide, 300); q.Name = wide; q.Type = (WORD)type; q.Options = options; r.Status = 77;
    v.Max = v.Count = 1; v.Family = 0; a->sin_family = AF_INET; a->sin_addr.s_addr = inet_addr("10.9.0.13");
    if (mode == 'S') q.Servers = &v;
    if (mode == 'X' || mode == 'C') { q.Done = Done; q.Context = (void *)0x1234; Fired = CreateEventA(0, 0, 0, 0); }
    if (mode == 'V') q.Version = 9;
    if (mode == 'R') r.Version = 9;
    Began = Now(); s = query(&q, &r, c); printf("ex%c %s %d %llx: %ld in %.0f ms, status%ld options%llx", mode, name, type, options, s, Now() - Began, r.Status, r.Options); Dump(r.Records);
    if (mode == 'C' && s == 9506) { Sleep(100); s = cancel(c); printf("  cancel %ld after %.0f ms\n", s, Now() - Began); s = cancel(c); printf("  again %ld\n", s); }
    if (s == 9506 || mode == 'C') printf("  wait %lu\n", WaitForSingleObject(Fired, 20000));
    if (r.Records) DnsRecordListFree(r.Records, DnsFreeRecordList);
}
static void Wide(char *name, int type)
{
    WCHAR w[300]; PDNS_RECORDA r = NULL; LONG s; struct addrinfoW h = {0}, *l = NULL; double t = Now(); h.ai_socktype = SOCK_STREAM; h.ai_flags = AI_CANONNAME;
    MultiByteToWideChar(CP_UTF8, 0, name, -1, w, 300); s = DnsQuery_W(w, (WORD)type, 0, NULL, (void *)&r, NULL); printf("w %s %d: %ld in %.0f ms", name, type, s, Now() - t); Dump(r); if (r) DnsRecordListFree(r, DnsFreeRecordList);
    if (type == 1) { s = GetAddrInfoW(w, 0, &h, &l); printf("  GetAddrInfoW %ld %ls\n", s, l && l->ai_canonname ? l->ai_canonname : L"-"); }
}
static void Buffers(void)
{
    static const WCHAR *names[] = {L"a.lab.test", L"a.lab.test.", L"", L".", L"a..b", L"b\u00fccher.test"}; int i, k; BOOL ok; DWORD size; union { DNS_MESSAGE_BUFFER m; unsigned char b[1500]; } u; PDNS_RECORDA r; LONG s;
    BOOL (WINAPI *write)(void *, DWORD *, const WCHAR *, WORD, WORD, BOOL) = (void *)GetProcAddress(LoadLibraryA("dnsapi"), "DnsWriteQuestionToBuffer_W"); LONG (WINAPI *extract)(void *, WORD, void *) = (void *)GetProcAddress(LoadLibraryA("dnsapi"), "DnsExtractRecordsFromMessage_W");
    static unsigned char reply[] = {0, 1, 0x81, 0x80, 0, 1, 0, 2, 0, 1, 0, 1, 1, 'a', 0, 0, 1, 0, 1, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 4, 1, 'z', 0, 0, 16, 0, 1, 0, 0, 0, 9, 0, 3, 2, 'h', 'i', 0xc0, 12, 0, 2, 0, 1, 0, 0, 0, 9, 0, 2, 0xc0, 12, 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 9, 0, 4, 1, 2, 3, 5};
    for (i = 0; i < 6; i++) { memset(&u, 0xcc, sizeof(u)); size = 1500; ok = write(&u, &size, names[i], 1, 0x1234, i & 1); printf("write %d: %d error %lu size %lu:", i, ok, GetLastError(), size); for (k = 0; k < 40; k++) printf("%02x", u.b[k]); printf("\n"); }
    size = 20; SetLastError(0); ok = write(&u, &size, L"a.lab.test", 1, 1, 1); printf("write short: %d error %lu size %lu\n", ok, GetLastError(), size);
    for (i = 0; i < 4; i++) { static const int cut[] = {0, 1, 30, 70}; r = (void *)1; memcpy(&u, reply, sizeof(reply)); for (k = 4; k < 12; k += 2) { unsigned char x = u.b[k]; u.b[k] = u.b[k + 1]; u.b[k + 1] = x; } s = extract(&u, (WORD)(sizeof(reply) - cut[i]), &r); printf("extract -%d: %ld %d", cut[i], s, r != NULL); if (s == 0) { Dump(r); DnsRecordListFree(r, DnsFreeRecordList); } else printf("\n"); }
    memcpy(&u, reply, sizeof(reply)); s = extract(&u, sizeof(reply), &r); printf("extract unswapped: %ld\n", s);
}
static DWORD WINAPI Thread(void *p) { Lookup(p, DNS_TYPE_A, 0); return 0; }
int main(int argc, char **argv)
{
    WSADATA w; char line[300], name[200]; int a, b; FILE *f = fopen(argv[1], "r"); double t0 = Now(); WSAStartup(0x202, &w); setvbuf(stdout, 0, _IONBF, 0);
    while (fgets(line, 300, f))
    {
        line[strcspn(line, "\r\n")] = 0; a = b = 0; printf("%8.0f ", Now() - t0);
        if (sscanf(line, "q %199s %d %x", name, &a, &b) >= 2) Lookup(name, a, b);
        else if (sscanf(line, "g %199s %d", name, &a) >= 1) Info(name, a);
        else if (sscanf(line, "s %d", &a) == 1) { Sleep(a); printf("slept %d\n", a); }
        else if (sscanf(line, "p %199s %d", name, &a) == 2) { HANDLE h[16]; printf("%d at once\n", a); for (b = 0; b < a; b++) h[b] = CreateThread(0, 0, Thread, name, 0, 0); WaitForMultipleObjects(a, h, TRUE, INFINITE); }
        else if (line[0] == 'e' && line[1] == 'x') { unsigned long long o = 0; sscanf(line + 3, "%199s %d %llx", name, &a, &o); Ex(line[2], name, a, o); }
        else if (sscanf(line, "w %199s %d", name, &a) == 2) Wide(name, a);
        else if (line[0] == 'B') Buffers();
        else if (line[0] == 'f') printf("flush %d\n", ((BOOL(WINAPI *)(void))GetProcAddress(LoadLibraryA("dnsapi"), "DnsFlushResolverCache"))());
        else if (line[0] == '!') { printf("%s\n", line); fflush(stdout); system(line + 1); }
        else printf("%s\n", line);
    }
    return 0;
}
