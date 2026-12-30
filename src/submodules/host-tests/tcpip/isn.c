/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Initial sequence numbers depend on a secret and the connection, and grow with time
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdint.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"
#include "lwip/tcp.h"
#include "lwip/priv/tcp_priv.h"

#define ASSERT HOST_CHECK
#define NT_SUCCESS(Status) ((Status) >= 0)
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 2
#define RtlZeroMemory(Pointer, Size) memset(Pointer, 0, Size)
#define RotateLeft64(Value, Count) ((Value) << (Count) | (Value) >> (64 - (Count)))
#define VOID void

typedef uint64_t ULONG64;
typedef uint32_t ULONG;
typedef int32_t NTSTATUS;
typedef unsigned char UCHAR, *PUCHAR;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;

unsigned int HostChecks, HostCheckFailures;

static ULONG64 Now = 1000;
static UCHAR Seed = 1;

static ULONG64 KeQueryInterruptTime(void) { return Now; }
static ULONG64 KeQueryInterruptTimePrecise(ULONG64 *Counter) { *Counter = 3; return Now; }
static LARGE_INTEGER KeQueryPerformanceCounter(void *Frequency) { LARGE_INTEGER Value = {3}; (void)Frequency; return Value; }
static NTSTATUS BCryptGenRandom(void *Algorithm, PUCHAR Buffer, ULONG Length, ULONG Flags)
{
    (void)Algorithm; (void)Flags;
    memset(Buffer, Seed, Length);
    return 0;
}

#include "test-hooks.h"
#include "isn-code.h"
#ifndef LWIP_HOOK_TCP_ISN
#define LWIP_HOOK_TCP_ISN LibTCPInitialSequence
#endif
#include "isn-code.h.lwip"

static u32_t Next(u16_t Local, u16_t Remote, u32_t Address)
{
    struct tcp_pcb Pcb;

    memset(&Pcb, 0, sizeof(Pcb));
    Pcb.local_port = Local;
    Pcb.remote_port = Remote;
    ip_addr_set_ip4_u32(&Pcb.local_ip, 0x0200090a);
    ip_addr_set_ip4_u32(&Pcb.remote_ip, Address);
    return tcp_next_iss(&Pcb);
}

int main(void)
{
    static const ULONG64 Key[2] = {0x0706050403020100ULL, 0x0f0e0d0c0b0a0908ULL};
    UCHAR Message[15];
    u32_t First, Again;
    unsigned int i;

    /* Appendix A of the SipHash paper */
    for (i = 0; i < sizeof(Message); i++)
        Message[i] = (UCHAR)i;
    HOST_CHECK(LibTCPSipHash(Key, Message, sizeof(Message)) == 0xa129ca6149be45e5ULL);

    LibTCPInitializeIsn();
    First = Next(50000, 443, 1);
    HOST_CHECK_MSG(First == Next(50000, 443, 1), "the same connection at the same time differs");
    HOST_CHECK(First != Next(50001, 443, 1));
    HOST_CHECK(First != Next(50000, 444, 1));
    HOST_CHECK(First != Next(50000, 443, 2));
    HOST_CHECK(Next(50001, 443, 1) - First != Next(50002, 443, 1) - Next(50001, 443, 1));

    Now += 12345;
    HOST_CHECK_MSG(Next(50000, 443, 1) - First == 12345, "a later connection did not move on by the elapsed time");
    Now -= 12345;
    Seed = 2;
    LibTCPInitializeIsn();
    Again = Next(50000, 443, 1);
    HOST_CHECK_MSG(Again != First, "another secret gives the same number");
    return HOST_CHECK_DONE();
}
