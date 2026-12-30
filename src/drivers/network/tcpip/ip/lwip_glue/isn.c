/*
 * PROJECT:     LiberNT TCP/IP protocol driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Initial TCP sequence numbers nobody outside the connection can guess (RFC 6528)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "lwip_glue.h"
#include <lwiphooks.h>
#include <bcrypt.h>

static ULONG64 LibTCPIsnKey[2];

static
ULONG64
LibTCPReadWord(const UCHAR *Data, ULONG Length)
{
    ULONG64 Value = 0;

    ASSERT(Length <= sizeof(Value));
    while (Length--)
        Value = Value << 8 | Data[Length];
    return Value;
}

static
VOID
LibTCPSipRounds(ULONG64 V[4], ULONG Count)
{
    while (Count--)
    {
        V[0] += V[1];
        V[2] += V[3];
        V[1] = RotateLeft64(V[1], 13) ^ V[0];
        V[3] = RotateLeft64(V[3], 16) ^ V[2];
        V[0] = RotateLeft64(V[0], 32);
        V[2] += V[1];
        V[0] += V[3];
        V[1] = RotateLeft64(V[1], 17) ^ V[2];
        V[3] = RotateLeft64(V[3], 21) ^ V[0];
        V[2] = RotateLeft64(V[2], 32);
    }
}

/* SipHash-2-4, Aumasson and Bernstein, "SipHash: a fast short-input PRF" */
ULONG64
LibTCPSipHash(const ULONG64 Key[2], const UCHAR *Data, ULONG Length)
{
    ULONG64 V[4], Word;
    ULONG Offset;

    V[0] = Key[0] ^ 0x736f6d6570736575ULL;
    V[1] = Key[1] ^ 0x646f72616e646f6dULL;
    V[2] = Key[0] ^ 0x6c7967656e657261ULL;
    V[3] = Key[1] ^ 0x7465646279746573ULL;
    for (Offset = 0; Offset + 8 <= Length; Offset += 8)
    {
        Word = LibTCPReadWord(Data + Offset, 8);
        V[3] ^= Word;
        LibTCPSipRounds(V, 2);
        V[0] ^= Word;
    }
    Word = LibTCPReadWord(Data + Offset, Length - Offset) | (ULONG64)Length << 56;
    V[3] ^= Word;
    LibTCPSipRounds(V, 2);
    V[0] ^= Word;
    V[2] ^= 0xff;
    LibTCPSipRounds(V, 4);
    return V[0] ^ V[1] ^ V[2] ^ V[3];
}

void
LibTCPInitializeIsn(void)
{
    NTSTATUS Status;

    Status = BCryptGenRandom(NULL, (PUCHAR)LibTCPIsnKey, sizeof(LibTCPIsnKey), BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    ASSERT(NT_SUCCESS(Status));
    if (!NT_SUCCESS(Status))
    {
        LibTCPIsnKey[0] = KeQueryPerformanceCounter(NULL).QuadPart;
        LibTCPIsnKey[1] = KeQueryInterruptTime();
    }
}

u32_t
LibTCPInitialSequence(const ip_addr_t *LocalIp, u16_t LocalPort, const ip_addr_t *RemoteIp, u16_t RemotePort)
{
    struct
    {
        ip_addr_t Local;
        ip_addr_t Remote;
        u16_t LocalPort;
        u16_t RemotePort;
    } Tuple;
    ULONG64 Counter;

    ASSERT(LocalIp != NULL);
    ASSERT(RemoteIp != NULL);
    ASSERT(LibTCPIsnKey[0] | LibTCPIsnKey[1]);
    RtlZeroMemory(&Tuple, sizeof(Tuple));
    ip_addr_copy(Tuple.Local, *LocalIp);
    ip_addr_copy(Tuple.Remote, *RemoteIp);
    Tuple.LocalPort = LocalPort;
    Tuple.RemotePort = RemotePort;
    return (u32_t)LibTCPSipHash(LibTCPIsnKey, (const UCHAR *)&Tuple, sizeof(Tuple)) +
           (u32_t)KeQueryInterruptTimePrecise(&Counter);
}
