/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The ring that holds the packets of the VPN tunnel adapter
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define ASSERT assert
#define _In_
#define _Inout_
#define _In_reads_bytes_(x)
#define _Out_writes_bytes_(x)
#define VOID void
#define TRUE 1
#define FALSE 0
#define min(a, b) ((a) < (b) ? (a) : (b))
#define RtlCopyMemory memcpy
#define DISPATCH_LEVEL 2
#define KeGetCurrentIrql() DISPATCH_LEVEL
typedef uint32_t ULONG;
typedef unsigned char UCHAR, BOOLEAN, *PUCHAR;
typedef void *PVOID;

#define RASVPN_QUEUE_SIZE 64
#define RASVPN_MAX_PACKET 40
typedef struct { ULONG Length; } RASVPN_PACKET;
#define RASVPN_PACKET_SPACE(l) (sizeof(RASVPN_PACKET) + (((l) + 3) & ~3u))
typedef struct { ULONG Head, Used; PUCHAR Queue; } RASVPN_ADAPTER, *PRASVPN_ADAPTER;
typedef struct MDL { struct MDL *Next; ULONG Count; PUCHAR Data; } MDL, *PMDL;
typedef struct { PMDL Mdl; ULONG Offset, Length; } NET_BUFFER, *PNET_BUFFER;
#define NET_BUFFER_DATA_LENGTH(b) ((b)->Length)
#define NET_BUFFER_CURRENT_MDL(b) ((b)->Mdl)
#define NET_BUFFER_CURRENT_MDL_OFFSET(b) ((b)->Offset)
#define MmGetMdlByteCount(m) ((m)->Count)
#define MmGetSystemAddressForMdlSafe(m, p) ((m)->Data)

#include "rasvpn_queue_code.h"

static int Failures, Checks;
#define CHECK(c) do { Checks++; if (!(c)) { Failures++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

int main(void)
{
    UCHAR Ring[RASVPN_QUEUE_SIZE] = {0}, Data[64], Out[RASVPN_QUEUE_SIZE];
    RASVPN_ADAPTER Adapter = {0, 0, Ring};
    MDL Third = {NULL, 40, Data + 9}, Empty = {&Third, 0, NULL}, First = {&Empty, 9, Data};
    NET_BUFFER Buffer = {&First, 2, 11};
    RASVPN_PACKET Header;
    ULONG Taken, Offset, Round, i;

    for (i = 0; i < sizeof(Data); i++)
        Data[i] = (UCHAR)(i + 1);

    /* Lengths that no packet has */
    Buffer.Length = 0;
    CHECK(!RasVpnQueuePacket(&Adapter, &Buffer));
    Buffer.Length = RASVPN_MAX_PACKET + 1;
    CHECK(!RasVpnQueuePacket(&Adapter, &Buffer));

    /* A chain shorter than the length it announces, or without a mapping, leaves nothing behind */
    Third.Count = 1;
    Buffer.Length = 11;
    CHECK(!RasVpnQueuePacket(&Adapter, &Buffer));
    Third.Count = 40;
    Third.Data = NULL;
    CHECK(!RasVpnQueuePacket(&Adapter, &Buffer));
    Third.Data = Data + 9;
    CHECK(Adapter.Used == 0);

    /* Every head position, so headers and data wrap in every way */
    for (Round = 0; Round < 64; Round++)
    {
        Buffer.Length = 1 + Round % 11;
        CHECK(RasVpnQueuePacket(&Adapter, &Buffer));
        Buffer.Length = 11;
        CHECK(RasVpnQueuePacket(&Adapter, &Buffer));
        Taken = RasVpnTakePackets(&Adapter, Out, sizeof(Out));
        CHECK(Taken == RASVPN_PACKET_SPACE(1 + Round % 11) + 16);
        CHECK(Adapter.Used == 0);
        CHECK(RasVpnNextPacket(Out, Taken, 0) == 1 + Round % 11);
        CHECK(!memcmp(Out + 4, Data + 2, 1 + Round % 11));
        Offset = RASVPN_PACKET_SPACE(1 + Round % 11);
        CHECK(RasVpnNextPacket(Out, Taken, Offset) == 11);
        CHECK(!memcmp(Out + Offset + 4, Data + 2, 11));
    }

    /* Full: the packet that does not fit is refused, the others stay in order; a small reader gets whole packets */
    Buffer.Length = 12;
    for (i = 0; i < 4; i++)
        CHECK(RasVpnQueuePacket(&Adapter, &Buffer));
    CHECK(Adapter.Used == RASVPN_QUEUE_SIZE);
    Buffer.Length = 1;
    CHECK(!RasVpnQueuePacket(&Adapter, &Buffer));
    CHECK(RasVpnTakePackets(&Adapter, Out, 15) == 0);
    CHECK(RasVpnTakePackets(&Adapter, Out, 47) == 32);
    CHECK(Adapter.Used == 32);
    CHECK(RasVpnTakePackets(&Adapter, Out, 64) == 32);
    CHECK(RasVpnTakePackets(&Adapter, Out, 64) == 0);

    /* What a caller writes is checked before use */
    Header.Length = 5;
    memcpy(Out, &Header, 4);
    CHECK(RasVpnNextPacket(Out, 9, 0) == 5);
    CHECK(RasVpnNextPacket(Out, 8, 0) == 0);
    CHECK(RasVpnNextPacket(Out, 3, 0) == 0);
    CHECK(RasVpnNextPacket(Out, 9, 9) == 0);
    Header.Length = 0;
    memcpy(Out, &Header, 4);
    CHECK(RasVpnNextPacket(Out, 9, 0) == 0);
    Header.Length = 0xFFFFFFFF;
    memcpy(Out, &Header, 4);
    CHECK(RasVpnNextPacket(Out, 9, 0) == 0);

    printf("rasvpn queue: %d checks, %d failures\n", Checks, Failures);
    return Failures != 0;
}
