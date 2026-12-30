/*
 * PROJECT:     LiberNT VPN tunnel adapter
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Private declarations
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#include <ntifs.h>
#include <ndis.h>
#include <libernt/rasvpn.h>

#define RASVPN_TAG              'npVR'
#define RASVPN_QUEUE_SIZE       (1024 * 1024)
#define RASVPN_DEFAULT_SPEED    1000000000ULL
#define RASVPN_MTU              1400

typedef struct _RASVPN_ADAPTER
{
    LIST_ENTRY ListEntry;
    NDIS_HANDLE MiniportHandle;
    NDIS_HANDLE NblPool;
    ULONG64 NetLuid;
    EX_RUNDOWN_REF Rundown;     /* handles and reads that use the adapter */
    EX_RUNDOWN_REF Traffic;     /* received packets on their way up, only between restart and pause */
    KSPIN_LOCK Lock;

    /* Under Lock */
    PFILE_OBJECT Owner;
    LIST_ENTRY PendingReads;
    BOOLEAN Running;
    BOOLEAN Connected;
    BOOLEAN Halting;
    ULONG Head;
    ULONG Used;
    ULONG64 LinkSpeed;
    ULONG PacketFilter;
    ULONG Lookahead;
    NDIS_STATISTICS_INFO Statistics;

    PUCHAR Queue;
} RASVPN_ADAPTER, *PRASVPN_ADAPTER;

/* The packets the system sends wait in a ring until the service reads them */
BOOLEAN
RasVpnQueuePacket(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _In_ PNET_BUFFER NetBuffer);

ULONG
RasVpnTakePackets(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _Out_writes_bytes_(Length) PUCHAR Buffer,
    _In_ ULONG Length);

/* Returns the length of the packet at Offset, or zero when the rest of the buffer holds none that is whole */
ULONG
RasVpnNextPacket(
    _In_reads_bytes_(Length) const UCHAR *Buffer,
    _In_ ULONG Length,
    _In_ ULONG Offset);
