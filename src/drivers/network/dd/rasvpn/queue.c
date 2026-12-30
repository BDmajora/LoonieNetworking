/*
 * PROJECT:     LiberNT VPN tunnel adapter
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Packets on their way between the network stack and the service
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasvpn.h"

static
VOID
RasVpnRingWrite(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _In_ ULONG Offset,
    _In_reads_bytes_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    ULONG Position = (Adapter->Head + Offset) % RASVPN_QUEUE_SIZE;
    ULONG First = min(Length, RASVPN_QUEUE_SIZE - Position);

    ASSERT(Offset + Length <= RASVPN_QUEUE_SIZE);
    RtlCopyMemory(Adapter->Queue + Position, Data, First);
    RtlCopyMemory(Adapter->Queue, (const UCHAR *)Data + First, Length - First);
}

static
VOID
RasVpnRingRead(
    _In_ PRASVPN_ADAPTER Adapter,
    _Out_writes_bytes_(Length) PVOID Data,
    _In_ ULONG Length)
{
    ULONG First = min(Length, RASVPN_QUEUE_SIZE - Adapter->Head);

    ASSERT(Length <= Adapter->Used);
    RtlCopyMemory(Data, Adapter->Queue + Adapter->Head, First);
    RtlCopyMemory((PUCHAR)Data + First, Adapter->Queue, Length - First);
}

BOOLEAN
RasVpnQueuePacket(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _In_ PNET_BUFFER NetBuffer)
{
    RASVPN_PACKET Header;
    ULONG Length = NET_BUFFER_DATA_LENGTH(NetBuffer);
    ULONG Space, Offset, Part, Done = 0;
    PMDL Mdl;
    PUCHAR Source;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);
    ASSERT(Adapter->Used <= RASVPN_QUEUE_SIZE);
    ASSERT(Adapter->Head < RASVPN_QUEUE_SIZE);
    if (Length == 0 || Length > RASVPN_MAX_PACKET)
        return FALSE;

    Space = RASVPN_PACKET_SPACE(Length);
    if (Space > RASVPN_QUEUE_SIZE - Adapter->Used)
        return FALSE;

    Offset = NET_BUFFER_CURRENT_MDL_OFFSET(NetBuffer);
    for (Mdl = NET_BUFFER_CURRENT_MDL(NetBuffer); Mdl && Done < Length; Mdl = Mdl->Next)
    {
        if (Offset >= MmGetMdlByteCount(Mdl))
        {
            Offset -= MmGetMdlByteCount(Mdl);
            continue;
        }

        Source = MmGetSystemAddressForMdlSafe(Mdl, NormalPagePriority | MdlMappingNoExecute);
        if (!Source)
            return FALSE;

        Part = min(MmGetMdlByteCount(Mdl) - Offset, Length - Done);
        RasVpnRingWrite(Adapter, Adapter->Used + sizeof(Header) + Done, Source + Offset, Part);
        Done += Part;
        Offset = 0;
    }

    if (Done != Length)
        return FALSE;

    /* Nothing counts as queued before the whole packet is there */
    Header.Length = Length;
    RasVpnRingWrite(Adapter, Adapter->Used, &Header, sizeof(Header));
    Adapter->Used += Space;
    ASSERT(Adapter->Used <= RASVPN_QUEUE_SIZE);
    return TRUE;
}

ULONG
RasVpnTakePackets(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _Out_writes_bytes_(Length) PUCHAR Buffer,
    _In_ ULONG Length)
{
    RASVPN_PACKET Header;
    ULONG Done = 0, Space;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);
    while (Adapter->Used)
    {
        ASSERT(Adapter->Used >= sizeof(Header));
        RasVpnRingRead(Adapter, &Header, sizeof(Header));
        ASSERT(Header.Length != 0);
        ASSERT(Header.Length <= RASVPN_MAX_PACKET);
        Space = RASVPN_PACKET_SPACE(Header.Length);
        ASSERT(Space <= Adapter->Used);
        if (Space > Length - Done)
            break;

        RasVpnRingRead(Adapter, Buffer + Done, Space);
        Adapter->Head = (Adapter->Head + Space) % RASVPN_QUEUE_SIZE;
        Adapter->Used -= Space;
        Done += Space;
    }

    return Done;
}

ULONG
RasVpnNextPacket(
    _In_reads_bytes_(Length) const UCHAR *Buffer,
    _In_ ULONG Length,
    _In_ ULONG Offset)
{
    RASVPN_PACKET Header;

    ASSERT(Offset <= Length);
    if (Length - Offset < sizeof(Header))
        return 0;

    RtlCopyMemory(&Header, Buffer + Offset, sizeof(Header));
    if (Header.Length == 0 || Header.Length > RASVPN_MAX_PACKET || Header.Length > Length - Offset - sizeof(Header))
        return 0;

    return Header.Length;
}
