/*
 * PROJECT:     LiberNT TCP/IP protocol driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Hands received packets to lwIP, joining the segments of a stream that arrived together
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <debug.h>
#include <lwip/tcpip.h>
#include <lwip/netif.h>
#include <lwip/ip.h>
#include <lwip/inet_chksum.h>
#include <lwip/prot/ip4.h>
#include <lwip/prot/ip6.h>
#include <lwip/prot/tcp.h>

#include "lwip_glue.h"

#define LIBIP_RECEIVE_LIMIT 8192
#define LIBIP_MERGE_FLOWS 8

static KSPIN_LOCK LibIPReceiveLock;
static struct pbuf *LibIPReceiveHead;
static struct pbuf *LibIPReceiveTail;
static ULONG LibIPReceiveCount;
static BOOLEAN LibIPReceiveScheduled;

typedef struct _LIBIP_SEGMENT
{
    struct pbuf *Packet;
    struct netif *Netif;
    struct tcp_hdr *Tcp;
    ULONG NextSequence;
    USHORT HeaderSize;
    USHORT IpHeaderSize;
} LIBIP_SEGMENT, *PLIBIP_SEGMENT;

u16_t
LibIPChecksum(const void *data, int len)
{
    const UCHAR *Bytes = data;
    ULONG64 Sum0 = 0, Sum1 = 0;

    ASSERT(len >= 0);
    for (; len >= 32; len -= 32, Bytes += 32)
    {
        const ULONG UNALIGNED *Words = (const ULONG UNALIGNED *)Bytes;

        Sum0 += Words[0];
        Sum1 += Words[1];
        Sum0 += Words[2];
        Sum1 += Words[3];
        Sum0 += Words[4];
        Sum1 += Words[5];
        Sum0 += Words[6];
        Sum1 += Words[7];
    }
    for (; len >= 4; len -= 4, Bytes += 4)
        Sum0 += *(const ULONG UNALIGNED *)Bytes;
    if (len >= 2)
    {
        Sum1 += *(const USHORT UNALIGNED *)Bytes;
        Bytes += 2;
        len -= 2;
    }
    if (len)
        Sum1 += *Bytes;

    Sum0 = (Sum0 >> 32) + (Sum0 & MAXULONG) + (Sum1 >> 32) + (Sum1 & MAXULONG);
    Sum0 = (Sum0 >> 32) + (Sum0 & MAXULONG);
    Sum0 = (Sum0 >> 16) + (Sum0 & MAXUSHORT);
    Sum0 = (Sum0 >> 16) + (Sum0 & MAXUSHORT);
    Sum0 = (Sum0 >> 16) + (Sum0 & MAXUSHORT);
    ASSERT(Sum0 <= MAXUSHORT);
    return (u16_t)Sum0;
}

/* Accepts a segment that only carries stream data, with every checksum right */
static
BOOLEAN
LibIPParseSegment(struct pbuf *p, struct netif *Netif, PLIBIP_SEGMENT Segment)
{
    PUCHAR Header = p->payload;
    ip_addr_t Source, Destination;
    ULONG Total, TcpSize;

    ASSERT(p->next == NULL);
    ASSERT(p->tot_len == p->len);
    if (p->len >= IP_HLEN + TCP_HLEN && Header[0] == 0x45)
    {
        struct ip_hdr *Ip = p->payload;

        Total = lwip_ntohs(IPH_LEN(Ip));
        if (IPH_PROTO(Ip) != IP_PROTO_TCP || (IPH_OFFSET(Ip) & PP_HTONS(IP_OFFMASK | IP_MF)) ||
            inet_chksum(Ip, IP_HLEN) != 0)
        {
            return FALSE;
        }
        Segment->IpHeaderSize = IP_HLEN;
        ip_addr_copy_from_ip4(Source, Ip->src);
        ip_addr_copy_from_ip4(Destination, Ip->dest);
    }
    else if (p->len >= IP6_HLEN + TCP_HLEN && (Header[0] >> 4) == 6)
    {
        struct ip6_hdr *Ip = p->payload;

        Total = IP6_HLEN + (ULONG)IP6H_PLEN(Ip);
        if (IP6H_NEXTH(Ip) != IP6_NEXTH_TCP)
            return FALSE;
        Segment->IpHeaderSize = IP6_HLEN;
        ip_addr_copy_from_ip6_packed(Source, Ip->src);
        ip_addr_copy_from_ip6_packed(Destination, Ip->dest);
    }
    else
    {
        return FALSE;
    }

    if (Total > p->len || Total < (ULONG)Segment->IpHeaderSize + TCP_HLEN)
        return FALSE;
    Segment->Tcp = (struct tcp_hdr *)(Header + Segment->IpHeaderSize);
    TcpSize = TCPH_HDRLEN_BYTES(Segment->Tcp);
    if (TcpSize < TCP_HLEN || Segment->IpHeaderSize + TcpSize >= Total ||
        (TCPH_FLAGS(Segment->Tcp) & ~TCP_PSH) != TCP_ACK)
    {
        return FALSE;
    }

    if (Total < p->len)
        pbuf_realloc(p, (u16_t)Total);
    pbuf_remove_header(p, Segment->IpHeaderSize);
    if (ip_chksum_pseudo(p, IP_PROTO_TCP, p->tot_len, &Source, &Destination) != 0)
    {
        pbuf_add_header(p, Segment->IpHeaderSize);
        return FALSE;
    }
    pbuf_add_header(p, Segment->IpHeaderSize);
    ASSERT(p->payload == Header);

    p->flags |= PBUF_FLAG_CHECKSUM_OK;
    Segment->Packet = p;
    Segment->Netif = Netif;
    Segment->HeaderSize = (USHORT)(Segment->IpHeaderSize + TcpSize);
    Segment->NextSequence = lwip_ntohl(Segment->Tcp->seqno) + Total - Segment->HeaderSize;
    return TRUE;
}

static
BOOLEAN
LibIPSameFlow(const LIBIP_SEGMENT *First, const LIBIP_SEGMENT *Second)
{
    const UCHAR *A = First->Packet->payload, *B = Second->Packet->payload;
    ULONG Offset = First->IpHeaderSize == IP_HLEN ? 12 : 8;

    return First->Netif == Second->Netif &&
           First->IpHeaderSize == Second->IpHeaderSize &&
           RtlEqualMemory(A + Offset, B + Offset, First->IpHeaderSize - Offset) &&
           First->Tcp->src == Second->Tcp->src &&
           First->Tcp->dest == Second->Tcp->dest;
}

static
BOOLEAN
LibIPMergeSegment(PLIBIP_SEGMENT First, const LIBIP_SEGMENT *Second)
{
    PUCHAR A = First->Packet->payload, B = Second->Packet->payload;
    struct pbuf *Data = Second->Packet;
    ULONG Length = Data->tot_len - Second->HeaderSize;
    USHORT IpHeaderSize = First->IpHeaderSize;

    ASSERT(LibIPSameFlow(First, Second));
    ASSERT(Length != 0);
    if (First->HeaderSize != Second->HeaderSize ||
        lwip_ntohl(Second->Tcp->seqno) != First->NextSequence ||
        First->Tcp->ackno != Second->Tcp->ackno ||
        First->Tcp->wnd != Second->Tcp->wnd ||
        First->Packet->tot_len + Length > MAXUSHORT ||
        !RtlEqualMemory(First->Tcp + 1, Second->Tcp + 1, First->HeaderSize - IpHeaderSize - TCP_HLEN))
    {
        return FALSE;
    }

    /* The type of service and the hop limit of a joined segment speak for all of it */
    if (IpHeaderSize == IP_HLEN ? A[1] != B[1] || A[8] != B[8] : !RtlEqualMemory(A, B, 4) || A[7] != B[7])
        return FALSE;

    if (TCPH_FLAGS(Second->Tcp) & TCP_PSH)
        TCPH_SET_FLAG(First->Tcp, TCP_PSH);
    First->NextSequence = Second->NextSequence;
    pbuf_remove_header(Data, Second->HeaderSize);
    pbuf_cat(First->Packet, Data);
    if (IpHeaderSize == IP_HLEN)
        IPH_LEN_SET((struct ip_hdr *)A, lwip_htons(First->Packet->tot_len));
    else
        IP6H_PLEN_SET((struct ip6_hdr *)A, First->Packet->tot_len - IP6_HLEN);
    return TRUE;
}

static
void
LibIPDeliver(struct pbuf *p, struct netif *Netif)
{
    if (ip_input(p, Netif) != ERR_OK)
        pbuf_free(p);
}

static
void
LibIPReceiveCallback(void *arg)
{
    LIBIP_SEGMENT Flows[LIBIP_MERGE_FLOWS], Segment;
    ULONG FlowCount = 0, Index;
    struct pbuf *p, *Next;
    struct netif *Netif;
    KIRQL OldIrql;

    LWIP_UNUSED_ARG(arg);
    ASSERT(LibTCPCoreHeld());

    KeAcquireSpinLock(&LibIPReceiveLock, &OldIrql);
    ASSERT(LibIPReceiveScheduled);
    p = LibIPReceiveHead;
    LibIPReceiveHead = NULL;
    LibIPReceiveTail = NULL;
    LibIPReceiveCount = 0;
    LibIPReceiveScheduled = FALSE;
    KeReleaseSpinLock(&LibIPReceiveLock, OldIrql);

    for (; p != NULL; p = Next)
    {
        Next = p->next;
        p->next = NULL;
        Netif = netif_get_by_index(p->if_idx);
        if (!Netif)
        {
            pbuf_free(p);
            continue;
        }

        if (!LibIPParseSegment(p, Netif, &Segment))
        {
            /* It may belong to a stream held here, so everything before it goes first */
            for (Index = 0; Index < FlowCount; Index++)
                LibIPDeliver(Flows[Index].Packet, Flows[Index].Netif);
            FlowCount = 0;
            LibIPDeliver(p, Netif);
            continue;
        }

        for (Index = 0; Index < FlowCount; Index++)
        {
            if (LibIPSameFlow(&Flows[Index], &Segment))
                break;
        }
        if (Index < FlowCount)
        {
            if (LibIPMergeSegment(&Flows[Index], &Segment))
                continue;
        }
        else if (FlowCount < LIBIP_MERGE_FLOWS)
        {
            Flows[FlowCount++] = Segment;
            continue;
        }
        else
        {
            Index = 0;
        }

        LibIPDeliver(Flows[Index].Packet, Flows[Index].Netif);
        Flows[Index] = Segment;
    }

    for (Index = 0; Index < FlowCount; Index++)
        LibIPDeliver(Flows[Index].Packet, Flows[Index].Netif);
}

void
LibIPInitializeReceive(void)
{
    KeInitializeSpinLock(&LibIPReceiveLock);
}

/* One message takes over everything that arrived before the lwIP thread gets to it */
void
LibIPInsertPacket(void *ifarg,
                  const void *const data,
                  const u32_t size)
{
    struct netif *Netif = ifarg;
    struct pbuf *p;
    BOOLEAN Schedule;
    KIRQL OldIrql;

    ASSERT(ifarg);
    ASSERT(data);
    ASSERT(size > 0);
    ASSERT(size <= MAXUSHORT);

    p = pbuf_alloc(PBUF_LINK, (u16_t)size, PBUF_RAM);
    if (!p)
        return;
    ASSERT(p->next == NULL);
    ASSERT(p->len == size);
    RtlCopyMemory(p->payload, data, size);
    p->if_idx = netif_get_index(Netif);

    KeAcquireSpinLock(&LibIPReceiveLock, &OldIrql);
    if (LibIPReceiveCount >= LIBIP_RECEIVE_LIMIT)
    {
        KeReleaseSpinLock(&LibIPReceiveLock, OldIrql);
        pbuf_free(p);
        return;
    }
    if (LibIPReceiveTail)
        LibIPReceiveTail->next = p;
    else
        LibIPReceiveHead = p;
    LibIPReceiveTail = p;
    LibIPReceiveCount++;
    Schedule = !LibIPReceiveScheduled;
    LibIPReceiveScheduled = TRUE;
    KeReleaseSpinLock(&LibIPReceiveLock, OldIrql);

    if (Schedule && tcpip_callback(LibIPReceiveCallback, NULL) != ERR_OK)
    {
        /* The next packet tries again */
        KeAcquireSpinLock(&LibIPReceiveLock, &OldIrql);
        LibIPReceiveScheduled = FALSE;
        KeReleaseSpinLock(&LibIPReceiveLock, OldIrql);
    }
}
