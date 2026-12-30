/*
 * PROJECT:     LiberNT TCP/IP protocol driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Shows the packets of raw sockets to the packet filter engine
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"
#include "icmp.h"

/* Finds what the packet belongs to: an ICMP answer to its question, an ICMP error to the packet it is about */
static VOID
RawIpFindFlow(
    _Inout_ PWFP_SHIM_DATAGRAM Datagram)
{
    const ICMP_HEADER *Header = Datagram->Data;
    const IPv4_HEADER *Original;
    ULONG Size;

    if (Datagram->Protocol != IPPROTO_ICMP || Datagram->DataLength < sizeof(*Header))
        return;

    Datagram->LocalPort = Header->Type;
    Datagram->RemotePort = Header->Code;
    if (Datagram->Outbound)
        return;

    switch (Header->Type)
    {
        case ICMP_TYPE_ECHO_REPLY:
            Datagram->LocalPort = ICMP_TYPE_ECHO_REQUEST;
            break;

        case ICMP_TYPE_TIMESTAMP_REPLY:
        case ICMP_TYPE_INFO_REPLY:
        case ICMP_TYPE_ADDR_MASK_REPLY:
            Datagram->LocalPort = Header->Type - 1;
            break;

        case ICMP_TYPE_DEST_UNREACH:
        case ICMP_TYPE_SOURCE_QUENCH:
        case ICMP_TYPE_TIME_EXCEEDED:
        case ICMP_TYPE_PARAMETER:
            Original = (const IPv4_HEADER *)(Header + 1);
            if (Datagram->DataLength < sizeof(*Header) + sizeof(*Original))
                break;
            Size = (Original->VerIHL & 0x0F) * 4;
            if ((Original->VerIHL >> 4) != 4 || Size < sizeof(*Original) || Original->Protocol != IPPROTO_ICMP ||
                Datagram->DataLength < sizeof(*Header) + Size + 2 ||
                DN2H(Original->SrcAddr) != Datagram->LocalAddress)
                break;
            Datagram->RemoteAddress = DN2H(Original->DstAddr);
            Datagram->LocalPort = ((const UCHAR *)Original)[Size];
            Datagram->RemotePort = ((const UCHAR *)Original)[Size + 1];
            break;

        default:
            break;
    }
}

BOOLEAN
RawIpClassify(
    _In_ PADDRESS_FILE AddrFile,
    _In_ PIP_INTERFACE Interface,
    _In_ BOOLEAN Outbound,
    _In_ IPv4_RAW_ADDRESS Source,
    _In_ const IPv4_HEADER *Header,
    _In_ ULONG Size)
{
    ULONG HeaderSize = (Header->VerIHL & 0x0F) * 4;
    WFP_SHIM_DATAGRAM Datagram;

    /* The stack answers through an address file of its own, what it answers was authorized already */
    if (AddrFile->WfpEndpointId == 0 || !WfpShimDatagramActive())
        return TRUE;

    ASSERT(Size >= sizeof(*Header));
    ASSERT(HeaderSize >= sizeof(*Header));
    ASSERT(HeaderSize <= Size);

    RtlZeroMemory(&Datagram, sizeof(Datagram));
    Datagram.EndpointId = AddrFile->WfpEndpointId;
    Datagram.Outbound = Outbound;
    Datagram.Protocol = Header->Protocol;
    Datagram.LocalAddress = DN2H(Outbound ? Source : Header->DstAddr);
    Datagram.RemoteAddress = DN2H(Outbound ? Header->DstAddr : Header->SrcAddr);
    Datagram.Loopback = Interface == Loopback || Datagram.LocalAddress == Datagram.RemoteAddress;
    Datagram.InterfaceIndex = Interface->Index;
    Datagram.InterfaceType = Datagram.Loopback ? IF_TYPE_SOFTWARE_LOOPBACK : Interface->IfType;
    Datagram.ProcessId = AddrFile->ProcessId;
    Datagram.Process = AddrFile->WfpProcess;
    Datagram.IpHeader = Header;
    Datagram.IpHeaderSize = HeaderSize;
    Datagram.TransportHeader = (const UCHAR *)Header + HeaderSize;
    Datagram.Data = (const UCHAR *)Header + HeaderSize;
    Datagram.DataLength = Size - HeaderSize;
    RawIpFindFlow(&Datagram);
    return WfpShimClassifyDatagram(&Datagram);
}
