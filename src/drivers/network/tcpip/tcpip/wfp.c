/*
 * PROJECT:     LiberNT TCP/IP protocol driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Describes endpoints and connections to the packet filter engine
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"

/* IPPROTO_ICMPV6 in ws2def.h */
#define TI_WFP_PROTOCOL_ICMP6 58

PWFP_SHIM_PROCESS TiWfpSystemProcess;

static BOOLEAN
TiWfpIsLoopback(
    _In_ const IP_ADDRESS *Address)
{
    static const UCHAR Loopback6[16] = { [15] = 1 };

    if (Address->Type == IP_ADDRESS_V6)
        return RtlEqualMemory(Address->Address.IPv6Address, Loopback6, sizeof(Loopback6));
    return (DN2H(Address->Address.IPv4Address) >> 24) == 127;
}

/* Ports are in host byte order, for ICMP they are the type and the code */
VOID
TiWfpDescribeFlow(
    _Out_ PWFP_SHIM_FLOW Flow,
    _In_opt_ PADDRESS_FILE AddrFile,
    _In_ UCHAR Protocol,
    _In_ BOOLEAN Outbound,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ const IP_ADDRESS *Remote,
    _In_ USHORT RemotePort)
{
    C_ASSERT(sizeof(Local->Address.IPv6Address) == sizeof(Flow->LocalAddress6));
    ASSERT(Local->Type == Remote->Type);
    ASSERT(Local->Type == IP_ADDRESS_V4 || Local->Type == IP_ADDRESS_V6);

    RtlZeroMemory(Flow, sizeof(*Flow));
    Flow->Protocol = Protocol;
    Flow->Outbound = Outbound;
    Flow->IPv6 = Local->Type == IP_ADDRESS_V6;
    if (Flow->IPv6)
    {
        RtlCopyMemory(Flow->LocalAddress6, Local->Address.IPv6Address, sizeof(Flow->LocalAddress6));
        RtlCopyMemory(Flow->RemoteAddress6, Remote->Address.IPv6Address, sizeof(Flow->RemoteAddress6));
        Flow->Loopback = RtlEqualMemory(Flow->LocalAddress6, Flow->RemoteAddress6, sizeof(Flow->LocalAddress6));
    }
    else
    {
        Flow->LocalAddress = DN2H(Local->Address.IPv4Address);
        Flow->RemoteAddress = DN2H(Remote->Address.IPv4Address);
        Flow->Loopback = Flow->LocalAddress == Flow->RemoteAddress;
    }
    Flow->Loopback = Flow->Loopback || TiWfpIsLoopback(Remote);
    Flow->LocalPort = LocalPort;
    Flow->RemotePort = RemotePort;
    Flow->InterfaceType = Flow->Loopback ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
    if (AddrFile != NULL)
    {
        Flow->EndpointId = AddrFile->WfpEndpointId;
        Flow->ProcessId = AddrFile->ProcessId;
        Flow->Process = AddrFile->WfpProcess;
    }
}

VOID
TiWfpDescribeEndpoint(
    _Out_ PWFP_SHIM_ENDPOINT Endpoint,
    _In_ ULONG64 EndpointId,
    _In_ UCHAR Protocol,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ HANDLE ProcessId,
    _In_opt_ PWFP_SHIM_PROCESS Process)
{
    RtlZeroMemory(Endpoint, sizeof(*Endpoint));
    Endpoint->EndpointId = EndpointId;
    Endpoint->Protocol = Protocol;
    Endpoint->IPv6 = Local->Type == IP_ADDRESS_V6;
    if (Endpoint->IPv6)
        RtlCopyMemory(Endpoint->LocalAddress6, Local->Address.IPv6Address, sizeof(Endpoint->LocalAddress6));
    else
        Endpoint->LocalAddress = DN2H(Local->Address.IPv4Address);
    Endpoint->WildcardAddress = AddrIsUnspecified((PIP_ADDRESS)Local);
    Endpoint->LocalPort = LocalPort;
    Endpoint->InterfaceType = TiWfpIsLoopback(Local) ? IF_TYPE_SOFTWARE_LOOPBACK : IF_TYPE_ETHERNET_CSMACD;
    Endpoint->ProcessId = ProcessId;
    Endpoint->Process = Process;
}

/* The stack itself answers these, no process owns them */
BOOLEAN
TiWfpAuthorizeIcmp(
    _In_opt_ PIP_INTERFACE Interface,
    _In_ const IP_ADDRESS *Local,
    _In_ const IP_ADDRESS *Remote,
    _In_ UCHAR Type,
    _In_ UCHAR Code)
{
    WFP_SHIM_FLOW Flow;

    TiWfpDescribeFlow(&Flow, NULL, Local->Type == IP_ADDRESS_V6 ? TI_WFP_PROTOCOL_ICMP6 : IPPROTO_ICMP, FALSE,
                      Local, Type, Remote, Code);
    Flow.InterfaceIndex = Interface != NULL ? Interface->Index : 0;
    Flow.ProcessId = PsGetProcessId(PsInitialSystemProcess);
    Flow.Process = TiWfpSystemProcess;
    return WfpShimAuthorizeConnection(&Flow);
}

BOOLEAN
TiWfpAnswerClosedPort(
    _In_opt_ PIP_INTERFACE Interface,
    _In_ UCHAR Protocol,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ const IP_ADDRESS *Remote,
    _In_ USHORT RemotePort)
{
    WFP_SHIM_FLOW Flow;

    TiWfpDescribeFlow(&Flow, NULL, Protocol, FALSE, Local, LocalPort, Remote, RemotePort);
    Flow.InterfaceIndex = Interface != NULL ? Interface->Index : 0;
    return WfpShimAnswerClosedPort(&Flow);
}
