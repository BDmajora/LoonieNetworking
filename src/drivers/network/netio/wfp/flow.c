/*
 * PROJECT:     LiberNT NetIO driver
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Windows Filtering Platform data flows and transport layer classification
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 */

#include "wfp.h"

#define WFP_COMPARTMENT_ID 1
#define WFP_FLOW_BUCKETS 256
#define WFP_LISTENER_QUEUE 32
#define WFP_SECONDS(n) ((ULONG64)(n) * 10000000)

/* NL_ADDRESS_TYPE in nldef.h */
#define WFP_ADDRESS_TYPE_UNICAST   1
#define WFP_ADDRESS_TYPE_MULTICAST 3
#define WFP_ADDRESS_TYPE_BROADCAST 4

#define WFP_DATAGRAM_IDLE_TIMEOUT WFP_SECONDS(120)
#define WFP_GROUP_ANSWER_TIMEOUT  WFP_SECONDS(60)
#define WFP_GROUP_OTHER_PORT_TIMEOUT WFP_SECONDS(10)

/* A layer and its IPv6 twin have the same fields */
#define WFP_FLOW_LAYER(Name, IPv6) ((UINT16)((IPv6) ? FWPS_LAYER_##Name##_V6 : FWPS_LAYER_##Name##_V4))
#define WFP_TWIN_LAYER(Name) C_ASSERT((ULONG)FWPS_FIELD_##Name##_V4_MAX == (ULONG)FWPS_FIELD_##Name##_V6_MAX)

WFP_TWIN_LAYER(ALE_RESOURCE_ASSIGNMENT);
WFP_TWIN_LAYER(ALE_AUTH_LISTEN);
WFP_TWIN_LAYER(ALE_AUTH_RECV_ACCEPT);
WFP_TWIN_LAYER(ALE_AUTH_CONNECT);
WFP_TWIN_LAYER(ALE_FLOW_ESTABLISHED);
WFP_TWIN_LAYER(STREAM);
WFP_TWIN_LAYER(DATAGRAM_DATA);
WFP_TWIN_LAYER(INBOUND_TRANSPORT);

struct _WFP_SHIM_PROCESS
{
    LONG References;
    FWP_BYTE_BLOB Path;
    FWP_BYTE_BLOB Token;
};

typedef struct _WFP_LISTENER
{
    PWFP_SHIM_PROCESS Process;
    HANDLE ProcessId;
    UCHAR Protocol;
    USHORT Port;
} WFP_LISTENER, *PWFP_LISTENER;

typedef struct _WFP_DATAGRAM_DATA
{
    const WFP_SHIM_DATAGRAM *Datagram;
    PWFP_PACKET Packet;
} WFP_DATAGRAM_DATA, *PWFP_DATAGRAM_DATA;

typedef struct _WFP_STREAM_DATA
{
    FWPS_STREAM_CALLOUT_IO_PACKET0 IoPacket;
    FWPS_STREAM_DATA0 Data;
    const VOID *Bytes;
    ULONG Length;
    PWFP_PACKET Packet;
} WFP_STREAM_DATA, *PWFP_STREAM_DATA;

/* The least recently used flow comes first */
static LIST_ENTRY WfpFlows = { &WfpFlows, &WfpFlows };
static PWFP_FLOW WfpFlowsByTuple[WFP_FLOW_BUCKETS];
static PWFP_FLOW WfpFlowsById[WFP_FLOW_BUCKETS];
static PWFP_FLOW WfpFlowsByEndpoint[WFP_FLOW_BUCKETS];
static UINT64 WfpNextFlowId;

static
ULONG
WfpEndpointBucket(
    _In_ ULONG64 EndpointId)
{
    return (ULONG)EndpointId % WFP_FLOW_BUCKETS;
}

static
ULONG
WfpTupleBucket(
    _In_ ULONG64 EndpointId,
    _In_ BOOLEAN IPv6,
    _In_ ULONG RemoteAddress,
    _In_reads_(16) const UCHAR *RemoteAddress6,
    _In_ USHORT RemotePort)
{
    ULONG Hash = (ULONG)EndpointId * 0x9E3779B1 + RemotePort;
    ULONG Index;

    if (IPv6)
    {
        for (Index = 0; Index < 16; Index++)
        {
            Hash = Hash * 31 + RemoteAddress6[Index];
        }
    }
    else
    {
        Hash = Hash * 31 + RemoteAddress;
    }
    Hash *= 0x9E3779B1;
    return (Hash >> 16) % WFP_FLOW_BUCKETS;
}

static
VOID
WfpLinkFlowLocked(
    _Inout_ PWFP_FLOW Flow)
{
    PWFP_FLOW *Bucket;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    Bucket = &WfpFlowsByTuple[WfpTupleBucket(Flow->EndpointId,
                                             Flow->IPv6,
                                             Flow->RemoteAddress,
                                             Flow->RemoteAddress6,
                                             Flow->RemotePort)];
    Flow->NextTuple = *Bucket;
    *Bucket = Flow;
    Bucket = &WfpFlowsById[WfpEndpointBucket(Flow->Id)];
    Flow->NextId = *Bucket;
    *Bucket = Flow;
    Bucket = &WfpFlowsByEndpoint[WfpEndpointBucket(Flow->EndpointId)];
    Flow->NextEndpoint = *Bucket;
    *Bucket = Flow;
    InsertTailList(&WfpFlows, &Flow->Link);
}

static
VOID
WfpUnlinkFlowLocked(
    _Inout_ PWFP_FLOW Flow)
{
    PWFP_FLOW *Link;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    Link = &WfpFlowsByTuple[WfpTupleBucket(Flow->EndpointId,
                                           Flow->IPv6,
                                           Flow->RemoteAddress,
                                           Flow->RemoteAddress6,
                                           Flow->RemotePort)];
    while (*Link != Flow)
    {
        ASSERT(*Link != NULL);
        Link = &(*Link)->NextTuple;
    }
    *Link = Flow->NextTuple;

    Link = &WfpFlowsById[WfpEndpointBucket(Flow->Id)];
    while (*Link != Flow)
    {
        ASSERT(*Link != NULL);
        Link = &(*Link)->NextId;
    }
    *Link = Flow->NextId;

    Link = &WfpFlowsByEndpoint[WfpEndpointBucket(Flow->EndpointId)];
    while (*Link != Flow)
    {
        ASSERT(*Link != NULL);
        Link = &(*Link)->NextEndpoint;
    }
    *Link = Flow->NextEndpoint;
    RemoveEntryList(&Flow->Link);
}

static
PWFP_FLOW
WfpFindFlowByIdLocked(
    _In_ UINT64 FlowId)
{
    PWFP_FLOW Flow;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    for (Flow = WfpFlowsById[WfpEndpointBucket(FlowId)]; Flow != NULL; Flow = Flow->NextId)
    {
        if (Flow->Id == FlowId)
        {
            return Flow;
        }
    }
    return NULL;
}

static
PWFP_FLOW_CONTEXT
WfpFindContextLocked(
    _In_ PWFP_FLOW Flow,
    _In_ UINT16 LayerId,
    _In_ PWFP_CALLOUT Callout)
{
    PWFP_FLOW_CONTEXT FlowContext;
    PLIST_ENTRY Entry;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    for (Entry = Flow->Contexts.Flink; Entry != &Flow->Contexts; Entry = Entry->Flink)
    {
        FlowContext = CONTAINING_RECORD(Entry, WFP_FLOW_CONTEXT, Link);
        if (FlowContext->LayerId == LayerId && FlowContext->Callout == Callout)
        {
            return FlowContext;
        }
    }
    return NULL;
}

PWFP_FLOW_CONTEXT
WfpFindFlowContextLocked(
    _In_ UINT64 FlowId,
    _In_ UINT16 LayerId,
    _In_ PWFP_CALLOUT Callout)
{
    PWFP_FLOW Flow;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    if (FlowId == 0)
    {
        return NULL;
    }

    Flow = WfpFindFlowByIdLocked(FlowId);
    return Flow != NULL ? WfpFindContextLocked(Flow, LayerId, Callout) : NULL;
}

VOID
WfpDeleteFlowContext(
    _In_ PWFP_FLOW_CONTEXT FlowContext)
{
    PWFP_CALLOUT Callout = FlowContext->Callout;

    if (Callout->FlowDeleteFn != NULL)
    {
        Callout->FlowDeleteFn(FlowContext->LayerId, Callout->Id, FlowContext->Context);
    }
    InterlockedDecrement(&Callout->FlowContexts);
    WfpDereferenceCallout(Callout);
    ExFreePoolWithTag(FlowContext, WFP_TAG);
}

NTSTATUS
NTAPI
FwpsFlowAssociateContext0(
    _In_ UINT64 flowId,
    _In_ UINT16 layerId,
    _In_ UINT32 calloutId,
    _In_ UINT64 flowContext)
{
    PWFP_FLOW_CONTEXT FlowContext;
    PWFP_CALLOUT Callout;
    PWFP_FLOW Flow;
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL OldIrql;

    if (flowContext == 0)
    {
        return STATUS_INVALID_PARAMETER;
    }

    FlowContext = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*FlowContext), WFP_TAG);
    if (FlowContext == NULL)
    {
        return STATUS_INSUFFICIENT_RESOURCES;
    }
    RtlZeroMemory(FlowContext, sizeof(*FlowContext));
    FlowContext->LayerId = layerId;
    FlowContext->Context = flowContext;

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Callout = WfpFindCalloutById(calloutId);
    if (Callout == NULL || !Callout->Registered || Callout->FlowDeleteFn == NULL)
    {
        Status = STATUS_INVALID_PARAMETER;
    }
    else if ((Flow = WfpFindFlowByIdLocked(flowId)) == NULL)
    {
        Status = STATUS_NOT_FOUND;
    }
    else if (WfpFindContextLocked(Flow, layerId, Callout) != NULL)
    {
        Status = STATUS_OBJECT_NAME_EXISTS;
    }
    else
    {
        FlowContext->Callout = Callout;
        Callout->References++;
        InterlockedIncrement(&Callout->FlowContexts);
        InsertTailList(&Flow->Contexts, &FlowContext->Link);
        FlowContext = NULL;
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);

    if (FlowContext != NULL)
    {
        ExFreePoolWithTag(FlowContext, WFP_TAG);
    }
    return Status;
}

NTSTATUS
NTAPI
FwpsFlowRemoveContext0(
    _In_ UINT64 flowId,
    _In_ UINT16 layerId,
    _In_ UINT32 calloutId)
{
    PWFP_FLOW_CONTEXT FlowContext = NULL;
    PWFP_CALLOUT Callout;
    PWFP_FLOW Flow;
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL OldIrql;

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Flow = WfpFindFlowByIdLocked(flowId);
    Callout = WfpFindCalloutById(calloutId);
    if (Flow == NULL)
    {
        Status = STATUS_UNSUCCESSFUL;
    }
    else if (Callout != NULL && (FlowContext = WfpFindContextLocked(Flow, layerId, Callout)) != NULL)
    {
        RemoveEntryList(&FlowContext->Link);
        if (FlowContext->Active != 0)
        {
            FlowContext->Removed = TRUE;
            FlowContext = NULL;
            Status = STATUS_PENDING;
        }
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);

    if (FlowContext != NULL)
    {
        WfpDeleteFlowContext(FlowContext);
    }
    return Status;
}

/* Takes a flow out of the tables, its contexts follow once no callout uses them */
static
VOID
WfpRetireFlowLocked(
    _Inout_ PWFP_FLOW Flow,
    _Inout_ PLIST_ENTRY FreeList,
    _Inout_ PWFP_FLOW_CONTEXT *Removed)
{
    PWFP_FLOW_CONTEXT FlowContext;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    while (!IsListEmpty(&Flow->Contexts))
    {
        FlowContext = CONTAINING_RECORD(RemoveHeadList(&Flow->Contexts), WFP_FLOW_CONTEXT, Link);
        if (FlowContext->Active != 0)
        {
            FlowContext->Removed = TRUE;
        }
        else
        {
            FlowContext->Next = *Removed;
            *Removed = FlowContext;
        }
    }
    WfpUnlinkFlowLocked(Flow);
    InsertTailList(FreeList, &Flow->Link);
}

static
VOID
WfpFreeRetiredFlows(
    _Inout_ PLIST_ENTRY FreeList,
    _In_opt_ PWFP_FLOW_CONTEXT Removed)
{
    PWFP_FLOW_CONTEXT FlowContext;

    while (Removed != NULL)
    {
        FlowContext = Removed;
        Removed = FlowContext->Next;
        WfpDeleteFlowContext(FlowContext);
    }

    while (!IsListEmpty(FreeList))
    {
        ExFreePoolWithTag(CONTAINING_RECORD(RemoveHeadList(FreeList), WFP_FLOW, Link), WFP_TAG);
    }
}

VOID
NTAPI
WfpShimEndpointClosed(
    _In_ ULONG64 EndpointId)
{
    PWFP_FLOW_CONTEXT Removed = NULL;
    PWFP_FLOW Flow, Next;
    LIST_ENTRY FreeList;
    KIRQL OldIrql;

    if (IsListEmpty(&WfpFlows))
    {
        return;
    }

    InitializeListHead(&FreeList);
    KeAcquireSpinLock(&WfpLock, &OldIrql);
    for (Flow = WfpFlowsByEndpoint[WfpEndpointBucket(EndpointId)]; Flow != NULL; Flow = Next)
    {
        Next = Flow->NextEndpoint;
        if (Flow->EndpointId == EndpointId)
        {
            WfpRetireFlowLocked(Flow, &FreeList, &Removed);
        }
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    WfpFreeRetiredFlows(&FreeList, Removed);
}

BOOLEAN
NTAPI
WfpShimDatagramActive(VOID)
{
    return WfpLayerFilters[FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_AUTH_CONNECT_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_AUTH_CONNECT_V6] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6] != 0 ||
           WfpLayerFilters[FWPS_LAYER_DATAGRAM_DATA_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_DATAGRAM_DATA_V6] != 0;
}

ULONG
NTAPI
WfpShimPolicyEpoch(VOID)
{
    return (ULONG)ReadAcquire(&WfpPolicyEpoch);
}

static
BOOLEAN
WfpIsFlowExpired(
    _In_ const WFP_FLOW *Flow,
    _In_ ULONG64 Now)
{
    return Flow->Protocol != IPPROTO_TCP && Now - Flow->LastUsed >= WFP_DATAGRAM_IDLE_TIMEOUT;
}

static
PWFP_FLOW
WfpFindFlowLocked(
    _In_ const WFP_SHIM_FLOW *Tuple)
{
    PWFP_FLOW Flow;

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    Flow = WfpFlowsByTuple[WfpTupleBucket(Tuple->EndpointId,
                                          Tuple->IPv6,
                                          Tuple->RemoteAddress,
                                          Tuple->RemoteAddress6,
                                          Tuple->RemotePort)];
    for (; Flow != NULL; Flow = Flow->NextTuple)
    {
        if (Flow->EndpointId == Tuple->EndpointId &&
            Flow->IPv6 == Tuple->IPv6 &&
            Flow->RemotePort == Tuple->RemotePort &&
            Flow->LocalPort == Tuple->LocalPort &&
            Flow->Protocol == Tuple->Protocol &&
            Flow->RemoteAddress == Tuple->RemoteAddress &&
            Flow->LocalAddress == Tuple->LocalAddress &&
            RtlEqualMemory(Flow->RemoteAddress6, Tuple->RemoteAddress6, sizeof(Flow->RemoteAddress6)) &&
            RtlEqualMemory(Flow->LocalAddress6, Tuple->LocalAddress6, sizeof(Flow->LocalAddress6)))
        {
            return Flow;
        }
    }
    return NULL;
}

/* Finds the flow of a datagram, which keeps it alive and gives it the direction the flow was created in.
 * Its authorization is stale once the policy has changed. */
static
UINT64
WfpTouchFlow(
    _Inout_ WFP_SHIM_FLOW *Tuple,
    _Out_ PBOOLEAN Stale)
{
    ULONG64 Now = KeQueryInterruptTime();
    UINT64 FlowId = 0;
    PWFP_FLOW Flow;
    KIRQL OldIrql;

    *Stale = FALSE;
    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Flow = WfpFindFlowLocked(Tuple);
    if (Flow != NULL && !WfpIsFlowExpired(Flow, Now))
    {
        FlowId = Flow->Id;
        *Stale = Flow->PolicyEpoch != (ULONG)WfpPolicyEpoch;
        Tuple->Outbound = Flow->Outbound;
        Flow->LastUsed = Now;
        RemoveEntryList(&Flow->Link);
        InsertTailList(&WfpFlows, &Flow->Link);
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    return FlowId;
}

/* An endpoint that asked a group takes the answers from anyone and any port for a while, as on Windows 11 */
static
BOOLEAN
WfpAskedGroup(
    _In_ const WFP_SHIM_FLOW *Tuple)
{
    ULONG64 Now = KeQueryInterruptTime();
    BOOLEAN Asked = FALSE;
    PWFP_FLOW Flow;
    KIRQL OldIrql;

    ASSERT(!Tuple->Outbound);

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    for (Flow = WfpFlowsByEndpoint[WfpEndpointBucket(Tuple->EndpointId)]; Flow != NULL && !Asked; Flow = Flow->NextEndpoint)
    {
        Asked = Flow->EndpointId == Tuple->EndpointId &&
                Flow->Group &&
                Flow->Outbound &&
                Flow->IPv6 == Tuple->IPv6 &&
                Flow->LocalPort == Tuple->LocalPort &&
                Flow->Protocol == Tuple->Protocol &&
                Now - Flow->LastUsed < (Flow->RemotePort == Tuple->RemotePort ? WFP_GROUP_ANSWER_TIMEOUT :
                                                                                WFP_GROUP_OTHER_PORT_TIMEOUT);
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    return Asked;
}

static
UINT8
WfpAddressType(
    _In_ BOOLEAN IPv6,
    _In_ BOOLEAN Broadcast,
    _In_ ULONG Address,
    _In_reads_(16) const UCHAR *Address6)
{
    if (IPv6)
    {
        return Address6[0] == 0xFF ? WFP_ADDRESS_TYPE_MULTICAST : WFP_ADDRESS_TYPE_UNICAST;
    }
    if (Broadcast || Address == 0xFFFFFFFF)
    {
        return WFP_ADDRESS_TYPE_BROADCAST;
    }
    return (Address >> 28) == 0xE ? WFP_ADDRESS_TYPE_MULTICAST : WFP_ADDRESS_TYPE_UNICAST;
}

static
UINT8
WfpRemoteType(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    return WfpAddressType(Flow->IPv6, Flow->RemoteBroadcast, Flow->RemoteAddress, Flow->RemoteAddress6);
}

static
UINT8
WfpLocalType(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    return WfpAddressType(Flow->IPv6, Flow->LocalBroadcast, Flow->LocalAddress, Flow->LocalAddress6);
}

static
UINT64
WfpGetFlow(
    _In_ const WFP_SHIM_FLOW *Tuple,
    _In_ ULONG PolicyEpoch,
    _Out_ PBOOLEAN Created)
{
    ULONG64 Now = KeQueryInterruptTime();
    PWFP_FLOW_CONTEXT Removed = NULL;
    PWFP_FLOW New, Flow, Next;
    LIST_ENTRY FreeList;
    UINT64 FlowId = 0;
    KIRQL OldIrql;

    *Created = FALSE;
    InitializeListHead(&FreeList);
    New = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*New), WFP_TAG);

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Flow = WfpFindFlowLocked(Tuple);
    if (Flow != NULL && !WfpIsFlowExpired(Flow, Now))
    {
        FlowId = Flow->Id;
        Flow->PolicyEpoch = PolicyEpoch;
        Flow->LastUsed = Now;
    }
    else
    {
        for (Flow = CONTAINING_RECORD(WfpFlows.Flink, WFP_FLOW, Link); &Flow->Link != &WfpFlows; Flow = Next)
        {
            Next = CONTAINING_RECORD(Flow->Link.Flink, WFP_FLOW, Link);
            if (Flow->Protocol == IPPROTO_TCP)
            {
                continue;
            }
            if (!WfpIsFlowExpired(Flow, Now))
            {
                break;
            }
            WfpRetireFlowLocked(Flow, &FreeList, &Removed);
        }
    }

    if (FlowId == 0 && New != NULL)
    {
        ASSERT(WfpFindFlowLocked(Tuple) == NULL);
        RtlZeroMemory(New, sizeof(*New));
        New->Id = FlowId = ++WfpNextFlowId;
        New->EndpointId = Tuple->EndpointId;
        New->IPv6 = Tuple->IPv6;
        New->LocalAddress = Tuple->LocalAddress;
        New->RemoteAddress = Tuple->RemoteAddress;
        RtlCopyMemory(New->LocalAddress6, Tuple->LocalAddress6, sizeof(New->LocalAddress6));
        RtlCopyMemory(New->RemoteAddress6, Tuple->RemoteAddress6, sizeof(New->RemoteAddress6));
        New->LocalPort = Tuple->LocalPort;
        New->RemotePort = Tuple->RemotePort;
        New->Protocol = Tuple->Protocol;
        New->Outbound = Tuple->Outbound;
        New->Loopback = Tuple->Loopback;
        New->Group = WfpRemoteType(Tuple) != WFP_ADDRESS_TYPE_UNICAST;
        New->PolicyEpoch = PolicyEpoch;
        New->LastUsed = Now;
        InitializeListHead(&New->Contexts);
        WfpLinkFlowLocked(New);
        New = NULL;
        *Created = TRUE;
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);

    WfpFreeRetiredFlows(&FreeList, Removed);
    if (New != NULL)
    {
        ExFreePoolWithTag(New, WFP_TAG);
    }
    return FlowId;
}

static
VOID
WfpForgetFlow(
    _In_ UINT64 FlowId)
{
    PWFP_FLOW_CONTEXT Removed = NULL;
    LIST_ENTRY FreeList;
    PWFP_FLOW Flow;
    KIRQL OldIrql;

    InitializeListHead(&FreeList);
    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Flow = WfpFindFlowByIdLocked(FlowId);
    if (Flow != NULL)
    {
        WfpRetireFlowLocked(Flow, &FreeList, &Removed);
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    WfpFreeRetiredFlows(&FreeList, Removed);
}

static
VOID
WfpSetValue32(
    _Out_ FWPS_INCOMING_VALUE0 *Value,
    _In_ UINT32 Number)
{
    Value->value.type = FWP_UINT32;
    Value->value.uint32 = Number;
}

static
VOID
WfpSetValue16(
    _Out_ FWPS_INCOMING_VALUE0 *Value,
    _In_ UINT16 Number)
{
    Value->value.type = FWP_UINT16;
    Value->value.uint16 = Number;
}

static
VOID
WfpSetValue8(
    _Out_ FWPS_INCOMING_VALUE0 *Value,
    _In_ UINT8 Number)
{
    Value->value.type = FWP_UINT8;
    Value->value.uint8 = Number;
}

static
VOID
WfpSetAddress(
    _Out_ FWPS_INCOMING_VALUE0 *Value,
    _In_ BOOLEAN IPv6,
    _In_ ULONG Address,
    _In_reads_(16) const UCHAR *Address6)
{
    C_ASSERT(sizeof(FWP_BYTE_ARRAY16) == 16);

    if (IPv6)
    {
        Value->value.type = FWP_BYTE_ARRAY16_TYPE;
        Value->value.byteArray16 = (FWP_BYTE_ARRAY16 *)Address6;
    }
    else
    {
        WfpSetValue32(Value, Address);
    }
}

static
PVOID
WfpDatagramLayerData(
    _In_opt_ PVOID Context)
{
    PWFP_DATAGRAM_DATA Data = Context;
    const WFP_SHIM_DATAGRAM *Datagram = Data->Datagram;
    UCHAR Header[80];
    ULONG HeaderLength;

    if (Datagram->Outbound)
    {
        Data->Packet = WfpCreatePacket(Datagram->TransportHeader,
                                       Datagram->TransportHeaderSize,
                                       Datagram->Data,
                                       Datagram->DataLength,
                                       0,
                                       &Datagram->Tag);
    }
    else
    {
        HeaderLength = Datagram->IpHeaderSize + Datagram->TransportHeaderSize;
        if (HeaderLength > sizeof(Header))
        {
            return NULL;
        }
        RtlCopyMemory(Header, Datagram->IpHeader, Datagram->IpHeaderSize);
        RtlCopyMemory(Header + Datagram->IpHeaderSize, Datagram->TransportHeader, Datagram->TransportHeaderSize);
        Data->Packet = WfpCreatePacket(Header,
                                       HeaderLength,
                                       Datagram->Data,
                                       Datagram->DataLength,
                                       HeaderLength,
                                       &Datagram->Tag);
    }
    return Data->Packet != NULL ? Data->Packet->NetBufferList : NULL;
}

static
VOID
WfpCaptureProcessPath(
    _Inout_ PWFP_SHIM_PROCESS Process)
{
    static const WCHAR SystemName[] = L"System";
    PUNICODE_STRING ImageName = NULL;
    UNICODE_STRING Name;
    PWCHAR Buffer;
    ULONG Index;

    PAGED_CODE();

    if (PsGetCurrentProcess() == PsInitialSystemProcess)
    {
        RtlInitUnicodeString(&Name, SystemName);
    }
    else if (NT_SUCCESS(SeLocateProcessImageName(PsGetCurrentProcess(), &ImageName)) && ImageName->Length != 0)
    {
        Name = *ImageName;
    }
    else
    {
        RtlInitUnicodeString(&Name, NULL);
    }

    if (Name.Length != 0)
    {
        ASSERT(Name.Length % sizeof(WCHAR) == 0);
        Buffer = ExAllocatePoolWithTag(NonPagedPoolNx, Name.Length + sizeof(WCHAR), WFP_TAG);
        if (Buffer != NULL)
        {
            for (Index = 0; Index < Name.Length / sizeof(WCHAR); Index++)
            {
                Buffer[Index] = ImageName != NULL ? RtlDowncaseUnicodeChar(Name.Buffer[Index]) : Name.Buffer[Index];
            }
            Buffer[Index] = UNICODE_NULL;
            Process->Path.size = Name.Length + sizeof(WCHAR);
            Process->Path.data = (UINT8 *)Buffer;
        }
    }
    if (ImageName != NULL)
    {
        ExFreePool(ImageName);
    }
}

static
VOID
WfpCaptureProcessToken(
    _Inout_ PWFP_SHIM_PROCESS Process)
{
    ULONG Length = 0, Capacity;
    HANDLE Token;
    PVOID Buffer;
    NTSTATUS Status;

    PAGED_CODE();

    if (!NT_SUCCESS(ZwOpenProcessTokenEx(NtCurrentProcess(), TOKEN_QUERY, OBJ_KERNEL_HANDLE, &Token)))
    {
        return;
    }

    Status = ZwQueryInformationToken(Token, TokenAccessInformation, NULL, 0, &Length);
    if (Status == STATUS_BUFFER_TOO_SMALL && Length >= sizeof(TOKEN_ACCESS_INFORMATION))
    {
        Capacity = Length;
        Buffer = ExAllocatePoolWithTag(NonPagedPoolNx, Capacity, WFP_TAG);
        if (Buffer != NULL)
        {
            Status = ZwQueryInformationToken(Token, TokenAccessInformation, Buffer, Capacity, &Length);
            if (NT_SUCCESS(Status))
            {
                ASSERT(Length <= Capacity);
                Process->Token.size = Length;
                Process->Token.data = Buffer;
            }
            else
            {
                ExFreePoolWithTag(Buffer, WFP_TAG);
            }
        }
    }
    ZwClose(Token);
}

/* The path and the token are read while the process opens its endpoint: packets arrive at any IRQL */
_IRQL_requires_(PASSIVE_LEVEL)
PWFP_SHIM_PROCESS
NTAPI
WfpShimCaptureProcess(VOID)
{
    PWFP_SHIM_PROCESS Process;

    PAGED_CODE();
    ASSERT(KeGetCurrentIrql() == PASSIVE_LEVEL);

    Process = ExAllocatePoolWithTag(NonPagedPoolNx, sizeof(*Process), WFP_TAG);
    if (Process == NULL)
    {
        return NULL;
    }
    RtlZeroMemory(Process, sizeof(*Process));
    Process->References = 1;
    WfpCaptureProcessPath(Process);
    WfpCaptureProcessToken(Process);
    return Process;
}

VOID
NTAPI
WfpShimReleaseProcess(
    _In_opt_ PWFP_SHIM_PROCESS Process)
{
    LONG References;

    if (Process == NULL)
    {
        return;
    }

    References = InterlockedDecrement(&Process->References);
    ASSERT(References >= 0);
    if (References != 0)
    {
        return;
    }
    if (Process->Path.data != NULL)
    {
        ExFreePoolWithTag(Process->Path.data, WFP_TAG);
    }
    if (Process->Token.data != NULL)
    {
        ExFreePoolWithTag(Process->Token.data, WFP_TAG);
    }
    ExFreePoolWithTag(Process, WFP_TAG);
}

static
VOID
WfpSetProcess(
    _In_opt_ PWFP_SHIM_PROCESS Process,
    _In_opt_ HANDLE ProcessId,
    _Out_ FWPS_INCOMING_VALUE0 *AppId,
    _Out_ FWPS_INCOMING_VALUE0 *UserId,
    _Inout_ FWPS_INCOMING_METADATA_VALUES0 *Metadata)
{
    if (ProcessId != NULL)
    {
        Metadata->currentMetadataValues |= FWPS_METADATA_FIELD_PROCESS_ID;
        Metadata->processId = (UINT64)(ULONG_PTR)ProcessId;
    }
    if (Process == NULL)
    {
        return;
    }

    ASSERT(Process->References > 0);
    if (Process->Path.data != NULL)
    {
        Metadata->currentMetadataValues |= FWPS_METADATA_FIELD_PROCESS_PATH;
        Metadata->processPath = &Process->Path;
        AppId->value.type = FWP_BYTE_BLOB_TYPE;
        AppId->value.byteBlob = &Process->Path;
    }
    if (Process->Token.data != NULL)
    {
        UserId->value.type = FWP_TOKEN_ACCESS_INFORMATION_TYPE;
        UserId->value.tokenAccessInformation = &Process->Token;
    }
}

static
BOOLEAN
WfpClassifyFlowEstablished(
    _In_ const WFP_SHIM_FLOW *Flow,
    _In_ UINT64 FlowId)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_MAX];
    FWPS_INCOMING_METADATA_VALUES0 Metadata;
    FWPS_CLASSIFY_OUT0 ClassifyOut;
    UINT64 Interface = (UINT64)Flow->InterfaceType << 48;
    UINT16 LayerId = WFP_FLOW_LAYER(ALE_FLOW_ESTABLISHED, Flow->IPv6);

    if (WfpLayerFilters[LayerId] == 0)
    {
        return TRUE;
    }

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetAddress(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS],
                  Flow->IPv6,
                  Flow->LocalAddress,
                  Flow->LocalAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_ADDRESS_TYPE], WfpLocalType(Flow));
    WfpSetValue16(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_PORT], Flow->LocalPort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_PROTOCOL], Flow->Protocol);
    WfpSetAddress(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_ADDRESS],
                  Flow->IPv6,
                  Flow->RemoteAddress,
                  Flow->RemoteAddress6);
    WfpSetValue16(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_REMOTE_PORT], Flow->RemotePort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_DESTINATION_ADDRESS_TYPE],
                 Flow->Outbound ? WfpRemoteType(Flow) : WfpLocalType(Flow));
    Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
    Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    WfpSetValue32(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_DIRECTION],
                  Flow->Outbound ? FWP_DIRECTION_OUTBOUND : FWP_DIRECTION_INBOUND);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_INTERFACE_TYPE], Flow->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_FLAGS], Flow->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    RtlZeroMemory(&Metadata, sizeof(Metadata));
    Metadata.currentMetadataValues = FWPS_METADATA_FIELD_FLOW_HANDLE |
                                     FWPS_METADATA_FIELD_COMPARTMENT_ID |
                                     FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE;
    Metadata.flowHandle = FlowId;
    Metadata.compartmentId = WFP_COMPARTMENT_ID;
    Metadata.transportEndpointHandle = Flow->EndpointId;
    WfpSetProcess(Flow->Process,
                  Flow->ProcessId,
                  &Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_APP_ID],
                  &Values[FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_ALE_USER_ID],
                  &Metadata);

    WfpClassify(LayerId,
                Values,
                FWPS_FIELD_ALE_FLOW_ESTABLISHED_V4_MAX,
                &Metadata,
                FlowId,
                NULL,
                NULL,
                &ClassifyOut);
    return ClassifyOut.actionType != FWP_ACTION_BLOCK;
}

static
BOOLEAN
WfpAuthorize(
    _In_ UINT16 LayerId,
    _Inout_updates_(ValueCount) FWPS_INCOMING_VALUE0 *Values,
    _In_ ULONG ValueCount,
    _In_ ULONG AppIdField,
    _In_ ULONG UserIdField,
    _In_ ULONG64 EndpointId,
    _In_opt_ HANDLE ProcessId,
    _In_opt_ PWFP_SHIM_PROCESS Process)
{
    FWPS_INCOMING_METADATA_VALUES0 Metadata;
    FWPS_CLASSIFY_OUT0 ClassifyOut;

    ASSERT(AppIdField < ValueCount);
    ASSERT(UserIdField < ValueCount);

    RtlZeroMemory(&Metadata, sizeof(Metadata));
    Metadata.currentMetadataValues = FWPS_METADATA_FIELD_COMPARTMENT_ID |
                                     FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE;
    Metadata.compartmentId = WFP_COMPARTMENT_ID;
    Metadata.transportEndpointHandle = EndpointId;
    WfpSetProcess(Process, ProcessId, &Values[AppIdField], &Values[UserIdField], &Metadata);

    WfpClassify(LayerId, Values, ValueCount, &Metadata, 0, NULL, NULL, &ClassifyOut);
    return ClassifyOut.actionType != FWP_ACTION_BLOCK;
}

static
BOOLEAN
WfpAuthorizeBind(
    _In_ const WFP_SHIM_ENDPOINT *Endpoint)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_MAX];
    UINT64 Interface = (UINT64)Endpoint->InterfaceType << 48;
    UINT16 LayerId = WFP_FLOW_LAYER(ALE_RESOURCE_ASSIGNMENT, Endpoint->IPv6);
    UINT32 Flags = 0;

    if (WfpLayerFilters[LayerId] == 0)
    {
        return TRUE;
    }

    RtlZeroMemory(Values, sizeof(Values));
    if (Endpoint->WildcardPort)
    {
        Flags |= FWP_CONDITION_FLAG_IS_WILDCARD_BIND;
    }
    if (Endpoint->WildcardAddress && Endpoint->WildcardPort)
    {
        WfpSetAddress(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS],
                      Endpoint->IPv6,
                      0,
                      Endpoint->LocalAddress6);
    }
    else if (!Endpoint->WildcardAddress)
    {
        WfpSetAddress(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS],
                      Endpoint->IPv6,
                      Endpoint->LocalAddress,
                      Endpoint->LocalAddress6);
        WfpSetValue8(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_ADDRESS_TYPE], WFP_ADDRESS_TYPE_UNICAST);
        Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
        Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    }
    if (Endpoint->Raw)
    {
        Flags |= FWP_CONDITION_FLAG_IS_RAW_ENDPOINT;
    }
    WfpSetValue16(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_LOCAL_PORT], Endpoint->LocalPort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_IP_PROTOCOL], Endpoint->Protocol);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_ALE_PROMISCUOUS_MODE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_FLAGS], Flags);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_INTERFACE_TYPE], Endpoint->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    return WfpAuthorize(LayerId,
                        Values,
                        FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_MAX,
                        FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_ALE_APP_ID,
                        FWPS_FIELD_ALE_RESOURCE_ASSIGNMENT_V4_ALE_USER_ID,
                        Endpoint->EndpointId,
                        Endpoint->ProcessId,
                        Endpoint->Process);
}

static
BOOLEAN
WfpAuthorizeListen(
    _In_ const WFP_SHIM_ENDPOINT *Endpoint)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_MAX];
    UINT64 Interface = (UINT64)Endpoint->InterfaceType << 48;
    UINT16 LayerId = WFP_FLOW_LAYER(ALE_AUTH_LISTEN, Endpoint->IPv6);

    if (WfpLayerFilters[LayerId] == 0)
    {
        return TRUE;
    }

    RtlZeroMemory(Values, sizeof(Values));
    if (!Endpoint->WildcardAddress)
    {
        WfpSetAddress(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_ADDRESS],
                      Endpoint->IPv6,
                      Endpoint->LocalAddress,
                      Endpoint->LocalAddress6);
        WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_ADDRESS_TYPE], WFP_ADDRESS_TYPE_UNICAST);
        Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
        Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    }
    WfpSetValue16(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_IP_LOCAL_PORT], Endpoint->LocalPort);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_FLAGS], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_INTERFACE_TYPE], Endpoint->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_LISTEN_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    return WfpAuthorize(LayerId,
                        Values,
                        FWPS_FIELD_ALE_AUTH_LISTEN_V4_MAX,
                        FWPS_FIELD_ALE_AUTH_LISTEN_V4_ALE_APP_ID,
                        FWPS_FIELD_ALE_AUTH_LISTEN_V4_ALE_USER_ID,
                        Endpoint->EndpointId,
                        Endpoint->ProcessId,
                        Endpoint->Process);
}

static KSPIN_LOCK WfpListenerLock;
static PKEVENT WfpListenerEvent;
static WFP_LISTENER WfpListeners[WFP_LISTENER_QUEUE];
static ULONG WfpListenerCount;

/* Event is referenced by the caller, NULL stops the watch */
NTSTATUS
WfpWatchListeners(
    _In_opt_ PKEVENT Event)
{
    WFP_LISTENER Dropped[WFP_LISTENER_QUEUE];
    ULONG Count = 0, Index;
    PKEVENT Old = NULL;
    KIRQL OldIrql;

    KeAcquireSpinLock(&WfpListenerLock, &OldIrql);
    if (Event != NULL && WfpListenerEvent != NULL)
    {
        KeReleaseSpinLock(&WfpListenerLock, OldIrql);
        return STATUS_DEVICE_BUSY;
    }
    if (Event == NULL)
    {
        Old = WfpListenerEvent;
        Count = WfpListenerCount;
        ASSERT(Count <= RTL_NUMBER_OF(WfpListeners));
        RtlCopyMemory(Dropped, WfpListeners, Count * sizeof(Dropped[0]));
        WfpListenerCount = 0;
    }
    ASSERT(WfpListenerCount == 0);
    WfpListenerEvent = Event;
    KeReleaseSpinLock(&WfpListenerLock, OldIrql);

    for (Index = 0; Index < Count; Index++)
    {
        WfpShimReleaseProcess(Dropped[Index].Process);
    }
    if (Old != NULL)
    {
        ObDereferenceObject(Old);
    }
    return STATUS_SUCCESS;
}

static
VOID
WfpNoteListener(
    _In_ const WFP_SHIM_ENDPOINT *Endpoint)
{
    PWFP_SHIM_PROCESS Process = Endpoint->Process;
    PWFP_LISTENER Listener;
    KIRQL OldIrql;
    ULONG Index;

    if (Process == NULL || Process->Path.data == NULL || Endpoint->InterfaceType == IF_TYPE_SOFTWARE_LOOPBACK ||
        ReadPointerNoFence((PVOID const volatile *)&WfpListenerEvent) == NULL)
    {
        return;
    }

    KeAcquireSpinLock(&WfpListenerLock, &OldIrql);
    for (Index = 0; Index < WfpListenerCount; Index++)
    {
        if (WfpListeners[Index].Process == Process ||
            (WfpListeners[Index].Process->Path.size == Process->Path.size &&
             RtlEqualMemory(WfpListeners[Index].Process->Path.data, Process->Path.data, Process->Path.size)))
        {
            break;
        }
    }
    if (WfpListenerEvent != NULL && Index == WfpListenerCount && Index < RTL_NUMBER_OF(WfpListeners))
    {
        Listener = &WfpListeners[WfpListenerCount++];
        InterlockedIncrement(&Process->References);
        Listener->Process = Process;
        Listener->ProcessId = Endpoint->ProcessId;
        Listener->Protocol = Endpoint->Protocol;
        Listener->Port = Endpoint->LocalPort;
        KeSetEvent(WfpListenerEvent, IO_NO_INCREMENT, FALSE);
    }
    KeReleaseSpinLock(&WfpListenerLock, OldIrql);
}

NTSTATUS
WfpNextListener(
    _Out_writes_bytes_to_(Length, *Written) PWFP_IOCTL_LISTENER Record,
    _In_ ULONG Length,
    _Out_ PULONG_PTR Written)
{
    const ULONG Header = FIELD_OFFSET(WFP_IOCTL_LISTENER, Path);
    WFP_LISTENER Listener;
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL OldIrql;

    *Written = 0;
    KeAcquireSpinLock(&WfpListenerLock, &OldIrql);
    if (WfpListenerCount == 0)
    {
        KeReleaseSpinLock(&WfpListenerLock, OldIrql);
        return STATUS_NO_MORE_ENTRIES;
    }
    Listener = WfpListeners[0];
    WfpListenerCount--;
    RtlMoveMemory(&WfpListeners[0], &WfpListeners[1], WfpListenerCount * sizeof(WfpListeners[0]));
    KeReleaseSpinLock(&WfpListenerLock, OldIrql);

    if (Length < Header || Listener.Process->Path.size > min(Length - Header, MAXUSHORT))
    {
        Status = STATUS_BUFFER_TOO_SMALL;
    }
    else
    {
        Record->ProcessId = (ULONG_PTR)Listener.ProcessId;
        Record->Protocol = Listener.Protocol;
        Record->Port = Listener.Port;
        Record->PathSize = (USHORT)Listener.Process->Path.size;
        RtlCopyMemory(Record->Path, Listener.Process->Path.data, Listener.Process->Path.size);
        *Written = Header + Record->PathSize;
    }
    WfpShimReleaseProcess(Listener.Process);
    return Status;
}

BOOLEAN
NTAPI
WfpShimAuthorizeBind(
    _In_ const WFP_SHIM_ENDPOINT *Endpoint)
{
    if (!WfpAuthorizeBind(Endpoint))
    {
        return FALSE;
    }
    if (Endpoint->Protocol == IPPROTO_UDP && !Endpoint->WildcardPort && !Endpoint->Raw)
    {
        WfpNoteListener(Endpoint);
    }
    return TRUE;
}

BOOLEAN
NTAPI
WfpShimAuthorizeListen(
    _In_ const WFP_SHIM_ENDPOINT *Endpoint)
{
    if (!WfpAuthorizeListen(Endpoint))
    {
        return FALSE;
    }
    WfpNoteListener(Endpoint);
    return TRUE;
}

static
BOOLEAN
WfpAuthorizeConnect(
    _In_ const WFP_SHIM_FLOW *Flow,
    _In_ BOOLEAN Reauthorize)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_MAX];
    UINT64 Interface = (UINT64)Flow->InterfaceType << 48;
    UINT16 LayerId = WFP_FLOW_LAYER(ALE_AUTH_CONNECT, Flow->IPv6);

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetAddress(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS],
                  Flow->IPv6,
                  Flow->LocalAddress,
                  Flow->LocalAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_ADDRESS_TYPE], WfpLocalType(Flow));
    WfpSetValue16(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_PORT], Flow->LocalPort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_PROTOCOL], Flow->Protocol);
    WfpSetAddress(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_ADDRESS],
                  Flow->IPv6,
                  Flow->RemoteAddress,
                  Flow->RemoteAddress6);
    WfpSetValue16(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT], Flow->RemotePort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_DESTINATION_ADDRESS_TYPE],
                 WfpRemoteType(Flow));
    Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
    Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_FLAGS],
                  (Flow->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0) |
                  (Reauthorize ? FWP_CONDITION_FLAG_IS_REAUTHORIZE : 0));
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_REAUTHORIZE_REASON],
                  Reauthorize ? FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE : 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_INTERFACE_TYPE], Flow->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_INTERFACE_INDEX], Flow->InterfaceIndex);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_SUB_INTERFACE_INDEX], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_CONNECT_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    return WfpAuthorize(LayerId,
                        Values,
                        FWPS_FIELD_ALE_AUTH_CONNECT_V4_MAX,
                        FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_APP_ID,
                        FWPS_FIELD_ALE_AUTH_CONNECT_V4_ALE_USER_ID,
                        Flow->EndpointId,
                        Flow->ProcessId,
                        Flow->Process);
}

static
BOOLEAN
WfpAuthorizeRecvAccept(
    _In_ const WFP_SHIM_FLOW *Flow,
    _In_ BOOLEAN Reauthorize)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_MAX];
    UINT64 Interface = (UINT64)Flow->InterfaceType << 48;
    UINT16 LayerId = WFP_FLOW_LAYER(ALE_AUTH_RECV_ACCEPT, Flow->IPv6);

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetAddress(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS],
                  Flow->IPv6,
                  Flow->LocalAddress,
                  Flow->LocalAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_ADDRESS_TYPE], WfpLocalType(Flow));
    WfpSetValue16(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_PORT], Flow->LocalPort);
    WfpSetValue8(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_PROTOCOL], Flow->Protocol);
    WfpSetAddress(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_ADDRESS],
                  Flow->IPv6,
                  Flow->RemoteAddress,
                  Flow->RemoteAddress6);
    WfpSetValue16(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT], Flow->RemotePort);
    Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
    Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_FLAGS],
                  (Flow->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0) |
                  (Reauthorize ? FWP_CONDITION_FLAG_IS_REAUTHORIZE : 0));
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_REAUTHORIZE_REASON],
                  Reauthorize ? FWP_CONDITION_REAUTHORIZE_REASON_POLICY_CHANGE : 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_INTERFACE_TYPE], Flow->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_INTERFACE_INDEX], Flow->InterfaceIndex);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_SUB_INTERFACE_INDEX], 0);
    WfpSetValue32(&Values[FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    return WfpAuthorize(LayerId,
                        Values,
                        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_MAX,
                        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_ALE_APP_ID,
                        FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_ALE_USER_ID,
                        Flow->EndpointId,
                        Flow->ProcessId,
                        Flow->Process);
}

static
BOOLEAN
WfpAuthorizeFlow(
    _In_ const WFP_SHIM_FLOW *Flow,
    _In_ BOOLEAN Reauthorize)
{
    if (WfpLayerFilters[Flow->Outbound ? WFP_FLOW_LAYER(ALE_AUTH_CONNECT, Flow->IPv6) :
                                         WFP_FLOW_LAYER(ALE_AUTH_RECV_ACCEPT, Flow->IPv6)] == 0)
    {
        return TRUE;
    }
    return Flow->Outbound ? WfpAuthorizeConnect(Flow, Reauthorize) : WfpAuthorizeRecvAccept(Flow, Reauthorize);
}

BOOLEAN
NTAPI
WfpShimAuthorizeConnection(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    return WfpAuthorizeFlow(Flow, FALSE);
}

BOOLEAN
NTAPI
WfpShimReauthorizeConnection(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    return WfpAuthorizeFlow(Flow, TRUE);
}

BOOLEAN
NTAPI
WfpShimAnswerClosedPort(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_MAX];
    FWPS_INCOMING_METADATA_VALUES0 Metadata;
    FWPS_CLASSIFY_OUT0 ClassifyOut;
    UINT64 Interface = (UINT64)Flow->InterfaceType << 48;
    UINT16 LayerId = Flow->IPv6 ? FWPS_LAYER_INBOUND_TRANSPORT_V6_DISCARD : FWPS_LAYER_INBOUND_TRANSPORT_V4_DISCARD;

    ASSERT(!Flow->Outbound);

    if (WfpLayerFilters[LayerId] == 0)
    {
        return TRUE;
    }

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetValue8(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_PROTOCOL], Flow->Protocol);
    WfpSetAddress(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_ADDRESS],
                  Flow->IPv6,
                  Flow->LocalAddress,
                  Flow->LocalAddress6);
    WfpSetAddress(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_REMOTE_ADDRESS],
                  Flow->IPv6,
                  Flow->RemoteAddress,
                  Flow->RemoteAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_ADDRESS_TYPE], WfpLocalType(Flow));
    WfpSetValue16(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_PORT], Flow->LocalPort);
    WfpSetValue16(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_REMOTE_PORT], Flow->RemotePort);
    Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
    Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_INTERFACE_INDEX], Flow->InterfaceIndex);
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_SUB_INTERFACE_INDEX], 0);
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_FLAGS], Flow->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0);
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_INTERFACE_TYPE], Flow->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_INBOUND_TRANSPORT_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    RtlZeroMemory(&Metadata, sizeof(Metadata));
    Metadata.currentMetadataValues = FWPS_METADATA_FIELD_DISCARD_REASON | FWPS_METADATA_FIELD_COMPARTMENT_ID;
    Metadata.discardMetadata.discardModule = FWPS_DISCARD_MODULE_TRANSPORT;
    Metadata.discardMetadata.discardReason = InetDiscardEndpointNotFound;
    Metadata.compartmentId = WFP_COMPARTMENT_ID;

    WfpClassify(LayerId, Values, FWPS_FIELD_INBOUND_TRANSPORT_V4_MAX, &Metadata, 0, NULL, NULL, &ClassifyOut);
    return ClassifyOut.actionType != FWP_ACTION_BLOCK;
}

BOOLEAN
NTAPI
WfpShimStreamActive(VOID)
{
    return WfpLayerFilters[FWPS_LAYER_ALE_FLOW_ESTABLISHED_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_ALE_FLOW_ESTABLISHED_V6] != 0 ||
           WfpLayerFilters[FWPS_LAYER_STREAM_V4] != 0 ||
           WfpLayerFilters[FWPS_LAYER_STREAM_V6] != 0;
}

BOOLEAN
NTAPI
WfpShimEstablishFlow(
    _In_ const WFP_SHIM_FLOW *Flow)
{
    BOOLEAN Created;
    UINT64 FlowId;

    if (!WfpShimStreamActive())
    {
        return TRUE;
    }

    FlowId = WfpGetFlow(Flow, WfpShimPolicyEpoch(), &Created);
    return !Created || WfpClassifyFlowEstablished(Flow, FlowId);
}

static
PVOID
WfpStreamLayerData(
    _In_opt_ PVOID Context)
{
    PWFP_STREAM_DATA Stream = Context;
    static const WFP_SHIM_TAG NoTag;

    /* A disconnect has a buffer without an MDL, which callouts clone like any other */
    Stream->Packet = WfpCreatePacket(NULL, 0, Stream->Bytes, Stream->Length, 0, &NoTag);
    if (Stream->Packet != NULL)
    {
        Stream->Data.netBufferListChain = Stream->Packet->NetBufferList;
        Stream->Data.dataOffset.netBufferList = Stream->Packet->NetBufferList;
        Stream->Data.dataOffset.netBuffer = NET_BUFFER_LIST_FIRST_NB(Stream->Packet->NetBufferList);
        Stream->Data.dataOffset.mdl = NET_BUFFER_CURRENT_MDL(Stream->Data.dataOffset.netBuffer);
        Stream->Data.dataOffset.mdlOffset = NET_BUFFER_CURRENT_MDL_OFFSET(Stream->Data.dataOffset.netBuffer);
    }
    return &Stream->IoPacket;
}

/* A callout can drop the connection, unless its filter lets it only look */
BOOLEAN
WfpStreamDropped(
    _In_ const WFP_FILTER *Filter,
    _Inout_ PVOID LayerData)
{
    FWPS_STREAM_CALLOUT_IO_PACKET0 *IoPacket = LayerData;

    ASSERT(IoPacket != NULL);
    ASSERT(Filter->LayerId == FWPS_LAYER_STREAM_V4 || Filter->LayerId == FWPS_LAYER_STREAM_V6);

    /* TODO: FWPS_STREAM_ACTION_NEED_MORE_DATA and FWPS_STREAM_ACTION_DEFER, the segment goes on as the action type says */
    if (IoPacket->streamAction != FWPS_STREAM_ACTION_DROP_CONNECTION)
    {
        return FALSE;
    }
    if (Filter->Runtime.action.type == FWP_ACTION_CALLOUT_INSPECTION)
    {
        IoPacket->streamAction = FWPS_STREAM_ACTION_NONE;
        return FALSE;
    }
    return TRUE;
}

static
WFP_SHIM_STREAM_ACTION
WfpClassifyStreamFlow(
    _In_ const WFP_FLOW *Flow,
    _In_ ULONG StreamFlags,
    _In_reads_bytes_opt_(Length) const VOID *Data,
    _In_ ULONG Length,
    _In_ UINT32 InjectorCalloutId)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_STREAM_V4_MAX];
    FWPS_INCOMING_METADATA_VALUES0 Metadata;
    FWPS_CLASSIFY_OUT0 ClassifyOut;
    WFP_STREAM_DATA Stream;

    ASSERT(Flow->Protocol == IPPROTO_TCP);
    ASSERT(Data != NULL || Length == 0);

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetAddress(&Values[FWPS_FIELD_STREAM_V4_IP_LOCAL_ADDRESS],
                  Flow->IPv6,
                  Flow->LocalAddress,
                  Flow->LocalAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_STREAM_V4_IP_LOCAL_ADDRESS_TYPE], WFP_ADDRESS_TYPE_UNICAST);
    WfpSetAddress(&Values[FWPS_FIELD_STREAM_V4_IP_REMOTE_ADDRESS],
                  Flow->IPv6,
                  Flow->RemoteAddress,
                  Flow->RemoteAddress6);
    WfpSetValue16(&Values[FWPS_FIELD_STREAM_V4_IP_LOCAL_PORT], Flow->LocalPort);
    WfpSetValue16(&Values[FWPS_FIELD_STREAM_V4_IP_REMOTE_PORT], Flow->RemotePort);
    WfpSetValue32(&Values[FWPS_FIELD_STREAM_V4_DIRECTION],
                  Flow->Outbound ? FWP_DIRECTION_OUTBOUND : FWP_DIRECTION_INBOUND);
    WfpSetValue32(&Values[FWPS_FIELD_STREAM_V4_FLAGS], Flow->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0);
    WfpSetValue32(&Values[FWPS_FIELD_STREAM_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    RtlZeroMemory(&Metadata, sizeof(Metadata));
    Metadata.currentMetadataValues = FWPS_METADATA_FIELD_FLOW_HANDLE | FWPS_METADATA_FIELD_COMPARTMENT_ID;
    Metadata.flowHandle = Flow->Id;
    Metadata.compartmentId = WFP_COMPARTMENT_ID;

    RtlZeroMemory(&Stream, sizeof(Stream));
    Stream.Bytes = Data;
    Stream.Length = Length;
    if (StreamFlags & WFP_SHIM_STREAM_SEND)
    {
        Stream.Data.flags = FWPS_STREAM_FLAG_SEND |
                            ((StreamFlags & WFP_SHIM_STREAM_DISCONNECT) ? FWPS_STREAM_FLAG_SEND_DISCONNECT : 0);
    }
    else
    {
        Stream.Data.flags = FWPS_STREAM_FLAG_RECEIVE |
                            ((StreamFlags & WFP_SHIM_STREAM_PUSH) ? FWPS_STREAM_FLAG_RECEIVE_PUSH : 0) |
                            ((StreamFlags & WFP_SHIM_STREAM_DISCONNECT) ? FWPS_STREAM_FLAG_RECEIVE_DISCONNECT : 0);
    }
    Stream.Data.dataLength = Length;
    Stream.IoPacket.streamData = &Stream.Data;
    Stream.IoPacket.streamAction = FWPS_STREAM_ACTION_NONE;

    WfpClassifyInjected(WFP_FLOW_LAYER(STREAM, Flow->IPv6),
                        Values,
                        FWPS_FIELD_STREAM_V4_MAX,
                        &Metadata,
                        Flow->Id,
                        InjectorCalloutId,
                        WfpStreamLayerData,
                        &Stream,
                        &ClassifyOut);
    if (Stream.Packet != NULL)
    {
        WfpDereferencePacket(Stream.Packet);
    }
    if (Stream.IoPacket.streamAction == FWPS_STREAM_ACTION_DROP_CONNECTION)
    {
        ASSERT(ClassifyOut.actionType == FWP_ACTION_BLOCK);
        return WfpShimStreamDrop;
    }
    return ClassifyOut.actionType == FWP_ACTION_BLOCK ? WfpShimStreamBlock : WfpShimStreamPermit;
}

/* Records that a direction of the stream went past all callouts to its end */
VOID
WfpEndStreamDirection(
    _In_ UINT64 FlowId,
    _In_ ULONG StreamFlags)
{
    PWFP_FLOW Flow;
    KIRQL OldIrql;

    if (!(StreamFlags & WFP_SHIM_STREAM_DISCONNECT))
    {
        return;
    }

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Flow = WfpFindFlowByIdLocked(FlowId);
    if (Flow != NULL)
    {
        if (StreamFlags & WFP_SHIM_STREAM_SEND)
        {
            Flow->SendEnded = TRUE;
        }
        else
        {
            Flow->ReceiveEnded = TRUE;
        }
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
}

WFP_SHIM_STREAM_ACTION
NTAPI
WfpShimClassifyStream(
    _In_ ULONG64 EndpointId,
    _In_ ULONG StreamFlags,
    _In_reads_bytes_opt_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    PWFP_FLOW Entry;
    WFP_FLOW Flow;
    WFP_SHIM_STREAM_ACTION Action;
    BOOLEAN Found = FALSE;
    KIRQL OldIrql;

    if (WfpLayerFilters[FWPS_LAYER_STREAM_V4] == 0 && WfpLayerFilters[FWPS_LAYER_STREAM_V6] == 0)
    {
        return WfpShimStreamPermit;
    }

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    for (Entry = WfpFlowsByEndpoint[WfpEndpointBucket(EndpointId)]; Entry != NULL; Entry = Entry->NextEndpoint)
    {
        if (Entry->EndpointId == EndpointId && Entry->Protocol == IPPROTO_TCP)
        {
            Flow = *Entry;
            Found = TRUE;
            break;
        }
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    if (!Found)
    {
        return WfpShimStreamPermit;
    }

    Action = WfpClassifyStreamFlow(&Flow, StreamFlags, Data, Length, 0);
    if (Action == WfpShimStreamPermit)
    {
        WfpEndStreamDirection(Flow.Id, StreamFlags);
    }
    return Action;
}

NTSTATUS
WfpClassifyStreamInjection(
    _In_ UINT64 FlowId,
    _In_ UINT32 InjectorCalloutId,
    _In_ ULONG StreamFlags,
    _In_reads_bytes_opt_(Length) const VOID *Data,
    _In_ ULONG Length,
    _Out_ PULONG64 EndpointId,
    _Out_ WFP_SHIM_STREAM_ACTION *Action)
{
    PWFP_FLOW Found;
    WFP_FLOW Flow;
    KIRQL OldIrql;

    ASSERT(InjectorCalloutId != 0);

    *EndpointId = 0;
    *Action = WfpShimStreamBlock;

    KeAcquireSpinLock(&WfpLock, &OldIrql);
    Found = WfpFindFlowByIdLocked(FlowId);
    if (Found != NULL)
    {
        Flow = *Found;
    }
    KeReleaseSpinLock(&WfpLock, OldIrql);
    if (Found == NULL || (Flow.SendEnded && Flow.ReceiveEnded))
    {
        return STATUS_NOT_FOUND;
    }
    if (Flow.Protocol != IPPROTO_TCP)
    {
        return STATUS_INVALID_PARAMETER;
    }

    *EndpointId = Flow.EndpointId;
    *Action = (StreamFlags & WFP_SHIM_STREAM_ABORT) ? WfpShimStreamPermit :
              WfpClassifyStreamFlow(&Flow, StreamFlags, Data, Length, InjectorCalloutId);
    return STATUS_SUCCESS;
}

BOOLEAN
NTAPI
WfpShimClassifyDatagram(
    _In_ const WFP_SHIM_DATAGRAM *Datagram)
{
    FWPS_INCOMING_VALUE0 Values[FWPS_FIELD_DATAGRAM_DATA_V4_MAX];
    FWPS_INCOMING_METADATA_VALUES0 Metadata;
    FWPS_CLASSIFY_OUT0 ClassifyOut;
    WFP_DATAGRAM_DATA Data;
    WFP_SHIM_FLOW Flow;
    UINT64 Interface, FlowId;
    UINT32 Direction, Flags;
    BOOLEAN Created = FALSE, Stale;
    UINT16 LayerId = WFP_FLOW_LAYER(DATAGRAM_DATA, Datagram->IPv6);
    ULONG PolicyEpoch;

    if (!WfpShimDatagramActive())
    {
        return TRUE;
    }

    RtlZeroMemory(&Flow, sizeof(Flow));
    Flow.EndpointId = Datagram->EndpointId;
    Flow.Outbound = Datagram->Outbound;
    Flow.Loopback = Datagram->Loopback;
    Flow.Protocol = Datagram->Protocol;
    Flow.IPv6 = Datagram->IPv6;
    Flow.LocalBroadcast = Datagram->LocalBroadcast;
    Flow.RemoteBroadcast = Datagram->RemoteBroadcast;
    Flow.LocalAddress = Datagram->LocalAddress;
    Flow.RemoteAddress = Datagram->RemoteAddress;
    RtlCopyMemory(Flow.LocalAddress6, Datagram->LocalAddress6, sizeof(Flow.LocalAddress6));
    RtlCopyMemory(Flow.RemoteAddress6, Datagram->RemoteAddress6, sizeof(Flow.RemoteAddress6));
    Flow.LocalPort = Datagram->LocalPort;
    Flow.RemotePort = Datagram->RemotePort;
    Flow.InterfaceType = Datagram->InterfaceType;
    Flow.ProcessId = Datagram->ProcessId;
    Flow.Process = Datagram->Process;
    Flow.InterfaceIndex = Datagram->InterfaceIndex;

    PolicyEpoch = WfpShimPolicyEpoch();
    FlowId = WfpTouchFlow(&Flow, &Stale);
    if (FlowId == 0 || Stale)
    {
        if (!WfpAuthorizeFlow(&Flow, Stale) &&
            (Flow.Outbound || !WfpAskedGroup(&Flow)))
        {
            WfpForgetFlow(FlowId);
            return FALSE;
        }
        FlowId = WfpGetFlow(&Flow, PolicyEpoch, &Created);
    }
    Direction = Datagram->Outbound ? FWP_DIRECTION_OUTBOUND : FWP_DIRECTION_INBOUND;
    Flags = Datagram->Loopback ? FWP_CONDITION_FLAG_IS_LOOPBACK : 0;
    Interface = (UINT64)Datagram->InterfaceType << 48;

    if (Created && !WfpClassifyFlowEstablished(&Flow, FlowId))
    {
        return FALSE;
    }

    if (WfpLayerFilters[LayerId] == 0)
    {
        return TRUE;
    }

    RtlZeroMemory(Values, sizeof(Values));
    WfpSetValue8(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_PROTOCOL], Datagram->Protocol);
    WfpSetAddress(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS],
                  Datagram->IPv6,
                  Datagram->LocalAddress,
                  Datagram->LocalAddress6);
    WfpSetAddress(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_ADDRESS],
                  Datagram->IPv6,
                  Datagram->RemoteAddress,
                  Datagram->RemoteAddress6);
    WfpSetValue8(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_ADDRESS_TYPE], WfpLocalType(&Flow));
    WfpSetValue16(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_PORT], Datagram->LocalPort);
    WfpSetValue16(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_REMOTE_PORT], Datagram->RemotePort);
    Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_INTERFACE].value.type = FWP_UINT64;
    Values[FWPS_FIELD_DATAGRAM_DATA_V4_IP_LOCAL_INTERFACE].value.uint64 = &Interface;
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_INTERFACE_INDEX], Datagram->InterfaceIndex);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_SUB_INTERFACE_INDEX],
                  (Datagram->Outbound || Datagram->Tag.Handle != NULL) ? 0 : 1);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_DIRECTION], Direction);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_FLAGS], Flags);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_INTERFACE_TYPE], Datagram->InterfaceType);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_TUNNEL_TYPE], 0);
    WfpSetValue32(&Values[FWPS_FIELD_DATAGRAM_DATA_V4_COMPARTMENT_ID], WFP_COMPARTMENT_ID);

    RtlZeroMemory(&Metadata, sizeof(Metadata));
    Metadata.currentMetadataValues = FWPS_METADATA_FIELD_FLOW_HANDLE |
                                     FWPS_METADATA_FIELD_TRANSPORT_HEADER_SIZE |
                                     FWPS_METADATA_FIELD_COMPARTMENT_ID |
                                     FWPS_METADATA_FIELD_TRANSPORT_ENDPOINT_HANDLE;
    Metadata.flowHandle = FlowId;
    Metadata.transportHeaderSize = Datagram->TransportHeaderSize;
    Metadata.compartmentId = WFP_COMPARTMENT_ID;
    Metadata.transportEndpointHandle = Datagram->EndpointId;
    if (!Datagram->Outbound)
    {
        Metadata.currentMetadataValues |= FWPS_METADATA_FIELD_IP_HEADER_SIZE;
        Metadata.ipHeaderSize = Datagram->IpHeaderSize;
    }

    Data.Datagram = Datagram;
    Data.Packet = NULL;
    WfpClassify(LayerId,
                Values,
                FWPS_FIELD_DATAGRAM_DATA_V4_MAX,
                &Metadata,
                FlowId,
                WfpDatagramLayerData,
                &Data,
                &ClassifyOut);
    if (Data.Packet != NULL)
    {
        WfpDereferencePacket(Data.Packet);
    }
    return ClassifyOut.actionType != FWP_ACTION_BLOCK;
}
