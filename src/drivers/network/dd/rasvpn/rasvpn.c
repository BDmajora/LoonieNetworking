/*
 * PROJECT:     LiberNT VPN tunnel adapter
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     NDIS miniport whose far end is the Remote Access Connection Manager
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasvpn.h"

#define NDEBUG
#include <debug.h>

static NDIS_HANDLE RasVpnDriver;
static NDIS_HANDLE RasVpnControlDevice;
static PDEVICE_OBJECT RasVpnDeviceObject;
static LIST_ENTRY RasVpnAdapters;
static KSPIN_LOCK RasVpnAdaptersLock;

static NDIS_OID RasVpnOids[] =
{
    OID_GEN_CURRENT_LOOKAHEAD,
    OID_GEN_CURRENT_PACKET_FILTER,
    OID_GEN_MAXIMUM_TOTAL_SIZE,
    OID_GEN_RECEIVE_BLOCK_SIZE,
    OID_GEN_RECEIVE_BUFFER_SPACE,
    OID_GEN_STATISTICS,
    OID_GEN_TRANSMIT_BLOCK_SIZE,
    OID_GEN_TRANSMIT_BUFFER_SPACE,
    OID_GEN_VENDOR_DESCRIPTION,
    OID_GEN_VENDOR_DRIVER_VERSION,
    OID_GEN_VENDOR_ID,
    OID_PNP_SET_POWER
};

static
VOID
RasVpnIndicateLink(
    _In_ PRASVPN_ADAPTER Adapter,
    _In_ BOOLEAN Connected,
    _In_ ULONG64 LinkSpeed)
{
    NDIS_LINK_STATE LinkState;
    NDIS_STATUS_INDICATION Indication;

    RtlZeroMemory(&LinkState, sizeof(LinkState));
    LinkState.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    LinkState.Header.Revision = NDIS_LINK_STATE_REVISION_1;
    LinkState.Header.Size = NDIS_SIZEOF_LINK_STATE_REVISION_1;
    LinkState.MediaConnectState = Connected ? MediaConnectStateConnected : MediaConnectStateDisconnected;
    LinkState.MediaDuplexState = MediaDuplexStateFull;
    LinkState.XmitLinkSpeed = Connected ? LinkSpeed : NDIS_LINK_SPEED_UNKNOWN;
    LinkState.RcvLinkSpeed = LinkState.XmitLinkSpeed;
    LinkState.PauseFunctions = NdisPauseFunctionsUnsupported;

    RtlZeroMemory(&Indication, sizeof(Indication));
    Indication.Header.Type = NDIS_OBJECT_TYPE_STATUS_INDICATION;
    Indication.Header.Revision = NDIS_STATUS_INDICATION_REVISION_1;
    Indication.Header.Size = NDIS_SIZEOF_STATUS_INDICATION_REVISION_1;
    Indication.SourceHandle = Adapter->MiniportHandle;
    Indication.StatusCode = NDIS_STATUS_LINK_STATE;
    Indication.StatusBuffer = &LinkState;
    Indication.StatusBufferSize = sizeof(LinkState);
    NdisMIndicateStatusEx(Adapter->MiniportHandle, &Indication);
}

/* Completes the reads there is data for, or all of them with a failure. The caller holds the adapter; each read has its own hold */
static
VOID
RasVpnServeReads(
    _Inout_ PRASVPN_ADAPTER Adapter,
    _In_ NTSTATUS FailStatus)
{
    LIST_ENTRY Done;
    PIO_STACK_LOCATION Stack;
    PLIST_ENTRY Entry;
    PVOID Buffer;
    ULONG Length;
    KIRQL OldIrql;
    PIRP Irp;

    InitializeListHead(&Done);
    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    while (!IsListEmpty(&Adapter->PendingReads) && (Adapter->Used || !NT_SUCCESS(FailStatus)))
    {
        Entry = RemoveHeadList(&Adapter->PendingReads);
        Irp = CONTAINING_RECORD(Entry, IRP, Tail.Overlay.ListEntry);
        if (!IoSetCancelRoutine(Irp, NULL))
        {
            /* The cancel routine waits for the lock and expects an entry it can remove */
            InitializeListHead(&Irp->Tail.Overlay.ListEntry);
            continue;
        }

        Irp->IoStatus.Status = FailStatus;
        Irp->IoStatus.Information = 0;
        if (NT_SUCCESS(FailStatus))
        {
            Stack = IoGetCurrentIrpStackLocation(Irp);
            Buffer = MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute);
            ASSERT(Buffer != NULL);
            Length = RasVpnTakePackets(Adapter, Buffer, Stack->Parameters.Read.Length);
            ASSERT(Length != 0);
            Irp->IoStatus.Information = Length;
        }

        InsertTailList(&Done, &Irp->Tail.Overlay.ListEntry);
    }
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);

    while (!IsListEmpty(&Done))
    {
        Entry = RemoveHeadList(&Done);
        IoCompleteRequest(CONTAINING_RECORD(Entry, IRP, Tail.Overlay.ListEntry), IO_NETWORK_INCREMENT);
        ExReleaseRundownProtection(&Adapter->Rundown);
    }
}

static
VOID
NTAPI
RasVpnCancelRead(
    _Inout_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PRASVPN_ADAPTER Adapter = Irp->Tail.Overlay.DriverContext[0];
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    IoReleaseCancelSpinLock(Irp->CancelIrql);
    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    RemoveEntryList(&Irp->Tail.Overlay.ListEntry);
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);
    ExReleaseRundownProtection(&Adapter->Rundown);

    Irp->IoStatus.Status = STATUS_CANCELLED;
    Irp->IoStatus.Information = 0;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
}

/* The adapter a handle is attached to, held against removal */
static
PRASVPN_ADAPTER
RasVpnReferenceAdapter(
    _In_ PFILE_OBJECT FileObject,
    _In_ ULONG64 NetLuid)
{
    PRASVPN_ADAPTER Adapter, Found = NULL;
    PLIST_ENTRY Entry;
    KIRQL OldIrql;

    KeAcquireSpinLock(&RasVpnAdaptersLock, &OldIrql);
    for (Entry = RasVpnAdapters.Flink; Entry != &RasVpnAdapters; Entry = Entry->Flink)
    {
        Adapter = CONTAINING_RECORD(Entry, RASVPN_ADAPTER, ListEntry);
        if (NetLuid ? Adapter->NetLuid == NetLuid : ReadPointerAcquire((PVOID volatile *)&Adapter->Owner) == FileObject)
        {
            if (ExAcquireRundownProtection(&Adapter->Rundown))
                Found = Adapter;
            break;
        }
    }
    KeReleaseSpinLock(&RasVpnAdaptersLock, OldIrql);
    return Found;
}

static
NTSTATUS
RasVpnComplete(
    _In_ PIRP Irp,
    _In_ NTSTATUS Status,
    _In_ ULONG_PTR Information)
{
    Irp->IoStatus.Status = Status;
    Irp->IoStatus.Information = Information;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return Status;
}

static
NTSTATUS
NTAPI
RasVpnCreate(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PSECURITY_SUBJECT_CONTEXT Subject = &Stack->Parameters.Create.SecurityContext->AccessState->SubjectSecurityContext;
    BOOLEAN Allowed;

    UNREFERENCED_PARAMETER(DeviceObject);

    /* Whoever holds the far end sees and forges the traffic of the whole system */
    SeLockSubjectContext(Subject);
    Allowed = SeTokenIsAdmin(SeQuerySubjectContextToken(Subject));
    SeUnlockSubjectContext(Subject);
    return RasVpnComplete(Irp, Allowed ? STATUS_SUCCESS : STATUS_ACCESS_DENIED, 0);
}

static
NTSTATUS
NTAPI
RasVpnCleanup(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PFILE_OBJECT FileObject = IoGetCurrentIrpStackLocation(Irp)->FileObject;
    PRASVPN_ADAPTER Adapter = RasVpnReferenceAdapter(FileObject, 0);
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Adapter)
    {
        KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
        ASSERT(Adapter->Owner == FileObject);
        Adapter->Connected = FALSE;
        Adapter->Head = Adapter->Used = 0;
        WritePointerRelease((PVOID volatile *)&Adapter->Owner, NULL);
        KeReleaseSpinLock(&Adapter->Lock, OldIrql);

        RasVpnServeReads(Adapter, STATUS_CANCELLED);
        RasVpnIndicateLink(Adapter, FALSE, 0);
        ExReleaseRundownProtection(&Adapter->Rundown);
    }

    return RasVpnComplete(Irp, STATUS_SUCCESS, 0);
}

static
NTSTATUS
NTAPI
RasVpnClose(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    UNREFERENCED_PARAMETER(DeviceObject);
    return RasVpnComplete(Irp, STATUS_SUCCESS, 0);
}

static
NTSTATUS
NTAPI
RasVpnRead(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    PRASVPN_ADAPTER Adapter;
    BOOLEAN Queued = FALSE;
    NTSTATUS Status = STATUS_PENDING;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    if (Stack->Parameters.Read.Length < RASVPN_PACKET_SPACE(RASVPN_MAX_PACKET))
        return RasVpnComplete(Irp, STATUS_BUFFER_TOO_SMALL, 0);
    if (!Irp->MdlAddress || !MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute))
        return RasVpnComplete(Irp, STATUS_INSUFFICIENT_RESOURCES, 0);

    Adapter = RasVpnReferenceAdapter(Stack->FileObject, 0);
    if (!Adapter)
        return RasVpnComplete(Irp, STATUS_DEVICE_NOT_CONNECTED, 0);

    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    if (Adapter->Halting || Adapter->Owner != Stack->FileObject || !ExAcquireRundownProtection(&Adapter->Rundown))
    {
        Status = STATUS_DEVICE_NOT_CONNECTED;
    }
    else
    {
        Irp->Tail.Overlay.DriverContext[0] = Adapter;
        IoSetCancelRoutine(Irp, RasVpnCancelRead);
        if (Irp->Cancel && IoSetCancelRoutine(Irp, NULL))
        {
            ExReleaseRundownProtection(&Adapter->Rundown);
            Status = STATUS_CANCELLED;
        }
        else
        {
            /* A cancel routine that already runs waits for the lock and then finds the entry */
            IoMarkIrpPending(Irp);
            InsertTailList(&Adapter->PendingReads, &Irp->Tail.Overlay.ListEntry);
            Queued = TRUE;
        }
    }
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);

    if (!Queued)
    {
        ExReleaseRundownProtection(&Adapter->Rundown);
        return RasVpnComplete(Irp, Status, 0);
    }

    RasVpnServeReads(Adapter, STATUS_SUCCESS);
    ExReleaseRundownProtection(&Adapter->Rundown);
    return STATUS_PENDING;
}

static
NTSTATUS
NTAPI
RasVpnWrite(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG Total = Stack->Parameters.Write.Length;
    ULONG Offset = 0, Length, Count = 0, Bytes = 0, Limit;
    PNET_BUFFER_LIST First = NULL, Last = NULL, Nbl;
    NTSTATUS Status = STATUS_SUCCESS;
    PRASVPN_ADAPTER Adapter;
    PUCHAR Buffer;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    Buffer = Irp->MdlAddress ? MmGetSystemAddressForMdlSafe(Irp->MdlAddress, NormalPagePriority | MdlMappingNoExecute) : NULL;
    if (!Buffer)
        return RasVpnComplete(Irp, Total ? STATUS_INSUFFICIENT_RESOURCES : STATUS_INVALID_PARAMETER, 0);

    Adapter = RasVpnReferenceAdapter(Stack->FileObject, 0);
    if (!Adapter)
        return RasVpnComplete(Irp, STATUS_DEVICE_NOT_CONNECTED, 0);

    if (!ExAcquireRundownProtection(&Adapter->Traffic))
    {
        ExReleaseRundownProtection(&Adapter->Rundown);
        return RasVpnComplete(Irp, STATUS_DEVICE_NOT_READY, 0);
    }

    while (Offset < Total)
    {
        Length = RasVpnNextPacket(Buffer, Total, Offset);
        if (!Length)
        {
            Status = STATUS_INVALID_PARAMETER;
            break;
        }

        Nbl = NdisAllocateNetBufferAndNetBufferList(Adapter->NblPool, 0, 0, Irp->MdlAddress,
                                                    Offset + sizeof(RASVPN_PACKET), Length);
        if (!Nbl)
        {
            Status = STATUS_INSUFFICIENT_RESOURCES;
            break;
        }

        Nbl->SourceHandle = Adapter->MiniportHandle;
        NET_BUFFER_LIST_INFO(Nbl, NetBufferListFrameType) =
            UlongToPtr(RtlUshortByteSwap(Buffer[Offset + sizeof(RASVPN_PACKET)] >> 4 == 6 ? 0x86DD : 0x0800));
        if (Last)
            NET_BUFFER_LIST_NEXT_NBL(Last) = Nbl;
        else
            First = Nbl;
        Last = Nbl;
        Count++;
        Bytes += Length;
        Limit = Total - Offset;
        Offset += min(RASVPN_PACKET_SPACE(Length), Limit);
    }

    /* The packets lie in the caller's buffer, so the system has to copy what it keeps */
    if (First)
    {
        NdisMIndicateReceiveNetBufferLists(Adapter->MiniportHandle, First, NDIS_DEFAULT_PORT_NUMBER, Count,
                                           NDIS_RECEIVE_FLAGS_RESOURCES);
        for (Nbl = First; Nbl; Nbl = Last)
        {
            Last = NET_BUFFER_LIST_NEXT_NBL(Nbl);
            NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
            NdisFreeNetBufferList(Nbl);
        }

        KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
        Adapter->Statistics.ifHCInUcastPkts += Count;
        Adapter->Statistics.ifHCInUcastOctets += Bytes;
        Adapter->Statistics.ifHCInOctets += Bytes;
        KeReleaseSpinLock(&Adapter->Lock, OldIrql);
    }

    ExReleaseRundownProtection(&Adapter->Traffic);
    ExReleaseRundownProtection(&Adapter->Rundown);
    return RasVpnComplete(Irp, Status, NT_SUCCESS(Status) ? Total : 0);
}

static
NTSTATUS
NTAPI
RasVpnDeviceControl(
    _In_ PDEVICE_OBJECT DeviceObject,
    _Inout_ PIRP Irp)
{
    PIO_STACK_LOCATION Stack = IoGetCurrentIrpStackLocation(Irp);
    ULONG Length = Stack->Parameters.DeviceIoControl.InputBufferLength;
    RASVPN_ATTACH Attach;
    RASVPN_LINK Link;
    PRASVPN_ADAPTER Adapter;
    NTSTATUS Status = STATUS_SUCCESS;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(DeviceObject);

    switch (Stack->Parameters.DeviceIoControl.IoControlCode)
    {
        case IOCTL_RASVPN_ATTACH:
            if (Length != sizeof(Attach))
                return RasVpnComplete(Irp, STATUS_INVALID_PARAMETER, 0);
            RtlCopyMemory(&Attach, Irp->AssociatedIrp.SystemBuffer, sizeof(Attach));
            if (!Attach.NetLuid)
                return RasVpnComplete(Irp, STATUS_INVALID_PARAMETER, 0);

            /* One handle, one adapter: two would leave the second one attached when the handle closes */
            Adapter = RasVpnReferenceAdapter(Stack->FileObject, 0);
            if (Adapter)
            {
                ExReleaseRundownProtection(&Adapter->Rundown);
                return RasVpnComplete(Irp, STATUS_INVALID_DEVICE_STATE, 0);
            }

            Adapter = RasVpnReferenceAdapter(NULL, Attach.NetLuid);
            if (!Adapter)
                return RasVpnComplete(Irp, STATUS_NOT_FOUND, 0);

            KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
            if (Adapter->Owner || Adapter->Halting)
                Status = STATUS_SHARING_VIOLATION;
            else
                WritePointerRelease((PVOID volatile *)&Adapter->Owner, Stack->FileObject);
            KeReleaseSpinLock(&Adapter->Lock, OldIrql);
            break;

        case IOCTL_RASVPN_SET_LINK:
            if (Length != sizeof(Link))
                return RasVpnComplete(Irp, STATUS_INVALID_PARAMETER, 0);
            RtlCopyMemory(&Link, Irp->AssociatedIrp.SystemBuffer, sizeof(Link));

            Adapter = RasVpnReferenceAdapter(Stack->FileObject, 0);
            if (!Adapter)
                return RasVpnComplete(Irp, STATUS_DEVICE_NOT_CONNECTED, 0);

            KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
            Adapter->Connected = Link.Connected != 0;
            Adapter->LinkSpeed = Link.BitsPerSecond ? Link.BitsPerSecond : RASVPN_DEFAULT_SPEED;
            if (!Adapter->Connected)
                Adapter->Head = Adapter->Used = 0;
            KeReleaseSpinLock(&Adapter->Lock, OldIrql);
            RasVpnIndicateLink(Adapter, Link.Connected != 0, Adapter->LinkSpeed);
            break;

        default:
            return RasVpnComplete(Irp, STATUS_INVALID_DEVICE_REQUEST, 0);
    }

    ExReleaseRundownProtection(&Adapter->Rundown);
    return RasVpnComplete(Irp, Status, 0);
}

static
VOID
NTAPI
RasVpnSendNetBufferLists(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ NDIS_PORT_NUMBER PortNumber,
    _In_ ULONG SendFlags)
{
    PRASVPN_ADAPTER Adapter = MiniportAdapterContext;
    PNET_BUFFER_LIST Nbl;
    PNET_BUFFER NetBuffer;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(PortNumber);

    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    for (Nbl = NetBufferLists; Nbl; Nbl = NET_BUFFER_LIST_NEXT_NBL(Nbl))
    {
        NET_BUFFER_LIST_STATUS(Nbl) = Adapter->Running ? NDIS_STATUS_SUCCESS : NDIS_STATUS_PAUSED;
        for (NetBuffer = NET_BUFFER_LIST_FIRST_NB(Nbl); NetBuffer; NetBuffer = NET_BUFFER_NEXT_NB(NetBuffer))
        {
            if (Adapter->Running && Adapter->Connected && RasVpnQueuePacket(Adapter, NetBuffer))
            {
                Adapter->Statistics.ifHCOutUcastPkts++;
                Adapter->Statistics.ifHCOutUcastOctets += NET_BUFFER_DATA_LENGTH(NetBuffer);
                Adapter->Statistics.ifHCOutOctets += NET_BUFFER_DATA_LENGTH(NetBuffer);
            }
            else
            {
                Adapter->Statistics.ifOutDiscards++;
            }
        }
    }
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);

    NdisMSendNetBufferListsComplete(Adapter->MiniportHandle, NetBufferLists,
                                    NDIS_TEST_SEND_AT_DISPATCH_LEVEL(SendFlags) ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0);
    RasVpnServeReads(Adapter, STATUS_SUCCESS);
}

static
VOID
NTAPI
RasVpnReturnNetBufferLists(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ ULONG ReturnFlags)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(NetBufferLists);
    UNREFERENCED_PARAMETER(ReturnFlags);
    ASSERTMSG("Received packets are indicated with NDIS_RECEIVE_FLAGS_RESOURCES\n", FALSE);
}

static
VOID
NTAPI
RasVpnCancelSend(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PVOID CancelId)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(CancelId);
}

static
NDIS_STATUS
NTAPI
RasVpnOidRequest(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNDIS_OID_REQUEST Request)
{
    static const CHAR Vendor[] = "LiberNT";
    PRASVPN_ADAPTER Adapter = MiniportAdapterContext;
    const VOID *Data;
    ULONG Value, Length = sizeof(Value);
    NDIS_STATISTICS_INFO Statistics;
    KIRQL OldIrql;

    if (Request->RequestType == NdisRequestSetInformation)
    {
        Length = Request->DATA.SET_INFORMATION.InformationBufferLength;
        switch (Request->DATA.SET_INFORMATION.Oid)
        {
            case OID_GEN_CURRENT_PACKET_FILTER:
            case OID_GEN_CURRENT_LOOKAHEAD:
                if (Length < sizeof(Value))
                {
                    Request->DATA.SET_INFORMATION.BytesNeeded = sizeof(Value);
                    return NDIS_STATUS_INVALID_LENGTH;
                }
                RtlCopyMemory(&Value, Request->DATA.SET_INFORMATION.InformationBuffer, sizeof(Value));
                if (Request->DATA.SET_INFORMATION.Oid == OID_GEN_CURRENT_PACKET_FILTER)
                    Adapter->PacketFilter = Value;
                else
                    Adapter->Lookahead = Value;
                Request->DATA.SET_INFORMATION.BytesRead = sizeof(Value);
                return NDIS_STATUS_SUCCESS;

            case OID_PNP_SET_POWER:
                Request->DATA.SET_INFORMATION.BytesRead = Length;
                return NDIS_STATUS_SUCCESS;

            default:
                return NDIS_STATUS_NOT_SUPPORTED;
        }
    }

    if (Request->RequestType != NdisRequestQueryInformation && Request->RequestType != NdisRequestQueryStatistics)
        return NDIS_STATUS_NOT_SUPPORTED;

    Data = &Value;
    switch (Request->DATA.QUERY_INFORMATION.Oid)
    {
        case OID_GEN_CURRENT_PACKET_FILTER:
            Value = Adapter->PacketFilter;
            break;

        case OID_GEN_CURRENT_LOOKAHEAD:
            Value = Adapter->Lookahead;
            break;

        case OID_GEN_MAXIMUM_TOTAL_SIZE:
        case OID_GEN_TRANSMIT_BLOCK_SIZE:
        case OID_GEN_RECEIVE_BLOCK_SIZE:
            Value = RASVPN_MAX_PACKET;
            break;

        case OID_GEN_TRANSMIT_BUFFER_SPACE:
        case OID_GEN_RECEIVE_BUFFER_SPACE:
            Value = RASVPN_QUEUE_SIZE;
            break;

        case OID_GEN_VENDOR_ID:
            Value = 0xFFFFFF;
            break;

        case OID_GEN_VENDOR_DRIVER_VERSION:
            Value = 0x00010000;
            break;

        case OID_GEN_VENDOR_DESCRIPTION:
            Data = Vendor;
            Length = sizeof(Vendor);
            break;

        case OID_GEN_STATISTICS:
            KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
            Statistics = Adapter->Statistics;
            KeReleaseSpinLock(&Adapter->Lock, OldIrql);
            Statistics.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
            Statistics.Header.Revision = NDIS_STATISTICS_INFO_REVISION_1;
            Statistics.Header.Size = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
            Statistics.SupportedStatistics = NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_RCV |
                                             NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_RCV |
                                             NDIS_STATISTICS_FLAGS_VALID_BYTES_RCV |
                                             NDIS_STATISTICS_FLAGS_VALID_DIRECTED_FRAMES_XMIT |
                                             NDIS_STATISTICS_FLAGS_VALID_DIRECTED_BYTES_XMIT |
                                             NDIS_STATISTICS_FLAGS_VALID_BYTES_XMIT |
                                             NDIS_STATISTICS_FLAGS_VALID_XMIT_DISCARDS;
            Data = &Statistics;
            Length = NDIS_SIZEOF_STATISTICS_INFO_REVISION_1;
            break;

        default:
            return NDIS_STATUS_NOT_SUPPORTED;
    }

    if (Request->DATA.QUERY_INFORMATION.InformationBufferLength < Length)
    {
        Request->DATA.QUERY_INFORMATION.BytesNeeded = Length;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }

    RtlCopyMemory(Request->DATA.QUERY_INFORMATION.InformationBuffer, Data, Length);
    Request->DATA.QUERY_INFORMATION.BytesWritten = Length;
    return NDIS_STATUS_SUCCESS;
}

static
VOID
NTAPI
RasVpnCancelOidRequest(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PVOID RequestId)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(RequestId);
}

static
NDIS_STATUS
RasVpnSetAttributes(
    _In_ PRASVPN_ADAPTER Adapter)
{
    NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES Registration;
    NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES General;
    NDIS_PM_CAPABILITIES Power;
    NDIS_STATUS Status;

    RtlZeroMemory(&Registration, sizeof(Registration));
    Registration.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES;
    Registration.Header.Revision = NDIS_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    Registration.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_REGISTRATION_ATTRIBUTES_REVISION_1;
    Registration.MiniportAdapterContext = Adapter;
    Registration.AttributeFlags = NDIS_MINIPORT_ATTRIBUTES_NO_HALT_ON_SUSPEND | NDIS_MINIPORT_ATTRIBUTES_SURPRISE_REMOVE_OK;
    Registration.InterfaceType = NdisInterfaceInternal;
    Status = NdisMSetMiniportAttributes(Adapter->MiniportHandle, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&Registration);
    if (Status != NDIS_STATUS_SUCCESS)
        return Status;

    RtlZeroMemory(&Power, sizeof(Power));
    Power.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Power.Header.Revision = NDIS_PM_CAPABILITIES_REVISION_1;
    Power.Header.Size = NDIS_SIZEOF_NDIS_PM_CAPABILITIES_REVISION_1;

    RtlZeroMemory(&General, sizeof(General));
    General.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES;
    General.Header.Revision = NDIS_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    General.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_GENERAL_ATTRIBUTES_REVISION_2;
    General.MediaType = NdisMediumIP;
    General.PhysicalMediumType = NdisPhysicalMediumUnspecified;
    General.MtuSize = RASVPN_MTU;
    General.MaxXmitLinkSpeed = RASVPN_DEFAULT_SPEED;
    General.MaxRcvLinkSpeed = RASVPN_DEFAULT_SPEED;
    General.XmitLinkSpeed = NDIS_LINK_SPEED_UNKNOWN;
    General.RcvLinkSpeed = NDIS_LINK_SPEED_UNKNOWN;
    General.MediaConnectState = MediaConnectStateDisconnected;
    General.MediaDuplexState = MediaDuplexStateFull;
    General.LookaheadSize = RASVPN_MAX_PACKET;
    General.MacOptions = NDIS_MAC_OPTION_TRANSFERS_NOT_PEND | NDIS_MAC_OPTION_COPY_LOOKAHEAD_DATA | NDIS_MAC_OPTION_NO_LOOPBACK;
    General.SupportedPacketFilters = NDIS_PACKET_TYPE_DIRECTED | NDIS_PACKET_TYPE_MULTICAST |
                                     NDIS_PACKET_TYPE_ALL_MULTICAST | NDIS_PACKET_TYPE_BROADCAST;
    General.AccessType = NET_IF_ACCESS_POINT_TO_POINT;
    General.DirectionType = NET_IF_DIRECTION_SENDRECEIVE;
    General.ConnectionType = NET_IF_CONNECTION_DEMAND;
    General.IfType = IF_TYPE_PPP;
    General.IfConnectorPresent = FALSE;
    General.SupportedStatistics = NDIS_STATISTICS_XMIT_OK_SUPPORTED | NDIS_STATISTICS_RCV_OK_SUPPORTED;
    General.SupportedOidList = RasVpnOids;
    General.SupportedOidListLength = sizeof(RasVpnOids);
    General.PowerManagementCapabilitiesEx = &Power;
    return NdisMSetMiniportAttributes(Adapter->MiniportHandle, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&General);
}

static
VOID
RasVpnFreeAdapter(
    _In_ PRASVPN_ADAPTER Adapter)
{
    ASSERT(IsListEmpty(&Adapter->PendingReads));
    ASSERT(!Adapter->Running);
    if (Adapter->NblPool)
        NdisFreeNetBufferListPool(Adapter->NblPool);
    if (Adapter->Queue)
        ExFreePoolWithTag(Adapter->Queue, RASVPN_TAG);
    ExFreePoolWithTag(Adapter, RASVPN_TAG);
}

static
NDIS_STATUS
NTAPI
RasVpnInitializeEx(
    _In_ NDIS_HANDLE NdisMiniportHandle,
    _In_ NDIS_HANDLE MiniportDriverContext,
    _In_ PNDIS_MINIPORT_INIT_PARAMETERS Parameters)
{
    NET_BUFFER_LIST_POOL_PARAMETERS Pool;
    PRASVPN_ADAPTER Adapter;
    NDIS_STATUS Status;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(MiniportDriverContext);

    Adapter = ExAllocatePoolZero(NonPagedPoolNx, sizeof(*Adapter), RASVPN_TAG);
    if (!Adapter)
        return NDIS_STATUS_RESOURCES;

    Adapter->MiniportHandle = NdisMiniportHandle;
    Adapter->NetLuid = Parameters->NetLuid.Value;
    Adapter->Lookahead = RASVPN_MAX_PACKET;
    ExInitializeRundownProtection(&Adapter->Rundown);
    ExInitializeRundownProtection(&Adapter->Traffic);
    ExWaitForRundownProtectionRelease(&Adapter->Traffic);
    ExRundownCompleted(&Adapter->Traffic);
    KeInitializeSpinLock(&Adapter->Lock);
    InitializeListHead(&Adapter->PendingReads);
    ASSERT(Adapter->NetLuid != 0);

    RtlZeroMemory(&Pool, sizeof(Pool));
    Pool.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Pool.Header.Revision = NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    Pool.Header.Size = NDIS_SIZEOF_NET_BUFFER_LIST_POOL_PARAMETERS_REVISION_1;
    Pool.ProtocolId = NDIS_PROTOCOL_ID_DEFAULT;
    Pool.fAllocateNetBuffer = TRUE;
    Pool.PoolTag = RASVPN_TAG;
    Adapter->NblPool = NdisAllocateNetBufferListPool(NdisMiniportHandle, &Pool);
    Adapter->Queue = ExAllocatePoolZero(NonPagedPoolNx, RASVPN_QUEUE_SIZE, RASVPN_TAG);
    Status = Adapter->NblPool && Adapter->Queue ? RasVpnSetAttributes(Adapter) : NDIS_STATUS_RESOURCES;
    if (Status != NDIS_STATUS_SUCCESS)
    {
        RasVpnFreeAdapter(Adapter);
        return Status;
    }

    KeAcquireSpinLock(&RasVpnAdaptersLock, &OldIrql);
    InsertTailList(&RasVpnAdapters, &Adapter->ListEntry);
    KeReleaseSpinLock(&RasVpnAdaptersLock, OldIrql);
    return NDIS_STATUS_SUCCESS;
}

static
VOID
NTAPI
RasVpnHaltEx(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ NDIS_HALT_ACTION HaltAction)
{
    PRASVPN_ADAPTER Adapter = MiniportAdapterContext;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(HaltAction);

    KeAcquireSpinLock(&RasVpnAdaptersLock, &OldIrql);
    RemoveEntryList(&Adapter->ListEntry);
    KeReleaseSpinLock(&RasVpnAdaptersLock, OldIrql);

    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    ASSERT(!Adapter->Running);
    Adapter->Halting = TRUE;
    Adapter->Connected = FALSE;
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);

    /* No read is queued once Halting is seen, so the reads failed here are the last ones */
    RasVpnServeReads(Adapter, STATUS_DEVICE_NOT_CONNECTED);
    ExWaitForRundownProtectionRelease(&Adapter->Rundown);
    RasVpnFreeAdapter(Adapter);
}

static
NDIS_STATUS
NTAPI
RasVpnPauseEx(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNDIS_MINIPORT_PAUSE_PARAMETERS Parameters)
{
    PRASVPN_ADAPTER Adapter = MiniportAdapterContext;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(Parameters);

    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    ASSERT(Adapter->Running);
    Adapter->Running = FALSE;
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);

    ExWaitForRundownProtectionRelease(&Adapter->Traffic);
    ExRundownCompleted(&Adapter->Traffic);
    return NDIS_STATUS_SUCCESS;
}

static
NDIS_STATUS
NTAPI
RasVpnRestartEx(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNDIS_MINIPORT_RESTART_PARAMETERS Parameters)
{
    PRASVPN_ADAPTER Adapter = MiniportAdapterContext;
    KIRQL OldIrql;

    UNREFERENCED_PARAMETER(Parameters);

    KeAcquireSpinLock(&Adapter->Lock, &OldIrql);
    ASSERT(!Adapter->Running);
    Adapter->Running = TRUE;
    KeReleaseSpinLock(&Adapter->Lock, OldIrql);
    ExReInitializeRundownProtection(&Adapter->Traffic);
    return NDIS_STATUS_SUCCESS;
}

static
VOID
NTAPI
RasVpnShutdownEx(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ NDIS_SHUTDOWN_ACTION ShutdownAction)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(ShutdownAction);
}

static
VOID
NTAPI
RasVpnDevicePnPEvent(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNET_DEVICE_PNP_EVENT Event)
{
    UNREFERENCED_PARAMETER(MiniportAdapterContext);
    UNREFERENCED_PARAMETER(Event);
}

static
VOID
NTAPI
RasVpnUnload(
    _In_ PDRIVER_OBJECT DriverObject)
{
    UNREFERENCED_PARAMETER(DriverObject);

    ASSERT(IsListEmpty(&RasVpnAdapters));
    if (RasVpnControlDevice)
        NdisDeregisterDeviceEx(RasVpnControlDevice);
    NdisMDeregisterMiniportDriver(RasVpnDriver);
}

NTSTATUS
NTAPI
DriverEntry(
    _In_ PDRIVER_OBJECT DriverObject,
    _In_ PUNICODE_STRING RegistryPath)
{
    static UNICODE_STRING DeviceName = RTL_CONSTANT_STRING(L"\\Device\\LiberNTRasVpn");
    static UNICODE_STRING LinkName = RTL_CONSTANT_STRING(L"\\DosDevices\\LiberNTRasVpn");
    PDRIVER_DISPATCH Dispatch[IRP_MJ_MAXIMUM_FUNCTION + 1];
    NDIS_MINIPORT_DRIVER_CHARACTERISTICS Characteristics;
    NDIS_DEVICE_OBJECT_ATTRIBUTES Attributes;
    NDIS_STATUS Status;

    InitializeListHead(&RasVpnAdapters);
    KeInitializeSpinLock(&RasVpnAdaptersLock);

    RtlZeroMemory(&Characteristics, sizeof(Characteristics));
    Characteristics.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_DRIVER_CHARACTERISTICS;
    Characteristics.Header.Revision = NDIS_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    Characteristics.Header.Size = NDIS_SIZEOF_MINIPORT_DRIVER_CHARACTERISTICS_REVISION_2;
    Characteristics.MajorNdisVersion = 6;
    Characteristics.MinorNdisVersion = 20;
    Characteristics.MajorDriverVersion = 1;
    Characteristics.InitializeHandlerEx = RasVpnInitializeEx;
    Characteristics.HaltHandlerEx = RasVpnHaltEx;
    Characteristics.UnloadHandler = RasVpnUnload;
    Characteristics.PauseHandler = RasVpnPauseEx;
    Characteristics.RestartHandler = RasVpnRestartEx;
    Characteristics.OidRequestHandler = RasVpnOidRequest;
    Characteristics.SendNetBufferListsHandler = RasVpnSendNetBufferLists;
    Characteristics.ReturnNetBufferListsHandler = RasVpnReturnNetBufferLists;
    Characteristics.CancelSendHandler = RasVpnCancelSend;
    Characteristics.DevicePnPEventNotifyHandler = RasVpnDevicePnPEvent;
    Characteristics.ShutdownHandlerEx = RasVpnShutdownEx;
    Characteristics.CancelOidRequestHandler = RasVpnCancelOidRequest;
    Status = NdisMRegisterMiniportDriver(DriverObject, RegistryPath, NULL, &Characteristics, &RasVpnDriver);
    if (Status != NDIS_STATUS_SUCCESS)
        return Status;

    RtlZeroMemory(Dispatch, sizeof(Dispatch));
    Dispatch[IRP_MJ_CREATE] = RasVpnCreate;
    Dispatch[IRP_MJ_CLEANUP] = RasVpnCleanup;
    Dispatch[IRP_MJ_CLOSE] = RasVpnClose;
    Dispatch[IRP_MJ_READ] = RasVpnRead;
    Dispatch[IRP_MJ_WRITE] = RasVpnWrite;
    Dispatch[IRP_MJ_DEVICE_CONTROL] = RasVpnDeviceControl;

    RtlZeroMemory(&Attributes, sizeof(Attributes));
    Attributes.Header.Type = NDIS_OBJECT_TYPE_DEVICE_OBJECT_ATTRIBUTES;
    Attributes.Header.Revision = NDIS_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    Attributes.Header.Size = NDIS_SIZEOF_DEVICE_OBJECT_ATTRIBUTES_REVISION_1;
    Attributes.DeviceName = &DeviceName;
    Attributes.SymbolicName = &LinkName;
    Attributes.MajorFunctions = Dispatch;
    Status = NdisRegisterDeviceEx(RasVpnDriver, &Attributes, &RasVpnDeviceObject, &RasVpnControlDevice);
    if (Status != NDIS_STATUS_SUCCESS)
    {
        DPRINT1("The control device could not be created: 0x%08x\n", Status);
        NdisMDeregisterMiniportDriver(RasVpnDriver);
        return Status;
    }

    RasVpnDeviceObject->Flags |= DO_DIRECT_IO;
    RasVpnDeviceObject->Flags &= ~DO_DEVICE_INITIALIZING;
    return STATUS_SUCCESS;
}
