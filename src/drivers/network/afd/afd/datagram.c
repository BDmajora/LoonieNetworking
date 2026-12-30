/*
 * PROJECT:     LiberNT Ancillary Function Driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Received datagrams: the transport hands them over, a socket keeps one receive buffer of them
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "afd.h"

#define AFD_CMSG32_SPACE(Length) (AFD_CMSG32_HEADER_LENGTH + (((Length) + sizeof(ULONG) - 1) & ~(sizeof(ULONG) - 1)))

static UINT
AfdCopyControlData(PUCHAR Destination, UINT DestinationLength,
                   const UCHAR *Source, UINT SourceLength, BOOLEAN Is32Bit)
{
    const TDI_CMSGHDR *Header;
    SIZE_T DataLength;
    UINT Offset, Required = 0, Written = 0;
    BOOLEAN Copy;

    for (Offset = 0; Offset + TDI_CMSG_LEN(0) <= SourceLength; Offset += TDI_CMSG_SPACE(DataLength))
    {
        Header = (const TDI_CMSGHDR *)(Source + Offset);
        if (Header->cmsg_len < TDI_CMSG_LEN(0) || Header->cmsg_len > SourceLength - Offset)
            break;
        DataLength = Header->cmsg_len - TDI_CMSG_LEN(0);
        Required += Is32Bit ? AFD_CMSG32_SPACE(DataLength) : TDI_CMSG_SPACE(DataLength);
    }

    Copy = Destination && Required && Required <= DestinationLength;
    for (Offset = 0; Copy && Written < Required; Offset += TDI_CMSG_SPACE(DataLength))
    {
        Header = (const TDI_CMSGHDR *)(Source + Offset);
        DataLength = Header->cmsg_len - TDI_CMSG_LEN(0);
        if (Is32Bit)
        {
            ULONG Header32[3];

            Header32[0] = (ULONG)(AFD_CMSG32_HEADER_LENGTH + DataLength);
            Header32[1] = (ULONG)Header->cmsg_level;
            Header32[2] = (ULONG)Header->cmsg_type;
            RtlZeroMemory(Destination + Written, AFD_CMSG32_SPACE(DataLength));
            RtlCopyMemory(Destination + Written, Header32, sizeof(Header32));
            RtlCopyMemory(Destination + Written + AFD_CMSG32_HEADER_LENGTH, TDI_CMSG_DATA(Header), DataLength);
            Written += AFD_CMSG32_SPACE(DataLength);
        }
        else
        {
            RtlCopyMemory(Destination + Written, Header, TDI_CMSG_SPACE(DataLength));
            Written += TDI_CMSG_SPACE(DataLength);
        }
    }

    return Required;
}

static NTSTATUS NTAPI
SatisfyPacketRecvRequest( PAFD_FCB FCB, PIRP Irp,
                         PAFD_STORED_DATAGRAM DatagramRecv,
                         PUINT TotalBytesCopied ) {
    NTSTATUS Status = STATUS_SUCCESS;
    PIO_STACK_LOCATION IrpSp = IoGetCurrentIrpStackLocation( Irp );
    PAFD_RECV_INFO RecvReq =
    GetLockedData(Irp, IrpSp);
    UINT i, BytesToCopy, BytesAvailable = DatagramRecv->Len, AddrLen;
    UINT ControlLength = 0;
    ULONG MsgFlags = 0;
    PAFD_MAPBUF Map;
    BOOLEAN ExtraBuffers = CheckUnlockExtraBuffers(FCB, IrpSp);
    BOOLEAN Message = ExtraBuffers && AfdIsRecvMsgRequest(Irp, IrpSp);

    Map = (PAFD_MAPBUF)(RecvReq->BufferArray +
                        RecvReq->BufferCount +
                        (ExtraBuffers ? EXTRA_LOCK_BUFFERS : 0));

    /* The address and its length follow all of the caller's data buffers. */
    i = RecvReq->BufferCount;
    if (ExtraBuffers && Map[i].Mdl && Map[i + 1].Mdl)
    {
        AddrLen = MIN(DatagramRecv->Address->Address->AddressLength + sizeof(USHORT),
                      RecvReq->BufferArray[i].len);
        Map[i].BufferAddress = MmMapLockedPages(Map[i].Mdl, KernelMode);
        RtlCopyMemory(Map[i].BufferAddress, &DatagramRecv->Address->Address->AddressType, AddrLen);
        MmUnmapLockedPages(Map[i].BufferAddress, Map[i].Mdl);

        Map[i + 1].BufferAddress = MmMapLockedPages(Map[i + 1].Mdl, KernelMode);
        *(PINT)Map[i + 1].BufferAddress = AddrLen;
        MmUnmapLockedPages(Map[i + 1].BufferAddress, Map[i + 1].Mdl);
    }

    *TotalBytesCopied = 0;
    for (i = 0; i < RecvReq->BufferCount && BytesAvailable; ++i)
    {
        if (!Map[i].Mdl) continue;

        BytesToCopy = MIN(RecvReq->BufferArray[i].len, BytesAvailable);
        Map[i].BufferAddress = MmMapLockedPages(Map[i].Mdl, KernelMode);
        RtlCopyMemory(Map[i].BufferAddress, DatagramRecv->Buffer + *TotalBytesCopied, BytesToCopy);
        MmUnmapLockedPages(Map[i].BufferAddress, Map[i].Mdl);

        *TotalBytesCopied += BytesToCopy;
        BytesAvailable -= BytesToCopy;
    }

    if (*TotalBytesCopied != DatagramRecv->Len)
        MsgFlags |= MSG_TRUNC;

    i = RecvReq->BufferCount;
    if (Message && Map[i + 3].Mdl && Map[i + 4].Mdl)
    {
        PUCHAR ControlBuffer = NULL;

        if (Map[i + 2].Mdl)
            ControlBuffer = MmMapLockedPages(Map[i + 2].Mdl, KernelMode);
        ControlLength = AfdCopyControlData(ControlBuffer,
                                           ControlBuffer ? RecvReq->BufferArray[i + 2].len : 0,
                                           DatagramRecv->Control,
                                           DatagramRecv->ControlLen,
                                           AfdIs32bitIoctl(Irp));
        if (ControlBuffer)
            MmUnmapLockedPages(ControlBuffer, Map[i + 2].Mdl);
        if (ControlLength > (ControlBuffer ? RecvReq->BufferArray[i + 2].len : 0))
            MsgFlags |= MSG_CTRUNC;

        Map[i + 3].BufferAddress = MmMapLockedPages(Map[i + 3].Mdl, KernelMode);
        *(PULONG)Map[i + 3].BufferAddress = ControlLength;
        MmUnmapLockedPages(Map[i + 3].BufferAddress, Map[i + 3].Mdl);

        Map[i + 4].BufferAddress = MmMapLockedPages(Map[i + 4].Mdl, KernelMode);
        *(PULONG)Map[i + 4].BufferAddress = MsgFlags;
        MmUnmapLockedPages(Map[i + 4].BufferAddress, Map[i + 4].Mdl);
    }

    if (DatagramRecv->Status != STATUS_SUCCESS)
    {
        /* This entry reports a datagram the socket sent and nobody took */
        Status = Irp->IoStatus.Status = DatagramRecv->Status;
    }
    else if (!(MsgFlags & (MSG_TRUNC | MSG_CTRUNC)))
    {
        /* We copied the whole datagram */
        Status = Irp->IoStatus.Status = STATUS_SUCCESS;
    }
    else
    {
        /* We only copied part of the datagram */
        Status = Irp->IoStatus.Status = STATUS_BUFFER_OVERFLOW;
    }

    Irp->IoStatus.Information = *TotalBytesCopied;

    AFD_DbgPrint(MID_TRACE,("Done\n"));

    return Status;
}

static
BOOLEAN
AfdIsFromConnectedPeer(
    _In_ PTRANSPORT_ADDRESS Peer,
    _In_ PTRANSPORT_ADDRESS From)
{
    PTA_ADDRESS PeerAddress = &Peer->Address[0];
    PTA_ADDRESS FromAddress = &From->Address[0];
    PTDI_ADDRESS_IP PeerIp, FromIp;

    if (Peer->TAAddressCount == 0)
        return TRUE;
    if (PeerAddress->AddressType != TDI_ADDRESS_TYPE_IP)
    {
        return PeerAddress->AddressType == FromAddress->AddressType &&
               PeerAddress->AddressLength == FromAddress->AddressLength &&
               RtlEqualMemory(PeerAddress->Address, FromAddress->Address, PeerAddress->AddressLength);
    }

    PeerIp = (PTDI_ADDRESS_IP)PeerAddress->Address;
    if (FromAddress->AddressType != TDI_ADDRESS_TYPE_IP)
        return FALSE;

    FromIp = (PTDI_ADDRESS_IP)FromAddress->Address;
    return PeerIp->in_addr == FromIp->in_addr && PeerIp->sin_port == FromIp->sin_port;
}

/* The socket lock orders the readers; the queue lock only guards the list against the transport */
static PAFD_STORED_DATAGRAM
AfdFirstDatagram(PAFD_FCB FCB)
{
    PAFD_STORED_DATAGRAM Datagram = NULL;
    KIRQL OldIrql;

    KeAcquireSpinLock(&FCB->DatagramLock, &OldIrql);
    if (!IsListEmpty(&FCB->DatagramList))
        Datagram = CONTAINING_RECORD(FCB->DatagramList.Flink, AFD_STORED_DATAGRAM, ListEntry);
    ASSERT(Datagram || !FCB->Recv.Content);
    KeReleaseSpinLock(&FCB->DatagramLock, OldIrql);
    return Datagram;
}

static VOID
AfdRemoveDatagram(PAFD_FCB FCB, PAFD_STORED_DATAGRAM Datagram)
{
    KIRQL OldIrql;

    KeAcquireSpinLock(&FCB->DatagramLock, &OldIrql);
    ASSERT(FCB->DatagramList.Flink == &Datagram->ListEntry);
    ASSERT(FCB->Recv.Content >= Datagram->Len);
    RemoveEntryList(&Datagram->ListEntry);
    ASSERT(FCB->DatagramCharge >= max(Datagram->Len, 1));
    FCB->Recv.Content -= Datagram->Len;
    FCB->DatagramCharge -= max(Datagram->Len, 1);
    KeReleaseSpinLock(&FCB->DatagramLock, OldIrql);
    ExFreePoolWithTag(Datagram, TAG_AFD_STORED_DATAGRAM);
}

VOID
AfdDiscardDatagrams(PAFD_FCB FCB)
{
    PAFD_STORED_DATAGRAM Datagram;

    ASSERT(FCB->Flags & AFD_ENDPOINT_CONNECTIONLESS);
    while ((Datagram = AfdFirstDatagram(FCB)) != NULL)
        AfdRemoveDatagram(FCB, Datagram);
}

VOID
AfdSetPeerAddress(PAFD_FCB FCB, PTRANSPORT_ADDRESS Address)
{
    PTRANSPORT_ADDRESS Previous;
    KIRQL OldIrql;

    KeAcquireSpinLock(&FCB->DatagramLock, &OldIrql);
    Previous = FCB->RemoteAddress;
    FCB->RemoteAddress = Address;
    KeReleaseSpinLock(&FCB->DatagramLock, OldIrql);
    if (Previous)
        ExFreePoolWithTag(Previous, TAG_AFD_TRANSPORT_ADDRESS);
}

static VOID
AfdUpdateDatagramPoll(PAFD_FCB FCB)
{
    PAFD_STORED_DATAGRAM Datagram = AfdFirstDatagram(FCB);

    if (Datagram)
    {
        FCB->PollState |= AFD_EVENT_RECEIVE;
        FCB->PollStatus[FD_READ_BIT] = Datagram->Status;
        PollReeval(FCB->DeviceExt, FCB->FileObject);
    }
    else
    {
        FCB->PollState &= ~AFD_EVENT_RECEIVE;
    }
}

static VOID
AfdSatisfyDatagramRequests(PAFD_FCB FCB)
{
    PAFD_STORED_DATAGRAM Datagram;
    PIO_STACK_LOCATION IrpSp;
    PAFD_RECV_INFO RecvReq;
    NTSTATUS Status;
    PIRP Irp;

    if (FCB->SharedData.State == SOCKET_STATE_CLOSED || FCB->TdiReceiveClosed)
    {
        AfdDiscardDatagrams(FCB);
        return;
    }

    while (!IsListEmpty(&FCB->PendingIrpList[FUNCTION_RECV]) && (Datagram = AfdFirstDatagram(FCB)) != NULL)
    {
        Irp = CONTAINING_RECORD(RemoveHeadList(&FCB->PendingIrpList[FUNCTION_RECV]), IRP, Tail.Overlay.ListEntry);
        IrpSp = IoGetCurrentIrpStackLocation(Irp);
        RecvReq = GetLockedData(Irp, IrpSp);

        Status = SatisfyPacketRecvRequest(FCB, Irp, Datagram, (PUINT)&Irp->IoStatus.Information);
        if (!(RecvReq->TdiFlags & TDI_RECEIVE_PEEK))
            AfdRemoveDatagram(FCB, Datagram);

        UnlockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, CheckUnlockExtraBuffers(FCB, IrpSp));
        if (Irp->MdlAddress)
            UnlockRequest(Irp, IrpSp);
        (void)IoSetCancelRoutine(Irp, NULL);
        Irp->IoStatus.Status = Status;
        IoCompleteRequest(Irp, IO_NETWORK_INCREMENT);
    }

    AfdUpdateDatagramPoll(FCB);
}

/* Whoever finds the socket locked leaves the work to the holder, which looks for it after it unlocks */
VOID
AfdRunDatagramDelivery(PAFD_FCB FCB)
{
    LARGE_INTEGER NoWait;

    ASSERT(KeGetCurrentIrql() <= APC_LEVEL);
    NoWait.QuadPart = 0;
    while (ReadAcquire(&FCB->DatagramsArrived))
    {
        if (KeReadStateMutex(&FCB->Mutex) != 1 ||
            KeWaitForSingleObject(&FCB->Mutex, Executive, KernelMode, FALSE, &NoWait) != STATUS_SUCCESS)
        {
            return;
        }
        if (InterlockedExchange(&FCB->DatagramsArrived, 0))
            AfdSatisfyDatagramRequests(FCB);
        KeReleaseMutex(&FCB->Mutex, FALSE);
        KeMemoryBarrier();
    }
}

static VOID NTAPI
AfdDatagramWorker(PDEVICE_OBJECT DeviceObject, PVOID Context)
{
    PAFD_FCB FCB = Context;

    UNREFERENCED_PARAMETER(DeviceObject);

    InterlockedExchange(&FCB->DatagramWorkQueued, 0);
    AfdRunDatagramDelivery(FCB);
    ExReleaseRundownProtection(&FCB->DatagramRundown);
}

VOID
AfdDeliverDatagrams(PAFD_FCB FCB)
{
    if (KeGetCurrentIrql() <= APC_LEVEL)
    {
        AfdRunDatagramDelivery(FCB);
        return;
    }

    if (InterlockedExchange(&FCB->DatagramWorkQueued, 1))
        return;
    if (!ExAcquireRundownProtection(&FCB->DatagramRundown))
        return;
    IoQueueWorkItem(FCB->ReceiveWorkItem, AfdDatagramWorker, CriticalWorkQueue, FCB);
}

static BOOLEAN
AfdKeepsDatagram(PAFD_FCB FCB, NTSTATUS Status, PTRANSPORT_ADDRESS From)
{
    if (FCB->RemoteAddress && !AfdIsFromConnectedPeer(FCB->RemoteAddress, From))
        return FALSE;
    if (IsListEmpty(&FCB->DatagramList))
        return TRUE;

    /* One queued report is enough to fail the next receive */
    if (Status != STATUS_SUCCESS &&
        CONTAINING_RECORD(FCB->DatagramList.Blink, AFD_STORED_DATAGRAM, ListEntry)->Status != STATUS_SUCCESS)
    {
        return FALSE;
    }
    return FCB->DatagramCharge < FCB->Recv.Size;
}

static VOID
AfdQueueDatagram(PAFD_FCB FCB, NTSTATUS Status, PTRANSPORT_ADDRESS From, ULONG FromLength,
                 PVOID Control, ULONG ControlLength, PVOID Data, ULONG Length)
{
    PAFD_STORED_DATAGRAM Datagram;
    SIZE_T ControlOffset, AddressOffset;
    KIRQL OldIrql;
    BOOLEAN Keep;

    if (FCB->TdiReceiveClosed || FCB->SharedData.State == SOCKET_STATE_CLOSED ||
        !TaIsValidTransportAddress(From, FromLength))
    {
        return;
    }

    KeAcquireSpinLock(&FCB->DatagramLock, &OldIrql);
    Keep = AfdKeepsDatagram(FCB, Status, From);
    KeReleaseSpinLock(&FCB->DatagramLock, OldIrql);
    if (!Keep)
        return;

    ControlOffset = ALIGN_UP_BY(FIELD_OFFSET(AFD_STORED_DATAGRAM, Buffer) + (SIZE_T)Length, MAX_NATURAL_ALIGNMENT);
    AddressOffset = ALIGN_UP_BY(ControlOffset + ControlLength, MAX_NATURAL_ALIGNMENT);
    Datagram = ExAllocatePoolWithTag(NonPagedPool, AddressOffset + FromLength, TAG_AFD_STORED_DATAGRAM);
    if (!Datagram)
        return;

    Datagram->Status = Status;
    Datagram->Len = Length;
    Datagram->Control = (PUCHAR)Datagram + ControlOffset;
    Datagram->ControlLen = ControlLength;
    Datagram->Address = (PTRANSPORT_ADDRESS)((PUCHAR)Datagram + AddressOffset);
    RtlCopyMemory(Datagram->Buffer, Data, Length);
    RtlCopyMemory(Datagram->Control, Control, ControlLength);
    RtlCopyMemory(Datagram->Address, From, FromLength);

    KeAcquireSpinLock(&FCB->DatagramLock, &OldIrql);
    Keep = AfdKeepsDatagram(FCB, Status, From);
    if (Keep)
    {
        ASSERT(FCB->DatagramCharge <= MAXULONG - max(Length, 1));
        InsertTailList(&FCB->DatagramList, &Datagram->ListEntry);
        FCB->Recv.Content += Length;
        FCB->DatagramCharge += max(Length, 1);
    }
    KeReleaseSpinLock(&FCB->DatagramLock, OldIrql);
    if (!Keep)
    {
        ExFreePoolWithTag(Datagram, TAG_AFD_STORED_DATAGRAM);
        return;
    }

    InterlockedExchange(&FCB->DatagramsArrived, 1);
    AfdDeliverDatagrams(FCB);
}

static NTSTATUS NTAPI
AfdDatagramHandler(
    _In_opt_ PVOID TdiEventContext,
    _In_ LONG SourceAddressLength,
    _In_reads_bytes_(SourceAddressLength) PVOID SourceAddress,
    _In_ LONG OptionsLength,
    _In_reads_bytes_opt_(OptionsLength) PVOID Options,
    _In_ ULONG ReceiveDatagramFlags,
    _In_ ULONG BytesIndicated,
    _In_ ULONG BytesAvailable,
    _Out_ ULONG *BytesTaken,
    _In_ PVOID Tsdu,
    _Out_opt_ PIRP *IoRequestPacket)
{
    UNREFERENCED_PARAMETER(IoRequestPacket);

    ASSERT(KeGetCurrentIrql() <= DISPATCH_LEVEL);
    ASSERT(ReceiveDatagramFlags & TDI_RECEIVE_ENTIRE_MESSAGE);
    ASSERT(BytesIndicated == BytesAvailable);
    ASSERT(OptionsLength == 0 || Options != NULL);

    AfdQueueDatagram(TdiEventContext, STATUS_SUCCESS, SourceAddress, SourceAddressLength,
                     Options, OptionsLength, Tsdu, BytesIndicated);
    *BytesTaken = BytesAvailable;
    return STATUS_SUCCESS;
}

/* The buffer is the transport address the lost datagram went to */
static NTSTATUS NTAPI
AfdDatagramErrorHandler(
    _In_opt_ PVOID TdiEventContext,
    _In_ NTSTATUS Status,
    _In_ PVOID Buffer)
{
    PTRANSPORT_ADDRESS Address = Buffer;

    ASSERT(!NT_SUCCESS(Status));
    ASSERT(Address != NULL);
    ASSERT(Address->TAAddressCount == 1);

    if (Status == STATUS_PORT_UNREACHABLE)
    {
        AfdQueueDatagram(TdiEventContext, Status, Address,
                         FIELD_OFFSET(TRANSPORT_ADDRESS, Address[0].Address) + Address->Address[0].AddressLength,
                         NULL, 0, NULL, 0);
    }
    return STATUS_SUCCESS;
}

NTSTATUS
AfdStartDatagramReceive(PAFD_FCB FCB)
{
    NTSTATUS Status;

    ASSERT(FCB->Flags & AFD_ENDPOINT_CONNECTIONLESS);
    ASSERT(FCB->AddressFile.Object != NULL);

    Status = TdiSetEventHandler(FCB->AddressFile.Object, TDI_EVENT_ERROR_EX, AfdDatagramErrorHandler, FCB);
    if (!NT_SUCCESS(Status))
        return Status;
    return TdiSetEventHandler(FCB->AddressFile.Object, TDI_EVENT_RECEIVE_DATAGRAM, AfdDatagramHandler, FCB);
}

/* The transport is done with its handlers when this returns */
VOID
AfdStopDatagramReceive(PAFD_FCB FCB)
{
    if (!(FCB->Flags & AFD_ENDPOINT_CONNECTIONLESS) || !FCB->AddressFile.Object)
        return;
    (void)TdiSetEventHandler(FCB->AddressFile.Object, TDI_EVENT_RECEIVE_DATAGRAM, NULL, NULL);
    (void)TdiSetEventHandler(FCB->AddressFile.Object, TDI_EVENT_ERROR_EX, NULL, NULL);
}

NTSTATUS
AfdReceiveQueuedDatagram(PAFD_FCB FCB, PIRP Irp, PAFD_RECV_INFO RecvReq, BOOLEAN ExtraBuffers)
{
    PAFD_STORED_DATAGRAM Datagram;
    NTSTATUS Status;

    if (FCB->TdiReceiveClosed)
    {
        UnlockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, ExtraBuffers);
        return UnlockAndMaybeComplete(FCB, STATUS_END_OF_FILE, Irp, 0);
    }

    Datagram = AfdFirstDatagram(FCB);
    if (Datagram)
    {
        Status = SatisfyPacketRecvRequest(FCB, Irp, Datagram, (PUINT)&Irp->IoStatus.Information);
        if (!(RecvReq->TdiFlags & TDI_RECEIVE_PEEK))
            AfdRemoveDatagram(FCB, Datagram);
        AfdUpdateDatagramPoll(FCB);
        UnlockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, ExtraBuffers);
        return UnlockAndMaybeComplete(FCB, Status, Irp, Irp->IoStatus.Information);
    }

    FCB->PollState &= ~AFD_EVENT_RECEIVE;
    if (!(RecvReq->AfdFlags & AFD_OVERLAPPED) && ((RecvReq->AfdFlags & AFD_IMMEDIATE) || FCB->NonBlocking))
    {
        UnlockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, ExtraBuffers);
        return UnlockAndMaybeComplete(FCB, STATUS_CANT_WAIT, Irp, 0);
    }
    return LeaveIrpUntilLater(FCB, Irp, FUNCTION_RECV);
}

NTSTATUS NTAPI
AfdPacketSocketReadData(PDEVICE_OBJECT DeviceObject, PIRP Irp,
                        PIO_STACK_LOCATION IrpSp ) {
    PFILE_OBJECT FileObject = IrpSp->FileObject;
    PAFD_FCB FCB = FileObject->FsContext;
    PAFD_RECV_INFO_UDP RecvReq;
    KPROCESSOR_MODE LockMode;

    UNREFERENCED_PARAMETER(DeviceObject);

    AFD_DbgPrint(MID_TRACE,("Called on %p\n", FCB));

    if( !SocketAcquireStateLock( FCB ) ) return LostSocket( Irp );

    FCB->EventSelectDisabled &= ~AFD_EVENT_RECEIVE;

    /* Check that the socket is bound */
    if( FCB->SharedData.State != SOCKET_STATE_BOUND )
    {
        AFD_DbgPrint(MIN_TRACE,("Invalid socket state\n"));
        return UnlockAndMaybeComplete(FCB, STATUS_INVALID_PARAMETER, Irp, 0);
    }

    if (FCB->TdiReceiveClosed)
    {
        AFD_DbgPrint(MIN_TRACE,("Receive closed\n"));
        return UnlockAndMaybeComplete(FCB, STATUS_END_OF_FILE, Irp, 0);
    }

    if( !(RecvReq = LockRequest( Irp, IrpSp, FALSE, &LockMode )) )
        return UnlockAndMaybeComplete(FCB, STATUS_NO_MEMORY, Irp, 0);

    AFD_DbgPrint(MID_TRACE,("Recv flags %x\n", RecvReq->AfdFlags));

    RecvReq->BufferArray = LockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, RecvReq->Address, RecvReq->AddressLength, TRUE, TRUE, LockMode, AfdIs32bitIoctl(Irp));

    if( !RecvReq->BufferArray ) { /* access violation in userspace */
        return UnlockAndMaybeComplete(FCB, STATUS_ACCESS_VIOLATION, Irp, 0);
    }

    if (AfdIsRecvMsgRequest(Irp, IrpSp) &&
        !AfdLockMessageBuffers(RecvReq->BufferArray, RecvReq->BufferCount, (PAFD_RECV_MSG_INFO)RecvReq, LockMode))
    {
        UnlockBuffers(RecvReq->BufferArray, RecvReq->BufferCount, TRUE);
        return UnlockAndMaybeComplete(FCB, STATUS_ACCESS_VIOLATION, Irp, 0);
    }

    return AfdReceiveQueuedDatagram(FCB, Irp, (PAFD_RECV_INFO)RecvReq, TRUE);
}
