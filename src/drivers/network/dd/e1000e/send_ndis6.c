/*
 * PROJECT:     LiberNT Intel PRO/1000 Driver
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     NDIS 6.x NET_BUFFER_LIST transmit path
 * COPYRIGHT:       2026 Ahmed ARIF (arif.ing@outlook.com)
 *
 * This file implements the NDIS 6.x transmit path:
 *   - E1000SendNetBufferLists - Main send handler
 *   - E1000InitializeTxQueue - TX queue setup
 *   - E1000ProcessTxCompletions - Completion handling
 *   - Context descriptor setup for checksum offload
 */

#include "e1000.h"

/* ============================================================================
 * Forward declarations
 * ============================================================================ */

static BOOLEAN
E1000FillRing(
    _In_ PE1000_TX_QUEUE TxQueue
    );

typedef struct _E1000_TX_CURSOR
{
    PMDL Mdl;
    ULONG Offset;
    ULONG Remaining;
} E1000_TX_CURSOR, *PE1000_TX_CURSOR;

static VOID
E1000InitializeTxCursor(
    _Out_ PE1000_TX_CURSOR Cursor,
    _In_ PNET_BUFFER NetBuffer
    )
{
    Cursor->Mdl = NET_BUFFER_CURRENT_MDL(NetBuffer);
    Cursor->Offset = NET_BUFFER_CURRENT_MDL_OFFSET(NetBuffer);
    Cursor->Remaining = NET_BUFFER_DATA_LENGTH(NetBuffer);
}

static NDIS_STATUS
E1000NextTxSegment(
    _Inout_ PE1000_TX_CURSOR Cursor,
    _Out_ PNDIS_PHYSICAL_ADDRESS Address,
    _Out_ PULONG Length
    )
{
    ULONG Position;
    ULONG PageOffset;
    ULONG Chunk;
    ULONGLONG ChunkAddress;

    Address->QuadPart = 0;
    *Length = 0;

    while (Cursor->Remaining != 0)
    {
        if (Cursor->Mdl == NULL)
        {
            return NDIS_STATUS_INVALID_LENGTH;
        }

        if (Cursor->Offset >= MmGetMdlByteCount(Cursor->Mdl))
        {
            Cursor->Offset -= MmGetMdlByteCount(Cursor->Mdl);
            Cursor->Mdl = Cursor->Mdl->Next;
            continue;
        }

        Position = MmGetMdlByteOffset(Cursor->Mdl) + Cursor->Offset;
        PageOffset = Position & (PAGE_SIZE - 1);

        Chunk = MmGetMdlByteCount(Cursor->Mdl) - Cursor->Offset;
        Chunk = min(Chunk, Cursor->Remaining);
        Chunk = min(Chunk, PAGE_SIZE - PageOffset);

        ChunkAddress = ((ULONGLONG)MmGetMdlPfnArray(Cursor->Mdl)[Position >> PAGE_SHIFT] << PAGE_SHIFT) + PageOffset;

        if (*Length != 0 && ChunkAddress != (ULONGLONG)Address->QuadPart + *Length)
        {
            break;
        }

        if (*Length == 0)
        {
            Address->QuadPart = (LONGLONG)ChunkAddress;
        }

        *Length += Chunk;
        Cursor->Offset += Chunk;
        Cursor->Remaining -= Chunk;
    }

    return NDIS_STATUS_SUCCESS;
}


/* 0 when the buffer describes more data than its MDL chain holds */
static ULONG
E1000CountTxSegments(
    _In_ PNET_BUFFER NetBuffer
    )
{
    E1000_TX_CURSOR Cursor;
    NDIS_PHYSICAL_ADDRESS Address;
    ULONG Length;
    ULONG Count = 0;

    E1000InitializeTxCursor(&Cursor, NetBuffer);
    do
    {
        if (E1000NextTxSegment(&Cursor, &Address, &Length) != NDIS_STATUS_SUCCESS)
        {
            return 0;
        }
        Count++;
    } while (Cursor.Remaining != 0);

    return Count;
}

static NDIS_STATUS
E1000CheckNetBufferList(
    _In_ PE1000_TX_QUEUE TxQueue,
    _In_ PNET_BUFFER_LIST NetBufferList
    )
{
    PNET_BUFFER NetBuffer = NET_BUFFER_LIST_FIRST_NB(NetBufferList);
    ULONG Length;
    ULONG Needed;

    if (NetBuffer == NULL)
    {
        return NDIS_STATUS_INVALID_PACKET;
    }

    for (; NetBuffer != NULL; NetBuffer = NET_BUFFER_NEXT_NB(NetBuffer))
    {
        Length = NET_BUFFER_DATA_LENGTH(NetBuffer);
        if (Length == 0 || Length > E1000_MAX_FRAME_SIZE)
        {
            return NDIS_STATUS_INVALID_LENGTH;
        }

        Needed = E1000CountTxSegments(NetBuffer);
        if (Needed == 0 || Needed >= TxQueue->Count)
        {
            return NDIS_STATUS_INVALID_LENGTH;
        }
    }

    return NDIS_STATUS_SUCCESS;
}


/* ============================================================================
 * E1000InitializeTxQueue - Initialize a transmit queue
 *
 * Allocates and initializes the TX descriptor ring and buffer tracking array.
 * ============================================================================ */

NDIS_STATUS
E1000InitializeTxQueue(
    _In_ PE1000_ADAPTER Adapter,
    _In_ ULONG QueueIndex
    )
{
    PE1000_TX_QUEUE TxQueue;
    ULONG DescriptorSize;

    if (QueueIndex >= E1000_MAX_TX_QUEUES)
    {
        return NDIS_STATUS_INVALID_PARAMETER;
    }

    TxQueue = &Adapter->TxQueues[QueueIndex];
    NdisZeroMemory(TxQueue, sizeof(E1000_TX_QUEUE));

    TxQueue->Adapter = Adapter;
    TxQueue->QueueIndex = QueueIndex;
    TxQueue->Count = E1000_NUM_TX_DESC;

    /* Initialize spin lock */
    NdisAllocateSpinLock(&TxQueue->Lock);

    /* Allocate TX descriptor ring - must be 16-byte aligned */
    DescriptorSize = sizeof(E1000_TRANSMIT_DESCRIPTOR) * TxQueue->Count;

    NdisMAllocateSharedMemory(
        Adapter->MiniportAdapterHandle,
        DescriptorSize,
        FALSE,  /* Non-cached */
        (PVOID*)&TxQueue->Descriptors,
        &TxQueue->DescriptorsPa
        );

    if (TxQueue->Descriptors == NULL)
    {
        DPRINT("E1000: Failed to allocate TX descriptor ring for queue %u\n", QueueIndex);
        NdisFreeSpinLock(&TxQueue->Lock);
        return NDIS_STATUS_RESOURCES;
    }

    NdisZeroMemory((PVOID)TxQueue->Descriptors, DescriptorSize);

    DPRINT("E1000: TX queue %u descriptors at VA=%p PA=0x%I64x\n",
             QueueIndex, TxQueue->Descriptors, TxQueue->DescriptorsPa.QuadPart);

    /* Allocate TX buffer tracking array */
    TxQueue->Buffers = NdisAllocateMemoryWithTagPriority(
                            Adapter->MiniportAdapterHandle,
                            sizeof(E1000_TX_BUFFER) * TxQueue->Count,
                            'E1kT',
                            NormalPoolPriority
                            );

    if (TxQueue->Buffers == NULL)
    {
        DPRINT1("E1000: Failed to allocate TX buffer tracking for queue %u\n", QueueIndex);
        NdisMFreeSharedMemory(
            Adapter->MiniportAdapterHandle,
            DescriptorSize,
            FALSE,
            (PVOID)TxQueue->Descriptors,
            TxQueue->DescriptorsPa
            );
        NdisFreeSpinLock(&TxQueue->Lock);
        return NDIS_STATUS_RESOURCES;
    }

    NdisZeroMemory(TxQueue->Buffers, sizeof(E1000_TX_BUFFER) * TxQueue->Count);

    /* Initialize ring indices */
    TxQueue->Head = 0;
    TxQueue->Tail = 0;
    TxQueue->Available = TxQueue->Count;

    /* Initialize completion DPC */
    KeInitializeDpc(&TxQueue->CompletionDpc, E1000TxCompletionDpc, TxQueue);

    DPRINT("E1000: TX queue %u initialized: %u descriptors, %u bytes\n",
             QueueIndex, TxQueue->Count, DescriptorSize);

    return NDIS_STATUS_SUCCESS;
}


/* ============================================================================
 * E1000FreeTxQueue - Free TX queue resources
 * ============================================================================ */

VOID
E1000FreeTxQueue(
    _In_ PE1000_TX_QUEUE TxQueue
    )
{
    PE1000_ADAPTER Adapter;

    if (TxQueue == NULL || TxQueue->Adapter == NULL)
    {
        return;
    }

    Adapter = TxQueue->Adapter;

    /* Cancel any pending DPC */
    KeRemoveQueueDpc(&TxQueue->CompletionDpc);

    E1000AbortPendingSends(TxQueue, NDIS_STATUS_RESET_IN_PROGRESS);

    if (TxQueue->Buffers != NULL)
    {
        E1000AbortActiveSends(TxQueue, NDIS_STATUS_RESET_IN_PROGRESS);
        NdisFreeMemory(TxQueue->Buffers, sizeof(E1000_TX_BUFFER) * TxQueue->Count, 0);
        TxQueue->Buffers = NULL;
    }

    /* Free descriptor ring */
    if (TxQueue->Descriptors != NULL)
    {
        /* Clear hardware registers first */
        if (TxQueue->QueueIndex == 0 && Adapter->IoBase != NULL)
        {
            E1000_WRITE_REG(Adapter, E1000_REG_TDH, 0);
            E1000_WRITE_REG(Adapter, E1000_REG_TDT, 0);
        }

        NdisMFreeSharedMemory(
            Adapter->MiniportAdapterHandle,
            sizeof(E1000_TRANSMIT_DESCRIPTOR) * TxQueue->Count,
            FALSE,
            (PVOID)TxQueue->Descriptors,
            TxQueue->DescriptorsPa
            );
        TxQueue->Descriptors = NULL;
    }

    NdisFreeSpinLock(&TxQueue->Lock);

    DPRINT1("E1000: TX queue %u freed\n", TxQueue->QueueIndex);
}


/* ============================================================================
 * E1000SendNetBufferLists - NDIS 6.x Send handler
 *
 * Called by NDIS to transmit a chain of NET_BUFFER_LISTs.
 * Each NBL can contain multiple NET_BUFFERs.
 * ============================================================================ */

VOID
NTAPI
E1000SendNetBufferLists(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST NetBufferList,
    _In_ NDIS_PORT_NUMBER PortNumber,
    _In_ ULONG SendFlags
    )
{
    PE1000_ADAPTER Adapter = (PE1000_ADAPTER)MiniportAdapterContext;
    PE1000_TX_QUEUE TxQueue;
    PNET_BUFFER_LIST CurrentNbl;
    PNET_BUFFER_LIST NextNbl;
    PNET_BUFFER_LIST Refused = NULL;
    NDIS_STATUS Status;
    BOOLEAN DispatchLevel;
    KIRQL OldIrql = DISPATCH_LEVEL;

    UNREFERENCED_PARAMETER(PortNumber);

    DispatchLevel = NDIS_TEST_SEND_AT_DISPATCH_LEVEL(SendFlags);

    /* Check adapter state */
    if (!E1000IsAdapterStarted(Adapter) || E1000IsAdapterPaused(Adapter))
    {
        /* Complete all NBLs with failure */
        for (CurrentNbl = NetBufferList; CurrentNbl != NULL; CurrentNbl = NextNbl)
        {
            NextNbl = NET_BUFFER_LIST_NEXT_NBL(CurrentNbl);
            NET_BUFFER_LIST_STATUS(CurrentNbl) = NDIS_STATUS_PAUSED;
        }

        NdisMSendNetBufferListsComplete(
            Adapter->MiniportAdapterHandle,
            NetBufferList,
            DispatchLevel ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0
            );
        return;
    }

    /* Use primary TX queue */
    TxQueue = &Adapter->TxQueues[0];

    if (!DispatchLevel)
    {
        KeRaiseIrql(DISPATCH_LEVEL, &OldIrql);
    }

    NdisDprAcquireSpinLock(&TxQueue->Lock);

    for (CurrentNbl = NetBufferList; CurrentNbl != NULL; CurrentNbl = NextNbl)
    {
        NextNbl = NET_BUFFER_LIST_NEXT_NBL(CurrentNbl);
        NET_BUFFER_LIST_NEXT_NBL(CurrentNbl) = NULL;

        Status = E1000CheckNetBufferList(TxQueue, CurrentNbl);
        if (Status != NDIS_STATUS_SUCCESS)
        {
            NET_BUFFER_LIST_STATUS(CurrentNbl) = Status;
            NET_BUFFER_LIST_NEXT_NBL(CurrentNbl) = Refused;
            Refused = CurrentNbl;
            TxQueue->SendErrors++;
            continue;
        }

        if (TxQueue->PendingHead == NULL)
        {
            ASSERT(TxQueue->PendingBuffer == NULL);
            TxQueue->PendingHead = CurrentNbl;
            TxQueue->PendingBuffer = NET_BUFFER_LIST_FIRST_NB(CurrentNbl);
        }
        else
        {
            ASSERT(TxQueue->PendingTail != NULL);
            NET_BUFFER_LIST_NEXT_NBL(TxQueue->PendingTail) = CurrentNbl;
        }
        TxQueue->PendingTail = CurrentNbl;
    }

    if (E1000FillRing(TxQueue))
    {
        E1000_WRITE_REG(Adapter, E1000_REG_TDT, TxQueue->Tail);
    }

    NdisDprReleaseSpinLock(&TxQueue->Lock);

    if (Refused != NULL)
    {
        NdisMSendNetBufferListsComplete(
            Adapter->MiniportAdapterHandle,
            Refused,
            NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL
            );
    }

    if (!DispatchLevel)
    {
        KeLowerIrql(OldIrql);
    }
}


static VOID
E1000TransmitNetBuffer(
    _In_ PE1000_TX_QUEUE TxQueue,
    _In_ PNET_BUFFER NetBuffer,
    _In_ ULONG DescriptorsNeeded,
    _In_opt_ PNET_BUFFER_LIST CompletedList
    )
{
    PE1000_ADAPTER Adapter = TxQueue->Adapter;
    PE1000_TX_BUFFER TxBuffer;
    volatile PE1000_TRANSMIT_DESCRIPTOR TxDesc;
    volatile E1000_ADV_TRANSMIT_DESCRIPTOR *AdvDesc;
    ULONG DataLength = NET_BUFFER_DATA_LENGTH(NetBuffer);
    ULONG FirstIndex = TxQueue->Tail;
    ULONG SegmentLength;
    ULONG TxIndex;
    ULONG Descriptor;
    NDIS_PHYSICAL_ADDRESS PhysicalAddress;
    E1000_TX_CURSOR Cursor;
    NDIS_STATUS Status;
    BOOLEAN Last;

    ASSERT(DescriptorsNeeded != 0);
    ASSERT(TxQueue->Available > (LONG)DescriptorsNeeded);

    E1000InitializeTxCursor(&Cursor, NetBuffer);

    for (Descriptor = 0; Descriptor < DescriptorsNeeded; Descriptor++)
    {
        Status = E1000NextTxSegment(&Cursor, &PhysicalAddress, &SegmentLength);
        ASSERT(Status == NDIS_STATUS_SUCCESS);
        ASSERT(SegmentLength != 0);
        DBG_UNREFERENCED_LOCAL_VARIABLE(Status);

        Last = Descriptor + 1 == DescriptorsNeeded;
        TxIndex = TxQueue->Tail;

        TxBuffer = &TxQueue->Buffers[TxIndex];
        ASSERT(TxBuffer->Flags == 0);
        TxBuffer->NetBufferList = NULL;
        TxBuffer->NetBuffer = NetBuffer;
        TxBuffer->VirtualAddress = NULL;
        TxBuffer->PhysicalAddress = PhysicalAddress;
        TxBuffer->Length = SegmentLength;
        TxBuffer->Flags = E1000_TX_BUFFER_IN_USE;

        TxDesc = &TxQueue->Descriptors[TxIndex];
        if (Adapter->IsIgc)
        {
            AdvDesc = (volatile E1000_ADV_TRANSMIT_DESCRIPTOR *)TxDesc;
            AdvDesc->Address = PhysicalAddress.QuadPart;
            AdvDesc->CommandTypeLength = SegmentLength | E1000_ADV_TXD_DTYP_DATA | E1000_ADV_TXD_DCMD_DEXT |
                                         E1000_ADV_TXD_DCMD_IFCS |
                                         (Last ? E1000_ADV_TXD_DCMD_RS | E1000_ADV_TXD_DCMD_EOP : 0);
            AdvDesc->OffloadStatus = DataLength << E1000_ADV_TXD_PAYLEN_SHIFT;
        }
        else
        {
            TxDesc->Address = PhysicalAddress.QuadPart;
            TxDesc->Length = (USHORT)SegmentLength;
            TxDesc->ChecksumOffset = 0;
            TxDesc->ChecksumStartField = 0;
            TxDesc->Status = 0;
            TxDesc->Special = 0;
            TxDesc->Command = E1000_TXDESC_IFCS | (Last ? E1000_TXDESC_RS | E1000_TXDESC_EOP : 0);
        }

        if (Last)
        {
            TxBuffer->NetBufferList = CompletedList;
            TxBuffer->Flags |= E1000_TX_BUFFER_LAST_SEG;
            TxQueue->Buffers[FirstIndex].Flags |= E1000_TX_BUFFER_FIRST_SEG;
            TxQueue->Buffers[FirstIndex].LastIndex = TxIndex;
        }

        TxQueue->Tail = (TxIndex + 1) % TxQueue->Count;
    }
    ASSERT(Cursor.Remaining == 0);

    InterlockedExchangeAdd(&TxQueue->Available, -(LONG)DescriptorsNeeded);
    ASSERT(TxQueue->Available > 0);

    InterlockedExchangeAdd64((LONG64*)&TxQueue->BytesSent, DataLength);
    InterlockedIncrement64((LONG64*)&TxQueue->PacketsSent);
}


/* Moves pending buffers to the ring while it has room; TRUE tells the caller to write TDT */
static BOOLEAN
E1000FillRing(
    _In_ PE1000_TX_QUEUE TxQueue
    )
{
    PNET_BUFFER_LIST Nbl;
    PNET_BUFFER NetBuffer;
    ULONG Needed;
    BOOLEAN Sent = FALSE;

    if (TxQueue->Head == TxQueue->Tail)
    {
        KeQuerySystemTime(&TxQueue->LastCompletionTime);
    }

    while ((Nbl = TxQueue->PendingHead) != NULL)
    {
        NetBuffer = TxQueue->PendingBuffer;
        ASSERT(NetBuffer != NULL);

        Needed = E1000CountTxSegments(NetBuffer);
        ASSERT(Needed != 0);
        if (TxQueue->Available <= (LONG)Needed)
        {
            ASSERT(TxQueue->Head != TxQueue->Tail);
            break;
        }

        TxQueue->PendingBuffer = NET_BUFFER_NEXT_NB(NetBuffer);
        if (TxQueue->PendingBuffer == NULL)
        {
            TxQueue->PendingHead = NET_BUFFER_LIST_NEXT_NBL(Nbl);
            NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
            if (TxQueue->PendingHead == NULL)
            {
                TxQueue->PendingTail = NULL;
            }
            else
            {
                TxQueue->PendingBuffer = NET_BUFFER_LIST_FIRST_NB(TxQueue->PendingHead);
            }
            E1000TransmitNetBuffer(TxQueue, NetBuffer, Needed, Nbl);
        }
        else
        {
            E1000TransmitNetBuffer(TxQueue, NetBuffer, Needed, NULL);
        }
        Sent = TRUE;
    }

    if (Sent)
    {
        KeMemoryBarrier();
    }
    return Sent;
}


/* Completes the lists the ring never took. The card may still read the first one when only a part of it was sent,
 * so callers stop the transmitter or accept that its last frames go out damaged */
VOID
E1000AbortPendingSends(
    _In_ PE1000_TX_QUEUE TxQueue,
    _In_ NDIS_STATUS Status
    )
{
    PNET_BUFFER_LIST Nbl;
    PNET_BUFFER_LIST Aborted;

    NdisAcquireSpinLock(&TxQueue->Lock);
    Aborted = TxQueue->PendingHead;
    TxQueue->PendingHead = NULL;
    TxQueue->PendingTail = NULL;
    TxQueue->PendingBuffer = NULL;
    NdisReleaseSpinLock(&TxQueue->Lock);

    if (Aborted == NULL)
    {
        return;
    }

    for (Nbl = Aborted; Nbl != NULL; Nbl = NET_BUFFER_LIST_NEXT_NBL(Nbl))
    {
        NET_BUFFER_LIST_STATUS(Nbl) = Status;
    }
    NdisMSendNetBufferListsComplete(TxQueue->Adapter->MiniportAdapterHandle, Aborted, 0);
}


/* Completes what the ring holds and empties it. The transmitter must be off, and E1000StartTxQueue must come before it is on again */
VOID
E1000AbortActiveSends(
    _In_ PE1000_TX_QUEUE TxQueue,
    _In_ NDIS_STATUS Status
    )
{
    PE1000_TX_BUFFER TxBuffer;
    PNET_BUFFER_LIST Aborted = NULL;
    PNET_BUFFER_LIST Last = NULL;
    PNET_BUFFER_LIST Nbl;

    NdisAcquireSpinLock(&TxQueue->Lock);
    for (; TxQueue->Head != TxQueue->Tail; TxQueue->Head = (TxQueue->Head + 1) % TxQueue->Count)
    {
        TxBuffer = &TxQueue->Buffers[TxQueue->Head];
        ASSERT(TxBuffer->Flags & E1000_TX_BUFFER_IN_USE);
        Nbl = TxBuffer->NetBufferList;
        if (Nbl != NULL)
        {
            NET_BUFFER_LIST_STATUS(Nbl) = Status;
            NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
            if (Aborted == NULL)
            {
                Aborted = Nbl;
            }
            else
            {
                NET_BUFFER_LIST_NEXT_NBL(Last) = Nbl;
            }
            Last = Nbl;
        }
        TxBuffer->NetBufferList = NULL;
        TxBuffer->NetBuffer = NULL;
        TxBuffer->Flags = 0;
    }
    TxQueue->Head = 0;
    TxQueue->Tail = 0;
    TxQueue->Available = TxQueue->Count;
    NdisZeroMemory((PVOID)TxQueue->Descriptors, sizeof(E1000_TRANSMIT_DESCRIPTOR) * TxQueue->Count);
    NdisReleaseSpinLock(&TxQueue->Lock);

    if (Aborted != NULL)
    {
        NdisMSendNetBufferListsComplete(TxQueue->Adapter->MiniportAdapterHandle, Aborted, 0);
    }
}


/* Gives the ring to a card whose transmitter is off */
VOID
E1000StartTxQueue(
    _In_ PE1000_TX_QUEUE TxQueue
    )
{
    PE1000_ADAPTER Adapter = TxQueue->Adapter;

    ASSERT(TxQueue->QueueIndex == 0);

    NdisAcquireSpinLock(&TxQueue->Lock);
    ASSERT(TxQueue->Head < TxQueue->Count);
    ASSERT(TxQueue->Tail < TxQueue->Count);
    KeMemoryBarrier();
    E1000_WRITE_REG(Adapter, E1000_REG_TDBAL, (ULONG)TxQueue->DescriptorsPa.LowPart);
    E1000_WRITE_REG(Adapter, E1000_REG_TDBAH, (ULONG)TxQueue->DescriptorsPa.HighPart);
    E1000_WRITE_REG(Adapter, E1000_REG_TDLEN, sizeof(E1000_TRANSMIT_DESCRIPTOR) * TxQueue->Count);
    E1000_WRITE_REG(Adapter, E1000_REG_TDH, TxQueue->Head);
    E1000_WRITE_REG(Adapter, E1000_REG_TDT, TxQueue->Tail);
    NdisReleaseSpinLock(&TxQueue->Lock);
}


/* ============================================================================
 * E1000ProcessTxCompletions - Process completed transmit descriptors
 *
 * Called from DPC to reclaim completed descriptors, send what waited for them
 * and complete NBLs.
 * ============================================================================ */

VOID
E1000ProcessTxCompletions(
    _In_ PE1000_TX_QUEUE TxQueue
    )
{
    PE1000_ADAPTER Adapter = TxQueue->Adapter;
    PE1000_TX_BUFFER TxBuffer;
    PNET_BUFFER_LIST CompletedNbls = NULL;
    PNET_BUFFER_LIST LastNbl = NULL;
    PNET_BUFFER_LIST Nbl;
    ULONG Completed = 0;
    ULONG Frames = 0;
    ULONG LastIndex;
    ULONG Head;
    BOOLEAN EndOfFrame;

    NdisAcquireSpinLock(&TxQueue->Lock);

    Head = TxQueue->Head;
    while (Head != TxQueue->Tail)
    {
        /* Only the descriptor that ends a frame reports its status */
        ASSERT(TxQueue->Buffers[Head].Flags & E1000_TX_BUFFER_FIRST_SEG);
        LastIndex = TxQueue->Buffers[Head].LastIndex;
        ASSERT(LastIndex < TxQueue->Count);
        if (!(TxQueue->Descriptors[LastIndex].Status & E1000_TXDESC_DD))
        {
            break;
        }
        KeMemoryBarrier();

        do
        {
            TxBuffer = &TxQueue->Buffers[Head];
            ASSERT(TxBuffer->Flags & E1000_TX_BUFFER_IN_USE);
            EndOfFrame = Head == LastIndex;

            Nbl = TxBuffer->NetBufferList;
            if (Nbl != NULL)
            {
                ASSERT(EndOfFrame);
                NET_BUFFER_LIST_STATUS(Nbl) = NDIS_STATUS_SUCCESS;
                NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
                if (CompletedNbls == NULL)
                {
                    CompletedNbls = Nbl;
                }
                else
                {
                    NET_BUFFER_LIST_NEXT_NBL(LastNbl) = Nbl;
                }
                LastNbl = Nbl;
            }

            TxBuffer->NetBufferList = NULL;
            TxBuffer->NetBuffer = NULL;
            TxBuffer->Flags = 0;
            TxQueue->Descriptors[Head].Status = 0;
            TxQueue->Descriptors[Head].Address = 0;

            Head = (Head + 1) % TxQueue->Count;
            Completed++;
        } while (!EndOfFrame);
        Frames++;
    }

    TxQueue->Head = Head;
    if (Completed > 0)
    {
        InterlockedExchangeAdd(&TxQueue->Available, Completed);
        ASSERT(TxQueue->Available <= (LONG)TxQueue->Count);
        KeQuerySystemTime(&TxQueue->LastCompletionTime);

        if (E1000FillRing(TxQueue))
        {
            E1000_WRITE_REG(Adapter, E1000_REG_TDT, TxQueue->Tail);
        }
    }

    NdisReleaseSpinLock(&TxQueue->Lock);

    if (CompletedNbls != NULL)
    {
        NdisMSendNetBufferListsComplete(
            Adapter->MiniportAdapterHandle,
            CompletedNbls,
            KeGetCurrentIrql() == DISPATCH_LEVEL ? NDIS_SEND_COMPLETE_FLAGS_DISPATCH_LEVEL : 0
            );
    }

    InterlockedExchangeAdd64((LONG64*)&Adapter->Statistics.TxPackets, Frames);
}


/* ============================================================================
 * E1000TxCompletionDpc - DPC routine for TX completion processing
 * ============================================================================ */

VOID
NTAPI
E1000TxCompletionDpc(
    _In_ PKDPC Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    PE1000_TX_QUEUE TxQueue = (PE1000_TX_QUEUE)DeferredContext;

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    if (TxQueue != NULL)
    {
        E1000ProcessTxCompletions(TxQueue);
    }
}


/* ============================================================================
 * E1000CancelSend - Cancel pending sends
 *
 * Called by NDIS to cancel sends with a matching cancel ID.
 * ============================================================================ */

VOID
NTAPI
E1000CancelSend(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PVOID CancelId
    )
{
    PE1000_ADAPTER Adapter = (PE1000_ADAPTER)MiniportAdapterContext;
    PE1000_TX_QUEUE TxQueue = &Adapter->TxQueues[0];
    PNET_BUFFER_LIST CancelledNbls = NULL;
    PNET_BUFFER_LIST CurrentNbl;
    PNET_BUFFER_LIST PrevNbl = NULL;
    PNET_BUFFER_LIST NextNbl;

    NdisAcquireSpinLock(&TxQueue->Lock);

    CurrentNbl = TxQueue->PendingHead;

    /* A list the ring already holds a part of cannot be taken back */
    if (CurrentNbl != NULL && TxQueue->PendingBuffer != NET_BUFFER_LIST_FIRST_NB(CurrentNbl))
    {
        PrevNbl = CurrentNbl;
        CurrentNbl = NET_BUFFER_LIST_NEXT_NBL(CurrentNbl);
    }

    for (; CurrentNbl != NULL; CurrentNbl = NextNbl)
    {
        NextNbl = NET_BUFFER_LIST_NEXT_NBL(CurrentNbl);

        if (NDIS_GET_NET_BUFFER_LIST_CANCEL_ID(CurrentNbl) != CancelId)
        {
            PrevNbl = CurrentNbl;
            continue;
        }

        if (PrevNbl == NULL)
        {
            TxQueue->PendingHead = NextNbl;
            TxQueue->PendingBuffer = NextNbl != NULL ? NET_BUFFER_LIST_FIRST_NB(NextNbl) : NULL;
        }
        else
        {
            NET_BUFFER_LIST_NEXT_NBL(PrevNbl) = NextNbl;
        }
        if (CurrentNbl == TxQueue->PendingTail)
        {
            TxQueue->PendingTail = PrevNbl;
        }

        NET_BUFFER_LIST_NEXT_NBL(CurrentNbl) = CancelledNbls;
        NET_BUFFER_LIST_STATUS(CurrentNbl) = NDIS_STATUS_SEND_ABORTED;
        CancelledNbls = CurrentNbl;
    }
    ASSERT((TxQueue->PendingHead == NULL) == (TxQueue->PendingTail == NULL));

    NdisReleaseSpinLock(&TxQueue->Lock);

    if (CancelledNbls != NULL)
    {
        NdisMSendNetBufferListsComplete(
            Adapter->MiniportAdapterHandle,
            CancelledNbls,
            0
            );
    }
}
