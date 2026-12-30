/*
 * PROJECT:     ReactOS Intel PRO/1000 Driver
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     NDIS 6.x NET_BUFFER_LIST receive path
 * COPYRIGHT:       2026 Ahmed ARIF (arif.ing@outlook.com)
 *
 * This file implements the NDIS 6.x receive path:
 *   - E1000InitializeRxQueue - RX queue setup
 *   - E1000AllocateRxBuffers - Pre-allocate receive buffers
 *   - E1000IndicateReceive - Process received packets
 *   - E1000ReturnNetBufferLists - Handle returned NBLs
 *   - RX checksum status reporting
 */

#include "e1000.h"

/* ============================================================================
 * E1000InitializeRxQueue - Initialize a receive queue
 *
 * Allocates and initializes the RX descriptor ring and buffer pool.
 * ============================================================================ */

NDIS_STATUS
E1000InitializeRxQueue(
    _In_ PE1000_ADAPTER Adapter,
    _In_ ULONG QueueIndex
    )
{
    PE1000_RX_QUEUE RxQueue;
    ULONG DescriptorSize;
    NDIS_STATUS Status;

    if (QueueIndex >= E1000_MAX_RX_QUEUES)
    {
        return NDIS_STATUS_INVALID_PARAMETER;
    }

    RxQueue = &Adapter->RxQueues[QueueIndex];
    NdisZeroMemory(RxQueue, sizeof(E1000_RX_QUEUE));

    RxQueue->Adapter = Adapter;
    RxQueue->QueueIndex = QueueIndex;
    RxQueue->Count = E1000_NUM_RX_DESC;

    /* Initialize spin lock */
    NdisAllocateSpinLock(&RxQueue->Lock);

    /* Allocate RX descriptor ring - must be 16-byte aligned */
    DescriptorSize = sizeof(E1000_RECEIVE_DESCRIPTOR) * RxQueue->Count;

    NdisMAllocateSharedMemory(
        Adapter->MiniportAdapterHandle,
        DescriptorSize,
        FALSE,  /* Non-cached */
        (PVOID*)&RxQueue->Descriptors,
        &RxQueue->DescriptorsPa
        );

    if (RxQueue->Descriptors == NULL)
    {
        DPRINT("E1000: Failed to allocate RX descriptor ring for queue %u\n", QueueIndex);
        NdisFreeSpinLock(&RxQueue->Lock);
        return NDIS_STATUS_RESOURCES;
    }

    NdisZeroMemory((PVOID)RxQueue->Descriptors, DescriptorSize);

    DPRINT("E1000: RX queue %u descriptors at VA=%p PA=0x%I64x\n",
             QueueIndex, RxQueue->Descriptors, RxQueue->DescriptorsPa.QuadPart);

    /* Allocate RX buffer tracking array */
    RxQueue->Buffers = NdisAllocateMemoryWithTagPriority(
                            Adapter->MiniportAdapterHandle,
                            sizeof(E1000_RX_BUFFER) * RxQueue->Count,
                            'E1kR',
                            NormalPoolPriority
                            );

    if (RxQueue->Buffers == NULL)
    {
        DPRINT1("E1000: Failed to allocate RX buffer tracking for queue %u\n", QueueIndex);
        NdisMFreeSharedMemory(
            Adapter->MiniportAdapterHandle,
            DescriptorSize,
            FALSE,
            (PVOID)RxQueue->Descriptors,
            RxQueue->DescriptorsPa
            );
        NdisFreeSpinLock(&RxQueue->Lock);
        return NDIS_STATUS_RESOURCES;
    }

    NdisZeroMemory(RxQueue->Buffers, sizeof(E1000_RX_BUFFER) * RxQueue->Count);

    /* Initialize ring indices */
    RxQueue->Head = 0;
    RxQueue->Tail = 0;

    /* Initialize batched RDT update counter */
    RxQueue->CleanedCount = 0;

    /* Initialize indication DPC */
    KeInitializeDpc(&RxQueue->IndicateDpc, E1000RxIndicateDpc, RxQueue);

    /* Allocate receive buffers and fill descriptors */
    Status = E1000AllocateRxBuffers(RxQueue);
    if (Status != NDIS_STATUS_SUCCESS)
    {
        DPRINT1("E1000: Failed to allocate RX buffers for queue %u: 0x%08x\n", QueueIndex, Status);
        NdisFreeMemory(RxQueue->Buffers, sizeof(E1000_RX_BUFFER) * RxQueue->Count, 0);
        NdisMFreeSharedMemory(
            Adapter->MiniportAdapterHandle,
            DescriptorSize,
            FALSE,
            (PVOID)RxQueue->Descriptors,
            RxQueue->DescriptorsPa
            );
        NdisFreeSpinLock(&RxQueue->Lock);
        return Status;
    }

    RxQueue->Tail = RxQueue->Count - 1;

    DPRINT("E1000: RX queue %u initialized: %u descriptors, %u bytes\n",
             QueueIndex, RxQueue->Count, DescriptorSize);

    return NDIS_STATUS_SUCCESS;
}


static VOID
E1000FreeRxBuffers(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    PE1000_RX_BUFFER RxBuffer;
    ULONG i;

    ASSERT(RxQueue->Outstanding == 0);

    for (i = 0; i < RxQueue->Count; i++)
    {
        RxBuffer = &RxQueue->Buffers[i];
        ASSERT(!(RxBuffer->Flags & E1000_RX_BUFFER_IN_USE));

        if (RxBuffer->NetBufferList != NULL)
        {
            NdisFreeNetBufferList(RxBuffer->NetBufferList);
            RxBuffer->NetBufferList = NULL;
        }

        if (RxBuffer->Mdl != NULL)
        {
            NdisFreeMdl(RxBuffer->Mdl);
            RxBuffer->Mdl = NULL;
        }

        if (RxBuffer->VirtualAddress != NULL)
        {
            NdisMFreeSharedMemory(
                RxQueue->Adapter->MiniportAdapterHandle,
                E1000_RX_BUFFER_SIZE,
                FALSE,
                RxBuffer->VirtualAddress,
                RxBuffer->PhysicalAddress
                );
            RxBuffer->VirtualAddress = NULL;
        }
    }
}


/* ============================================================================
 * E1000AllocateRxBuffers - Allocate receive buffers for a queue
 *
 * Pre-allocates NBLs and memory for receive buffers.
 * ============================================================================ */

NDIS_STATUS
E1000AllocateRxBuffers(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    PE1000_ADAPTER Adapter = RxQueue->Adapter;
    ULONG i;
    PE1000_RX_BUFFER RxBuffer;
    volatile PE1000_RECEIVE_DESCRIPTOR RxDesc;
    NDIS_PHYSICAL_ADDRESS BufferPa;
    PVOID BufferVa;

    /* Allocate a contiguous block for all receive buffers */
    for (i = 0; i < RxQueue->Count; i++)
    {
        RxBuffer = &RxQueue->Buffers[i];
        RxDesc = &RxQueue->Descriptors[i];

        /* Allocate shared memory for this buffer */
        NdisMAllocateSharedMemory(
            Adapter->MiniportAdapterHandle,
            E1000_RX_BUFFER_SIZE,
            FALSE,
            &BufferVa,
            &BufferPa
            );

        if (BufferVa == NULL)
        {
            DPRINT1("E1000: Failed to allocate RX buffer %u\n", i);
            E1000FreeRxBuffers(RxQueue);
            return NDIS_STATUS_RESOURCES;
        }

        RxBuffer->VirtualAddress = BufferVa;
        RxBuffer->PhysicalAddress = BufferPa;
        RxBuffer->BufferLength = E1000_RX_BUFFER_SIZE;
        RxBuffer->Flags = 0;

        /* Persistent MDL over this buffer, length-adjusted per indication */
        RxBuffer->Mdl = NdisAllocateMdl(
            Adapter->MiniportAdapterHandle,
            BufferVa,
            E1000_RX_BUFFER_SIZE
            );

        if (RxBuffer->Mdl != NULL)
        {
            RxBuffer->NetBufferList = NdisAllocateNetBufferAndNetBufferList(
                Adapter->RxNblPool,
                0,
                0,
                RxBuffer->Mdl,
                0,
                0
                );
        }
        if (RxBuffer->NetBufferList == NULL)
        {
            DPRINT1("E1000: Failed to describe RX buffer %u\n", i);
            E1000FreeRxBuffers(RxQueue);
            return NDIS_STATUS_RESOURCES;
        }
        RxBuffer->NetBufferList->SourceHandle = Adapter->MiniportAdapterHandle;
        NET_BUFFER_LIST_MINIPORT_RESERVED(RxBuffer->NetBufferList)[0] = (PVOID)(ULONG_PTR)i;

        /* Setup descriptor to point to this buffer */
        RxDesc->Address = BufferPa.QuadPart;
        RxDesc->Length = 0;
        RxDesc->Checksum = 0;
        RxDesc->Status = 0;
        RxDesc->Errors = 0;
        RxDesc->Special = 0;
    }

    DPRINT1("E1000: Allocated %u RX buffers (each %u bytes)\n",
             RxQueue->Count, E1000_RX_BUFFER_SIZE);

    return NDIS_STATUS_SUCCESS;
}


/* ============================================================================
 * E1000FreeRxQueue - Free RX queue resources
 * ============================================================================ */

VOID
E1000FreeRxQueue(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    PE1000_ADAPTER Adapter;

    if (RxQueue == NULL || RxQueue->Adapter == NULL)
    {
        return;
    }

    Adapter = RxQueue->Adapter;

    /* Cancel any pending DPC */
    KeRemoveQueueDpc(&RxQueue->IndicateDpc);

    /* Disable receive before freeing buffers */
    if (RxQueue->QueueIndex == 0 && Adapter->IoBase != NULL)
    {
        E1000_WRITE_REG(Adapter, E1000_REG_RCTL, 0);
        E1000_WRITE_REG(Adapter, E1000_REG_RDH, 0);
        E1000_WRITE_REG(Adapter, E1000_REG_RDT, 0);
    }

    /* Free receive buffers */
    if (RxQueue->Buffers != NULL)
    {
        E1000FreeRxBuffers(RxQueue);
        NdisFreeMemory(RxQueue->Buffers, sizeof(E1000_RX_BUFFER) * RxQueue->Count, 0);
        RxQueue->Buffers = NULL;
    }

    /* Free descriptor ring */
    if (RxQueue->Descriptors != NULL)
    {
        NdisMFreeSharedMemory(
            Adapter->MiniportAdapterHandle,
            sizeof(E1000_RECEIVE_DESCRIPTOR) * RxQueue->Count,
            FALSE,
            (PVOID)RxQueue->Descriptors,
            RxQueue->DescriptorsPa
            );
        RxQueue->Descriptors = NULL;
    }

    NdisFreeSpinLock(&RxQueue->Lock);

    DPRINT1("E1000: RX queue %u freed\n", RxQueue->QueueIndex);
}


/* ============================================================================
 * E1000StartRxQueue - Give the ring to a card that was just reset
 *
 * Buffers that protocols still hold keep their place, so the card starts where
 * the driver reads next. Called with the receiver off.
 * ============================================================================ */

VOID
E1000StartRxQueue(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    PE1000_ADAPTER Adapter = RxQueue->Adapter;
    volatile PE1000_RECEIVE_DESCRIPTOR RxDesc;
    ULONG Index;

    ASSERT(!Adapter->IsIgc);
    ASSERT(RxQueue->QueueIndex == 0);

    NdisAcquireSpinLock(&RxQueue->Lock);

    ASSERT(RxQueue->Head < RxQueue->Count);
    ASSERT(RxQueue->Tail < RxQueue->Count);

    for (Index = RxQueue->Head; Index != RxQueue->Tail; Index = (Index + 1) % RxQueue->Count)
    {
        ASSERT(!(RxQueue->Buffers[Index].Flags & E1000_RX_BUFFER_IN_USE));
        RxDesc = &RxQueue->Descriptors[Index];
        RxDesc->Address = RxQueue->Buffers[Index].PhysicalAddress.QuadPart;
        RxDesc->Length = 0;
        RxDesc->Status = 0;
        RxDesc->Errors = 0;
    }
    KeMemoryBarrier();

    E1000_WRITE_REG(Adapter, E1000_REG_RDBAL, (ULONG)RxQueue->DescriptorsPa.LowPart);
    E1000_WRITE_REG(Adapter, E1000_REG_RDBAH, (ULONG)RxQueue->DescriptorsPa.HighPart);
    E1000_WRITE_REG(Adapter, E1000_REG_RDLEN, sizeof(E1000_RECEIVE_DESCRIPTOR) * RxQueue->Count);
    E1000_WRITE_REG(Adapter, E1000_REG_RDH, RxQueue->Head);
    E1000_WRITE_REG(Adapter, E1000_REG_RDT, RxQueue->Tail);
    RxQueue->CleanedCount = 0;

    NdisReleaseSpinLock(&RxQueue->Lock);
}


/* Moves the tail over every slot that was read and is free again. A buffer a protocol still holds stops it,
 * so the card never writes into it. Called with the queue lock held */
static VOID
E1000ReclaimRxBuffers(
    _In_ PE1000_RX_QUEUE RxQueue,
    _In_ ULONG Batch
    )
{
    PE1000_ADAPTER Adapter = RxQueue->Adapter;
    ULONG Tail = RxQueue->Tail;
    ULONG Next;

    ASSERT(Batch != 0);
    ASSERT(Tail < RxQueue->Count);

    while (!(RxQueue->Buffers[Tail].Flags & E1000_RX_BUFFER_IN_USE))
    {
        Next = (Tail + 1) % RxQueue->Count;
        if (Next == RxQueue->Head)
        {
            break;
        }
        Tail = Next;
        RxQueue->CleanedCount++;
    }
    RxQueue->Tail = Tail;
    ASSERT(RxQueue->CleanedCount < RxQueue->Count);

    if (RxQueue->CleanedCount >= Batch)
    {
        KeMemoryBarrier();
        E1000_WRITE_REG(Adapter, E1000_REG_RDT, Tail);
        RxQueue->CleanedCount = 0;
    }
}


/* ============================================================================
 * E1000IndicateReceive - Indicate received packets to NDIS
 *
 * Called from DPC to process received descriptors and indicate NBLs.
 *
 * Implements budget-based NAPI-style processing:
 *   - Processes up to 'Budget' packets per call
 *   - Returns the number of packets actually processed (work_done)
 *   - If work_done >= Budget, caller should NOT re-enable interrupts
 *
 * This prevents CPU monopolization during high traffic bursts.
 * ============================================================================ */

ULONG
E1000IndicateReceive(
    _In_ PE1000_RX_QUEUE RxQueue,
    _In_ ULONG Budget
    )
{
    PE1000_ADAPTER Adapter = RxQueue->Adapter;
    PE1000_RX_BUFFER RxBuffer;
    volatile PE1000_RECEIVE_DESCRIPTOR RxDesc;
    PNET_BUFFER_LIST NblChain = NULL;
    PNET_BUFFER_LIST LastNbl = NULL;
    PNET_BUFFER_LIST Nbl;
    PNET_BUFFER NetBuffer;
    PMDL Mdl;
    ULONG Head;
    ULONG PacketLength;
    ULONG PacketsReceived = 0;
    ULONG WorkDone = 0;
    NDIS_TCP_IP_CHECKSUM_NET_BUFFER_LIST_INFO ChecksumInfo;
    volatile E1000_ADV_RECEIVE_DESCRIPTOR *AdvDesc;
    ULONG StatusError;
    BOOLEAN Failed;
    BOOLEAN EndOfPacket;
    UCHAR ChecksumStatus;
    UCHAR ChecksumErrors;

    /* Ensure budget is at least 1 */
    if (Budget == 0)
    {
        Budget = 1;
    }

    NdisAcquireSpinLock(&RxQueue->Lock);

    /* Read under the lock, so a pause that took it afterwards sees every buffer indicated before */
    if (!E1000IsAdapterStarted(Adapter) || E1000IsAdapterPaused(Adapter))
    {
        NdisReleaseSpinLock(&RxQueue->Lock);
        return 0;
    }

    Head = RxQueue->Head;

    /*
     * Memory barrier before reading descriptor status.
     * Ensures we see the latest status written by hardware.
     * This matches Linux's dma_rmb() in e1000_clean_rx_irq().
     */
    KeMemoryBarrier();

    /* Process received descriptors up to budget limit */
    while (WorkDone < Budget)
    {
        RxDesc = &RxQueue->Descriptors[Head];

        if (Adapter->IsIgc)
        {
            AdvDesc = (volatile E1000_ADV_RECEIVE_DESCRIPTOR *)RxDesc;
            StatusError = AdvDesc->StatusError;
            if (!(StatusError & E1000_ADV_RXD_STAT_DD))
                break;
            KeMemoryBarrier();
            PacketLength = AdvDesc->Length;
            Failed = (StatusError & E1000_ADV_RXD_ERR_RXE) != 0;
            EndOfPacket = (StatusError & E1000_ADV_RXD_STAT_EOP) != 0;
            /* TODO: report the I225/I226 advanced write-back checksum results */
            ChecksumStatus = 0;
            ChecksumErrors = 0;
        }
        else
        {
            /* Check if descriptor is done (DD bit set) */
            if (!(RxDesc->Status & E1000_RXDESC_STAT_DD))
            {
                break;  /* No more completed descriptors */
            }

            /*
             * Read barrier after checking DD status.
             * Ensures we read packet data only after confirming DD is set.
             */
            KeMemoryBarrier();

            PacketLength = RxDesc->Length;
            Failed = (RxDesc->Errors & (E1000_RXDESC_ERR_CE | E1000_RXDESC_ERR_SE | E1000_RXDESC_ERR_SEQ |
                                        E1000_RXDESC_ERR_CXE | E1000_RXDESC_ERR_RXE)) != 0;
            EndOfPacket = (RxDesc->Status & E1000_RXDESC_STAT_EOP) != 0;
            ChecksumStatus = RxDesc->Status;
            ChecksumErrors = RxDesc->Errors;
        }

        RxBuffer = &RxQueue->Buffers[Head];

        /* Count this as work done regardless of success/failure */
        WorkDone++;

        /* Check for errors */
        if (Failed)
        {
            RxQueue->ReceiveErrors++;
            goto NextDescriptor;
        }

        /* Check for end-of-packet (we don't support multi-descriptor packets) */
        if (!EndOfPacket)
        {
            RxQueue->ReceiveErrors++;
            goto NextDescriptor;
        }

        /* Validate packet length */
        if (PacketLength < E1000_MIN_FRAME_SIZE || PacketLength > E1000_MAX_FRAME_SIZE)
        {
            RxQueue->ReceiveErrors++;
            goto NextDescriptor;
        }

        ASSERT(!(RxBuffer->Flags & E1000_RX_BUFFER_IN_USE));
        Nbl = RxBuffer->NetBufferList;
        Mdl = RxBuffer->Mdl;
        ASSERT(Nbl != NULL);
        ASSERT(Mdl != NULL);

        /* Protocols and filters may have left the list as they liked */
        NdisAdjustMdlLength(Mdl, PacketLength);
        NetBuffer = NET_BUFFER_LIST_FIRST_NB(Nbl);
        ASSERT(NetBuffer != NULL);
        NET_BUFFER_NEXT_NB(NetBuffer) = NULL;
        NET_BUFFER_FIRST_MDL(NetBuffer) = Mdl;
        NET_BUFFER_CURRENT_MDL(NetBuffer) = Mdl;
        NET_BUFFER_CURRENT_MDL_OFFSET(NetBuffer) = 0;
        NET_BUFFER_DATA_OFFSET(NetBuffer) = 0;
        NET_BUFFER_DATA_LENGTH(NetBuffer) = PacketLength;
        NET_BUFFER_LIST_STATUS(Nbl) = NDIS_STATUS_SUCCESS;
        RtlZeroMemory(Nbl->NetBufferListInfo, sizeof(Nbl->NetBufferListInfo));

        RxBuffer->Flags |= E1000_RX_BUFFER_IN_USE;
        RxQueue->Outstanding++;
        ASSERT(RxQueue->Outstanding <= RxQueue->Count);

        /* Set checksum offload status */
        ChecksumInfo.Value = 0;

        if (ChecksumStatus & E1000_RXDESC_STAT_IPCS)
        {
            /* IP checksum was calculated */
            if (ChecksumErrors & E1000_RXDESC_ERR_IPE)
            {
                ChecksumInfo.Receive.IpChecksumFailed = 1;
            }
            else
            {
                ChecksumInfo.Receive.IpChecksumSucceeded = 1;
            }
        }

        if (ChecksumStatus & E1000_RXDESC_STAT_TCPCS)
        {
            /* TCP/UDP checksum was calculated */
            if (ChecksumErrors & E1000_RXDESC_ERR_TCPE)
            {
                ChecksumInfo.Receive.TcpChecksumFailed = 1;
            }
            else
            {
                ChecksumInfo.Receive.TcpChecksumSucceeded = 1;
            }
        }

        NET_BUFFER_LIST_INFO(Nbl, TcpIpChecksumNetBufferListInfo) = ChecksumInfo.Value;

        /* Add to NBL chain */
        NET_BUFFER_LIST_NEXT_NBL(Nbl) = NULL;
        if (NblChain == NULL)
        {
            NblChain = Nbl;
        }
        else
        {
            NET_BUFFER_LIST_NEXT_NBL(LastNbl) = Nbl;
        }
        LastNbl = Nbl;

        PacketsReceived++;
        RxQueue->BytesReceived += PacketLength;

NextDescriptor:
        /* Clear descriptor status for reuse */
        if (Adapter->IsIgc)
        {
            AdvDesc = (volatile E1000_ADV_RECEIVE_DESCRIPTOR *)RxDesc;
            AdvDesc->Address = RxBuffer->PhysicalAddress.QuadPart;
            AdvDesc->StatusError = 0;
            AdvDesc->Length = 0;
            AdvDesc->Vlan = 0;
        }
        else
        {
            RxDesc->Status = 0;
            RxDesc->Errors = 0;
            RxDesc->Length = 0;
        }

        /* Advance head */
        Head = (Head + 1) % RxQueue->Count;
    }

    RxQueue->Head = Head;
    E1000ReclaimRxBuffers(RxQueue, E1000_RX_BUFFER_WRITE);
    RxQueue->PacketsReceived += PacketsReceived;

    NdisReleaseSpinLock(&RxQueue->Lock);

    /* Indicate packets to NDIS */
    if (NblChain != NULL)
    {
        NdisMIndicateReceiveNetBufferLists(
            Adapter->MiniportAdapterHandle,
            NblChain,
            0,      /* Port number */
            PacketsReceived,
            NDIS_RECEIVE_FLAGS_DISPATCH_LEVEL
            );
    }

    /* Update adapter statistics */
    InterlockedExchangeAdd64((LONG64*)&Adapter->Statistics.RxPackets, PacketsReceived);

    return WorkDone;
}


/* ============================================================================
 * E1000ReturnNetBufferLists - Return NBLs back to the miniport
 *
 * Called by NDIS when protocol drivers are done with indicated NBLs.
 *
 * Buffers come back in any order. The tail register is written once per
 * E1000_RX_BUFFER_WRITE free slots, because each write is a slow trip to the card.
 * ============================================================================ */

VOID
NTAPI
E1000ReturnNetBufferLists(
    _In_ NDIS_HANDLE MiniportAdapterContext,
    _In_ PNET_BUFFER_LIST NetBufferLists,
    _In_ ULONG ReturnFlags
    )
{
    PE1000_ADAPTER Adapter = (PE1000_ADAPTER)MiniportAdapterContext;
    PE1000_RX_QUEUE RxQueue = &Adapter->RxQueues[0];
    PE1000_RX_BUFFER RxBuffer;
    PNET_BUFFER_LIST Nbl;
    PNET_BUFFER_LIST NextNbl;
    ULONG_PTR Index;
    BOOLEAN PauseDone;

    UNREFERENCED_PARAMETER(ReturnFlags);

    NdisAcquireSpinLock(&RxQueue->Lock);

    for (Nbl = NetBufferLists; Nbl != NULL; Nbl = NextNbl)
    {
        NextNbl = NET_BUFFER_LIST_NEXT_NBL(Nbl);

        Index = (ULONG_PTR)NET_BUFFER_LIST_MINIPORT_RESERVED(Nbl)[0];
        ASSERT(Index < RxQueue->Count);
        RxBuffer = &RxQueue->Buffers[Index];
        ASSERT(RxBuffer->NetBufferList == Nbl);
        ASSERT(RxBuffer->Flags & E1000_RX_BUFFER_IN_USE);
        RxBuffer->Flags &= ~E1000_RX_BUFFER_IN_USE;
        ASSERT(RxQueue->Outstanding != 0);
        RxQueue->Outstanding--;
    }

    E1000ReclaimRxBuffers(RxQueue, E1000_RX_BUFFER_WRITE);

    PauseDone = RxQueue->PausePending && RxQueue->Outstanding == 0;
    if (PauseDone)
    {
        RxQueue->PausePending = FALSE;
    }

    NdisReleaseSpinLock(&RxQueue->Lock);

    if (PauseDone)
    {
        E1000CompletePause(Adapter);
        NdisMPauseComplete(Adapter->MiniportAdapterHandle);
    }
}


/* TRUE when protocols hold no receive buffer. Otherwise the last return completes the pause */
BOOLEAN
E1000PauseReceive(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    BOOLEAN Done;

    ASSERT(InterlockedCompareExchange(&RxQueue->Adapter->Flags, 0, 0) & E1000_FLAG_ADAPTER_PAUSING);

    NdisAcquireSpinLock(&RxQueue->Lock);
    ASSERT(!RxQueue->PausePending);
    Done = RxQueue->Outstanding == 0;
    RxQueue->PausePending = !Done;
    NdisReleaseSpinLock(&RxQueue->Lock);
    return Done;
}


/* ============================================================================
 * E1000RefillRxBuffers - Flush pending RDT update
 *
 * Called periodically or at end of receive indication to ensure any
 * pending cleaned buffers are returned to hardware even if below threshold.
 * This prevents buffer starvation on low-traffic paths.
 * ============================================================================ */

VOID
E1000RefillRxBuffers(
    _In_ PE1000_RX_QUEUE RxQueue
    )
{
    NdisAcquireSpinLock(&RxQueue->Lock);
    E1000ReclaimRxBuffers(RxQueue, 1);
    NdisReleaseSpinLock(&RxQueue->Lock);
}


/* ============================================================================
 * E1000RxIndicateDpc - DPC routine for RX indication
 *
 * Note: This DPC is typically not used in the main interrupt path.
 * The main interrupt DPC (E1000MiniportInterruptDpc) calls E1000IndicateReceive
 * directly with budget support. This DPC is a fallback for other use cases.
 * ============================================================================ */

VOID
NTAPI
E1000RxIndicateDpc(
    _In_ PKDPC Dpc,
    _In_opt_ PVOID DeferredContext,
    _In_opt_ PVOID SystemArgument1,
    _In_opt_ PVOID SystemArgument2
    )
{
    PE1000_RX_QUEUE RxQueue = (PE1000_RX_QUEUE)DeferredContext;

    UNREFERENCED_PARAMETER(Dpc);
    UNREFERENCED_PARAMETER(SystemArgument1);
    UNREFERENCED_PARAMETER(SystemArgument2);

    ASSERT(KeGetCurrentIrql() == DISPATCH_LEVEL);

    if (RxQueue != NULL)
    {
        /*
         * When called from standalone DPC (not main interrupt path),
         * use the default budget. The main interrupt handler uses
         * NDIS throttle parameters for budget control.
         */
        E1000IndicateReceive(RxQueue, E1000_RX_DEFAULT_BUDGET);
    }
}
