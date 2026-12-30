/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The e1000e driver keeps what a full ring has no room for, and completes every list once
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/dd/e1000e/e1000.h"

static VOID WriteRegister(volatile ULONG *Register, ULONG Value);

#undef WRITE_REGISTER_ULONG
#define WRITE_REGISTER_ULONG WriteRegister
#include "drivers/network/dd/e1000e/send_ndis6.c"
#include <hostrt.h>

#define LISTS 1000
#define FRAME 1000

static E1000_ADAPTER Adapter;
static E1000_TRANSMIT_DESCRIPTOR Ring[E1000_NUM_TX_DESC];
static E1000_TX_BUFFER Buffers[E1000_NUM_TX_DESC];
static ULONG Tdt, Tdh, Doorbells;
static NET_BUFFER_LIST Lists[LISTS];
static NET_BUFFER NetBuffers[LISTS][3];
static int Completed[LISTS], Sent[LISTS][3], Order, OutOfOrder, Failed;

static struct
{
    MDL Mdl;
    PFN_NUMBER Pages[2];
} Mdls[LISTS][3];

static VOID WriteRegister(volatile ULONG *Register, ULONG Value)
{
    if ((PUCHAR)Register == (PUCHAR)Adapter.IoBase + E1000RegisterOffset(FALSE, E1000_REG_TDT))
    {
        Tdt = Value;
        Doorbells++;
    }
}

VOID NTAPI NdisMSendNetBufferListsComplete(NDIS_HANDLE Handle, PNET_BUFFER_LIST NetBufferList, ULONG Flags)
{
    PNET_BUFFER_LIST Next;

    for (; NetBufferList; NetBufferList = Next)
    {
        Next = NET_BUFFER_LIST_NEXT_NBL(NetBufferList);
        Completed[NetBufferList - Lists]++;
        if (NET_BUFFER_LIST_STATUS(NetBufferList) != NDIS_STATUS_SUCCESS)
            Failed++;
        NET_BUFFER_LIST_NEXT_NBL(NetBufferList) = (PNET_BUFFER_LIST)(ULONG_PTR)0xdead;
    }
}

/* The card sends up to Count frames and reports only the descriptors that ask for it */
static VOID Card(ULONG Count)
{
    ULONG Frame, List, Buffer;

    while (Count && Tdh != Tdt)
    {
        Frame = (ULONG)((Ring[Tdh].Address >> (PAGE_SHIFT + 1)) & 0x7FFFF) - 1;
        List = Frame / 3;
        Buffer = Frame % 3;
        if (Ring[Tdh].Command & E1000_TXDESC_RS)
            Ring[Tdh].Status |= E1000_TXDESC_DD;
        if (Ring[Tdh].Command & E1000_TXDESC_EOP)
        {
            Sent[List][Buffer]++;
            if ((int)Frame < Order)
                OutOfOrder++;
            Order = Frame;
            Count--;
        }
        Tdh = (Tdh + 1) % E1000_NUM_TX_DESC;
    }
}

static VOID Build(ULONG BufferCount)
{
    ULONG List, Buffer;

    RtlZeroMemory(Lists, sizeof(Lists));
    RtlZeroMemory(NetBuffers, sizeof(NetBuffers));
    RtlZeroMemory(Completed, sizeof(Completed));
    RtlZeroMemory(Sent, sizeof(Sent));
    Order = OutOfOrder = Failed = 0;
    for (List = 0; List < LISTS; List++)
    {
        for (Buffer = 0; Buffer < BufferCount; Buffer++)
        {
            PNET_BUFFER NetBuffer = &NetBuffers[List][Buffer];
            PMDL Mdl = &Mdls[List][Buffer].Mdl;

            Mdl->Next = NULL;
            Mdl->ByteCount = FRAME;
            Mdl->ByteOffset = PAGE_SIZE - FRAME / 2;
            Mdls[List][Buffer].Pages[0] = ((PFN_NUMBER)List * 3 + Buffer + 1) * 2;
            Mdls[List][Buffer].Pages[1] = Mdls[List][Buffer].Pages[0] + 0x100000;
            NET_BUFFER_FIRST_MDL(NetBuffer) = NET_BUFFER_CURRENT_MDL(NetBuffer) = Mdl;
            NET_BUFFER_DATA_LENGTH(NetBuffer) = FRAME;
            if (Buffer + 1 < BufferCount)
                NET_BUFFER_NEXT_NB(NetBuffer) = NetBuffer + 1;
        }
        NET_BUFFER_LIST_FIRST_NB(&Lists[List]) = NetBuffers[List];
    }
}

static VOID Send(ULONG First, ULONG Count)
{
    ULONG Index;

    for (Index = First; Index < First + Count; Index++)
        NET_BUFFER_LIST_NEXT_NBL(&Lists[Index]) = Index + 1 < First + Count ? &Lists[Index + 1] : NULL;
    E1000SendNetBufferLists(&Adapter, &Lists[First], 0, 0);
}

static int Wrong(ULONG BufferCount)
{
    ULONG List, Buffer;
    int Result = 0;

    for (List = 0; List < LISTS; List++)
    {
        Result += Completed[List] != 1;
        for (Buffer = 0; Buffer < BufferCount; Buffer++)
            Result += Sent[List][Buffer] != 1;
    }
    return Result;
}

int main(void)
{
    static UCHAR Registers[0x20000];
    PE1000_TX_QUEUE Queue = &Adapter.TxQueues[0];
    ULONG Buffers1, Rounds, Before;

    Adapter.IoBase = (PVOID)Registers;
    Adapter.Flags = E1000_FLAG_ADAPTER_STARTED;
    Queue->Adapter = &Adapter;
    Queue->Descriptors = Ring;
    Queue->Buffers = Buffers;
    Queue->Count = E1000_NUM_TX_DESC;
    Queue->Available = Queue->Count;
    NdisAllocateSpinLock(&Queue->Lock);

    for (Buffers1 = 1; Buffers1 <= 3; Buffers1 += 2)
    {
        Build(Buffers1);
        Doorbells = 0;
        Send(0, LISTS);
        HOST_CHECK_MSG(Doorbells == 1, "one chain rang the doorbell %u times", (unsigned)Doorbells);
        HOST_CHECK_MSG(Failed == 0, "%d lists failed because the ring was full", Failed);
        for (Rounds = 0; Rounds < 4 * LISTS && Tdh != Tdt; Rounds++)
        {
            Card(37);
            E1000ProcessTxCompletions(Queue);
        }
        HOST_CHECK_MSG(Wrong(Buffers1) == 0, "%d lists or frames were not sent and completed exactly once", Wrong(Buffers1));
        HOST_CHECK_MSG(OutOfOrder == 0, "%d frames overtook an earlier one", OutOfOrder);
        HOST_CHECK_MSG(Queue->Available == (LONG)Queue->Count, "%d descriptors are left", (int)Queue->Available);
    }

    Build(1);
    NET_BUFFER_DATA_LENGTH(&NetBuffers[1][0]) = E1000_MAX_FRAME_SIZE + 1;
    Send(0, 3);
    HOST_CHECK_MSG(Completed[1] == 1 && Failed == 1 && !Completed[0] && !Completed[2], "a frame that is too long took others with it");
    Card(3);
    E1000ProcessTxCompletions(Queue);
    HOST_CHECK_MSG(Completed[0] == 1 && Completed[2] == 1 && Failed == 1, "the frames around it were not sent");

    /* 700 one-frame lists need 1400 descriptors: the ring takes the first ones, the rest can be cancelled */
    Build(1);
    for (Before = 0; Before < LISTS; Before++)
        NDIS_SET_NET_BUFFER_LIST_CANCEL_ID(&Lists[Before], (PVOID)(ULONG_PTR)(1 + Before % 2));
    Send(0, 700);
    E1000CancelSend(&Adapter, (PVOID)(ULONG_PTR)2);
    Before = Failed;
    HOST_CHECK_MSG(Before > 200 && Before < 350, "%u of the 350 lists with this id were cancelled", (unsigned)Before);
    for (Rounds = 0; Rounds < 100 && Tdh != Tdt; Rounds++)
    {
        Card(37);
        E1000ProcessTxCompletions(Queue);
    }
    for (Before = 0, Rounds = 0; Before < 700; Before++)
        Rounds += Completed[Before] != 1;
    HOST_CHECK_MSG(Rounds == 0, "%u lists were not completed exactly once", (unsigned)Rounds);

    Build(1);
    Send(0, 700);
    E1000AbortPendingSends(Queue, NDIS_STATUS_PAUSED);
    Card(700);
    E1000ProcessTxCompletions(Queue);
    for (Before = 0, Rounds = 0; Before < 700; Before++)
        Rounds += Completed[Before] != 1;
    HOST_CHECK_MSG(Rounds == 0, "%u lists were not completed exactly once around a pause", (unsigned)Rounds);
    return HOST_CHECK_DONE();
}
