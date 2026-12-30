/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Receive buffers returned on two processors never move the e1000e receive tail back
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/dd/e1000e/e1000.h"
#include <hostrace.h>

static VOID WriteRegister(volatile ULONG *Register, ULONG Value);

#undef WRITE_REGISTER_ULONG
#define WRITE_REGISTER_ULONG WriteRegister
#include "drivers/network/dd/e1000e/receive_ndis6.c"
#include <hostrt.h>

#define RING 256

static E1000_ADAPTER Adapter;
static ULONG Rdt;
static int Returned, MovedBack, OtherWrites;
static NET_BUFFER_LIST Lists[RING];
static E1000_RX_BUFFER Buffers[RING];
static BOOLEAN OtherProcessorReturns;

/* The other processor returns its buffers while this write is on its way to the device */
static VOID WriteRegister(volatile ULONG *Register, ULONG Value)
{
    if ((PUCHAR)Register != (PUCHAR)Adapter.IoBase + E1000RegisterOffset(FALSE, E1000_REG_RDT))
    {
        OtherWrites++;
        return;
    }
    if (OtherProcessorReturns)
    {
        OtherProcessorReturns = FALSE;
        HostRacePoint();
    }
    MovedBack += Value < Rdt;
    Rdt = Value;
}

static VOID Return(int Count)
{
    PNET_BUFFER_LIST First = &Lists[Returned];
    int Index;

    for (Index = 0; Index < Count; Index++)
        NET_BUFFER_LIST_NEXT_NBL(&First[Index]) = Index + 1 < Count ? &First[Index + 1] : NULL;
    Returned += Count;
    E1000ReturnNetBufferLists(&Adapter, First, 0);
}

static VOID OtherProcessor(VOID)
{
    Return(E1000_RX_BUFFER_WRITE);
    Return(4);
}

int main(void)
{
    static UCHAR Registers[0x20000];
    PE1000_RX_QUEUE Queue = &Adapter.RxQueues[0];
    ULONG Index;

    Adapter.IoBase = (PVOID)Registers;
    Queue->Count = RING;
    Queue->Adapter = &Adapter;
    Queue->Buffers = Buffers;
    Queue->Head = RING - 1;
    Queue->Outstanding = RING - 1;
    for (Index = 0; Index < RING - 1; Index++)
    {
        Buffers[Index].Flags = E1000_RX_BUFFER_IN_USE;
        Buffers[Index].NetBufferList = &Lists[Index];
        NET_BUFFER_LIST_MINIPORT_RESERVED(&Lists[Index])[0] = (PVOID)(ULONG_PTR)Index;
    }
    NdisAllocateSpinLock(&Queue->Lock);

    Return(E1000_RX_BUFFER_WRITE - 1);
    HOST_CHECK_MSG(!Rdt && Queue->CleanedCount == E1000_RX_BUFFER_WRITE - 1, "a short batch was given to the hardware");
    Return(1);
    HOST_CHECK_MSG(Rdt == E1000_RX_BUFFER_WRITE && !Queue->CleanedCount, "a full batch left RDT at %u", (unsigned)Rdt);

    HostRaceLock = &Queue->Lock.SpinLock;
    HostRaceRoutine = OtherProcessor;
    OtherProcessorReturns = TRUE;
    Return(E1000_RX_BUFFER_WRITE);
    HOST_CHECK_MSG(Returned == 3 * E1000_RX_BUFFER_WRITE + 4 && Queue->Tail == (ULONG)Returned,
                   "%d buffers returned, the software tail is %u", Returned, (unsigned)Queue->Tail);
    HOST_CHECK_MSG(!MovedBack, "RDT moved back to %u", (unsigned)Rdt);
    HOST_CHECK_MSG(Queue->Tail - Rdt == Queue->CleanedCount, "%u buffers are not given to the hardware, %u are counted",
                   (unsigned)(Queue->Tail - Rdt), (unsigned)Queue->CleanedCount);
    HOST_CHECK_MSG(!OtherWrites, "%d other registers were written", OtherWrites);
    return HOST_CHECK_DONE();
}
