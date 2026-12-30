/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The e1000e receive ring keeps its size, never gives away a held buffer and costs few register accesses
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/dd/e1000e/e1000.h"

static VOID WriteRegister(volatile ULONG *Register, ULONG Value);
static ULONG ReadRegister(volatile ULONG *Register);

#undef WRITE_REGISTER_ULONG
#define WRITE_REGISTER_ULONG WriteRegister
#undef READ_REGISTER_ULONG
#define READ_REGISTER_ULONG ReadRegister
#include "drivers/network/dd/e1000e/receive_ndis6.c"
#include "drivers/network/dd/e1000e/send_ndis6.c"
#include "drivers/network/dd/e1000e/control_ndis6.c"
#include "drivers/network/dd/e1000e/interrupt_ndis6.c"
#include <hostrt.h>

#define RING E1000_NUM_RX_DESC
#define ALL_CAUSES (E1000_IMS_RXQ0 | E1000_IMS_TXQ0 | E1000_IMS_OTHER)

static E1000_ADAPTER Adapter;
static UCHAR Registers[0x20000];
static E1000_RECEIVE_DESCRIPTOR Descriptors[RING];
static E1000_TRANSMIT_DESCRIPTOR TxDescriptors[E1000_NUM_TX_DESC];
static E1000_RX_BUFFER Buffers[RING];
static E1000_TX_BUFFER TxBuffers[E1000_NUM_TX_DESC];
static NET_BUFFER_LIST Lists[RING];
static NET_BUFFER NetBuffers[RING];
static MDL Mdls[RING];
static USHORT Memory[RING];

static ULONG Rdh, Ims, Icr, Reads, Writes, LinkUpdates;
static USHORT Serial, Expected;
static int Overwritten, OutOfOrder, WrongLength, PausesCompleted;
static BOOLEAN Hold;
static PNET_BUFFER_LIST Held[2 * RING];
static USHORT HeldSerial[2 * RING];
static ULONG HeldCount;

static PULONG Reg(ULONG Offset)
{
    return (PULONG)&Registers[Offset];
}

static VOID WriteRegister(volatile ULONG *Register, ULONG Value)
{
    ULONG Offset = (ULONG)((PUCHAR)Register - Registers);

    Writes++;
    if (Offset == E1000_REG_IMS)
        Ims |= Value;
    else if (Offset == E1000_REG_IMC)
        Ims &= ~Value;
    else if (Offset == E1000_REG_ICS)
        Icr |= Value;
    else if (Offset == E1000_REG_RDH)
        Rdh = Value;
    else
        *Register = Value;
}

static ULONG ReadRegister(volatile ULONG *Register)
{
    ULONG Offset = (ULONG)((PUCHAR)Register - Registers);
    ULONG Value;

    Reads++;
    if (Offset != E1000_REG_ICR)
        return *Register;
    Value = Icr;
    Icr = 0;
    return Value;
}

VOID NTAPI NdisMIndicateReceiveNetBufferLists(NDIS_HANDLE Handle, PNET_BUFFER_LIST List, NDIS_PORT_NUMBER Port,
                                             ULONG Count, ULONG Flags)
{
    PNET_BUFFER_LIST Next;
    ULONG Index;

    for (; List != NULL; List = Next)
    {
        Next = NET_BUFFER_LIST_NEXT_NBL(List);
        NET_BUFFER_LIST_NEXT_NBL(List) = NULL;
        Index = (ULONG)(List - Lists);
        OutOfOrder += (SHORT)(Memory[Index] - Expected) < 0;
        Expected = Memory[Index] + 1;
        WrongLength += NET_BUFFER_DATA_LENGTH(NET_BUFFER_LIST_FIRST_NB(List)) != 60u + Memory[Index] % 1000 ||
                       NET_BUFFER_DATA_OFFSET(NET_BUFFER_LIST_FIRST_NB(List)) != 0;
        /* What a protocol that parsed the frame leaves behind */
        NET_BUFFER_DATA_OFFSET(NET_BUFFER_LIST_FIRST_NB(List)) = 14;
        NET_BUFFER_DATA_LENGTH(NET_BUFFER_LIST_FIRST_NB(List)) = 1;
        if (Hold)
        {
            HeldSerial[HeldCount] = Memory[Index];
            Held[HeldCount++] = List;
        }
        else
        {
            E1000ReturnNetBufferLists(&Adapter, List, 0);
        }
    }
}

VOID NTAPI NdisMPauseComplete(NDIS_HANDLE Handle)
{
    PausesCompleted++;
}

VOID NTAPI E1000UpdateLinkStatus(PE1000_ADAPTER Changed)
{
    LinkUpdates++;
}

/* The card stores up to Count frames, with these descriptor errors, and says how many it had room for */
static ULONG Card(ULONG Count, UCHAR Errors)
{
    ULONG Stored = 0;

    while (Stored < Count && Rdh != *Reg(E1000_REG_RDT))
    {
        if (Buffers[Rdh].Flags & E1000_RX_BUFFER_IN_USE)
            Overwritten++;
        Memory[Rdh] = Serial;
        Descriptors[Rdh].Length = 60 + Serial % 1000;
        Descriptors[Rdh].Errors = Errors;
        Descriptors[Rdh].Status = E1000_RXDESC_STAT_DD | E1000_RXDESC_STAT_EOP;
        Serial++;
        Rdh = (Rdh + 1) % RING;
        Stored++;
    }
    if (Stored)
        Icr |= E1000_IMS_RXQ0 | E1000_IMS_RXT0;
    return Stored;
}

/* Sends every message whose cause is raised and unmasked, the way the 82574 does with EIAC */
static ULONG Interrupts(VOID)
{
    static const ULONG Causes[] = { E1000_IMS_RXQ0, E1000_IMS_TXQ0, E1000_IMS_OTHER };
    NDIS_RECEIVE_THROTTLE_PARAMETERS Throttle;
    ULONG Message, Taken = 0, Targets;
    BOOLEAN Queue, Again;

    do
    {
        Again = FALSE;
        for (Message = 0; Message < 3; Message++)
        {
            if (!(Icr & Ims & Causes[Message]))
                continue;
            Icr &= ~(Causes[Message] & *Reg(E1000_REG_EIAC));
            Ims &= ~(Causes[Message] & *Reg(E1000_REG_EIAC));
            Queue = FALSE;
            Taken++;
            if (E1000MiniportMessageInterrupt(&Adapter, Message, &Queue, &Targets) && Queue)
            {
                KIRQL Irql;

                KeRaiseIrql(DISPATCH_LEVEL, &Irql);
                Throttle.MaxNblsToIndicate = NDIS_INDICATE_ALL_NBLS;
                E1000MiniportMessageInterruptDpc(&Adapter, Message, NULL, &Throttle, NULL);
                KeLowerIrql(Irql);
            }
            Again = TRUE;
            if (Taken > 10000)
                return Taken;
        }
    } while (Again);
    return Taken;
}

static VOID ReturnHeld(ULONG Index)
{
    PNET_BUFFER_LIST List = Held[Index];

    HOST_CHECK_MSG(Memory[List - Lists] == HeldSerial[Index], "the card overwrote a buffer a protocol held");
    Held[Index] = Held[--HeldCount];
    HeldSerial[Index] = HeldSerial[HeldCount];
    E1000ReturnNetBufferLists(&Adapter, List, 0);
}

static VOID Init(VOID)
{
    PE1000_RX_QUEUE Rx = &Adapter.RxQueues[0];
    PE1000_TX_QUEUE Tx = &Adapter.TxQueues[0];
    ULONG Index;

    Adapter.IoBase = (PVOID)Registers;
    Adapter.IsPCIe = TRUE;
    Adapter.InterruptMode = E1000InterruptModeMsix;
    Adapter.MsixInfo.VectorCount = 5;
    Adapter.TxQueueCount = Adapter.RxQueueCount = 1;
    Adapter.Flags = E1000_FLAG_ADAPTER_STARTED;
    Adapter.CurrentItr = 1;
    Adapter.ItrSetting = E1000_ITR_SETTING_BULK_LATENCY;
    Rx->Adapter = Tx->Adapter = &Adapter;
    Rx->Count = RING;
    Rx->Descriptors = Descriptors;
    Rx->Buffers = Buffers;
    Rx->Tail = RING - 1;
    Tx->Count = Tx->Available = E1000_NUM_TX_DESC;
    Tx->Descriptors = TxDescriptors;
    Tx->Buffers = TxBuffers;
    NdisAllocateSpinLock(&Rx->Lock);
    NdisAllocateSpinLock(&Tx->Lock);
    for (Index = 0; Index < RING; Index++)
    {
        Mdls[Index].ByteCount = E1000_RX_BUFFER_SIZE;
        NET_BUFFER_LIST_FIRST_NB(&Lists[Index]) = &NetBuffers[Index];
        NET_BUFFER_LIST_MINIPORT_RESERVED(&Lists[Index])[0] = (PVOID)(ULONG_PTR)Index;
        Buffers[Index].NetBufferList = &Lists[Index];
        Buffers[Index].Mdl = &Mdls[Index];
        Buffers[Index].PhysicalAddress.QuadPart = Index + 1;
    }
    E1000StartRxQueue(Rx);
    E1000EnableInterrupts(&Adapter);
}

int main(void)
{
    static NDIS_MINIPORT_PAUSE_PARAMETERS Pause;
    static NDIS_MINIPORT_RESTART_PARAMETERS Restart;
    PE1000_RX_QUEUE Rx = &Adapter.RxQueues[0];
    ULONG Round, Taken, Room;
    NDIS_STATUS Status;

    Init();

    Reads = Writes = 0;
    for (Taken = Round = 0; Round < 1000; Round++)
    {
        Card(64, 0);
        Taken += Interrupts();
    }
    HOST_CHECK_MSG(Expected == (USHORT)64000 && !OutOfOrder && !WrongLength, "64000 frames sent, next is %u, %d out of order, %d damaged",
                   Expected, OutOfOrder, WrongLength);
    HOST_CHECK_MSG(Taken == 1000, "1000 bursts interrupted %u times", (unsigned)Taken);
    HOST_CHECK_MSG(!Reads, "%u register reads for 1000 bursts", (unsigned)Reads);
    HOST_CHECK_MSG(Writes <= 3000, "%u register writes for 1000 bursts of 64 frames", (unsigned)Writes);

    Icr |= E1000_IMS_TXQ0;
    Reads = Writes = 0;
    Interrupts();
    HOST_CHECK_MSG(!Reads && Writes == 1, "a sent frame costs %u reads and %u writes", (unsigned)Reads, (unsigned)Writes);
    HOST_CHECK_MSG(!LinkUpdates, "the link state was read %u times without a change", (unsigned)LinkUpdates);

    Card(1, 0);
    Icr |= E1000_IMS_OTHER | E1000_IMS_LSC;
    Ims &= ~E1000_IMS_RXQ0;
    Interrupts();
    HOST_CHECK_MSG(LinkUpdates == 1, "a link change was handled %u times", (unsigned)LinkUpdates);
    HOST_CHECK_MSG(Icr & E1000_IMS_RXQ0, "the link change swallowed a receive interrupt");
    Ims |= E1000_IMS_RXQ0;
    Interrupts();
    HOST_CHECK_MSG((Ims & ALL_CAUSES) == ALL_CAUSES, "causes %#x stay masked", (unsigned)(ALL_CAUSES & ~Ims));

    for (Round = 0; Round < 2 * RING; Round++)
    {
        Card(1, E1000_RXDESC_ERR_CE);
        Interrupts();
    }
    Room = Card(RING, 0);
    HOST_CHECK_MSG(Room > RING - 1 - E1000_RX_BUFFER_WRITE, "after damaged frames the ring takes %u", (unsigned)Room);
    Interrupts();
    Expected = Serial;
    Card(1, E1000_RXDESC_ERR_TCPE);
    Interrupts();
    HOST_CHECK_MSG(Expected == Serial, "a frame with a wrong TCP checksum was not indicated");

    Hold = TRUE;
    srand(1);
    for (Round = 0; Round < 20000; Round++)
    {
        Card(rand() % 40, 0);
        Interrupts();
        while (HeldCount > (ULONG)(rand() % 300))
            ReturnHeld(rand() % HeldCount);
    }
    HOST_CHECK_MSG(!Overwritten, "the card wrote %d times into held buffers", Overwritten);
    HOST_CHECK_MSG(!OutOfOrder && !WrongLength, "%d out of order, %d damaged", OutOfOrder, WrongLength);
    HOST_CHECK(Rx->Outstanding == HeldCount);

    /* A reset while protocols hold buffers */
    while (HeldCount > 10)
        ReturnHeld(HeldCount - 1);
    Card(5, 0);
    Rdh = 0;
    *Reg(E1000_REG_RDT) = 0;
    E1000StartRxQueue(Rx);
    Expected = Serial;
    Card(20, 0);
    Interrupts();
    HOST_CHECK_MSG(Expected == Serial && !OutOfOrder, "after a reset the next frame is %u, not %u", Expected, Serial);

    Status = E1000MiniportPause(&Adapter, &Pause);
    HOST_CHECK_MSG(Status == NDIS_STATUS_PENDING, "a pause with held buffers returned %#x", (unsigned)Status);
    while (HeldCount > 1)
        ReturnHeld(rand() % HeldCount);
    HOST_CHECK(!PausesCompleted);
    ReturnHeld(0);
    HOST_CHECK_MSG(PausesCompleted == 1, "the pause completed %d times", PausesCompleted);
    Room = Card(RING, 0);
    HOST_CHECK_MSG(Room > RING - 1 - E1000_RX_BUFFER_WRITE, "after all returns the ring takes %u", (unsigned)Room);
    HOST_CHECK(!Interrupts());
    Hold = FALSE;
    Status = E1000MiniportRestart(&Adapter, &Restart);
    HOST_CHECK(Status == NDIS_STATUS_SUCCESS);
    Interrupts();
    HOST_CHECK_MSG(Expected == Serial, "frames received during the pause were lost");
    Status = E1000MiniportPause(&Adapter, &Pause);
    HOST_CHECK_MSG(Status == NDIS_STATUS_SUCCESS && PausesCompleted == 1, "an idle pause returned %#x", (unsigned)Status);
    return HOST_CHECK_DONE();
}
