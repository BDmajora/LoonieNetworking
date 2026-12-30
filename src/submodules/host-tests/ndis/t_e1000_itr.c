/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The e1000e interrupt rate follows the traffic of the moment, not all traffic since the start
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/dd/e1000e/e1000.h"

static VOID HostNow(PLARGE_INTEGER Time);
#undef KeQuerySystemTime
#define KeQuerySystemTime HostNow
#include "drivers/network/dd/e1000e/interrupt_ndis6.c"
#include <hostrt.h>

static E1000_ADAPTER Adapter;
static LONGLONG Time = 1000000000;

static VOID HostNow(PLARGE_INTEGER Now)
{
    Now->QuadPart = Time;
}

/* The interval between two interrupts, in microseconds, after this much traffic in every millisecond */
static ULONG Interval(ULONG Milliseconds, ULONG RxPackets, ULONG RxBytes, ULONG TxPackets, ULONG TxBytes)
{
    while (Milliseconds--)
    {
        Time += 10000;
        Adapter.RxQueues[0].PacketsReceived += RxPackets;
        Adapter.RxQueues[0].BytesReceived += RxBytes;
        Adapter.TxQueues[0].PacketsSent += TxPackets;
        Adapter.TxQueues[0].BytesSent += TxBytes;
        E1000UpdateAdaptiveItr(&Adapter);
    }
    return Adapter.CurrentItr * 256 / 1000;
}

int main(void)
{
    static UCHAR Registers[0x20000];
    ULONG Us;

    Adapter.IoBase = (PVOID)Registers;
    Adapter.IsPCIe = TRUE;
    Adapter.TxQueueCount = Adapter.RxQueueCount = 1;
    E1000ConfigureInterruptThrottling(&Adapter);

    Us = Interval(2, 10, 700, 10, 700);
    HOST_CHECK_MSG(Us < 20, "small exchanges wait %u us", (unsigned)Us);
    Us = Interval(2000, 80, 80 * 1514, 40, 40 * 60);
    HOST_CHECK_MSG(Us > 200, "a 1 Gbit/s download interrupts every %u us", (unsigned)Us);
    Us = Interval(2, 10, 700, 10, 700);
    HOST_CHECK_MSG(Us < 20, "small exchanges wait %u us after a download", (unsigned)Us);
    Us = Interval(2, 2, 2 * 1514, 1, 60);
    HOST_CHECK_MSG(Us < 20, "a slow download waits %u us", (unsigned)Us);
    return HOST_CHECK_DONE();
}
