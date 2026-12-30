/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Frames built under the lwIP core lock reach the card before the next holder of the lock can send
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

#define VOID void
#define TRUE 1
#define FALSE 0
#define ASSERT HOST_CHECK
#define IEEE_802_ADDR_LENGTH 6
#define LAN_PROTO_IPv4 0
#define LAN_PROTO_ARP 1
#define LAN_PROTO_IPv6 2
#define ETYPE_IPv4 0x0008
#define ETYPE_ARP 0x0608
#define ETYPE_IPv6 0xDD86
#define NDIS_DEFAULT_PORT_NUMBER 0
#define NDIS_SEND_FLAGS_DISPATCH_LEVEL 1
#define DISPATCH_LEVEL 2
#define NdisMedium802_3 0
#define NdisMediumIP 19
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_NOT_ACCEPTED 0x00010003
#define UlongToPtr(v) ((PVOID)(uintptr_t)(v))
#define NET_BUFFER_LIST_INFO(Nbl, Id) ((Nbl)->FrameType)
#define TI_DbgPrint(Level, Arguments)

typedef void *PVOID;
typedef uint32_t ULONG, *PULONG, NDIS_STATUS;
typedef uint16_t USHORT;
typedef unsigned char BOOLEAN, UCHAR;
typedef struct _KTHREAD { int Id; } *PKTHREAD;
typedef struct _NET_BUFFER_LIST { struct _NET_BUFFER_LIST *Next; PVOID ProtocolReserved[2], FrameType; int Id; } NET_BUFFER_LIST, *PNET_BUFFER_LIST;
typedef struct { UCHAR DstAddr[6], SrcAddr[6]; USHORT EType; } ETH_HEADER, *PETH_HEADER;
typedef int32_t LONG;
typedef UCHAR *PUCHAR;
typedef struct { struct { int64_t OutBytes; LONG OutUnicast, OutNUnicast; } Stats; } IP_INTERFACE, *PIP_INTERFACE;
typedef struct { PVOID Context, NdisHandle; int32_t PendingSends; int Media; ULONG HeaderSize; UCHAR HWAddress[6]; } LAN_ADAPTER, *PLAN_ADAPTER;

#define NET_BUFFER_LIST_NEXT_NBL(Nbl) ((Nbl)->Next)
#define NET_BUFFER_LIST_FIRST_NB(Nbl) (Nbl)
#define NET_BUFFER_DATA_LENGTH(Nb) 100
#define ReadAcquire(p) (*(p))
#define ReadPointerAcquire(p) (*(PVOID *)(p))
#define WritePointerRelease(p, v) (*(PVOID *)(p) = (v))
#define InterlockedExchangeAdd64(p, v) (*(p) += (v))
#define InterlockedIncrement(p) (++*(p))
#define RtlCopyMemory memcpy
#define RtlFillMemory(d, n, v) memset(d, v, n)
#define KeGetCurrentIrql() 0

unsigned int HostChecks, HostCheckFailures;

static struct _KTHREAD Threads[2];
static int Current, Locked, Calls, Order[400], Sent;
static int lock_tcpip_core;

static PKTHREAD KeGetCurrentThread(void)
{
    return &Threads[Current];
}
static void OtherThread(void);

static void sys_mutex_lock(int *Lock) { HOST_CHECK(!Locked); Locked = 1; }

/* The other thread gets the lock the moment it is free */
static void sys_mutex_unlock(int *Lock)
{
    HOST_CHECK(Locked);
    Locked = 0;
    if (Current == 0)
        OtherThread();
}

static void NdisSendNetBufferLists(PVOID Handle, PNET_BUFFER_LIST List, int Port, int Flags)
{
    Calls++;
    for (; List; List = List->Next)
        Order[Sent++] = List->Id;
}

static PVOID volatile LibTCPCoreOwner;

#include "send-batch.h"

static LAN_ADAPTER Adapters[2];
static NET_BUFFER_LIST Lists[400];
static ETH_HEADER Headers[400];
static int Built;

static void Build(int Adapter, int Count)
{
    static UCHAR Address[6];

    while (Count--)
    {
        Lists[Built].ProtocolReserved[0] = &Headers[Built];
        Lists[Built].Id = Built;
        LANSendFrame(&Adapters[Adapter], &Lists[Built], Address, LAN_PROTO_IPv4);
        Built++;
    }
}

static void OtherThread(void)
{
    static int Running;

    if (Running)
        return;
    Running = 1;
    Current = 1;
    LibTCPLockCore();
    Build(0, 2);
    LibTCPUnlockCore();
    Current = 0;
    Running = 0;
}

static int Ordered(void)
{
    int Index;

    for (Index = 0; Index < Sent; Index++)
    {
        if (Order[Index] != Index)
            return 0;
    }
    return Sent == Built;
}

/* A tunnel adapter gets the packet as it is, with the type it cannot read from a link header */
static void BareIp(void)
{
    static const struct { UCHAR First; ULONG Protocol, Type; } Packets[] =
        { { 0x45, LAN_PROTO_IPv4, ETYPE_IPv4 }, { 0x60, LAN_PROTO_IPv6, ETYPE_IPv6 } };
    LAN_ADAPTER Tunnel = { 0 };
    IP_INTERFACE Interface = { 0 };
    NET_BUFFER_LIST List;
    UCHAR Packet[20], Expected[20];
    ULONG Index, Type;

    Tunnel.Context = &Interface;
    Tunnel.PendingSends = 1;
    Tunnel.Media = NdisMediumIP;
    for (Index = 0; Index < 2; Index++)
    {
        memset(&List, 0, sizeof(List));
        memset(Packet, 0x5A, sizeof(Packet));
        Packet[0] = Packets[Index].First;
        memcpy(Expected, Packet, sizeof(Packet));
        List.ProtocolReserved[0] = Packet;
        LANSendFrame(&Tunnel, &List, NULL, Packets[Index].Protocol);
        HOST_CHECK(!memcmp(Packet, Expected, sizeof(Packet)));
        HOST_CHECK((uintptr_t)List.FrameType == Packets[Index].Type);
        HOST_CHECK(Interface.Stats.OutUnicast == (LONG)Index + 1 && !Interface.Stats.OutNUnicast);
        Type = 0;
        HOST_CHECK(GetPacketTypeFromHeaderBuffer(&Tunnel, Packet, 1, &Type) == NDIS_STATUS_SUCCESS);
        HOST_CHECK(Type == Packets[Index].Type);
    }
    Packet[0] = 0x50;
    HOST_CHECK(GetPacketTypeFromHeaderBuffer(&Tunnel, Packet, 1, &Type) == NDIS_STATUS_NOT_ACCEPTED);
}

int main(void)
{
    static IP_INTERFACE Interface;
    int Index;

    for (Index = 0; Index < 2; Index++)
    {
        Adapters[Index].Context = &Interface;
        Adapters[Index].PendingSends = 1;
    }

    LibTCPLockCore();
    Build(0, 30);
    HOST_CHECK(Calls == 0);
    LibTCPUnlockCore();
    HOST_CHECK_MSG(Ordered(), "frame %d went out first, %d of %d were sent", Order[0], Sent, Built);
    HOST_CHECK_MSG(Calls == 2, "two holders of the lock made %d calls", Calls);

    LibTCPLockCore();
    Build(0, 100);
    Build(1, 3);
    Build(0, 1);
    LibTCPUnlockCore();
    HOST_CHECK_MSG(Ordered(), "a long batch over two cards went out of order, %d of %d were sent", Sent, Built);

    /* Without the lock every frame goes on its own */
    Calls = 0;
    Build(0, 3);
    HOST_CHECK(Calls == 3 && Ordered());
    BareIp();
    return HOST_CHECK_DONE();
}
