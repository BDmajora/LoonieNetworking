/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Which received frames a protocol that named frame types is given
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#include <assert.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#define ASSERT assert
#define _In_
#define TRUE 1
#define FALSE 0
#define ARRAYSIZE(a) (sizeof(a) / sizeof((a)[0]))
#define RtlCopyMemory memcpy
#define PtrToUshort(p) ((USHORT)(uintptr_t)(p))
typedef uint32_t ULONG;
typedef uint16_t USHORT, NET_FRAME_TYPE;
typedef unsigned char UCHAR, BOOLEAN, *PUCHAR;
typedef enum { NdisMedium802_3, NdisMediumIP = 19 } NDIS_MEDIUM;
typedef struct NET_BUFFER { struct NET_BUFFER *Next; ULONG Length; PUCHAR Data; } NET_BUFFER, *PNET_BUFFER;
typedef struct { PNET_BUFFER First; void *Info[1]; } NET_BUFFER_LIST, *PNET_BUFFER_LIST;
enum { NetBufferListFrameType };
#define NET_BUFFER_LIST_FIRST_NB(l) ((l)->First)
#define NET_BUFFER_NEXT_NB(b) ((b)->Next)
#define NET_BUFFER_LIST_INFO(l, i) ((l)->Info[i])
typedef struct { NDIS_MEDIUM Medium; } NDIS6_ADAPTER_EXT, *PNDIS6_ADAPTER_EXT;
typedef struct { PNDIS6_ADAPTER_EXT Ext; } *PLOGICAL_ADAPTER;
#define NDIS6_EXT(a) ((a)->Ext)
#define Ndis6AdapterProtocolMedium(e) ((e)->Medium)
typedef struct { PLOGICAL_ADAPTER Adapter; ULONG FrameTypeCount; NET_FRAME_TYPE FrameTypes[4]; } NDIS6_PROTOCOL_BINDING, *PNDIS6_PROTOCOL_BINDING;

static void *
NdisGetDataBuffer(PNET_BUFFER Buffer, ULONG Bytes, void *Storage, ULONG Align, ULONG Offset)
{
    (void)Storage; (void)Align; (void)Offset;
    return Buffer->Length >= Bytes ? Buffer->Data : NULL;
}

#include "ndis_frame_type_code.h"

static int Failures, Checks;
#define CHECK(c) do { Checks++; if (!(c)) { Failures++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)
#define NET16(x) ((USHORT)((x) << 8 | (x) >> 8))

int main(void)
{
    NDIS6_ADAPTER_EXT Ext = {NdisMedium802_3};
    struct { PNDIS6_ADAPTER_EXT Ext; } Adapter = {&Ext};
    NDIS6_PROTOCOL_BINDING Binding = {(PLOGICAL_ADAPTER)&Adapter, 1, {NET16(0x0800)}};
    UCHAR Data[64] = {0};
    NET_BUFFER Buffer = {NULL, sizeof(Data), Data};
    NET_BUFFER_LIST List = {&Buffer, {NULL}};

    Data[12] = 0x08;
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));
    Data[12] = 0x86; Data[13] = 0xDD;
    CHECK(!Ndis6RxBindingWantsFrame(&Binding, &List));
    Data[12] = 0x81; Data[13] = 0x00; Data[16] = 0x08;
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));

    /* No link header: bytes 12 to 15 of an IPv4 packet are its source address, and the miniport names the type */
    Ext.Medium = NdisMediumIP;
    Data[0] = 0x45; Data[12] = 10; Data[13] = 77; Data[16] = 10;
    List.Info[NetBufferListFrameType] = (void *)(uintptr_t)NET16(0x0800);
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));
    Buffer.Length = 1;
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));
    Buffer.Length = sizeof(Data);
    Data[12] = 0x08; Data[13] = 0x00;
    List.Info[NetBufferListFrameType] = (void *)(uintptr_t)NET16(0x86DD);
    CHECK(!Ndis6RxBindingWantsFrame(&Binding, &List));
    List.Info[NetBufferListFrameType] = NULL;
    Data[12] = 10;
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));
    Binding.FrameTypeCount = 0;
    CHECK(Ndis6RxBindingWantsFrame(&Binding, &List));

    printf("ndis frame type: %d checks, %d failures\n", Checks, Failures);
    return Failures != 0;
}
