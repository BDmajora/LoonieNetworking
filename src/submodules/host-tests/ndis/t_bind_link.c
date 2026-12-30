/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A protocol that opens an adapter while its link changes is told the last state
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

#define ASSERT HOST_CHECK
#define VOID void
#define _In_
#define _Out_
#define TRUE 1
#define FALSE 0
#define NonPagedPool 0
#define PASSIVE_LEVEL 0
#define MAXULONG_PTR UINTPTR_MAX
#define DbgPrint(...) ((void)0)
#define KeGetCurrentIrql() PASSIVE_LEVEL
#define CONTAINING_RECORD(Address, Type, Field) ((Type *)((char *)(Address) - offsetof(Type, Field)))
#define ExAllocatePoolWithTag(Type, Size, Tag) malloc(Size)
#define ExFreePoolWithTag(Block, Tag) free(Block)
#define RtlZeroMemory(Block, Size) memset(Block, 0, Size)
#define NDIS_LINK_SPEED_UNKNOWN UINT64_MAX
#define NDIS_DEFAULT_PORT_NUMBER 0
#define NDIS_OBJECT_TYPE_DEFAULT 0x80
#define NDIS_OBJECT_TYPE_STATUS_INDICATION 0x98
#define NDIS_LINK_STATE_REVISION_1 1
#define NDIS_STATUS_INDICATION_REVISION_1 1
#define NDIS_SIZEOF_LINK_STATE_REVISION_1 sizeof(NDIS_LINK_STATE)
#define NDIS_SIZEOF_STATUS_INDICATION_REVISION_1 sizeof(NDIS_STATUS_INDICATION)
enum
{
    NDIS_STATUS_MEDIA_CONNECT = 1, NDIS_STATUS_MEDIA_DISCONNECT, NDIS_STATUS_RESET_START, NDIS_STATUS_RESET_END, NDIS_STATUS_LINK_STATE,
    NDIS_STATUS_OPER_STATUS, NDIS_STATUS_LINK_SPEED_CHANGE, NDIS_STATUS_NETWORK_CHANGE, NDIS_STATUS_TASK_OFFLOAD_CURRENT_CONFIG,
    NDIS_STATUS_PACKET_FILTER, NDIS_STATUS_MEDIA_SPECIFIC_INDICATION, NDIS_STATUS_MEDIA_SPECIFIC_INDICATION_EX, NDIS_STATUS_DOT11_SCAN_CONFIRM,
    NDIS_STATUS_DOT11_MPDU_MAX_LENGTH_CHANGED, NDIS_STATUS_DOT11_ASSOCIATION_START, NDIS_STATUS_DOT11_ASSOCIATION_COMPLETION,
    NDIS_STATUS_DOT11_CONNECTION_START, NDIS_STATUS_DOT11_CONNECTION_COMPLETION, NDIS_STATUS_DOT11_ROAMING_START,
    NDIS_STATUS_DOT11_ROAMING_COMPLETION, NDIS_STATUS_DOT11_DISASSOCIATION, NDIS_STATUS_DOT11_TKIPMIC_FAILURE,
    NDIS_STATUS_DOT11_PMKID_CANDIDATE_LIST, NDIS_STATUS_DOT11_PHY_STATE_CHANGED, NDIS_STATUS_DOT11_LINK_QUALITY,
    NDIS_STATUS_DOT11_INCOMING_ASSOC_STARTED, NDIS_STATUS_DOT11_INCOMING_ASSOC_REQUEST_RECEIVED,
    NDIS_STATUS_DOT11_INCOMING_ASSOC_COMPLETION, NDIS_STATUS_DOT11_STOP_AP, NDIS_STATUS_DOT11_PHY_FREQUENCY_ADOPTED,
    NDIS_STATUS_DOT11_CAN_SUSTAIN_AP
};
enum { NdisMediaStateConnected, NdisMediaStateDisconnected };
enum { NdisPauseFunctionsUnsupported, NdisPauseFunctionsUnknown = 4 };

typedef void *PVOID, *NDIS_HANDLE;
typedef unsigned char BOOLEAN, UCHAR;
typedef uint32_t ULONG, UINT;
typedef uint64_t ULONG64;
typedef size_t SIZE_T;
typedef int NDIS_STATUS, KIRQL, KSPIN_LOCK;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef enum { MediaConnectStateUnknown, MediaConnectStateConnected, MediaConnectStateDisconnected } NDIS_MEDIA_CONNECT_STATE;
typedef enum { MediaDuplexStateUnknown, MediaDuplexStateHalf, MediaDuplexStateFull } NDIS_MEDIA_DUPLEX_STATE;
typedef struct { UCHAR Type, Revision; uint16_t Size; } NDIS_OBJECT_HEADER;
typedef struct
{
    NDIS_OBJECT_HEADER Header;
    NDIS_MEDIA_CONNECT_STATE MediaConnectState;
    NDIS_MEDIA_DUPLEX_STATE MediaDuplexState;
    ULONG64 XmitLinkSpeed, RcvLinkSpeed;
    int PauseFunctions;
} NDIS_LINK_STATE, *PNDIS_LINK_STATE;
typedef struct
{
    NDIS_OBJECT_HEADER Header;
    NDIS_HANDLE SourceHandle;
    ULONG PortNumber;
    NDIS_STATUS StatusCode;
    PVOID StatusBuffer;
    ULONG StatusBufferSize;
} NDIS_STATUS_INDICATION, *PNDIS_STATUS_INDICATION;
typedef struct
{
    NDIS_MEDIA_CONNECT_STATE MediaConnectState;
    NDIS_MEDIA_DUPLEX_STATE MediaDuplexState;
    ULONG64 XmitLinkSpeed, RcvLinkSpeed;
} NDIS_BIND_PARAMETERS, *PNDIS_BIND_PARAMETERS, GENERAL_ATTRIBUTES;
typedef void (*PROTOCOL_STATUS_EX_HANDLER)(NDIS_HANDLE, PNDIS_STATUS_INDICATION);
typedef void (*STATUS_HANDLER)(PVOID, NDIS_STATUS, PVOID, UINT);
typedef void (*STATUS_COMPLETE_HANDLER)(PVOID);
typedef struct { struct { PROTOCOL_STATUS_EX_HANDLER StatusHandlerEx; } Characteristics; } DRIVER_BLOCK;
typedef struct { GENERAL_ATTRIBUTES GeneralAttrs; LIST_ENTRY ProtocolBindingList; KSPIN_LOCK ProtocolBindingListLock; } NDIS6_ADAPTER_EXT, *PNDIS6_ADAPTER_EXT;
typedef struct
{
    PNDIS6_ADAPTER_EXT Ext;
    BOOLEAN IsNdis6;
    int Ndis6LegacyMediaState;
    ULONG64 Ndis6LegacyLinkSpeed;
    KSPIN_LOCK Ndis6LegacyBindingLock;
    struct { KSPIN_LOCK Lock; } NdisMiniportBlock;
    LIST_ENTRY ProtocolListHead;
} LOGICAL_ADAPTER, *PLOGICAL_ADAPTER;
#define NDIS6_EXT(Adapter) ((Adapter)->Ext)
typedef struct { DRIVER_BLOCK *DriverBlock; PLOGICAL_ADAPTER Adapter; NDIS_HANDLE ProtocolBindingContext; BOOLEAN IsLegacyMiniport; LIST_ENTRY AdapterLink; } NDIS6_PROTOCOL_BINDING, *PNDIS6_PROTOCOL_BINDING;
typedef struct
{
    LIST_ENTRY AdapterListEntry;
    struct { PVOID ProtocolBindingContext; } NdisOpenBlock;
    struct { struct { STATUS_HANDLER StatusHandler; STATUS_COMPLETE_HANDLER StatusCompleteHandler; } Chars; } *ProtocolBinding;
} ADAPTER_BINDING, *PADAPTER_BINDING;

unsigned int HostChecks, HostCheckFailures;

static NDIS6_ADAPTER_EXT Ext;
static LOGICAL_ADAPTER Card;
static NDIS_BIND_PARAMETERS Told;
static NDIS_LINK_STATE Heard;
static int Moment, FillAt, OpenAt, FlapAt, Deliveries;

static void Reached(void);
VOID Ndis6IndicateMissedLinkState(PNDIS6_PROTOCOL_BINDING Binding, const NDIS_BIND_PARAMETERS *Parameters);
static void KeAcquireSpinLock(KSPIN_LOCK *Lock, KIRQL *Irql) { Reached(); HOST_CHECK(!*Lock); *Lock = 1; *Irql = 0; }
static void KeReleaseSpinLock(KSPIN_LOCK *Lock, KIRQL Irql) { (void)Irql; HOST_CHECK(*Lock); *Lock = 0; Reached(); }
static BOOLEAN Ndis6ReferenceProtocolBinding(PNDIS6_PROTOCOL_BINDING Binding) { (void)Binding; return TRUE; }
static void Ndis6DereferenceProtocolBinding(PNDIS6_PROTOCOL_BINDING Binding) { (void)Binding; }
static BOOLEAN NdisReferenceAdapterBinding(PADAPTER_BINDING Binding) { (void)Binding; return TRUE; }
static void NdisDereferenceAdapterBinding(PADAPTER_BINDING Binding) { (void)Binding; }

#include "ndis_bind_link_code.h"

static void Indicate(NDIS_MEDIA_CONNECT_STATE State, ULONG64 Speed)
{
    NDIS_LINK_STATE Link = {{0}, State, MediaDuplexStateFull, Speed, Speed, 0};
    NDIS_STATUS_INDICATION Indication = {{0}, &Card, 0, NDIS_STATUS_LINK_STATE, &Link, sizeof(Link)};

    Ndis6FilterTerminalStatus(&Card, &Indication);
}

static void Hear(NDIS_HANDLE Context, PNDIS_STATUS_INDICATION Indication)
{
    HOST_CHECK(Context == &Heard);
    HOST_CHECK(Indication->StatusCode == NDIS_STATUS_LINK_STATE && Indication->StatusBufferSize >= sizeof(NDIS_LINK_STATE));
    HOST_CHECK(!Ext.ProtocolBindingListLock);
    /* Another change overtakes the delivery */
    if (Deliveries++ == FlapAt)
        Indicate(MediaConnectStateDisconnected, 7);
    Heard = *(PNDIS_LINK_STATE)Indication->StatusBuffer;
}

static DRIVER_BLOCK Protocol = {{Hear}};
static NDIS6_PROTOCOL_BINDING Binding = {&Protocol, &Card, &Heard, FALSE, {0}};

/* The steps of the opening protocol at the moments a lock is taken or left */
static void Reached(void)
{
    int Now;

    if (Ext.ProtocolBindingListLock || Card.NdisMiniportBlock.Lock)
        return;
    Now = Moment++;
    if (Now == FillAt)
    {
        Told = *(NDIS_BIND_PARAMETERS *)&Ext.GeneralAttrs;
        Heard.MediaConnectState = Told.MediaConnectState;
        Heard.XmitLinkSpeed = Told.XmitLinkSpeed;
    }
    if (Now == OpenAt)
    {
        Binding.AdapterLink.Flink = Binding.AdapterLink.Blink = &Ext.ProtocolBindingList;
        Ext.ProtocolBindingList.Flink = Ext.ProtocolBindingList.Blink = &Binding.AdapterLink;
        Ndis6IndicateMissedLinkState(&Binding, &Told);
    }
}

static void Case(int Fill, int Open, int Flap)
{
    memset(&Ext, 0, sizeof(Ext));
    memset(&Card, 0, sizeof(Card));
    memset(&Heard, 0, sizeof(Heard));
    Card.Ext = &Ext;
    Card.IsNdis6 = TRUE;
    Card.ProtocolListHead.Flink = Card.ProtocolListHead.Blink = &Card.ProtocolListHead;
    Ext.ProtocolBindingList.Flink = Ext.ProtocolBindingList.Blink = &Ext.ProtocolBindingList;
    Ext.GeneralAttrs.MediaConnectState = MediaConnectStateDisconnected;
    Moment = Deliveries = 0;
    FillAt = Fill;
    OpenAt = Open;
    FlapAt = Flap;
    Reached();
    Indicate(MediaConnectStateConnected, 5000);
    while (Moment <= Open)
        Reached();
    HOST_CHECK(Heard.MediaConnectState == Ext.GeneralAttrs.MediaConnectState);
    HOST_CHECK(Heard.XmitLinkSpeed == Ext.GeneralAttrs.XmitLinkSpeed);
    HOST_CHECK(Flap >= 0 || Heard.MediaConnectState == MediaConnectStateConnected);
}

int main(void)
{
    int Fill, Open;

    for (Fill = 0; Fill < 10; Fill++)
        for (Open = Fill; Open < 11; Open++)
            Case(Fill, Open, -1);
    Case(0, 10, 0);
    return HOST_CHECK_DONE();
}
