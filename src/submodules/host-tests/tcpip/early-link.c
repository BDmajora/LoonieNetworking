/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A link that changes while the network binds to the adapter ends in its last state
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

#define ASSERT HOST_CHECK
#define TRUE 1
#define FALSE 0
#define VOID void
#define NTAPI
#define _Requires_lock_held_(Lock)
#define _In_
#define _In_opt_
#define _Inout_
#define MIN_TRACE 0
#define DEBUG_DATALINK 0
#define TI_DbgPrint(Level, Message) ((void)0)
#define NonPagedPool 0
#define CONTEXT_TAG 0
#define CONTAINING_RECORD(Address, Type, Field) ((Type *)((char *)(Address) - offsetof(Type, Field)))
#define STATUS_SUCCESS 0
#define NT_SUCCESS(Status) ((Status) >= 0)
#define NDIS_STATUS_SUCCESS 0
#define NDIS_STATUS_MEDIA_CONNECT 0x4001000B
#define NDIS_STATUS_MEDIA_DISCONNECT 0x4001000C
#define NDIS_STATUS_RESET_START 0x40010004
#define NDIS_STATUS_RESET_END 0x40010005
#define NDIS_STATUS_LINK_STATE 0x40010017
#define LAN_STATE_OPENING 0
#define LAN_STATE_RESETTING 1
#define LAN_STATE_STARTED 2
#define LAN_STATE_STOPPED 3
#define LOOKAHEAD_SIZE 128
#define IEEE_802_ADDR_LENGTH 6
#define IF_TYPE_ETHERNET_CSMACD 6
#define ExAllocatePoolWithTag(Type, Size, Tag) calloc(1, Size)
#define ExFreePoolWithTag(Block, Tag) free(Block)

typedef void *PVOID, *NDIS_HANDLE;
typedef unsigned char BOOLEAN, UCHAR, *PUCHAR;
typedef uint32_t ULONG, UINT;
typedef uint64_t ULONG64;
typedef int32_t NTSTATUS, NDIS_STATUS;
typedef int KIRQL, KSPIN_LOCK, UNICODE_STRING;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef enum { MediaConnectStateUnknown, MediaConnectStateConnected, MediaConnectStateDisconnected } NDIS_MEDIA_CONNECT_STATE;
typedef enum { MediaDuplexStateUnknown, MediaDuplexStateHalf } NDIS_MEDIA_DUPLEX_STATE;
enum { NdisMediumIP = 19, NdisPhysicalMediumWirelessLan = 1, NdisPhysicalMediumWirelessWan = 8, NdisPhysicalMediumNative802_11 = 9 };
enum { NdisRequestSetInformation, OID_GEN_CURRENT_LOOKAHEAD, OID_GEN_CURRENT_PACKET_FILTER };
typedef struct { NDIS_MEDIA_CONNECT_STATE MediaConnectState; ULONG64 XmitLinkSpeed; } NDIS_LINK_STATE, *PNDIS_LINK_STATE;
typedef struct { NDIS_STATUS StatusCode; PVOID StatusBuffer; ULONG StatusBufferSize; } NDIS_STATUS_INDICATION, *PNDIS_STATUS_INDICATION;
typedef struct
{
    ULONG MtuSize, BoundIfIndex, IfType, AccessType, ConnectionType, PhysicalMediumType;
    BOOLEAN IfConnectorPresent;
    NDIS_MEDIA_CONNECT_STATE MediaConnectState;
    NDIS_MEDIA_DUPLEX_STATE MediaDuplexState;
    ULONG64 XmitLinkSpeed;
    PVOID ProtocolSection;
} NDIS_BIND_PARAMETERS, *PNDIS_BIND_PARAMETERS;
typedef struct
{
    ULONG Index, PhysicalMedium;
    UCHAR AccessType, ConnectionType;
    BOOLEAN ConnectorPresent, Wireless, HalfDuplex;
    ULONG64 TransmitLinkSpeed;
    UNICODE_STRING Name, Description;
} IP_INTERFACE, *PIP_INTERFACE;
typedef struct
{
    PVOID Context;
    ULONG HeaderSize, MinFrameSize, MTU, AddressLength, IfType;
    PUCHAR Address;
    PVOID Transmit;
    BOOLEAN BareIp;
} LLIP_BIND_INFO;
typedef struct LAN_ADAPTER
{
    KSPIN_LOCK Lock;
    LIST_ENTRY ReconfigureQueue;
    BOOLEAN ReconfigureActive;
    int WorkRundown;
    int Closing;
    UCHAR State, OldState;
    BOOLEAN CompletingReset;
    PVOID Context;
    ULONG Media, MTU, HeaderSize, MaxPacketSize, MinFrameSize, HWAddressLength, PacketFilter;
    UCHAR HWAddress[6];
    ULONG64 LinkSpeed;
    NDIS_STATUS EarlyStatus;
} LAN_ADAPTER, *PLAN_ADAPTER;
typedef struct _RECONFIGURE_CONTEXT
{
    LIST_ENTRY ListEntry;
    ULONG State;
    PLAN_ADAPTER Adapter;
    PIP_INTERFACE Interface;
    ULONG64 LinkSpeed;
} RECONFIGURE_CONTEXT, *PRECONFIGURE_CONTEXT;

unsigned int HostChecks, HostCheckFailures;

static LAN_ADAPTER Card;
static IP_INTERFACE Wire;
static UCHAR LanAllHostsMac[6];
static int Moment, Due, References;
static NDIS_LINK_STATE News;

static void Reached(void);

#define InitializeListHead(Head) ((Head)->Flink = (Head)->Blink = (Head))
#define IsListEmpty(Head) ((Head)->Flink == (Head))
static void InsertTailList(PLIST_ENTRY Head, PLIST_ENTRY Entry) { Entry->Flink = Head; Entry->Blink = Head->Blink; Head->Blink->Flink = Entry; Head->Blink = Entry; }
static void RemoveEntryList(PLIST_ENTRY Entry) { Entry->Blink->Flink = Entry->Flink; Entry->Flink->Blink = Entry->Blink; }
static void KeAcquireSpinLock(KSPIN_LOCK *Lock, KIRQL *Irql) { Reached(); HOST_CHECK(!*Lock); *Lock = 1; *Irql = 0; }
static void KeReleaseSpinLock(KSPIN_LOCK *Lock, KIRQL Irql) { (void)Irql; HOST_CHECK(*Lock); *Lock = 0; Reached(); }
static BOOLEAN ExAcquireRundownProtection(int *Rundown) { ++*Rundown; return TRUE; }
static void ExReleaseRundownProtection(int *Rundown) { HOST_CHECK(*Rundown > 0); --*Rundown; }
static BOOLEAN IPReferenceInterface(PIP_INTERFACE Interface) { HOST_CHECK(Interface == &Wire); References++; return TRUE; }
static void IPDereferenceInterface(PIP_INTERFACE Interface) { HOST_CHECK(Interface == &Wire); References--; }
static BOOLEAN ChewCreate(void (*Worker)(PVOID), PVOID Context) { (void)Worker; HOST_CHECK(Context == &Card); return TRUE; }
static void ReconfigureAdapterWorker(PVOID Context) { (void)Context; }
static NDIS_STATUS NDISCall(PLAN_ADAPTER Adapter, int Type, int Oid, PVOID Buffer, ULONG Size) { (void)Adapter; (void)Type; (void)Oid; (void)Buffer; (void)Size; Reached(); return NDIS_STATUS_SUCCESS; }
static PIP_INTERFACE IPCreateInterface(LLIP_BIND_INFO *Info) { (void)Info; Reached(); return &Wire; }
static void IPDestroyInterface(PIP_INTERFACE Interface) { (void)Interface; }
static void IPRegisterInterface(PIP_INTERFACE Interface) { (void)Interface; Reached(); }
static void IPUnregisterInterface(PIP_INTERFACE Interface) { (void)Interface; }
static void GetName(PVOID Section, UNICODE_STRING *Name) { (void)Section; (void)Name; Reached(); }
static NTSTATUS FindDeviceDescForAdapter(UNICODE_STRING *Name, UNICODE_STRING *Description) { (void)Name; (void)Description; Reached(); return STATUS_SUCCESS; }
static void LANUpdateMulticastList(PLAN_ADAPTER Adapter, PUCHAR Address, BOOLEAN Add) { (void)Adapter; (void)Address; (void)Add; Reached(); }
static void LANTransmit(void) { }

VOID NTAPI ProtocolStatusEx(NDIS_HANDLE BindingContext, PNDIS_STATUS_INDICATION StatusIndication);

#include "early-link-code.h"

/* Every call the binding makes is a moment at which another processor can bring the news of the driver */
static void Reached(void)
{
    NDIS_STATUS_INDICATION Indication = { NDIS_STATUS_LINK_STATE, &News, sizeof(News) };

    if (Card.Lock || Moment++ != Due)
        return;
    ProtocolStatusEx(&Card, &Indication);
}

static BOOLEAN Case(NDIS_MEDIA_CONNECT_STATE Before, NDIS_MEDIA_CONNECT_STATE After, int At)
{
    NDIS_BIND_PARAMETERS Parameters = { .MtuSize = 1400, .MediaConnectState = Before, .XmitLinkSpeed = Before == MediaConnectStateConnected ? 100 : 0 };
    PRECONFIGURE_CONTEXT Change = NULL;
    ULONG State = LAN_STATE_OPENING;
    ULONG64 Speed = 0;
    BOOLEAN Happened;

    memset(&Card, 0, sizeof(Card));
    InitializeListHead(&Card.ReconfigureQueue);
    News.MediaConnectState = After;
    News.XmitLinkSpeed = After == MediaConnectStateConnected ? 5000 : 0;
    Moment = References = 0;
    Due = At;
    HOST_CHECK(BindAdapter(&Card, &Parameters));
    Happened = Moment > Due;
    Due = -1;

    while (!IsListEmpty(&Card.ReconfigureQueue))
    {
        Change = CONTAINING_RECORD(Card.ReconfigureQueue.Flink, RECONFIGURE_CONTEXT, ListEntry);
        RemoveEntryList(&Change->ListEntry);
        HOST_CHECK(Change->Adapter == &Card && Change->Interface == &Wire);
        State = Change->State;
        Speed = Change->LinkSpeed;
        IPDereferenceInterface(Change->Interface);
        ExReleaseRundownProtection(&Card.WorkRundown);
        free(Change);
    }
    HOST_CHECK(!Card.WorkRundown && !References);
    if (Happened)
    {
        HOST_CHECK(State == (After == MediaConnectStateConnected ? LAN_STATE_STARTED : LAN_STATE_STOPPED));
        HOST_CHECK(Speed == News.XmitLinkSpeed);
    }
    else
    {
        HOST_CHECK(State == (Before == MediaConnectStateConnected ? LAN_STATE_STARTED : LAN_STATE_STOPPED));
        HOST_CHECK(Speed == Parameters.XmitLinkSpeed);
    }
    return Happened;
}

int main(void)
{
    int At;

    for (At = 0; Case(MediaConnectStateDisconnected, MediaConnectStateConnected, At); At++);
    HOST_CHECK(At > 8);
    for (At = 0; Case(MediaConnectStateConnected, MediaConnectStateDisconnected, At); At++);
    HOST_CHECK(At > 8);
    return HOST_CHECK_DONE();
}
