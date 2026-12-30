/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     An address is deprecated while the cable is out and probed again, still usable, once it is back
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

#define ASSERT HOST_CHECK
#define TRUE 1
#define FALSE 0
#define VOID void
#define CONTAINING_RECORD(Address, Type, Field) ((Type *)((char *)(Address) - offsetof(Type, Field)))
#define RtlEqualMemory(A, B, Size) (!memcmp(A, B, Size))
#define TcpipAcquireSpinLock(Lock, Irql) do { HOST_CHECK(!*(Lock)); *(Lock) = 1; *(Irql) = 0; } while (0)
#define TcpipReleaseSpinLock(Lock, Irql) do { HOST_CHECK(*(Lock) && !(Irql)); *(Lock) = 0; } while (0)
#define TcpipAcquireSpinLockAtDpcLevel(Lock) do { HOST_CHECK(!*(Lock)); *(Lock) = 1; } while (0)
#define TcpipReleaseSpinLockFromDpcLevel(Lock) do { HOST_CHECK(*(Lock)); *(Lock) = 0; } while (0)
#define TI_DbgPrint(Level, Message) ((void)0)
#define DN2H(Value) (Value)
#define max(A, B) ((A) > (B) ? (A) : (B))
#define STATUS_SUCCESS 0
#define STATUS_NOT_FOUND ((NTSTATUS)0xC0000225)
#define MIB_IF_OPER_STATUS_OPERATIONAL 5
#define MIB_IF_OPER_STATUS_DISCONNECTED 2
#define NDIS_LINK_SPEED_UNKNOWN (-1)
#define IP_DEFAULT_LINK_SPEED 100000
#define LAN_STATE_STOPPED 0
#define LAN_STATE_RESETTING 1
#define LAN_STATE_STARTED 2

typedef void *PVOID;
typedef unsigned char BOOLEAN;
typedef uint32_t ULONG, UINT, *PULONG, IPv4_RAW_ADDRESS;
typedef uint64_t ULONGLONG;
typedef int32_t NTSTATUS;
typedef int KIRQL, KSPIN_LOCK;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;
typedef struct _LIST_ENTRY { struct _LIST_ENTRY *Flink, *Blink; } LIST_ENTRY, *PLIST_ENTRY;
typedef struct { union { IPv4_RAW_ADDRESS IPv4Address; } Address; } IP_ADDRESS, *PIP_ADDRESS;
enum { IpDadStateInvalid, IpDadStateTentative, IpDadStateDuplicate, IpDadStateDeprecated, IpDadStatePreferred };

typedef struct { int State, OldState; BOOLEAN CompletingReset; UINT LinkSpeed, Speed, MTU; } LAN_ADAPTER, *PLAN_ADAPTER;
typedef struct
{
    PVOID Context;
    IP_ADDRESS Unicast, Netmask, Broadcast;
    ULONG DadTransmits, Index, AddressLength;
    unsigned char Address[6];
    BOOLEAN BareIp;
    UINT TransmitLinkSpeed, Speed, MTU;
} IP_INTERFACE, *PIP_INTERFACE;
typedef struct { PLAN_ADAPTER Adapter; PIP_INTERFACE Interface; int State; UINT LinkSpeed; } RECONFIGURE_CONTEXT, *PRECONFIGURE_CONTEXT;
typedef struct { ULONG Index, Address, DadState; LARGE_INTEGER CreationTime; } IP4_ADDRESS_INFO, *PIP4_ADDRESS_INFO;

static LIST_ENTRY NetTableListHead = { &NetTableListHead, &NetTableListHead };
static KSPIN_LOCK NetTableListLock;
static IP_INTERFACE Wire, Ring, *Loopback = &Ring;
static LAN_ADAPTER Card;
static ULONGLONG Now;
static int Signals, Reads, Invalidated, Probes, Announces, Discoveries;

static ULONGLONG KeQueryInterruptTime(void) { return Now; }
static void AddrInitIPv4(PIP_ADDRESS Address, IPv4_RAW_ADDRESS Value) { Address->Address.IPv4Address = Value; }
static BOOLEAN AddrIsUnspecified(PIP_ADDRESS Address) { return !Address->Address.IPv4Address; }
static BOOLEAN IPReferenceInterface(PIP_INTERFACE Interface) { return Interface != NULL; }
static void IPDereferenceInterface(PIP_INTERFACE Interface) { HOST_CHECK(Interface != NULL); }
static void NBSolicitIncomplete(PIP_INTERFACE Interface) { (void)Interface; }
static void NBInvalidateNeighborsForInterface(PIP_INTERFACE Interface) { (void)Interface; Invalidated++; }
static void RdiscStart(PIP_INTERFACE Interface) { (void)Interface; Discoveries++; }
static void ReadIpConfiguration(PIP_INTERFACE Interface) { (void)Interface; Reads++; }
static void TCPUpdateInterfaceIPInformation(PIP_INTERFACE Interface) { (void)Interface; }
static void TCPUpdateInterfaceLinkStatus(PIP_INTERFACE Interface) { (void)Interface; }
static void TiSignalChange(void) { HOST_CHECK(!NetTableListLock); Signals++; }

static void ARPTransmitDad(PIP_INTERFACE Interface, IPv4_RAW_ADDRESS Address, BOOLEAN Announce)
{
    HOST_CHECK(!NetTableListLock && Interface == &Wire && Address);
    if (Card.State != LAN_STATE_STARTED)
        return;
    if (Announce)
        Announces++;
    else
        Probes++;
}

VOID GetInterfaceConnectionStatus(PIP_INTERFACE Interface, PULONG Result);
BOOLEAN IsInterfaceOperational(PIP_INTERFACE Interface);
VOID NteDadRestart(PIP_INTERFACE Interface);

#include "relink-code.h"

unsigned int HostChecks, HostCheckFailures;

static IP_NTE Address;

static void Pass(ULONG Ticks)
{
    while (Ticks--)
    {
        Now += 1000000;
        NteDadTimeout();
    }
}

static ULONG State(void)
{
    IP4_ADDRESS_INFO Info = { 7, 0x0a090002 };

    HOST_CHECK(IPQueryAddressV4(&Info) == STATUS_SUCCESS);
    return Info.DadState;
}

static void Media(int State)
{
    RECONFIGURE_CONTEXT Context = { &Card, &Wire, State, Card.LinkSpeed };

    HOST_CHECK(ReconfigureAdapter(&Context));
}

static void Reset(void)
{
    memset(&Address, 0, sizeof(Address));
    memset(&Wire, 0, sizeof(Wire));
    memset(&Card, 0, sizeof(Card));
    Card.State = LAN_STATE_STARTED;
    Card.LinkSpeed = 10000000;
    Card.MTU = 1500;
    Wire.Context = &Card;
    Wire.Index = 7;
    Wire.DadTransmits = 3;
    Wire.AddressLength = 6;
    Wire.Address[0] = 0x52;
    Address.Interface = &Wire;
    Address.Unicast.Address.IPv4Address = 0x0a090002;
    Address.DadState = IpDadStatePreferred;
    Address.ListEntry.Flink = Address.ListEntry.Blink = &NetTableListHead;
    NetTableListHead.Flink = NetTableListHead.Blink = &Address.ListEntry;
    NteRefreshInterface(&Wire);
    Signals = Reads = Invalidated = Probes = Announces = Discoveries = 0;
}

int main(void)
{
    static unsigned char Other[6] = { 0x02 };

    Reset();
    HOST_CHECK(State() == IpDadStatePreferred);
    Media(LAN_STATE_STOPPED);
    HOST_CHECK(State() == IpDadStateDeprecated);
    HOST_CHECK(Signals == 1);
    HOST_CHECK(Invalidated == 1);
    HOST_CHECK(Wire.Unicast.Address.IPv4Address == 0x0a090002);
    Pass(50);
    HOST_CHECK(Probes == 0 && Announces == 0);

    Media(LAN_STATE_STARTED);
    HOST_CHECK(Signals == 2);
    HOST_CHECK(Reads == 0);
    HOST_CHECK(State() == IpDadStatePreferred);
    HOST_CHECK(Wire.Unicast.Address.IPv4Address == 0x0a090002);
    Pass(100);
    HOST_CHECK(Probes == 3);
    HOST_CHECK(Announces == 2);
    HOST_CHECK(State() == IpDadStatePreferred);
    HOST_CHECK(!Address.DadActive);

    Media(LAN_STATE_STARTED);
    Pass(100);
    HOST_CHECK(Probes == 3 && Announces == 2);

    Card.CompletingReset = TRUE;
    Card.State = LAN_STATE_RESETTING;
    Media(LAN_STATE_STARTED);
    Pass(100);
    HOST_CHECK(Probes == 3 && Announces == 2);
    HOST_CHECK(State() == IpDadStatePreferred);

    Reset();
    Media(LAN_STATE_STOPPED);
    Media(LAN_STATE_STARTED);
    Pass(12);
    HOST_CHECK(Probes == 2);
    NteDadConflict(&Wire, 0x0a090002, 0x0a090001, Other);
    HOST_CHECK(State() == IpDadStateDuplicate);
    HOST_CHECK(AddrIsUnspecified(&Wire.Unicast));
    Media(LAN_STATE_STOPPED);
    HOST_CHECK(State() == IpDadStateDuplicate);
    Media(LAN_STATE_STARTED);
    HOST_CHECK(State() == IpDadStateTentative);
    Pass(100);
    HOST_CHECK(State() == IpDadStatePreferred);
    HOST_CHECK(Wire.Unicast.Address.IPv4Address == 0x0a090002);

    Reset();
    Wire.DadTransmits = 0;
    Media(LAN_STATE_STOPPED);
    Media(LAN_STATE_STARTED);
    Pass(100);
    HOST_CHECK(Probes == 0);
    HOST_CHECK(State() == IpDadStatePreferred);

    return HOST_CHECK_DONE();
}
