/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The filter engine sees which question an ICMP packet of a raw socket belongs to
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <arpa/inet.h>
#include "../hostwdk/include/hostcheck.h"

#define ASSERT HOST_CHECK
#define TRUE 1
#define FALSE 0
#define VOID void
#define _In_
#define _Inout_
#define NTAPI
#define DN2H(Value) ntohl(Value)
#define IPPROTO_ICMP 1
#define IF_TYPE_ETHERNET_CSMACD 6
#define IF_TYPE_SOFTWARE_LOOPBACK 24
#define RtlZeroMemory(Address, Size) memset(Address, 0, Size)

typedef void *PVOID, *HANDLE;
typedef unsigned char BOOLEAN, UCHAR;
typedef uint16_t USHORT;
typedef uint32_t ULONG, IPv4_RAW_ADDRESS;
typedef uint64_t ULONG64;
typedef struct _WFP_SHIM_PROCESS WFP_SHIM_PROCESS, *PWFP_SHIM_PROCESS;
typedef uint8_t UINT8;
typedef uint16_t UINT16;
typedef struct { UCHAR VerIHL, Tos; USHORT TotalLength, Id, FlagsFragOfs; UCHAR Ttl, Protocol; USHORT Checksum;
                 IPv4_RAW_ADDRESS SrcAddr, DstAddr; } IPv4_HEADER;
typedef struct { ULONG Index, IfType; } IP_INTERFACE, *PIP_INTERFACE;
typedef struct { ULONG64 WfpEndpointId; HANDLE ProcessId; PWFP_SHIM_PROCESS WfpProcess; } ADDRESS_FILE, *PADDRESS_FILE;
typedef struct
{
    ULONG64 EndpointId;
    BOOLEAN Outbound, Loopback;
    UCHAR Protocol;
    ULONG LocalAddress, RemoteAddress;
    USHORT LocalPort, RemotePort;
    ULONG InterfaceIndex, InterfaceType;
    HANDLE ProcessId;
    PWFP_SHIM_PROCESS Process;
    const VOID *IpHeader;
    ULONG IpHeaderSize;
    const VOID *TransportHeader;
    const VOID *Data;
    ULONG DataLength;
} WFP_SHIM_DATAGRAM, *PWFP_SHIM_DATAGRAM;

#include <raw_wfp_icmp.h>

static IP_INTERFACE LoopbackInterface = {1, IF_TYPE_SOFTWARE_LOOPBACK}, Lan = {2, IF_TYPE_ETHERNET_CSMACD};
static PIP_INTERFACE Loopback = &LoopbackInterface;
static WFP_SHIM_DATAGRAM Seen;
static int Calls;

static BOOLEAN WfpShimDatagramActive(void) { return TRUE; }
static BOOLEAN WfpShimClassifyDatagram(const WFP_SHIM_DATAGRAM *Datagram)
{
    Seen = *Datagram;
    ++Calls;
    return FALSE;
}

#include <raw_wfp_functions.h>

#define SELF 0x0A090002
#define PEER 0x0A090001
#define HOP  0x0A0900FE

unsigned int HostChecks, HostCheckFailures;
static UCHAR Bytes[128];

static ULONG
Header(ULONG Offset, UCHAR Words, UCHAR Protocol, ULONG From, ULONG To)
{
    IPv4_HEADER Ip = {(UCHAR)(0x40 | Words)};

    Ip.Protocol = Protocol;
    Ip.SrcAddr = htonl(From);
    Ip.DstAddr = htonl(To);
    memcpy(Bytes + Offset, &Ip, sizeof(Ip));
    return Offset + Words * 4;
}

static void
Expect(BOOLEAN Outbound, ULONG Size, ULONG Remote, USHORT Local, USHORT RemotePort)
{
    ADDRESS_FILE File = {7};
    ULONG Alignment[32];

    memcpy(Alignment, Bytes, sizeof(Bytes));
    HOST_CHECK(!RawIpClassify(&File, &Lan, Outbound, htonl(SELF), (IPv4_HEADER *)Alignment, Size));
    HOST_CHECK(Seen.EndpointId == 7 && Seen.Outbound == Outbound && Seen.LocalAddress == SELF);
    HOST_CHECK_MSG(Seen.RemoteAddress == Remote && Seen.LocalPort == Local && Seen.RemotePort == RemotePort,
                   "remote %x ports %u %u", Seen.RemoteAddress, Seen.LocalPort, Seen.RemotePort);
}

int
main(void)
{
    static const UCHAR Answers[][2] = {{0, 8}, {14, 13}, {16, 15}, {18, 17}, {8, 8}, {9, 9}};
    static const UCHAR Errors[] = {3, 4, 11, 12};
    ADDRESS_FILE Stack = {0};
    ULONG Index, At, Inner;

    HOST_CHECK(RawIpClassify(&Stack, &Lan, TRUE, 0, (IPv4_HEADER *)Bytes, 20) && !Calls);

    At = Header(0, 5, 1, 0, PEER);
    Bytes[At] = 8;
    Expect(TRUE, At + 8, PEER, 8, 0);
    Expect(TRUE, At + 7, PEER, 0, 0);
    Bytes[At] = 0;
    Expect(TRUE, At + 8, PEER, 0, 0);

    for (Index = 0; Index < sizeof(Answers) / sizeof(Answers[0]); Index++)
    {
        At = Header(0, 6, 1, PEER, SELF);
        Bytes[At] = Answers[Index][0];
        Expect(FALSE, At + 8, PEER, Answers[Index][1], 0);
        HOST_CHECK(Seen.IpHeaderSize == 24 && Seen.DataLength == 8);
    }

    for (Index = 0; Index < sizeof(Errors); Index++)
    {
        At = Header(0, 5, 1, HOP, SELF);
        Bytes[At] = Errors[Index];
        Bytes[At + 1] = 1;
        Inner = Header(At + 8, 6, 1, SELF, PEER);
        Bytes[Inner] = 8;
        Bytes[Inner + 1] = 0;
        Expect(FALSE, Inner + 8, PEER, 8, 0);
        Expect(FALSE, Inner + 1, HOP, Errors[Index], 1);
        Expect(FALSE, At + 8 + 19, HOP, Errors[Index], 1);
        Header(At + 8, 6, 17, SELF, PEER);
        Expect(FALSE, Inner + 8, HOP, Errors[Index], 1);
        Header(At + 8, 6, 1, PEER, SELF);
        Expect(FALSE, Inner + 8, HOP, Errors[Index], 1);
        Header(At + 8, 4, 1, SELF, PEER);
        Expect(FALSE, Inner + 8, HOP, Errors[Index], 1);
    }

    At = Header(0, 5, 2, PEER, SELF);
    Bytes[At] = 0x16;
    Expect(FALSE, At + 8, PEER, 0, 0);
    HOST_CHECK(!Seen.Loopback && Seen.InterfaceType == IF_TYPE_ETHERNET_CSMACD);
    Header(0, 5, 2, SELF, SELF);
    Expect(FALSE, At + 8, SELF, 0, 0);
    HOST_CHECK(Seen.Loopback && Seen.InterfaceType == IF_TYPE_SOFTWARE_LOOPBACK);
    return HOST_CHECK_DONE();
}
