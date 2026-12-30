/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        include/ports.h
 * PURPOSE:     Port allocation
 * PROGRAMMERS: arty (ayerkes@speakeasy.net)
 * REVISIONS:
 *   arty 20041114 Created
 */

#pragma once

#define DYNAMIC_PORT_FIRST 49152
#define DYNAMIC_PORT_LAST  65535

/* Milliseconds a closed connection stays in TIME-WAIT */
#define TCP_PORT_QUIET_TIME 120000

typedef struct _PORT_SET {
    RTL_BITMAP ProtoBitmap;
    PVOID ProtoBitBuffer;
    UINT StartingPort;
    UINT PortsToOversee;
    KSPIN_LOCK Lock;
    /* Ports released in the current and in the previous quiet period, NULL when they may be reused at once */
    PULONG Released[2];
    ULONGLONG ReleaseTime;
    ULONG QuietTime;
} PORT_SET, *PPORT_SET;

NTSTATUS PortsStartup( PPORT_SET PortSet,
		       UINT StartingPort,
		       UINT PortsToManage );
VOID PortsShutdown( PPORT_SET PortSet );
NTSTATUS PortsSetQuietTime( PPORT_SET PortSet, ULONG Milliseconds );
VOID DeallocatePort( PPORT_SET PortSet, ULONG Port );
BOOLEAN AllocatePort( PPORT_SET PortSet, ULONG Port );
ULONG AllocateAnyPort( PPORT_SET PortSet );
ULONG AllocatePortFromRange( PPORT_SET PortSet, ULONG Lowest, ULONG Highest );
ULONG AllocatePortFromRangeExcluding( PPORT_SET PortSet, ULONG Lowest, ULONG Highest,
                                      PPORT_SET ExcludeSet );
