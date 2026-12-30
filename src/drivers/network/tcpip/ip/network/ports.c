/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS TCP/IP protocol driver
 * FILE:        tcpip/ports.c
 * PURPOSE:     Port allocation
 * PROGRAMMERS: arty (ayerkes@speakeasy.net)
 * REVISIONS:
 *   arty 20041114 Created
 */

#include "precomp.h"
#include <bcrypt.h>

NTSTATUS PortsStartup( PPORT_SET PortSet,
		   UINT StartingPort,
		   UINT PortsToManage ) {
    PortSet->StartingPort = StartingPort;
    PortSet->PortsToOversee = PortsToManage;

    PortSet->ProtoBitBuffer =
	ExAllocatePoolWithTag( NonPagedPool, (PortSet->PortsToOversee + 7) / 8,
                               PORT_SET_TAG );
    if(!PortSet->ProtoBitBuffer) return STATUS_INSUFFICIENT_RESOURCES;
    RtlInitializeBitMap( &PortSet->ProtoBitmap,
			 PortSet->ProtoBitBuffer,
			 PortSet->PortsToOversee );
    RtlClearAllBits( &PortSet->ProtoBitmap );
    PortSet->Released[0] = PortSet->Released[1] = NULL;
    PortSet->ReleaseTime = 0;
    PortSet->QuietTime = 0;
    KeInitializeSpinLock( &PortSet->Lock );
    return STATUS_SUCCESS;
}

#define RELEASED_BYTES(PortSet) (((PortSet)->PortsToOversee + 31) / 32 * sizeof(ULONG))

/* A released port is chosen for a caller that names none only when this time has passed */
NTSTATUS PortsSetQuietTime( PPORT_SET PortSet, ULONG Milliseconds ) {
    PULONG Buffer;

    ASSERT(PortSet->Released[0] == NULL);
    ASSERT(Milliseconds != 0);

    Buffer = ExAllocatePoolWithTag( NonPagedPool, 2 * RELEASED_BYTES(PortSet), PORT_SET_TAG );
    if (!Buffer) return STATUS_INSUFFICIENT_RESOURCES;
    RtlZeroMemory( Buffer, 2 * RELEASED_BYTES(PortSet) );

    PortSet->QuietTime = Milliseconds;
    PortSet->ReleaseTime = KeQueryInterruptTime();
    PortSet->Released[1] = Buffer + RELEASED_BYTES(PortSet) / sizeof(ULONG);
    PortSet->Released[0] = Buffer;
    return STATUS_SUCCESS;
}

/* Called with the lock of the set held */
static VOID PortsExpireReleased( PPORT_SET PortSet ) {
    ULONGLONG Now = KeQueryInterruptTime(), Periods;
    PULONG Oldest;

    if (!PortSet->Released[0]) return;

    ASSERT(Now >= PortSet->ReleaseTime);
    Periods = (Now - PortSet->ReleaseTime) / ((ULONGLONG)PortSet->QuietTime * 10000);
    if (Periods == 0) return;

    Oldest = PortSet->Released[1];
    PortSet->Released[1] = PortSet->Released[0];
    PortSet->Released[0] = Oldest;
    RtlZeroMemory( PortSet->Released[0], RELEASED_BYTES(PortSet) );
    if (Periods > 1) RtlZeroMemory( PortSet->Released[1], RELEASED_BYTES(PortSet) );
    PortSet->ReleaseTime = Now;
}

static BOOLEAN PortsReleasedLately( PPORT_SET PortSet, ULONG Bit ) {
    ULONG Mask = 1UL << (Bit % 32);

    ASSERT(Bit < PortSet->PortsToOversee);
    return PortSet->Released[0] &&
           ((PortSet->Released[0][Bit / 32] | PortSet->Released[1][Bit / 32]) & Mask) != 0;
}

VOID PortsShutdown( PPORT_SET PortSet ) {
    if (PortSet->Released[0])
        ExFreePoolWithTag( min(PortSet->Released[0], PortSet->Released[1]), PORT_SET_TAG );
    ExFreePoolWithTag( PortSet->ProtoBitBuffer, PORT_SET_TAG );
}

VOID DeallocatePort( PPORT_SET PortSet, ULONG Port ) {
    KIRQL OldIrql;

    Port = htons(Port);
    ASSERT(Port >= PortSet->StartingPort);
    ASSERT(Port < PortSet->StartingPort + PortSet->PortsToOversee);

    KeAcquireSpinLock( &PortSet->Lock, &OldIrql );
    Port -= PortSet->StartingPort;
    RtlClearBits( &PortSet->ProtoBitmap, Port, 1 );
    if (PortSet->Released[0]) {
        PortsExpireReleased( PortSet );
        PortSet->Released[0][Port / 32] |= 1UL << (Port % 32);
    }
    KeReleaseSpinLock( &PortSet->Lock, OldIrql );
}

BOOLEAN AllocatePort( PPORT_SET PortSet, ULONG Port ) {
    BOOLEAN Clear;
    KIRQL OldIrql;

    Port = htons(Port);

    if ((Port < PortSet->StartingPort) ||
        (Port >= PortSet->StartingPort + PortSet->PortsToOversee))
    {
       return FALSE;
    }

    Port -= PortSet->StartingPort;

    KeAcquireSpinLock( &PortSet->Lock, &OldIrql );
    Clear = RtlAreBitsClear( &PortSet->ProtoBitmap, Port, 1 );
    if( Clear ) RtlSetBits( &PortSet->ProtoBitmap, Port, 1 );
    KeReleaseSpinLock( &PortSet->Lock, OldIrql );

    return Clear;
}

ULONG AllocateAnyPort( PPORT_SET PortSet ) {
    ULONG AllocatedPort;
    KIRQL OldIrql;

    KeAcquireSpinLock( &PortSet->Lock, &OldIrql );
    AllocatedPort = RtlFindClearBits( &PortSet->ProtoBitmap, 1, 0 );
    if( AllocatedPort != (ULONG)-1 ) {
	RtlSetBit( &PortSet->ProtoBitmap, AllocatedPort );
	AllocatedPort += PortSet->StartingPort;
	KeReleaseSpinLock( &PortSet->Lock, OldIrql );
	return htons(AllocatedPort);
    }
    KeReleaseSpinLock( &PortSet->Lock, OldIrql );

    return -1;
}

/* RFC 6056: a port nobody can predict. */
static ULONG RandomPortOffset( ULONG Count ) {
    ULONG Value = 0;
    NTSTATUS Status;

    ASSERT(Count != 0);
    Status = BCryptGenRandom( NULL, (PUCHAR)&Value, sizeof(Value), BCRYPT_USE_SYSTEM_PREFERRED_RNG );
    ASSERT(NT_SUCCESS(Status));
    if (!NT_SUCCESS(Status)) Value = (ULONG)KeQueryPerformanceCounter( NULL ).QuadPart;
    return Value % Count;
}

ULONG AllocatePortFromRange( PPORT_SET PortSet, ULONG Lowest, ULONG Highest ) {
    ULONG AllocatedPort, Start;
    KIRQL OldIrql;

    if ((Lowest < PortSet->StartingPort) || (Lowest > Highest) ||
        (Highest >= PortSet->StartingPort + PortSet->PortsToOversee))
    {
        return -1;
    }

    Lowest -= PortSet->StartingPort;
    Highest -= PortSet->StartingPort;
    Start = Lowest + RandomPortOffset( Highest - Lowest + 1 );

    KeAcquireSpinLock( &PortSet->Lock, &OldIrql );
    AllocatedPort = RtlFindClearBits( &PortSet->ProtoBitmap, 1, Start );
    if (AllocatedPort == (ULONG)-1 || AllocatedPort < Lowest || AllocatedPort > Highest)
    {
        AllocatedPort = RtlFindClearBits( &PortSet->ProtoBitmap, 1, Lowest );
        if (AllocatedPort != (ULONG)-1 && (AllocatedPort < Lowest || AllocatedPort > Highest))
            AllocatedPort = (ULONG)-1;
    }
    if( AllocatedPort != (ULONG)-1 ) {
	RtlSetBit( &PortSet->ProtoBitmap, AllocatedPort );
	AllocatedPort += PortSet->StartingPort;
	KeReleaseSpinLock( &PortSet->Lock, OldIrql );
	return htons(AllocatedPort);
    }
    KeReleaseSpinLock( &PortSet->Lock, OldIrql );

    return -1;
}

ULONG AllocatePortFromRangeExcluding( PPORT_SET PortSet, ULONG Lowest, ULONG Highest,
                                      PPORT_SET ExcludeSet ) {
    PPORT_SET First, Second;
    ULONG AllocatedPort, Start, Candidate, ExcludeBit, Round, Count;
    KIRQL OldIrql;

    ASSERT(PortSet != ExcludeSet);

    if ((Lowest < PortSet->StartingPort) || (Lowest > Highest) ||
        (Highest >= PortSet->StartingPort + PortSet->PortsToOversee))
    {
        return -1;
    }

    Lowest -= PortSet->StartingPort;
    Highest -= PortSet->StartingPort;
    Start = Lowest + RandomPortOffset( Highest - Lowest + 1 );

    First = PortSet < ExcludeSet ? PortSet : ExcludeSet;
    Second = PortSet < ExcludeSet ? ExcludeSet : PortSet;
    KeAcquireSpinLock( &First->Lock, &OldIrql );
    KeAcquireSpinLockAtDpcLevel( &Second->Lock );

    PortsExpireReleased( PortSet );
    PortsExpireReleased( ExcludeSet );

    /* The second round settles for a port released lately */
    AllocatedPort = (ULONG)-1;
    for (Round = 0; Round < 2 && AllocatedPort == (ULONG)-1; Round++) {
        for (Count = 0, Candidate = Start; Count <= Highest - Lowest; Count++, Candidate++) {
            if (Candidate > Highest) Candidate = Lowest;
            if (!RtlAreBitsClear( &PortSet->ProtoBitmap, Candidate, 1 )) continue;
            if (Round == 0 && PortsReleasedLately( PortSet, Candidate )) continue;

            ExcludeBit = Candidate + PortSet->StartingPort - ExcludeSet->StartingPort;
            if (Candidate + PortSet->StartingPort >= ExcludeSet->StartingPort &&
                ExcludeBit < ExcludeSet->PortsToOversee &&
                (!RtlAreBitsClear( &ExcludeSet->ProtoBitmap, ExcludeBit, 1 ) ||
                 (Round == 0 && PortsReleasedLately( ExcludeSet, ExcludeBit )))) continue;

            AllocatedPort = Candidate;
            break;
        }
    }

    if( AllocatedPort != (ULONG)-1 ) {
        RtlSetBit( &PortSet->ProtoBitmap, AllocatedPort );
        AllocatedPort += PortSet->StartingPort;
        KeReleaseSpinLockFromDpcLevel( &Second->Lock );
        KeReleaseSpinLock( &First->Lock, OldIrql );
        return htons(AllocatedPort);
    }
    KeReleaseSpinLockFromDpcLevel( &Second->Lock );
    KeReleaseSpinLock( &First->Lock, OldIrql );

    return -1;
}
