/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Automatic ports start where the random generator says and reach every free port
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
#define NT_SUCCESS(Status) ((Status) >= 0)
#define BCRYPT_USE_SYSTEM_PREFERRED_RNG 2
#define STATUS_SUCCESS 0
#define STATUS_INSUFFICIENT_RESOURCES ((NTSTATUS)0xC000009A)
#define PORT_SET_TAG 0
#define NonPagedPool 0
#define ExAllocatePoolWithTag(Pool, Size, Tag) malloc(Size)
#define RtlZeroMemory(Pointer, Size) memset(Pointer, 0, Size)
#define KeInitializeSpinLock(Lock) (*(Lock) = 0)
#define KeAcquireSpinLock(Lock, Irql) do { HOST_CHECK(!*(Lock)); *(Lock) = 1; *(Irql) = 0; } while (0)
#define KeReleaseSpinLock(Lock, Irql) do { HOST_CHECK(*(Lock) && !(Irql)); *(Lock) = 0; } while (0)
#define KeAcquireSpinLockAtDpcLevel(Lock) do { HOST_CHECK(!*(Lock)); *(Lock) = 1; } while (0)
#define KeReleaseSpinLockFromDpcLevel(Lock) do { HOST_CHECK(*(Lock)); *(Lock) = 0; } while (0)

typedef void *PVOID;
typedef unsigned char BOOLEAN, *PUCHAR;
typedef uint32_t ULONG, UINT, *PULONG;
typedef uint64_t ULONGLONG;
typedef int32_t NTSTATUS;
typedef int KIRQL, KSPIN_LOCK;
typedef struct { int64_t QuadPart; } LARGE_INTEGER;
typedef struct { unsigned char Set[65536]; ULONG Size; } RTL_BITMAP;

static ULONG htons(ULONG Port) { return (Port >> 8 & 0xff) | (Port & 0xff) << 8; }
static LARGE_INTEGER KeQueryPerformanceCounter(PVOID Frequency) { LARGE_INTEGER Now = {7}; (void)Frequency; return Now; }
static void RtlSetBit(RTL_BITMAP *Map, ULONG Bit) { HOST_CHECK(Bit < Map->Size && !Map->Set[Bit]); Map->Set[Bit] = 1; }
static void RtlSetBits(RTL_BITMAP *Map, ULONG Bit, ULONG Count) { HOST_CHECK(Count == 1); RtlSetBit(Map, Bit); }
static BOOLEAN RtlAreBitsClear(RTL_BITMAP *Map, ULONG Bit, ULONG Count) { HOST_CHECK(Count == 1 && Bit < Map->Size); return !Map->Set[Bit]; }

static ULONG RtlFindClearBits(RTL_BITMAP *Map, ULONG Count, ULONG Hint)
{
    ULONG Index;

    HOST_CHECK(Count == 1);
    if (Hint >= Map->Size)
        Hint = 0;
    for (Index = 0; Index < Map->Size; Index++)
    {
        if (!Map->Set[(Hint + Index) % Map->Size])
            return (Hint + Index) % Map->Size;
    }
    return (ULONG)-1;
}

static void RtlClearBits(RTL_BITMAP *Map, ULONG Bit, ULONG Count) { HOST_CHECK(Count == 1 && Bit < Map->Size && Map->Set[Bit]); Map->Set[Bit] = 0; }

static ULONGLONG Now = 5;
static ULONGLONG KeQueryInterruptTime(void) { return Now; }

static ULONG RandomValue;
static int Draws;

static NTSTATUS BCryptGenRandom(PVOID Algorithm, PUCHAR Buffer, ULONG Length, ULONG Flags)
{
    HOST_CHECK(!Algorithm && Length == sizeof(RandomValue) && Flags == BCRYPT_USE_SYSTEM_PREFERRED_RNG);
    memcpy(Buffer, &RandomValue, Length);
    Draws++;
    return 0;
}

#include "ports.h"

unsigned int HostChecks, HostCheckFailures;

static PORT_SET Ports, Others;

static void Reset(void)
{
    memset(&Ports, 0, sizeof(Ports));
    Ports.StartingPort = 1;
    Ports.PortsToOversee = Ports.ProtoBitmap.Size = 65535;
    Others = Ports;
    Draws = 0;
}

static ULONG Allocate(int Exclude)
{
    ULONG Port = Exclude ? AllocatePortFromRangeExcluding(&Ports, DYNAMIC_PORT_FIRST, DYNAMIC_PORT_LAST, &Others)
                         : AllocatePortFromRange(&Ports, DYNAMIC_PORT_FIRST, DYNAMIC_PORT_LAST);

    return Port == (ULONG)-1 ? Port : htons(Port);
}

/* A connection just closed may still occupy its port pair at the other end */
static void TestQuietTime(void)
{
    ULONG Index, Port, Count = DYNAMIC_PORT_LAST - DYNAMIC_PORT_FIRST + 1;
    int Early = 0;

    Reset();
    HOST_CHECK(PortsSetQuietTime(&Ports, 1000) == STATUS_SUCCESS);
    HOST_CHECK(PortsSetQuietTime(&Others, 1000) == STATUS_SUCCESS);
    RandomValue = 100;
    Port = Allocate(1);
    HOST_CHECK(Port == DYNAMIC_PORT_FIRST + 100);
    DeallocatePort(&Ports, htons(Port));
    HOST_CHECK_MSG(Allocate(1) == Port + 1, "a port was given out again at once");
    Now += 999 * 10000;
    HOST_CHECK(Allocate(1) == Port + 2);

    /* Released by the other address family, and just before the period turns */
    RtlSetBit(&Others.ProtoBitmap, Port + 3 - 1);
    DeallocatePort(&Others, htons(Port + 3));
    Now += 10000;
    HOST_CHECK(Allocate(1) == Port + 4);
    Now += 999 * 10000;
    HOST_CHECK(Allocate(1) == Port + 5);
    Now += 2000 * 10000;
    HOST_CHECK_MSG(Allocate(1) == Port, "the port never comes back");
    HOST_CHECK(Allocate(1) == Port + 3);

    /* A named port is not affected, and nothing else being free ends the wait */
    DeallocatePort(&Ports, htons(Port));
    HOST_CHECK(AllocatePort(&Ports, htons(Port)));
    DeallocatePort(&Ports, htons(Port));
    for (Index = 6; Index < Count; Index++)
        Early += Allocate(1) == Port;
    HOST_CHECK(Early == 0);
    HOST_CHECK(Allocate(1) == Port);
    HOST_CHECK(Allocate(1) == (ULONG)-1);
    HOST_CHECK(!Ports.Lock && !Others.Lock);
}

int main(void)
{
    static const ULONG Values[] = {5000, 12, 16383, 0, 16384 * 3 + 77, 0xffffffff};
    ULONG Count = DYNAMIC_PORT_LAST - DYNAMIC_PORT_FIRST + 1, Index, Port;
    int Exclude, Wrong;

    for (Exclude = 0; Exclude < 2; Exclude++)
    {
        Reset();
        for (Index = 0; Index < sizeof(Values) / sizeof(Values[0]) - 1; Index++)
        {
            RandomValue = Values[Index];
            Port = Allocate(Exclude);
            HOST_CHECK_MSG(Port == DYNAMIC_PORT_FIRST + Values[Index] % Count, "random %u gave port %u", Values[Index], Port);
        }
        HOST_CHECK_MSG(Draws == 5, "%d draws", Draws);

        /* A search that starts in the middle still finds every free port, and only those */
        Reset();
        RandomValue = 9999;
        if (Exclude)
            RtlSetBit(&Others.ProtoBitmap, 60000 - 1);
        for (Index = 0, Wrong = 0; Index < Count - (ULONG)Exclude; Index++)
        {
            Port = Allocate(Exclude);
            Wrong += Port < DYNAMIC_PORT_FIRST || Port > DYNAMIC_PORT_LAST || (Exclude && Port == 60000);
        }
        HOST_CHECK_MSG(Wrong == 0, "%d ports outside the range or taken", Wrong);
        HOST_CHECK(Allocate(Exclude) == (ULONG)-1);
        HOST_CHECK(!Ports.Lock && !Others.Lock);
    }
    TestQuietTime();
    return HOST_CHECK_DONE();
}
