/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Clients of the WLAN service that close, or go away, with a notification call waiting
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#include "base/services/wlansvc/notify.c"
#include "base/services/wlansvc/rpcserver.c"
#include "base/services/wlansvc/proximity.c"

#define CHECK(e) do { Checks++; if (!(e)) { Failures++; printf("line %d: check failed: %s\n", __LINE__, #e); } } while (0)

static unsigned Checks, Failures;
static LONG Blocks, Events, Locked;
static unsigned RaceAt, Step;
static VOID (*Race)(VOID);
static WLANSVC_RPC_HANDLE Racing;
static BYTE FreedBytes[256][1024];
static struct { PVOID Data; SIZE_T Size; } Freed[256];
static unsigned FreedCount;

CRITICAL_SECTION WlanSvcLock;
LIST_ENTRY WlanSvcInterfaceListHead;

VOID WlanSvcInitialize(VOID) { }

static VOID At(VOID)
{
    VOID (*Routine)(VOID) = Race;

    if (!Routine || ++Step != RaceAt)
        return;
    Race = NULL;
    Routine();
}

VOID WINAPI EnterCriticalSection(LPCRITICAL_SECTION Section) { CHECK(Section == &WlanSvcLock && !Locked); Locked++; }
VOID WINAPI LeaveCriticalSection(LPCRITICAL_SECTION Section) { CHECK(Section == &WlanSvcLock && Locked == 1); Locked--; At(); }
HANDLE WINAPI GetProcessHeap(VOID) { return NULL; }

/* Freed memory is kept, filled, to see a late write; a late read gets a list and an event nobody made */
PVOID WINAPI HeapAlloc(HANDLE Heap, DWORD Flags, SIZE_T Size)
{
    SIZE_T *Block = calloc(1, Size + 16);

    Blocks++;
    Block[0] = Size;
    return Block + 2;
}

BOOL WINAPI HeapFree(HANDLE Heap, DWORD Flags, PVOID Data)
{
    SIZE_T Size = ((SIZE_T *)Data)[-2];

    Blocks--;
    CHECK(FreedCount < 256 && Size <= sizeof(FreedBytes[0]));
    memset(Data, 0xdd, Size);
    Freed[FreedCount].Data = Data;
    Freed[FreedCount++].Size = Size;
    return TRUE;
}

static VOID CheckFreed(VOID)
{
    unsigned Index;
    SIZE_T Byte;

    for (Index = 0; Index < FreedCount; Index++)
    {
        for (Byte = 0; Byte < Freed[Index].Size && ((PBYTE)Freed[Index].Data)[Byte] == 0xdd; Byte++);
        CHECK(Byte == Freed[Index].Size);
        free((SIZE_T *)Freed[Index].Data - 2);
    }
    FreedCount = 0;
}

typedef struct { ULONG Magic; BOOL Signaled; } HOST_EVENT;

HANDLE WINAPI CreateEventW(LPSECURITY_ATTRIBUTES Attributes, BOOL Manual, BOOL State, LPCWSTR Name)
{
    HOST_EVENT *Event = HeapAlloc(NULL, 0, sizeof(*Event));

    Events++;
    Event->Magic = 0x45564e54;
    Event->Signaled = State;
    return Event;
}

static HOST_EVENT *GoodEvent(HANDLE Handle)
{
    HOST_EVENT *Event = Handle;

    CHECK((ULONG_PTR)Handle != 0xddddddddddddddddULL && Event && Event->Magic == 0x45564e54);
    return (ULONG_PTR)Handle != 0xddddddddddddddddULL && Event && Event->Magic == 0x45564e54 ? Event : NULL;
}

BOOL WINAPI SetEvent(HANDLE Handle) { HOST_EVENT *Event = GoodEvent(Handle); if (Event) Event->Signaled = TRUE; return TRUE; }
BOOL WINAPI ResetEvent(HANDLE Handle) { HOST_EVENT *Event = GoodEvent(Handle); if (Event) Event->Signaled = FALSE; return TRUE; }
BOOL WINAPI CloseHandle(HANDLE Handle) { if (GoodEvent(Handle)) { Events--; HeapFree(NULL, 0, Handle); } return TRUE; }

DWORD WINAPI WaitForSingleObject(HANDLE Handle, DWORD Timeout)
{
    HOST_EVENT *Event;

    CHECK(!Locked);
    At();
    Event = GoodEvent(Handle);
    return Event && Event->Signaled ? WAIT_OBJECT_0 : WAIT_TIMEOUT;
}

static WLANSVC_RPC_HANDLE Open(VOID)
{
    WLANSVC_RPC_HANDLE Client = NULL;
    DWORD Version;

    CHECK(_RpcOpenHandle(NULL, 2, &Version, &Client) == ERROR_SUCCESS && Client && Version == 2);
    return Client;
}

static VOID Close(VOID) { CHECK(_RpcCloseHandle(&Racing) == ERROR_SUCCESS && !Racing); }
static VOID Vanish(VOID) { WLANSVC_RPC_HANDLE_rundown(Racing); }

static DWORD Fill(WLANSVC_RPC_HANDLE Client)
{
    struct { DWORD Total, Count; struct { DWORD Offset, Size; } Item[5]; BYTE Data[5]; } List = { 0 };
    DWORD Index;

    List.Total = FIELD_OFFSET(__typeof__(List), Data) + 5;
    List.Count = 5;
    for (Index = 0; Index < 5; Index++)
    {
        List.Item[Index].Offset = FIELD_OFFSET(__typeof__(List), Data) + Index - FIELD_OFFSET(__typeof__(List), Item[Index]);
        List.Item[Index].Size = 1;
    }
    return _RpcSetPsdIEDataList(Client, L"Format", List.Total, (LPBYTE)&List);
}

static VOID TestGoneClient(VOID (*Routine)(VOID))
{
    WLANSVC_RPC_HANDLE Other = Open();
    DWORD Previous;

    Racing = Open();
    CHECK(Fill(Racing) == ERROR_SUCCESS);
    CHECK(_RpcRegisterNotification(Racing, WLAN_NOTIFICATION_SOURCE_ALL, &Previous) == ERROR_SUCCESS);
    CHECK(Fill(Other) == ERROR_PARAMETER_QUOTA_EXCEEDED);
    Routine();
    CHECK(Events == 1);
    CHECK(Fill(Other) == ERROR_SUCCESS);
    Racing = Other;
    Close();
    CHECK(IsListEmpty(&WlanSvcHandleListHead) && !Events && !Blocks);
    CheckFreed();
}

/* The client goes at every point where the waiting call holds no lock */
static VOID TestWaitingCall(VOID (*Routine)(VOID))
{
    PWLAN_NOTIFICATION_DATA Data;
    unsigned Point;
    DWORD Error, Previous;

    for (Point = 1;; Point++)
    {
        Racing = Open();
        CHECK(_RpcRegisterNotification(Racing, WLAN_NOTIFICATION_SOURCE_ALL, &Previous) == ERROR_SUCCESS);
        Step = 0;
        RaceAt = Point;
        Race = Routine;
        Data = (PVOID)1;
        Error = _RpcAsyncGetNotification(Racing, &Data);
        if (Race)
        {
            Race = NULL;
            CHECK(Error == ERROR_TIMEOUT);
            Routine();
            CHECK(!Blocks && !Events);
            CheckFreed();
            break;
        }
        if (Error != ERROR_INVALID_HANDLE && Error != ERROR_TIMEOUT)
            printf("point %u: %u\n", Point, (unsigned)Error);
        CHECK(Error == ERROR_INVALID_HANDLE || Error == ERROR_TIMEOUT);
        CHECK(!Data && !Locked && !Blocks && !Events);
        CheckFreed();
    }
    CHECK(Point > 3);
}

int main(void)
{
    setvbuf(stdout, NULL, _IONBF, 0);
    InitializeListHead(&WlanSvcHandleListHead);
    InitializeListHead(&WlanSvcInterfaceListHead);
    TestGoneClient(Close);
    TestGoneClient(Vanish);
    TestWaitingCall(Close);
    TestWaitingCall(Vanish);
    printf("%u checks, %u failures\n", Checks, Failures);
    return Failures != 0;
}
