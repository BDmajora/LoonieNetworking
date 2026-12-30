/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A chain of sends reaches the miniport in one call, and its completions reach their owner in one call
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/ndis/include/ndissys.h"
#include "drivers/network/ndis/include/ndis6_internal.h"

static BOOLEAN Acquire(PVOID Rundown);
static VOID Release(PVOID Rundown);
#define Ndis6ReferenceProtocolBinding(Binding) Acquire(Binding)
#define Ndis6DereferenceProtocolBinding(Binding) Release(Binding)
#include "drivers/network/ndis/ndis/60thunk_tx.c"
#include "drivers/network/ndis/ndis/60protodata.c"
#include <hostrt.h>

#define LISTS 7

static NET_BUFFER_LIST Lists[LISTS];
static NDIS6_ADAPTER_EXT Ext;
static ULONG CompleteCalls[2], CompletedLists[2], Wrappers, Status[LISTS];
static ULONG References, Dispatched, DispatchCalls, RefuseAt;

/* The adapter stops taking sends right before the list numbered RefuseAt */
static BOOLEAN Acquire(PVOID Rundown)
{
    References++;
    Ext.TxAccepting = !RefuseAt || --RefuseAt;
    return TRUE;
}

static VOID Release(PVOID Rundown)
{
    References--;
}

VOID NTAPI NdisFreeNetBufferList(PNET_BUFFER_LIST List) { Wrappers++; }

VOID Ndis6FilterDispatchSend(PLOGICAL_ADAPTER Adapter, PNET_BUFFER_LIST List, NDIS_PORT_NUMBER Port, ULONG Flags)
{
    DispatchCalls++;
    for (; List; List = NET_BUFFER_LIST_NEXT_NBL(List))
        Dispatched++;
}

VOID Ndis6FilterDispatchSendComplete(PLOGICAL_ADAPTER Adapter, PNET_BUFFER_LIST List, ULONG Flags)
{
    Ndis6FilterTerminalSendComplete(Adapter, List, Flags);
}

static VOID NTAPI Complete(NDIS_HANDLE Context, PNET_BUFFER_LIST List, ULONG Flags)
{
    ULONG Protocol = (ULONG)(ULONG_PTR)Context;

    CompleteCalls[Protocol]++;
    for (; List; List = NET_BUFFER_LIST_NEXT_NBL(List))
    {
        CompletedLists[Protocol]++;
        Status[List - Lists] = NET_BUFFER_LIST_STATUS(List);
    }
}

static VOID Chain(ULONG First, ULONG Count)
{
    for (; Count; First++, Count--)
        NET_BUFFER_LIST_NEXT_NBL(&Lists[First]) = Count > 1 ? &Lists[First + 1] : NULL;
}

int main(void)
{
    static NDIS6_PROTOCOL_BINDING Bindings[2];
    static NDIS6_PROTOCOL_DRIVER_BLOCK Protocol;
    static NDIS6_DRIVER_BLOCK Miniport;
    static LOGICAL_ADAPTER Adapter;
    ULONG Index;

    Protocol.Characteristics.SendNetBufferListsCompleteHandler = Complete;
    Miniport.Characteristics.SendNetBufferListsHandler = (PVOID)1;
    Ext.DriverBlock = &Miniport;
    Adapter.IsNdis6 = TRUE;
    Adapter.Ndis6Context = &Ext;
    KeInitializeSpinLock(&Ext.TxLookupLock);
    KeInitializeEvent(&Ext.TxDrainEvent, NotificationEvent, TRUE);
    for (Index = 0; Index < 2; Index++)
    {
        Bindings[Index].Adapter = &Adapter;
        Bindings[Index].DriverBlock = &Protocol;
        Bindings[Index].State = NDIS6_PROTOCOL_STATE_RUNNING;
        Bindings[Index].ProtocolBindingContext = (PVOID)(ULONG_PTR)Index;
    }

    Chain(0, 4);
    NdisSendNetBufferLists(&Bindings[0], Lists, 0, 0);
    HOST_CHECK_MSG(DispatchCalls == 1 && Dispatched == 4, "four lists went down in %u calls, %u lists", (unsigned)DispatchCalls, (unsigned)Dispatched);
    HOST_CHECK(References == 4 && Ext.TxInFlightCount == 4);

    RefuseAt = 3;
    Chain(4, 3);
    NdisSendNetBufferLists(&Bindings[1], &Lists[4], 0, 0);
    HOST_CHECK_MSG(DispatchCalls == 2 && Dispatched == 6, "a refused list held others back: %u lists went down", (unsigned)Dispatched);
    HOST_CHECK(CompleteCalls[1] == 1 && CompletedLists[1] == 1 && Status[5] == NDIS_STATUS_PAUSED);
    HOST_CHECK(References == 6 && Ext.TxInFlightCount == 6);

    /* The card completes the sends of both protocols and a wrapped packet together */
    CompleteCalls[1] = CompletedLists[1] = 0;
    Lists[5].SourceHandle = NULL;
    Lists[5].NdisReserved[1] = NULL;
    Chain(0, LISTS);
    NdisMSendNetBufferListsComplete(&Adapter, Lists, 0);
    HOST_CHECK_MSG(CompleteCalls[0] == 1 && CompletedLists[0] == 4, "%u calls returned %u of 4 lists", (unsigned)CompleteCalls[0], (unsigned)CompletedLists[0]);
    HOST_CHECK_MSG(CompleteCalls[1] == 2 && CompletedLists[1] == 2, "%u calls returned %u of 2 lists", (unsigned)CompleteCalls[1], (unsigned)CompletedLists[1]);
    HOST_CHECK(Wrappers == 1);
    HOST_CHECK(References == 0 && Ext.TxInFlightCount == 0);
    return HOST_CHECK_DONE();
}
