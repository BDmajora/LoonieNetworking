/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A firewall that blocks what comes in still lets the answers through
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/netio/wfp/engine.c"
#include "drivers/network/netio/wfp/flow.c"
#include "drivers/network/netio/wfp/packet.c"
#include <hostrt.h>

#define PEER   0x0A090001
#define OTHER  0x0A090003
#define SELF   0x0A090002
#define GROUP  0xEF090909
#define SECOND 10000000ULL

static WFP_SUBLAYER High = {.Weight = 0x8000, .Id = 2}, Low = {.Weight = 1, .Id = 1};
static ULONG64 Endpoint;

typedef struct _TEST_FILTER
{
    WFP_FILTER Filter;
    FWPS_FILTER_CONDITION0 Conditions[3];
} TEST_FILTER;

static VOID
Add(TEST_FILTER *Test, UINT16 Layer, FWP_ACTION_TYPE Action, ULONG Conditions)
{
    Test->Filter.References = 1;
    Test->Filter.LayerId = Layer;
    if (Test->Filter.SubLayer == NULL)
        Test->Filter.SubLayer = &High;
    Test->Filter.Runtime.action.type = Action;
    Test->Filter.Runtime.filterCondition = Test->Conditions;
    Test->Filter.Runtime.numFilterConditions = Conditions;
    InsertTailList(&WfpFilters, &Test->Filter.Link);
    ++WfpLayerFilters[Layer];
    InterlockedIncrement(&WfpPolicyEpoch);
}

static VOID
Remove(TEST_FILTER *Test)
{
    HOST_CHECK(Test->Filter.References == 1);
    RemoveEntryList(&Test->Filter.Link);
    --WfpLayerFilters[Test->Filter.LayerId];
    InterlockedIncrement(&WfpPolicyEpoch);
}

static BOOLEAN
Send(BOOLEAN IPv6, BOOLEAN Outbound, ULONG Remote, USHORT Port)
{
    WFP_SHIM_DATAGRAM Datagram = {0};

    Datagram.EndpointId = Endpoint;
    Datagram.Outbound = Outbound;
    Datagram.Protocol = IPPROTO_UDP;
    Datagram.IPv6 = IPv6;
    Datagram.LocalPort = 5000;
    Datagram.RemotePort = Port;
    if (IPv6)
    {
        Datagram.LocalAddress6[0] = Datagram.RemoteAddress6[0] = 0xFD;
        if (Remote == GROUP)
            Datagram.RemoteAddress6[0] = 0xFF;
        Datagram.LocalAddress6[15] = 2;
        Datagram.RemoteAddress6[15] = (UCHAR)Remote;
    }
    else
    {
        Datagram.LocalAddress = SELF;
        Datagram.RemoteAddress = Remote;
    }
    return WfpShimClassifyDatagram(&Datagram);
}

static VOID
Wait(ULONG Seconds)
{
    HostSetInterruptTime(KeQueryInterruptTime() + Seconds * SECOND);
}

static VOID
Answers(BOOLEAN IPv6)
{
    ++Endpoint;
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 53));
    HOST_CHECK(Send(IPv6, TRUE, PEER, 53));
    HOST_CHECK(Send(IPv6, FALSE, PEER, 53));
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 54));
    HOST_CHECK(!Send(IPv6, FALSE, OTHER, 53));
    ++Endpoint;
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 53));
    --Endpoint;
    Wait(70);
    HOST_CHECK(Send(IPv6, FALSE, PEER, 53));
    Wait(130);
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 53));
    HOST_CHECK(Send(IPv6, TRUE, PEER, 53));
    HOST_CHECK(Send(IPv6, FALSE, PEER, 53));
    WfpShimEndpointClosed(Endpoint);
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 53));
    HOST_CHECK(IsListEmpty(&WfpFlows));
}

static VOID
GroupAnswers(BOOLEAN IPv6)
{
    ++Endpoint;
    HOST_CHECK(Send(IPv6, TRUE, GROUP, 6001));
    Wait(5);
    HOST_CHECK(Send(IPv6, FALSE, PEER, 6005));
    WfpShimEndpointClosed(Endpoint);

    HOST_CHECK(Send(IPv6, TRUE, GROUP, 6001));
    Wait(12);
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 6005));
    Wait(23);
    HOST_CHECK(Send(IPv6, FALSE, PEER, 6001));
    WfpShimEndpointClosed(Endpoint);

    HOST_CHECK(Send(IPv6, TRUE, GROUP, 6001));
    Wait(70);
    HOST_CHECK(!Send(IPv6, FALSE, PEER, 6001));
    WfpShimEndpointClosed(Endpoint);
    HOST_CHECK(IsListEmpty(&WfpFlows));
}

static VOID
PolicyChange(VOID)
{
    TEST_FILTER Block = {0};

    ++Endpoint;
    HOST_CHECK(Send(FALSE, TRUE, PEER, 80));
    HOST_CHECK(Send(FALSE, FALSE, PEER, 80));
    Block.Conditions[0].fieldId = FWPS_FIELD_ALE_AUTH_CONNECT_V4_IP_REMOTE_PORT;
    Block.Conditions[0].matchType = FWP_MATCH_EQUAL;
    Block.Conditions[0].conditionValue.type = FWP_UINT16;
    Block.Conditions[0].conditionValue.uint16 = 80;
    Add(&Block, FWPS_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 1);
    HOST_CHECK(!Send(FALSE, TRUE, PEER, 80));
    HOST_CHECK(Send(FALSE, TRUE, PEER, 81));
    Remove(&Block);
    HOST_CHECK(Send(FALSE, TRUE, PEER, 80));
    WfpShimEndpointClosed(Endpoint);
}

/* A flow is judged again in the direction it was created in, whichever way its next packet goes */
static VOID
PolicyChangeKeepsDirection(VOID)
{
    TEST_FILTER Accept = {0}, Block = {0};

    ++Endpoint;
    HOST_CHECK(Send(FALSE, TRUE, PEER, 53));
    InterlockedIncrement(&WfpPolicyEpoch);
    HOST_CHECK(Send(FALSE, FALSE, PEER, 53));
    Add(&Block, FWPS_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 0);
    HOST_CHECK(!Send(FALSE, FALSE, PEER, 53));
    Remove(&Block);
    HOST_CHECK(!Send(FALSE, FALSE, PEER, 53));
    WfpShimEndpointClosed(Endpoint);

    Add(&Accept, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_PERMIT, 0);
    RemoveEntryList(&Accept.Filter.Link);
    InsertHeadList(&WfpFilters, &Accept.Filter.Link);
    HOST_CHECK(Send(FALSE, FALSE, PEER, 54));
    Remove(&Accept);
    HOST_CHECK(!Send(FALSE, TRUE, PEER, 54));
    HOST_CHECK(Send(FALSE, TRUE, PEER, 54));
    WfpShimEndpointClosed(Endpoint);

    HOST_CHECK(Send(FALSE, TRUE, GROUP, 67));
    HOST_CHECK(Send(FALSE, FALSE, PEER, 67));
    InterlockedIncrement(&WfpPolicyEpoch);
    HOST_CHECK(Send(FALSE, FALSE, PEER, 67));
    HOST_CHECK(Send(FALSE, TRUE, PEER, 67));
    Wait(70);
    InterlockedIncrement(&WfpPolicyEpoch);
    HOST_CHECK(!Send(FALSE, FALSE, PEER, 67));
    WfpShimEndpointClosed(Endpoint);
    HOST_CHECK(IsListEmpty(&WfpFlows));
}

static VOID
Alternatives(VOID)
{
    FWP_RANGE0 Ranges[2] = {0};
    TEST_FILTER Allow = {0};
    ULONG Index;

    for (Index = 0; Index < 2; Index++)
    {
        Ranges[Index].valueLow.type = Ranges[Index].valueHigh.type = FWP_UINT16;
        Ranges[Index].valueLow.uint16 = 100 + 100 * Index;
        Ranges[Index].valueHigh.uint16 = 110 + 100 * Index;
        Allow.Conditions[Index].fieldId = FWPS_FIELD_ALE_AUTH_RECV_ACCEPT_V4_IP_REMOTE_PORT;
        Allow.Conditions[Index].matchType = FWP_MATCH_RANGE;
        Allow.Conditions[Index].conditionValue.type = FWP_RANGE_TYPE;
        Allow.Conditions[Index].conditionValue.rangeValue = &Ranges[Index];
    }
    Add(&Allow, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_PERMIT, 2);
    RemoveEntryList(&Allow.Filter.Link);
    InsertHeadList(&WfpFilters, &Allow.Filter.Link);
    ++Endpoint;
    HOST_CHECK(Send(FALSE, FALSE, PEER, 100));
    HOST_CHECK(Send(FALSE, FALSE, PEER, 210));
    HOST_CHECK(!Send(FALSE, FALSE, PEER, 150));
    HOST_CHECK(!Send(FALSE, FALSE, PEER, 211));
    WfpShimEndpointClosed(Endpoint);
    Remove(&Allow);
}

static VOID
ManyMatches(VOID)
{
    static TEST_FILTER Permit[WFP_MAX_MATCHES + 4];
    TEST_FILTER Block = {.Filter.SubLayer = &Low};
    ULONG Index;

    for (Index = 0; Index < RTL_NUMBER_OF(Permit); Index++)
        Add(&Permit[Index], FWPS_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_PERMIT, 0);
    Add(&Block, FWPS_LAYER_ALE_AUTH_CONNECT_V4, FWP_ACTION_BLOCK, 0);
    ++Endpoint;
    HOST_CHECK(!Send(FALSE, TRUE, PEER, 53));
    Remove(&Block);
    HOST_CHECK(Send(FALSE, TRUE, PEER, 53));
    for (Index = 0; Index < RTL_NUMBER_OF(Permit); Index++)
        Remove(&Permit[Index]);
    WfpShimEndpointClosed(Endpoint);
}

static VOID
ClosedPort(BOOLEAN IPv6)
{
    WFP_SHIM_FLOW Flow = {.Protocol = IPPROTO_TCP, .IPv6 = IPv6, .LocalAddress = SELF, .RemoteAddress = PEER};
    TEST_FILTER Block = {0};

    HOST_CHECK(WfpShimAnswerClosedPort(&Flow));
    Block.Conditions[0].fieldId = FWPS_FIELD_INBOUND_TRANSPORT_V4_FLAGS;
    Block.Conditions[0].matchType = FWP_MATCH_FLAGS_NONE_SET;
    Block.Conditions[0].conditionValue.type = FWP_UINT32;
    Block.Conditions[0].conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;
    Add(&Block, IPv6 ? FWPS_LAYER_INBOUND_TRANSPORT_V6_DISCARD : FWPS_LAYER_INBOUND_TRANSPORT_V4_DISCARD,
        FWP_ACTION_BLOCK, 1);
    HOST_CHECK(!WfpShimAnswerClosedPort(&Flow));
    Flow.Loopback = TRUE;
    HOST_CHECK(WfpShimAnswerClosedPort(&Flow));
    Remove(&Block);
}

static VOID
Listeners(VOID)
{
    static WCHAR Names[WFP_LISTENER_QUEUE + 2][3];
    static WFP_SHIM_PROCESS Processes[WFP_LISTENER_QUEUE + 2];
    WFP_SHIM_ENDPOINT Listener = {.Protocol = IPPROTO_TCP, .LocalPort = 80};
    union
    {
        WFP_IOCTL_LISTENER Listener;
        UCHAR Space[256];
    } Record;
    ULONG_PTR Written;
    KEVENT Event;
    ULONG Index;

    KeInitializeEvent(&Event, SynchronizationEvent, FALSE);
    for (Index = 0; Index < RTL_NUMBER_OF(Processes); Index++)
    {
        Names[Index][0] = L'\\';
        Names[Index][1] = (WCHAR)(L'a' + Index);
        Processes[Index].References = 1;
        Processes[Index].Path.data = (UINT8 *)Names[Index];
        Processes[Index].Path.size = sizeof(Names[Index]);
    }

    Listener.Process = &Processes[0];
    WfpNoteListener(&Listener);
    HOST_CHECK(Processes[0].References == 1);

    HOST_CHECK(WfpWatchListeners(&Event) == STATUS_SUCCESS);
    HOST_CHECK(WfpWatchListeners(&Event) == STATUS_DEVICE_BUSY);
    Listener.InterfaceType = IF_TYPE_SOFTWARE_LOOPBACK;
    WfpNoteListener(&Listener);
    HOST_CHECK(Processes[0].References == 1 && !KeReadStateEvent(&Event));
    Listener.InterfaceType = 0;
    WfpNoteListener(&Listener);
    WfpNoteListener(&Listener);
    HOST_CHECK(Processes[0].References == 2 && KeReadStateEvent(&Event));
    HOST_CHECK(WfpNextListener(&Record.Listener, sizeof(Record), &Written) == STATUS_SUCCESS);
    HOST_CHECK(Written == FIELD_OFFSET(WFP_IOCTL_LISTENER, Path) + sizeof(Names[0]));
    HOST_CHECK(Record.Listener.Port == 80 && Record.Listener.Protocol == IPPROTO_TCP);
    HOST_CHECK(!memcmp(Record.Listener.Path, Names[0], sizeof(Names[0])));
    HOST_CHECK(Processes[0].References == 1);
    HOST_CHECK(WfpNextListener(&Record.Listener, sizeof(Record), &Written) == STATUS_NO_MORE_ENTRIES && !Written);

    WfpNoteListener(&Listener);
    HOST_CHECK(WfpNextListener(&Record.Listener, 4, &Written) == STATUS_BUFFER_TOO_SMALL && !Written);
    HOST_CHECK(Processes[0].References == 1);

    for (Index = 0; Index < RTL_NUMBER_OF(Processes); Index++)
    {
        Listener.Process = &Processes[Index];
        WfpNoteListener(&Listener);
        HOST_CHECK(Processes[Index].References == (Index < WFP_LISTENER_QUEUE ? 2 : 1));
    }
    HOST_CHECK(WfpWatchListeners(NULL) == STATUS_SUCCESS);
    for (Index = 0; Index < RTL_NUMBER_OF(Processes); Index++)
        HOST_CHECK(Processes[Index].References == 1);
    HOST_CHECK(WfpNextListener(&Record.Listener, sizeof(Record), &Written) == STATUS_NO_MORE_ENTRIES);
}

int
main(void)
{
    TEST_FILTER Block4 = {0}, Block6 = {0};

    KeInitializeSpinLock(&WfpLock);
    KeInitializeSpinLock(&WfpListenerLock);
    HostSetInterruptTime(1000 * SECOND);
    Endpoint = 100;

    Add(&Block4, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V4, FWP_ACTION_BLOCK, 0);
    Add(&Block6, FWPS_LAYER_ALE_AUTH_RECV_ACCEPT_V6, FWP_ACTION_BLOCK, 0);
    Answers(FALSE);
    Answers(TRUE);
    GroupAnswers(FALSE);
    GroupAnswers(TRUE);
    PolicyChange();
    PolicyChangeKeepsDirection();
    Alternatives();
    ManyMatches();
    Remove(&Block4);
    Remove(&Block6);
    ClosedPort(FALSE);
    ClosedPort(TRUE);
    Listeners();
    HOST_CHECK(IsListEmpty(&WfpFlows));
    HOST_CHECK(KeGetCurrentIrql() == PASSIVE_LEVEL);
    return HOST_CHECK_DONE();
}
