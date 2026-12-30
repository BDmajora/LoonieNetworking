/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A sleeping system takes the network adapter to D3 and a waking one brings it back to D0
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "drivers/network/ndis/ndis/60driver.c"
#include "drivers/network/ndis/ndis/60adapter.c"
#include <hostrt.h>

static DRIVER_OBJECT Driver;
static DEVICE_OBJECT Fdo, LowerDevice;
static LOGICAL_ADAPTER Adapter;
static NDIS6_ADAPTER_EXT Ext;
static NDIS6_DRIVER_BLOCK Block;

static CHAR Order[32];
static ULONG Steps, DeviceRequests, SystemCompletions;
static NTSTATUS BusSystemStatus, RequestStatus, SystemStatus;
static BOOLEAN HoldSystemIrp;
static PIRP HeldIrp, RequestedIrp;
static PREQUEST_POWER_COMPLETE RequestCompletion;
static PVOID RequestContext;

static VOID Step(CHAR What)
{
    HOST_CHECK(Steps < sizeof(Order) - 1);
    Order[Steps++] = What;
    Order[Steps] = 0;
}

/* The miniport saves its card before the bus takes the power and restores it after the bus gave it back */
NDIS_STATUS Ndis6SetMiniportDevicePowerState(PNDIS6_ADAPTER_EXT AdapterExt, DEVICE_POWER_STATE State)
{
    HOST_CHECK(AdapterExt == &Ext && KeGetCurrentIrql() == PASSIVE_LEVEL);
    Step(State == PowerDeviceD0 ? 'r' : 's');
    return NDIS_STATUS_SUCCESS;
}

NTSTATUS NTAPI PoCallDriver(PDEVICE_OBJECT DeviceObject, PIRP Irp)
{
    PIO_STACK_LOCATION Stack;

    HOST_CHECK(DeviceObject == &LowerDevice);
    IoSetNextIrpStackLocation(Irp);
    Stack = IoGetCurrentIrpStackLocation(Irp);
    Irp->IoStatus.Status = STATUS_SUCCESS;
    if (Stack->Parameters.Power.Type == DevicePowerState)
    {
        Step(Stack->Parameters.Power.State.DeviceState == PowerDeviceD0 ? '0' : '3');
    }
    else
    {
        Step('S');
        Irp->IoStatus.Status = BusSystemStatus;
        if (HoldSystemIrp)
        {
            HeldIrp = Irp;
            IoMarkIrpPending(Irp);
            return STATUS_PENDING;
        }
    }
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    return STATUS_SUCCESS;
}

POWER_STATE NTAPI PoSetPowerState(PDEVICE_OBJECT DeviceObject, POWER_STATE_TYPE Type, POWER_STATE State)
{
    HOST_CHECK(DeviceObject == &Fdo && Type == DevicePowerState);
    return State;
}

static NTSTATUS NTAPI DeviceIrpDone(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    POWER_STATE State;

    (void)DeviceObject;
    (void)Context;
    State.DeviceState = PowerDeviceD0;
    HOST_CHECK(Irp == RequestedIrp);
    RequestedIrp = NULL;
    RequestCompletion(&Fdo, IRP_MN_SET_POWER, State, RequestContext, &Irp->IoStatus);
    return STATUS_MORE_PROCESSING_REQUIRED;
}

NTSTATUS NTAPI PoRequestPowerIrp(PDEVICE_OBJECT DeviceObject, UCHAR MinorFunction, POWER_STATE State,
                                 PREQUEST_POWER_COMPLETE Completion, PVOID Context, PIRP *Irp)
{
    PIO_STACK_LOCATION Stack;

    HOST_CHECK(DeviceObject == &Fdo && MinorFunction == IRP_MN_SET_POWER && Irp == NULL && RequestedIrp == NULL);
    DeviceRequests++;
    if (!NT_SUCCESS(RequestStatus))
        return RequestStatus;

    RequestCompletion = Completion;
    RequestContext = Context;
    RequestedIrp = HostAllocateIrp(3);
    Stack = IoGetNextIrpStackLocation(RequestedIrp);
    Stack->MajorFunction = IRP_MJ_POWER;
    Stack->MinorFunction = IRP_MN_SET_POWER;
    Stack->Parameters.Power.Type = DevicePowerState;
    Stack->Parameters.Power.State = State;
    IoSetCompletionRoutine(RequestedIrp, DeviceIrpDone, NULL, TRUE, TRUE, TRUE);
    IoSetNextIrpStackLocation(RequestedIrp);
    (VOID)Ndis6DispatchPower(&Fdo, RequestedIrp);
    return STATUS_PENDING;
}

/* The rest of the stack is empty */
VOID MiniStopHangTimer(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; }
VOID Ndis6UnbindAllProtocolsFromAdapter(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; }
VOID ndisUnbindProtocolsFromAdapter(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; }
VOID Ndis6DetachFiltersFromAdapter(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; }
NDIS_STATUS Ndis6PauseProtocolBindings(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; return NDIS_STATUS_SUCCESS; }
VOID Ndis6RestartProtocolBindings(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; }
NDIS_STATUS Ndis6PauseFilterModules(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; return NDIS_STATUS_SUCCESS; }
NDIS_STATUS Ndis6RestartFilterModules(PLOGICAL_ADAPTER LogicalAdapter) { (void)LogicalAdapter; return NDIS_STATUS_SUCCESS; }
VOID Ndis6FreePorts(PNDIS6_ADAPTER_EXT AdapterExt) { (void)AdapterExt; }
NDIS_STATUS Ndis6NotifyProtocolBindingsPower(PLOGICAL_ADAPTER LogicalAdapter, DEVICE_POWER_STATE State)
{
    (void)LogicalAdapter;
    (void)State;
    return NDIS_STATUS_SUCCESS;
}

static VOID Reset(DEVICE_POWER_STATE State)
{
    RtlZeroMemory(&Fdo, sizeof(Fdo));
    RtlZeroMemory(&Adapter, sizeof(Adapter));
    RtlZeroMemory(&Ext, sizeof(Ext));
    Ext.Adapter = &Adapter;
    Ext.DriverBlock = &Block;
    Ext.FunctionalDeviceObject = &Fdo;
    Ext.Initialized = TRUE;
    Ext.DevicePowerState = State;
    ExInitializeRundownProtection(&Ext.LifecycleRundown);
    KeInitializeEvent(&Ext.PowerWorkIdleEvent, NotificationEvent, TRUE);
    KeInitializeEvent(&Ext.TxDrainEvent, NotificationEvent, FALSE);
    KeInitializeMutex(&Ext.PauseRestartMutex, 0);
    KeInitializeMutex(&Ext.StackTransitionMutex, 0);
    Adapter.IsNdis6 = TRUE;
    Adapter.Ndis6Context = &Ext;
    Adapter.NdisMiniportBlock.NextDeviceObject = &LowerDevice;
    Fdo.DriverObject = &Driver;
    Fdo.DeviceExtension = &Adapter;

    Steps = DeviceRequests = SystemCompletions = 0;
    Order[0] = 0;
    BusSystemStatus = RequestStatus = STATUS_SUCCESS;
    SystemStatus = STATUS_PENDING;
    HoldSystemIrp = FALSE;
    HeldIrp = RequestedIrp = NULL;
    HostIrql = PASSIVE_LEVEL;
}

static NTSTATUS NTAPI SystemIrpDone(PDEVICE_OBJECT DeviceObject, PIRP Irp, PVOID Context)
{
    (void)DeviceObject;
    (void)Context;
    Step('.');
    SystemCompletions++;
    SystemStatus = Irp->IoStatus.Status;
    return STATUS_MORE_PROCESSING_REQUIRED;
}

static PIRP SendSystem(UCHAR Minor, SYSTEM_POWER_STATE State)
{
    PIRP Irp = HostAllocateIrp(3);
    PIO_STACK_LOCATION Stack;

    Stack = IoGetNextIrpStackLocation(Irp);
    Stack->MajorFunction = IRP_MJ_POWER;
    Stack->MinorFunction = Minor;
    Stack->Parameters.Power.Type = SystemPowerState;
    Stack->Parameters.Power.State.SystemState = State;
    IoSetCompletionRoutine(Irp, SystemIrpDone, NULL, TRUE, TRUE, TRUE);
    IoSetNextIrpStackLocation(Irp);
    (VOID)Ndis6DispatchPower(&Fdo, Irp);
    return Irp;
}

static VOID Expect(PCSTR Case, PCSTR Steps, DEVICE_POWER_STATE State, NTSTATUS Status)
{
    while (HostRunWorkItems());
    HOST_CHECK_MSG(strcmp(Order, Steps) == 0, "%s: order %s, expected %s", Case, Order, Steps);
    HOST_CHECK_MSG(Ext.DevicePowerState == State, "%s: device state %d", Case, Ext.DevicePowerState);
    HOST_CHECK_MSG(SystemCompletions == 1, "%s: completed %lu times", Case, SystemCompletions);
    HOST_CHECK_MSG(SystemStatus == Status, "%s: status 0x%lx", Case, (ULONG)SystemStatus);
    HOST_CHECK(RequestedIrp == NULL);
    HOST_CHECK(InterlockedCompareExchange(&Ext.PowerWorkBusy, 0, 0) == 0);
    /* Nothing holds the adapter any more, so it can be removed */
    HOST_CHECK_MSG(Ext.LifecycleRundown.Count == 0, "%s: the adapter is still referenced", Case);
}

static VOID SleepAndWake(VOID)
{
    static const SYSTEM_POWER_STATE States[] = { PowerSystemSleeping1, PowerSystemSleeping2, PowerSystemSleeping3, PowerSystemHibernate };
    ULONG Index;

    for (Index = 0; Index < RTL_NUMBER_OF(States); Index++)
    {
        Reset(PowerDeviceD0);
        SendSystem(IRP_MN_SET_POWER, States[Index]);
        Expect("sleep", "Ss3.", PowerDeviceD3, STATUS_SUCCESS);
        Steps = SystemCompletions = 0;
        SendSystem(IRP_MN_SET_POWER, PowerSystemWorking);
        Expect("wake", "S0r.", PowerDeviceD0, STATUS_SUCCESS);
        HOST_CHECK(DeviceRequests == 2);
    }
}

static VOID LateBusCompletion(VOID)
{
    PIRP Irp;

    Reset(PowerDeviceD0);
    HoldSystemIrp = TRUE;
    Irp = SendSystem(IRP_MN_SET_POWER, PowerSystemSleeping3);
    HOST_CHECK(HeldIrp == Irp && DeviceRequests == 0 && SystemCompletions == 0);
    HostIrql = DISPATCH_LEVEL;
    IoCompleteRequest(Irp, IO_NO_INCREMENT);
    HostIrql = PASSIVE_LEVEL;
    Expect("a bus that completes at DISPATCH_LEVEL", "Ss3.", PowerDeviceD3, STATUS_SUCCESS);
}

static VOID NothingToDo(VOID)
{
    Reset(PowerDeviceD0);
    SendSystem(IRP_MN_SET_POWER, PowerSystemWorking);
    Expect("waking an adapter in D0", "S.", PowerDeviceD0, STATUS_SUCCESS);
    HOST_CHECK(DeviceRequests == 0);

    Reset(PowerDeviceD0);
    SendSystem(IRP_MN_QUERY_POWER, PowerSystemSleeping3);
    Expect("a query", "S.", PowerDeviceD0, STATUS_SUCCESS);
    HOST_CHECK(DeviceRequests == 0);

    Reset(PowerDeviceD0);
    Ext.Initialized = FALSE;
    SendSystem(IRP_MN_SET_POWER, PowerSystemSleeping3);
    Expect("an adapter that is not started", "S.", PowerDeviceD0, STATUS_SUCCESS);
    HOST_CHECK(DeviceRequests == 0);
}

static VOID Refused(VOID)
{
    Reset(PowerDeviceD0);
    BusSystemStatus = STATUS_DEVICE_NOT_READY;
    SendSystem(IRP_MN_SET_POWER, PowerSystemSleeping3);
    Expect("a bus that fails", "S.", PowerDeviceD0, STATUS_DEVICE_NOT_READY);
    HOST_CHECK(DeviceRequests == 0);

    Reset(PowerDeviceD0);
    RequestStatus = STATUS_INSUFFICIENT_RESOURCES;
    SendSystem(IRP_MN_SET_POWER, PowerSystemSleeping3);
    Expect("no memory for the device request", "S.", PowerDeviceD0, STATUS_INSUFFICIENT_RESOURCES);
    HOST_CHECK(DeviceRequests == 1);
}

int main(void)
{
    SleepAndWake();
    LateBusCompletion();
    NothingToDo();
    Refused();
    return HOST_CHECK_DONE();
}
