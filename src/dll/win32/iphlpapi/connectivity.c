/*
 * PROJECT:     LiberNT IP Helper API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Network connectivity level and cost hints
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define IPHLPAPI_DLL_LINKAGE
#include "iphlpapi_private.h"
#include <netioapi.h>
#include <assert.h>
#include <strsafe.h>
#include <libernt/nlaprobe.h>
#include "connectivity.h"

typedef struct _CONNECTIVITY_NOTIFICATION
{
    struct _CONNECTIVITY_NOTIFICATION *Next;
    PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK Callback;
    PVOID Context;
    NL_NETWORK_CONNECTIVITY_HINT Hint;
    BOOLEAN Initial;
    HANDLE StopEvent;
    HANDLE ChangeEvent;
    HANDLE ProbeEvent;
    HANDLE AddressNotification;
    HANDLE RouteNotification;
    HKEY ProbeKey;
    HANDLE Thread;
    DWORD ThreadId;
    LONG References;
} CONNECTIVITY_NOTIFICATION, *PCONNECTIVITY_NOTIFICATION;

static SRWLOCK NotificationLock = SRWLOCK_INIT;
static PCONNECTIVITY_NOTIFICATION Notifications;

static
PIP_ADAPTER_ADDRESSES
GetAdapters(VOID)
{
    const ULONG Flags = GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST | GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_INCLUDE_GATEWAYS;
    PIP_ADAPTER_ADDRESSES Adapters;
    ULONG Error, Size = 4096;

    do
    {
        Adapters = HeapAlloc(GetProcessHeap(), 0, Size);
        if (!Adapters)
            return NULL;
        Error = GetAdaptersAddresses(AF_UNSPEC, Flags, NULL, Adapters, &Size);
        if (Error == ERROR_SUCCESS)
            return Adapters;
        HeapFree(GetProcessHeap(), 0, Adapters);
    } while (Error == ERROR_BUFFER_OVERFLOW);
    return NULL;
}

static
DWORD
GetProbeResult(
    _In_ PIP_ADAPTER_ADDRESSES Adapter,
    _In_ PCWSTR Family)
{
    WCHAR Path[ARRAYSIZE(NLA_CONNECTIVITY_KEY) + 40] = NLA_CONNECTIVITY_KEY L"\\";
    DWORD Value, Size = sizeof(Value);
    UNICODE_STRING GuidString;
    HRESULT Status;
    GUID Guid;

    if (ConvertInterfaceLuidToGuid(&Adapter->Luid, &Guid) != ERROR_SUCCESS)
        return NlaProbeNotRun;
    if (!NT_SUCCESS(RtlStringFromGUID(&Guid, &GuidString)))
        return NlaProbeNotRun;
    Status = StringCchCatNW(Path, ARRAYSIZE(Path), GuidString.Buffer, GuidString.Length / sizeof(WCHAR));
    RtlFreeUnicodeString(&GuidString);
    if (FAILED(Status))
        return NlaProbeNotRun;
    if (RegGetValueW(HKEY_LOCAL_MACHINE, Path, Family, RRF_RT_REG_DWORD, NULL, &Value, &Size) != ERROR_SUCCESS)
        return NlaProbeNotRun;
    return Value;
}

static
NL_NETWORK_CONNECTIVITY_LEVEL_HINT
GetFamilyLevel(
    _In_ PIP_ADAPTER_ADDRESSES Adapter,
    _In_ ADDRESS_FAMILY Family)
{
    PIP_ADAPTER_UNICAST_ADDRESS Address;
    PIP_ADAPTER_GATEWAY_ADDRESS Gateway;
    BOOL Connected = FALSE, Routed = FALSE;

    for (Address = Adapter->FirstUnicastAddress; Address; Address = Address->Next)
        Connected = Connected || Address->Address.lpSockaddr->sa_family == Family;
    if (!Connected)
        return NetworkConnectivityLevelHintNone;

    switch (GetProbeResult(Adapter, Family == AF_INET ? NLA_CONNECTIVITY_IPV4 : NLA_CONNECTIVITY_IPV6))
    {
        case NlaProbeInternet:
            return NetworkConnectivityLevelHintInternetAccess;
        case NlaProbeCaptivePortal:
            return NetworkConnectivityLevelHintConstrainedInternetAccess;
        case NlaProbeNoInternet:
            return NetworkConnectivityLevelHintLocalAccess;
    }

    for (Gateway = Adapter->FirstGatewayAddress; Gateway; Gateway = Gateway->Next)
        Routed = Routed || Gateway->Address.lpSockaddr->sa_family == Family;
    return Routed ? NetworkConnectivityLevelHintInternetAccess : NetworkConnectivityLevelHintLocalAccess;
}

static
ULONG
RankLevel(
    _In_ NL_NETWORK_CONNECTIVITY_LEVEL_HINT Level)
{
    switch (Level)
    {
        case NetworkConnectivityLevelHintInternetAccess:
            return 3;
        case NetworkConnectivityLevelHintConstrainedInternetAccess:
            return 2;
        case NetworkConnectivityLevelHintLocalAccess:
            return 1;
        default:
            return 0;
    }
}

static
NL_NETWORK_CONNECTIVITY_COST_HINT
GetAdapterCost(
    _In_ PIP_ADAPTER_ADDRESSES Adapter)
{
    PCWSTR Name = L"Default";
    DWORD Value, Size = sizeof(Value);

    if (Adapter->IfType == IF_TYPE_ETHERNET_CSMACD)
        Name = L"Ethernet";
    else if (Adapter->IfType == IF_TYPE_IEEE80211)
        Name = L"WiFi";

    if (RegGetValueW(HKEY_LOCAL_MACHINE,
                     L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList\\DefaultMediaCost",
                     Name, RRF_RT_REG_DWORD, NULL, &Value, &Size) == ERROR_SUCCESS && Value == 2)
    {
        return NetworkConnectivityCostHintFixed;
    }
    return NetworkConnectivityCostHintUnrestricted;
}

static
VOID
GetAdapterHint(
    _In_ PIP_ADAPTER_ADDRESSES Adapter,
    _Out_ NL_NETWORK_CONNECTIVITY_HINT *Hint)
{
    NL_NETWORK_CONNECTIVITY_LEVEL_HINT Level, Level6;

    ZeroMemory(Hint, sizeof(*Hint));
    Hint->ConnectivityLevel = NetworkConnectivityLevelHintNone;
    if (Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || Adapter->OperStatus != IfOperStatusUp)
        return;

    Level = GetFamilyLevel(Adapter, AF_INET);
    Level6 = GetFamilyLevel(Adapter, AF_INET6);
    if (RankLevel(Level6) > RankLevel(Level))
        Level = Level6;
    if (Level == NetworkConnectivityLevelHintNone)
        return;
    Hint->ConnectivityLevel = Level;
    Hint->ConnectivityCost = GetAdapterCost(Adapter);
}

DWORD
WINAPI
GetNetworkConnectivityHint(
    _Out_ NL_NETWORK_CONNECTIVITY_HINT *ConnectivityHint)
{
    PIP_ADAPTER_ADDRESSES Adapters, Adapter;
    NL_NETWORK_CONNECTIVITY_HINT Best, Hint;

    ZeroMemory(&Best, sizeof(Best));
    Best.ConnectivityLevel = NetworkConnectivityLevelHintNone;
    Adapters = GetAdapters();
    for (Adapter = Adapters; Adapter; Adapter = Adapter->Next)
    {
        GetAdapterHint(Adapter, &Hint);
        if (RankLevel(Hint.ConnectivityLevel) > RankLevel(Best.ConnectivityLevel))
            Best = Hint;
    }
    HeapFree(GetProcessHeap(), 0, Adapters);
    *ConnectivityHint = Best;
    return ERROR_SUCCESS;
}

DWORD
WINAPI
GetNetworkConnectivityHintForInterface(
    _In_ NET_IFINDEX InterfaceIndex,
    _Out_ NL_NETWORK_CONNECTIVITY_HINT *ConnectivityHint)
{
    PIP_ADAPTER_ADDRESSES Adapters, Adapter;
    NL_NETWORK_CONNECTIVITY_HINT Hint;
    DWORD Error = ERROR_FILE_NOT_FOUND;

    ZeroMemory(ConnectivityHint, sizeof(*ConnectivityHint));
    if (!InterfaceIndex)
        return Error;

    Adapters = GetAdapters();
    for (Adapter = Adapters; Adapter; Adapter = Adapter->Next)
    {
        if (Adapter->IfIndex != InterfaceIndex && Adapter->Ipv6IfIndex != InterfaceIndex)
            continue;
        GetAdapterHint(Adapter, &Hint);
        if (Hint.ConnectivityLevel != NetworkConnectivityLevelHintNone)
        {
            *ConnectivityHint = Hint;
            Error = ERROR_SUCCESS;
        }
        break;
    }
    HeapFree(GetProcessHeap(), 0, Adapters);
    return Error;
}

static
VOID
WINAPI
AddressChanged(
    PVOID Context,
    PMIB_UNICASTIPADDRESS_ROW Row,
    MIB_NOTIFICATION_TYPE Type)
{
    SetEvent((HANDLE)Context);
}

static
VOID
WINAPI
RouteChanged(
    PVOID Context,
    PMIB_IPFORWARD_ROW2 Row,
    MIB_NOTIFICATION_TYPE Type)
{
    SetEvent((HANDLE)Context);
}

static
VOID
ReleaseNotification(
    _In_ PCONNECTIVITY_NOTIFICATION Notification)
{
    LONG References = InterlockedDecrement(&Notification->References);

    assert(References >= 0);
    if (References)
        return;
    if (Notification->RouteNotification)
        CancelMibChangeNotify2(Notification->RouteNotification);
    if (Notification->AddressNotification)
        CancelMibChangeNotify2(Notification->AddressNotification);
    if (Notification->ProbeKey)
        RegCloseKey(Notification->ProbeKey);
    if (Notification->Thread)
        CloseHandle(Notification->Thread);
    if (Notification->ProbeEvent)
        CloseHandle(Notification->ProbeEvent);
    if (Notification->ChangeEvent)
        CloseHandle(Notification->ChangeEvent);
    if (Notification->StopEvent)
        CloseHandle(Notification->StopEvent);
    HeapFree(GetProcessHeap(), 0, Notification);
}

static
DWORD
WINAPI
NotificationThread(
    PVOID Parameter)
{
    PCONNECTIVITY_NOTIFICATION Notification = Parameter;
    HANDLE Events[3] = { Notification->StopEvent, Notification->ChangeEvent, Notification->ProbeEvent };
    NL_NETWORK_CONNECTIVITY_HINT Hint;
    BOOL Call = Notification->Initial;
    DWORD Wait = WAIT_OBJECT_0 + 2;

    for (;;)
    {
        if (Wait == WAIT_OBJECT_0 + 2 && Notification->ProbeKey)
        {
            RegNotifyChangeKeyValue(Notification->ProbeKey, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET,
                                    Notification->ProbeEvent, TRUE);
        }

        GetNetworkConnectivityHint(&Hint);
        if (memcmp(&Hint, &Notification->Hint, sizeof(Hint)))
            Call = TRUE;
        Notification->Hint = Hint;
        if (WaitForSingleObject(Notification->StopEvent, 0) == WAIT_OBJECT_0)
            break;
        if (Call && Notification->Callback)
            Notification->Callback(Notification->Context, Hint);
        Call = FALSE;

        Wait = WaitForMultipleObjects(ARRAYSIZE(Events), Events, FALSE, INFINITE);
        if (Wait != WAIT_OBJECT_0 + 1 && Wait != WAIT_OBJECT_0 + 2)
            break;
    }

    ReleaseNotification(Notification);
    return 0;
}

DWORD
WINAPI
NotifyNetworkConnectivityHintChange(
    _In_ PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK Callback,
    _In_opt_ PVOID CallerContext,
    _In_ BOOLEAN InitialNotification,
    _Out_ PHANDLE NotificationHandle)
{
    PCONNECTIVITY_NOTIFICATION Notification;
    DWORD Error;

    *NotificationHandle = NULL;
    Notification = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Notification));
    if (!Notification)
        return ERROR_NOT_ENOUGH_MEMORY;

    Notification->References = 1;
    Notification->Callback = Callback;
    Notification->Context = CallerContext;
    Notification->Initial = InitialNotification;
    Notification->StopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    Notification->ChangeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    Notification->ProbeEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (!Notification->StopEvent || !Notification->ChangeEvent || !Notification->ProbeEvent)
    {
        Error = GetLastError();
        goto Failure;
    }

    Error = NotifyUnicastIpAddressChange(AF_UNSPEC, AddressChanged, Notification->ChangeEvent, FALSE,
                                         &Notification->AddressNotification);
    if (Error != ERROR_SUCCESS)
        goto Failure;
    Error = NotifyRouteChange2(AF_UNSPEC, RouteChanged, Notification->ChangeEvent, FALSE, &Notification->RouteNotification);
    if (Error != ERROR_SUCCESS)
        goto Failure;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, NLA_SERVICE_KEY, 0, KEY_NOTIFY, &Notification->ProbeKey) != ERROR_SUCCESS)
        Notification->ProbeKey = NULL;

    GetNetworkConnectivityHint(&Notification->Hint);
    InterlockedIncrement(&Notification->References);
    Notification->Thread = CreateThread(NULL, 0, NotificationThread, Notification, CREATE_SUSPENDED, &Notification->ThreadId);
    if (!Notification->Thread)
    {
        Error = GetLastError();
        InterlockedDecrement(&Notification->References);
        goto Failure;
    }

    AcquireSRWLockExclusive(&NotificationLock);
    Notification->Next = Notifications;
    Notifications = Notification;
    ReleaseSRWLockExclusive(&NotificationLock);
    *NotificationHandle = Notification;
    ResumeThread(Notification->Thread);
    return ERROR_SUCCESS;

Failure:
    ReleaseNotification(Notification);
    return Error;
}

BOOL
CancelConnectivityNotification(
    _In_ HANDLE Handle)
{
    PCONNECTIVITY_NOTIFICATION *Link, Notification = NULL;

    AcquireSRWLockExclusive(&NotificationLock);
    for (Link = &Notifications; *Link; Link = &(*Link)->Next)
    {
        if ((HANDLE)*Link == Handle)
        {
            Notification = *Link;
            *Link = Notification->Next;
            break;
        }
    }
    ReleaseSRWLockExclusive(&NotificationLock);
    if (!Notification)
        return FALSE;

    SetEvent(Notification->StopEvent);
    if (Notification->ThreadId != GetCurrentThreadId())
        WaitForSingleObject(Notification->Thread, INFINITE);
    ReleaseNotification(Notification);
    return TRUE;
}
