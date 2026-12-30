/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Windows Firewall service lifecycle and policy reload orchestration
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 */

#define COBJMACROS
#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <winsvc.h>
#include <rpc.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <netfw.h>
#include <fwpmu.h>

#include "mpssvc.h"

#define MPS_SERVICE_NAME L"MpsSvc"
#define MPS_POLICY_KEY L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy"
#define MPS_GROUP_RULES_KEY L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\FirewallRules"
#define MPS_NETWORKS_KEY L"SOFTWARE\\Microsoft\\Windows NT\\CurrentVersion\\NetworkList"

typedef enum _MPS_WAIT
{
    MpsWaitStop,
    MpsWaitListener,
    MpsWaitAddress,
    MpsWaitPolicy,
    MpsWaitNetworks,
    MpsWaitMax
} MPS_WAIT;

static SERVICE_STATUS_HANDLE MpsStatusHandle;
static SERVICE_STATUS MpsStatus;
static HANDLE MpsStopEvent;

static VOID
MpsReportStatus(
    _In_ DWORD State,
    _In_ DWORD Error)
{
    MpsStatus.dwServiceType = SERVICE_WIN32_OWN_PROCESS;
    MpsStatus.dwCurrentState = State;
    MpsStatus.dwWin32ExitCode = Error;
    MpsStatus.dwServiceSpecificExitCode = 0;
    MpsStatus.dwControlsAccepted = State == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    MpsStatus.dwCheckPoint = 0;
    MpsStatus.dwWaitHint = 0;
    SetServiceStatus(MpsStatusHandle, &MpsStatus);
}

static DWORD WINAPI
MpsControlHandler(
    _In_ DWORD Control,
    _In_ DWORD EventType,
    _In_opt_ LPVOID EventData,
    _In_opt_ LPVOID Context)
{
    UNREFERENCED_PARAMETER(EventType);
    UNREFERENCED_PARAMETER(EventData);
    UNREFERENCED_PARAMETER(Context);

    if (Control == SERVICE_CONTROL_STOP || Control == SERVICE_CONTROL_SHUTDOWN)
    {
        MpsReportStatus(SERVICE_STOP_PENDING, NO_ERROR);
        if (!SetEvent(MpsStopEvent))
            return GetLastError();
        return NO_ERROR;
    }

    if (Control == SERVICE_CONTROL_INTERROGATE)
    {
        SetServiceStatus(MpsStatusHandle, &MpsStatus);
        return NO_ERROR;
    }

    return ERROR_CALL_NOT_IMPLEMENTED;
}

static DWORD
MpsOpenEngine(
    _In_ UINT32 Flags,
    _Out_ HANDLE *Engine)
{
    FWPM_SESSION0 Session;

    ZeroMemory(&Session, sizeof(Session));
    Session.flags = Flags;
    return FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &Session, Engine);
}

static DWORD
MpsAddSubLayer(VOID)
{
    HANDLE Engine;
    DWORD Error;

    Error = MpsOpenEngine(0, &Engine);
    if (Error != ERROR_SUCCESS)
        return Error;

    Error = MpsAddFirewallSubLayer(Engine, &FWPM_SUBLAYER_MPSSVC_WF);
    FwpmEngineClose0(Engine);
    return Error;
}

static UINT32
MpsCurrentProfiles(VOID)
{
    INetFwPolicy2 *Policy;
    LONG Profiles = 0;

    if (SUCCEEDED(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2,
                                   (void **)&Policy)))
    {
        if (FAILED(INetFwPolicy2_get_CurrentProfileTypes(Policy, &Profiles)))
            Profiles = 0;
        INetFwPolicy2_Release(Policy);
    }
    Profiles &= MPS_PROFILE_ALL;
    return Profiles != 0 ? Profiles : MPS_PROFILE_PUBLIC;
}

static DWORD
MpsLoadRules(
    _In_ HANDLE Engine,
    _In_ const MPS_NETWORK *Network,
    _In_ PCWSTR Path)
{
    DWORD Error;
    HKEY Key;

    Error = RegOpenKeyExW(HKEY_LOCAL_MACHINE, Path, 0, KEY_QUERY_VALUE, &Key);
    if (Error == ERROR_FILE_NOT_FOUND)
        return ERROR_SUCCESS;
    if (Error == ERROR_SUCCESS)
    {
        Error = MpsLoadFirewallRulesFromKey(Engine, &FWPM_SUBLAYER_MPSSVC_WF, Network, Key);
        RegCloseKey(Key);
    }
    return Error;
}

/* The new filters are in place before the session of the old ones ends */
static DWORD
MpsLoadPolicy(
    _Inout_ HANDLE *Engine,
    _Out_ MPS_POLICY *Policy)
{
    MPS_NETWORK *Network;
    HANDLE NewEngine;
    DWORD Error;

    Policy->Profiles = MpsCurrentProfiles();
    MpsReadSettings(Policy->Profiles, &Policy->Settings);
    Network = HeapAlloc(GetProcessHeap(), 0, sizeof(*Network));
    if (Network == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;

    Error = MpsOpenEngine(FWPM_SESSION_FLAG_DYNAMIC, &NewEngine);
    if (Error == ERROR_SUCCESS)
    {
        Error = MpsAddDefaultFilters(NewEngine, &FWPM_SUBLAYER_MPSSVC_WF, &Policy->Settings);
        if (Error == ERROR_SUCCESS && Policy->Settings.Enabled)
            Error = MpsQueryNetwork(Policy->Profiles, Network);
        if (Error == ERROR_SUCCESS && Policy->Settings.Enabled)
            Error = MpsLoadRules(NewEngine, Network, MPS_GROUP_RULES_KEY);
        if (Error == ERROR_SUCCESS && Policy->Settings.Enabled)
            Error = MpsLoadRules(NewEngine, Network, MPS_RULES_KEY);
        if (Error == ERROR_SUCCESS)
        {
            if (*Engine != NULL)
                FwpmEngineClose0(*Engine);
            *Engine = NewEngine;
        }
        else
        {
            FwpmEngineClose0(NewEngine);
        }
    }
    HeapFree(GetProcessHeap(), 0, Network);
    return Error;
}

static VOID CALLBACK
MpsAddressChanged(
    _In_ PVOID Context,
    _In_opt_ PMIB_UNICASTIPADDRESS_ROW Row,
    _In_ MIB_NOTIFICATION_TYPE Type)
{
    UNREFERENCED_PARAMETER(Row);
    UNREFERENCED_PARAMETER(Type);

    SetEvent(Context);
}

static HKEY
MpsOpenWatchedKey(
    _In_ PCWSTR Path)
{
    HKEY Key;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, Path, 0, NULL, 0, KEY_NOTIFY, NULL, &Key, NULL) != ERROR_SUCCESS)
        return NULL;
    return Key;
}

static VOID
MpsWatchKey(
    _In_opt_ HKEY Key,
    _In_ HANDLE Event)
{
    if (Key != NULL)
        RegNotifyChangeKeyValue(Key, TRUE, REG_NOTIFY_CHANGE_NAME | REG_NOTIFY_CHANGE_LAST_SET, Event, TRUE);
}

static DWORD
MpsRun(VOID)
{
    HANDLE Events[MpsWaitMax] = { MpsStopEvent };
    HANDLE Engine = NULL, AddressWatch = NULL, Listeners;
    HKEY PolicyKey, NetworksKey;
    MPS_POLICY Policy;
    DWORD Error, Index;

    for (Index = MpsWaitStop + 1; Index < MpsWaitMax; Index++)
    {
        Events[Index] = CreateEventW(NULL, FALSE, FALSE, NULL);
        if (Events[Index] == NULL)
        {
            Error = GetLastError();
            goto Exit;
        }
    }
    PolicyKey = MpsOpenWatchedKey(MPS_POLICY_KEY);
    NetworksKey = MpsOpenWatchedKey(MPS_NETWORKS_KEY);

    Error = MpsAddSubLayer();
    if (Error == ERROR_SUCCESS)
    {
        MpsWatchKey(PolicyKey, Events[MpsWaitPolicy]);
        MpsWatchKey(NetworksKey, Events[MpsWaitNetworks]);
        if (NotifyUnicastIpAddressChange(AF_UNSPEC, MpsAddressChanged, Events[MpsWaitAddress], FALSE, &AddressWatch) !=
            NO_ERROR)
            AddressWatch = NULL;
        Listeners = MpsWatchListeners(Events[MpsWaitListener]);
        Error = MpsLoadPolicy(&Engine, &Policy);
        if (Error == ERROR_SUCCESS)
            MpsReportStatus(SERVICE_RUNNING, NO_ERROR);

        while (Error == ERROR_SUCCESS)
        {
            Index = WaitForMultipleObjects(MpsWaitMax, Events, FALSE, INFINITE);
            if (Index == WAIT_OBJECT_0 + MpsWaitStop)
                break;
            if (Index == WAIT_OBJECT_0 + MpsWaitListener)
            {
                MpsHandleListeners(Listeners, &Policy, MpsStopEvent);
                continue;
            }
            if (Index >= WAIT_OBJECT_0 + MpsWaitMax)
            {
                Error = Index == WAIT_FAILED ? GetLastError() : ERROR_GEN_FAILURE;
                break;
            }
            if (Index == WAIT_OBJECT_0 + MpsWaitPolicy)
                MpsWatchKey(PolicyKey, Events[MpsWaitPolicy]);
            else if (Index == WAIT_OBJECT_0 + MpsWaitNetworks)
                MpsWatchKey(NetworksKey, Events[MpsWaitNetworks]);
            /* A policy that cannot be loaded leaves the previous one in force */
            MpsLoadPolicy(&Engine, &Policy);
        }

        if (Listeners != NULL)
            CloseHandle(Listeners);
        if (AddressWatch != NULL)
            CancelMibChangeNotify2(AddressWatch);
        if (Engine != NULL)
            FwpmEngineClose0(Engine);
    }
    if (NetworksKey != NULL)
        RegCloseKey(NetworksKey);
    if (PolicyKey != NULL)
        RegCloseKey(PolicyKey);

Exit:
    for (Index = MpsWaitStop + 1; Index < MpsWaitMax && Events[Index] != NULL; Index++)
        CloseHandle(Events[Index]);
    return Error;
}

static VOID WINAPI
MpsServiceMain(
    _In_ DWORD ArgumentCount,
    _In_reads_(ArgumentCount) LPWSTR *Arguments)
{
    DWORD Error;

    UNREFERENCED_PARAMETER(ArgumentCount);
    UNREFERENCED_PARAMETER(Arguments);

    MpsStatusHandle = RegisterServiceCtrlHandlerExW(MPS_SERVICE_NAME,
                                                    MpsControlHandler,
                                                    NULL);
    if (MpsStatusHandle == NULL)
        return;

    MpsReportStatus(SERVICE_START_PENDING, NO_ERROR);
    MpsStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (MpsStopEvent == NULL)
    {
        MpsReportStatus(SERVICE_STOPPED, GetLastError());
        return;
    }

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Error = MpsRun();
    CoUninitialize();
    MpsReportStatus(SERVICE_STOPPED, Error);
}

int
wmain(
    int ArgumentCount,
    wchar_t *Arguments[])
{
    SERVICE_TABLE_ENTRYW DispatchTable[] =
    {
        { (LPWSTR)MPS_SERVICE_NAME, MpsServiceMain },
        { NULL, NULL }
    };

    if (ArgumentCount == 3 && wcscmp(Arguments[1], MPS_PROMPT_ARGUMENT) == 0)
        return MpsPrompt(Arguments[2]);

    if (!StartServiceCtrlDispatcherW(DispatchTable))
        return (int)GetLastError();

    return 0;
}
