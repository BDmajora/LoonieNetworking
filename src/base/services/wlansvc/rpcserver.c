/*
 * PROJECT:     ReactOS WLAN Service
 * LICENSE:     GPL - See COPYING in the top level directory
 * FILE:        base/services/wlansvc/rpcserver.c
 * PURPOSE:     RPC server interface
 * COPYRIGHT:   Copyright 2009 Christoph von Wittich
 *              Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 */

#include "precomp.h"
#include <winreg.h>
#include <sddl.h>

#define NDEBUG
#include <debug.h>

LIST_ENTRY WlanSvcHandleListHead;

DWORD WINAPI RpcThreadRoutine(LPVOID lpParameter)
{
    RPC_STATUS Status;

    WlanSvcInitialize();
    WlanSvcStartAutoConfig();

    Status = RpcServerUseProtseqEpW(L"ncalrpc", 20, L"wlansvc", NULL);
    if (Status != RPC_S_OK)
    {
        DPRINT1("WLANSVC: RpcServerUseProtseqEpW failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerRegisterIf(wlansvc_interface_v1_0_s_ifspec, NULL, NULL);
    if (Status != RPC_S_OK)
    {
        DPRINT1("WLANSVC: RpcServerRegisterIf failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, 0);
    if (Status != RPC_S_OK)
    {
        DPRINT1("WLANSVC: RpcServerListen failed (Status %lx)\n", Status);
    }

    return 0;
}

/* Lock must be held by the caller. */
PWLANSVCHANDLE WlanSvcGetHandleEntry(WLANSVC_RPC_HANDLE ClientHandle)
{
    PLIST_ENTRY CurrentEntry;
    PWLANSVCHANDLE lpWlanSvcHandle;

    CurrentEntry = WlanSvcHandleListHead.Flink;
    while (CurrentEntry != &WlanSvcHandleListHead)
    {
        lpWlanSvcHandle = CONTAINING_RECORD(CurrentEntry,
                                        WLANSVCHANDLE,
                                        WlanSvcHandleListEntry);
        CurrentEntry = CurrentEntry->Flink;

        if (lpWlanSvcHandle == (PWLANSVCHANDLE) ClientHandle)
            return lpWlanSvcHandle;
    }

    return NULL;
}

/* The caller holds the lock for these three */
VOID
WlanSvcReferenceClient(PWLANSVCHANDLE Client)
{
    ASSERT(!Client->Closed);
    ASSERT(Client->References > 0);
    Client->References++;
}

VOID
WlanSvcDereferenceClient(PWLANSVCHANDLE Client)
{
    ASSERT(Client->References > 0);
    if (--Client->References)
        return;
    ASSERT(Client->Closed);
    ASSERT(IsListEmpty(&Client->NotificationQueue));
    ASSERT(IsListEmpty(&Client->ProximityList));
    CloseHandle(Client->hNotifyEvent);
    HeapFree(GetProcessHeap(), 0, Client);
}

static VOID
WlanSvcCloseClient(PWLANSVCHANDLE Client)
{
    ASSERT(!Client->Closed);
    Client->Closed = TRUE;
    RemoveEntryList(&Client->WlanSvcHandleListEntry);
    WlanSvcDrainHandleQueue(Client);
    WlanSvcClearProximityData(Client);
    /* Release a notification call that waits on this client */
    SetEvent(Client->hNotifyEvent);
    WlanSvcDereferenceClient(Client);
}

/* Validate an incoming client handle under the lock. */
static PWLANSVCHANDLE WlanSvcValidateHandle(WLANSVC_RPC_HANDLE ClientHandle)
{
    PWLANSVCHANDLE h;

    EnterCriticalSection(&WlanSvcLock);
    h = WlanSvcGetHandleEntry(ClientHandle);
    LeaveCriticalSection(&WlanSvcLock);
    return h;
}

/* TRUE if the RPC caller is an Administrator or LocalSystem (allowed to read plaintext keys). */
static BOOL WlanSvcClientIsPrivileged(VOID)
{
    SID_IDENTIFIER_AUTHORITY NtAuthority = {SECURITY_NT_AUTHORITY};
    PSID AdminSid = NULL;
    BOOL bIsMember = FALSE;

    if (RpcImpersonateClient(NULL) != RPC_S_OK)
        return FALSE;

    if (AllocateAndInitializeSid(&NtAuthority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &AdminSid))
    {
        if (!CheckTokenMembership(NULL, AdminSid, &bIsMember))
            bIsMember = FALSE;
        FreeSid(AdminSid);
    }

    RpcRevertToSelf();
    return bIsMember;
}

DWORD _RpcOpenHandle(
    wchar_t *arg_1,
    DWORD dwClientVersion,
    DWORD *pdwNegotiatedVersion,
    LPWLANSVC_RPC_HANDLE phClientHandle)
{
    PWLANSVCHANDLE lpWlanSvcHandle;

    *pdwNegotiatedVersion = 0;
    *phClientHandle = NULL;
    if (dwClientVersion != 1 && dwClientVersion != 2)
        return ERROR_NOT_SUPPORTED;

    /* Service start is driven by the RPC thread, but a client may race it. */
    WlanSvcInitialize();

    lpWlanSvcHandle = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(WLANSVCHANDLE));
    if (lpWlanSvcHandle == NULL)
    {
        DPRINT1("Failed to allocate Heap!\n");
        return ERROR_NOT_ENOUGH_MEMORY;
    }

    lpWlanSvcHandle->dwClientVersion = dwClientVersion;
    lpWlanSvcHandle->dwNotifSource = WLAN_NOTIFICATION_SOURCE_NONE;
    InitializeListHead(&lpWlanSvcHandle->NotificationQueue);
    InitializeListHead(&lpWlanSvcHandle->ProximityList);
    lpWlanSvcHandle->References = 1;
    lpWlanSvcHandle->hNotifyEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (lpWlanSvcHandle->hNotifyEvent == NULL)
    {
        DWORD Error = GetLastError();

        HeapFree(GetProcessHeap(), 0, lpWlanSvcHandle);
        return Error;
    }
    *pdwNegotiatedVersion = dwClientVersion;

    EnterCriticalSection(&WlanSvcLock);
    InsertTailList(&WlanSvcHandleListHead, &lpWlanSvcHandle->WlanSvcHandleListEntry);
    LeaveCriticalSection(&WlanSvcLock);

    *phClientHandle = lpWlanSvcHandle;

    return ERROR_SUCCESS;
}

DWORD _RpcCloseHandle(
    LPWLANSVC_RPC_HANDLE phClientHandle)
{
    PWLANSVCHANDLE lpWlanSvcHandle;

    EnterCriticalSection(&WlanSvcLock);
    lpWlanSvcHandle = WlanSvcGetHandleEntry(*phClientHandle);
    if (lpWlanSvcHandle)
        WlanSvcCloseClient(lpWlanSvcHandle);
    LeaveCriticalSection(&WlanSvcLock);
    if (!lpWlanSvcHandle)
        return ERROR_INVALID_HANDLE;

    *phClientHandle = NULL;

    return ERROR_SUCCESS;
}

DWORD _RpcEnumInterfaces(
    WLANSVC_RPC_HANDLE hClientHandle,
    PWLAN_INTERFACE_INFO_LIST *ppInterfaceList)
{
    PWLAN_INTERFACE_INFO_LIST list;
    PLIST_ENTRY entry;
    DWORD count, idx;
    SIZE_T size;

    *ppInterfaceList = NULL;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);

    count = 0;
    for (entry = WlanSvcInterfaceListHead.Flink;
         entry != &WlanSvcInterfaceListHead;
         entry = entry->Flink)
    {
        count++;
    }

    size = FIELD_OFFSET(WLAN_INTERFACE_INFO_LIST, InterfaceInfo) +
           (SIZE_T)(count == 0 ? 1 : count) * sizeof(WLAN_INTERFACE_INFO);

    list = midl_user_allocate(size);
    if (!list)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    ZeroMemory(list, size);

    idx = 0;
    for (entry = WlanSvcInterfaceListHead.Flink;
         entry != &WlanSvcInterfaceListHead;
         entry = entry->Flink)
    {
        PWLANSVC_INTERFACE iface =
            CONTAINING_RECORD(entry, WLANSVC_INTERFACE, ListEntry);

        list->InterfaceInfo[idx].InterfaceGuid = iface->InterfaceGuid;
        wcsncpy(list->InterfaceInfo[idx].strInterfaceDescription,
                iface->Description, 255);
        list->InterfaceInfo[idx].isState = iface->State;
        idx++;
    }

    list->dwNumberOfItems = count;
    list->dwIndex = 0;

    LeaveCriticalSection(&WlanSvcLock);

    *ppInterfaceList = list;
    return ERROR_SUCCESS;
}

static DWORD WlanSvcCheckObjectWrite(WLAN_SECURABLE_OBJECT SecurableObject);

DWORD _RpcSetAutoConfigParameter(
    WLANSVC_RPC_HANDLE hClientHandle,
    LONG OpCode,
    DWORD dwDataSize,
    LPBYTE pData)
{
    DWORD dwResult = ERROR_SUCCESS;
    DWORD Value;

    if (dwDataSize != sizeof(Value) || pData == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    if (OpCode == wlan_autoconf_opcode_show_denied_networks)
        dwResult = WlanSvcCheckObjectWrite(wlan_secure_show_denied);
    else if (OpCode == wlan_autoconf_opcode_allow_virtual_station_extensibility)
        dwResult = WlanSvcCheckObjectWrite(wlan_secure_virtual_station_extensibility);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    memcpy(&Value, pData, sizeof(Value));
    EnterCriticalSection(&WlanSvcLock);
    dwResult = WlanSvcSetAutoConfig(OpCode, Value);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcQueryAutoConfigParameter(
    WLANSVC_RPC_HANDLE hClientHandle,
    DWORD OpCode,
    LPDWORD pdwDataSize,
    char **ppData,
    DWORD *pWlanOpcodeValueType)
{
    DWORD dwResult;
    DWORD Value = 0;

    *ppData = NULL;
    *pdwDataSize = 0;
    *pWlanOpcodeValueType = wlan_opcode_value_type_invalid;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    dwResult = WlanSvcQueryAutoConfig(OpCode, &Value, pWlanOpcodeValueType);
    LeaveCriticalSection(&WlanSvcLock);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    *ppData = midl_user_allocate(sizeof(Value));
    if (*ppData == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(*ppData, &Value, sizeof(Value));
    *pdwDataSize = sizeof(Value);
    return ERROR_SUCCESS;
}

DWORD _RpcGetInterfaceCapability(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    PWLAN_INTERFACE_CAPABILITY *ppCapability)
{
    PWLANSVCHANDLE lpWlanSvcHandle;
    PWLANSVC_INTERFACE iface;
    PWLAN_INTERFACE_CAPABILITY pCapability;
    NWIFI_INTERFACE_CAPABILITY caps;
    ULONG index;
    ULONG64 luid;
    DOT11_MAC_ADDRESS mac;
    DWORD dwResult;
    ULONG i;

    C_ASSERT(NWIFI_MAX_PHY_TYPES == WLAN_MAX_PHY_INDEX);

    lpWlanSvcHandle = WlanSvcGetHandleEntry(hClientHandle);
    if (!lpWlanSvcHandle)
    {
        return ERROR_INVALID_HANDLE;
    }

    *ppCapability = NULL;
    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }
    index = iface->NwifiIndex;
    luid = iface->UpperLuid;
    mac = iface->MacAddress;
    LeaveCriticalSection(&WlanSvcLock);

    dwResult = NwifiQueryCapability(index, luid, &mac, &caps);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;
    if (caps.Size < sizeof(caps) || caps.NumberOfPhyTypes > WLAN_MAX_PHY_INDEX)
        return ERROR_INVALID_DATA;

    pCapability = midl_user_allocate(sizeof(*pCapability));
    if (pCapability == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    ZeroMemory(pCapability, sizeof(*pCapability));
    pCapability->interfaceType = wlan_interface_type_native_802_11;
    pCapability->bDot11DSupported = caps.Dot11DSupported ? TRUE : FALSE;
    pCapability->dwMaxDesiredSsidListSize = caps.MaxDesiredSsidListSize;
    pCapability->dwMaxDesiredBssidListSize = caps.MaxDesiredBssidListSize;
    pCapability->dwNumberOfSupportedPhys = caps.NumberOfPhyTypes;
    for (i = 0; i < caps.NumberOfPhyTypes; i++)
        pCapability->dot11PhyTypes[i] = caps.PhyTypes[i];
    *ppCapability = pCapability;
    return ERROR_SUCCESS;
}

DWORD _RpcSetInterface(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    DWORD OpCode,
    DWORD dwDataSize,
    LPBYTE pData)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult = ERROR_SUCCESS;

    if (pData == NULL || dwDataSize == 0)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    switch (OpCode)
    {
        case wlan_intf_opcode_radio_state:
        {
            const WLAN_PHY_RADIO_STATE *prs = (const WLAN_PHY_RADIO_STATE *)pData;
            BOOL on;

            if (dwDataSize < sizeof(WLAN_PHY_RADIO_STATE))
            {
                dwResult = ERROR_INVALID_PARAMETER;
                break;
            }
            on = (prs->dot11SoftwareRadioState != dot11_radio_state_off);
            if (on != iface->RadioOn)
            {
                iface->RadioOn = on;
                WlanSvcStoreRadioState(iface);
                if (!on)
                {
                    if (iface->Connected)
                        WlanSvcDisconnect(iface);
                    WlanSvcFlushBssList(iface);
                    iface->State = wlan_interface_state_disconnected;
                }
                else
                {
                    iface->LastAutoConnectTick = 0;
                }
                WlanSvcIndicateRadioState(iface);
            }
            break;
        }

        case wlan_intf_opcode_autoconf_enabled:
        {
            if (dwDataSize < sizeof(BOOL))
            {
                dwResult = ERROR_INVALID_PARAMETER;
                break;
            }
            iface->AutoConfigEnabled = (*(const BOOL *)pData != FALSE);
            WlanSvcIndicateAcm(iface, iface->AutoConfigEnabled ?
                               wlan_notification_acm_autoconf_enabled :
                               wlan_notification_acm_autoconf_disabled);
            if (iface->AutoConfigEnabled)
                WlanSvcKickAutoConfig();
            break;
        }

        default:
            dwResult = ERROR_NOT_SUPPORTED;
            break;
    }

    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcQueryInterface(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    LONG OpCode,
    LPDWORD pdwDataSize,
    LPBYTE *ppData,
    LPDWORD pWlanOpcodeValueType)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    *ppData = NULL;
    *pdwDataSize = 0;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    dwResult = WlanSvcQueryInterface(iface, (WLAN_INTF_OPCODE)OpCode,
                                     pdwDataSize, ppData, pWlanOpcodeValueType);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}


DWORD _RpcIhvControl(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    DWORD Type,
    DWORD dwInBufferSize,
    LPBYTE pInBuffer,
    DWORD dwOutBufferSize,
    LPBYTE pOutBuffer,
    LPDWORD pdwBytesReturned)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    *pdwBytesReturned = 0;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    if (Type != wlan_ihv_control_type_service && Type != wlan_ihv_control_type_driver)
        return ERROR_INVALID_PARAMETER;

    dwResult = WlanSvcCheckObjectWrite(wlan_secure_ihv_control);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    /* TODO: forward wlan_ihv_control_type_service to the adapter's IHV extensibility module (Dot11ExtIhvControl); none is hosted */
    if (Type == wlan_ihv_control_type_service)
        return ERROR_NOT_SUPPORTED;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        dwResult = ERROR_NOT_FOUND;
    }
    else
    {
        dwResult = NwifiIhvControl(iface->NwifiIndex, pInBuffer, dwInBufferSize,
                                   pOutBuffer, dwOutBufferSize, pdwBytesReturned);
        if (dwResult == ERROR_INSUFFICIENT_BUFFER)
        {
            *pdwBytesReturned = 0;
            dwResult = ERROR_BAD_COMMAND;
        }
    }
    LeaveCriticalSection(&WlanSvcLock);

    ASSERT(*pdwBytesReturned <= dwOutBufferSize);
    return dwResult;
}

DWORD
WlanSvcScanInterface(const GUID *pInterfaceGuid, PDOT11_SSID pDot11Ssid)
{
    PWLANSVC_INTERFACE iface;
    PNWIFI_BSS_LIST bssList = NULL;
    GUID interfaceGuid;
    DOT11_MAC_ADDRESS macAddress;
    ULONG interfaceIndex;
    ULONG64 upperLuid;
    DWORD dwResult;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }
    if (!iface->RadioOn)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_STATE;
    }

    interfaceGuid = iface->InterfaceGuid;
    interfaceIndex = iface->NwifiIndex;
    upperLuid = iface->UpperLuid;
    macAddress = iface->MacAddress;
    LeaveCriticalSection(&WlanSvcLock);

    dwResult = NwifiScan(interfaceIndex, pDot11Ssid, dot11_BSS_type_any);
    if (dwResult == ERROR_SUCCESS || dwResult == ERROR_NOT_READY || dwResult == ERROR_BUSY)
    {
        dwResult = NwifiGetBssList(interfaceIndex, upperLuid, &macAddress, &bssList);
        if (dwResult == ERROR_SUCCESS && bssList == NULL)
            dwResult = ERROR_NOT_ENOUGH_MEMORY;
    }

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(&interfaceGuid);
    if (iface == NULL || iface->NwifiIndex != interfaceIndex || iface->UpperLuid != upperLuid || memcmp(&iface->MacAddress, &macAddress, sizeof(macAddress)) != 0)
    {
        dwResult = ERROR_NOT_FOUND;
    }
    else if (dwResult == ERROR_SUCCESS)
    {
        dwResult = WlanSvcApplyBssCache(iface, bssList);
    }
    if (iface != NULL && dwResult == ERROR_SUCCESS && !iface->Connected)
        WlanSvcTryAutoConnect(iface);
    LeaveCriticalSection(&WlanSvcLock);

    if (bssList != NULL)
        HeapFree(GetProcessHeap(), 0, bssList);

    return dwResult;
}

static HANDLE WlanSvcAutoStopEvent = NULL;
static HANDLE WlanSvcAutoKickEvent = NULL;
static HANDLE WlanSvcAutoThread = NULL;

static DWORD WINAPI
WlanSvcAutoConfigThread(PVOID Context)
{
    HANDLE Events[2] = { WlanSvcAutoStopEvent, WlanSvcAutoKickEvent };
    DWORD Wait;

    UNREFERENCED_PARAMETER(Context);

    while ((Wait = WaitForMultipleObjects(2, Events, FALSE, 15000)) == WAIT_TIMEOUT || Wait == WAIT_OBJECT_0 + 1)
    {
        GUID guids[8];
        DWORD count = 0, i;
        ULONGLONG now = GetTickCount64();
        PLIST_ENTRY entry;

        EnterCriticalSection(&WlanSvcLock);
        for (entry = WlanSvcInterfaceListHead.Flink;
             entry != &WlanSvcInterfaceListHead && count < 8;
             entry = entry->Flink)
        {
            PWLANSVC_INTERFACE iface =
                CONTAINING_RECORD(entry, WLANSVC_INTERFACE, ListEntry);

            if (iface->Connected || !iface->RadioOn || !iface->AutoConfigEnabled ||
                iface->ProfileCount == 0 ||
                iface->State == wlan_interface_state_associating ||
                iface->State == wlan_interface_state_authenticating)
                continue;
            if (Wait == WAIT_TIMEOUT && now - iface->LastAutoConnectTick < 30000)
                continue;
            iface->LastAutoConnectTick = now;
            guids[count++] = iface->InterfaceGuid;
        }
        LeaveCriticalSection(&WlanSvcLock);

        for (i = 0; i < count; i++)
            WlanSvcScanInterface(&guids[i], NULL);
    }
    return 0;
}

VOID
WlanSvcStartAutoConfig(VOID)
{
    if (WlanSvcAutoThread != NULL)
        return;
    WlanSvcAutoStopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (WlanSvcAutoStopEvent == NULL)
        return;
    WlanSvcAutoKickEvent = CreateEventW(NULL, FALSE, FALSE, NULL);
    if (WlanSvcAutoKickEvent == NULL)
    {
        CloseHandle(WlanSvcAutoStopEvent);
        WlanSvcAutoStopEvent = NULL;
        return;
    }
    WlanSvcAutoThread = CreateThread(NULL, 0, WlanSvcAutoConfigThread, NULL, 0, NULL);
    if (WlanSvcAutoThread == NULL)
    {
        CloseHandle(WlanSvcAutoKickEvent);
        CloseHandle(WlanSvcAutoStopEvent);
        WlanSvcAutoKickEvent = NULL;
        WlanSvcAutoStopEvent = NULL;
    }
}

VOID
WlanSvcKickAutoConfig(VOID)
{
    HANDLE Kick = WlanSvcAutoKickEvent;

    if (Kick != NULL)
        SetEvent(Kick);
}

VOID
WlanSvcStopAutoConfig(VOID)
{
    if (WlanSvcAutoThread == NULL)
        return;
    SetEvent(WlanSvcAutoStopEvent);
    WaitForSingleObject(WlanSvcAutoThread, 5000);
    CloseHandle(WlanSvcAutoThread);
    CloseHandle(WlanSvcAutoKickEvent);
    CloseHandle(WlanSvcAutoStopEvent);
    WlanSvcAutoThread = NULL;
    WlanSvcAutoKickEvent = NULL;
    WlanSvcAutoStopEvent = NULL;
}

DWORD _RpcScan(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    PDOT11_SSID pDot11Ssid,
    PWLAN_RAW_DATA pIeData)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult = ERROR_SUCCESS;

    UNREFERENCED_PARAMETER(pIeData);

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;
    if (pDot11Ssid != NULL && pDot11Ssid->uSSIDLength > DOT11_SSID_MAX_LENGTH)
        return ERROR_INVALID_PARAMETER;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
        dwResult = ERROR_NOT_FOUND;
    else if (!iface->RadioOn)
        dwResult = ERROR_INVALID_STATE;
    else if (pDot11Ssid != NULL && pDot11Ssid->uSSIDLength != 0)
        iface->ScanRequestSsid = *pDot11Ssid;
    LeaveCriticalSection(&WlanSvcLock);

    if (dwResult == ERROR_SUCCESS)
        WlanSvcRequestScan();
    return dwResult;
}

DWORD _RpcGetAvailableNetworkList(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    DWORD dwFlags,
    WLAN_AVAILABLE_NETWORK_LIST **ppAvailableNetworkList)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    *ppAvailableNetworkList = NULL;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    dwResult = WlanSvcBuildAvailableNetworkList(iface, dwFlags,
                                                ppAvailableNetworkList);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcGetNetworkBssList(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    PDOT11_SSID pDot11Ssid,
    short dot11BssType,
    DWORD bSecurityEnabled,
    LPDWORD dwBssListSize,
    LPBYTE *ppWlanBssList)
{
    PWLANSVC_INTERFACE iface;
    PWLAN_BSS_LIST list = NULL;
    DWORD dwResult, size = 0;

    *ppWlanBssList = NULL;
    *dwBssListSize = 0;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    dwResult = WlanSvcBuildBssList(iface, pDot11Ssid,
                                   (DOT11_BSS_TYPE)dot11BssType,
                                   bSecurityEnabled ? TRUE : FALSE,
                                   &list, &size);
    LeaveCriticalSection(&WlanSvcLock);

    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    /*
     * The RPC contract returns the BSS list as size_is(*dwBssListSize) LPBYTE,
     * so hand back an RPC-owned copy of the flat buffer.
     */
    *ppWlanBssList = midl_user_allocate(size);
    if (*ppWlanBssList == NULL)
    {
        HeapFree(GetProcessHeap(), 0, list);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    memcpy(*ppWlanBssList, list, size);
    *dwBssListSize = size;

    HeapFree(GetProcessHeap(), 0, list);
    return ERROR_SUCCESS;
}

DWORD _RpcConnect(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    const PWLAN_CONNECTION_PARAMETERS *pConnectionParameters)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (pConnectionParameters == NULL || *pConnectionParameters == NULL)
        return ERROR_INVALID_PARAMETER;
    if ((*pConnectionParameters)->wlanConnectionMode >= wlan_connection_mode_auto)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    if (!iface->RadioOn)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_STATE;
    }

    dwResult = WlanSvcConnect(iface, *pConnectionParameters);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcDisconnect(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGUID)
{
    PWLANSVC_INTERFACE iface;
    PWLANSVC_PROFILE profile;
    DWORD dwResult;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGUID);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_FOUND;
    }

    /* Automatic joins leave the network alone until it is chosen again or its profile changes */
    profile = WlanSvcConnectionProfile(iface);
    if (profile != NULL)
        profile->HeldBack = TRUE;
    dwResult = WlanSvcDisconnect(iface);
    LeaveCriticalSection(&WlanSvcLock);
    if (dwResult == ERROR_SUCCESS)
        WlanSvcKickAutoConfig();
    return dwResult;
}

DWORD _RpcRegisterNotification(
    WLANSVC_RPC_HANDLE hClientHandle,
    DWORD arg_2,
    LPDWORD pdwPrevNotifSource)
{
    PWLANSVCHANDLE h;

    EnterCriticalSection(&WlanSvcLock);
    h = WlanSvcGetHandleEntry(hClientHandle);
    if (h == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_HANDLE;
    }

    if (pdwPrevNotifSource != NULL)
        *pdwPrevNotifSource = h->dwNotifSource;

    /* arg_2 is the requested WLAN_NOTIFICATION_SOURCE_* mask. */
    h->dwNotifSource = arg_2;

    /* On unsubscribe, wake any worker parked in _RpcAsyncGetNotification so
     * it can observe the NONE state and return. */
    if (arg_2 == WLAN_NOTIFICATION_SOURCE_NONE)
        SetEvent(h->hNotifyEvent);

    LeaveCriticalSection(&WlanSvcLock);

    return ERROR_SUCCESS;
}

DWORD _RpcAsyncGetNotification(
    WLANSVC_RPC_HANDLE hClientHandle,
    PWLAN_NOTIFICATION_DATA *NotificationData)
{
    PWLANSVCHANDLE h;
    DWORD dwResult;

    *NotificationData = NULL;

    /* The client's notification worker blocks here; WlanSvcDequeueNotification
     * waits internally and copes with the handle closing meanwhile. */
    EnterCriticalSection(&WlanSvcLock);
    h = WlanSvcGetHandleEntry(hClientHandle);
    if (h)
        WlanSvcReferenceClient(h);
    LeaveCriticalSection(&WlanSvcLock);
    if (h == NULL)
        return ERROR_INVALID_HANDLE;

    dwResult = WlanSvcDequeueNotification(h, NotificationData);

    EnterCriticalSection(&WlanSvcLock);
    WlanSvcDereferenceClient(h);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSetProfileEapUserData(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    EAP_METHOD_TYPE MethodType,
    DWORD dwFlags,
    DWORD dwEapUserDataSize,
    LPBYTE pbEapUserData)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcSetProfile(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    DWORD dwFlags,
    wchar_t *strProfileXml,
    wchar_t *strAllUserProfileSecurity,
    BOOL bOverwrite,
    LPDWORD pdwReasonCode)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    UNREFERENCED_PARAMETER(strAllUserProfileSecurity);

    if (pdwReasonCode != NULL)
        *pdwReasonCode = WLAN_REASON_CODE_SUCCESS;

    if (strProfileXml == NULL)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_PARAMETER;
    }

    dwResult = WlanSvcSetProfile(iface, dwFlags, strProfileXml, bOverwrite,
                                 pdwReasonCode);
    LeaveCriticalSection(&WlanSvcLock);
    if (dwResult == ERROR_SUCCESS)
        WlanSvcKickAutoConfig();
    return dwResult;
}

DWORD _RpcGetProfile(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    wchar_t **pstrProfileXml,
    LPDWORD pdwFlags,
    LPDWORD pdwGrantedAccess)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;
    BOOL bPrivileged, bPlaintext;

    *pstrProfileXml = NULL;

    if (strProfileName == NULL)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    bPrivileged = WlanSvcClientIsPrivileged();
    bPlaintext = bPrivileged && (*pdwFlags & WLAN_PROFILE_GET_PLAINTEXT_KEY);

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_PARAMETER;
    }

    dwResult = WlanSvcGetProfile(iface, strProfileName, bPlaintext, pstrProfileXml, pdwFlags);
    LeaveCriticalSection(&WlanSvcLock);

    if (dwResult == ERROR_SUCCESS && pdwGrantedAccess != NULL)
    {
        *pdwGrantedAccess = WLAN_READ_ACCESS | WLAN_EXECUTE_ACCESS;
        if (bPrivileged)
            *pdwGrantedAccess |= WLAN_WRITE_ACCESS;
    }

    return dwResult;
}

DWORD _RpcDeleteProfile(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    const wchar_t *strProfileName)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;
    BOOL Kick;

    if (strProfileName == NULL)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_PARAMETER;
    }

    dwResult = WlanSvcDeleteProfile(iface, strProfileName);
    Kick = dwResult == ERROR_SUCCESS && !iface->Connected;
    LeaveCriticalSection(&WlanSvcLock);
    if (Kick)
        WlanSvcKickAutoConfig();
    return dwResult;
}

DWORD _RpcRenameProfile(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    const wchar_t *strOldProfileName,
    const wchar_t *strNewProfileName)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (strOldProfileName == NULL || strNewProfileName == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    dwResult = iface ? WlanSvcRenameProfile(iface, strOldProfileName, strNewProfileName) : ERROR_INVALID_PARAMETER;
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSetProfileList(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    DWORD dwItems,
    WLANSVC_NAME *strProfileNames)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (dwItems == 0 || strProfileNames == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    dwResult = WlanSvcCheckObjectWrite(wlan_secure_all_user_profiles_order);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    dwResult = iface ? WlanSvcSetProfileList(iface, dwItems, (const LPCWSTR *)strProfileNames) : ERROR_INVALID_PARAMETER;
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcGetProfileList(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    PWLAN_PROFILE_INFO_LIST *ppProfileList)
{
    PWLANSVC_INTERFACE iface;
    PWLAN_PROFILE_INFO_LIST list;
    PLIST_ENTRY entry;
    DWORD count, idx;
    SIZE_T size;

    *ppProfileList = NULL;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_PARAMETER;
    }

    count = iface->ProfileCount;
    size = FIELD_OFFSET(WLAN_PROFILE_INFO_LIST, ProfileInfo) +
           (SIZE_T)(count == 0 ? 1 : count) * sizeof(WLAN_PROFILE_INFO);

    list = midl_user_allocate(size);
    if (list == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    ZeroMemory(list, size);

    idx = 0;
    for (entry = iface->ProfileListHead.Flink;
         entry != &iface->ProfileListHead;
         entry = entry->Flink)
    {
        PWLANSVC_PROFILE prof =
            CONTAINING_RECORD(entry, WLANSVC_PROFILE, ListEntry);
        wcsncpy(list->ProfileInfo[idx].strProfileName, prof->Name, 255);
        list->ProfileInfo[idx].dwFlags = prof->Flags;
        idx++;
    }

    list->dwNumberOfItems = count;
    list->dwIndex = 0;
    LeaveCriticalSection(&WlanSvcLock);

    *ppProfileList = list;
    return ERROR_SUCCESS;
}

DWORD _RpcSetProfilePosition(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    DWORD dwPosition)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (strProfileName == NULL)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    dwResult = WlanSvcCheckObjectWrite(wlan_secure_all_user_profiles_order);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    if (iface == NULL)
    {
        LeaveCriticalSection(&WlanSvcLock);
        return ERROR_INVALID_PARAMETER;
    }

    dwResult = WlanSvcSetProfilePosition(iface, strProfileName, dwPosition);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSetProfileCustomUserData(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    DWORD dwDataSize,
    LPBYTE pData)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (strProfileName == NULL || (dwDataSize != 0 && pData == NULL))
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    dwResult = iface ? WlanSvcSetCustomData(iface, strProfileName, pData, dwDataSize) : ERROR_INVALID_PARAMETER;
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcGetProfileCustomUserData(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    LPDWORD dwDataSize,
    LPBYTE *pData)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    *dwDataSize = 0;
    *pData = NULL;
    if (strProfileName == NULL)
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    dwResult = iface ? WlanSvcGetCustomData(iface, strProfileName, pData, dwDataSize) : ERROR_INVALID_PARAMETER;
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSetFilterList(
    WLANSVC_RPC_HANDLE hClientHandle,
    short wlanFilterListType,
    PDOT11_NETWORK_LIST pNetworkList)
{
    DWORD dwResult;

    if (wlanFilterListType != wlan_filter_list_type_user_permit &&
        wlanFilterListType != wlan_filter_list_type_user_deny)
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    dwResult = WlanSvcCheckObjectWrite(wlanFilterListType == wlan_filter_list_type_user_permit
                                           ? wlan_secure_permit_list : wlan_secure_deny_list);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    EnterCriticalSection(&WlanSvcLock);
    dwResult = WlanSvcSetFilter(wlanFilterListType, pNetworkList);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcGetFilterList(
    WLANSVC_RPC_HANDLE hClientHandle,
    short wlanFilterListType,
    PDOT11_NETWORK_LIST *pNetworkList)
{
    DWORD dwResult;

    *pNetworkList = NULL;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    dwResult = WlanSvcGetFilter((DWORD)wlanFilterListType, pNetworkList);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSetPsdIEDataList(
    WLANSVC_RPC_HANDLE hClientHandle,
    wchar_t *strFormat,
    DWORD dwDataListSize,
    LPBYTE pPsdIEDataList)
{
    PWLANSVCHANDLE Client;
    DWORD dwResult = ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    Client = WlanSvcGetHandleEntry(hClientHandle);
    if (Client)
        dwResult = WlanSvcSetProximityData(Client, strFormat, pPsdIEDataList, dwDataListSize);
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcSaveTemporaryProfile(
    WLANSVC_RPC_HANDLE hClientHandle,
    const GUID *pInterfaceGuid,
    wchar_t *strProfileName,
    wchar_t *strAllUserProfileSecurity,
    DWORD dwFlags,
    BOOL bOverWrite)
{
    PWLANSVC_INTERFACE iface;
    DWORD dwResult;

    if (strProfileName == NULL ||
        (dwFlags & ~(WLAN_PROFILE_USER | WLAN_PROFILE_CONNECTION_MODE_SET_BY_CLIENT | WLAN_PROFILE_CONNECTION_MODE_AUTO)))
        return ERROR_INVALID_PARAMETER;
    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    EnterCriticalSection(&WlanSvcLock);
    iface = WlanSvcFindInterface(pInterfaceGuid);
    dwResult = iface ? WlanSvcSaveTemporaryProfile(iface, strProfileName, dwFlags, bOverWrite) : ERROR_NOT_FOUND;
    LeaveCriticalSection(&WlanSvcLock);
    return dwResult;
}

DWORD _RpcIsUIRequestPending(
    wchar_t *arg_1,
    const GUID *pInterfaceGuid,
    struct_C *arg_3,
    LPDWORD arg_4)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcSetUIForwardingNetworkList(
    wchar_t *arg_1,
    GUID *arg_2,
    DWORD dwSize,
    GUID *arg_4)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcIsNetworkSuppressed(
    wchar_t *arg_1,
    DWORD arg_2,
    const GUID *pInterfaceGuid,
    LPDWORD arg_4)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcRemoveUIForwardingNetworkList(
    wchar_t *arg_1,
    const GUID *pInterfaceGuid)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcQueryExtUIRequest(
    wchar_t *arg_1,
    GUID *arg_2,
    GUID *arg_3,
    short arg_4,
    GUID *pInterfaceGuid,
    struct_C **arg_6)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcUIResponse(
    wchar_t *arg_1,
    struct_C *arg_2,
    struct_D *arg_3)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcGetProfileKeyInfo(
    wchar_t *arg_1,
    DWORD arg_2,
    const GUID *pInterfaceGuid,
    wchar_t *arg_4,
    DWORD arg_5,
    LPDWORD arg_6,
    char *arg_7,
    LPDWORD arg_8)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcAsyncDoPlap(
    wchar_t *arg_1,
    const GUID *pInterfaceGuid,
    wchar_t *arg_3,
    DWORD dwSize,
    struct_E arg_5[])
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcQueryPlapCredentials(
    wchar_t *arg_1,
    LPDWORD dwSize,
    struct_E **arg_3,
    wchar_t **arg_4,
    GUID *pInterfaceGuid,
    LPDWORD arg_6,
    LPDWORD arg_7,
    LPDWORD arg_8,
    LPDWORD arg_9)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

DWORD _RpcCancelPlap(
    wchar_t *arg_1,
    const GUID *pInterfaceGuid)
{
    UNIMPLEMENTED;
    return ERROR_CALL_NOT_IMPLEMENTED;
}

#define WLANSVC_SDDL_ADMIN L"O:SYG:SYD:(A;;CCRC;;;BU)(A;;CCRC;;;NO)(A;;CCDCWPSDRCWD;;;NO)(A;;CCRC;;;BA)(A;;CCDCWPSDRCWD;;;BA)(D;;FA;;;WD)"
#define WLANSVC_SDDL_USER L"O:SYG:SYD:(A;;CCRC;;;BU)(A;;CCDCWPSDRCWD;;;BU)(A;;CCRC;;;NO)(A;;CCDCWPSDRCWD;;;NO)(A;;CCRC;;;BA)(A;;CCDCWPSDRCWD;;;BA)(D;;FA;;;WD)"

static const PCWSTR WlanSvcDefaultSddl[WLAN_SECURABLE_OBJECT_COUNT] =
{
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_USER,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_USER,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_USER,
    L"O:SYG:SYD:(A;;CCRC;;;BU)(A;;CCWPRC;;;BU)(A;;CCDCWPSDRCWD;;;BU)(A;;CCRC;;;NO)(A;;CCWPRC;;;NO)(A;;CCDCWPSDRCWD;;;NO)(A;;CCRC;;;BA)(A;;CCWPRC;;;BA)(A;;CCDCWPSDRCWD;;;BA)(D;;FA;;;WD)",
    WLANSVC_SDDL_USER,
    L"O:SYG:SYD:(A;;CCRC;;;BU)(A;;CCDCWPSDRCWD;;;BU)(A;;CCRC;;;AC)(A;;CCDCWPSDRCWD;;;AC)(A;;CCRC;;;NO)(A;;CCDCWPSDRCWD;;;NO)(A;;CCRC;;;BA)(A;;CCDCWPSDRCWD;;;BA)(D;;FA;;;WD)",
    WLANSVC_SDDL_ADMIN,
    L"O:SYG:SYD:(A;;CCRC;;;BA)(A;;CCRC;;;NO)(A;;CCRC;;;SY)(D;;FA;;;WD)",
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_ADMIN,
    WLANSVC_SDDL_ADMIN,
};

static const PCWSTR WlanSvcPermissionName[WLAN_SECURABLE_OBJECT_COUNT] =
{
    L"Permit List",
    L"Deny List",
    L"AC Enabled",
    L"BC Scan Enabled",
    L"BSS Type",
    L"Show Denied",
    L"Interface Properties",
    L"Ihv Control",
    L"All User Profiles Order",
    L"Add New All User Profiles",
    L"Add New Per User Profiles",
    L"Media Streaming Mode Enabled",
    L"Current Operation Mode",
    L"Get Plain Text Key",
    L"Hosted Network Elevated Access",
    L"Virtual Station Extensibility",
    L"WFD Elevated Access",
};

#define WLANSVC_PERMISSIONS_KEY L"SYSTEM\\CurrentControlSet\\Services\\WlanSvc\\Parameters\\WlanAPIPermissions"

static DWORD
WlanSvcLoadObjectSecurity(WLAN_SECURABLE_OBJECT SecurableObject, PSECURITY_DESCRIPTOR *SecurityDescriptor)
{
    PCWSTR String = WlanSvcDefaultSddl[SecurableObject];
    LPWSTR Stored = NULL;
    DWORD Size = 0;
    DWORD Type;
    DWORD dwResult = ERROR_SUCCESS;
    HKEY Key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, WLANSVC_PERMISSIONS_KEY, 0, KEY_QUERY_VALUE, &Key) == ERROR_SUCCESS)
    {
        if (RegQueryValueExW(Key, WlanSvcPermissionName[SecurableObject], NULL, &Type, NULL, &Size) == ERROR_SUCCESS &&
            Type == REG_SZ)
        {
            Stored = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size + sizeof(WCHAR));
            if (Stored != NULL &&
                RegQueryValueExW(Key, WlanSvcPermissionName[SecurableObject], NULL, &Type, (LPBYTE)Stored, &Size) == ERROR_SUCCESS &&
                Type == REG_SZ)
            {
                String = Stored;
            }
        }
        RegCloseKey(Key);
    }

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(String, SDDL_REVISION_1, SecurityDescriptor, NULL))
        dwResult = GetLastError();

    if (Stored != NULL)
        HeapFree(GetProcessHeap(), 0, Stored);
    return dwResult;
}

static DWORD
WlanSvcClientObjectAccess(PSECURITY_DESCRIPTOR SecurityDescriptor)
{
    GENERIC_MAPPING Mapping = { WLAN_READ_ACCESS, WLAN_WRITE_ACCESS, WLAN_EXECUTE_ACCESS, WLAN_WRITE_ACCESS };
    PRIVILEGE_SET PrivilegeSet;
    DWORD PrivilegeSetLength = sizeof(PrivilegeSet);
    DWORD GrantedAccess = 0;
    BOOL AccessStatus = FALSE;
    HANDLE Token;

    if (RpcImpersonateClient(NULL) != RPC_S_OK)
        return 0;

    if (OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
    {
        if (!AccessCheck(SecurityDescriptor, Token, MAXIMUM_ALLOWED, &Mapping,
                         &PrivilegeSet, &PrivilegeSetLength, &GrantedAccess, &AccessStatus) ||
            !AccessStatus)
        {
            GrantedAccess = 0;
        }
        CloseHandle(Token);
    }

    RpcRevertToSelf();
    return GrantedAccess & WLAN_WRITE_ACCESS;
}

static DWORD
WlanSvcCheckObjectWrite(WLAN_SECURABLE_OBJECT SecurableObject)
{
    PSECURITY_DESCRIPTOR Current = NULL;
    DWORD dwResult;

    if (WlanSvcClientIsPrivileged())
        return ERROR_SUCCESS;

    dwResult = WlanSvcLoadObjectSecurity(SecurableObject, &Current);
    if (dwResult == ERROR_SUCCESS &&
        WlanSvcClientObjectAccess(Current) != WLAN_WRITE_ACCESS)
    {
        dwResult = ERROR_ACCESS_DENIED;
    }
    if (Current != NULL)
        LocalFree(Current);
    return dwResult;
}

DWORD _RpcSetSecuritySettings(
    WLANSVC_RPC_HANDLE hClientHandle,
    WLAN_SECURABLE_OBJECT SecurableObject,
    const wchar_t *strModifiedSDDL)
{
    PSECURITY_DESCRIPTOR Current = NULL;
    PSECURITY_DESCRIPTOR Modified = NULL;
    DWORD dwResult;
    HKEY Key;

    if (strModifiedSDDL == NULL || (ULONG)SecurableObject >= WLAN_SECURABLE_OBJECT_COUNT)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    if (!ConvertStringSecurityDescriptorToSecurityDescriptorW(strModifiedSDDL, SDDL_REVISION_1, &Modified, NULL))
        return ERROR_INVALID_PARAMETER;
    LocalFree(Modified);

    dwResult = WlanSvcLoadObjectSecurity(SecurableObject, &Current);
    if (dwResult == ERROR_SUCCESS &&
        !WlanSvcClientIsPrivileged() &&
        (WlanSvcClientObjectAccess(Current) & WRITE_DAC) == 0)
    {
        dwResult = ERROR_ACCESS_DENIED;
    }
    if (Current != NULL)
        LocalFree(Current);

    if (dwResult == ERROR_SUCCESS)
    {
        dwResult = RegCreateKeyExW(HKEY_LOCAL_MACHINE, WLANSVC_PERMISSIONS_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL);
        if (dwResult == ERROR_SUCCESS)
        {
            dwResult = RegSetValueExW(Key,
                                      WlanSvcPermissionName[SecurableObject],
                                      0,
                                      REG_SZ,
                                      (const BYTE *)strModifiedSDDL,
                                      (DWORD)((wcslen(strModifiedSDDL) + 1) * sizeof(WCHAR)));
            RegCloseKey(Key);
        }
    }

    return dwResult;
}

DWORD _RpcGetSecuritySettings(
    WLANSVC_RPC_HANDLE hClientHandle,
    WLAN_SECURABLE_OBJECT SecurableObject,
    WLAN_OPCODE_VALUE_TYPE *pValueType,
    wchar_t **pstrCurrentSDDL,
    LPDWORD pdwGrantedAccess)
{
    PSECURITY_DESCRIPTOR Current = NULL;
    LPWSTR Sddl = NULL;
    DWORD dwGrantedAccess;
    DWORD dwResult;
    SIZE_T Size;

    *pstrCurrentSDDL = NULL;

    if ((ULONG)SecurableObject >= WLAN_SECURABLE_OBJECT_COUNT)
        return ERROR_INVALID_PARAMETER;

    if (!WlanSvcValidateHandle(hClientHandle))
        return ERROR_INVALID_HANDLE;

    dwResult = WlanSvcLoadObjectSecurity(SecurableObject, &Current);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    if (!ConvertSecurityDescriptorToStringSecurityDescriptorW(Current,
                                                             SDDL_REVISION_1,
                                                             OWNER_SECURITY_INFORMATION | GROUP_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION,
                                                             &Sddl,
                                                             NULL))
    {
        dwResult = GetLastError();
        LocalFree(Current);
        return dwResult;
    }

    dwGrantedAccess = WlanSvcClientIsPrivileged() ? WLAN_WRITE_ACCESS : WlanSvcClientObjectAccess(Current);
    LocalFree(Current);

    Size = (wcslen(Sddl) + 1) * sizeof(WCHAR);
    *pstrCurrentSDDL = midl_user_allocate(Size);
    if (*pstrCurrentSDDL == NULL)
    {
        LocalFree(Sddl);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    RtlCopyMemory(*pstrCurrentSDDL, Sddl, Size);
    LocalFree(Sddl);

    *pValueType = wlan_opcode_value_type_set_by_user;
    *pdwGrantedAccess = dwGrantedAccess;
    return ERROR_SUCCESS;
}

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len);
}


void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}


void __RPC_USER WLANSVC_RPC_HANDLE_rundown(WLANSVC_RPC_HANDLE hClientHandle)
{
    PWLANSVCHANDLE Client;

    EnterCriticalSection(&WlanSvcLock);
    Client = WlanSvcGetHandleEntry(hClientHandle);
    if (Client)
        WlanSvcCloseClient(Client);
    LeaveCriticalSection(&WlanSvcLock);
}
