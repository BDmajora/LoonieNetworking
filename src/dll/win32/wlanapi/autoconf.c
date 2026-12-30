/*
 * PROJECT:     LiberNT WLAN API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Automatic configuration settings and network filter lists
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define WIN32_NO_STATUS
#define _INC_WINDOWS
#define COM_NO_WINDOWS_H
#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <wlansvc_c.h>
#include "wlanapi_local.h"

DWORD
WINAPI
WlanSetAutoConfigParameter(IN HANDLE hClientHandle,
                           IN WLAN_AUTOCONF_OPCODE OpCode,
                           IN DWORD dwDataSize,
                           IN const PVOID pData,
                           PVOID pReserved)
{
    DWORD dwResult;

    if ((pReserved != NULL) || (hClientHandle == NULL) || (dwDataSize != sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;
    if (pData == NULL)
        return RPC_X_NULL_REF_POINTER;

    RpcTryExcept
    {
        dwResult = _RpcSetAutoConfigParameter(hClientHandle, OpCode, dwDataSize, pData);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwResult = WlanRpcStatusToWinError(RpcExceptionCode());
    }
    RpcEndExcept;

    return dwResult;
}

DWORD
WINAPI
WlanQueryAutoConfigParameter(IN HANDLE hClientHandle,
                             IN WLAN_AUTOCONF_OPCODE OpCode,
                             PVOID pReserved,
                             OUT PDWORD pdwDataSize,
                             OUT PVOID *ppData,
                             OUT PWLAN_OPCODE_VALUE_TYPE pWlanOpcodeValueType)
{
    DWORD ValueType = wlan_opcode_value_type_invalid;
    DWORD Size = 0;
    char *Data = NULL;
    DWORD dwResult;

    if ((pReserved != NULL) || (hClientHandle == NULL) || (pdwDataSize == NULL) || (ppData == NULL))
        return ERROR_INVALID_PARAMETER;

    RpcTryExcept
    {
        dwResult = _RpcQueryAutoConfigParameter(hClientHandle, OpCode, &Size, &Data, &ValueType);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwResult = WlanRpcStatusToWinError(RpcExceptionCode());
    }
    RpcEndExcept;

    if (dwResult != ERROR_SUCCESS)
        return dwResult;
    *pdwDataSize = Size;
    *ppData = Data;
    if (pWlanOpcodeValueType != NULL)
        *pWlanOpcodeValueType = (WLAN_OPCODE_VALUE_TYPE)ValueType;
    return ERROR_SUCCESS;
}

DWORD
WINAPI
WlanSetFilterList(IN HANDLE hClientHandle,
                  IN WLAN_FILTER_LIST_TYPE wlanFilterListType,
                  IN const PDOT11_NETWORK_LIST pNetworkList,
                  PVOID pReserved)
{
    DWORD dwResult;

    if ((pReserved != NULL) || (hClientHandle == NULL))
        return ERROR_INVALID_PARAMETER;

    RpcTryExcept
    {
        dwResult = _RpcSetFilterList(hClientHandle, (short)wlanFilterListType, pNetworkList);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwResult = WlanRpcStatusToWinError(RpcExceptionCode());
    }
    RpcEndExcept;

    return dwResult;
}

DWORD
WINAPI
WlanGetFilterList(IN HANDLE hClientHandle,
                  IN WLAN_FILTER_LIST_TYPE wlanFilterListType,
                  PVOID pReserved,
                  OUT PDOT11_NETWORK_LIST *ppNetworkList)
{
    PDOT11_NETWORK_LIST List = NULL;
    DWORD dwResult;

    if ((pReserved != NULL) || (hClientHandle == NULL) || (ppNetworkList == NULL))
        return ERROR_INVALID_PARAMETER;

    RpcTryExcept
    {
        dwResult = _RpcGetFilterList(hClientHandle, (short)wlanFilterListType, &List);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        dwResult = WlanRpcStatusToWinError(RpcExceptionCode());
    }
    RpcEndExcept;

    if (dwResult == ERROR_SUCCESS)
        *ppNetworkList = List;
    return dwResult;
}
