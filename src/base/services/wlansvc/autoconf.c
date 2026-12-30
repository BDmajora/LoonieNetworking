/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Automatic configuration settings and network filter lists
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"
#include <winreg.h>

#define NDEBUG
#include <debug.h>

#define WLANSVC_AUTOCONFIG_KEY L"SYSTEM\\CurrentControlSet\\Services\\WlanSvc\\Parameters\\AutoConfig"
#define WLANSVC_MAX_FILTER_ITEMS 1024

typedef struct _WLANSVC_SETTING
{
    LPCWSTR Name;
    DWORD Value;
    BOOL Settable;
    BOOL IsBool;
} WLANSVC_SETTING;

#define WLANSVC_BLOCK_PERIOD_UNSET MAXDWORD

static WLANSVC_SETTING Settings[wlan_autoconf_opcode_end] =
{
    [wlan_autoconf_opcode_show_denied_networks] = { L"ShowDeniedNetworks", FALSE, TRUE, TRUE },
    [wlan_autoconf_opcode_power_setting] = { NULL, wlan_power_setting_no_saving, FALSE, FALSE },
    [wlan_autoconf_opcode_only_use_gp_profiles_for_allowed_networks] = { NULL, FALSE, FALSE, TRUE },
    [wlan_autoconf_opcode_allow_explicit_creds] = { L"AllowExplicitCreds", TRUE, TRUE, TRUE },
    [wlan_autoconf_opcode_block_period] = { L"BlockPeriod", WLANSVC_BLOCK_PERIOD_UNSET, TRUE, FALSE },
    [wlan_autoconf_opcode_allow_virtual_station_extensibility] = { L"AllowVirtualStationExtensibility", TRUE, TRUE, TRUE }
};

static const LPCWSTR FilterNames[] = { NULL, NULL, L"UserPermit", L"UserDeny" };
static PDOT11_NETWORK_LIST Filters[ARRAYSIZE(FilterNames)];

static DWORD
FilterSize(DWORD Items)
{
    ASSERT(Items <= WLANSVC_MAX_FILTER_ITEMS);
    return FIELD_OFFSET(DOT11_NETWORK_LIST, Network) + max(Items, 1) * sizeof(DOT11_NETWORK);
}

static BOOL
FilterValid(const DOT11_NETWORK_LIST *List)
{
    DWORD i, j;

    if (List->dwNumberOfItems > WLANSVC_MAX_FILTER_ITEMS)
        return FALSE;
    for (i = 0; i < List->dwNumberOfItems; i++)
    {
        if (List->Network[i].dot11Ssid.uSSIDLength > DOT11_SSID_MAX_LENGTH)
            return FALSE;
        if (List->Network[i].dot11BssType != dot11_BSS_type_infrastructure &&
            List->Network[i].dot11BssType != dot11_BSS_type_independent &&
            List->Network[i].dot11BssType != dot11_BSS_type_any)
            return FALSE;
        for (j = 0; j < i; j++)
        {
            if (List->Network[j].dot11BssType == List->Network[i].dot11BssType &&
                List->Network[j].dot11Ssid.uSSIDLength == List->Network[i].dot11Ssid.uSSIDLength &&
                !memcmp(List->Network[j].dot11Ssid.ucSSID, List->Network[i].dot11Ssid.ucSSID,
                        List->Network[i].dot11Ssid.uSSIDLength))
                return FALSE;
        }
    }
    return TRUE;
}

static DWORD
StoreValue(LPCWSTR Name, DWORD Type, const VOID *Data, DWORD Size)
{
    DWORD Error;
    HKEY Key;

    Error = RegCreateKeyExW(HKEY_LOCAL_MACHINE, WLANSVC_AUTOCONFIG_KEY, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL);
    if (Error != ERROR_SUCCESS)
        return Error;
    if (Data)
        Error = RegSetValueExW(Key, Name, 0, Type, Data, Size);
    else if ((Error = RegDeleteValueW(Key, Name)) == ERROR_FILE_NOT_FOUND)
        Error = ERROR_SUCCESS;
    RegCloseKey(Key);
    return Error;
}

VOID
WlanSvcLoadAutoConfig(VOID)
{
    DWORD i, Size, Value;

    for (i = 0; i < ARRAYSIZE(Settings); i++)
    {
        Size = sizeof(Value);
        if (Settings[i].Name &&
            RegGetValueW(HKEY_LOCAL_MACHINE, WLANSVC_AUTOCONFIG_KEY, Settings[i].Name, RRF_RT_REG_DWORD,
                         NULL, &Value, &Size) == ERROR_SUCCESS)
            Settings[i].Value = Value;
    }
    for (i = 0; i < ARRAYSIZE(FilterNames); i++)
    {
        PDOT11_NETWORK_LIST List;

        Size = 0;
        if (!FilterNames[i] || Filters[i] ||
            RegGetValueW(HKEY_LOCAL_MACHINE, WLANSVC_AUTOCONFIG_KEY, FilterNames[i], RRF_RT_REG_BINARY,
                         NULL, NULL, &Size) != ERROR_SUCCESS ||
            Size < FilterSize(1) || Size > FilterSize(WLANSVC_MAX_FILTER_ITEMS))
            continue;
        List = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size);
        if (!List)
            continue;
        if (RegGetValueW(HKEY_LOCAL_MACHINE, WLANSVC_AUTOCONFIG_KEY, FilterNames[i], RRF_RT_REG_BINARY,
                         NULL, List, &Size) == ERROR_SUCCESS &&
            List->dwNumberOfItems <= WLANSVC_MAX_FILTER_ITEMS && Size == FilterSize(List->dwNumberOfItems) &&
            FilterValid(List))
            Filters[i] = List;
        else
            HeapFree(GetProcessHeap(), 0, List);
    }
}

DWORD
WlanSvcQueryAutoConfig(DWORD OpCode, PDWORD Value, PDWORD ValueType)
{
    if (OpCode == wlan_autoconf_opcode_end + 1)
        return ERROR_NOT_SUPPORTED;
    if (OpCode <= wlan_autoconf_opcode_start || OpCode >= wlan_autoconf_opcode_end)
        return ERROR_INVALID_PARAMETER;
    *Value = Settings[OpCode].Value;
    *ValueType = Settings[OpCode].Settable && Settings[OpCode].Value != WLANSVC_BLOCK_PERIOD_UNSET
                     ? wlan_opcode_value_type_set_by_user
                     : wlan_opcode_value_type_query_only;
    return ERROR_SUCCESS;
}

DWORD
WlanSvcSetAutoConfig(DWORD OpCode, DWORD Value)
{
    DWORD Error;

    if (OpCode <= wlan_autoconf_opcode_start || OpCode >= wlan_autoconf_opcode_end || !Settings[OpCode].Settable)
        return ERROR_INVALID_PARAMETER;
    if (Settings[OpCode].IsBool)
        Value = !!Value;
    Error = StoreValue(Settings[OpCode].Name, REG_DWORD, &Value, sizeof(Value));
    if (Error == ERROR_SUCCESS)
        Settings[OpCode].Value = Value;
    /* TODO: the block period does not delay automatic connections yet */
    return Error;
}

BOOL
WlanSvcShowDeniedNetworks(VOID)
{
    return Settings[wlan_autoconf_opcode_show_denied_networks].Value != 0;
}

DWORD
WlanSvcSetFilter(DWORD Type, const DOT11_NETWORK_LIST *List)
{
    PDOT11_NETWORK_LIST Copy;
    DWORD Error, Size;

    if (Type != wlan_filter_list_type_user_permit && Type != wlan_filter_list_type_user_deny)
        return ERROR_INVALID_PARAMETER;
    if (List && !FilterValid(List))
        return ERROR_INVALID_PARAMETER;
    /* A list that was ever set stays there, empty when it is cleared */
    Size = FilterSize(List ? List->dwNumberOfItems : 0);
    Copy = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size);
    if (!Copy)
        return ERROR_NOT_ENOUGH_MEMORY;
    if (List && List->dwNumberOfItems)
        memcpy(Copy, List, Size);
    Copy->dwIndex = 0;
    Error = StoreValue(FilterNames[Type], REG_BINARY, Copy, Size);
    if (Error != ERROR_SUCCESS)
    {
        HeapFree(GetProcessHeap(), 0, Copy);
        return Error;
    }
    if (Filters[Type])
        HeapFree(GetProcessHeap(), 0, Filters[Type]);
    Filters[Type] = Copy;
    return ERROR_SUCCESS;
}

DWORD
WlanSvcGetFilter(DWORD Type, PDOT11_NETWORK_LIST *List)
{
    DWORD Size;

    if (Type >= ARRAYSIZE(Filters))
        return ERROR_INVALID_PARAMETER;
    if (!Filters[Type])
        return ERROR_SUCCESS;
    Size = FilterSize(Filters[Type]->dwNumberOfItems);
    *List = midl_user_allocate(Size);
    if (!*List)
        return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(*List, Filters[Type], Size);
    return ERROR_SUCCESS;
}

static BOOL
FilterMatches(DWORD Type, const DOT11_SSID *Ssid, DOT11_BSS_TYPE BssType)
{
    const DOT11_NETWORK_LIST *List = Filters[Type];
    DWORD i;

    for (i = 0; List && i < List->dwNumberOfItems; i++)
    {
        const DOT11_NETWORK *Network = &List->Network[i];

        if (Network->dot11BssType != dot11_BSS_type_any && Network->dot11BssType != BssType)
            continue;
        if (Network->dot11Ssid.uSSIDLength == 0 ||
            (Network->dot11Ssid.uSSIDLength == Ssid->uSSIDLength &&
             memcmp(Network->dot11Ssid.ucSSID, Ssid->ucSSID, Ssid->uSSIDLength) == 0))
            return TRUE;
    }
    return FALSE;
}

BOOL
WlanSvcNetworkDenied(const DOT11_SSID *Ssid, DOT11_BSS_TYPE BssType)
{
    ASSERT(Ssid->uSSIDLength <= DOT11_SSID_MAX_LENGTH);
    return !FilterMatches(wlan_filter_list_type_user_permit, Ssid, BssType) &&
           FilterMatches(wlan_filter_list_type_user_deny, Ssid, BssType);
}
