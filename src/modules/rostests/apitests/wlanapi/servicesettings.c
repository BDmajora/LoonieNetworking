/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     WLAN service calls that need no wireless adapter: versions, settings, filter lists and proximity data
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#include <stdio.h>
#include <wlanapi.h>

#define UNTOUCHED ((PVOID)(ULONG_PTR)0x5a5a5a50)

static VOID
TestOpen(VOID)
{
    static const DWORD Versions[] = { 0, 1, 2, 3, 0x00010000, 0x00000102 };
    DWORD Index, Negotiated, Error;
    HANDLE Client;

    for (Index = 0; Index < ARRAYSIZE(Versions); Index++)
    {
        BOOL Known = Versions[Index] == 1 || Versions[Index] == 2;

        Negotiated = 77;
        Client = NULL;
        Error = WlanOpenHandle(Versions[Index], NULL, &Negotiated, &Client);
        trace("version 0x%lx: %lu, negotiated %lu\n", Versions[Index], Error, Negotiated);
        if (Known)
        {
            ok(Error == ERROR_SUCCESS && Negotiated == Versions[Index] && Client != NULL,
               "version 0x%lx: %lu, negotiated %lu, handle %p\n", Versions[Index], Error, Negotiated, Client);
            ok_long(WlanCloseHandle(Client, NULL), ERROR_SUCCESS);
            ok_long(WlanCloseHandle(Client, NULL), ERROR_INVALID_HANDLE);
        }
        else
        {
            ok(Error == ERROR_NOT_SUPPORTED && Negotiated == 77 && Client == NULL,
               "version 0x%lx: %lu, negotiated %lu, handle %p\n", Versions[Index], Error, Negotiated, Client);
        }
    }
}

static VOID
TestQuery(HANDLE Client, HANDLE Closed)
{
    static const struct
    {
        DWORD Error;
        WLAN_OPCODE_VALUE_TYPE Type;
    } Expected[] =
    {
        { ERROR_INVALID_PARAMETER },
        { ERROR_SUCCESS, wlan_opcode_value_type_set_by_user },
        { ERROR_SUCCESS, wlan_opcode_value_type_query_only },
        { ERROR_SUCCESS, wlan_opcode_value_type_query_only },
        { ERROR_SUCCESS, wlan_opcode_value_type_set_by_user },
        { ERROR_SUCCESS, wlan_opcode_value_type_query_only },
        { ERROR_SUCCESS, wlan_opcode_value_type_set_by_user },
        { ERROR_INVALID_PARAMETER },
        { ERROR_NOT_SUPPORTED },
        { ERROR_INVALID_PARAMETER },
        { ERROR_INVALID_PARAMETER }
    };
    WLAN_OPCODE_VALUE_TYPE Type;
    DWORD Index, Size, Error;
    PDWORD Value;

    for (Index = 0; Index < ARRAYSIZE(Expected); Index++)
    {
        Size = 55;
        Type = 66;
        Value = UNTOUCHED;
        Error = WlanQueryAutoConfigParameter(Client, Index, NULL, &Size, (PVOID *)&Value, &Type);
        ok(Error == Expected[Index].Error, "setting %lu: %lu\n", Index, Error);
        if (Error == ERROR_SUCCESS)
        {
            ok(Size == sizeof(DWORD) &&
               (Type == Expected[Index].Type || (Index == wlan_autoconf_opcode_block_period &&
               Type == wlan_opcode_value_type_set_by_user)), "setting %lu: size %lu, type %d\n", Index, Size, Type);
            trace("setting %lu: 0x%lx\n", Index, *Value);
            if (Index == wlan_autoconf_opcode_block_period && Type == wlan_opcode_value_type_query_only)
                ok(*Value == MAXDWORD, "the block period is 0x%lx\n", *Value);
            else if (Index != wlan_autoconf_opcode_block_period)
                ok(*Value <= 1, "setting %lu: 0x%lx\n", Index, *Value);
            WlanFreeMemory(Value);
        }
        else
        {
            ok(Size == 55 && Type == 66, "setting %lu: size %lu, type %d\n", Index, Size, Type);
        }
        ok_long(WlanQueryAutoConfigParameter(Closed, Index, NULL, &Size, (PVOID *)&Value, &Type), ERROR_INVALID_HANDLE);
    }
    ok_long(WlanQueryAutoConfigParameter(Client, 1, UNTOUCHED, &Size, (PVOID *)&Value, &Type), ERROR_INVALID_PARAMETER);
    ok_long(WlanQueryAutoConfigParameter(Client, 1, NULL, NULL, (PVOID *)&Value, &Type), ERROR_INVALID_PARAMETER);
    ok_long(WlanQueryAutoConfigParameter(Client, 1, NULL, &Size, NULL, &Type), ERROR_INVALID_PARAMETER);
    Error = WlanQueryAutoConfigParameter(Client, 1, NULL, &Size, (PVOID *)&Value, NULL);
    ok_long(Error, ERROR_SUCCESS);
    if (Error == ERROR_SUCCESS)
        WlanFreeMemory(Value);
}

static VOID
TestSet(HANDLE Client, HANDLE Closed)
{
    ULONGLONG Data = 1;
    DWORD Index, Size, Error;
    PDWORD Value;

    for (Index = 0; Index < 9; Index++)
    {
        BOOL Settable = Index == wlan_autoconf_opcode_show_denied_networks ||
                        Index == wlan_autoconf_opcode_allow_explicit_creds ||
                        Index == wlan_autoconf_opcode_block_period ||
                        Index == wlan_autoconf_opcode_allow_virtual_station_extensibility;

        ok_long(WlanSetAutoConfigParameter(Client, Index, 0, &Data, NULL), ERROR_INVALID_PARAMETER);
        ok_long(WlanSetAutoConfigParameter(Client, Index, 1, &Data, NULL), ERROR_INVALID_PARAMETER);
        ok_long(WlanSetAutoConfigParameter(Client, Index, 8, &Data, NULL), ERROR_INVALID_PARAMETER);
        ok_long(WlanSetAutoConfigParameter(Client, Index, 4, &Data, UNTOUCHED), ERROR_INVALID_PARAMETER);
        ok_long(WlanSetAutoConfigParameter(Client, Index, 4, NULL, NULL), RPC_X_NULL_REF_POINTER);
        if (Settable && Index != wlan_autoconf_opcode_block_period)
        {
            Error = WlanQueryAutoConfigParameter(Client, Index, NULL, &Size, (PVOID *)&Value, NULL);
            ok(Error == ERROR_SUCCESS, "setting %lu: %lu\n", Index, Error);
            if (Error != ERROR_SUCCESS)
                continue;
            ok_long(WlanSetAutoConfigParameter(Client, Index, 4, Value, NULL), ERROR_SUCCESS);
            WlanFreeMemory(Value);
        }
        else if (!Settable)
        {
            Error = WlanSetAutoConfigParameter(Client, Index, 4, &Data, NULL);
            ok(Error == ERROR_INVALID_PARAMETER, "setting %lu: %lu\n", Index, Error);
        }
    }
    ok_long(WlanSetAutoConfigParameter(Closed, 1, 4, &Data, NULL), ERROR_INVALID_HANDLE);
}

static VOID
SetNetwork(PDOT11_NETWORK Network, LPCSTR Name, DOT11_BSS_TYPE Type)
{
    ZeroMemory(Network, sizeof(*Network));
    Network->dot11Ssid.uSSIDLength = strlen(Name);
    memcpy(Network->dot11Ssid.ucSSID, Name, strlen(Name));
    Network->dot11BssType = Type;
}

static DWORD
SetTwo(HANDLE Client, LPCSTR First, DOT11_BSS_TYPE FirstType, LPCSTR Second, DOT11_BSS_TYPE SecondType)
{
    BYTE Buffer[FIELD_OFFSET(DOT11_NETWORK_LIST, Network) + 2 * sizeof(DOT11_NETWORK)] = {0};
    PDOT11_NETWORK_LIST List = (PDOT11_NETWORK_LIST)Buffer;

    List->dwNumberOfItems = 2;
    SetNetwork(&List->Network[0], First, FirstType);
    SetNetwork(&List->Network[1], Second, SecondType);
    return WlanSetFilterList(Client, wlan_filter_list_type_user_deny, List, NULL);
}

static VOID
TestFilters(HANDLE Client, HANDLE Closed)
{
    DOT11_NETWORK_LIST One = { 1 };
    PDOT11_NETWORK_LIST List;
    LONG Type;

    SetNetwork(&One.Network[0], "Filter-A", dot11_BSS_type_infrastructure);
    for (Type = -1; Type <= 5; Type++)
    {
        DWORD Get = Type >= 0 && Type <= 3 ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
        DWORD Set = Type == 2 || Type == 3 ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER;
        DWORD Error;

        List = UNTOUCHED;
        Error = WlanGetFilterList(Client, Type, NULL, &List);
        ok(Error == Get, "get list %ld: %lu\n", Type, Error);
        ok(Error == ERROR_SUCCESS ? List != UNTOUCHED : List == UNTOUCHED, "get list %ld: %p\n", Type, List);
        if (Error == ERROR_SUCCESS && Type < 2)
            ok(List == NULL, "policy list %ld: %p\n", Type, List);
        if (Error == ERROR_SUCCESS && List)
            WlanFreeMemory(List);

        Error = WlanSetFilterList(Client, Type, &One, NULL);
        ok(Error == Set, "set list %ld: %lu\n", Type, Error);
        if (Error != ERROR_SUCCESS)
            continue;
        List = NULL;
        ok_long(WlanGetFilterList(Client, Type, NULL, &List), ERROR_SUCCESS);
        ok(List && List->dwNumberOfItems == 1 && List->dwIndex == 0 &&
           !memcmp(&List->Network[0], &One.Network[0], sizeof(One.Network[0])), "list %ld changed\n", Type);
        if (List)
            WlanFreeMemory(List);
    }
    ok_long(WlanGetFilterList(Client, 2, UNTOUCHED, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetFilterList(Client, 2, NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetFilterList(NULL, 2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetFilterList(Closed, 2, NULL, &List), ERROR_INVALID_HANDLE);
    ok_long(WlanSetFilterList(Client, 2, &One, UNTOUCHED), ERROR_INVALID_PARAMETER);

    ok_long(SetTwo(Client, "A", 1, "B", 1), ERROR_SUCCESS);
    ok_long(SetTwo(Client, "A", 1, "A", 1), ERROR_INVALID_PARAMETER);
    ok_long(SetTwo(Client, "A", 1, "A", 2), ERROR_SUCCESS);
    ok_long(SetTwo(Client, "A", 1, "A", 3), ERROR_SUCCESS);
    ok_long(SetTwo(Client, "A", 3, "A", 3), ERROR_INVALID_PARAMETER);
    ok_long(SetTwo(Client, "A", 1, "a", 1), ERROR_SUCCESS);
    ok_long(SetTwo(Client, "", 1, "a", 1), ERROR_SUCCESS);
    ok_long(SetTwo(Client, "A", 9, "B", 1), ERROR_INVALID_PARAMETER);
    ok_long(SetTwo(Client, "A", 0, "B", 1), ERROR_INVALID_PARAMETER);
    One.Network[0].dot11Ssid.uSSIDLength = 33;
    ok_long(WlanSetFilterList(Client, 3, &One, NULL), ERROR_INVALID_PARAMETER);

    /* The refused lists changed nothing */
    List = NULL;
    ok_long(WlanGetFilterList(Client, 3, NULL, &List), ERROR_SUCCESS);
    ok(List && List->dwNumberOfItems == 2 && List->Network[1].dot11Ssid.ucSSID[0] == 'a', "the deny list changed\n");
    if (List)
        WlanFreeMemory(List);

    One.dwNumberOfItems = 0;
    ok_long(WlanSetFilterList(Client, 3, &One, NULL), ERROR_SUCCESS);
    List = NULL;
    ok_long(WlanGetFilterList(Client, 3, NULL, &List), ERROR_SUCCESS);
    ok(List && List->dwNumberOfItems == 0, "empty list %p\n", List);
    if (List)
        WlanFreeMemory(List);
    ok_long(WlanSetFilterList(Client, 2, NULL, NULL), ERROR_SUCCESS);
    List = NULL;
    ok_long(WlanGetFilterList(Client, 2, NULL, &List), ERROR_SUCCESS);
    ok(List && List->dwNumberOfItems == 0, "cleared list %p\n", List);
    if (List)
        WlanFreeMemory(List);
}

/* The bytes after the vendor and type are the start of HMAC-SHA256, without a key, of the format name (MS-PSDP 2.2.2) */
#define V1 L"http://schemas.xmlsoaps.org/ws/2004/10/discovery"
#define V2 L"http://schemas.microsoft.com/networking/discoveryformat/v2"

static VOID
TestExtract(HANDLE Client, HANDLE Closed)
{
    static BYTE Ies[] =
    {
        0, 4, 'n', 'a', 'm', 'e',
        221, 11, 0x00, 0x50, 0xf2, 6, 0xcf, 0xf1, 0x64, 0x17, 'o', 'n', 'e',
        221, 12, 0x00, 0x50, 0xf2, 6, 0xf8, 0xcb, 0x35, 0x15, 'o', 'l', 'd', '!',
        221, 11, 0x00, 0x50, 0xf2, 4, 0xcf, 0xf1, 0x64, 0x17, 'w', 'p', 's',
        221, 11, 0x00, 0x50, 0xf3, 6, 0xcf, 0xf1, 0x64, 0x17, 'o', 'u', 'i',
        221, 7, 0x00, 0x50, 0xf2, 6, 0xcf, 0xf1, 0x64,
        221, 8, 0x00, 0x50, 0xf2, 6, 0xcf, 0xf1, 0x64, 0x17,
        221, 13, 0x00, 0x50, 0xf2, 6, 0xcf, 0xf1, 0x64, 0x17, 't', 'h', 'r', 'e', 'e',
        221, 11, 0x00, 0x50, 0xf2, 6, 0xcf, 0xf1, 0x64, 0x17, 'c', 'u'
    };
    static const struct { LPCWSTR Format; LPCSTR Data[3]; DWORD Count, Cut; } Tests[] =
    {
        { V2, { "one", "three" }, 2, 2 + 10 },
        { V1, { "old!" }, 1, 2 + 10 },
        { L"nothing", { NULL }, 0, 2 + 10 },
        { L"", { NULL }, 0, 2 + 10 }
    };
    PWLAN_RAW_DATA_LIST List;
    DWORD Index, Item, Error;

    for (Index = 0; Index < ARRAYSIZE(Tests); Index++)
    {
        List = NULL;
        Error = WlanExtractPsdIEDataList(Client, sizeof(Ies) - Tests[Index].Cut, Ies, Tests[Index].Format, NULL, &List);
        ok(Error == ERROR_SUCCESS && List, "extract %lu: %lu, %p\n", Index, Error, List);
        if (Error != ERROR_SUCCESS || !List)
            continue;
        trace("extract %lu: %lu bytes, %lu items\n", Index, List->dwTotalSize, List->dwNumberOfItems);
        ok(List->dwNumberOfItems == Tests[Index].Count, "extract %lu: %lu items\n", Index, List->dwNumberOfItems);
        if (!Tests[Index].Count)
        {
            ok(List->dwTotalSize == sizeof(*List), "extract %lu: %lu bytes\n", Index, List->dwTotalSize);
        }
        else
        {
            Item = FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) + List->dwNumberOfItems * sizeof(List->DataList[0]);
            ok(List->dwTotalSize == Item + sizeof(Ies) - Tests[Index].Cut &&
               !memcmp((PBYTE)List + Item, Ies, sizeof(Ies) - Tests[Index].Cut), "extract %lu: %lu bytes\n",
               Index, List->dwTotalSize);
        }
        for (Item = 0; Item < List->dwNumberOfItems && Item < Tests[Index].Count; Item++)
        {
            DWORD Size = List->DataList[Item].dwDataSize, Offset = List->DataList[Item].dwDataOffset;

            ok(Size == strlen(Tests[Index].Data[Item]), "extract %lu, item %lu: %lu bytes\n", Index, Item, Size);
            ok(Offset + Size <= List->dwTotalSize &&
               !memcmp((PBYTE)&List->DataList[Item] + Offset, Tests[Index].Data[Item], Size),
               "extract %lu, item %lu: offset 0x%lx\n", Index, Item, Offset);
        }
        WlanFreeMemory(List);
    }
    /* The last element claims more than there is, or has no room for its own length */
    List = UNTOUCHED;
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies), Ies, V2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok(List == UNTOUCHED, "list %p\n", List);
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies) - 11, Ies, V2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies) - 12, Ies, NULL, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Client, 0, Ies, V2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies) - 12, NULL, V2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies) - 12, Ies, V2, UNTOUCHED, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Client, sizeof(Ies) - 12, Ies, V2, NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(NULL, sizeof(Ies) - 12, Ies, V2, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanExtractPsdIEDataList(Closed, sizeof(Ies) - 12, Ies, V2, NULL, &List), ERROR_INVALID_HANDLE);
    ok(List == UNTOUCHED, "list %p\n", List);
}

static DWORD
SetProximity(HANDLE Client, LPCWSTR Format, DWORD Count, DWORD Size, LONG TotalExtra, LONG OffsetExtra)
{
    static BYTE Buffer[8192];
    PWLAN_RAW_DATA_LIST List = (PWLAN_RAW_DATA_LIST)Buffer;
    DWORD Index, Data = FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) + Count * sizeof(List->DataList[0]);

    ZeroMemory(Buffer, sizeof(Buffer));
    List->dwNumberOfItems = Count;
    for (Index = 0; Index < Count; Index++, Data += Size)
    {
        List->DataList[Index].dwDataOffset = Data - ((PBYTE)&List->DataList[Index] - Buffer) + OffsetExtra;
        List->DataList[Index].dwDataSize = Size;
        memset(Buffer + Data, 'a' + Index, Size);
    }
    List->dwTotalSize = Data + TotalExtra;
    return WlanSetPsdIEDataList(Client, Format, List, NULL);
}

static VOID
TestSetProximity(HANDLE Client, HANDLE Closed)
{
    WLAN_RAW_DATA_LIST Empty = { sizeof(Empty), 0 };
    WCHAR Long[300];
    HANDLE Other;
    DWORD Version;

    ok_long(WlanSetPsdIEDataList(Client, NULL, NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 2, 8, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, DOT11_PSD_IE_MAX_DATA_SIZE, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, DOT11_PSD_IE_MAX_DATA_SIZE + 1, 0, 0), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", DOT11_PSD_IE_MAX_ENTRY_NUMBER + 1, 8, 0, 0), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 64), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 1), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, -4, 0), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 0, 0, 0), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, L"LiberNT-1", DOT11_PSD_IE_MAX_ENTRY_NUMBER, 8, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", DOT11_PSD_IE_MAX_ENTRY_NUMBER, 9, 0, 0), ERROR_SUCCESS);

    /* All formats share the places */
    ok_long(SetProximity(Client, L"LiberNT-2", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(SetProximity(Client, L"LiberNT-1", 3, 8, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-2", 3, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(SetProximity(Client, L"LiberNT-2", 2, 8, 0, 0), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", &Empty, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-2", DOT11_PSD_IE_MAX_ENTRY_NUMBER, 8, 0, 0), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-2", NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-3", DOT11_PSD_IE_MAX_ENTRY_NUMBER, 8, 0, 0), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"libernt-3", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-2", NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);

    /* A client clears only what it set itself, and closing it does the same */
    ok_long(WlanOpenHandle(2, NULL, &Version, &Other), ERROR_SUCCESS);
    ok_long(SetProximity(Other, L"LiberNT-2", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(SetProximity(Other, L"LiberNT-3", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(WlanSetPsdIEDataList(Other, L"LiberNT-3", NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 0), ERROR_PARAMETER_QUOTA_EXCEEDED);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", NULL, NULL), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-3", NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Other, L"LiberNT-2", DOT11_PSD_IE_MAX_ENTRY_NUMBER, 8, 0, 0), ERROR_SUCCESS);
    ok_long(WlanCloseHandle(Other, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Client, L"LiberNT-1", 1, 8, 0, 0), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", NULL, NULL), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-2", NULL, NULL), ERROR_SUCCESS);

    ok_long(SetProximity(Client, L"", 1, 8, 0, 0), ERROR_SUCCESS);
    for (Version = 0; Version < ARRAYSIZE(Long); Version++)
        Long[Version] = L'x';
    Long[ARRAYSIZE(Long) - 1] = 0;
    ok_long(SetProximity(Client, Long, 1, 8, 0, 0), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, Long, NULL, NULL), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"", NULL, NULL), ERROR_SUCCESS);
    ok_long(SetProximity(Closed, L"LiberNT-1", 1, 8, 0, 0), ERROR_INVALID_HANDLE);
    ok_long(WlanSetPsdIEDataList(NULL, L"LiberNT-1", NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", NULL, UNTOUCHED), ERROR_INVALID_PARAMETER);
    ok_long(SetProximity(Client, NULL, 1, 8, 0, 0), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", NULL, NULL), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, L"LiberNT-1", NULL, NULL), ERROR_SUCCESS);
    ok_long(WlanSetPsdIEDataList(Client, NULL, NULL, NULL), ERROR_SUCCESS);
}

static VOID
TestUnknownInterface(HANDLE Client)
{
    static const GUID Unknown = { 0x5a1c2d3e, 0x1111, 0x2222, { 1, 2, 3, 4, 5, 6, 7, 8 } };
    LPCWSTR Order[] = { L"A" };
    PWLAN_PROFILE_INFO_LIST List;
    LPWSTR Xml = NULL;
    PBYTE Data = NULL;
    DWORD Size, Flags = 0, Access;
    WLAN_REASON_CODE Reason;
    WLAN_CONNECTION_PARAMETERS Connection = { wlan_connection_mode_profile, L"A", NULL, NULL, dot11_BSS_type_infrastructure };
    static const WCHAR Profile[] =
        L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>A</name>"
        L"<SSIDConfig><SSID><name>A</name></SSID></SSIDConfig><connectionType>ESS</connectionType>"
        L"<connectionMode>manual</connectionMode><MSM><security><authEncryption><authentication>open</authentication>"
        L"<encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>";

    ok_long(WlanGetProfileList(Client, &Unknown, NULL, &List), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetProfile(Client, &Unknown, L"A", NULL, &Xml, &Flags, &Access), ERROR_INVALID_PARAMETER);
    ok_long(WlanRenameProfile(Client, &Unknown, L"A", L"B", NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanRenameProfile(Client, &Unknown, L"A", L"A", NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanRenameProfile(Client, &Unknown, L"A", L"", NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanDeleteProfile(Client, &Unknown, L"A", NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileList(Client, &Unknown, 1, Order, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfilePosition(Client, &Unknown, L"A", 0, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetProfileCustomUserData(Client, &Unknown, L"A", NULL, &Size, &Data), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileCustomUserData(Client, &Unknown, L"A", 1, (PBYTE)"x", NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSaveTemporaryProfile(Client, &Unknown, L"A", NULL, 0, FALSE, NULL), ERROR_NOT_FOUND);

    ok_long(WlanSetProfile(Client, &Unknown, 0, Profile, NULL, TRUE, NULL, &Reason), ERROR_INVALID_PARAMETER);
    ok_long(WlanScan(Client, &Unknown, NULL, NULL, NULL), ERROR_NOT_FOUND);
    ok_long(WlanDisconnect(Client, &Unknown, NULL), ERROR_NOT_FOUND);
    ok_long(WlanConnect(Client, &Unknown, &Connection, NULL), ERROR_NOT_FOUND);
    ok_long(WlanQueryInterface(Client, &Unknown, wlan_intf_opcode_interface_state, NULL, &Size, (PVOID *)&Data, NULL), ERROR_NOT_FOUND);
    ok_long(WlanSetInterface(Client, &Unknown, wlan_intf_opcode_autoconf_enabled, sizeof(Flags), &Flags, NULL), ERROR_NOT_FOUND);
    ok_long(WlanGetInterfaceCapability(Client, &Unknown, NULL, (PVOID)&Data), ERROR_NOT_FOUND);
    ok_long(WlanGetAvailableNetworkList(Client, &Unknown, 0, NULL, (PVOID)&Data), ERROR_NOT_FOUND);
    ok_long(WlanGetNetworkBssList(Client, &Unknown, NULL, dot11_BSS_type_any, FALSE, NULL, (PVOID)&Data), ERROR_NOT_FOUND);
    ok_long(WlanIhvControl(Client, &Unknown, wlan_ihv_control_type_driver, 4, &Flags, 0, NULL, &Size), ERROR_NOT_FOUND);
}

START_TEST(WlanServiceSettings)
{
    HANDLE Client, Closed;
    DWORD Version, Error;

    Error = WlanOpenHandle(2, NULL, &Version, &Client);
    if (Error != ERROR_SUCCESS)
    {
        skip("the WLAN service does not run: %lu\n", Error);
        return;
    }
    ok_long(WlanOpenHandle(2, NULL, &Version, &Closed), ERROR_SUCCESS);
    ok_long(WlanCloseHandle(Closed, NULL), ERROR_SUCCESS);

    TestOpen();
    TestQuery(Client, Closed);
    TestSet(Client, Closed);
    TestFilters(Client, Closed);
    TestExtract(Client, Closed);
    TestSetProximity(Client, Closed);
    TestUnknownInterface(Client);
    ok_long(WlanCloseHandle(Client, NULL), ERROR_SUCCESS);
}
