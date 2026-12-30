/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Profile list order, renaming, custom data, temporary profiles, filter lists and automatic configuration settings
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#include <stdio.h>
#include <winreg.h>
#include <winuser.h>
#include <wlanapi.h>
#include <setupapi.h>

#include "vwifi.h"

static HANDLE Connected;
static HANDLE Disconnected;

static DWORD
AddProfile(HANDLE Client, const GUID *Interface, LPCWSTR Name, LPCWSTR Ssid, BOOL Overwrite)
{
    WLAN_REASON_CODE Reason = 0;
    WCHAR Xml[768];

    _snwprintf(Xml, ARRAYSIZE(Xml),
               L"<?xml version=\"1.0\"?>"
               L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
               L"<name>%ls</name>"
               L"<SSIDConfig><SSID><name>%ls</name></SSID></SSIDConfig>"
               L"<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
               L"<MSM><security><authEncryption><authentication>open</authentication>"
               L"<encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM>"
               L"</WLANProfile>",
               Name, Ssid);
    Xml[ARRAYSIZE(Xml) - 1] = 0;
    return WlanSetProfile(Client, Interface, 0, Xml, NULL, Overwrite, NULL, &Reason);
}

static VOID
CheckNames(HANDLE Client, const GUID *Interface, LPCWSTR Expected, LPCSTR Step)
{
    PWLAN_PROFILE_INFO_LIST List = NULL;
    WCHAR Names[256] = L"";
    DWORD Error, Index;

    Error = WlanGetProfileList(Client, Interface, NULL, &List);
    ok(Error == ERROR_SUCCESS, "%s: WlanGetProfileList failed: %lu\n", Step, Error);
    if (Error != ERROR_SUCCESS)
        return;
    for (Index = 0; Index < List->dwNumberOfItems; Index++)
    {
        LPCWSTR Name = List->ProfileInfo[Index].strProfileName;

        if (wcsncmp(Name, L"St-", 3) != 0 || wcslen(Names) + wcslen(Name) + 2 > ARRAYSIZE(Names))
            continue;
        wcscat(Names, Name + 3);
        wcscat(Names, L" ");
    }
    ok(wcscmp(Names, Expected) == 0, "%s: order '%ls', expected '%ls'\n", Step, Names, Expected);
    WlanFreeMemory(List);
}

static VOID
RemoveStoreProfiles(HANDLE Client, const GUID *Interface)
{
    static const LPCWSTR Names[] = { L"St-A", L"St-B", L"St-C", L"St-D & <E>", L"St-Temp" };
    DWORD Index;

    for (Index = 0; Index < ARRAYSIZE(Names); Index++)
        WlanDeleteProfile(Client, Interface, Names[Index], NULL);
}

static VOID
TestProfileList(HANDLE Client, const GUID *Interface)
{
    LPCWSTR Order[] = { L"St-B", L"St-C", L"St-A" };
    LPCWSTR Twice[] = { L"St-B", L"St-C", L"St-B" };
    LPCWSTR Repeated[] = { L"St-B", L"St-C", L"St-A", L"St-B" };
    LPCWSTR Missing[] = { L"St-B", L"St-C", L"St-Nowhere" };
    PWLAN_PROFILE_INFO_LIST List = NULL;
    DWORD Error;

    ok_long(AddProfile(Client, Interface, L"St-A", L"St-A", FALSE), ERROR_SUCCESS);
    ok_long(AddProfile(Client, Interface, L"St-B", L"St-B", FALSE), ERROR_SUCCESS);
    ok_long(AddProfile(Client, Interface, L"St-C", L"St-C", FALSE), ERROR_SUCCESS);
    CheckNames(Client, Interface, L"C B A ", "a new profile goes to the top");
    ok_long(AddProfile(Client, Interface, L"St-B", L"St-B", FALSE), ERROR_ALREADY_EXISTS);
    ok_long(AddProfile(Client, Interface, L"St-B", L"St-B", TRUE), ERROR_SUCCESS);
    CheckNames(Client, Interface, L"C B A ", "an overwritten profile keeps its place");

    ok_long(WlanSetProfileList(Client, Interface, 0, Order, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileList(Client, Interface, 3, NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileList(Client, Interface, 3, Twice, NULL), ERROR_NOT_FOUND);
    ok_long(WlanSetProfileList(Client, Interface, 2, Order, NULL), ERROR_NOT_FOUND);
    ok_long(WlanSetProfileList(Client, Interface, 3, Missing, NULL), ERROR_NOT_FOUND);
    CheckNames(Client, Interface, L"C B A ", "a refused list changes nothing");

    Error = WlanGetProfileList(Client, Interface, NULL, &List);
    ok_long(Error, ERROR_SUCCESS);
    if (Error == ERROR_SUCCESS && List->dwNumberOfItems == ARRAYSIZE(Order))
    {
        ok_long(WlanSetProfileList(Client, Interface, 3, Order, NULL), ERROR_SUCCESS);
        CheckNames(Client, Interface, L"B C A ", "new order");
        ok_long(WlanSetProfileList(Client, Interface, 4, Repeated, NULL), ERROR_SUCCESS);
        CheckNames(Client, Interface, L"B C A ", "a repeated name");
    }
    else
    {
        skip("Other profiles exist on this interface\n");
    }
    if (List)
        WlanFreeMemory(List);
}

static VOID
TestHexName(HANDLE Client, const GUID *Interface)
{
    static const WCHAR Format[] =
        L"<?xml version=\"1.0\"?>"
        L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
        L"<name>St-Hex</name>"
        L"<SSIDConfig><SSID><hex>%ls</hex><name>other</name></SSID></SSIDConfig>"
        L"<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
        L"<MSM><security><authEncryption><authentication>open</authentication>"
        L"<encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM>"
        L"</WLANProfile>";
    PWLAN_AVAILABLE_NETWORK_LIST List = NULL;
    WLAN_REASON_CODE Reason = 0;
    WCHAR Xml[768];
    DWORD Index;
    BOOL Found = FALSE;

    _snwprintf(Xml, ARRAYSIZE(Xml), Format, L"52656163744F532D4F70656E");
    ok_long(WlanSetProfile(Client, Interface, 0, Xml, NULL, TRUE, NULL, &Reason), ERROR_SUCCESS);
    ok_long(WlanGetAvailableNetworkList(Client, Interface, 0, NULL, &List), ERROR_SUCCESS);
    for (Index = 0; List && Index < List->dwNumberOfItems; Index++)
        Found |= wcscmp(List->Network[Index].strProfileName, L"St-Hex") == 0 &&
                 !memcmp(List->Network[Index].dot11Ssid.ucSSID, "ReactOS-Open", 12);
    ok(Found, "the hexadecimal network name is not used\n");
    if (List)
        WlanFreeMemory(List);
    ok_long(WlanDeleteProfile(Client, Interface, L"St-Hex", NULL), ERROR_SUCCESS);
    _snwprintf(Xml, ARRAYSIZE(Xml), Format, L"5G");
    ok_long(WlanSetProfile(Client, Interface, 0, Xml, NULL, TRUE, NULL, &Reason), ERROR_BAD_PROFILE);
}

static VOID
TestRename(HANDLE Client, const GUID *Interface)
{
    LPWSTR Xml = NULL;
    DWORD Flags = 0;

    ok_long(WlanRenameProfile(Client, Interface, L"St-Nowhere", L"St-X", NULL), ERROR_NOT_FOUND);
    ok_long(WlanRenameProfile(Client, Interface, L"St-C", L"St-D & <E>", NULL), ERROR_SUCCESS);
    CheckNames(Client, Interface, L"B D & <E> A ", "renamed in place");
    ok_long(WlanGetProfile(Client, Interface, L"St-C", NULL, &Xml, &Flags, NULL), ERROR_NOT_FOUND);
    ok_long(WlanGetProfile(Client, Interface, L"St-D & <E>", NULL, &Xml, &Flags, NULL), ERROR_SUCCESS);
    if (Xml == NULL)
        return;
    ok(wcsstr(Xml, L"<name>St-D &amp; &lt;E&gt;</name>") != NULL, "the new name is not in the XML\n");
    ok(wcsstr(Xml, L"<hex>53742D43</hex>") != NULL && wcsstr(Xml, L"<name>St-C</name>") != NULL,
       "the network name changed too\n");
    WlanFreeMemory(Xml);
}

static VOID
TestCustomData(HANDLE Client, const GUID *Interface)
{
    static BYTE Data[] = { 1, 0, 2, 0xFF, 5 };
    PBYTE Read = NULL;
    DWORD Size = 0;

    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, &Size, &Read), ERROR_FILE_NOT_FOUND);
    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, NULL, &Read), ERROR_INVALID_PARAMETER);
    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, &Size, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileCustomUserData(Client, Interface, L"St-A", 4, NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetProfileCustomUserData(Client, Interface, L"St-A", sizeof(Data), Data, NULL), ERROR_SUCCESS);
    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, &Size, &Read), ERROR_SUCCESS);
    ok_long(Size, sizeof(Data));
    ok(Read != NULL && Size == sizeof(Data) && !memcmp(Read, Data, sizeof(Data)), "the custom data changed\n");
    if (Read)
        WlanFreeMemory(Read);

    ok_long(AddProfile(Client, Interface, L"St-A", L"St-A", TRUE), ERROR_SUCCESS);
    Read = NULL;
    Size = 0;
    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, &Size, &Read), ERROR_SUCCESS);
    ok_long(Size, sizeof(Data));
    if (Read)
        WlanFreeMemory(Read);

    ok_long(WlanDeleteProfile(Client, Interface, L"St-A", NULL), ERROR_SUCCESS);
    ok_long(AddProfile(Client, Interface, L"St-A", L"St-A", TRUE), ERROR_SUCCESS);
    Read = NULL;
    ok_long(WlanGetProfileCustomUserData(Client, Interface, L"St-A", NULL, &Size, &Read), ERROR_FILE_NOT_FOUND);
}

static VOID
TestAutoConfigParameters(HANDLE Client)
{
    static const WLAN_AUTOCONF_OPCODE Settable[] =
    {
        wlan_autoconf_opcode_show_denied_networks,
        wlan_autoconf_opcode_allow_explicit_creds,
        wlan_autoconf_opcode_block_period,
        wlan_autoconf_opcode_allow_virtual_station_extensibility
    };
    WLAN_OPCODE_VALUE_TYPE Type;
    PDWORD Value, Changed;
    DWORD Index, Size, New, Error;

    for (Index = wlan_autoconf_opcode_start + 1; Index < wlan_autoconf_opcode_end; Index++)
    {
        Value = NULL;
        Size = 0;
        Error = WlanQueryAutoConfigParameter(Client, Index, NULL, &Size, (PVOID *)&Value, &Type);
        ok(Error == ERROR_SUCCESS, "query %lu failed: %lu\n", Index, Error);
        ok(Size == sizeof(DWORD), "query %lu returned %lu bytes\n", Index, Size);
        if (Error == ERROR_SUCCESS)
            WlanFreeMemory(Value);
    }
    ok_long(WlanQueryAutoConfigParameter(Client, wlan_autoconf_opcode_start, NULL, &Size, (PVOID *)&Value, &Type), ERROR_INVALID_PARAMETER);
    ok_long(WlanQueryAutoConfigParameter(Client, wlan_autoconf_opcode_end, NULL, &Size, (PVOID *)&Value, &Type), ERROR_INVALID_PARAMETER);

    for (Index = 0; Index < ARRAYSIZE(Settable); Index++)
    {
        Error = WlanQueryAutoConfigParameter(Client, Settable[Index], NULL, &Size, (PVOID *)&Value, NULL);
        ok(Error == ERROR_SUCCESS, "query %u failed: %lu\n", Settable[Index], Error);
        if (Error != ERROR_SUCCESS)
            continue;
        New = (Settable[Index] == wlan_autoconf_opcode_block_period) ? *Value + 60 : !*Value;
        Error = WlanSetAutoConfigParameter(Client, Settable[Index], sizeof(New), &New, NULL);
        ok(Error == ERROR_SUCCESS, "set %u failed: %lu\n", Settable[Index], Error);
        Changed = NULL;
        Error = WlanQueryAutoConfigParameter(Client, Settable[Index], NULL, &Size, (PVOID *)&Changed, NULL);
        ok(Error == ERROR_SUCCESS && *Changed == New, "setting %u is not %lu\n", Settable[Index], New);
        if (Error == ERROR_SUCCESS)
            WlanFreeMemory(Changed);
        ok_long(WlanSetAutoConfigParameter(Client, Settable[Index], 1, &New, NULL), ERROR_INVALID_PARAMETER);
        ok_long(WlanSetAutoConfigParameter(Client, Settable[Index], sizeof(New), NULL, NULL), RPC_X_NULL_REF_POINTER);
        ok_long(WlanSetAutoConfigParameter(Client, Settable[Index], sizeof(*Value), Value, NULL), ERROR_SUCCESS);
        WlanFreeMemory(Value);
    }
    New = 0;
    ok_long(WlanSetAutoConfigParameter(Client, wlan_autoconf_opcode_power_setting, sizeof(New), &New, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetAutoConfigParameter(Client, wlan_autoconf_opcode_only_use_gp_profiles_for_allowed_networks, sizeof(New), &New, NULL), ERROR_INVALID_PARAMETER);
}

static BOOL
NetworkListed(HANDLE Client, const GUID *Interface, LPCSTR Ssid, BOOL *Connectable, WLAN_REASON_CODE *Reason)
{
    PWLAN_AVAILABLE_NETWORK_LIST List = NULL;
    BOOL Found = FALSE;
    DWORD Index;

    if (WlanGetAvailableNetworkList(Client, Interface, 0, NULL, &List) != ERROR_SUCCESS)
        return FALSE;
    for (Index = 0; Index < List->dwNumberOfItems && !Found; Index++)
    {
        PWLAN_AVAILABLE_NETWORK Network = &List->Network[Index];

        if (Network->dot11Ssid.uSSIDLength != strlen(Ssid) || memcmp(Network->dot11Ssid.ucSSID, Ssid, strlen(Ssid)))
            continue;
        Found = TRUE;
        *Connectable = Network->bNetworkConnectable;
        *Reason = Network->wlanNotConnectableReason;
    }
    WlanFreeMemory(List);
    return Found;
}

static VOID
TestFilterLists(HANDLE Client, const GUID *Interface)
{
    BYTE Buffer[FIELD_OFFSET(DOT11_NETWORK_LIST, Network) + 2 * sizeof(DOT11_NETWORK)] = {0};
    PDOT11_NETWORK_LIST List = (PDOT11_NETWORK_LIST)Buffer, Read = NULL;
    WLAN_REASON_CODE Reason = 0;
    BOOL Connectable = FALSE;
    BOOL Show = TRUE, Hide = FALSE;

    List->dwNumberOfItems = 1;
    List->Network[0].dot11Ssid.uSSIDLength = 12;
    memcpy(List->Network[0].dot11Ssid.ucSSID, "ReactOS-Open", 12);
    List->Network[0].dot11BssType = dot11_BSS_type_infrastructure;

    ok_long(WlanSetFilterList(Client, wlan_filter_list_type_gp_permit, List, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanSetFilterList(Client, wlan_filter_list_type_gp_deny, List, NULL), ERROR_INVALID_PARAMETER);
    ok(NetworkListed(Client, Interface, "ReactOS-Open", &Connectable, &Reason) && Connectable, "the open network is missing\n");

    ok_long(WlanSetFilterList(Client, wlan_filter_list_type_user_deny, List, NULL), ERROR_SUCCESS);
    ok_long(WlanGetFilterList(Client, wlan_filter_list_type_user_deny, NULL, &Read), ERROR_SUCCESS);
    ok(Read != NULL && Read->dwNumberOfItems == 1 &&
       !memcmp(&Read->Network[0], &List->Network[0], sizeof(DOT11_NETWORK)), "the deny list changed\n");
    if (Read)
        WlanFreeMemory(Read);
    ok(!NetworkListed(Client, Interface, "ReactOS-Open", &Connectable, &Reason), "a denied network is still listed\n");
    ok(NetworkListed(Client, Interface, "ReactOS-WPA2", &Connectable, &Reason), "the other network is gone\n");

    ok_long(WlanSetAutoConfigParameter(Client, wlan_autoconf_opcode_show_denied_networks, sizeof(Show), &Show, NULL), ERROR_SUCCESS);
    ok(NetworkListed(Client, Interface, "ReactOS-Open", &Connectable, &Reason), "a denied network is hidden\n");
    ok(!Connectable && Reason == WLAN_REASON_CODE_USER_DENIED, "denied network: connectable %d, reason 0x%lx\n", Connectable, Reason);
    ok_long(WlanSetAutoConfigParameter(Client, wlan_autoconf_opcode_show_denied_networks, sizeof(Hide), &Hide, NULL), ERROR_SUCCESS);

    List->Network[0].dot11Ssid.uSSIDLength = 0;
    List->Network[0].dot11BssType = dot11_BSS_type_any;
    ok_long(WlanSetFilterList(Client, wlan_filter_list_type_user_deny, List, NULL), ERROR_SUCCESS);
    ok(!NetworkListed(Client, Interface, "ReactOS-WPA2", &Connectable, &Reason), "an empty name does not deny every network\n");

    ok_long(WlanSetFilterList(Client, wlan_filter_list_type_user_deny, NULL, NULL), ERROR_SUCCESS);
    Read = NULL;
    WlanGetFilterList(Client, wlan_filter_list_type_user_deny, NULL, &Read);
    ok(Read == NULL || Read->dwNumberOfItems == 0, "the deny list was not cleared\n");
    if (Read)
        WlanFreeMemory(Read);
    ok(NetworkListed(Client, Interface, "ReactOS-Open", &Connectable, &Reason) && Connectable, "the open network did not come back\n");
}

static VOID WINAPI
StoreNotification(PWLAN_NOTIFICATION_DATA Data, PVOID Context)
{
    UNREFERENCED_PARAMETER(Context);
    if (Data->NotificationSource != WLAN_NOTIFICATION_SOURCE_ACM)
        return;
    if (Data->NotificationCode == wlan_notification_acm_connection_complete)
        SetEvent(Connected);
    else if (Data->NotificationCode == wlan_notification_acm_disconnected)
        SetEvent(Disconnected);
}

static VOID
TestTemporaryProfile(HANDLE Client, const GUID *Interface)
{
    static const WCHAR Xml[] =
        L"<?xml version=\"1.0\"?>"
        L"<WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
        L"<name>St-Temp</name>"
        L"<SSIDConfig><SSID><name>ReactOS-Open</name></SSID></SSIDConfig>"
        L"<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
        L"<MSM><security><authEncryption><authentication>open</authentication>"
        L"<encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM>"
        L"</WLANProfile>";
    WLAN_CONNECTION_PARAMETERS Parameters = {0};
    LPWSTR Read = NULL;
    DWORD Error;

    ok_long(WlanSaveTemporaryProfile(Client, Interface, L"St-Temp", NULL, 0, FALSE, NULL), ERROR_INVALID_STATE);

    Connected = CreateEventW(NULL, FALSE, FALSE, NULL);
    Disconnected = CreateEventW(NULL, FALSE, FALSE, NULL);
    ok_long(WlanRegisterNotification(Client, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, StoreNotification, NULL, NULL, NULL), ERROR_SUCCESS);

    Parameters.wlanConnectionMode = wlan_connection_mode_temporary_profile;
    Parameters.strProfile = Xml;
    Parameters.dot11BssType = dot11_BSS_type_infrastructure;
    Error = WlanConnect(Client, Interface, &Parameters, NULL);
    ok(Error == ERROR_SUCCESS, "connecting with a temporary profile failed: %lu\n", Error);
    if (Error == ERROR_SUCCESS)
    {
        ok_long(WaitForSingleObject(Connected, 30000), WAIT_OBJECT_0);
        ok_long(WlanGetProfile(Client, Interface, L"St-Temp", NULL, &Read, NULL, NULL), ERROR_NOT_FOUND);
        ok_long(WlanSaveTemporaryProfile(Client, Interface, L"St-Temp", NULL, 0, FALSE, NULL), ERROR_SUCCESS);
        ok_long(WlanGetProfile(Client, Interface, L"St-Temp", NULL, &Read, NULL, NULL), ERROR_SUCCESS);
        if (Read)
        {
            ok(wcsstr(Read, L"<hex>52656163744F532D4F70656E</hex>") != NULL, "the saved profile differs\n");
            WlanFreeMemory(Read);
        }
        ok_long(WlanDisconnect(Client, Interface, NULL), ERROR_SUCCESS);
        ok_long(WaitForSingleObject(Disconnected, 30000), WAIT_OBJECT_0);
    }
    WlanRegisterNotification(Client, WLAN_NOTIFICATION_SOURCE_NONE, FALSE, NULL, NULL, NULL, NULL);
    CloseHandle(Connected);
    CloseHandle(Disconnected);
}

START_TEST(WlanProfileStore)
{
    SP_DEVINFO_DATA Device;
    HDEVINFO Devices = INVALID_HANDLE_VALUE;
    DWORD NegotiatedVersion;
    HANDLE Client;
    GUID Interface;
    DWORD Error;

    Error = WlanOpenHandle(WLAN_API_VERSION_2_0, NULL, &NegotiatedVersion, &Client);
    if (Error == ERROR_SERVICE_NOT_ACTIVE)
    {
        skip("WlanSvc is not running\n");
        return;
    }
    ok_long(Error, ERROR_SUCCESS);
    if (Error != ERROR_SUCCESS)
        return;

    TestAutoConfigParameters(Client);
    if (InstallVwifi(&Devices, &Device))
    {
        if (WaitInterface(Client, Devices, &Device, &Interface))
        {
            TestProfileList(Client, &Interface);
            TestRename(Client, &Interface);
            TestCustomData(Client, &Interface);
            RemoveStoreProfiles(Client, &Interface);
            TestTemporaryProfile(Client, &Interface);
            TestFilterLists(Client, &Interface);
            TestHexName(Client, &Interface);
            RemoveStoreProfiles(Client, &Interface);
        }
        else
        {
            ok(FALSE, "No wireless interface appeared for the vwifi adapter\n");
        }
        RemoveVwifi(Devices, &Device);
    }
    WlanCloseHandle(Client, NULL);
}

START_TEST(WlanReasonStrings)
{
    static const struct { DWORD First, Last; BOOL HasText; } Known[] =
    {
        { 0x0, 0x0, TRUE }, { 0x10001, 0x10001, TRUE }, { 0x20001, 0x20002, TRUE }, { 0x28001, 0x28010, TRUE },
        { 0x30001, 0x30005, TRUE }, { 0x38001, 0x38014, TRUE }, { 0x40001, 0x40024, TRUE }, { 0x48001, 0x48019, TRUE },
        { 0x4FFFF, 0x4FFFF, TRUE }, { 0x50000, 0x50000, FALSE }, { 0x50001, 0x50014, TRUE }, { 0x50015, 0x5FFFF, FALSE },
        { 0x80001, 0x8001A, TRUE }
    };
    WCHAR Text[1024], Short[5];
    DWORD Code, Range = 0, Wrong = 0, Error;

    for (Code = 0; Code < 0x100000; Code++)
    {
        BOOL Expected;

        while (Range < ARRAYSIZE(Known) && Code > Known[Range].Last)
            Range++;
        Expected = Range < ARRAYSIZE(Known) && Code >= Known[Range].First;
        Text[0] = 0x2603;
        Text[1] = 0;
        Error = WlanReasonCodeToString(Code, ARRAYSIZE(Text), Text, NULL);
        if (Error == (Expected ? ERROR_SUCCESS : ERROR_INVALID_PARAMETER) &&
            (Expected && Known[Range].HasText) == (Text[0] != 0x2603))
            continue;
        if (Wrong++ < 5)
            trace("reason 0x%lx: error %lu, text '%ls'\n", Code, Error, Text);
    }
    ok(Wrong == 0, "%lu reason codes answer differently\n", Wrong);

    memset(Short, 0xCC, sizeof(Short));
    ok_long(WlanReasonCodeToString(0x38002, ARRAYSIZE(Short), Short, NULL), ERROR_SUCCESS);
    ok(Short[4] == 0 && wcslen(Short) == 4, "a short buffer is not cut and terminated\n");
    ok_long(WlanReasonCodeToString(0, 0, Text, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanReasonCodeToString(0, 5, NULL, NULL), ERROR_INVALID_PARAMETER);
    ok_long(WlanReasonCodeToString(0, 5, Text, (PVOID)1), ERROR_INVALID_PARAMETER);
}
