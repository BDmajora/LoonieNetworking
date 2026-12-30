/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Notifications and lists around a wireless connection
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#include <winreg.h>
#include <winuser.h>
#include <wlanapi.h>
#include <setupapi.h>

#include "vwifi.h"

#define ACM(Code) { WLAN_NOTIFICATION_SOURCE_ACM, wlan_notification_acm_##Code }
#define MSM(Code) { WLAN_NOTIFICATION_SOURCE_MSM, wlan_notification_msm_##Code }

typedef struct _EVENT
{
    DWORD Source;
    DWORD Code;
    WLAN_REASON_CODE Reason;
    BOOL HasBssid;
} EVENT;

static EVENT Events[64];
static volatile LONG Count;
static HANDLE Finished;
static DWORD LastCode;

static VOID WINAPI
Record(PWLAN_NOTIFICATION_DATA Data, PVOID Context)
{
    static const DWORD Acm[] = { wlan_notification_acm_connection_start, wlan_notification_acm_connection_complete,
                                 wlan_notification_acm_connection_attempt_fail, wlan_notification_acm_disconnecting,
                                 wlan_notification_acm_disconnected };
    static const UCHAR Zero[6];
    BOOL Msm = Data->NotificationSource == WLAN_NOTIFICATION_SOURCE_MSM;
    BOOL Known = Msm && Data->NotificationCode >= wlan_notification_msm_associating &&
                 Data->NotificationCode <= wlan_notification_msm_connected;
    LONG Index;

    UNREFERENCED_PARAMETER(Context);
    Known = Known || (Msm && Data->NotificationCode == wlan_notification_msm_disconnected);
    for (Index = 0; Index < ARRAYSIZE(Acm); Index++)
        Known |= Data->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM && Data->NotificationCode == Acm[Index];
    if (!Known || Count >= ARRAYSIZE(Events))
        return;
    Events[Count].Source = Data->NotificationSource;
    Events[Count].Code = Data->NotificationCode;
    Events[Count].Reason = 0xDEAD;
    if (Msm && Data->dwDataSize >= sizeof(WLAN_MSM_NOTIFICATION_DATA))
    {
        Events[Count].Reason = ((PWLAN_MSM_NOTIFICATION_DATA)Data->pData)->wlanReasonCode;
        Events[Count].HasBssid = memcmp(&((PWLAN_MSM_NOTIFICATION_DATA)Data->pData)->dot11MacAddr, Zero, 6) != 0;
    }
    else if (!Msm && Data->dwDataSize >= sizeof(WLAN_CONNECTION_NOTIFICATION_DATA))
    {
        Events[Count].Reason = ((PWLAN_CONNECTION_NOTIFICATION_DATA)Data->pData)->wlanReasonCode;
    }
    InterlockedIncrement(&Count);
    if (!Msm && Data->NotificationCode == LastCode)
        SetEvent(Finished);
}

static DWORD
AddProfile(HANDLE Client, const GUID *Interface, LPCWSTR Name, LPCWSTR Ssid, LPCWSTR Key)
{
    WLAN_REASON_CODE Reason = 0;
    WCHAR Shared[256] = L"", Xml[1024];

    if (Key)
        _snwprintf(Shared, ARRAYSIZE(Shared), L"<sharedKey><keyType>passPhrase</keyType><protected>false</protected>"
                   L"<keyMaterial>%ls</keyMaterial></sharedKey>", Key);
    _snwprintf(Xml, ARRAYSIZE(Xml),
               L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">"
               L"<name>%ls</name><SSIDConfig><SSID><name>%ls</name></SSID></SSIDConfig>"
               L"<connectionType>ESS</connectionType><connectionMode>manual</connectionMode><MSM><security><authEncryption>"
               L"<authentication>%ls</authentication><encryption>%ls</encryption><useOneX>false</useOneX></authEncryption>"
               L"%ls</security></MSM></WLANProfile>", Name, Ssid, Key ? L"WPA2PSK" : L"open", Key ? L"AES" : L"none", Shared);
    return WlanSetProfile(Client, Interface, 0, Xml, NULL, TRUE, NULL, &Reason);
}

static VOID
Begin(DWORD Code)
{
    LastCode = Code;
    ResetEvent(Finished);
    Count = 0;
}

static VOID
Check(LPCSTR Case, const EVENT *Expected, LONG Length)
{
    LONG Index;

    ok_long(WaitForSingleObject(Finished, 30000), WAIT_OBJECT_0);
    ok(Count == Length, "%s: %ld events, expected %ld\n", Case, Count, Length);
    for (Index = 0; Index < min(Count, Length); Index++)
    {
        ok(Events[Index].Source == Expected[Index].Source && Events[Index].Code == Expected[Index].Code,
           "%s, event %ld: %lu/%lu, expected %lu/%lu\n", Case, Index, Events[Index].Source, Events[Index].Code,
           Expected[Index].Source, Expected[Index].Code);
        ok(Events[Index].Reason == Expected[Index].Reason, "%s, event %ld: reason 0x%lx, expected 0x%lx\n", Case, Index,
           Events[Index].Reason, Expected[Index].Reason);
        if (Expected[Index].Source == WLAN_NOTIFICATION_SOURCE_MSM &&
            Expected[Index].Code <= wlan_notification_msm_connected)
            ok(Events[Index].HasBssid == (Expected[Index].Code != wlan_notification_msm_associating),
               "%s, event %ld: address %d\n", Case, Index, Events[Index].HasBssid);
    }
}

static DWORD
Join(HANDLE Client, const GUID *Interface, WLAN_CONNECTION_MODE Mode, LPCWSTR Profile, LPCSTR Name)
{
    WLAN_CONNECTION_PARAMETERS Parameters = {0};
    DOT11_SSID Ssid;

    Parameters.wlanConnectionMode = Mode;
    Parameters.strProfile = Profile;
    Parameters.dot11BssType = dot11_BSS_type_infrastructure;
    if (Name)
    {
        Ssid.uSSIDLength = (ULONG)strlen(Name);
        memcpy(Ssid.ucSSID, Name, Ssid.uSSIDLength);
        Parameters.pDot11Ssid = &Ssid;
    }
    return WlanConnect(Client, Interface, &Parameters, NULL);
}

static VOID
TestEvents(HANDLE Client, const GUID *Interface)
{
    static const EVENT Good[] =
    {
        ACM(connection_start), MSM(associating), MSM(associated),
        MSM(authenticating), MSM(connected), ACM(connection_complete)
    };
    static const EVENT Leave[] =
    {
        ACM(disconnecting), { WLAN_NOTIFICATION_SOURCE_MSM, wlan_notification_msm_disconnected, 0x38001 }, ACM(disconnected)
    };
    static const EVENT Mismatch[] =
    {
        ACM(connection_start), { WLAN_NOTIFICATION_SOURCE_ACM, wlan_notification_acm_connection_complete, 0x2800B }
    };
    static const EVENT Discovery[] =
    {
        ACM(connection_start), { WLAN_NOTIFICATION_SOURCE_ACM, wlan_notification_acm_connection_attempt_fail, 0x2800B },
        { WLAN_NOTIFICATION_SOURCE_ACM, wlan_notification_acm_connection_complete, 0x2800B }
    };
    WLAN_CONNECTION_ATTRIBUTES *Attributes = NULL;
    DWORD Size;

    ok_long(AddProfile(Client, Interface, L"Ev", L"ReactOS-Open", NULL), ERROR_SUCCESS);
    ok_long(AddProfile(Client, Interface, L"Ev-Key", L"ReactOS-Open", L"12345678"), ERROR_SUCCESS);

    Begin(wlan_notification_acm_connection_complete);
    ok_long(Join(Client, Interface, wlan_connection_mode_profile, L"Ev", NULL), ERROR_SUCCESS);
    Check("connecting", Good, ARRAYSIZE(Good));
    Size = 0;
    ok_long(WlanQueryInterface(Client, Interface, wlan_intf_opcode_current_connection, NULL, &Size, (PVOID *)&Attributes, NULL),
            ERROR_SUCCESS);
    ok_long(Size, sizeof(*Attributes));
    if (Attributes)
    {
        ok_int(Attributes->wlanConnectionMode, wlan_connection_mode_profile);
        WlanFreeMemory(Attributes);
    }

    Begin(wlan_notification_acm_disconnected);
    ok_long(WlanDisconnect(Client, Interface, NULL), ERROR_SUCCESS);
    ok_long(WaitForSingleObject(Finished, 30000), WAIT_OBJECT_0);
    SetEvent(Finished);
    if (Count > ARRAYSIZE(Leave))
    {
        /* Windows 11 first repeats the state it is about to leave */
        LONG Index, Kept = 0;

        for (Index = 0; Index < Count; Index++)
        {
            if (Events[Index].Source != WLAN_NOTIFICATION_SOURCE_MSM || Events[Index].Code != wlan_notification_msm_connected)
                Events[Kept++] = Events[Index];
        }
        Count = Kept;
    }
    Check("disconnecting", Leave, ARRAYSIZE(Leave));

    Begin(wlan_notification_acm_disconnected);
    ok_long(WlanDisconnect(Client, Interface, NULL), ERROR_SUCCESS);
    ok_long(Join(Client, Interface, wlan_connection_mode_profile, L"Ev-None", NULL), ERROR_INVALID_PARAMETER);
    ok_long(Join(Client, Interface, wlan_connection_mode_profile, L"ev", NULL), ERROR_INVALID_PARAMETER);
    ok_long(Join(Client, Interface, wlan_connection_mode_auto, L"Ev", NULL), ERROR_INVALID_PARAMETER);
    ok_long(Join(Client, Interface, wlan_connection_mode_temporary_profile, L"junk", NULL), ERROR_BAD_PROFILE);

    /* The first event has to belong to this attempt, so the refused calls above reported nothing */
    LastCode = wlan_notification_acm_connection_complete;
    ok_long(Join(Client, Interface, wlan_connection_mode_profile, L"Ev-Key", NULL), ERROR_SUCCESS);
    Check("a key for an open network", Mismatch, ARRAYSIZE(Mismatch));

    Begin(wlan_notification_acm_connection_complete);
    ok_long(Join(Client, Interface, wlan_connection_mode_discovery_secure, NULL, "ReactOS-Open"), ERROR_SUCCESS);
    Check("secure discovery of an open network", Discovery, ARRAYSIZE(Discovery));
}

static VOID
TestLists(HANDLE Client, const GUID *Interface)
{
    PWLAN_AVAILABLE_NETWORK_LIST List = NULL;
    PWLAN_BSS_LIST Bss = NULL;
    DWORD Index, Plain = 0;
    BOOL Mixed = FALSE;

    ok_long(AddProfile(Client, Interface, L"Ev-Two", L"ReactOS-Open", NULL), ERROR_SUCCESS);
    Begin(wlan_notification_acm_connection_complete);
    ok_long(Join(Client, Interface, wlan_connection_mode_profile, L"Ev", NULL), ERROR_SUCCESS);
    ok_long(WaitForSingleObject(Finished, 30000), WAIT_OBJECT_0);
    ok_long(WlanGetAvailableNetworkList(Client, Interface, 0, NULL, &List), ERROR_SUCCESS);
    if (List)
    {
        ok(List->dwNumberOfItems >= 3, "%lu networks\n", List->dwNumberOfItems);
        if (List->dwNumberOfItems >= 3)
        {
            /* Ev-Key is missing: it does not fit the network of its name */
            ok_wstr(List->Network[0].strProfileName, L"Ev-Two");
            ok_wstr(List->Network[1].strProfileName, L"Ev");
            ok_long(List->Network[0].dwFlags, WLAN_AVAILABLE_NETWORK_HAS_PROFILE);
            ok_long(List->Network[1].dwFlags, WLAN_AVAILABLE_NETWORK_HAS_PROFILE | WLAN_AVAILABLE_NETWORK_CONNECTED);
        }
        for (Index = 2; Index < List->dwNumberOfItems; Index++)
        {
            Mixed |= List->Network[Index].strProfileName[0] != 0 || List->Network[Index].dwFlags != 0;
            Plain += List->Network[Index].dot11Ssid.uSSIDLength == 12 &&
                     !memcmp(List->Network[Index].dot11Ssid.ucSSID, "ReactOS-Open", 12);
        }
        ok(!Mixed, "a network after the profiles has one too\n");
        ok(Plain == 1, "the network is listed %lu times without its profile\n", Plain);
        WlanFreeMemory(List);
    }

    ok_long(WlanGetNetworkBssList(Client, Interface, NULL, dot11_BSS_type_any, FALSE, NULL, &Bss), ERROR_SUCCESS);
    if (!Bss)
        return;
    ok(Bss->dwNumberOfItems > 0, "no access point\n");
    for (Index = 0; Index < Bss->dwNumberOfItems; Index++)
    {
        PWLAN_BSS_ENTRY Entry = &Bss->wlanBssEntries[Index];
        PUCHAR Element = (PUCHAR)Entry + Entry->ulIeOffset;

        ok((PUCHAR)Element >= (PUCHAR)&Bss->wlanBssEntries[Bss->dwNumberOfItems] &&
           Element + Entry->ulIeSize <= (PUCHAR)Bss + Bss->dwTotalSize, "access point %lu: elements at %lu, %lu bytes\n",
           Index, Entry->ulIeOffset, Entry->ulIeSize);
        ok(Entry->ulIeSize > 2 && Element[0] == 0 && Element[1] == Entry->dot11Ssid.uSSIDLength &&
           !memcmp(&Element[2], Entry->dot11Ssid.ucSSID, Element[1]), "access point %lu: the first element is not its name\n", Index);
    }
    WlanFreeMemory(Bss);
}

START_TEST(WlanConnectionEvents)
{
    SP_DEVINFO_DATA Device;
    HDEVINFO Devices = INVALID_HANDLE_VALUE;
    DWORD Version;
    HANDLE Client;
    GUID Interface;

    if (WlanOpenHandle(WLAN_API_VERSION_2_0, NULL, &Version, &Client) != ERROR_SUCCESS)
    {
        skip("WlanSvc is not running\n");
        return;
    }
    Finished = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (InstallVwifi(&Devices, &Device))
    {
        if (WaitInterface(Client, Devices, &Device, &Interface))
        {
            ok_long(WlanRegisterNotification(Client, WLAN_NOTIFICATION_SOURCE_ACM | WLAN_NOTIFICATION_SOURCE_MSM, FALSE,
                                             Record, NULL, NULL, NULL), ERROR_SUCCESS);
            TestEvents(Client, &Interface);
            TestLists(Client, &Interface);
            WlanRegisterNotification(Client, WLAN_NOTIFICATION_SOURCE_NONE, FALSE, NULL, NULL, NULL, NULL);
            WlanDeleteProfile(Client, &Interface, L"Ev", NULL);
            WlanDeleteProfile(Client, &Interface, L"Ev-Key", NULL);
            WlanDeleteProfile(Client, &Interface, L"Ev-Two", NULL);
        }
        else
        {
            ok(FALSE, "No wireless interface appeared for the vwifi adapter\n");
        }
        RemoveVwifi(Devices, &Device);
    }
    WlanCloseHandle(Client, NULL);
    CloseHandle(Finished);
}
