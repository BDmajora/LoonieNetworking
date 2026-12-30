/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The WLAN service leaves every network before a sleep and looks for one after it
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdio.h>
#include <string.h>

#include "base/services/wlansvc/connect.c"

#define CHECK(e) do { Checks++; if (!(e)) { Failures++; printf("line %d: check failed: %s\n", __LINE__, #e); } } while (0)

static unsigned Checks, Failures, Left[3], Told[3], Scans;
static LONG Locked;
static WLANSVC_INTERFACE Interfaces[3];

CRITICAL_SECTION WlanSvcLock;
LIST_ENTRY WlanSvcInterfaceListHead;

VOID WINAPI EnterCriticalSection(LPCRITICAL_SECTION Section) { CHECK(Section == &WlanSvcLock && !Locked); Locked++; }
VOID WINAPI LeaveCriticalSection(LPCRITICAL_SECTION Section) { CHECK(Section == &WlanSvcLock && Locked == 1); Locked--; }

DWORD NwifiDisconnect(ULONG Index, ULONG64 UpperLuid, const DOT11_MAC_ADDRESS *Address)
{
    CHECK(Locked == 1 && Index < 3);
    Left[Index]++;
    return ERROR_SUCCESS;
}

VOID WlanSvcIndicateMsm(PWLANSVC_INTERFACE Interface, DWORD Code, WLAN_REASON_CODE Reason)
{
    CHECK(Locked == 1 && Code == WLANSVC_NOTIFICATION_MSM_DISCONNECTED && Left[Interface->NwifiIndex]);
}

VOID WlanSvcIndicateConnection(PWLANSVC_INTERFACE Interface, DWORD Code, WLAN_REASON_CODE Reason)
{
    CHECK(Locked == 1 && (Code == wlan_notification_acm_disconnecting) == !Left[Interface->NwifiIndex]);
    Told[Interface->NwifiIndex]++;
}

VOID WlanSvcRequestScan(VOID)
{
    CHECK(!Locked && !WlanSvcAsleep);
    Scans++;
}

int main(void)
{
    ULONG i;

    InitializeListHead(&WlanSvcInterfaceListHead);
    for (i = 0; i < 3; i++)
    {
        Interfaces[i].NwifiIndex = i;
        Interfaces[i].State = wlan_interface_state_disconnected;
        InsertTailList(&WlanSvcInterfaceListHead, &Interfaces[i].ListEntry);
    }
    Interfaces[0].Connected = TRUE;
    Interfaces[0].State = wlan_interface_state_connected;
    Interfaces[1].ConnectPending = TRUE;
    Interfaces[1].State = wlan_interface_state_associating;

    WlanSvcSuspend();
    CHECK(WlanSvcAsleep && !Scans && !Locked);
    CHECK(Left[0] == 1 && Left[1] == 1 && Left[2] == 0);
    for (i = 0; i < 3; i++)
    {
        CHECK(!Interfaces[i].Connected && !Interfaces[i].ConnectPending);
        CHECK(Interfaces[i].State == wlan_interface_state_disconnected);
    }

    Interfaces[2].Connected = TRUE;
    WlanSvcResume();
    CHECK(!WlanSvcAsleep && Scans == 1 && !Locked);
    CHECK(Left[0] == 1 && Left[1] == 1 && Left[2] == 1 && !Interfaces[2].Connected);
    CHECK(Told[0] == 2 && Told[1] == 2 && Told[2] == 2);

    printf("%u checks, %u failures\n", Checks, Failures);
    return Failures != 0;
}
