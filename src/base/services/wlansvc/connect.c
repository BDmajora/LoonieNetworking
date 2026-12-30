/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * FILE:        base/services/wlansvc/connect.c
 * PURPOSE:     Connect / disconnect / interface state query
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 *
 * All routines run with WlanSvcLock held by the caller.
 */

#include "precomp.h"
#include <winnls.h>

#define NDEBUG
#include <debug.h>

/* No network is joined between the notice of a sleep and the end of it */
BOOL WlanSvcAsleep;

static const DOT11_BSSID_LIST *
WlanSvcRestrictingBssids(const DOT11_BSSID_LIST *List)
{
    static const UCHAR Wildcard[6] = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };
    ULONG i;

    if (List == NULL || List->uNumOfEntries == 0)
        return NULL;
    for (i = 0; i < List->uNumOfEntries && i < List->uTotalNumOfEntries; i++)
    {
        if (memcmp(&List->BSSIDs[i], Wildcard, sizeof(Wildcard)) == 0)
            return NULL;
    }
    return List;
}

static BOOL
WlanSvcBssDesired(const DOT11_BSSID_LIST *Desired, const DOT11_MAC_ADDRESS *Bssid)
{
    ULONG i;

    if (Desired == NULL)
        return TRUE;
    for (i = 0; i < Desired->uNumOfEntries && i < Desired->uTotalNumOfEntries; i++)
    {
        if (memcmp(&Desired->BSSIDs[i], Bssid, sizeof(DOT11_MAC_ADDRESS)) == 0)
            return TRUE;
    }
    return FALSE;
}

/* Find the strongest cached BSS matching an SSID (+ optional BSS type). */
static PWLANSVC_BSS_ENTRY
WlanSvcPickBss(PWLANSVC_INTERFACE Iface, PDOT11_SSID pSsid, DOT11_BSS_TYPE BssType, const DOT11_BSSID_LIST *Desired)
{
    PLIST_ENTRY entry;
    PWLANSVC_BSS_ENTRY best = NULL;

    for (entry = Iface->BssListHead.Flink;
         entry != &Iface->BssListHead;
         entry = entry->Flink)
    {
        PWLANSVC_BSS_ENTRY bss =
            CONTAINING_RECORD(entry, WLANSVC_BSS_ENTRY, ListEntry);

        if (pSsid->uSSIDLength != bss->Ssid.uSSIDLength ||
            memcmp(pSsid->ucSSID, bss->Ssid.ucSSID, pSsid->uSSIDLength) != 0)
            continue;
        if (BssType != dot11_BSS_type_any && bss->BssType != BssType)
            continue;
        if (!WlanSvcBssDesired(Desired, &bss->Bssid))
            continue;

        if (best == NULL || bss->Rssi > best->Rssi)
            best = bss;
    }
    return best;
}

/*
 * Push the profile's PSK down to nwifi as a default key for the supplicant.
 * The key travels separately from the connect request.  No-op for open nets.
 */
static DWORD
WlanSvcInstallProfileKey(PWLANSVC_INTERFACE Iface,
                         PWLANSVC_PROFILE prof)
{
    NWIFI_SET_KEY key;
    DWORD result;

    if (prof == NULL || prof->KeyLength == 0)
        return ERROR_SUCCESS;       /* open network: nothing to install */

    ZeroMemory(&key, sizeof(key));
    key.Size = sizeof(key);
    key.InterfaceIndex = Iface->NwifiIndex;
    key.Algorithm = DOT11_CIPHER_ALGO_NONE;
    key.IsPairwise = FALSE;         /* PSK/group default key */
    key.KeyId = 0;
    key.KeyLength = (prof->KeyLength <= sizeof(key.KeyData))
                        ? prof->KeyLength : sizeof(key.KeyData);
    memcpy(key.KeyData, prof->Key, key.KeyLength);

    result = NwifiSetKey(&key);
    SecureZeroMemory(&key, sizeof(key));
    return result;
}

/*
 * Connect using a stored/temporary profile or a discovery SSID.  Completion
 * is asynchronous: nwifi reports the association result on the notify
 * channel, which raises the connection-complete ACM notification.
 */
DWORD
WlanSvcConnect(PWLANSVC_INTERFACE Iface, const PWLAN_CONNECTION_PARAMETERS pParams)
{
    NWIFI_CONNECT_REQUEST req;
    PWLANSVC_PROFILE prof = NULL;
    PWLANSVC_PROFILE temporary = NULL;
    PWLANSVC_BSS_ENTRY bss;
    const DOT11_BSSID_LIST *desired;
    DOT11_SSID ssid;
    DOT11_BSS_TYPE bssType;
    DOT11_AUTH_ALGORITHM auth = DOT11_AUTH_ALGO_80211_OPEN;
    DOT11_CIPHER_ALGORITHM cipher = DOT11_CIPHER_ALGO_NONE;
    DOT11_CIPHER_ALGORITHM groupCipher = DOT11_CIPHER_ALGO_NONE;
    WCHAR profileName[WLAN_MAX_NAME_LENGTH] = L"";
    BOOL mismatch;
    DWORD dwResult;

    ZeroMemory(&ssid, sizeof(ssid));
    bssType = pParams->dot11BssType;
    if (bssType == 0)
        bssType = dot11_BSS_type_infrastructure;

    /* Resolve the target network from the connection parameters. */
    switch (pParams->wlanConnectionMode)
    {
        case wlan_connection_mode_auto:
        case wlan_connection_mode_profile:
        case wlan_connection_mode_temporary_profile:
            if (pParams->strProfile == NULL)
                return ERROR_INVALID_PARAMETER;
            if (pParams->wlanConnectionMode == wlan_connection_mode_temporary_profile)
            {
                dwResult = WlanSvcParseProfileXml(pParams->strProfile, &temporary, NULL);
                if (dwResult != ERROR_SUCCESS)
                    return dwResult;
                prof = temporary;
            }
            else
            {
                prof = WlanSvcFindProfile(Iface, pParams->strProfile);
                if (prof == NULL)
                    return ERROR_INVALID_PARAMETER;
            }
            ssid = prof->Ssid;
            bssType = prof->BssType;
            auth = prof->Auth;
            cipher = prof->Cipher;
            groupCipher = prof->Cipher;
            wcsncpy(profileName, prof->Name, WLAN_MAX_NAME_LENGTH - 1);
            break;

        case wlan_connection_mode_discovery_secure:
        case wlan_connection_mode_discovery_unsecure:
            if (pParams->pDot11Ssid == NULL)
                return ERROR_INVALID_PARAMETER;
            ssid = *pParams->pDot11Ssid;
            /* The network goes by its own name */
            if (ssid.uSSIDLength <= DOT11_SSID_MAX_LENGTH)
                MultiByteToWideChar(CP_ACP, 0, (LPCSTR)ssid.ucSSID, ssid.uSSIDLength, profileName,
                                    ARRAYSIZE(profileName) - 1);
            break;

        default:
            return ERROR_INVALID_PARAMETER;
    }

    if (ssid.uSSIDLength == 0 || ssid.uSSIDLength > DOT11_SSID_MAX_LENGTH)
    {
        WlanSvcFreeProfile(temporary);
        return ERROR_INVALID_PARAMETER;
    }
    if (prof != NULL)
        prof->HeldBack = FALSE;

    if ((Iface->State == wlan_interface_state_associating ||
         Iface->State == wlan_interface_state_authenticating) &&
        Iface->ConnectedSsid.uSSIDLength == ssid.uSSIDLength &&
        memcmp(Iface->ConnectedSsid.ucSSID, ssid.ucSSID, ssid.uSSIDLength) == 0)
    {
        WlanSvcFreeProfile(temporary);
        return ERROR_SUCCESS;
    }

    /* Choose a BSS from the cache. Scanning is asynchronous and must not be
     * overlapped with the firmware join; profile connects can still let the
     * lower miniport select a BSSID when the cache is empty. */
    desired = WlanSvcRestrictingBssids(pParams->pDesiredBssidList);
    bss = WlanSvcPickBss(Iface, &ssid, bssType, desired);
    if (bss == NULL && (prof == NULL || desired != NULL))
    {
        WlanSvcFreeProfile(temporary);
        return ERROR_NOT_FOUND;
    }
    if (prof != NULL)
        mismatch = bss != NULL && prof->SecurityEnabled != bss->SecurityEnabled;
    else
        mismatch = bss->SecurityEnabled != (pParams->wlanConnectionMode == wlan_connection_mode_discovery_secure);

    /* Without a profile the network says how it is secured */
    if (prof == NULL && bss->SecurityEnabled)
    {
        auth = bss->DefaultAuth;
        cipher = bss->DefaultCipher;
        groupCipher = bss->DefaultMulticastCipher;
    }
    else if (bss != NULL && bss->SecurityEnabled &&
             bss->DefaultMulticastCipher != DOT11_CIPHER_ALGO_NONE)
    {
        groupCipher = bss->DefaultMulticastCipher;
    }

    /* A connection to another network ends before the new one starts */
    if (Iface->Connected || Iface->LossUnreported)
        WlanSvcDisconnect(Iface);

    WlanSvcFreeProfile(Iface->TemporaryProfile);
    Iface->TemporaryProfile = temporary;

    /* Remember the intended connection so the async complete can finalise it. */
    Iface->ConnectedMode = pParams->wlanConnectionMode;
    Iface->ConnectedSsid = ssid;
    Iface->ConnectedBssType = bssType;
    Iface->ConnectedAuth = auth;
    Iface->ConnectedCipher = cipher;
    wcscpy(Iface->ConnectedProfile, profileName);
    if (bss != NULL)
        Iface->ConnectedBssid = bss->Bssid;
    else
        ZeroMemory(&Iface->ConnectedBssid, sizeof(DOT11_MAC_ADDRESS));

    WlanSvcIndicateConnection(Iface, wlan_notification_acm_connection_start, WLAN_REASON_CODE_SUCCESS);
    if (mismatch)
    {
        if (prof == NULL)
            WlanSvcIndicateConnection(Iface, wlan_notification_acm_connection_attempt_fail,
                                      WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE);
        WlanSvcIndicateConnection(Iface, wlan_notification_acm_connection_complete, WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE);
        Iface->ConnectedProfile[0] = L'\0';
        return ERROR_SUCCESS;
    }

    ZeroMemory(&req, sizeof(req));
    req.Size = sizeof(req);
    req.InterfaceIndex = Iface->NwifiIndex;
    req.Ssid = ssid;
    req.BssType = bssType;
    req.AuthAlgorithm = auth;
    req.UnicastCipher = cipher;
    req.MulticastCipher = groupCipher;
    if (bss != NULL && desired != NULL)
        req.DesiredBssid = bss->Bssid;  /* all-zero => any BSSID for the SSID */

    /* Install the PSK first so it is in place before association starts. */
    dwResult = WlanSvcInstallProfileKey(Iface, prof);
    if (dwResult == ERROR_SUCCESS)
    {
        Iface->State = wlan_interface_state_associating;
        Iface->ConnectPending = TRUE;
        dwResult = NwifiConnect(&req);
    }
    if (dwResult != ERROR_SUCCESS)
    {
        Iface->ConnectPending = FALSE;
        Iface->State = wlan_interface_state_disconnected;
        WlanSvcIndicateConnectionFailure(Iface,
                                         (dwResult == ERROR_NOT_SUPPORTED)
                                             ? WLAN_REASON_CODE_NETWORK_NOT_AVAILABLE
                                             : WLAN_REASON_CODE_CONNECT_CALL_FAIL);
        Iface->ConnectedProfile[0] = L'\0';
    }
    return ERROR_SUCCESS;
}

DWORD
WlanSvcDisconnect(PWLANSVC_INTERFACE Iface)
{
    BOOL WasConnected = Iface->Connected || Iface->LossUnreported, WasPending = Iface->ConnectPending;
    DWORD dwResult;

    ASSERT(!WasConnected || !WasPending);
    if (WasConnected || WasPending)
    {
        WlanSvcIndicateConnection(Iface, wlan_notification_acm_disconnecting, WLAN_REASON_CODE_SUCCESS);
        Iface->State = wlan_interface_state_disconnecting;
    }

    dwResult = NwifiDisconnect(Iface->NwifiIndex, Iface->UpperLuid,
                               &Iface->MacAddress);

    Iface->Connected = FALSE;
    Iface->LossUnreported = FALSE;
    Iface->ConnectPending = FALSE;
    Iface->State = wlan_interface_state_disconnected;
    if (WasConnected)
    {
        WlanSvcIndicateMsm(Iface, WLANSVC_NOTIFICATION_MSM_DISCONNECTED, WLAN_REASON_CODE_USER_CANCELLED);
        WlanSvcIndicateConnection(Iface, wlan_notification_acm_disconnected, WLAN_REASON_CODE_SUCCESS);
    }
    else if (WasPending)
    {
        WlanSvcIndicateConnection(Iface, wlan_notification_acm_connection_complete, WLAN_REASON_CODE_USER_CANCELLED);
    }
    ZeroMemory(&Iface->ConnectedSsid, sizeof(DOT11_SSID));
    ZeroMemory(&Iface->ConnectedBssid, sizeof(DOT11_MAC_ADDRESS));
    Iface->ConnectedProfile[0] = L'\0';
    Iface->Rssi = -100;
    Iface->LinkQuality = 0;
    Iface->LinkSpeedKbps = 0;
    return dwResult;
}

/* A card loses its association in its sleep, so every network is left in good order, one joined on the way down too */
static VOID
WlanSvcFollowSleep(BOOL Asleep)
{
    PLIST_ENTRY entry;

    EnterCriticalSection(&WlanSvcLock);
    WlanSvcAsleep = Asleep;
    for (entry = WlanSvcInterfaceListHead.Flink; entry != &WlanSvcInterfaceListHead; entry = entry->Flink)
    {
        PWLANSVC_INTERFACE iface = CONTAINING_RECORD(entry, WLANSVC_INTERFACE, ListEntry);

        if (iface->Connected || iface->LossUnreported || iface->ConnectPending)
            WlanSvcDisconnect(iface);
        ASSERT(!iface->Connected && !iface->ConnectPending);
    }
    LeaveCriticalSection(&WlanSvcLock);
}

VOID
WlanSvcSuspend(VOID)
{
    WlanSvcFollowSleep(TRUE);
}

/* The scan ends in a connection to the first automatic profile in range */
VOID
WlanSvcResume(VOID)
{
    WlanSvcFollowSleep(FALSE);
    WlanSvcRequestScan();
}

/*
 * Refresh the cached connection state from nwifi's live link state.  Called
 * from the notify worker on connect/link-up events.  Lock held by caller.
 */
VOID
WlanSvcUpdateLinkState(PWLANSVC_INTERFACE Iface)
{
    NWIFI_LINK_STATE ls;

    if (NwifiQueryState(Iface->NwifiIndex, Iface->UpperLuid,
                        &Iface->MacAddress, &ls) != ERROR_SUCCESS)
        return;

    Iface->PhyType = (DOT11_PHY_TYPE)ls.PhyType;
    Iface->Rssi = ls.Rssi;
    Iface->LinkSpeedKbps = ls.LinkSpeedKbps;
    Iface->LinkQuality = (ls.Rssi <= -100) ? 0 :
                         (ls.Rssi >= -50)  ? 100 :
                         (ULONG)(2 * (ls.Rssi + 100));

    if (ls.Status == NwifiLinkConnectedOpen ||
        ls.Status == NwifiLinkConnectedSecure)
    {
        Iface->Connected = TRUE;
        Iface->LossUnreported = FALSE;
        Iface->State = wlan_interface_state_connected;
        Iface->ConnectedSsid = ls.Ssid;
        Iface->ConnectedBssid = ls.Bssid;
    }
    else if (ls.Status == NwifiLinkAssociating)
    {
        Iface->ConnectedBssid = ls.Bssid;
    }
    else if (ls.Status == NwifiLinkDisconnected)
    {
        if (Iface->Connected)
            Iface->LossUnreported = TRUE;
        Iface->Connected = FALSE;
        Iface->State = wlan_interface_state_disconnected;
    }
}

/* Helper: allocate an RPC-owned out buffer and copy a value into it. */
static DWORD
WlanSvcReturnBlob(const void *src, DWORD size, LPBYTE *ppData, PDWORD pdwSize)
{
    LPBYTE buf = midl_user_allocate(size);
    if (buf == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(buf, src, size);
    *ppData = buf;
    *pdwSize = size;
    return ERROR_SUCCESS;
}

/* WlanQueryInterface backend; unsupported opcodes fail with ERROR_NOT_SUPPORTED. */
DWORD
WlanSvcQueryInterface(PWLANSVC_INTERFACE Iface,
                      WLAN_INTF_OPCODE OpCode,
                      PDWORD pdwDataSize,
                      LPBYTE *ppData,
                      PDWORD pValueType)
{
    *pValueType = wlan_opcode_value_type_query_only;

    switch (OpCode)
    {
        case wlan_intf_opcode_interface_state:
        {
            WLAN_INTERFACE_STATE st = Iface->State;
            return WlanSvcReturnBlob(&st, sizeof(st), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_autoconf_enabled:
        {
            BOOL b = Iface->AutoConfigEnabled;
            return WlanSvcReturnBlob(&b, sizeof(b), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_bss_type:
        {
            DOT11_BSS_TYPE bt = Iface->Connected ? Iface->ConnectedBssType
                                                 : dot11_BSS_type_infrastructure;
            return WlanSvcReturnBlob(&bt, sizeof(bt), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_radio_state:
        {
            WLAN_RADIO_STATE rs;
            ZeroMemory(&rs, sizeof(rs));
            rs.dwNumberOfPhys = 1;
            rs.PhyRadioState[0].dwPhyIndex = 0;
            rs.PhyRadioState[0].dot11SoftwareRadioState =
                Iface->RadioOn ? dot11_radio_state_on : dot11_radio_state_off;
            rs.PhyRadioState[0].dot11HardwareRadioState =
                Iface->RadioOn ? dot11_radio_state_on : dot11_radio_state_off;
            return WlanSvcReturnBlob(&rs, sizeof(rs), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_rssi:
        {
            LONG rssi;

            if (Iface->Connected)
                WlanSvcUpdateLinkState(Iface);
            rssi = Iface->Rssi;
            return WlanSvcReturnBlob(&rssi, sizeof(rssi), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_current_connection:
        {
            WLAN_CONNECTION_ATTRIBUTES ca;

            if (Iface->Connected)
                WlanSvcUpdateLinkState(Iface);
            if (!Iface->Connected && !Iface->ConnectPending)
                return ERROR_INVALID_STATE;

            ZeroMemory(&ca, sizeof(ca));
            ca.isState = Iface->State;
            ca.wlanConnectionMode = Iface->ConnectedMode;
            wcsncpy(ca.strProfileName, Iface->ConnectedProfile,
                    WLAN_MAX_NAME_LENGTH - 1);

            ca.wlanAssociationAttributes.dot11Ssid = Iface->ConnectedSsid;
            ca.wlanAssociationAttributes.dot11BssType = Iface->ConnectedBssType;
            ca.wlanAssociationAttributes.dot11Bssid = Iface->ConnectedBssid;
            ca.wlanAssociationAttributes.dot11PhyType = Iface->PhyType;
            ca.wlanAssociationAttributes.uDot11PhyIndex = 0;
            ca.wlanAssociationAttributes.wlanSignalQuality = Iface->LinkQuality;
            ca.wlanAssociationAttributes.ulRxRate = Iface->LinkSpeedKbps;
            ca.wlanAssociationAttributes.ulTxRate = Iface->LinkSpeedKbps;

            ca.wlanSecurityAttributes.bSecurityEnabled =
                (Iface->ConnectedAuth != DOT11_AUTH_ALGO_80211_OPEN);
            ca.wlanSecurityAttributes.bOneXEnabled = FALSE;
            ca.wlanSecurityAttributes.dot11AuthAlgorithm = Iface->ConnectedAuth;
            ca.wlanSecurityAttributes.dot11CipherAlgorithm = Iface->ConnectedCipher;

            return WlanSvcReturnBlob(&ca, sizeof(ca), ppData, pdwDataSize);
        }

        case wlan_intf_opcode_supported_infrastructure_auth_cipher_pairs:
        {
            PNWIFI_AUTH_CIPHER_PAIRS pPairs;
            PWLAN_AUTH_CIPHER_PAIR_LIST pList;
            DWORD size, err;

            err = NwifiGetAuthCipherPairs(Iface->NwifiIndex, Iface->UpperLuid, &pPairs);
            if (err != ERROR_SUCCESS)
                return err;

            size = FIELD_OFFSET(WLAN_AUTH_CIPHER_PAIR_LIST, pAuthCipherPairList) +
                   max(pPairs->NumberOfItems, 1) * sizeof(DOT11_AUTH_CIPHER_PAIR);
            pList = midl_user_allocate(size);
            if (pList == NULL)
            {
                HeapFree(GetProcessHeap(), 0, pPairs);
                return ERROR_NOT_ENOUGH_MEMORY;
            }
            ZeroMemory(pList, size);
            pList->dwNumberOfItems = pPairs->NumberOfItems;
            memcpy(pList->pAuthCipherPairList, pPairs->Pairs,
                   pPairs->NumberOfItems * sizeof(DOT11_AUTH_CIPHER_PAIR));
            HeapFree(GetProcessHeap(), 0, pPairs);

            *ppData = (LPBYTE)pList;
            *pdwDataSize = size;
            return ERROR_SUCCESS;
        }

        default:
            DPRINT1("WlanSvcQueryInterface: unsupported opcode 0x%lx\n",
                    (DWORD)OpCode);
            return ERROR_NOT_SUPPORTED;
    }
}
