/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * FILE:        base/services/wlansvc/scan.c
 * PURPOSE:     Scan orchestration, BSS cache, available-network/BSS lists
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 *
 * All routines here run with WlanSvcLock held by the caller.
 */

#include "precomp.h"

#define NDEBUG
#include <debug.h>

static VOID
WlanSvcFreeBssList(PLIST_ENTRY Head)
{
    while (!IsListEmpty(Head))
    {
        PLIST_ENTRY entry = RemoveHeadList(Head);
        PWLANSVC_BSS_ENTRY bss =
            CONTAINING_RECORD(entry, WLANSVC_BSS_ENTRY, ListEntry);
        HeapFree(GetProcessHeap(), 0, bss);
    }
}

VOID
WlanSvcFlushBssList(PWLANSVC_INTERFACE Iface)
{
    WlanSvcFreeBssList(&Iface->BssListHead);
    Iface->BssCount = 0;
}

/* RSSI(-100..-50 dBm) -> link quality(0..100), matching Windows' mapping. */
static ULONG
WlanSvcRssiToQuality(LONG Rssi)
{
    if (Rssi <= -100)
        return 0;
    if (Rssi >= -50)
        return 100;
    return (ULONG)(2 * (Rssi + 100));
}

/*
 * Decode the security summary (auth + cipher) and supported rates from a BSS's
 * raw beacon/probe IE blob.  The capability Privacy bit is the fallback
 * "secured" signal when no RSN/WPA IE is present.
 */
static DOT11_CIPHER_ALGORITHM
WlanSvcCipherFromSuite(const UCHAR *suite, const UCHAR *oui)
{
    if (memcmp(suite, oui, 3) != 0)
        return DOT11_CIPHER_ALGO_NONE;
    if (suite[3] == 2)
        return DOT11_CIPHER_ALGO_TKIP;
    if (suite[3] == 4)
        return DOT11_CIPHER_ALGO_CCMP;
    return DOT11_CIPHER_ALGO_NONE;
}

static BOOL
WlanSvcParseRsn(const UCHAR *body,
                ULONG len,
                DOT11_AUTH_ALGORITHM *auth,
                DOT11_CIPHER_ALGORITHM *pairwise,
                DOT11_CIPHER_ALGORITHM *group)
{
    static const UCHAR RsnOui[3] = { 0x00, 0x0F, 0xAC };
    ULONG off;
    USHORT count;
    ULONG k;
    BOOL havePsk = FALSE;
    BOOL haveSae = FALSE;

    if (len < 8 || body[0] != 1 || body[1] != 0)
        return FALSE;

    *group = WlanSvcCipherFromSuite(&body[2], RsnOui);
    *pairwise = DOT11_CIPHER_ALGO_NONE;
    count = (USHORT)(body[6] | ((USHORT)body[7] << 8));
    off = 8;
    if (count == 0 || count > (len - off) / 4)
        return FALSE;
    for (k = 0; k < count; k++, off += 4)
    {
        DOT11_CIPHER_ALGORITHM cipher =
            WlanSvcCipherFromSuite(&body[off], RsnOui);

        if (cipher == DOT11_CIPHER_ALGO_CCMP ||
            *pairwise == DOT11_CIPHER_ALGO_NONE)
        {
            *pairwise = cipher;
        }
    }

    if (off + 2 > len)
        return FALSE;
    count = (USHORT)(body[off] | ((USHORT)body[off + 1] << 8));
    off += 2;
    if (count == 0 || count > (len - off) / 4)
        return FALSE;
    for (k = 0; k < count; k++, off += 4)
    {
        if (memcmp(&body[off], RsnOui, 3) != 0)
            continue;
        if (body[off + 3] == 2)
            havePsk = TRUE;
        else if (body[off + 3] == 8)
            haveSae = TRUE;
    }

    if (havePsk)
        *auth = DOT11_AUTH_ALGO_RSNA_PSK;
    else if (haveSae)
        *auth = DOT11_AUTH_ALGO_WPA3_SAE;
    else
        *auth = DOT11_AUTH_ALGO_RSNA;
    if (*pairwise == DOT11_CIPHER_ALGO_NONE)
        *pairwise = *group;
    return TRUE;
}

static BOOL
WlanSvcParseWpa(const UCHAR *body,
                ULONG len,
                DOT11_AUTH_ALGORITHM *auth,
                DOT11_CIPHER_ALGORITHM *pairwise,
                DOT11_CIPHER_ALGORITHM *group)
{
    static const UCHAR WpaOui[3] = { 0x00, 0x50, 0xF2 };
    ULONG off;
    USHORT count;
    ULONG k;
    BOOL havePsk = FALSE;

    if (len < 12 || memcmp(body, WpaOui, 3) != 0 || body[3] != 1 ||
        body[4] != 1 || body[5] != 0)
    {
        return FALSE;
    }

    *group = WlanSvcCipherFromSuite(&body[6], WpaOui);
    *pairwise = DOT11_CIPHER_ALGO_NONE;
    count = (USHORT)(body[10] | ((USHORT)body[11] << 8));
    off = 12;
    if (count == 0 || count > (len - off) / 4)
        return FALSE;
    for (k = 0; k < count; k++, off += 4)
    {
        DOT11_CIPHER_ALGORITHM cipher =
            WlanSvcCipherFromSuite(&body[off], WpaOui);

        if (cipher == DOT11_CIPHER_ALGO_CCMP ||
            *pairwise == DOT11_CIPHER_ALGO_NONE)
        {
            *pairwise = cipher;
        }
    }

    if (off + 2 > len)
        return FALSE;
    count = (USHORT)(body[off] | ((USHORT)body[off + 1] << 8));
    off += 2;
    if (count == 0 || count > (len - off) / 4)
        return FALSE;
    for (k = 0; k < count; k++, off += 4)
    {
        if (memcmp(&body[off], WpaOui, 3) == 0 && body[off + 3] == 2)
            havePsk = TRUE;
    }

    *auth = havePsk ? DOT11_AUTH_ALGO_WPA_PSK : DOT11_AUTH_ALGO_WPA;
    if (*pairwise == DOT11_CIPHER_ALGO_NONE)
        *pairwise = *group;
    return TRUE;
}

static VOID
WlanSvcParseBssIes(PWLANSVC_BSS_ENTRY bss, const UCHAR *ie, ULONG ieLen)
{
    ULONG pos = 0;
    BOOL haveRsn = FALSE;

    /* Default: open unless an RSN/WPA IE (or the Privacy bit) says otherwise. */
    if (bss->CapabilityInformation & 0x0010 /* Privacy */)
    {
        bss->SecurityEnabled = TRUE;
        bss->DefaultAuth = DOT11_AUTH_ALGO_80211_OPEN;   /* WEP-era default */
        bss->DefaultCipher = DOT11_CIPHER_ALGO_WEP;
        bss->DefaultMulticastCipher = DOT11_CIPHER_ALGO_WEP;
    }
    else
    {
        bss->SecurityEnabled = FALSE;
        bss->DefaultAuth = DOT11_AUTH_ALGO_80211_OPEN;
        bss->DefaultCipher = DOT11_CIPHER_ALGO_NONE;
        bss->DefaultMulticastCipher = DOT11_CIPHER_ALGO_NONE;
    }

    while (pos + 2 <= ieLen)
    {
        UCHAR id = ie[pos];
        UCHAR len = ie[pos + 1];
        const UCHAR *body = ie + pos + 2;

        if (pos + 2 + len > ieLen)
            break;

        switch (id)
        {
            case 1:   /* Supported Rates */
            case 50:  /* Extended Supported Rates */
            {
                UCHAR k;
                for (k = 0; k < len && bss->RateCount < DOT11_RATE_SET_MAX_LENGTH; k++)
                    bss->Rates[bss->RateCount++] = body[k];
                break;
            }

            case 48:  /* RSN (WPA2) */
            {
                DOT11_AUTH_ALGORITHM auth;
                DOT11_CIPHER_ALGORITHM pairwise = DOT11_CIPHER_ALGO_NONE;
                DOT11_CIPHER_ALGORITHM group = DOT11_CIPHER_ALGO_NONE;

                if (WlanSvcParseRsn(body, len, &auth, &pairwise, &group))
                {
                    haveRsn = TRUE;
                    bss->SecurityEnabled = TRUE;
                    bss->DefaultAuth = auth;
                    bss->DefaultCipher = pairwise;
                    bss->DefaultMulticastCipher = group;
                }
                break;
            }

            case 221: /* Vendor Specific -- WPA(1) uses OUI 00:50:F2 type 1 */
            {
                DOT11_AUTH_ALGORITHM auth;
                DOT11_CIPHER_ALGORITHM pairwise = DOT11_CIPHER_ALGO_NONE;
                DOT11_CIPHER_ALGORITHM group = DOT11_CIPHER_ALGO_NONE;

                if (!haveRsn &&
                    WlanSvcParseWpa(body, len, &auth, &pairwise, &group))
                {
                    bss->SecurityEnabled = TRUE;
                    bss->DefaultAuth = auth;
                    bss->DefaultCipher = pairwise;
                    bss->DefaultMulticastCipher = group;
                }
                break;
            }

            default:
                break;
        }

        pos += 2 + len;
    }
}

/* Convert one nwifi scan result into a cached service-side entry. */
static PWLANSVC_BSS_ENTRY
WlanSvcImportBss(PNWIFI_BSS_ENTRY src)
{
    PWLANSVC_BSS_ENTRY bss;
    const UCHAR *ie;
    ULONG ieLen;

    bss = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*bss));
    if (!bss)
        return NULL;

    bss->Ssid = src->Ssid;
    bss->Bssid = src->Bssid;
    bss->BssType = (DOT11_BSS_TYPE)src->BssType;
    bss->PhyType = (DOT11_PHY_TYPE)src->PhyType;
    bss->Rssi = src->Rssi;
    bss->LinkQuality = WlanSvcRssiToQuality(src->Rssi);
    bss->BeaconPeriod = src->BeaconPeriod;
    bss->CapabilityInformation = src->CapabilityInformation;
    bss->ChCenterFrequency = src->ChCenterFrequency;
    bss->HostTimestamp = 0;
    bss->BeaconTimestamp = 0;
    bss->RateCount = 0;

    /* The raw IE blob is appended after the fixed entry, at IeOffset. */
    if (src->Size < sizeof(*src) || src->IeOffset < sizeof(*src) ||
        src->IeOffset > src->Size ||
        src->IeLength > src->Size - src->IeOffset)
    {
        HeapFree(GetProcessHeap(), 0, bss);
        return NULL;
    }
    ieLen = src->IeLength;
    if (ieLen > NWIFI_MAX_IE_SIZE)
        ieLen = NWIFI_MAX_IE_SIZE;
    ie = (const UCHAR *)src + src->IeOffset;

    WlanSvcParseBssIes(bss, ie, ieLen);

    bss->IeLength = ieLen;
    memcpy(bss->IeData, ie, ieLen);

    return bss;
}

/* Apply an already-fetched nwifi BSS list to service state. Lock held. */
DWORD
WlanSvcApplyBssCache(PWLANSVC_INTERFACE Iface,
                     PNWIFI_BSS_LIST Results)
{
    PNWIFI_BSS_ENTRY entry;
    ULONG off, i;
    LIST_ENTRY pending;

    if (Results == NULL || Results->Size < sizeof(*Results) ||
        Results->FirstEntryOffset < sizeof(*Results) ||
        Results->FirstEntryOffset > Results->Size)
    {
        return ERROR_INVALID_DATA;
    }

    InitializeListHead(&pending);

    off = Results->FirstEntryOffset;
    for (i = 0; i < Results->NumberOfItems && i < NWIFI_MAX_BSS_ENTRIES; i++)
    {
        PWLANSVC_BSS_ENTRY bss;

        if (off > Results->Size ||
            Results->Size - off < sizeof(NWIFI_BSS_ENTRY))
            goto InvalidList;

        entry = (PNWIFI_BSS_ENTRY)((PUCHAR)Results + off);
        if (entry->Size < sizeof(NWIFI_BSS_ENTRY) ||
            entry->Size > Results->Size - off)
        {
            goto InvalidList;
        }
        if (entry->IeOffset < sizeof(*entry) ||
            entry->IeOffset > entry->Size ||
            entry->IeLength > entry->Size - entry->IeOffset)
        {
            goto InvalidList;
        }

        bss = WlanSvcImportBss(entry);
        if (bss == NULL)
        {
            WlanSvcFreeBssList(&pending);
            return ERROR_NOT_ENOUGH_MEMORY;
        }
        InsertTailList(&pending, &bss->ListEntry);

        off += entry->Size;
    }

    WlanSvcFlushBssList(Iface);
    while (!IsListEmpty(&pending))
    {
        PLIST_ENTRY item = RemoveHeadList(&pending);
        InsertTailList(&Iface->BssListHead, item);
    }
    Iface->BssCount = i;
    return ERROR_SUCCESS;

InvalidList:
    WlanSvcFreeBssList(&pending);
    return ERROR_INVALID_DATA;
}

/*
 * Rebuild the interface's BSS cache from nwifi's BSS list.  NWIFI_BSS_LIST is
 * variable-length: entries are walked from FirstEntryOffset, each advancing by
 * its own Size.  Lock held by caller.
 */
DWORD
WlanSvcRefreshBssCache(PWLANSVC_INTERFACE Iface)
{
    PNWIFI_BSS_LIST results = NULL;
    DWORD dwResult;

    dwResult = NwifiGetBssList(Iface->NwifiIndex, Iface->UpperLuid, &Iface->MacAddress, &results);
    if (dwResult != ERROR_SUCCESS || results == NULL)
        return (dwResult != ERROR_SUCCESS) ? dwResult : ERROR_NOT_ENOUGH_MEMORY;

    dwResult = WlanSvcApplyBssCache(Iface, results);
    HeapFree(GetProcessHeap(), 0, results);
    return dwResult;
}

/*
 * Issue a scan and refresh the BSS cache.  The scan IOCTL only kicks
 * OID_DOT11_SCAN_REQUEST; the cache is seeded with whatever the driver already
 * holds and refreshed again on the scan-complete notification.
 */
DWORD
WlanSvcDoScan(PWLANSVC_INTERFACE Iface, PDOT11_SSID pSsid)
{
    DWORD dwResult;

    dwResult = NwifiScan(Iface->NwifiIndex, pSsid, dot11_BSS_type_any);
    if (dwResult != ERROR_SUCCESS && dwResult != ERROR_NOT_READY && dwResult != ERROR_BUSY)
        return dwResult;

    return WlanSvcRefreshBssCache(Iface);
}

/* Find a stored profile targeting this BSS's SSID. */
PWLANSVC_PROFILE
WlanSvcMatchProfileForBss(PWLANSVC_INTERFACE Iface, PWLANSVC_BSS_ENTRY bss)
{
    PLIST_ENTRY entry;

    for (entry = Iface->ProfileListHead.Flink;
         entry != &Iface->ProfileListHead;
         entry = entry->Flink)
    {
        PWLANSVC_PROFILE prof =
            CONTAINING_RECORD(entry, WLANSVC_PROFILE, ListEntry);

        if (prof->Ssid.uSSIDLength == bss->Ssid.uSSIDLength &&
            memcmp(prof->Ssid.ucSSID, bss->Ssid.ucSSID,
                   bss->Ssid.uSSIDLength) == 0)
        {
            return prof;
        }
    }
    return NULL;
}

/* The strongest BSS of the network Bss belongs to; Count receives how many there are */
static PWLANSVC_BSS_ENTRY
SummarizeNetwork(PWLANSVC_INTERFACE Iface, const DOT11_SSID *Ssid, DOT11_BSS_TYPE BssType, PWLANSVC_BSS_ENTRY *First,
                 ULONG *Count)
{
    PWLANSVC_BSS_ENTRY Best = NULL;
    PLIST_ENTRY Entry;

    *First = NULL;
    *Count = 0;
    for (Entry = Iface->BssListHead.Flink; Entry != &Iface->BssListHead; Entry = Entry->Flink)
    {
        PWLANSVC_BSS_ENTRY Bss = CONTAINING_RECORD(Entry, WLANSVC_BSS_ENTRY, ListEntry);

        if (Bss->BssType != BssType || Bss->Ssid.uSSIDLength != Ssid->uSSIDLength ||
            memcmp(Bss->Ssid.ucSSID, Ssid->ucSSID, Ssid->uSSIDLength) != 0)
            continue;
        if (*First == NULL)
            *First = Bss;
        if (Best == NULL || Bss->LinkQuality > Best->LinkQuality)
            Best = Bss;
        ++*Count;
    }
    ASSERT((Best == NULL) == (*Count == 0));
    return Best;
}

static VOID
FillNetwork(PWLANSVC_INTERFACE Iface, PWLAN_AVAILABLE_NETWORK Network, PWLANSVC_BSS_ENTRY Bss, ULONG Count,
            PWLANSVC_PROFILE Profile)
{
    BOOL Denied = WlanSvcNetworkDenied(&Bss->Ssid, Bss->BssType);

    ASSERT(Count > 0);
    Network->dot11Ssid = Bss->Ssid;
    Network->dot11BssType = Bss->BssType;
    Network->uNumberOfBssids = Count;
    Network->bNetworkConnectable = !Denied;
    Network->wlanNotConnectableReason = Denied ? WLAN_REASON_CODE_USER_DENIED : WLAN_REASON_CODE_SUCCESS;
    Network->uNumberOfPhyTypes = 1;
    Network->dot11PhyTypes[0] = Bss->PhyType;
    Network->wlanSignalQuality = Bss->LinkQuality;
    Network->bSecurityEnabled = Bss->SecurityEnabled;
    Network->dot11DefaultAuthAlgorithm = Bss->DefaultAuth;
    Network->dot11DefaultCipherAlgorithm = Bss->DefaultCipher;
    if (Profile)
    {
        Network->dwFlags |= WLAN_AVAILABLE_NETWORK_HAS_PROFILE;
        wcscpy(Network->strProfileName, Profile->Name);
    }
    if (Iface->Connected && Iface->ConnectedSsid.uSSIDLength == Bss->Ssid.uSSIDLength &&
        memcmp(Iface->ConnectedSsid.ucSSID, Bss->Ssid.ucSSID, Bss->Ssid.uSSIDLength) == 0 &&
        (Profile ? WlanSvcConnectionProfile(Iface) == Profile
                 : WlanSvcFindProfile(Iface, Iface->ConnectedProfile) == NULL))
        Network->dwFlags |= WLAN_AVAILABLE_NETWORK_CONNECTED;
}

/* Every profile whose network is in range comes first, in profile order, then every network without its profile */
DWORD
WlanSvcBuildAvailableNetworkList(PWLANSVC_INTERFACE Iface,
                                 DWORD dwFlags,
                                 PWLAN_AVAILABLE_NETWORK_LIST *ppList)
{
    PWLAN_AVAILABLE_NETWORK_LIST list;
    PWLANSVC_BSS_ENTRY Best, First;
    PLIST_ENTRY entry;
    DWORD capacity, count = 0;
    ULONG Bssids;
    SIZE_T size;

    UNREFERENCED_PARAMETER(dwFlags);
    *ppList = NULL;

    capacity = Iface->BssCount + Iface->ProfileCount;
    size = FIELD_OFFSET(WLAN_AVAILABLE_NETWORK_LIST, Network) + (SIZE_T)max(capacity, 1) * sizeof(WLAN_AVAILABLE_NETWORK);
    list = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (!list)
        return ERROR_NOT_ENOUGH_MEMORY;

    for (entry = Iface->ProfileListHead.Flink; entry != &Iface->ProfileListHead; entry = entry->Flink)
    {
        PWLANSVC_PROFILE prof = CONTAINING_RECORD(entry, WLANSVC_PROFILE, ListEntry);

        Best = SummarizeNetwork(Iface, &prof->Ssid, prof->BssType, &First, &Bssids);
        if (Best == NULL || Best->SecurityEnabled != prof->SecurityEnabled ||
            (!WlanSvcShowDeniedNetworks() && WlanSvcNetworkDenied(&Best->Ssid, Best->BssType)))
            continue;
        ASSERT(count < capacity);
        FillNetwork(Iface, &list->Network[count++], Best, Bssids, prof);
    }
    for (entry = Iface->BssListHead.Flink; entry != &Iface->BssListHead; entry = entry->Flink)
    {
        PWLANSVC_BSS_ENTRY bss = CONTAINING_RECORD(entry, WLANSVC_BSS_ENTRY, ListEntry);

        Best = SummarizeNetwork(Iface, &bss->Ssid, bss->BssType, &First, &Bssids);
        ASSERT(Best != NULL && First != NULL);
        if (First != bss || (!WlanSvcShowDeniedNetworks() && WlanSvcNetworkDenied(&bss->Ssid, bss->BssType)))
            continue;
        ASSERT(count < capacity);
        FillNetwork(Iface, &list->Network[count++], Best, Bssids, NULL);
    }

    list->dwNumberOfItems = count;
    list->dwIndex = 0;
    *ppList = list;
    return ERROR_SUCCESS;
}

/*
 * Build a flat WLAN_BSS_LIST, optionally filtered by SSID / BSS type /
 * security.  Returned as a self-contained buffer whose dwTotalSize covers the
 * whole allocation, matching the RPC contract (size_is(*dwBssListSize) LPBYTE).
 */
DWORD
WlanSvcBuildBssList(PWLANSVC_INTERFACE Iface,
                    PDOT11_SSID pSsid,
                    DOT11_BSS_TYPE BssType,
                    BOOL bSecurityEnabled,
                    PWLAN_BSS_LIST *ppList,
                    PDWORD pdwSize)
{
    PWLAN_BSS_LIST list;
    PLIST_ENTRY entry;
    DWORD count = 0, offset;
    SIZE_T size, ies = 0;
    BOOL filterSsid = (pSsid != NULL && pSsid->uSSIDLength != 0);
    BOOL filterType = (BssType != dot11_BSS_type_any);

    *ppList = NULL;
    *pdwSize = 0;

    /* Count matches first. */
    for (entry = Iface->BssListHead.Flink;
         entry != &Iface->BssListHead;
         entry = entry->Flink)
    {
        PWLANSVC_BSS_ENTRY bss =
            CONTAINING_RECORD(entry, WLANSVC_BSS_ENTRY, ListEntry);

        if (filterSsid &&
            (bss->Ssid.uSSIDLength != pSsid->uSSIDLength ||
             memcmp(bss->Ssid.ucSSID, pSsid->ucSSID, pSsid->uSSIDLength) != 0))
            continue;
        if (filterType && bss->BssType != BssType)
            continue;
        if (bSecurityEnabled && !bss->SecurityEnabled)
            continue;

        count++;
        ies += ALIGN_UP_BY((SIZE_T)bss->IeLength, 8);
    }

    offset = FIELD_OFFSET(WLAN_BSS_LIST, wlanBssEntries) + max(count, 1) * sizeof(WLAN_BSS_ENTRY);
    offset = ALIGN_UP_BY(offset, 8);
    size = offset + ies;

    list = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, size);
    if (!list)
        return ERROR_NOT_ENOUGH_MEMORY;

    list->dwTotalSize = (DWORD)size;
    list->dwNumberOfItems = count;

    count = 0;
    for (entry = Iface->BssListHead.Flink;
         entry != &Iface->BssListHead;
         entry = entry->Flink)
    {
        PWLANSVC_BSS_ENTRY bss =
            CONTAINING_RECORD(entry, WLANSVC_BSS_ENTRY, ListEntry);
        PWLAN_BSS_ENTRY out;
        ULONG r;

        if (filterSsid &&
            (bss->Ssid.uSSIDLength != pSsid->uSSIDLength ||
             memcmp(bss->Ssid.ucSSID, pSsid->ucSSID, pSsid->uSSIDLength) != 0))
            continue;
        if (filterType && bss->BssType != BssType)
            continue;
        if (bSecurityEnabled && !bss->SecurityEnabled)
            continue;

        out = &list->wlanBssEntries[count++];
        out->dot11Ssid = bss->Ssid;
        out->uPhyId = 0;
        out->dot11Bssid = bss->Bssid;
        out->dot11BssType = bss->BssType;
        out->dot11BssPhyType = bss->PhyType;
        out->lRssi = bss->Rssi;
        out->uLinkQuality = bss->LinkQuality;
        out->bInRegDomain = TRUE;
        out->usBeaconPeriod = bss->BeaconPeriod;
        out->ullTimestamp = bss->BeaconTimestamp;
        out->ullHostTimestamp = bss->HostTimestamp;
        out->usCapabilityInformation = bss->CapabilityInformation;
        out->ulChCenterFrequency = bss->ChCenterFrequency * 1000;
        out->wlanRateSet.uRateSetLength = bss->RateCount;
        for (r = 0; r < bss->RateCount; r++)
            out->wlanRateSet.usRateSet[r] = bss->Rates[r];
        /* The information elements follow the entries; their offset counts from the entry */
        ASSERT(offset + bss->IeLength <= size);
        out->ulIeOffset = offset - (DWORD)((PBYTE)out - (PBYTE)list);
        out->ulIeSize = bss->IeLength;
        memcpy((PBYTE)list + offset, bss->IeData, bss->IeLength);
        offset += ALIGN_UP_BY(bss->IeLength, 8);
    }
    ASSERT(offset == size);

    *ppList = list;
    *pdwSize = (DWORD)size;
    return ERROR_SUCCESS;
}

/* Joins the first automatic profile, in profile order, whose network is in range */
DWORD
WlanSvcTryAutoConnect(PWLANSVC_INTERFACE Iface)
{
    WLAN_CONNECTION_PARAMETERS params;
    PLIST_ENTRY entry;

    if (WlanSvcAsleep || Iface->Connected || !Iface->RadioOn || !Iface->AutoConfigEnabled)
        return ERROR_INVALID_STATE;
    if (Iface->State == wlan_interface_state_associating ||
        Iface->State == wlan_interface_state_authenticating ||
        Iface->State == wlan_interface_state_discovering)
        return ERROR_INVALID_STATE;
    if (WlanSvcWiredConnected())
        return ERROR_NOT_FOUND;

    for (entry = Iface->ProfileListHead.Flink; entry != &Iface->ProfileListHead; entry = entry->Flink)
    {
        PWLANSVC_PROFILE prof = CONTAINING_RECORD(entry, WLANSVC_PROFILE, ListEntry);
        PWLANSVC_BSS_ENTRY first, best;
        ULONG count;

        if (!prof->AutoConnect || prof->HeldBack || prof->KeyFailures >= WLANSVC_MAX_KEY_FAILURES ||
             WlanSvcNetworkDenied(&prof->Ssid, prof->BssType))
            continue;
        best = SummarizeNetwork(Iface, &prof->Ssid, prof->BssType, &first, &count);
        if (best == NULL || best->SecurityEnabled != prof->SecurityEnabled)
            continue;

        ZeroMemory(&params, sizeof(params));
        params.wlanConnectionMode = wlan_connection_mode_auto;
        params.strProfile = prof->Name;
        params.dot11BssType = prof->BssType;
        Iface->LastAutoConnectTick = GetTickCount64();
        return WlanSvcConnect(Iface, &params);
    }
    return ERROR_NOT_FOUND;
}
