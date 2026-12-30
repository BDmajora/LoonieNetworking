/*
 * PROJECT:     LiberNT Virtual Native 802.11 (dot11) Miniport
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Station settings, lists and statistics every Native 802.11 miniport answers
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "vwifi.h"
#include <debug.h>

static DOT11_AUTH_CIPHER_PAIR InfrastructurePairs[] =
{
    { DOT11_AUTH_ALGO_80211_OPEN, DOT11_CIPHER_ALGO_NONE },
    { DOT11_AUTH_ALGO_RSNA_PSK, DOT11_CIPHER_ALGO_CCMP },
};

static DOT11_AUTH_CIPHER_PAIR IndependentPairs[] =
{
    { DOT11_AUTH_ALGO_80211_OPEN, DOT11_CIPHER_ALGO_NONE },
};

static const UCHAR Rates[] = { 2, 4, 11, 22, 12, 18, 24, 36 };

C_ASSERT(RTL_NUMBER_OF(Rates) <= DOT11_RATE_SET_MAX_LENGTH);
C_ASSERT(RTL_NUMBER_OF(Rates) <= MAX_NUM_SUPPORTED_RATES_V2);

/* Every list starts with the object header, the entry count and the total entry count */
#define VWIFI_LIST_HEADER_LENGTH    FIELD_OFFSET(DOT11_PHY_ID_LIST, dot11PhyId)

C_ASSERT(FIELD_OFFSET(DOT11_SSID_LIST, SSIDs) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_BSSID_LIST, BSSIDs) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_AUTH_ALGORITHM_LIST, AlgorithmIds) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_CIPHER_ALGORITHM_LIST, AlgorithmIds) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_AUTH_CIPHER_PAIR_LIST, AuthCipherPairs) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_MAC_ADDRESS_LIST, MacAddrs) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_PMKID_LIST, PMKIDs) == VWIFI_LIST_HEADER_LENGTH);
C_ASSERT(FIELD_OFFSET(DOT11_PRIVACY_EXEMPTION_LIST, PrivacyExemptionEntries) == VWIFI_LIST_HEADER_LENGTH);

static const struct
{
    NDIS_OID Oid;
    ULONG Size;
    ULONG Default;
} Settings[] =
{
    { OID_DOT11_POWER_MGMT_REQUEST, sizeof(ULONG), DOT11_POWER_SAVING_NO_POWER_SAVING },
    { OID_DOT11_EXCLUDE_UNENCRYPTED, sizeof(BOOLEAN), FALSE },
    { OID_DOT11_CIPHER_DEFAULT_KEY_ID, sizeof(ULONG), 0 },
    { OID_DOT11_UNICAST_USE_GROUP_ENABLED, sizeof(BOOLEAN), TRUE },
    { OID_DOT11_CURRENT_PHY_ID, sizeof(ULONG), 0 },
    { OID_DOT11_MEDIA_STREAMING_ENABLED, sizeof(BOOLEAN), FALSE },
    { OID_DOT11_UNREACHABLE_DETECTION_THRESHOLD, sizeof(ULONG), 2000 },
    { OID_DOT11_SAFE_MODE_ENABLED, sizeof(BOOLEAN), FALSE },
    { OID_DOT11_HIDDEN_NETWORK_ENABLED, sizeof(BOOLEAN), FALSE },
};

static const struct
{
    NDIS_OID Oid;
    ULONG EntrySize;
    ULONG Maximum;
    UCHAR Revision;
} Lists[] =
{
    { OID_DOT11_EXCLUDED_MAC_ADDRESS_LIST, sizeof(DOT11_MAC_ADDRESS), VWIFI_EXCLUDED_MAC_COUNT, DOT11_MAC_ADDRESS_LIST_REVISION_1 },
    { OID_DOT11_PMKID_LIST, sizeof(DOT11_PMKID_ENTRY), VWIFI_PMKID_COUNT, DOT11_PMKID_LIST_REVISION_1 },
    { OID_DOT11_PRIVACY_EXEMPTION_LIST, sizeof(DOT11_PRIVACY_EXEMPTION), VWIFI_EXEMPTION_COUNT, DOT11_PRIVACY_EXEMPTION_LIST_REVISION_1 },
    { OID_DOT11_DESIRED_PHY_LIST, sizeof(ULONG), 1, DOT11_PHY_ID_LIST_REVISION_1 },
};

C_ASSERT(RTL_NUMBER_OF(Settings) == VWIFI_SETTING_COUNT);
C_ASSERT(RTL_NUMBER_OF(Lists) == VWIFI_LIST_COUNT);
C_ASSERT(VWIFI_EXCLUDED_MAC_COUNT * sizeof(DOT11_MAC_ADDRESS) <= VWIFI_LIST_BYTES);
C_ASSERT(VWIFI_PMKID_COUNT * sizeof(DOT11_PMKID_ENTRY) <= VWIFI_LIST_BYTES);
C_ASSERT(VWIFI_EXEMPTION_COUNT * sizeof(DOT11_PRIVACY_EXEMPTION) <= VWIFI_LIST_BYTES);

VOID
VWifiStationReset(
    IN PVWIFI_ADAPTER Adapter)
{
    static const ULONG AnyPhy = DOT11_PHY_ID_ANY;
    ULONG Index;

    NdisAcquireSpinLock(&Adapter->Lock);
    for (Index = 0; Index < RTL_NUMBER_OF(Settings); Index++)
        Adapter->Settings[Index] = Settings[Index].Default;
    RtlZeroMemory(Adapter->Lists, sizeof(Adapter->Lists));
    ASSERT(Lists[VWIFI_LIST_COUNT - 1].Oid == OID_DOT11_DESIRED_PHY_LIST);
    Adapter->Lists[VWIFI_LIST_COUNT - 1].Count = 1;
    RtlCopyMemory(Adapter->Lists[VWIFI_LIST_COUNT - 1].Entries, &AnyPhy, sizeof(AnyPhy));
    NdisReleaseSpinLock(&Adapter->Lock);
}

static
NDIS_STATUS
VWifiReturn(
    IN PNDIS_OID_REQUEST Request,
    IN const VOID *Data,
    IN ULONG Length)
{
    if (Request->DATA.QUERY_INFORMATION.InformationBufferLength < Length)
    {
        Request->DATA.QUERY_INFORMATION.BytesNeeded = Length;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }
    RtlCopyMemory(Request->DATA.QUERY_INFORMATION.InformationBuffer, Data, Length);
    Request->DATA.QUERY_INFORMATION.BytesWritten = Length;
    return NDIS_STATUS_SUCCESS;
}

static
NDIS_STATUS
VWifiReturnList(
    IN PNDIS_OID_REQUEST Request,
    IN const VOID *Entries,
    IN ULONG Count,
    IN ULONG EntrySize,
    IN UCHAR Revision)
{
    ULONG Length = Request->DATA.QUERY_INFORMATION.InformationBufferLength;
    ULONG Total = VWIFI_LIST_HEADER_LENGTH + Count * EntrySize;
    PDOT11_PHY_ID_LIST List = Request->DATA.QUERY_INFORMATION.InformationBuffer;
    ULONG Fit;

    ASSERT(EntrySize != 0);
    if (Length < VWIFI_LIST_HEADER_LENGTH)
    {
        Request->DATA.QUERY_INFORMATION.BytesNeeded = Total;
        return NDIS_STATUS_BUFFER_TOO_SHORT;
    }

    Fit = min(Count, (Length - VWIFI_LIST_HEADER_LENGTH) / EntrySize);
    List->Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    List->Header.Revision = Revision;
    List->Header.Size = VWIFI_LIST_HEADER_LENGTH;
    List->uNumOfEntries = Fit;
    List->uTotalNumOfEntries = Count;
    RtlCopyMemory(List->dot11PhyId, Entries, Fit * EntrySize);
    Request->DATA.QUERY_INFORMATION.BytesWritten = VWIFI_LIST_HEADER_LENGTH + Fit * EntrySize;
    if (Fit != Count)
    {
        Request->DATA.QUERY_INFORMATION.BytesNeeded = Total;
        return NDIS_STATUS_BUFFER_OVERFLOW;
    }
    return NDIS_STATUS_SUCCESS;
}

static
NDIS_STATUS
VWifiQueryStationStatistics(
    IN PVWIFI_ADAPTER Adapter,
    IN PNDIS_OID_REQUEST Request)
{
    DOT11_STATISTICS Statistics;

    RtlZeroMemory(&Statistics, sizeof(Statistics));
    Statistics.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Statistics.Header.Revision = DOT11_STATISTICS_REVISION_1;
    Statistics.Header.Size = sizeof(Statistics);
    Statistics.MacUcastCounters.ullTransmittedFrameCount = Adapter->TxOkCount;
    Statistics.MacUcastCounters.ullReceivedFrameCount = Adapter->RxOkCount;
    Statistics.MacUcastCounters.ullTransmittedFailureFrameCount = Adapter->TxErrorCount;
    Statistics.MacUcastCounters.ullReceivedFailureFrameCount = Adapter->RxErrorCount;
    Statistics.PhyCounters[0].ullTransmittedFrameCount = Adapter->TxOkCount;
    Statistics.PhyCounters[0].ullReceivedFrameCount = Adapter->RxOkCount;
    return VWifiReturn(Request, &Statistics, sizeof(Statistics));
}

static
NDIS_STATUS
VWifiQueryAssociation(
    IN PVWIFI_ADAPTER Adapter,
    IN PNDIS_OID_REQUEST Request)
{
    DOT11_ASSOCIATION_INFO_LIST List;
    ULONG Length = FIELD_OFFSET(DOT11_ASSOCIATION_INFO_LIST, dot11AssocInfo);

    RtlZeroMemory(&List, sizeof(List));
    List.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    List.Header.Revision = DOT11_ASSOCIATION_INFO_LIST_REVISION_1;
    List.Header.Size = sizeof(List);

    NdisAcquireSpinLock(&Adapter->Lock);
    if (Adapter->ConnState == VWifiConnected)
    {
        PVWIFI_FAKE_BSS Bss = &Adapter->Bss[Adapter->ConnectedBssIndex];

        ASSERT(Adapter->ConnectedBssIndex < Adapter->BssCount);
        List.uNumOfEntries = 1;
        List.uTotalNumOfEntries = 1;
        RtlCopyMemory(List.dot11AssocInfo[0].PeerMacAddress, Bss->Bssid, VWIFI_ADDRESS_LENGTH);
        RtlCopyMemory(List.dot11AssocInfo[0].BSSID, Bss->Bssid, VWIFI_ADDRESS_LENGTH);
        List.dot11AssocInfo[0].usCapabilityInformation = Bss->CapabilityInformation;
        List.dot11AssocInfo[0].usAssociationID = 1;
        List.dot11AssocInfo[0].dot11AssociationState = dot11_assoc_state_auth_assoc;
        List.dot11AssocInfo[0].dot11PowerMode = dot11_power_mode_active;
        List.dot11AssocInfo[0].ullNumOfTxPacketSuccesses = Adapter->TxOkCount;
        List.dot11AssocInfo[0].ullNumOfRxPacketSuccesses = Adapter->RxOkCount;
        RtlCopyMemory(List.dot11AssocInfo[0].ucPeerSupportedRates, Rates, sizeof(Rates));
        Length = sizeof(List);
    }
    NdisReleaseSpinLock(&Adapter->Lock);
    return VWifiReturn(Request, &List, Length);
}

static
NDIS_STATUS
VWifiQueryRateTable(
    IN PNDIS_OID_REQUEST Request)
{
    DOT11_DATA_RATE_MAPPING_TABLE Table;
    ULONG Index;

    RtlZeroMemory(&Table, sizeof(Table));
    Table.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Table.Header.Revision = DOT11_DATA_RATE_MAPPING_TABLE_REVISION_1;
    Table.Header.Size = sizeof(Table);
    Table.uDataRateMappingLength = RTL_NUMBER_OF(Rates);
    for (Index = 0; Index < RTL_NUMBER_OF(Rates); Index++)
    {
        Table.DataRateMappingEntries[Index].ucDataRateIndex = Rates[Index];
        Table.DataRateMappingEntries[Index].usDataRateValue = Rates[Index];
    }
    return VWifiReturn(Request, &Table, sizeof(Table));
}

NDIS_STATUS
VWifiStationQuery(
    IN PVWIFI_ADAPTER Adapter,
    IN PNDIS_OID_REQUEST Request)
{
    NDIS_OID Oid = Request->DATA.QUERY_INFORMATION.Oid;
    VWIFI_LIST Copy;
    BOOLEAN Boolean;
    ULONG Value;
    ULONG Index;

    for (Index = 0; Index < RTL_NUMBER_OF(Settings); Index++)
    {
        if (Settings[Index].Oid != Oid)
            continue;
        Value = Adapter->Settings[Index];
        Boolean = Value != 0;
        if (Settings[Index].Size == sizeof(BOOLEAN))
            return VWifiReturn(Request, &Boolean, sizeof(Boolean));
        ASSERT(Settings[Index].Size == sizeof(ULONG));
        return VWifiReturn(Request, &Value, sizeof(Value));
    }

    for (Index = 0; Index < RTL_NUMBER_OF(Lists); Index++)
    {
        if (Lists[Index].Oid != Oid)
            continue;
        NdisAcquireSpinLock(&Adapter->Lock);
        Copy = Adapter->Lists[Index];
        NdisReleaseSpinLock(&Adapter->Lock);
        ASSERT(Copy.Count <= Lists[Index].Maximum);
        return VWifiReturnList(Request, Copy.Entries, Copy.Count, Lists[Index].EntrySize, Lists[Index].Revision);
    }

    switch (Oid)
    {
        case OID_DOT11_NIC_POWER_STATE:
        case OID_DOT11_HARDWARE_PHY_STATE:
            Boolean = Oid == OID_DOT11_HARDWARE_PHY_STATE || Adapter->Dot11.RadioOn;
            return VWifiReturn(Request, &Boolean, sizeof(Boolean));

        case OID_DOT11_DESIRED_SSID_LIST:
            return VWifiReturnList(Request, &Adapter->Dot11.DesiredSsid, 1, sizeof(DOT11_SSID), DOT11_SSID_LIST_REVISION_1);

        case OID_DOT11_DESIRED_BSSID_LIST:
        {
            DOT11_MAC_ADDRESS Any = { 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF };

            return VWifiReturnList(Request, Adapter->Dot11.HaveDesiredBssid ? Adapter->Dot11.DesiredBssid : Any, 1,
                                   sizeof(DOT11_MAC_ADDRESS), DOT11_BSSID_LIST_REVISION_1);
        }

        case OID_DOT11_ENABLED_AUTHENTICATION_ALGORITHM:
            return VWifiReturnList(Request, &Adapter->Dot11.AuthAlgorithm, 1, sizeof(DOT11_AUTH_ALGORITHM), DOT11_AUTH_ALGORITHM_LIST_REVISION_1);

        case OID_DOT11_ENABLED_UNICAST_CIPHER_ALGORITHM:
            return VWifiReturnList(Request, &Adapter->Dot11.UnicastCipher, 1, sizeof(DOT11_CIPHER_ALGORITHM), DOT11_CIPHER_ALGORITHM_LIST_REVISION_1);

        case OID_DOT11_ENABLED_MULTICAST_CIPHER_ALGORITHM:
            return VWifiReturnList(Request, &Adapter->Dot11.MulticastCipher, 1, sizeof(DOT11_CIPHER_ALGORITHM), DOT11_CIPHER_ALGORITHM_LIST_REVISION_1);

        case OID_DOT11_SUPPORTED_UNICAST_ALGORITHM_PAIR:
        case OID_DOT11_SUPPORTED_MULTICAST_ALGORITHM_PAIR:
            if (Adapter->Dot11.DesiredBssType == dot11_BSS_type_independent)
            {
                return VWifiReturnList(Request, IndependentPairs, RTL_NUMBER_OF(IndependentPairs),
                                       sizeof(DOT11_AUTH_CIPHER_PAIR), DOT11_AUTH_CIPHER_PAIR_LIST_REVISION_1);
            }
            return VWifiReturnList(Request, InfrastructurePairs, RTL_NUMBER_OF(InfrastructurePairs),
                                   sizeof(DOT11_AUTH_CIPHER_PAIR), DOT11_AUTH_CIPHER_PAIR_LIST_REVISION_1);

        case OID_DOT11_ACTIVE_PHY_LIST:
            Value = 0;
            return VWifiReturnList(Request, &Value, 1, sizeof(ULONG), DOT11_PHY_ID_LIST_REVISION_1);

        case OID_DOT11_STATISTICS:
            return VWifiQueryStationStatistics(Adapter, Request);

        case OID_DOT11_ENUM_ASSOCIATION_INFO:
            return VWifiQueryAssociation(Adapter, Request);

        case OID_DOT11_DATA_RATE_MAPPING_TABLE:
            return VWifiQueryRateTable(Request);

        case OID_DOT11_QOS_PARAMS:
        {
            DOT11_QOS_PARAMS Parameters;

            RtlZeroMemory(&Parameters, sizeof(Parameters));
            Parameters.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
            Parameters.Header.Revision = DOT11_QOS_PARAMS_REVISION_1;
            Parameters.Header.Size = sizeof(Parameters);
            return VWifiReturn(Request, &Parameters, sizeof(Parameters));
        }

        default:
            return NDIS_STATUS_NOT_SUPPORTED;
    }
}

NDIS_STATUS
VWifiStationSet(
    IN PVWIFI_ADAPTER Adapter,
    IN PNDIS_OID_REQUEST Request)
{
    NDIS_OID Oid = Request->DATA.SET_INFORMATION.Oid;
    PVOID Buffer = Request->DATA.SET_INFORMATION.InformationBuffer;
    ULONG Length = Request->DATA.SET_INFORMATION.InformationBufferLength;
    PDOT11_PHY_ID_LIST List = Buffer;
    ULONG Bytes;
    ULONG Index;

    for (Index = 0; Index < RTL_NUMBER_OF(Settings); Index++)
    {
        if (Settings[Index].Oid != Oid)
            continue;
        if (Length < Settings[Index].Size)
        {
            Request->DATA.SET_INFORMATION.BytesNeeded = Settings[Index].Size;
            return NDIS_STATUS_INVALID_LENGTH;
        }
        if (Oid == OID_DOT11_CURRENT_PHY_ID && *(PULONG)Buffer != 0)
            return NDIS_STATUS_INVALID_DATA;
        Adapter->Settings[Index] = Settings[Index].Size == sizeof(BOOLEAN) ? *(PBOOLEAN)Buffer != 0 : *(PULONG)Buffer;
        Request->DATA.SET_INFORMATION.BytesRead = Settings[Index].Size;
        return NDIS_STATUS_SUCCESS;
    }

    for (Index = 0; Index < RTL_NUMBER_OF(Lists); Index++)
    {
        if (Lists[Index].Oid != Oid)
            continue;
        if (Length < VWIFI_LIST_HEADER_LENGTH)
        {
            Request->DATA.SET_INFORMATION.BytesNeeded = VWIFI_LIST_HEADER_LENGTH;
            return NDIS_STATUS_INVALID_LENGTH;
        }
        if (List->uNumOfEntries > Lists[Index].Maximum)
            return NDIS_STATUS_INVALID_DATA;
        Bytes = List->uNumOfEntries * Lists[Index].EntrySize;
        if (Length - VWIFI_LIST_HEADER_LENGTH < Bytes)
        {
            Request->DATA.SET_INFORMATION.BytesNeeded = VWIFI_LIST_HEADER_LENGTH + Bytes;
            return NDIS_STATUS_INVALID_LENGTH;
        }
        ASSERT(Bytes <= VWIFI_LIST_BYTES);
        NdisAcquireSpinLock(&Adapter->Lock);
        Adapter->Lists[Index].Count = List->uNumOfEntries;
        RtlCopyMemory(Adapter->Lists[Index].Entries, List->dot11PhyId, Bytes);
        NdisReleaseSpinLock(&Adapter->Lock);
        Request->DATA.SET_INFORMATION.BytesRead = VWIFI_LIST_HEADER_LENGTH + Bytes;
        return NDIS_STATUS_SUCCESS;
    }

    switch (Oid)
    {
        case OID_DOT11_ASSOCIATION_PARAMS:
        case OID_DOT11_IBSS_PARAMS:
        case OID_DOT11_QOS_PARAMS:
        case OID_DOT11_PORT_STATE_NOTIFICATION:
            Request->DATA.SET_INFORMATION.BytesRead = Length;
            return NDIS_STATUS_SUCCESS;

        default:
            return NDIS_STATUS_NOT_SUPPORTED;
    }
}

NDIS_STATUS
VWifiSetNativeAttributes(
    IN PVWIFI_ADAPTER Adapter)
{
    NDIS_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES Native;
    DOT11_EXTSTA_ATTRIBUTES Station;
    PDOT11_PHY_ATTRIBUTES Phy;
    NDIS_STATUS Status;
    ULONG Index;

    Phy = VWifiAllocate(sizeof(*Phy));
    if (!Phy)
        return NDIS_STATUS_RESOURCES;
    RtlZeroMemory(Phy, sizeof(*Phy));
    Phy->Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Phy->Header.Revision = DOT11_PHY_ATTRIBUTES_REVISION_1;
    Phy->Header.Size = sizeof(*Phy);
    Phy->PhyType = dot11_phy_type_erp;
    Phy->bHardwarePhyState = TRUE;
    Phy->bSoftwarePhyState = TRUE;
    Phy->uMPDUMaxLength = VWIFI_MAX_FRAME_SIZE;
    Phy->TempType = dot11_temp_type_unknown;
    Phy->DiversitySupport = dot11_diversity_support_unknown;
    Phy->ERPAttributes.uHRCCAModeSupported = DOT11_HR_CCA_MODE_CS_ONLY;
    Phy->ERPAttributes.bShortSlotTimeOptionImplemented = TRUE;
    Phy->uNumberSupportedPowerLevels = 1;
    Phy->TxPowerLevels[0] = 50;
    Phy->uNumDataRateMappingEntries = RTL_NUMBER_OF(Rates);
    for (Index = 0; Index < RTL_NUMBER_OF(Rates); Index++)
    {
        Phy->DataRateMappingEntries[Index].ucDataRateIndex = Rates[Index];
        Phy->DataRateMappingEntries[Index].usDataRateValue = Rates[Index];
        Phy->SupportedDataRatesValue.ucSupportedTxDataRatesValue[Index] = Rates[Index];
        Phy->SupportedDataRatesValue.ucSupportedRxDataRatesValue[Index] = Rates[Index];
    }

    RtlZeroMemory(&Station, sizeof(Station));
    Station.Header.Type = NDIS_OBJECT_TYPE_DEFAULT;
    Station.Header.Revision = DOT11_EXTSTA_ATTRIBUTES_REVISION_1;
    Station.Header.Size = RTL_SIZEOF_THROUGH_FIELD(DOT11_EXTSTA_ATTRIBUTES, pAdhocSupportedMcastAlgoPairs);
    Station.uScanSSIDListSize = VWIFI_SCAN_SSID_LIST_SIZE;
    Station.uDesiredBSSIDListSize = 1;
    Station.uDesiredSSIDListSize = 1;
    Station.uExcludedMacAddressListSize = VWIFI_EXCLUDED_MAC_COUNT;
    Station.uPrivacyExemptionListSize = VWIFI_EXEMPTION_COUNT;
    Station.uKeyMappingTableSize = 32;
    Station.uDefaultKeyTableSize = 4;
    Station.uWEPKeyValueMaxLength = 13;
    Station.uPMKIDCacheSize = VWIFI_PMKID_COUNT;
    Station.uMaxNumPerSTADefaultKeyTables = 32;
    Station.uInfraNumSupportedUcastAlgoPairs = RTL_NUMBER_OF(InfrastructurePairs);
    Station.pInfraSupportedUcastAlgoPairs = InfrastructurePairs;
    Station.uInfraNumSupportedMcastAlgoPairs = RTL_NUMBER_OF(InfrastructurePairs);
    Station.pInfraSupportedMcastAlgoPairs = InfrastructurePairs;
    Station.uAdhocNumSupportedUcastAlgoPairs = RTL_NUMBER_OF(IndependentPairs);
    Station.pAdhocSupportedUcastAlgoPairs = IndependentPairs;
    Station.uAdhocNumSupportedMcastAlgoPairs = RTL_NUMBER_OF(IndependentPairs);
    Station.pAdhocSupportedMcastAlgoPairs = IndependentPairs;

    RtlZeroMemory(&Native, sizeof(Native));
    Native.Header.Type = NDIS_OBJECT_TYPE_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES;
    Native.Header.Revision = NDIS_MINIPORT_ADAPTER_802_11_ATTRIBUTES_REVISION_1;
    Native.Header.Size = NDIS_SIZEOF_MINIPORT_ADAPTER_NATIVE_802_11_ATTRIBUTES_REVISION_1;
    Native.OpModeCapability = DOT11_OPERATION_MODE_EXTENSIBLE_STATION;
    Native.NumOfTXBuffers = VWIFI_BUFFER_COUNT;
    Native.NumOfRXBuffers = VWIFI_BUFFER_COUNT;
    Native.NumSupportedPhys = 1;
    Native.SupportedPhyAttributes = Phy;
    Native.ExtSTAAttributes = &Station;

    Status = NdisMSetMiniportAttributes(Adapter->MiniportAdapterHandle, (PNDIS_MINIPORT_ADAPTER_ATTRIBUTES)&Native);
    VWifiFree(Phy);
    if (Status != NDIS_STATUS_SUCCESS)
        DPRINT1("VWIFI: SetMiniportAttributes(native 802.11) failed 0x%08X\n", Status);
    return Status;
}
