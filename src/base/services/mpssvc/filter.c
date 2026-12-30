/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Load firewall rules and translate them into WFP filters
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 */

#include <windows.h>
#include <sddl.h>
#include <initguid.h>
#include <fwpmu.h>
#include <fwpmk.h>
#include <ipifcons.h>

#include "mpssvc_policy.h"

/* Within the sublayer the first match decides, so a block rule wins over an allow rule */
#define MPS_WEIGHT_DEFAULT   0
#define MPS_WEIGHT_ALLOW     2
#define MPS_WEIGHT_BLOCK     3
#define MPS_WEIGHT_BLOCK_ALL 14
#define MPS_WEIGHT_LOOPBACK  15

/* ICMP4 has no layer for the type and the code of its own, they take the place of the ports */
#define MPS_CONDITION_ICMP_TYPE FWPM_CONDITION_IP_LOCAL_PORT
#define MPS_CONDITION_ICMP_CODE FWPM_CONDITION_IP_REMOTE_PORT

typedef struct _MPS_CONDITIONS
{
    UINT32 Count;
    UINT32 Limit;
    FWP_RANGE0 *Ranges;
    FWPM_FILTER_CONDITION0 *List;
} MPS_CONDITIONS;

static FWPM_FILTER_CONDITION0 *
MpsAddCondition(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ const GUID *Field,
    _In_ FWP_MATCH_TYPE Match,
    _In_ FWP_DATA_TYPE Type)
{
    FWPM_FILTER_CONDITION0 *Condition = &Conditions->List[Conditions->Count++];

    if (Conditions->Count > Conditions->Limit)
        RaiseException(STATUS_ARRAY_BOUNDS_EXCEEDED, EXCEPTION_NONCONTINUABLE, 0, NULL);
    ZeroMemory(Condition, sizeof(*Condition));
    Condition->fieldKey = *Field;
    Condition->matchType = Match;
    Condition->conditionValue.type = Type;
    return Condition;
}

static FWP_RANGE0 *
MpsAddRange(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ const GUID *Field,
    _In_ FWP_DATA_TYPE Type)
{
    FWPM_FILTER_CONDITION0 *Condition = MpsAddCondition(Conditions, Field, FWP_MATCH_RANGE, FWP_RANGE_TYPE);
    FWP_RANGE0 *Range = &Conditions->Ranges[Conditions->Count - 1];

    Range->valueLow.type = Type;
    Range->valueHigh.type = Type;
    Condition->conditionValue.rangeValue = Range;
    return Range;
}

static VOID
MpsAddPortConditions(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ const GUID *Field,
    _In_reads_(Count) const MPS_PORT_RANGE *Ports,
    _In_ UINT32 Count)
{
    FWP_RANGE0 *Range;
    UINT32 Index;

    for (Index = 0; Index < Count; Index++)
    {
        Range = MpsAddRange(Conditions, Field, FWP_UINT16);
        Range->valueLow.uint16 = Ports[Index].First;
        Range->valueHigh.uint16 = Ports[Index].Last;
    }
}

static UINT32
MpsAddAddressSet(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ const GUID *Field,
    _In_ BOOL Ipv6,
    _In_ const MPS_ADDRESSES *Addresses)
{
    UINT32 Count = Ipv6 ? Addresses->V6Count : Addresses->V4Count;
    FWP_RANGE0 *Range;
    UINT32 Index;

    for (Index = 0; Index < Count; Index++)
    {
        Range = MpsAddRange(Conditions, Field, Ipv6 ? FWP_BYTE_ARRAY16_TYPE : FWP_UINT32);
        if (Ipv6)
        {
            Range->valueLow.byteArray16 = (FWP_BYTE_ARRAY16 *)Addresses->V6[Index].First;
            Range->valueHigh.byteArray16 = (FWP_BYTE_ARRAY16 *)Addresses->V6[Index].Last;
        }
        else
        {
            Range->valueLow.uint32 = Addresses->V4[Index].First;
            Range->valueHigh.uint32 = Addresses->V4[Index].Last;
        }
    }
    return Count;
}

/* FALSE when the rule names addresses and none of them is of this family */
static BOOL
MpsAddAddressConditions(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ const GUID *Field,
    _In_ BOOL Ipv6,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ const MPS_ADDRESSES *Addresses)
{
    UINT32 Keywords = Ipv6 ? Addresses->V6Keywords : Addresses->V4Keywords;
    UINT32 Count, Keyword;

    if (Addresses->V4Count == 0 && Addresses->V6Count == 0 &&
        Addresses->V4Keywords == 0 && Addresses->V6Keywords == 0)
        return TRUE;

    Count = MpsAddAddressSet(Conditions, Field, Ipv6, Addresses);
    for (Keyword = 0; Network != NULL && Keyword < MpsAddressKeywordMax; Keyword++)
    {
        if (Keywords & (1u << Keyword))
            Count += MpsAddAddressSet(Conditions, Field, Ipv6, &Network->Sets[Keyword]);
    }
    return Count != 0;
}

static UINT32
MpsCountAddresses(
    _In_opt_ const MPS_NETWORK *Network,
    _In_ const MPS_ADDRESSES *Addresses)
{
    UINT32 Count = max(Addresses->V4Count, Addresses->V6Count);
    UINT32 Keyword;

    for (Keyword = 0; Network != NULL && Keyword < MpsAddressKeywordMax; Keyword++)
    {
        if ((Addresses->V4Keywords | Addresses->V6Keywords) & (1u << Keyword))
            Count += max(Network->Sets[Keyword].V4Count, Network->Sets[Keyword].V6Count);
    }
    return Count;
}

static VOID
MpsAddInterfaceTypes(
    _Inout_ MPS_CONDITIONS *Conditions,
    _In_ UINT32 InterfaceTypes)
{
    static const struct
    {
        UINT32 Flag;
        UINT32 Type;
    } Types[] =
    {
        { MPS_INTERFACE_LAN, IF_TYPE_ETHERNET_CSMACD },
        { MPS_INTERFACE_WIRELESS, IF_TYPE_IEEE80211 },
        { MPS_INTERFACE_REMOTE_ACCESS, IF_TYPE_PPP },
    };
    UINT32 Index;

    for (Index = 0; InterfaceTypes != 0 && Index < ARRAYSIZE(Types); Index++)
    {
        if (InterfaceTypes & Types[Index].Flag)
            MpsAddCondition(Conditions, &FWPM_CONDITION_INTERFACE_TYPE, FWP_MATCH_EQUAL, FWP_UINT32)
                ->conditionValue.uint32 = Types[Index].Type;
    }
}

static DWORD
MpsAddRuleFilters(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ const MPS_FIREWALL_RULE *Rule,
    _In_ BOOL Ipv6,
    _In_opt_ FWP_BYTE_BLOB *Application,
    _In_opt_ FWP_BYTE_BLOB *Users,
    _Inout_ MPS_CONDITIONS *Conditions)
{
    FWPM_FILTER0 Filter;
    UINT32 Index, Common;
    DWORD Error;
    UINT64 Id;

    if ((Rule->Protocol == IPPROTO_ICMP && Ipv6) || (Rule->Protocol == IPPROTO_ICMPV6 && !Ipv6))
        return ERROR_SUCCESS;

    Conditions->Count = 0;
    if (Rule->Protocol != 256)
        MpsAddCondition(Conditions, &FWPM_CONDITION_IP_PROTOCOL, FWP_MATCH_EQUAL, FWP_UINT8)
            ->conditionValue.uint8 = (UINT8)Rule->Protocol;
    if (Application != NULL)
        MpsAddCondition(Conditions, &FWPM_CONDITION_ALE_APP_ID, FWP_MATCH_EQUAL, FWP_BYTE_BLOB_TYPE)
            ->conditionValue.byteBlob = Application;
    if (Users != NULL)
        MpsAddCondition(Conditions, &FWPM_CONDITION_ALE_USER_ID, FWP_MATCH_EQUAL, FWP_SECURITY_DESCRIPTOR_TYPE)
            ->conditionValue.sd = Users;
    MpsAddInterfaceTypes(Conditions, Rule->InterfaceTypes);
    if (!MpsAddAddressConditions(Conditions, &FWPM_CONDITION_IP_LOCAL_ADDRESS, Ipv6, Network, &Rule->LocalAddresses) ||
        !MpsAddAddressConditions(Conditions, &FWPM_CONDITION_IP_REMOTE_ADDRESS, Ipv6, Network, &Rule->RemoteAddresses))
        return ERROR_SUCCESS;
    MpsAddPortConditions(Conditions, &FWPM_CONDITION_IP_LOCAL_PORT, Rule->LocalPorts, Rule->LocalPortCount);
    MpsAddPortConditions(Conditions, &FWPM_CONDITION_IP_REMOTE_PORT, Rule->RemotePorts, Rule->RemotePortCount);

    ZeroMemory(&Filter, sizeof(Filter));
    Filter.displayData.name = L"LiberNT firewall rule";
    if (Rule->Inbound)
        Filter.layerKey = Ipv6 ? FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6 : FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4;
    else
        Filter.layerKey = Ipv6 ? FWPM_LAYER_ALE_AUTH_CONNECT_V6 : FWPM_LAYER_ALE_AUTH_CONNECT_V4;
    Filter.subLayerKey = *SubLayerKey;
    Filter.action.type = Rule->Action == MpsRuleActionBlock ? FWP_ACTION_BLOCK : FWP_ACTION_PERMIT;
    Filter.weight.type = FWP_UINT8;
    Filter.weight.uint8 = Rule->Action == MpsRuleActionBlock ? MPS_WEIGHT_BLOCK : MPS_WEIGHT_ALLOW;
    Filter.filterCondition = Conditions->List;

    /* The alternatives of one field are one filter, but a type belongs to its code */
    Common = Conditions->Count;
    Index = 0;
    do
    {
        Conditions->Count = Common;
        if (Index < Rule->IcmpCount)
        {
            MpsAddCondition(Conditions, &MPS_CONDITION_ICMP_TYPE, FWP_MATCH_EQUAL, FWP_UINT16)
                ->conditionValue.uint16 = Rule->Icmp[Index].Type;
            if (!Rule->Icmp[Index].AnyCode)
                MpsAddCondition(Conditions, &MPS_CONDITION_ICMP_CODE, FWP_MATCH_EQUAL, FWP_UINT16)
                    ->conditionValue.uint16 = Rule->Icmp[Index].Code;
        }
        Filter.numFilterConditions = Conditions->Count;
        Error = FwpmFilterAdd0(Engine, &Filter, NULL, &Id);
    } while (Error == ERROR_SUCCESS && ++Index < Rule->IcmpCount);
    return Error;
}

DWORD
MpsApplyFirewallRule(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ const MPS_FIREWALL_RULE *Rule)
{
    WCHAR ServiceImage[MPS_MAX_APP_PATH];
    FWP_BYTE_BLOB Application = { 0 }, Users = { 0 };
    MPS_CONDITIONS Conditions = { 0 };
    PWSTR ApplicationId = NULL;
    PCWSTR Path;
    ULONG UsersSize = 0;
    DWORD Error;

    if (Engine == NULL || SubLayerKey == NULL || Rule == NULL)
        return ERROR_INVALID_PARAMETER;

    if (!Rule->Active || Rule->NeverApplies ||
        (Network != NULL && (Rule->ProfileMask & Network->Profiles) == 0))
        return ERROR_SUCCESS;

    if (Rule->Unsupported)
        return ERROR_NOT_SUPPORTED;

    /* TODO: a service in a shared host process gives its rule to the whole process, tokens have no service SID */
    Path = Rule->HasApplication ? Rule->Application : NULL;
    if (Rule->Service[0] != UNICODE_NULL)
    {
        if (!MpsGetServiceImage(Rule->Service, ServiceImage, ARRAYSIZE(ServiceImage)))
            return ERROR_SUCCESS;
        Path = ServiceImage;
    }
    if (Path != NULL)
    {
        Error = MpsGetApplicationId(Path, &ApplicationId);
        if (Error != ERROR_SUCCESS)
            return Error == ERROR_NOT_ENOUGH_MEMORY ? Error : ERROR_NOT_SUPPORTED;
        Application.data = (UINT8 *)ApplicationId;
        Application.size = (UINT32)(wcslen(ApplicationId) + 1) * sizeof(WCHAR);
    }
    if (Rule->Users[0] != UNICODE_NULL &&
        !ConvertStringSecurityDescriptorToSecurityDescriptorW(Rule->Users, SDDL_REVISION_1,
                                                              (PSECURITY_DESCRIPTOR *)&Users.data, &UsersSize))
    {
        HeapFree(GetProcessHeap(), 0, ApplicationId);
        return ERROR_NOT_SUPPORTED;
    }
    Users.size = UsersSize;

    Conditions.Limit = 8 + Rule->LocalPortCount + Rule->RemotePortCount +
                       MpsCountAddresses(Network, &Rule->LocalAddresses) +
                       MpsCountAddresses(Network, &Rule->RemoteAddresses);
    Conditions.List = HeapAlloc(GetProcessHeap(), 0, Conditions.Limit * sizeof(*Conditions.List));
    Conditions.Ranges = HeapAlloc(GetProcessHeap(), 0, Conditions.Limit * sizeof(*Conditions.Ranges));
    Error = ERROR_NOT_ENOUGH_MEMORY;
    if (Conditions.List != NULL && Conditions.Ranges != NULL)
    {
        Error = MpsAddRuleFilters(Engine, SubLayerKey, Network, Rule, FALSE, ApplicationId ? &Application : NULL,
                                  Users.data ? &Users : NULL, &Conditions);
        if (Error == ERROR_SUCCESS)
            Error = MpsAddRuleFilters(Engine, SubLayerKey, Network, Rule, TRUE, ApplicationId ? &Application : NULL,
                                      Users.data ? &Users : NULL, &Conditions);
    }

    HeapFree(GetProcessHeap(), 0, Conditions.Ranges);
    HeapFree(GetProcessHeap(), 0, Conditions.List);
    HeapFree(GetProcessHeap(), 0, ApplicationId);
    LocalFree(Users.data);
    return Error;
}

DWORD
MpsAddFirewallSubLayer(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey)
{
    FWPM_SUBLAYER0 SubLayer;
    DWORD Error;

    if (Engine == NULL || SubLayerKey == NULL)
        return ERROR_INVALID_PARAMETER;

    ZeroMemory(&SubLayer, sizeof(SubLayer));
    SubLayer.subLayerKey = *SubLayerKey;
    SubLayer.displayData.name = L"Windows Defender Firewall Sublayer";
    SubLayer.weight = 0x8000;
    Error = FwpmSubLayerAdd0(Engine, &SubLayer, NULL);
    if (Error == (DWORD)FWP_E_ALREADY_EXISTS)
        Error = ERROR_SUCCESS;

    return Error;
}

static DWORD
MpsAddPlainFilter(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_ PCWSTR Name,
    _In_ const GUID *Layer,
    _In_ UINT8 Weight,
    _In_ FWP_ACTION_TYPE Action,
    _In_opt_ const GUID *Callout,
    _In_ FWP_MATCH_TYPE LoopbackMatch)
{
    FWPM_FILTER_CONDITION0 Condition;
    FWPM_FILTER0 Filter;
    UINT64 Id;

    ZeroMemory(&Condition, sizeof(Condition));
    Condition.fieldKey = FWPM_CONDITION_FLAGS;
    Condition.matchType = LoopbackMatch;
    Condition.conditionValue.type = FWP_UINT32;
    Condition.conditionValue.uint32 = FWP_CONDITION_FLAG_IS_LOOPBACK;

    ZeroMemory(&Filter, sizeof(Filter));
    Filter.displayData.name = (PWSTR)Name;
    Filter.layerKey = *Layer;
    Filter.subLayerKey = *SubLayerKey;
    Filter.action.type = Action;
    if (Callout != NULL)
        Filter.action.calloutKey = *Callout;
    Filter.weight.type = FWP_UINT8;
    Filter.weight.uint8 = Weight;
    Filter.numFilterConditions = 1;
    Filter.filterCondition = &Condition;
    return FwpmFilterAdd0(Engine, &Filter, NULL, &Id);
}

DWORD
MpsAddDefaultFilters(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_ const MPS_SETTINGS *Settings)
{
    static const struct
    {
        const GUID *Accept;
        const GUID *Connect;
        const GUID *Discard;
        const GUID *SilentDrop;
    } Families[] =
    {
        { &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4, &FWPM_LAYER_ALE_AUTH_CONNECT_V4,
          &FWPM_LAYER_INBOUND_TRANSPORT_V4_DISCARD, &FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V4_SILENT_DROP },
        { &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6, &FWPM_LAYER_ALE_AUTH_CONNECT_V6,
          &FWPM_LAYER_INBOUND_TRANSPORT_V6_DISCARD, &FWPM_CALLOUT_WFP_TRANSPORT_LAYER_V6_SILENT_DROP },
    };
    DWORD Error = ERROR_SUCCESS;
    UINT32 Index;

    if (Engine == NULL || SubLayerKey == NULL || Settings == NULL)
        return ERROR_INVALID_PARAMETER;

    for (Index = 0; Error == ERROR_SUCCESS && Settings->Enabled && Index < ARRAYSIZE(Families); Index++)
    {
        Error = MpsAddPlainFilter(Engine, SubLayerKey, L"LiberNT firewall loopback", Families[Index].Connect,
                                  MPS_WEIGHT_LOOPBACK, FWP_ACTION_PERMIT, NULL, FWP_MATCH_FLAGS_ALL_SET);
        if (Error == ERROR_SUCCESS)
            Error = MpsAddPlainFilter(Engine, SubLayerKey, L"LiberNT firewall loopback", Families[Index].Accept,
                                      MPS_WEIGHT_LOOPBACK, FWP_ACTION_PERMIT, NULL, FWP_MATCH_FLAGS_ALL_SET);
        if (Error == ERROR_SUCCESS && (Settings->BlockAllInbound || Settings->DefaultInboundBlock))
            Error = MpsAddPlainFilter(Engine, SubLayerKey, L"LiberNT firewall inbound default", Families[Index].Accept,
                                      Settings->BlockAllInbound ? MPS_WEIGHT_BLOCK_ALL : MPS_WEIGHT_DEFAULT,
                                      FWP_ACTION_BLOCK, NULL, FWP_MATCH_FLAGS_NONE_SET);
        if (Error == ERROR_SUCCESS && Settings->DefaultOutboundBlock)
            Error = MpsAddPlainFilter(Engine, SubLayerKey, L"LiberNT firewall outbound default", Families[Index].Connect,
                                      MPS_WEIGHT_DEFAULT, FWP_ACTION_BLOCK, NULL, FWP_MATCH_FLAGS_NONE_SET);
        if (Error == ERROR_SUCCESS && Settings->Stealth)
            Error = MpsAddPlainFilter(Engine, SubLayerKey, L"LiberNT firewall closed ports", Families[Index].Discard,
                                      MPS_WEIGHT_DEFAULT, FWP_ACTION_CALLOUT_TERMINATING, Families[Index].SilentDrop,
                                      FWP_MATCH_FLAGS_NONE_SET);
    }
    return Error;
}

typedef BOOL (*PMPS_RULE_CALLBACK)(_In_ const MPS_FIREWALL_RULE *Rule, _Inout_ PVOID Context);

/* Stops when the callback returns FALSE */
static DWORD
MpsEnumerateRules(
    _In_ HKEY Key,
    _In_ PMPS_RULE_CALLBACK Callback,
    _Inout_ PVOID Context)
{
    DWORD Index, NameLength, DataSize, Type, Error = ERROR_SUCCESS;
    MPS_FIREWALL_RULE *Rule;
    WCHAR *Name, *Text;
    SIZE_T Length;

    Name = HeapAlloc(GetProcessHeap(), 0, MPS_MAX_RULE_CHARS * sizeof(WCHAR));
    Text = HeapAlloc(GetProcessHeap(), 0, (MPS_MAX_RULE_CHARS + 1) * sizeof(WCHAR));
    Rule = HeapAlloc(GetProcessHeap(), 0, sizeof(*Rule));
    if (Name == NULL || Text == NULL || Rule == NULL)
        Error = ERROR_NOT_ENOUGH_MEMORY;

    for (Index = 0; Error == ERROR_SUCCESS; Index++)
    {
        NameLength = MPS_MAX_RULE_CHARS;
        DataSize = (MPS_MAX_RULE_CHARS + 1) * sizeof(WCHAR);
        Error = RegEnumValueW(Key, Index, Name, &NameLength, NULL, &Type, (LPBYTE)Text, &DataSize);
        if (Error == ERROR_MORE_DATA)
        {
            Error = ERROR_SUCCESS;
            continue;
        }
        if (Error != ERROR_SUCCESS || Type != REG_SZ || DataSize < sizeof(WCHAR) || DataSize % sizeof(WCHAR) != 0)
            continue;

        Length = DataSize / sizeof(WCHAR) - 1;
        if (Text[Length] != UNICODE_NULL || wcslen(Text) != Length)
            continue;
        if (MpsParseFirewallRule(Text, Length, Rule) == ERROR_SUCCESS && !Callback(Rule, Context))
            break;
    }
    if (Error == ERROR_NO_MORE_ITEMS)
        Error = ERROR_SUCCESS;

    HeapFree(GetProcessHeap(), 0, Rule);
    HeapFree(GetProcessHeap(), 0, Text);
    HeapFree(GetProcessHeap(), 0, Name);
    return Error;
}

typedef struct _MPS_LOAD
{
    HANDLE Engine;
    const GUID *SubLayerKey;
    const MPS_NETWORK *Network;
    DWORD Error;
} MPS_LOAD;

/* A rule the engine refuses must not take the other rules with it */
static BOOL
MpsLoadRule(
    _In_ const MPS_FIREWALL_RULE *Rule,
    _Inout_ PVOID Context)
{
    MPS_LOAD *Load = Context;
    DWORD Error = MpsApplyFirewallRule(Load->Engine, Load->SubLayerKey, Load->Network, Rule);

    if (Error == ERROR_NOT_ENOUGH_MEMORY || Error == ERROR_OUTOFMEMORY || Error == ERROR_NO_SYSTEM_RESOURCES)
        Load->Error = Error;
    return Load->Error == ERROR_SUCCESS;
}

DWORD
MpsLoadFirewallRulesFromKey(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ HKEY Key)
{
    MPS_LOAD Load = { Engine, SubLayerKey, Network, ERROR_SUCCESS };
    DWORD Error;

    if (Engine == NULL || SubLayerKey == NULL || Key == NULL)
        return ERROR_INVALID_PARAMETER;

    Error = FwpmTransactionBegin0(Engine, 0);
    if (Error != ERROR_SUCCESS)
        return Error;
    Error = MpsEnumerateRules(Key, MpsLoadRule, &Load);
    if (Error == ERROR_SUCCESS)
        Error = Load.Error;
    if (Error == ERROR_SUCCESS)
        Error = FwpmTransactionCommit0(Engine);
    if (Error != ERROR_SUCCESS)
        FwpmTransactionAbort0(Engine);
    return Error;
}

typedef struct _MPS_FIND
{
    UINT32 Profiles;
    PCWSTR ApplicationId;
    BOOL Found;
} MPS_FIND;

static BOOL
MpsFindApplication(
    _In_ const MPS_FIREWALL_RULE *Rule,
    _Inout_ PVOID Context)
{
    MPS_FIND *Find = Context;
    PWSTR ApplicationId;

    if (!Rule->Inbound || !Rule->HasApplication || (Rule->ProfileMask & Find->Profiles) == 0 ||
        MpsGetApplicationId(Rule->Application, &ApplicationId) != ERROR_SUCCESS)
        return TRUE;
    Find->Found = wcscmp(ApplicationId, Find->ApplicationId) == 0;
    HeapFree(GetProcessHeap(), 0, ApplicationId);
    return !Find->Found;
}

BOOL
MpsKeyNamesApplication(
    _In_ HKEY Key,
    _In_ UINT32 Profiles,
    _In_ PCWSTR ApplicationId)
{
    MPS_FIND Find = { Profiles, ApplicationId, FALSE };

    return MpsEnumerateRules(Key, MpsFindApplication, &Find) == ERROR_SUCCESS && Find.Found;
}
