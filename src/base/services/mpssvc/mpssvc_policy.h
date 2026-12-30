/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Firewall policy rule and WFP translation interface
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 */

#pragma once

#include <windows.h>

#define MPS_MAX_RULE_CHARS 16384
#define MPS_MAX_PORTS 64
#define MPS_MAX_APP_PATH 1024
#define MPS_MAX_ADDRESSES 128
#define MPS_MAX_ICMP 32
#define MPS_MAX_SERVICE 256
#define MPS_MAX_SDDL 1024

#define MPS_PROFILE_DOMAIN  0x1
#define MPS_PROFILE_PRIVATE 0x2
#define MPS_PROFILE_PUBLIC  0x4
#define MPS_PROFILE_ALL     0x7

#define MPS_INTERFACE_LAN           0x1
#define MPS_INTERFACE_WIRELESS      0x2
#define MPS_INTERFACE_REMOTE_ACCESS 0x4

typedef enum _MPS_ADDRESS_KEYWORD
{
    MpsAddressLocalSubnet,
    MpsAddressDns,
    MpsAddressDhcp,
    MpsAddressWins,
    MpsAddressDefaultGateway,
    MpsAddressKeywordMax
} MPS_ADDRESS_KEYWORD;

typedef struct _MPS_PORT_RANGE
{
    USHORT First;
    USHORT Last;
} MPS_PORT_RANGE;

/* Host byte order */
typedef struct _MPS_V4_RANGE
{
    UINT32 First;
    UINT32 Last;
} MPS_V4_RANGE;

/* Network byte order */
typedef struct _MPS_V6_RANGE
{
    UCHAR First[16];
    UCHAR Last[16];
} MPS_V6_RANGE;

/* The keyword masks have one bit per MPS_ADDRESS_KEYWORD */
typedef struct _MPS_ADDRESSES
{
    UINT32 V4Count;
    UINT32 V6Count;
    UINT32 V4Keywords;
    UINT32 V6Keywords;
    MPS_V4_RANGE V4[MPS_MAX_ADDRESSES];
    MPS_V6_RANGE V6[MPS_MAX_ADDRESSES];
} MPS_ADDRESSES;

typedef struct _MPS_ICMP
{
    UINT8 Type;
    UINT8 Code;
    BOOLEAN AnyCode;
} MPS_ICMP;

typedef enum _MPS_RULE_ACTION
{
    MpsRuleActionAllow,
    MpsRuleActionBlock,
    MpsRuleActionBypass
} MPS_RULE_ACTION;

/* NeverApplies is set when a condition of the rule cannot be true on this system,
   Unsupported when it could be but is not implemented. */
typedef struct _MPS_FIREWALL_RULE
{
    BOOL Active;
    BOOL Inbound;
    BOOL HasAction;
    BOOL HasDirection;
    BOOL HasActive;
    BOOL HasProtocol;
    BOOL HasProfile;
    BOOL HasApplication;
    BOOL HasService;
    BOOL NeverApplies;
    BOOL Unsupported;
    BOOL PlatformOrLater;
    BOOL DynamicRpc;
    MPS_RULE_ACTION Action;
    UINT32 Protocol;
    UINT32 ProfileMask;
    UINT32 InterfaceTypes;
    UINT32 PlatformMajor;
    UINT32 PlatformMinor;
    MPS_ADDRESSES LocalAddresses;
    MPS_ADDRESSES RemoteAddresses;
    UINT32 LocalPortCount;
    UINT32 RemotePortCount;
    UINT32 IcmpCount;
    MPS_PORT_RANGE LocalPorts[MPS_MAX_PORTS];
    MPS_PORT_RANGE RemotePorts[MPS_MAX_PORTS];
    MPS_ICMP Icmp[MPS_MAX_ICMP];
    WCHAR Application[MPS_MAX_APP_PATH];
    WCHAR Service[MPS_MAX_SERVICE];
    WCHAR Users[MPS_MAX_SDDL];
} MPS_FIREWALL_RULE;

/* What the address keywords stand for right now */
typedef struct _MPS_NETWORK
{
    UINT32 Profiles;
    MPS_ADDRESSES Sets[MpsAddressKeywordMax];
} MPS_NETWORK;

typedef struct _MPS_SETTINGS
{
    BOOL Enabled;
    BOOL BlockAllInbound;
    BOOL DefaultInboundBlock;
    BOOL DefaultOutboundBlock;
    BOOL Notify;
    BOOL Stealth;
} MPS_SETTINGS;

DWORD
MpsParseFirewallRule(
    _In_reads_(TextLength) PCWSTR Text,
    _In_ SIZE_T TextLength,
    _Out_ MPS_FIREWALL_RULE *Rule);

BOOL
MpsAddV4Subnet(
    _Inout_ MPS_ADDRESSES *Addresses,
    _In_ UINT32 Address,
    _In_ UINT32 PrefixLength);

BOOL
MpsAddV6Subnet(
    _Inout_ MPS_ADDRESSES *Addresses,
    _In_reads_(16) const UCHAR *Address,
    _In_ UINT32 PrefixLength);

DWORD
MpsQueryNetwork(
    _In_ UINT32 Profiles,
    _Out_ MPS_NETWORK *Network);

VOID
MpsReadSettings(
    _In_ UINT32 Profiles,
    _Out_ MPS_SETTINGS *Settings);

/* Free the identifier with HeapFree */
DWORD
MpsGetApplicationId(
    _In_ PCWSTR Path,
    _Outptr_ PWSTR *ApplicationId);

BOOL
MpsGetDosPath(
    _In_ PCWSTR ApplicationId,
    _Out_writes_(Length) PWSTR Path,
    _In_ DWORD Length);

/* The program that hosts a service, FALSE when there is no such service */
BOOL
MpsGetServiceImage(
    _In_ PCWSTR Service,
    _Out_writes_(Length) PWSTR Image,
    _In_ DWORD Length);

/* A network of NULL applies the rule in every profile, and its address keywords match nothing. */
DWORD
MpsApplyFirewallRule(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ const MPS_FIREWALL_RULE *Rule);

DWORD
MpsAddFirewallSubLayer(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey);

DWORD
MpsAddDefaultFilters(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_ const MPS_SETTINGS *Settings);

DWORD
MpsLoadFirewallRulesFromKey(
    _In_ HANDLE Engine,
    _In_ const GUID *SubLayerKey,
    _In_opt_ const MPS_NETWORK *Network,
    _In_ HKEY Key);

/* Whether an inbound rule names the program, whatever it says about it */
BOOL
MpsKeyNamesApplication(
    _In_ HKEY Key,
    _In_ UINT32 Profiles,
    _In_ PCWSTR ApplicationId);
