/*
 * PROJECT:     LiberNT API Tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Tests Windows Firewall policy rule parsing and WFP enforcement
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 */

#include <apitest.h>
#include <winsock2.h>
#include <rpc.h>
#include <fwpmu.h>
#include <fwpmk.h>

#include "mpssvc_policy.h"

static const GUID TestSubLayer =
    { 0xf57ffe69, 0xe542, 0x42e8, { 0xa6, 0xfe, 0x91, 0xe2, 0xd3, 0x48, 0x20, 0x68 } };

static DWORD
ParseRule(
    _In_ PCWSTR Text,
    _Out_ MPS_FIREWALL_RULE *Rule)
{
    return MpsParseFirewallRule(Text, wcslen(Text), Rule);
}

static HANDLE
OpenEngine(
    _In_ UINT32 Flags)
{
    FWPM_SESSION0 Session;
    HANDLE Engine = NULL;
    DWORD Error;

    ZeroMemory(&Session, sizeof(Session));
    Session.flags = Flags;
    Error = FwpmEngineOpen0(NULL, RPC_C_AUTHN_WINNT, NULL, &Session, &Engine);
    ok(Error == ERROR_SUCCESS, "FwpmEngineOpen0(0x%x) returned %lu\n", Flags, Error);
    return Error == ERROR_SUCCESS ? Engine : NULL;
}

static VOID
SetPortRule(
    _In_ HKEY Key,
    _In_ PCWSTR Name,
    _In_ PCWSTR Format,
    _In_ USHORT Port)
{
    WCHAR Text[256];
    DWORD Error;

    _snwprintf(Text, ARRAYSIZE(Text), Format, Port);
    Text[ARRAYSIZE(Text) - 1] = UNICODE_NULL;
    Error = RegSetValueExW(Key, Name, 0, REG_SZ, (const BYTE *)Text,
                           (DWORD)(wcslen(Text) + 1) * sizeof(WCHAR));
    ok(Error == ERROR_SUCCESS, "RegSetValueExW(%ls) returned %lu\n", Name, Error);
}

static DWORD
ApplyRule(
    _In_ HANDLE Engine,
    _In_ PCWSTR Text)
{
    static MPS_FIREWALL_RULE Rule;
    DWORD Error;

    Error = ParseRule(Text, &Rule);
    ok(Error == ERROR_SUCCESS, "Failed to parse %ls: %lu\n", Text, Error);
    if (Error != ERROR_SUCCESS)
        return Error;
    return MpsApplyFirewallRule(Engine, &TestSubLayer, NULL, &Rule);
}

static BOOL
ConnectLoopback(
    _In_ SOCKET Listener,
    _In_ USHORT Port,
    _Out_ int *WsaError)
{
    struct sockaddr_in Remote;
    struct timeval Timeout = { 3, 0 };
    SOCKET Client, Server;
    fd_set Set;
    int Result;

    Client = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ZeroMemory(&Remote, sizeof(Remote));
    Remote.sin_family = AF_INET;
    Remote.sin_port = htons(Port);
    Remote.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Result = connect(Client, (struct sockaddr *)&Remote, sizeof(Remote));
    *WsaError = Result == 0 ? 0 : WSAGetLastError();
    closesocket(Client);

    if (Result != 0)
        return FALSE;

    FD_ZERO(&Set);
    FD_SET(Listener, &Set);
    if (select(0, &Set, NULL, NULL, &Timeout) == 1)
    {
        Server = accept(Listener, NULL, NULL);
        if (Server != INVALID_SOCKET)
            closesocket(Server);
    }
    return TRUE;
}

static VOID
TestGrammar(VOID)
{
    static MPS_FIREWALL_RULE Rule;
    static const UCHAR Low[16] = { 0xfe, 0x80 }, First[16] = { 0x20, 1, 0xd, 0xb8, [15] = 1 };
    static const UCHAR High[16] = { 0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff };
    static const UCHAR Mapped[16] = { [10] = 0xff, [11] = 0xff, [12] = 10, [15] = 7 };
    static const PCWSTR Bad[] =
    {
        L"v2.10|Action=Allow|Dir=In|RA6=fe80::1::2|",
        L"v2.10|Action=Allow|Dir=In|RA6=1:2:3:4:5:6:7|",
        L"v2.10|Action=Allow|Dir=In|RA6=1:2:3:4:5:6:7:8:9|",
        L"v2.10|Action=Allow|Dir=In|RA6=1:2:3:4:5:6:7:|",
        L"v2.10|Action=Allow|Dir=In|RA6=12345::|",
        L"v2.10|Action=Allow|Dir=In|RA6=fe80::/129|",
        L"v2.10|Action=Allow|Dir=In|RA6=fe80::2-fe80::1|",
        L"v2.10|Action=Allow|Dir=In|RA4=10.0.0.2-10.0.0.1|",
        L"v2.10|Action=Allow|Dir=In|RA4=10.0.0.0/33|",
        L"v2.10|Action=Allow|Dir=In|RA4=10.0.0.0/255.0.255.0|",
        L"v2.10|Action=Allow|Dir=In|Protocol=6|ICMP4=8:*|",
        L"v2.10|Action=Allow|Dir=In|Protocol=1|ICMP6=8:*|",
        L"v2.10|Action=Allow|Dir=In|Protocol=1|ICMP4=8|",
        L"v2.10|Action=Allow|Dir=In|Protocol=1|ICMP4=256:0|",
        L"v2.10|Action=Allow|Dir=In|IFType=Cable|",
        L"v2.10|Action=Allow|Dir=In|Platform=2:6|",
    };
    ULONG Index;

    ok(ParseRule(L"v2.10|Action=Allow|Dir=In|RA6=fe80::/64|RA6=2001:db8::1|RA6=::ffff:10.0.0.7|RA6=::|RA6=LocalSubnet|",
                 &Rule) == ERROR_SUCCESS, "IPv6 addresses were refused\n");
    ok(Rule.RemoteAddresses.V6Count == 4 && Rule.RemoteAddresses.V4Count == 0 && !Rule.RemoteAddresses.V4Keywords,
       "Got %u addresses\n", Rule.RemoteAddresses.V6Count);
    ok(!memcmp(Rule.RemoteAddresses.V6[0].First, Low, 16) && !memcmp(Rule.RemoteAddresses.V6[0].Last, High, 16),
       "fe80::/64 was not parsed\n");
    ok(!memcmp(Rule.RemoteAddresses.V6[1].First, First, 16) && !memcmp(Rule.RemoteAddresses.V6[1].Last, First, 16),
       "2001:db8::1 was not parsed\n");
    ok(!memcmp(Rule.RemoteAddresses.V6[2].First, Mapped, 16), "::ffff:10.0.0.7 was not parsed\n");
    ok(Rule.RemoteAddresses.V6Keywords == 1u << MpsAddressLocalSubnet, "LocalSubnet was not parsed\n");

    ok(ParseRule(L"V2.0|Action=Allow|Dir=In|Protocol=1|ICMP4=8:*|ICMP4=3:4|", &Rule) == ERROR_SUCCESS,
       "ICMP types were refused\n");
    ok(Rule.IcmpCount == 2 && Rule.Icmp[0].Type == 8 && Rule.Icmp[0].AnyCode && Rule.Icmp[1].Type == 3 &&
       Rule.Icmp[1].Code == 4 && !Rule.Icmp[1].AnyCode, "ICMP types were not parsed\n");

    ok(ParseRule(L"v2.10|Action=Allow|Dir=In|Platform=2:6:2|Platform2=GTEQ|", &Rule) == ERROR_SUCCESS &&
       !Rule.NeverApplies, "A rule for Windows 8 and later does not apply\n");
    ok(ParseRule(L"v2.10|Action=Allow|Dir=In|Platform=2:6:1|", &Rule) == ERROR_SUCCESS && Rule.NeverApplies,
       "A rule for Windows 7 alone applies\n");
    ok(ParseRule(L"v2.10|Action=Allow|Dir=In|PFN=Some.Package_123|", &Rule) == ERROR_SUCCESS && Rule.NeverApplies,
       "A rule for a package applies to every program\n");
    ok(ParseRule(L"v2.10|Action=Allow|Dir=In|Protocol=6|LPORT=80|Edge=TRUE|Defer=App|", &Rule) == ERROR_SUCCESS &&
       Rule.LocalPortCount == 1 && !Rule.Unsupported && !Rule.NeverApplies, "Edge or Defer disabled a rule\n");

    for (Index = 0; Index < ARRAYSIZE(Bad); Index++)
        ok(ParseRule(Bad[Index], &Rule) == ERROR_INVALID_DATA, "Accepted %ls\n", Bad[Index]);
}

static ULONG
CountFilters(
    _In_ HANDLE Engine,
    _In_ const GUID *Layer)
{
    FWPM_FILTER_ENUM_TEMPLATE0 Template = { 0 };
    FWPM_FILTER0 **Filters;
    HANDLE Enumerator;
    UINT32 Count, Index;
    ULONG Found = 0;
    DWORD Error;

    Template.layerKey = *Layer;
    Template.enumType = FWP_FILTER_ENUM_OVERLAPPING;
    Template.actionMask = 0xFFFFFFFF;
    Error = FwpmFilterCreateEnumHandle0(Engine, &Template, &Enumerator);
    ok(Error == ERROR_SUCCESS, "FwpmFilterCreateEnumHandle0 returned %lu\n", Error);
    if (Error != ERROR_SUCCESS)
        return 0;
    Error = FwpmFilterEnum0(Engine, Enumerator, 1000, &Filters, &Count);
    ok(Error == ERROR_SUCCESS, "FwpmFilterEnum0 returned %lu\n", Error);
    if (Error == ERROR_SUCCESS)
    {
        for (Index = 0; Index < Count; Index++)
            Found += !!IsEqualGUID(&Filters[Index]->subLayerKey, &TestSubLayer);
        FwpmFreeMemory0((void **)&Filters);
    }
    FwpmFilterDestroyEnumHandle0(Engine, Enumerator);
    return Found;
}

/* The number of filters a rule makes at the IPv4 and the IPv6 layer */
static VOID
TestApplied(
    _In_ HANDLE Engine)
{
    static const struct
    {
        PCWSTR Text;
        ULONG V4, V6;
    } Rules[] =
    {
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=1|LPort=2|RPort=3|RPort=4|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=10.0.0.1|", 1, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA6=fe80::/64|", 0, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=10.0.0.1|RA6=fe80::/64|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=10.0.0.1|LA6=fe80::/64|", 0, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=1|ICMP4=8:*|ICMP4=3:4|", 2, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=58|ICMP6=128:*|", 0, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=LocalSubnet|", 1, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=LocalSubnet|RA6=LocalSubnet|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=DNS|", 0, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Profile=Public|", 0, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Profile=Private|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|App=System|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|App=C:\\there is\\no such program.exe|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|App=C:\\a.exe|Svc=NoSuchService|", 0, 0 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|App=%SystemRoot%\\system32\\svchost.exe|Svc=Dhcp|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|LUAuth=O:LSD:(A;;CC;;;WD)|", 1, 1 },
        { L"v2.10|Action=Allow|Active=TRUE|Dir=In|Security=Authenticate|", 0, 0 },
        { L"v2.10|Action=Allow|Active=FALSE|Dir=In|", 0, 0 },
    };
    static const UCHAR LinkLocal[16] = { 0xfe, 0x80 };
    static MPS_FIREWALL_RULE Rule;
    static MPS_NETWORK Network;
    ULONG Index, V4, V6, Before4, Before6;
    DWORD Error;

    Network.Profiles = MPS_PROFILE_PRIVATE;
    ok(MpsAddV4Subnet(&Network.Sets[MpsAddressLocalSubnet], 0x0A090002, 24), "MpsAddV4Subnet failed\n");
    ok(MpsAddV6Subnet(&Network.Sets[MpsAddressLocalSubnet], LinkLocal, 64), "MpsAddV6Subnet failed\n");
    for (Index = 0; Index < ARRAYSIZE(Rules); Index++)
    {
        Before4 = CountFilters(Engine, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4);
        Before6 = CountFilters(Engine, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6);
        ok(ParseRule(Rules[Index].Text, &Rule) == ERROR_SUCCESS, "Failed to parse %ls\n", Rules[Index].Text);
        Error = MpsApplyFirewallRule(Engine, &TestSubLayer, &Network, &Rule);
        V4 = CountFilters(Engine, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V4) - Before4;
        V6 = CountFilters(Engine, &FWPM_LAYER_ALE_AUTH_RECV_ACCEPT_V6) - Before6;
        ok(Error == ERROR_SUCCESS && V4 == Rules[Index].V4 && V6 == Rules[Index].V6,
           "Error 0x%lx, %lu and %lu filters for %ls\n", Error, V4, V6, Rules[Index].Text);
    }
}

START_TEST(mpssvc)
{
    static const WCHAR Supported[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=6|"
        L"Profile=Domain|Profile=Private|Profile=Public|"
        L"LPort=80|LPort2_10=443-445|RPort=50000|Name=web|";
    static const WCHAR Inactive[] = L"v2.10|Action=Allow|Dir=Out|";
    static const WCHAR PartialProfile[] =
        L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=17|Profile=Public|";
    static const WCHAR DocumentedExample[] =
        L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|"
        L"Profile=Public|LPort=RPC|RPort=49000|"
        L"LA4=192.168.1.0/255.255.255.0|RA4=LocalSubnet|"
        L"RA6=LocalSubnet|App=c:\\\\path\\\\foo.exe|"
        L"Name=Firewall Rule Test|Security=Authenticate|Security2_9=An-NoEncap|";
    static const WCHAR DuplicateAction[] =
        L"v2.10|Action=Allow|Action=Block|Dir=In|";
    static const WCHAR PortWithoutProtocol[] = L"v2.10|Action=Block|Dir=In|LPort=80|";
    static const WCHAR BadPortRange[] =
        L"v2.10|Action=Block|Dir=In|Protocol=6|LPort=65535-65536|";
    static const WCHAR MissingDelimiter[] = L"v2.10|Action=Block|Dir=In";
    static const WCHAR AllowRule[] =
        L"v2.10|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|"
        L"Profile=Domain|Profile=Private|Profile=Public|RPort=9|";
    static const WCHAR ByPassRule[] =
        L"v2.10|Action=ByPass|Dir=In|";
    static const WCHAR ExplicitFalse[] =
        L"v2.10|Action=Block|Active=FALSE|Dir=In|";
    static const WCHAR UdpRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=17|"
        L"Profile=Domain|Profile=Private|Profile=Public|LPort=5353|";
    static const WCHAR SvcWildcard[] =
        L"v2.10|Action=Allow|Dir=In|Svc=*|";
    static const WCHAR SvcSpecific[] =
        L"v2.10|Action=Allow|Dir=In|Svc=dnscache|";
    static const WCHAR PortKeywordRpc[] =
        L"v2.10|Action=Allow|Dir=In|Protocol=6|LPort=RPC|";
    static const WCHAR BadVersion[] = L"v1.10|Action=Allow|Dir=In|";
    static const WCHAR NoVersion[] = L"Action=Allow|Dir=In|";
    static const WCHAR MissingAction[] = L"v2.10|Dir=In|";
    static const WCHAR MissingDir[] = L"v2.10|Action=Allow|";
    static const WCHAR DuplicateDir[] =
        L"v2.10|Action=Allow|Dir=In|Dir=Out|";
    static const WCHAR InvertedRange[] =
        L"v2.10|Action=Block|Dir=In|Protocol=6|LPort=445-443|";
    static const WCHAR BadAction[] = L"v2.10|Action=Deny|Dir=In|";
    static const WCHAR Protocol256Rule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=256|";
    static const WCHAR EmptyDescRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=In|Desc=|EmbedCtxt=|";
    static const WCHAR ExactAddressRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RA4=127.0.0.1|";
    static const WCHAR CidrAddressRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RA4=10.0.0.0/8|LA4=192.168.1.100/24|";
    static const WCHAR RepeatedAddressRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|"
        L"RA4=10.0.0.1|RA4=172.16.0.0/12|LA4=192.168.1.1|LA4=192.168.2.0/24|";
    static const WCHAR AddressRangeRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=Out|RA4=10.0.0.1-10.0.0.9|";
    static const WCHAR DottedMaskRule[] =
        L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=17|LA4=192.168.1.0/255.255.255.0|";
    static const WCHAR BadAddressRule[] =
        L"v2.10|Action=Block|Dir=In|LA4=192.168.1.256|";
    static const WCHAR AddressKeywordRule[] =
        L"v2.10|Action=Allow|Active=TRUE|Dir=In|RA4=LocalSubnet|";
    static const WCHAR MultiPortRule[] =
        L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=6|"
        L"Profile=Domain|Profile=Private|Profile=Public|"
        L"LPort=80,443,8080-8090|RPort=1000,2000-2005|";
    static const WCHAR BadTrailingCommaPort[] =
        L"v2.10|Action=Block|Dir=In|Protocol=6|LPort=80,|";
    static const WCHAR BadEmptyCommaPort[] =
        L"v2.10|Action=Block|Dir=In|Protocol=6|LPort=80,,443|";

    static MPS_FIREWALL_RULE Rule;
    static MPS_NETWORK Network = { MPS_PROFILE_PRIVATE };
    MPS_SETTINGS Settings = { TRUE };
    HANDLE Engine, Owner, First, Second;
    HKEY TestKey;
    DWORD Disposition;
    WSADATA WsaData;
    SOCKET Listener;
    struct sockaddr_in Local;
    int LocalLength = sizeof(Local);
    USHORT Port;
    WCHAR Own[MAX_PATH];
    WCHAR Text[1024];
    DWORD Error, KeyError;
    int WsaError;

    TestGrammar();

    ok(ParseRule(Supported, &Rule) == ERROR_SUCCESS, "Failed to parse supported rule\n");
    ok(Rule.Active, "Active rule was not marked active\n");
    ok(Rule.Action == MpsRuleActionBlock, "Unexpected action %u\n", (UINT32)Rule.Action);
    ok(Rule.Inbound, "Inbound rule was not recognized\n");
    ok(Rule.Protocol == 6, "Unexpected protocol %u\n", Rule.Protocol);
    ok(Rule.ProfileMask == 7, "Unexpected profile mask %u\n", Rule.ProfileMask);
    ok(!Rule.Unsupported, "Supported rule was marked unsupported\n");
    ok(Rule.LocalPortCount == 2, "Unexpected local port count %u\n", Rule.LocalPortCount);
    ok(Rule.LocalPorts[0].First == 80 && Rule.LocalPorts[0].Last == 80,
       "Single port was not parsed\n");
    ok(Rule.LocalPorts[1].First == 443 && Rule.LocalPorts[1].Last == 445,
       "Port range was not parsed\n");
    ok(Rule.RemotePortCount == 1 && Rule.RemotePorts[0].First == 50000,
       "Remote port was not parsed\n");

    ok(ParseRule(Inactive, &Rule) == ERROR_SUCCESS, "Failed to parse inactive rule\n");
    ok(!Rule.Active, "Active omitted from a rule must default to false\n");
    ok(Rule.Protocol == 256, "Protocol omitted from a rule must default to 256\n");
    ok(Rule.ProfileMask == 7, "Profile omitted from a rule must default to all\n");
    ok(!Rule.Inbound, "Outbound rule was not recognized\n");

    ok(ParseRule(PartialProfile, &Rule) == ERROR_SUCCESS, "Failed to parse profile rule\n");
    ok(!Rule.Unsupported && Rule.ProfileMask == MPS_PROFILE_PUBLIC, "Unexpected profile mask %u\n", Rule.ProfileMask);

    ok(ParseRule(DocumentedExample, &Rule) == ERROR_SUCCESS,
       "Failed to parse the MS-GPFAS example rule\n");
    ok(Rule.NeverApplies, "The MS-GPFAS example wants IPsec\n");
    ok(Rule.DynamicRpc && Rule.LocalPortCount == 1 && Rule.LocalPorts[0].First == 49152, "RPC ports were not parsed\n");
    ok(Rule.LocalAddresses.V4Count == 1 && Rule.LocalAddresses.V4[0].First == 0xC0A80100 &&
       Rule.LocalAddresses.V4[0].Last == 0xC0A801FF, "The local subnet was not parsed\n");
    ok(Rule.RemoteAddresses.V4Keywords == 1u << MpsAddressLocalSubnet &&
       Rule.RemoteAddresses.V6Keywords == 1u << MpsAddressLocalSubnet, "LocalSubnet was not parsed\n");
    ok(Rule.HasApplication, "Application path was not parsed\n");

    ok(ParseRule(AllowRule, &Rule) == ERROR_SUCCESS, "Failed to parse allow rule\n");
    ok(Rule.Action == MpsRuleActionAllow, "Allow rule action was %u\n", (UINT32)Rule.Action);
    ok(Rule.Active, "Allow rule was not marked active\n");
    ok(!Rule.Inbound, "Outbound allow rule was marked inbound\n");
    ok(!Rule.Unsupported, "Supported allow rule was marked unsupported\n");

    ok(ParseRule(ByPassRule, &Rule) == ERROR_SUCCESS, "Failed to parse ByPass rule\n");
    ok(Rule.Action == MpsRuleActionBypass, "ByPass action was %u\n", (UINT32)Rule.Action);
    ok(Rule.NeverApplies, "ByPass rule needs IPsec\n");

    ok(ParseRule(ExplicitFalse, &Rule) == ERROR_SUCCESS,
       "Failed to parse explicit FALSE rule\n");
    ok(!Rule.Active, "Explicit FALSE rule was marked active\n");

    ok(ParseRule(UdpRule, &Rule) == ERROR_SUCCESS, "Failed to parse UDP rule\n");
    ok(Rule.Protocol == 17, "UDP protocol was %u\n", Rule.Protocol);
    ok(Rule.LocalPortCount == 1, "UDP local port count was %u\n", Rule.LocalPortCount);
    ok(Rule.LocalPorts[0].First == 5353 && Rule.LocalPorts[0].Last == 5353,
       "UDP port was not parsed\n");

    ok(ParseRule(Protocol256Rule, &Rule) == ERROR_SUCCESS, "Failed to parse Protocol=256 rule\n");
    ok(Rule.Protocol == 256, "Protocol 256 was %u\n", Rule.Protocol);

    ok(ParseRule(EmptyDescRule, &Rule) == ERROR_SUCCESS, "Failed to parse rule with empty Desc/EmbedCtxt\n");

    ok(ParseRule(ExactAddressRule, &Rule) == ERROR_SUCCESS, "Failed to parse exact address rule\n");
    ok(Rule.RemoteAddresses.V4Count == 1, "Unexpected remote address count %u\n", Rule.RemoteAddresses.V4Count);
    ok(Rule.RemoteAddresses.V4[0].First == 0x7F000001, "Unexpected remote address 0x%08X\n", Rule.RemoteAddresses.V4[0].First);
    ok((Rule.RemoteAddresses.V4[0].First ^ ~Rule.RemoteAddresses.V4[0].Last) == 0xFFFFFFFF, "Unexpected remote mask 0x%08X\n", (Rule.RemoteAddresses.V4[0].First ^ ~Rule.RemoteAddresses.V4[0].Last));
    ok(!Rule.Unsupported, "Exact address rule was marked unsupported\n");

    ok(ParseRule(CidrAddressRule, &Rule) == ERROR_SUCCESS, "Failed to parse CIDR address rule\n");
    ok(Rule.RemoteAddresses.V4Count == 1 && Rule.LocalAddresses.V4Count == 1, "Addresses were not recognized\n");
    ok(Rule.RemoteAddresses.V4[0].First == 0x0A000000, "Unexpected remote CIDR address 0x%08X\n", Rule.RemoteAddresses.V4[0].First);
    ok((Rule.RemoteAddresses.V4[0].First ^ ~Rule.RemoteAddresses.V4[0].Last) == 0xFF000000, "Unexpected remote CIDR mask 0x%08X\n", (Rule.RemoteAddresses.V4[0].First ^ ~Rule.RemoteAddresses.V4[0].Last));
    ok(Rule.LocalAddresses.V4[0].First == 0xC0A80100, "Unexpected local CIDR address 0x%08X\n", Rule.LocalAddresses.V4[0].First);
    ok((Rule.LocalAddresses.V4[0].First ^ ~Rule.LocalAddresses.V4[0].Last) == 0xFFFFFF00, "Unexpected local CIDR mask 0x%08X\n", (Rule.LocalAddresses.V4[0].First ^ ~Rule.LocalAddresses.V4[0].Last));
    ok(!Rule.Unsupported, "CIDR address rule was marked unsupported\n");

    ok(ParseRule(DottedMaskRule, &Rule) == ERROR_SUCCESS, "Failed to parse dotted mask rule\n");
    ok(Rule.LocalAddresses.V4Count == 1, "Local address was not recognized\n");
    ok(Rule.LocalAddresses.V4[0].First == 0xC0A80100, "Unexpected local address 0x%08X\n", Rule.LocalAddresses.V4[0].First);
    ok((Rule.LocalAddresses.V4[0].First ^ ~Rule.LocalAddresses.V4[0].Last) == 0xFFFFFF00, "Unexpected local mask 0x%08X\n", (Rule.LocalAddresses.V4[0].First ^ ~Rule.LocalAddresses.V4[0].Last));

    ok(ParseRule(RepeatedAddressRule, &Rule) == ERROR_SUCCESS, "Failed to parse repeated address rule\n");
    ok(!Rule.Unsupported, "Repeated address rule was marked unsupported\n");
    ok(Rule.RemoteAddresses.V4Count == 2, "Unexpected remote address count %u\n", Rule.RemoteAddresses.V4Count);
    ok(Rule.RemoteAddresses.V4[0].First == 0x0A000001 && (Rule.RemoteAddresses.V4[0].First ^ ~Rule.RemoteAddresses.V4[0].Last) == 0xFFFFFFFF,
       "First remote address was not parsed\n");
    ok(Rule.RemoteAddresses.V4[1].First == 0xAC100000 && (Rule.RemoteAddresses.V4[1].First ^ ~Rule.RemoteAddresses.V4[1].Last) == 0xFFF00000,
       "Second remote address was not parsed\n");
    ok(Rule.LocalAddresses.V4Count == 2, "Unexpected local address count %u\n", Rule.LocalAddresses.V4Count);
    ok(Rule.LocalAddresses.V4[1].First == 0xC0A80200 && (Rule.LocalAddresses.V4[1].First ^ ~Rule.LocalAddresses.V4[1].Last) == 0xFFFFFF00,
       "Second local address was not parsed\n");

    ok(ParseRule(AddressRangeRule, &Rule) == ERROR_SUCCESS, "Failed to parse address range rule\n");
    ok(!Rule.Unsupported && Rule.RemoteAddresses.V4Count == 1 && Rule.RemoteAddresses.V4[0].First == 0x0A000001 &&
       Rule.RemoteAddresses.V4[0].Last == 0x0A000009, "Address range was not parsed\n");

    ok(ParseRule(BadAddressRule, &Rule) == ERROR_INVALID_DATA, "Out of range address octet was accepted\n");

    ok(ParseRule(AddressKeywordRule, &Rule) == ERROR_SUCCESS, "Failed to parse address keyword rule\n");
    ok(!Rule.Unsupported && Rule.RemoteAddresses.V4Keywords == 1u << MpsAddressLocalSubnet &&
       Rule.RemoteAddresses.V6Keywords == 0, "Address keyword was not parsed\n");

    ok(ParseRule(SvcWildcard, &Rule) == ERROR_SUCCESS, "Failed to parse Svc=* rule\n");
    ok(!Rule.Unsupported, "Svc=* was marked unsupported\n");

    ok(ParseRule(SvcSpecific, &Rule) == ERROR_SUCCESS, "Failed to parse Svc=dnscache rule\n");
    ok(!Rule.Unsupported && !wcscmp(Rule.Service, L"dnscache"), "Service was not parsed\n");

    ok(ParseRule(PortKeywordRpc, &Rule) == ERROR_SUCCESS,
       "Failed to parse RPC port keyword rule\n");
    ok(Rule.Unsupported, "RPC ports of any program were accepted\n");

    ok(ParseRule(MultiPortRule, &Rule) == ERROR_SUCCESS, "Failed to parse multi-port rule\n");
    ok(Rule.LocalPortCount == 3, "Unexpected local port count %u\n", Rule.LocalPortCount);
    ok(Rule.LocalPorts[0].First == 80 && Rule.LocalPorts[0].Last == 80, "Port 80 not parsed\n");
    ok(Rule.LocalPorts[1].First == 443 && Rule.LocalPorts[1].Last == 443, "Port 443 not parsed\n");
    ok(Rule.LocalPorts[2].First == 8080 && Rule.LocalPorts[2].Last == 8090, "Port range not parsed\n");
    ok(Rule.RemotePortCount == 2, "Unexpected remote port count %u\n", Rule.RemotePortCount);
    ok(Rule.RemotePorts[0].First == 1000 && Rule.RemotePorts[0].Last == 1000, "Port 1000 not parsed\n");
    ok(Rule.RemotePorts[1].First == 2000 && Rule.RemotePorts[1].Last == 2005, "Port range 2000-2005 not parsed\n");
    ok(!Rule.Unsupported, "Multi-port rule was marked unsupported\n");

    ok(ParseRule(BadTrailingCommaPort, &Rule) == ERROR_INVALID_DATA, "Trailing comma was accepted\n");
    ok(ParseRule(BadEmptyCommaPort, &Rule) == ERROR_INVALID_DATA, "Empty comma port was accepted\n");

    ok(ParseRule(DuplicateAction, &Rule) == ERROR_INVALID_DATA,
       "Duplicate Action field was accepted\n");
    ok(ParseRule(PortWithoutProtocol, &Rule) == ERROR_INVALID_DATA,
       "Port without a preceding protocol was accepted\n");
    ok(ParseRule(BadPortRange, &Rule) == ERROR_INVALID_DATA,
       "Out-of-range port was accepted\n");
    ok(ParseRule(MissingDelimiter, &Rule) == ERROR_INVALID_DATA,
       "Missing trailing delimiter was accepted\n");
    ok(ParseRule(BadVersion, &Rule) == ERROR_INVALID_DATA,
       "Version 1 was accepted\n");
    ok(ParseRule(NoVersion, &Rule) == ERROR_INVALID_DATA,
       "Missing version was accepted\n");
    ok(ParseRule(MissingAction, &Rule) == ERROR_INVALID_DATA,
       "Missing Action was accepted\n");
    ok(ParseRule(MissingDir, &Rule) == ERROR_INVALID_DATA,
       "Missing Dir was accepted\n");
    ok(ParseRule(DuplicateDir, &Rule) == ERROR_INVALID_DATA,
       "Duplicate Dir was accepted\n");
    ok(ParseRule(InvertedRange, &Rule) == ERROR_INVALID_DATA,
       "Inverted port range was accepted\n");
    ok(ParseRule(BadAction, &Rule) == ERROR_INVALID_DATA,
       "Invalid action value was accepted\n");

    ok(MpsParseFirewallRule(Supported, MPS_MAX_RULE_CHARS + 1, &Rule) == ERROR_BUFFER_OVERFLOW,
       "Oversized rule was accepted\n");

    ok(MpsParseFirewallRule(NULL, 10, &Rule) == ERROR_INVALID_PARAMETER,
       "NULL text was accepted\n");
    ok(MpsParseFirewallRule(Supported, wcslen(Supported), NULL) == ERROR_INVALID_PARAMETER,
       "NULL rule was accepted\n");
    ok(MpsApplyFirewallRule(NULL, &TestSubLayer, NULL, &Rule) == ERROR_INVALID_PARAMETER,
       "NULL engine was accepted\n");
    ok(MpsAddFirewallSubLayer(NULL, &TestSubLayer) == ERROR_INVALID_PARAMETER,
       "NULL engine was accepted by MpsAddFirewallSubLayer\n");
    ok(MpsAddDefaultFilters(NULL, &TestSubLayer, &Settings) == ERROR_INVALID_PARAMETER,
       "NULL engine was accepted by MpsAddDefaultFilters\n");
    ok(MpsLoadFirewallRulesFromKey(NULL, &TestSubLayer, NULL, NULL) == ERROR_INVALID_PARAMETER,
       "NULL parameters to MpsLoadFirewallRulesFromKey succeeded\n");

    Owner = OpenEngine(0);
    if (Owner == NULL)
        return;

    ok(MpsApplyFirewallRule(Owner, NULL, NULL, &Rule) == ERROR_INVALID_PARAMETER,
       "NULL sublayer was accepted\n");
    Error = MpsAddFirewallSubLayer(Owner, &TestSubLayer);
    ok(Error == ERROR_SUCCESS, "MpsAddFirewallSubLayer returned %lu\n", Error);
    ok(MpsAddFirewallSubLayer(Owner, &TestSubLayer) == ERROR_SUCCESS,
       "Adding an existing sublayer failed\n");

    Engine = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    if (Engine != NULL)
    {
        ok(ApplyRule(Engine, Inactive) == ERROR_SUCCESS, "Inactive rule was not skipped\n");
        ok(ApplyRule(Engine, L"v2.10|Action=Allow|Active=TRUE|Dir=In|Protocol=6|LPort=Teredo|") == ERROR_NOT_SUPPORTED,
           "Unsupported active rule did not return ERROR_NOT_SUPPORTED\n");
        ok(ApplyRule(Engine, PartialProfile) == ERROR_SUCCESS, "Failed to apply profile rule\n");
        TestApplied(Engine);
        ok(ApplyRule(Engine, ExactAddressRule) == ERROR_SUCCESS, "Failed to apply exact address rule\n");
        ok(ApplyRule(Engine, CidrAddressRule) == ERROR_SUCCESS, "Failed to apply CIDR address rule\n");
        ok(ApplyRule(Engine, RepeatedAddressRule) == ERROR_SUCCESS, "Failed to apply repeated address rule\n");
        ok(ApplyRule(Engine, MultiPortRule) == ERROR_SUCCESS, "Failed to apply multi-port rule\n");
        FwpmEngineClose0(Engine);
    }

    if (WSAStartup(MAKEWORD(2, 2), &WsaData) != 0)
    {
        ok(FALSE, "WSAStartup failed\n");
        FwpmSubLayerDeleteByKey0(Owner, &TestSubLayer);
        FwpmEngineClose0(Owner);
        return;
    }

    Listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ZeroMemory(&Local, sizeof(Local));
    Local.sin_family = AF_INET;
    Local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ok(bind(Listener, (struct sockaddr *)&Local, sizeof(Local)) == 0, "bind failed: %d\n", WSAGetLastError());
    ok(listen(Listener, 4) == 0, "listen failed: %d\n", WSAGetLastError());
    ok(getsockname(Listener, (struct sockaddr *)&Local, &LocalLength) == 0,
       "getsockname failed: %d\n", WSAGetLastError());
    Port = ntohs(Local.sin_port);
    GetModuleFileNameW(NULL, Own, ARRAYSIZE(Own));

    ok(ConnectLoopback(Listener, Port, &WsaError), "Unfiltered connect failed: %d\n", WsaError);

    Engine = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    if (Engine != NULL)
    {
        _snwprintf(Text, ARRAYSIZE(Text), L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=%u|", Port);
        ok(ApplyRule(Engine, Text) == ERROR_SUCCESS, "Failed to apply block rule\n");
        ok(!ConnectLoopback(Listener, Port, &WsaError), "Blocked connect succeeded\n");
        ok(WsaError == WSAEACCES || WsaError == WSAECONNREFUSED, "Blocked connect error %d\n", WsaError);
        FwpmEngineClose0(Engine);
    }

    ok(ConnectLoopback(Listener, Port, &WsaError), "Connect after the block session closed failed: %d\n", WsaError);

    Engine = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    if (Engine != NULL)
    {
        _snwprintf(Text,
                   ARRAYSIZE(Text),
                   L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=%u|"
                   L"LA4=127.0.0.1|RA4=127.0.0.1|App=%ls|",
                   Port, Own);
        ok(ApplyRule(Engine, Text) == ERROR_SUCCESS, "Failed to apply fully specific block rule\n");
        ok(!ConnectLoopback(Listener, Port, &WsaError), "Fully specific block rule was not enforced\n");
        FwpmEngineClose0(Engine);
    }

    ok(ConnectLoopback(Listener, Port, &WsaError), "Connect after the specific block session closed failed: %d\n", WsaError);

    Engine = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    if (Engine != NULL)
    {
        _snwprintf(Text,
                   ARRAYSIZE(Text),
                   L"v2.10|Action=Allow|Active=TRUE|Dir=Out|Protocol=6|RPort=%u|"
                   L"LA4=127.0.0.1|RA4=127.0.0.1|App=%ls|",
                   Port, Own);
        ok(ApplyRule(Engine, Text) == ERROR_SUCCESS, "Failed to apply specific allow rule\n");
        ok(ConnectLoopback(Listener, Port, &WsaError), "Allowed connect failed: %d\n", WsaError);
        ok(ApplyRule(Engine, L"v2.10|Action=Block|Active=TRUE|Dir=Out|") == ERROR_SUCCESS,
           "Failed to apply generic block rule\n");
        ok(!ConnectLoopback(Listener, Port, &WsaError), "A specific allow rule overrode a block rule\n");
        FwpmEngineClose0(Engine);
    }

    Engine = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    if (Engine != NULL)
    {
        Error = MpsAddDefaultFilters(Engine, &TestSubLayer, &Settings);
        ok(Error == ERROR_SUCCESS, "MpsAddDefaultFilters returned %lu\n", Error);
        ok(ApplyRule(Engine, L"v2.10|Action=Block|Active=TRUE|Dir=Out|") == ERROR_SUCCESS,
           "Failed to apply generic block rule\n");
        ok(ConnectLoopback(Listener, Port, &WsaError), "A block rule overrode the loopback permit: %d\n", WsaError);
        FwpmEngineClose0(Engine);
    }

    First = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    Second = OpenEngine(FWPM_SESSION_FLAG_DYNAMIC);
    KeyError = RegCreateKeyExW(HKEY_CURRENT_USER,
                               L"Software\\LiberNT_MpsSvc_Test",
                               0,
                               NULL,
                               REG_OPTION_VOLATILE,
                               KEY_READ | KEY_WRITE,
                               NULL,
                               &TestKey,
                               &Disposition);
    ok(KeyError == ERROR_SUCCESS, "RegCreateKeyExW returned %lu\n", KeyError);
    if (KeyError == ERROR_SUCCESS && First != NULL && Second != NULL)
    {
        SetPortRule(TestKey, L"Inactive", L"v2.10|Action=Block|Dir=Out|Protocol=6|RPort=%u|", Port);
        SetPortRule(TestKey, L"Profile",
                    L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|Profile=Public|RPort=%u|", Port);
        SetPortRule(TestKey, L"Version", L"v1.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=%u|", Port);
        SetPortRule(TestKey, L"Range",
                    L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RA4=127.0.0.2-127.0.0.3|RPort=%u|", Port);

        Error = MpsLoadFirewallRulesFromKey(First, &TestSubLayer, &Network, TestKey);
        ok(Error == ERROR_SUCCESS, "MpsLoadFirewallRulesFromKey returned %lu\n", Error);
        ok(ConnectLoopback(Listener, Port, &WsaError), "A skipped rule blocked the connect: %d\n", WsaError);

        SetPortRule(TestKey, L"Block", L"v2.10|Action=Block|Active=TRUE|Dir=Out|Protocol=6|RPort=%u|", Port);
        Error = MpsLoadFirewallRulesFromKey(Second, &TestSubLayer, &Network, TestKey);
        ok(Error == ERROR_SUCCESS, "Reload MpsLoadFirewallRulesFromKey returned %lu\n", Error);
        ok(!ConnectLoopback(Listener, Port, &WsaError), "Reloaded block rule was not enforced\n");

        FwpmEngineClose0(First);
        First = NULL;
        ok(!ConnectLoopback(Listener, Port, &WsaError), "Closing the old session removed the reloaded rule\n");

        FwpmEngineClose0(Second);
        Second = NULL;
        ok(ConnectLoopback(Listener, Port, &WsaError), "Closing the new session left the rule: %d\n", WsaError);
    }
    if (KeyError == ERROR_SUCCESS)
    {
        RegCloseKey(TestKey);
        RegDeleteKeyW(HKEY_CURRENT_USER, L"Software\\LiberNT_MpsSvc_Test");
    }
    if (Second != NULL)
        FwpmEngineClose0(Second);
    if (First != NULL)
        FwpmEngineClose0(First);
    Error = FwpmSubLayerDeleteByKey0(Owner, &TestSubLayer);
    ok(Error == ERROR_SUCCESS, "FwpmSubLayerDeleteByKey0 returned %lu\n", Error);
    FwpmEngineClose0(Owner);

    closesocket(Listener);
    WSACleanup();
}
