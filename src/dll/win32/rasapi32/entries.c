/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Phonebook entries, devices and saved credentials
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

/* AuthRestrictions of a phonebook */
#define AR_PAP              0x008
#define AR_SPAP             0x010
#define AR_CHAP             0x020
#define AR_MSCHAP           0x040
#define AR_EAP              0x080
#define AR_MSCHAP2          0x200
#define AR_MACHINE_CERT     0x800

/* DataEncryption of a phonebook */
#define DE_NONE             0
#define DE_OPTIONAL         8
#define DE_REQUIRE          256
#define DE_REQUIRE_MAX      512

/* IpAssign and its relatives */
#define ASSIGN_SERVER       1
#define ASSIGN_SPECIFIC     2

static const struct
{
    PCWSTR Type;
    PCWSTR Name;
    ULONG Count;
} Devices[] =
{
    {L"pppoe", L"WAN Miniport (PPPOE)", 1},
    {L"vpn", L"WAN Miniport (PPTP)", 2},
    {L"vpn", L"WAN Miniport (L2TP)", 2},
    {L"vpn", L"WAN Miniport (IKEv2)", 2},
    {L"vpn", L"WAN Miniport (SSTP)", 2},
};

/* Flags of an entry that a key of the file holds as it is, or turned around */
static const struct
{
    PCWSTR Key;
    ULONG Flag;
    UCHAR Second;               /* in dwfOptions2 */
    UCHAR Not;
} Flags[] =
{
    {L"AutoLogon", RASEO_UseLogonCredentials, 0, 0},
    {L"LcpExtensions", RASEO_DisableLcpExtensions, 0, 1},
    {L"SwCompression", RASEO_SwCompression, 0, 0},
    {L"IpHeaderCompression", RASEO_IpHeaderCompression, 0, 0},
    {L"IpPrioritizeRemote", RASEO_RemoteDefaultGateway, 0, 0},
    {L"ShowMonitorIconInTaskBar", RASEO_ModemLights, 0, 0},
    {L"ShowDialingProgress", RASEO_ShowDialingProgress, 0, 0},
    {L"PreviewUserPw", RASEO_PreviewUserPw, 0, 0},
    {L"PreviewDomain", RASEO_PreviewDomain, 0, 0},
    {L"PreviewPhoneNumber", RASEO_PreviewPhoneNumber, 0, 0},
    {L"SharedPhoneNumbers", RASEO_SharedPhoneNumbers, 0, 0},
    {L"UseDialingRules", RASEO_UseCountryAndAreaCodes, 0, 0},
    {L"PromoteAlternates", RASEO_PromoteAlternates, 0, 0},
    {L"UseRasCredentials", RASEO2_DontUseRasCredentials, 1, 1},
    {L"ShareMsFilePrint", RASEO2_SecureFileAndPrint, 1, 1},
    {L"ms_server", RASEO2_SecureFileAndPrint, 1, 1},
    {L"BindMsNetClient", RASEO2_SecureClientForMSNet, 1, 1},
    {L"ms_msclient", RASEO2_SecureClientForMSNet, 1, 1},
    {L"NegotiateMultilinkAlways", RASEO2_DontNegotiateMultilink, 1, 1},
    {L"IpSecFlags", RASEO2_UsePreSharedKey, 1, 0},
    {L"IpNBTFlags", RASEO2_DisableNbtOverIP, 1, 1},
    {L"GlobalDeviceSettings", RASEO2_UseGlobalDeviceSettings, 1, 0},
    {L"RedialOnLinkFailure", RASEO2_ReconnectIfDropped, 1, 0},
    {L"ForceSecureCompartment", RASEO2_SecureRoutingCompartment, 1, 0},
    {L"Ipv6PrioritizeRemote", RASEO2_IPv6RemoteDefaultGateway, 1, 0},
    {L"DisableClassBasedDefaultRoute", RASEO2_DisableClassBasedStaticRoute, 1, 0},
    {L"DisableIKENameEkuCheck", RASEO2_DisableIKENameEkuCheck, 1, 0},
    {L"DisableMobility", RASEO2_DisableMobility, 1, 0},
    {L"CacheCredentials", RASEO2_CacheCredentials, 1, 0},
    {L"PlumbIKEv2TSAsRoutes", RASEO2_PlumbIKEv2TSAsRoutes, 1, 0},
    {L"AuthTypeOTP", RASEO2_AuthTypeIsOtp, 1, 0},
    {L"PrivateNetwork", RASEO2_IsPrivateNetwork, 1, 0},
};

BOOL
IsAdministrator(VOID)
{
    UCHAR Sid[SECURITY_MAX_SID_SIZE];
    DWORD Size = sizeof(Sid);
    BOOL Member;

    return CreateWellKnownSid(WinBuiltinAdministratorsSid, NULL, Sid, &Size) && CheckTokenMembership(NULL, Sid, &Member) && Member;
}

static
ULONG
ReadIpv4(
    _In_ PENTRY Entry,
    _In_ PCWSTR Key)
{
    IN_ADDR Address;
    PCWSTR End;

    return RtlIpv4StringToAddressW(EntryText(Entry, Key), TRUE, &End, &Address) == STATUS_SUCCESS ? Address.s_addr : 0;
}

static
BOOL
WriteIpv4(
    _In_ PENTRY Entry,
    _In_ PCWSTR Key,
    _In_ const RASIPADDR *Address)
{
    WCHAR Text[16];

    RtlIpv4AddressToStringW((const IN_ADDR *)Address, Text);
    return EntrySetText(Entry, Key, Text);
}

static
IN6_ADDR
ReadIpv6(
    _In_ PENTRY Entry,
    _In_ PCWSTR Key)
{
    IN6_ADDR Address, None = {{{0}}};
    PCWSTR End;

    return RtlIpv6StringToAddressW(EntryText(Entry, Key), &End, &Address) == STATUS_SUCCESS ? Address : None;
}

static
BOOL
WriteIpv6(
    _In_ PENTRY Entry,
    _In_ PCWSTR Key,
    _In_ const RASIPV6ADDR *Address)
{
    WCHAR Text[46];

    RtlIpv6AddressToStringW(Address, Text);
    return EntrySetText(Entry, Key, Text);
}

static
VOID
Copy(
    _Out_writes_(Size) PWSTR To,
    _In_ PCWSTR From,
    _In_ SIZE_T Size)
{
    wcsncpy(To, From, Size - 1);
    To[Size - 1] = 0;
}

#define COPY(To, From) Copy(To, From, ARRAYSIZE(To))

static
VOID
AuthenticationToOptions(
    _In_ ULONG Restrictions,
    _Inout_ RASENTRYW *Entry)
{
    const ULONG Weak = AR_PAP | AR_SPAP | AR_EAP;
    ULONG Options = 0;

    if (Restrictions & AR_PAP)
        Options |= RASEO_RequirePAP;
    if (Restrictions & AR_SPAP)
        Options |= RASEO_RequireSPAP;
    if (Restrictions & AR_CHAP)
        Options |= RASEO_RequireCHAP;
    if (Restrictions & AR_MSCHAP)
        Options |= RASEO_RequireMsCHAP;
    if (Restrictions & AR_MSCHAP2)
        Options |= RASEO_RequireMsCHAP2;
    if (Restrictions & AR_EAP)
        Options |= RASEO_RequireEAP;
    if (Restrictions & (AR_CHAP | AR_MSCHAP | AR_MSCHAP2) && !(Restrictions & Weak))
    {
        Options |= RASEO_RequireEncryptedPw;
        if (!(Restrictions & AR_CHAP))
            Options |= RASEO_RequireMsEncryptedPw;
    }
    if (Restrictions & AR_MACHINE_CERT)
        Entry->dwfOptions2 |= RASEO2_RequireMachineCertificates;
    Entry->dwfOptions |= Options;
}

static
ULONG
OptionsToAuthentication(
    _In_ const RASENTRYW *Entry)
{
    ULONG Options = Entry->dwfOptions, Restrictions = 0;

    if (Entry->dwfOptions2 & RASEO2_RequireMachineCertificates)
        return AR_MACHINE_CERT;
    if (Options & RASEO_RequireEAP)
        Restrictions |= AR_EAP;
    if (Options & RASEO_RequirePAP)
        Restrictions |= AR_PAP;
    if (Options & RASEO_RequireSPAP)
        Restrictions |= AR_SPAP;
    if (Options & RASEO_RequireCHAP)
        Restrictions |= AR_CHAP;
    if (Options & RASEO_RequireMsCHAP)
        Restrictions |= AR_MSCHAP;
    if (Options & (RASEO_RequireMsCHAP2 | RASEO_RequireMsEncryptedPw))
        Restrictions |= AR_MSCHAP2;
    if (Options & RASEO_RequireEncryptedPw && !(Options & (RASEO_RequireMsEncryptedPw | RASEO_RequireEAP)))
        Restrictions |= AR_CHAP | AR_MSCHAP2;
    return Restrictions ? Restrictions : AR_PAP | AR_CHAP | AR_MSCHAP2;
}

static
VOID
ReadProperties(
    _In_ PENTRY Entry,
    _Out_ RASENTRYW *Row)
{
    ULONG Value, i;

    RtlZeroMemory(Row, sizeof(*Row));
    Row->dwSize = sizeof(*Row);
    for (i = 0; i < ARRAYSIZE(Flags); i++)
    {
        if ((EntryNumber(Entry, Flags[i].Key, Flags[i].Not) != 0) != Flags[i].Not)
        {
            if (Flags[i].Second)
                Row->dwfOptions2 |= Flags[i].Flag;
            else
                Row->dwfOptions |= Flags[i].Flag;
        }
    }
    AuthenticationToOptions(EntryNumber(Entry, L"AuthRestrictions", AR_PAP | AR_CHAP | AR_MSCHAP2), Row);

    switch (EntryNumber(Entry, L"DataEncryption", DE_OPTIONAL))
    {
        case DE_NONE:
            Row->dwEncryptionType = ET_None;
            break;
        case DE_REQUIRE:
            Row->dwEncryptionType = ET_Require;
            Row->dwfOptions |= RASEO_RequireDataEncryption;
            break;
        case DE_REQUIRE_MAX:
            Row->dwEncryptionType = ET_RequireMax;
            Row->dwfOptions |= RASEO_RequireDataEncryption;
            break;
        default:
            Row->dwEncryptionType = ET_Optional;
            break;
    }

    Row->dwCountryID = EntryNumber(Entry, L"CountryID", 0);
    Row->dwCountryCode = EntryNumber(Entry, L"CountryCode", 0);
    COPY(Row->szAreaCode, EntryText(Entry, L"AreaCode"));
    COPY(Row->szLocalPhoneNumber, EntryText(Entry, L"PhoneNumber"));

    if (EntryNumber(Entry, L"IpAssign", ASSIGN_SERVER) == ASSIGN_SPECIFIC)
        Row->dwfOptions |= RASEO_SpecificIpAddr;
    if (EntryNumber(Entry, L"IpNameAssign", ASSIGN_SERVER) == ASSIGN_SPECIFIC)
        Row->dwfOptions |= RASEO_SpecificNameServers;
    if (EntryNumber(Entry, L"Ipv6Assign", ASSIGN_SERVER) == ASSIGN_SPECIFIC)
        Row->dwfOptions2 |= RASEO2_SpecificIPv6Addr;
    if (EntryNumber(Entry, L"Ipv6NameAssign", ASSIGN_SERVER) == ASSIGN_SPECIFIC)
        Row->dwfOptions2 |= RASEO2_IPv6SpecificNameServers;
    *(PULONG)&Row->ipaddr = ReadIpv4(Entry, L"IpAddress");
    *(PULONG)&Row->ipaddrDns = ReadIpv4(Entry, L"IpDnsAddress");
    *(PULONG)&Row->ipaddrDnsAlt = ReadIpv4(Entry, L"IpDns2Address");
    *(PULONG)&Row->ipaddrWins = ReadIpv4(Entry, L"IpWinsAddress");
    *(PULONG)&Row->ipaddrWinsAlt = ReadIpv4(Entry, L"IpWins2Address");
    Row->ipv6addr = ReadIpv6(Entry, L"Ipv6Address");
    Row->ipv6addrDns = ReadIpv6(Entry, L"Ipv6DnsAddress");
    Row->ipv6addrDnsAlt = ReadIpv6(Entry, L"Ipv6Dns2Address");
    Row->dwIPv6PrefixLength = EntryNumber(Entry, L"Ipv6PrefixLength", 0);
    Row->dwIPv4InterfaceMetric = EntryNumber(Entry, L"IpInterfaceMetric", 0);
    Row->dwIPv6InterfaceMetric = EntryNumber(Entry, L"Ipv6InterfaceMetric", 0);
    if (Row->dwIPv4InterfaceMetric)
        Row->dwfOptions2 |= RASEO2_IPv4ExplicitMetric;
    if (Row->dwIPv6InterfaceMetric)
        Row->dwfOptions2 |= RASEO2_IPv6ExplicitMetric;

    /* IpDnsFlags: 1 registers the address, 2 does so under the suffix */
    Value = EntryNumber(Entry, L"IpDnsFlags", 0);
    if (Value & 1)
        Row->dwfOptions2 |= RASEO2_RegisterIpWithDNS;
    if (Value & 2)
        Row->dwfOptions2 |= RASEO2_UseDNSSuffixForRegistration;
    COPY(Row->szDnsSuffix, EntryText(Entry, L"IpDnsSuffix"));
    Row->dwTcpWindowSize = EntryNumber(Entry, L"TcpWindowSize", 0);

    Row->dwfNetProtocols = (RASNP_Ip | RASNP_Ipv6) & ~EntryNumber(Entry, L"ExcludedProtocols", 0);
    Row->dwFramingProtocol = RASFP_Ppp;
    COPY(Row->szDeviceType, EntryText(Entry, L"DEVICE"));
    COPY(Row->szDeviceName, EntryText(Entry, L"Device"));
    Row->dwSubEntries = 1;
    Row->dwDialMode = EntryNumber(Entry, L"DialMode", 0);
    Row->dwIdleDisconnectSeconds = EntryNumber(Entry, L"IdleDisconnectSeconds", 0);
    Row->dwType = EntryNumber(Entry, L"Type", RASET_Vpn);
    Row->dwCustomAuthKey = EntryNumber(Entry, L"CustomAuthKey", 0);
    Row->guidId = EntryGuid(Entry);
    COPY(Row->szCustomDialDll, EntryText(Entry, L"CustomRasDialDll"));
    Row->dwVpnStrategy = EntryNumber(Entry, L"VpnStrategy", VS_Default);
    COPY(Row->szPrerequisitePbk, EntryText(Entry, L"PrerequisitePbk"));
    COPY(Row->szPrerequisiteEntry, EntryText(Entry, L"PrerequisiteEntry"));
    Row->dwRedialCount = EntryNumber(Entry, L"RedialAttempts", 0);
    Row->dwRedialPause = EntryNumber(Entry, L"RedialSeconds", 0);
    Row->dwNetworkOutageTime = EntryNumber(Entry, L"NetworkOutageTime", 0);
    COPY(Row->szIDi, EntryText(Entry, L"IDI"));
    COPY(Row->szIDr, EntryText(Entry, L"IDR"));
    Row->fIsImsConfig = EntryNumber(Entry, L"ImsConfig", 0);
    Row->IdiType = EntryNumber(Entry, L"IdiType", 0);
    Row->IdrType = EntryNumber(Entry, L"IdrType", 0);
    Row->fDisableIKEv2Fragmentation = EntryNumber(Entry, L"Disable_IKEv2_Fragmentation", 0);
}

static
BOOL
WriteProperties(
    _Inout_ PENTRY Entry,
    _In_ const RASENTRYW *Row)
{
    static const ULONG Encryption[] = {DE_NONE, DE_REQUIRE, DE_REQUIRE_MAX, DE_OPTIONAL};
    ULONG Type = Row->dwEncryptionType, i;
    PCWSTR Device = Row->szDeviceName;
    BOOL Good = TRUE;

    for (i = 0; i < ARRAYSIZE(Flags); i++)
        Good &= EntrySetNumber(Entry, Flags[i].Key, (((Flags[i].Second ? Row->dwfOptions2 : Row->dwfOptions) & Flags[i].Flag) != 0) != Flags[i].Not);
    Good &= EntrySetNumber(Entry, L"AuthRestrictions", OptionsToAuthentication(Row));
    if (Type == ET_None && Row->dwfOptions & RASEO_RequireDataEncryption)
        Type = ET_Require;
    Good &= EntrySetNumber(Entry, L"DataEncryption", Encryption[min(Type, ET_Optional)]);

    Good &= EntrySetNumber(Entry, L"CountryID", Row->dwCountryID);
    Good &= EntrySetNumber(Entry, L"CountryCode", Row->dwCountryCode);
    Good &= EntrySetText(Entry, L"AreaCode", Row->szAreaCode);
    Good &= EntrySetText(Entry, L"PhoneNumber", Row->szLocalPhoneNumber);

    Good &= EntrySetNumber(Entry, L"IpAssign", Row->dwfOptions & RASEO_SpecificIpAddr ? ASSIGN_SPECIFIC : ASSIGN_SERVER);
    Good &= EntrySetNumber(Entry, L"IpNameAssign", Row->dwfOptions & RASEO_SpecificNameServers ? ASSIGN_SPECIFIC : ASSIGN_SERVER);
    Good &= EntrySetNumber(Entry, L"Ipv6Assign", Row->dwfOptions2 & RASEO2_SpecificIPv6Addr ? ASSIGN_SPECIFIC : ASSIGN_SERVER);
    Good &= EntrySetNumber(Entry, L"Ipv6NameAssign", Row->dwfOptions2 & RASEO2_IPv6SpecificNameServers ? ASSIGN_SPECIFIC : ASSIGN_SERVER);
    Good &= WriteIpv4(Entry, L"IpAddress", &Row->ipaddr);
    Good &= WriteIpv4(Entry, L"IpDnsAddress", &Row->ipaddrDns);
    Good &= WriteIpv4(Entry, L"IpDns2Address", &Row->ipaddrDnsAlt);
    Good &= WriteIpv4(Entry, L"IpWinsAddress", &Row->ipaddrWins);
    Good &= WriteIpv4(Entry, L"IpWins2Address", &Row->ipaddrWinsAlt);
    Good &= WriteIpv6(Entry, L"Ipv6Address", &Row->ipv6addr);
    Good &= WriteIpv6(Entry, L"Ipv6DnsAddress", &Row->ipv6addrDns);
    Good &= WriteIpv6(Entry, L"Ipv6Dns2Address", &Row->ipv6addrDnsAlt);
    Good &= EntrySetNumber(Entry, L"Ipv6PrefixLength", Row->dwIPv6PrefixLength);
    Good &= EntrySetNumber(Entry, L"IpInterfaceMetric", Row->dwfOptions2 & RASEO2_IPv4ExplicitMetric ? Row->dwIPv4InterfaceMetric : 0);
    Good &= EntrySetNumber(Entry, L"Ipv6InterfaceMetric", Row->dwfOptions2 & RASEO2_IPv6ExplicitMetric ? Row->dwIPv6InterfaceMetric : 0);
    Good &= EntrySetNumber(Entry, L"IpDnsFlags", (Row->dwfOptions2 & RASEO2_RegisterIpWithDNS ? 1 : 0) |
                                                 (Row->dwfOptions2 & RASEO2_UseDNSSuffixForRegistration ? 2 : 0));
    Good &= EntrySetText(Entry, L"IpDnsSuffix", Row->szDnsSuffix);
    Good &= EntrySetNumber(Entry, L"TcpWindowSize", Row->dwTcpWindowSize);
    Good &= EntrySetNumber(Entry, L"ExcludedProtocols", (RASNP_Ip | RASNP_Ipv6) & ~Row->dwfNetProtocols);

    /* A device that is not there is replaced by one that is */
    for (i = 0; i < ARRAYSIZE(Devices) && _wcsicmp(Devices[i].Name, Device); i++);
    if (i == ARRAYSIZE(Devices))
        Device = L"WAN Miniport (SSTP)";
    Good &= EntrySetText(Entry, L"PreferredDevice", Device);
    Good &= EntrySetText(Entry, L"Device", Device);
    Good &= EntrySetText(Entry, L"DEVICE", Row->szDeviceType[0] ? Row->szDeviceType : RASDT_Vpn);

    Good &= EntrySetNumber(Entry, L"DialMode", Row->dwDialMode);
    Good &= EntrySetNumber(Entry, L"IdleDisconnectSeconds", Row->dwIdleDisconnectSeconds);
    Good &= EntrySetNumber(Entry, L"Type", Row->dwType);
    Good &= EntrySetNumber(Entry, L"CustomAuthKey", Row->dwCustomAuthKey);
    Good &= EntrySetText(Entry, L"CustomRasDialDll", Row->szCustomDialDll);
    Good &= EntrySetNumber(Entry, L"VpnStrategy", Row->dwVpnStrategy);
    Good &= EntrySetText(Entry, L"PrerequisitePbk", Row->szPrerequisitePbk);
    Good &= EntrySetText(Entry, L"PrerequisiteEntry", Row->szPrerequisiteEntry);
    Good &= EntrySetNumber(Entry, L"RedialAttempts", Row->dwRedialCount);
    Good &= EntrySetNumber(Entry, L"RedialSeconds", Row->dwRedialPause);
    Good &= EntrySetNumber(Entry, L"NetworkOutageTime", Row->dwNetworkOutageTime);
    Good &= EntrySetText(Entry, L"IDI", Row->szIDi);
    Good &= EntrySetText(Entry, L"IDR", Row->szIDr);
    Good &= EntrySetNumber(Entry, L"ImsConfig", Row->fIsImsConfig);
    Good &= EntrySetNumber(Entry, L"IdiType", Row->IdiType);
    Good &= EntrySetNumber(Entry, L"IdrType", Row->IdrType);
    Good &= EntrySetNumber(Entry, L"Disable_IKEv2_Fragmentation", Row->fDisableIKEv2Fragmentation);
    return Good;
}

/* What a new entry of the wizard starts from */
static
VOID
DefaultProperties(
    _Out_ RASENTRYW *Row)
{
    RtlZeroMemory(Row, sizeof(*Row));
    Row->dwSize = sizeof(*Row);
    Row->dwfOptions = RASEO_RequireMsCHAP2 | RASEO_RequireCHAP | RASEO_RequirePAP | RASEO_ShowDialingProgress | RASEO_PreviewUserPw |
                      RASEO_SharedPhoneNumbers | RASEO_PreviewPhoneNumber | RASEO_SecureLocalFiles | RASEO_SwCompression |
                      RASEO_ModemLights | RASEO_RemoteDefaultGateway | RASEO_IpHeaderCompression;
    Row->dwfOptions2 = RASEO2_IPv6RemoteDefaultGateway | RASEO2_SharePhoneNumbers | RASEO2_DontNegotiateMultilink |
                       RASEO2_SecureClientForMSNet | RASEO2_SecureFileAndPrint;
    Row->dwfNetProtocols = RASNP_Ip | RASNP_Ipv6;
    Row->dwFramingProtocol = RASFP_Ppp;
    wcscpy(Row->szDeviceType, RASDT_Modem);
    Row->dwSubEntries = 1;
    Row->dwDialMode = RASEDM_DialAll;
    Row->dwType = RASET_Phone;
    Row->dwEncryptionType = ET_Optional;
    Row->dwRedialCount = 3;
    Row->dwRedialPause = 60;
    CoCreateGuid(&Row->guidId);
}

DWORD
EntryToDial(
    PPHONEBOOK Phonebook,
    PENTRY Entry,
    RASRPC_DIAL *Dial)
{
    RASENTRYW Row;

    ReadProperties(Entry, &Row);
    if (Row.dwType == RASET_Phone || Row.dwType == RASET_Direct || Row.dwType == RASET_Broadband)
        return ERROR_DEVICE_DOES_NOT_EXIST;
    COPY(Dial->Entry, Entry->Name);
    COPY(Dial->Phonebook, Phonebook->Path);
    COPY(Dial->Server, Row.szLocalPhoneNumber);
    COPY(Dial->DeviceName, Row.szDeviceName);
    COPY(Dial->DnsSuffix, Row.szDnsSuffix);
    Dial->EntryId = Row.guidId;
    Dial->Strategy = Row.dwVpnStrategy;
    Dial->Options = Row.dwfOptions;
    Dial->Options2 = Row.dwfOptions2;
    Dial->Encryption = Row.dwEncryptionType;
    Dial->Protocols = Row.dwfNetProtocols;
    Dial->CustomAuth = Row.dwCustomAuthKey;
    if (Row.dwfOptions & RASEO_SpecificIpAddr)
        Dial->Address = *(PULONG)&Row.ipaddr;
    if (Row.dwfOptions & RASEO_SpecificNameServers)
    {
        Dial->Dns[0] = *(PULONG)&Row.ipaddrDns;
        Dial->Dns[1] = *(PULONG)&Row.ipaddrDnsAlt;
        Dial->Wins[0] = *(PULONG)&Row.ipaddrWins;
        Dial->Wins[1] = *(PULONG)&Row.ipaddrWinsAlt;
    }
    Dial->Metric = Row.dwIPv4InterfaceMetric;
    Dial->Metric6 = Row.dwIPv6InterfaceMetric;
    Dial->OutageTime = Row.dwNetworkOutageTime;
    Dial->IdleSeconds = Row.dwIdleDisconnectSeconds;
    Dial->EntryFlags = Phonebook->AllUsers ? RASCF_AllUsers : 0;
    return NO_ERROR;
}

static
DWORD
CheckName(
    _In_opt_ PCWSTR Name)
{
    SIZE_T Length;

    if (!Name)
        return ERROR_INVALID_PARAMETER;
    Length = wcslen(Name);
    if (!Length || Length > RAS_MaxEntryName || Name[0] == '.' || wcspbrk(Name, L"/\\:*?<>|"))
        return ERROR_INVALID_NAME;
    return NO_ERROR;
}

DWORD
APIENTRY
RasValidateEntryNameW(
    LPCWSTR Path,
    LPCWSTR Name)
{
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Entry;

    Error = CheckName(Name);
    if (Error != NO_ERROR)
        return Error;
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    PhonebookClose(Phonebook);
    if (Error == ERROR_CANNOT_FIND_PHONEBOOK_ENTRY)
        return NO_ERROR;
    return Error == NO_ERROR ? ERROR_ALREADY_EXISTS : Error;
}

DWORD
APIENTRY
RasGetEntryPropertiesW(
    LPCWSTR Path,
    LPCWSTR Name,
    LPRASENTRYW Row,
    LPDWORD Size,
    LPBYTE DeviceInfo,
    LPDWORD DeviceSize)
{
    PPHONEBOOK Phonebook;
    DWORD Error, Given;
    PENTRY Entry;

    if (!Size)
        return ERROR_INVALID_PARAMETER;
    Given = *Size;
    if (DeviceSize)
        *DeviceSize = 0;
    if (Row && Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    *Size = sizeof(*Row);
    if (!Name || !*Name)
    {
        if (!Row || Given < sizeof(*Row))
            return ERROR_BUFFER_TOO_SMALL;
        DefaultProperties(Row);
        return NO_ERROR;
    }

    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error != NO_ERROR)
        return Error;
    if (!Row || Given < sizeof(*Row))
        Error = ERROR_BUFFER_TOO_SMALL;
    else
        ReadProperties(Entry, Row);
    PhonebookClose(Phonebook);
    return Error;
}

/* Changes go to the phonebook that has the entry. A new one of an administrator is for all users, as on Windows 11 */
static
DWORD
OpenForChange(
    _In_opt_ PCWSTR Path,
    _In_ PCWSTR Name,
    _Out_ PPHONEBOOK *Phonebook,
    _Out_ PENTRY *Entry)
{
    WCHAR Default[MAX_PATH];
    BOOL AllUsers = FALSE;
    DWORD Error;

    Error = PhonebookLocate(Path, Name, Phonebook, Entry);
    if (Error != ERROR_CANNOT_FIND_PHONEBOOK_ENTRY)
        return Error;
    if (!Path)
    {
        AllUsers = IsAdministrator();
        Error = PhonebookPath(AllUsers, Default);
        if (Error != NO_ERROR)
            return Error;
    }
    return PhonebookOpen(Path ? Path : Default, AllUsers, Phonebook);
}

DWORD
APIENTRY
RasSetEntryPropertiesW(
    LPCWSTR Path,
    LPCWSTR Name,
    LPRASENTRYW Row,
    DWORD Size,
    LPBYTE DeviceInfo,
    DWORD DeviceSize)
{
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Entry;

    if (!Row)
        return ERROR_INVALID_PARAMETER;
    if (Size < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    Error = CheckName(Name);
    if (Error != NO_ERROR)
        return Error;
    /* IKEv2 proves who the user is with EAP, or the machine with a certificate or a key */
    if (Row->dwVpnStrategy == VS_Ikev2Only && !(Row->dwfOptions & RASEO_RequireEAP) &&
        !(Row->dwfOptions2 & (RASEO2_RequireMachineCertificates | RASEO2_UsePreSharedKeyForIkev2Initiator | RASEO2_UsePreSharedKeyForIkev2Responder)))
        return ERROR_INVALID_PARAMETER;

    PhonebookLock();
    Error = OpenForChange(Path, Name, &Phonebook, &Entry);
    if (Error == NO_ERROR)
    {
        if (!Entry)
            Entry = PhonebookAdd(Phonebook, Name);
        if (!Entry || !WriteProperties(Entry, Row))
            Error = ERROR_NOT_ENOUGH_MEMORY;
        else
            Error = PhonebookSave(Phonebook);
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
    return Error;
}

DWORD
APIENTRY
RasRenameEntryW(
    LPCWSTR Path,
    LPCWSTR Old,
    LPCWSTR New)
{
    PPHONEBOOK Phonebook;
    PENTRY Entry, Other;
    DWORD Error;

    if (!Old || !New)
        return ERROR_INVALID_PARAMETER;
    Error = CheckName(New);
    if (Error != NO_ERROR)
        return Error;
    PhonebookLock();
    Error = PhonebookLocate(Path, Old, &Phonebook, &Entry);
    if (Error == NO_ERROR)
    {
        Other = PhonebookFind(Phonebook, New);
        if (Other && Other != Entry)
        {
            Error = ERROR_ALREADY_EXISTS;
        }
        else
        {
            COPY(Entry->Name, New);
            Error = PhonebookSave(Phonebook);
        }
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
    return Error;
}

DWORD
APIENTRY
RasDeleteEntryW(
    LPCWSTR Path,
    LPCWSTR Name)
{
    RASRPC_CREDENTIALS All;
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Entry;
    GUID Guid;

    if (!Name)
        return ERROR_INVALID_PARAMETER;
    PhonebookLock();
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error == NO_ERROR)
    {
        Guid = EntryGuid(Entry);
        PhonebookRemove(Entry);
        Error = PhonebookSave(Phonebook);
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
    if (Error == NO_ERROR)
    {
        RtlZeroMemory(&All, sizeof(All));
        All.Mask = RASCM_UserName | RASCM_Password | RASCM_Domain | RASCM_PreSharedKey;
        CLIENT_CALL(Error, RasRpcSetCredentials(Binding, &Guid, &All, TRUE));
        Error = NO_ERROR;
    }
    return Error;
}

DWORD
APIENTRY
RasEnumEntriesW(
    LPCWSTR Reserved,
    LPCWSTR Path,
    LPRASENTRYNAMEW Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    PPHONEBOOK Phonebooks[2] = {NULL};
    WCHAR Default[MAX_PATH];
    ULONG Total = 0, Row = 0, i;
    PLIST_ENTRY Item;
    DWORD Error, Given;

    if (!Size || !Count)
        return ERROR_INVALID_PARAMETER;
    if (Rows && Rows->dwSize != sizeof(*Rows))
        return ERROR_INVALID_SIZE;
    Given = *Size;
    for (i = 0; i < (Path ? 1 : 2); i++)
    {
        Error = Path ? NO_ERROR : PhonebookPath(i, Default);
        if (Error == NO_ERROR)
            Error = PhonebookOpen(Path ? Path : Default, i, &Phonebooks[i]);
        if (Error != NO_ERROR)
        {
            if (Path)
                return Error;
            continue;
        }
        for (Item = Phonebooks[i]->Entries.Flink; Item != &Phonebooks[i]->Entries; Item = Item->Flink)
            Total++;
    }
    *Size = Total * sizeof(*Rows);
    *Count = Total;
    Error = NO_ERROR;
    if (Total && (!Rows || Given < *Size))
        Error = ERROR_BUFFER_TOO_SMALL;
    for (i = 0; i < ARRAYSIZE(Phonebooks); i++)
    {
        for (Item = Phonebooks[i] && Error == NO_ERROR ? Phonebooks[i]->Entries.Flink : NULL;
             Item && Item != &Phonebooks[i]->Entries; Item = Item->Flink, Row++)
        {
            RtlZeroMemory(&Rows[Row], sizeof(*Rows));
            Rows[Row].dwSize = sizeof(*Rows);
            Rows[Row].dwFlags = i ? REN_AllUsers : REN_User;
            COPY(Rows[Row].szEntryName, CONTAINING_RECORD(Item, ENTRY, ListEntry)->Name);
            COPY(Rows[Row].szPhonebookPath, Phonebooks[i]->Path);
        }
        PhonebookClose(Phonebooks[i]);
    }
    return Error;
}

DWORD
APIENTRY
RasEnumDevicesW(
    LPRASDEVINFOW Rows,
    LPDWORD Size,
    LPDWORD Count)
{
    ULONG Total = 0, Row = 0, i, j;
    DWORD Given;

    if (!Size || !Count)
        return ERROR_INVALID_PARAMETER;
    if (Rows && Rows->dwSize != sizeof(*Rows))
        return ERROR_INVALID_SIZE;
    if (Rows && !*Size)
        return ERROR_INVALID_SIZE;
    for (i = 0; i < ARRAYSIZE(Devices); i++)
        Total += Devices[i].Count;
    Given = *Size;
    *Size = Total * sizeof(*Rows);
    *Count = Total;
    if (!Rows || Given < *Size)
        return ERROR_BUFFER_TOO_SMALL;
    for (i = 0; i < ARRAYSIZE(Devices); i++)
    {
        for (j = 0; j < Devices[i].Count; j++, Row++)
        {
            RtlZeroMemory(&Rows[Row], sizeof(*Rows));
            Rows[Row].dwSize = sizeof(*Rows);
            wcscpy(Rows[Row].szDeviceType, Devices[i].Type);
            wcscpy(Rows[Row].szDeviceName, Devices[i].Name);
        }
    }
    return NO_ERROR;
}

static
DWORD
FindGuid(
    _In_opt_ PCWSTR Path,
    _In_ PCWSTR Name,
    _Out_ GUID *Guid)
{
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Entry;

    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error != NO_ERROR)
        return Error;
    *Guid = EntryGuid(Entry);
    PhonebookClose(Phonebook);
    return NO_ERROR;
}

DWORD
APIENTRY
RasGetCredentialsW(
    LPCWSTR Path,
    LPCWSTR Name,
    LPRASCREDENTIALSW Credentials)
{
    RASRPC_CREDENTIALS Saved;
    DWORD Error;
    GUID Guid;

    if (!Name || !Credentials)
        return ERROR_INVALID_PARAMETER;
    if (Credentials->dwSize != sizeof(*Credentials))
        return ERROR_INVALID_SIZE;
    Error = FindGuid(Path, Name, &Guid);
    if (Error != NO_ERROR)
        return Error;
    RtlZeroMemory(&Saved, sizeof(Saved));
    Saved.Mask = Credentials->dwMask;
    CLIENT_CALL(Error, RasRpcGetCredentials(Binding, &Guid, &Saved));
    if (Error != NO_ERROR)
        return Error;
    Credentials->dwMask = Saved.Mask;
    COPY(Credentials->szUserName, Saved.User);
    COPY(Credentials->szPassword, Saved.Password);
    COPY(Credentials->szDomain, Saved.Domain);
    return NO_ERROR;
}

DWORD
APIENTRY
RasSetCredentialsW(
    LPCWSTR Path,
    LPCWSTR Name,
    LPRASCREDENTIALSW Credentials,
    BOOL Clear)
{
    RASRPC_CREDENTIALS New;
    DWORD Error;
    GUID Guid;

    if (!Name || !Credentials)
        return ERROR_INVALID_PARAMETER;
    if (Credentials->dwSize != sizeof(*Credentials))
        return ERROR_INVALID_SIZE;
    Error = FindGuid(Path, Name, &Guid);
    if (Error != NO_ERROR)
        return Error;
    RtlZeroMemory(&New, sizeof(New));
    New.Mask = Credentials->dwMask;
    if (!Clear)
    {
        COPY(New.User, Credentials->szUserName);
        COPY(New.Password, Credentials->szPassword);
        COPY(New.Domain, Credentials->szDomain);
    }
    CLIENT_CALL(Error, RasRpcSetCredentials(Binding, &Guid, &New, Clear));
    SecureZeroMemory(&New, sizeof(New));
    return Error;
}

DWORD
APIENTRY
RasGetEntryDialParamsW(
    LPCWSTR Path,
    LPRASDIALPARAMSW Parameters,
    LPBOOL HavePassword)
{
    RASCREDENTIALSW Credentials;
    DWORD Error;

    if (!Parameters || !HavePassword)
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    Credentials.dwSize = sizeof(Credentials);
    Credentials.dwMask = RASCM_UserName | RASCM_Password | RASCM_Domain;
    Error = RasGetCredentialsW(Path, Parameters->szEntryName, &Credentials);
    if (Error != NO_ERROR)
        return Error;
    Parameters->szPhoneNumber[0] = 0;
    Parameters->szCallbackNumber[0] = 0;
    Parameters->dwSubEntry = 0;
    wcscpy(Parameters->szUserName, Credentials.szUserName);
    wcscpy(Parameters->szPassword, Credentials.szPassword);
    wcscpy(Parameters->szDomain, Credentials.szDomain);
    *HavePassword = (Credentials.dwMask & RASCM_Password) != 0;
    return NO_ERROR;
}

/* Windows 11 saves no password here, that takes RasSetCredentials; to remove it empties all of the record */
DWORD
APIENTRY
RasSetEntryDialParamsW(
    LPCWSTR Path,
    LPRASDIALPARAMSW Parameters,
    BOOL RemovePassword)
{
    RASRPC_CREDENTIALS New;
    DWORD Error;
    GUID Guid;

    if (!Parameters)
        return ERROR_INVALID_PARAMETER;
    if (Parameters->dwSize != sizeof(*Parameters))
        return ERROR_INVALID_SIZE;
    Error = FindGuid(Path, Parameters->szEntryName, &Guid);
    if (Error != NO_ERROR)
        return Error;
    RtlZeroMemory(&New, sizeof(New));
    New.Mask = RASCM_UserName | RASCM_Domain | (RemovePassword ? RASCM_Password | RASRPC_CREDENTIALS_EXIST : 0);
    COPY(New.User, Parameters->szUserName);
    COPY(New.Domain, Parameters->szDomain);
    CLIENT_CALL(Error, RasRpcSetCredentials(Binding, &Guid, &New, RemovePassword != FALSE));
    return Error;
}

DWORD
APIENTRY
RasGetSubEntryPropertiesW(
    LPCWSTR Path,
    LPCWSTR Name,
    DWORD SubEntry,
    LPRASSUBENTRYW Row,
    LPDWORD Size,
    LPBYTE DeviceInfo,
    LPDWORD DeviceSize)
{
    PPHONEBOOK Phonebook;
    DWORD Error, Given;
    PENTRY Entry;

    if (!Name || !Size)
        return ERROR_INVALID_PARAMETER;
    if (Row && Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    if (DeviceSize)
        *DeviceSize = 0;
    Given = *Size;
    *Size = sizeof(*Row);
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error != NO_ERROR)
        return Error;
    if (SubEntry != 1)
    {
        Error = ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
    }
    else if (!Row || Given < sizeof(*Row))
    {
        Error = ERROR_BUFFER_TOO_SMALL;
    }
    else
    {
        RtlZeroMemory(Row, sizeof(*Row));
        Row->dwSize = sizeof(*Row);
        COPY(Row->szDeviceType, EntryText(Entry, L"DEVICE"));
        COPY(Row->szDeviceName, EntryText(Entry, L"Device"));
        COPY(Row->szLocalPhoneNumber, EntryText(Entry, L"PhoneNumber"));
    }
    PhonebookClose(Phonebook);
    return Error;
}

DWORD
APIENTRY
RasSetSubEntryPropertiesW(
    LPCWSTR Path,
    LPCWSTR Name,
    DWORD SubEntry,
    LPRASSUBENTRYW Row,
    DWORD Size,
    LPBYTE DeviceInfo,
    DWORD DeviceSize)
{
    PPHONEBOOK Phonebook;
    DWORD Error;
    PENTRY Entry;

    if (!Name || !Row)
        return ERROR_INVALID_PARAMETER;
    if (Size < sizeof(*Row))
        return ERROR_BUFFER_TOO_SMALL;
    if (Row->dwSize != sizeof(*Row))
        return ERROR_INVALID_SIZE;
    PhonebookLock();
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error == NO_ERROR)
    {
        /* TODO: several links in one connection */
        if (SubEntry != 1)
            Error = ERROR_CANNOT_FIND_PHONEBOOK_ENTRY;
        else if (!EntrySetText(Entry, L"PhoneNumber", Row->szLocalPhoneNumber))
            Error = ERROR_NOT_ENOUGH_MEMORY;
        else
            Error = PhonebookSave(Phonebook);
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
    return Error;
}

DWORD
APIENTRY
RasDeleteSubEntryW(
    LPCWSTR Path,
    LPCWSTR Name,
    DWORD SubEntry)
{
    PPHONEBOOK Phonebook;
    PENTRY Entry;
    DWORD Error;

    if (!Name)
        return ERROR_INVALID_PARAMETER;
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    PhonebookClose(Phonebook);
    return Error == NO_ERROR ? ERROR_CANNOT_DELETE : Error;
}

DWORD
APIENTRY
RasGetCustomAuthDataW(
    LPCWSTR Path,
    LPCWSTR Name,
    BYTE *Data,
    DWORD *Size)
{
    PPHONEBOOK Phonebook;
    WCHAR Byte[3] = {0};
    DWORD Error, Given, i;
    PENTRY Entry;
    PCWSTR Text;

    if (!Name || !Size)
        return ERROR_INVALID_PARAMETER;
    Given = *Size;
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error != NO_ERROR)
        return Error;
    Text = EntryText(Entry, L"CustomAuthData");
    *Size = (DWORD)wcslen(Text) / 2;
    if (*Size && (!Data || Given < *Size))
        Error = ERROR_BUFFER_TOO_SMALL;
    for (i = 0; i < *Size && Error == NO_ERROR; i++)
    {
        Byte[0] = Text[2 * i];
        Byte[1] = Text[2 * i + 1];
        Data[i] = (BYTE)wcstoul(Byte, NULL, 16);
    }
    PhonebookClose(Phonebook);
    return Error;
}

DWORD
APIENTRY
RasSetCustomAuthDataW(
    LPCWSTR Path,
    LPCWSTR Name,
    BYTE *Data,
    DWORD Size)
{
    PPHONEBOOK Phonebook;
    DWORD Error, i;
    PENTRY Entry;
    PWSTR Text;

    if (!Name || (Size && !Data) || Size > 0x100000)
        return ERROR_INVALID_PARAMETER;
    Text = malloc((2 * Size + 1) * sizeof(WCHAR));
    if (!Text)
        return ERROR_NOT_ENOUGH_MEMORY;
    Text[0] = 0;
    for (i = 0; i < Size; i++)
        _snwprintf(Text + 2 * i, 3, L"%02X", Data[i]);
    PhonebookLock();
    Error = PhonebookLocate(Path, Name, &Phonebook, &Entry);
    if (Error == NO_ERROR)
    {
        Error = EntrySetText(Entry, L"CustomAuthData", Text) ? PhonebookSave(Phonebook) : ERROR_NOT_ENOUGH_MEMORY;
        PhonebookClose(Phonebook);
    }
    PhonebookUnlock();
    free(Text);
    return Error;
}
