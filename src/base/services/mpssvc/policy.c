/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Parse bounded Windows Firewall policy rule strings
 * COPYRIGHT:   Copyright 2026 Ostap Brehin <osbre@protonmail.com>
 */

#include "mpssvc_policy.h"

#define MPS_VERSION_MAJOR 10
#define MPS_VERSION_MINOR 0

/* The rule grammar of [MS-GPFAS] 2.2.2.19 is ABNF, where literal strings ignore case */
static BOOL
MpsSliceEquals(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ PCWSTR Expected)
{
    SIZE_T Index;

    for (Index = 0; Index < Length && Expected[Index] != UNICODE_NULL; Index++)
    {
        WCHAR Left = Text[Index], Right = Expected[Index];

        if (Left >= L'A' && Left <= L'Z')
            Left += L'a' - L'A';
        if (Right >= L'A' && Right <= L'Z')
            Right += L'a' - L'A';
        if (Left != Right)
            return FALSE;
    }

    return Index == Length && Expected[Index] == UNICODE_NULL;
}

static DWORD
MpsParseNumber(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ UINT32 Maximum,
    _Out_ UINT32 *Number)
{
    UINT32 Value = 0;
    SIZE_T Index;

    if (Length == 0)
        return ERROR_INVALID_DATA;

    for (Index = 0; Index < Length; Index++)
    {
        UINT32 Digit;

        if (Text[Index] < L'0' || Text[Index] > L'9')
            return ERROR_INVALID_DATA;

        Digit = Text[Index] - L'0';
        if (Value > (Maximum - Digit) / 10)
            return ERROR_INVALID_DATA;

        Value = Value * 10 + Digit;
    }

    *Number = Value;
    return ERROR_SUCCESS;
}

static DWORD
MpsParsePortNumber(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Out_ USHORT *Port)
{
    UINT32 Value;

    if (Length > 5)
        return ERROR_INVALID_DATA;

    DWORD Error = MpsParseNumber(Text, Length, 65535, &Value);

    if (Error == ERROR_SUCCESS)
        *Port = (USHORT)Value;

    return Error;
}

static DWORD
MpsParseIpv4DottedQuad(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Out_ UINT32 *Address)
{
    UINT32 Octets[4];
    SIZE_T Start = 0, End, Index;
    DWORD Error;

    *Address = 0;
    for (Index = 0; Index < 4; Index++)
    {
        End = Start;
        while (End < Length && Text[End] != L'.')
            End++;

        if (End == Start || End - Start > 3)
            return ERROR_INVALID_DATA;

        Error = MpsParseNumber(Text + Start, End - Start, 255, &Octets[Index]);
        if (Error != ERROR_SUCCESS)
            return Error;

        if (Index < 3)
        {
            if (End == Length || Text[End] != L'.')
                return ERROR_INVALID_DATA;
            Start = End + 1;
        }
        else
        {
            if (End != Length)
                return ERROR_INVALID_DATA;
        }
    }

    *Address = (Octets[0] << 24) | (Octets[1] << 16) | (Octets[2] << 8) | Octets[3];
    return ERROR_SUCCESS;
}

static DWORD
MpsParseIpv6(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Out_writes_(16) UCHAR *Address)
{
    UINT32 Groups[8];
    UINT32 Count = 0, Gap = MAXUINT32, Index, Tail;
    SIZE_T Position = 0;

    ZeroMemory(Address, 16);
    if (Length >= 2 && Text[0] == L':' && Text[1] == L':')
    {
        Gap = 0;
        Position = 2;
    }
    while (Position < Length)
    {
        SIZE_T Start = Position;
        UINT32 Value = 0, V4;

        while (Position < Length && Text[Position] != L':' && Text[Position] != L'.')
        {
            WCHAR Char = Text[Position];

            if (Char >= L'0' && Char <= L'9')
                Char -= L'0';
            else if (Char >= L'a' && Char <= L'f')
                Char -= L'a' - 10;
            else if (Char >= L'A' && Char <= L'F')
                Char -= L'A' - 10;
            else
                return ERROR_INVALID_DATA;
            Value = Value << 4 | Char;
            Position++;
            if (Position - Start > 4)
                return ERROR_INVALID_DATA;
        }
        if (Position == Start || Count == ARRAYSIZE(Groups))
            return ERROR_INVALID_DATA;
        if (Position < Length && Text[Position] == L'.')
        {
            if (Count > ARRAYSIZE(Groups) - 2 ||
                MpsParseIpv4DottedQuad(Text + Start, Length - Start, &V4) != ERROR_SUCCESS)
                return ERROR_INVALID_DATA;
            Groups[Count++] = V4 >> 16;
            Groups[Count++] = V4 & 0xFFFF;
            break;
        }
        Groups[Count++] = Value;
        if (Position == Length)
            break;
        Position++;
        if (Position == Length)
            return ERROR_INVALID_DATA;
        if (Text[Position] == L':')
        {
            if (Gap != MAXUINT32)
                return ERROR_INVALID_DATA;
            Gap = Count;
            Position++;
        }
    }
    if (Gap == MAXUINT32 ? Count != ARRAYSIZE(Groups) : Count >= ARRAYSIZE(Groups))
        return ERROR_INVALID_DATA;

    Tail = Gap == MAXUINT32 ? 0 : Count - Gap;
    for (Index = 0; Index < Count; Index++)
    {
        UINT32 Slot = Index < Count - Tail ? Index : ARRAYSIZE(Groups) - Count + Index;

        Address[Slot * 2] = (UCHAR)(Groups[Index] >> 8);
        Address[Slot * 2 + 1] = (UCHAR)Groups[Index];
    }
    return ERROR_SUCCESS;
}

BOOL
MpsAddV4Subnet(
    _Inout_ MPS_ADDRESSES *Addresses,
    _In_ UINT32 Address,
    _In_ UINT32 PrefixLength)
{
    UINT32 Mask = PrefixLength == 0 ? 0 : MAXUINT32 << (32 - PrefixLength);

    if (PrefixLength > 32 || Addresses->V4Count == MPS_MAX_ADDRESSES)
        return FALSE;
    Addresses->V4[Addresses->V4Count].First = Address & Mask;
    Addresses->V4[Addresses->V4Count].Last = Address | ~Mask;
    Addresses->V4Count++;
    return TRUE;
}

BOOL
MpsAddV6Subnet(
    _Inout_ MPS_ADDRESSES *Addresses,
    _In_reads_(16) const UCHAR *Address,
    _In_ UINT32 PrefixLength)
{
    MPS_V6_RANGE *Range = &Addresses->V6[Addresses->V6Count];
    UINT32 Index;

    if (PrefixLength > 128 || Addresses->V6Count == MPS_MAX_ADDRESSES)
        return FALSE;
    for (Index = 0; Index < 16; Index++)
    {
        UINT32 Bits = PrefixLength > Index * 8 ? min(PrefixLength - Index * 8, 8) : 0;
        UCHAR Mask = (UCHAR)(0xFF00 >> Bits);

        Range->First[Index] = Address[Index] & Mask;
        Range->Last[Index] = Address[Index] | (UCHAR)~Mask;
    }
    Addresses->V6Count++;
    return TRUE;
}

static DWORD
MpsParseMask(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ BOOL Ipv6,
    _Out_ UINT32 *PrefixLength)
{
    UINT32 Mask;

    if (MpsParseNumber(Text, Length, Ipv6 ? 128 : 32, PrefixLength) == ERROR_SUCCESS)
        return ERROR_SUCCESS;
    if (Ipv6 || MpsParseIpv4DottedQuad(Text, Length, &Mask) != ERROR_SUCCESS || (~Mask & (~Mask + 1)) != 0)
        return ERROR_INVALID_DATA;
    for (*PrefixLength = 0; Mask != 0; Mask <<= 1)
        (*PrefixLength)++;
    return ERROR_SUCCESS;
}

static BOOL
MpsFindAddressKeyword(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Out_ UINT32 *Keyword)
{
    static const PCWSTR Names[MpsAddressKeywordMax] =
    {
        [MpsAddressLocalSubnet] = L"LocalSubnet",
        [MpsAddressDns] = L"DNS",
        [MpsAddressDhcp] = L"DHCP",
        [MpsAddressWins] = L"WINS",
        [MpsAddressDefaultGateway] = L"DefaultGateway",
    };

    for (*Keyword = 0; *Keyword < ARRAYSIZE(Names); (*Keyword)++)
    {
        if (MpsSliceEquals(Text, Length, Names[*Keyword]))
            return TRUE;
    }
    return FALSE;
}

static DWORD
MpsAddAddress(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ BOOL Ipv6,
    _Inout_ MPS_ADDRESSES *Addresses)
{
    SIZE_T Split = 0;
    UINT32 Keyword, First, Last, PrefixLength;
    UCHAR First6[16], Last6[16];
    WCHAR Separator;

    if (MpsFindAddressKeyword(Text, Length, &Keyword))
    {
        if (Ipv6)
            Addresses->V6Keywords |= 1u << Keyword;
        else
            Addresses->V4Keywords |= 1u << Keyword;
        return ERROR_SUCCESS;
    }

    while (Split < Length && Text[Split] != L'/' && Text[Split] != L'-')
        Split++;
    Separator = Split < Length ? Text[Split] : UNICODE_NULL;
    if ((Ipv6 ? MpsParseIpv6(Text, Split, First6) : MpsParseIpv4DottedQuad(Text, Split, &First)) != ERROR_SUCCESS)
        return ERROR_INVALID_DATA;

    if (Separator != L'-')
    {
        PrefixLength = Ipv6 ? 128 : 32;
        if (Separator == L'/' &&
            MpsParseMask(Text + Split + 1, Length - Split - 1, Ipv6, &PrefixLength) != ERROR_SUCCESS)
            return ERROR_INVALID_DATA;
        if (Ipv6 ? !MpsAddV6Subnet(Addresses, First6, PrefixLength) : !MpsAddV4Subnet(Addresses, First, PrefixLength))
            return ERROR_BUFFER_OVERFLOW;
        return ERROR_SUCCESS;
    }

    Text += Split + 1;
    Length -= Split + 1;
    if (Ipv6)
    {
        if (MpsParseIpv6(Text, Length, Last6) != ERROR_SUCCESS || memcmp(First6, Last6, sizeof(First6)) > 0)
            return ERROR_INVALID_DATA;
        if (Addresses->V6Count == MPS_MAX_ADDRESSES)
            return ERROR_BUFFER_OVERFLOW;
        CopyMemory(Addresses->V6[Addresses->V6Count].First, First6, sizeof(First6));
        CopyMemory(Addresses->V6[Addresses->V6Count++].Last, Last6, sizeof(Last6));
        return ERROR_SUCCESS;
    }
    if (MpsParseIpv4DottedQuad(Text, Length, &Last) != ERROR_SUCCESS || First > Last)
        return ERROR_INVALID_DATA;
    if (Addresses->V4Count == MPS_MAX_ADDRESSES)
        return ERROR_BUFFER_OVERFLOW;
    Addresses->V4[Addresses->V4Count].First = First;
    Addresses->V4[Addresses->V4Count++].Last = Last;
    return ERROR_SUCCESS;
}

static DWORD
MpsAddIcmp(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Inout_ MPS_FIREWALL_RULE *Rule)
{
    SIZE_T Colon = 0;
    UINT32 Type, Code = 0;
    BOOL AnyCode;

    while (Colon < Length && Text[Colon] != L':')
        Colon++;
    if (Colon == Length || MpsParseNumber(Text, Colon, 255, &Type) != ERROR_SUCCESS)
        return ERROR_INVALID_DATA;
    Text += Colon + 1;
    Length -= Colon + 1;
    AnyCode = MpsSliceEquals(Text, Length, L"*");
    if (!AnyCode && MpsParseNumber(Text, Length, 255, &Code) != ERROR_SUCCESS)
        return ERROR_INVALID_DATA;
    if (Rule->IcmpCount == MPS_MAX_ICMP)
        return ERROR_BUFFER_OVERFLOW;
    Rule->Icmp[Rule->IcmpCount].Type = (UINT8)Type;
    Rule->Icmp[Rule->IcmpCount].Code = (UINT8)Code;
    Rule->Icmp[Rule->IcmpCount++].AnyCode = (BOOLEAN)AnyCode;
    return ERROR_SUCCESS;
}

static BOOL
MpsIsPortKeyword(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ BOOL Local,
    _In_ UINT32 PortVersion)
{
    if (Local)
    {
        if (PortVersion == 0 &&
            (MpsSliceEquals(Text, Length, L"RPC") ||
             MpsSliceEquals(Text, Length, L"RPC-EPMap") ||
             MpsSliceEquals(Text, Length, L"Teredo")))
            return TRUE;

        if (PortVersion == 1 &&
            (MpsSliceEquals(Text, Length, L"IPTLSIn") ||
             MpsSliceEquals(Text, Length, L"IPHTTPSIn")))
            return TRUE;

        if (PortVersion == 2 &&
            (MpsSliceEquals(Text, Length, L"DHCP") ||
             MpsSliceEquals(Text, Length, L"Ply2Disc") ||
             MpsSliceEquals(Text, Length, L"mDNS") ||
             MpsSliceEquals(Text, Length, L"TcpCDPSvc")))
            return TRUE;
    }
    else
    {
        if (PortVersion == 1 &&
            (MpsSliceEquals(Text, Length, L"IPTLSOut") ||
             MpsSliceEquals(Text, Length, L"IPHTTPSOut")))
            return TRUE;

        if (PortVersion == 2 && MpsSliceEquals(Text, Length, L"CortanaOut"))
            return TRUE;
    }

    return FALSE;
}

static DWORD
MpsAddSinglePortRange(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ BOOL Local,
    _In_ UINT32 PortVersion,
    _Inout_ MPS_FIREWALL_RULE *Rule)
{
    SIZE_T Index;
    USHORT First, Last;
    DWORD Error;
    MPS_PORT_RANGE *Ports;
    UINT32 *Count;

    if (Length == 0)
        return ERROR_INVALID_DATA;

    if (Local && PortVersion == 0 && MpsSliceEquals(Text, Length, L"RPC-EPMap"))
    {
        Text = L"135";
        Length = 3;
    }
    else if (Local && PortVersion == 0 && MpsSliceEquals(Text, Length, L"RPC"))
    {
        Text = L"49152-65535";
        Length = 11;
        Rule->DynamicRpc = TRUE;
    }
    else if (MpsIsPortKeyword(Text, Length, Local, PortVersion))
    {
        /* TODO: Teredo, IP-HTTPS, DHCP, Ply2Disc, mDNS and TcpCDPSvc ports */
        Rule->Unsupported = TRUE;
        return ERROR_SUCCESS;
    }

    for (Index = 0; Index < Length; Index++)
    {
        if (Text[Index] == L'-')
            break;
    }

    if (Index == Length)
    {
        Error = MpsParsePortNumber(Text, Length, &First);
        if (Error == ERROR_SUCCESS)
            Last = First;
    }
    else
    {
        Error = MpsParsePortNumber(Text, Index, &First);
        if (Error == ERROR_SUCCESS)
            Error = MpsParsePortNumber(Text + Index + 1, Length - Index - 1, &Last);
        if (Error == ERROR_SUCCESS && First > Last)
            Error = ERROR_INVALID_DATA;
    }

    if (Error != ERROR_SUCCESS)
        return Error;

    if (Local)
    {
        Ports = Rule->LocalPorts;
        Count = &Rule->LocalPortCount;
    }
    else
    {
        Ports = Rule->RemotePorts;
        Count = &Rule->RemotePortCount;
    }

    if (*Count == MPS_MAX_PORTS)
        return ERROR_BUFFER_OVERFLOW;

    Ports[*Count].First = First;
    Ports[*Count].Last = Last;
    (*Count)++;
    return ERROR_SUCCESS;
}

static DWORD
MpsAddPorts(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _In_ BOOL Local,
    _In_ UINT32 PortVersion,
    _Inout_ MPS_FIREWALL_RULE *Rule)
{
    SIZE_T Start = 0;
    SIZE_T End;
    DWORD Error;

    if (Length == 0 || Text[0] == L',' || Text[Length - 1] == L',')
        return ERROR_INVALID_DATA;

    while (Start < Length)
    {
        End = Start;
        while (End < Length && Text[End] != L',')
            End++;

        if (End == Start)
            return ERROR_INVALID_DATA;

        Error = MpsAddSinglePortRange(Text + Start, End - Start, Local, PortVersion, Rule);
        if (Error != ERROR_SUCCESS)
            return Error;

        if (End < Length && Text[End] == L',')
            Start = End + 1;
        else
            Start = End;
    }

    return ERROR_SUCCESS;
}

static DWORD
MpsCopySlice(
    _Out_writes_(Capacity) PWSTR Destination,
    _In_ SIZE_T Capacity,
    _In_reads_(Length) PCWSTR Source,
    _In_ SIZE_T Length)
{
    if (Length >= Capacity)
        return ERROR_BUFFER_OVERFLOW;

    CopyMemory(Destination, Source, Length * sizeof(WCHAR));
    Destination[Length] = UNICODE_NULL;
    return ERROR_SUCCESS;
}

/* The operating system type, its major and its minor version */
static DWORD
MpsParsePlatform(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Inout_ MPS_FIREWALL_RULE *Rule)
{
    UINT32 Numbers[3];
    SIZE_T Start = 0, End, Index;

    for (Index = 0; Index < ARRAYSIZE(Numbers); Index++)
    {
        End = Start;
        while (End < Length && Text[End] != L':')
            End++;
        if ((End == Length) != (Index == ARRAYSIZE(Numbers) - 1) ||
            MpsParseNumber(Text + Start, End - Start, 255, &Numbers[Index]) != ERROR_SUCCESS)
            return ERROR_INVALID_DATA;
        Start = End + 1;
    }
    Rule->PlatformMajor = Numbers[1];
    Rule->PlatformMinor = Numbers[2];
    return ERROR_SUCCESS;
}

static DWORD
MpsParseVersion(
    _In_reads_(Length) PCWSTR Text,
    _In_ SIZE_T Length,
    _Out_ SIZE_T *Consumed)
{
    SIZE_T Separator = 0;
    SIZE_T End = 0;
    UINT32 Major, Minor;
    DWORD Error;

    if (Length < 5 || (Text[0] != L'v' && Text[0] != L'V'))
        return ERROR_INVALID_DATA;

    while (Separator < Length && Text[Separator] != L'.')
        Separator++;

    if (Separator <= 1 || Separator >= Length || Separator - 1 > 3)
        return ERROR_INVALID_DATA;

    Error = MpsParseNumber(Text + 1, Separator - 1, 255, &Major);
    if (Error != ERROR_SUCCESS)
        return Error;

    End = Separator + 1;
    while (End < Length && Text[End] != L'|')
        End++;

    if (End == Length || End == Separator + 1 || End - Separator - 1 > 3)
        return ERROR_INVALID_DATA;

    Error = MpsParseNumber(Text + Separator + 1, End - Separator - 1, 255, &Minor);
    if (Error != ERROR_SUCCESS || Major != 2)
        return ERROR_INVALID_DATA;
    UNREFERENCED_PARAMETER(Minor);

    *Consumed = End + 1;
    return ERROR_SUCCESS;
}

static DWORD
MpsParseField(
    _In_reads_(FieldLength) PCWSTR Field,
    _In_ SIZE_T FieldLength,
    _Inout_ MPS_FIREWALL_RULE *Rule)
{
    SIZE_T Equals = 0;
    SIZE_T ValueLength;
    PCWSTR Value;
    UINT32 Number;
    DWORD Error;

    while (Equals < FieldLength && Field[Equals] != L'=')
        Equals++;

    if (Equals == 0 || Equals == FieldLength)
        return ERROR_INVALID_DATA;

    Value = Field + Equals + 1;
    ValueLength = FieldLength - Equals - 1;

    if (ValueLength == 0)
    {
        if (MpsSliceEquals(Field, Equals, L"Desc") ||
            MpsSliceEquals(Field, Equals, L"EmbedCtxt"))
            return ERROR_SUCCESS;

        return ERROR_INVALID_DATA;
    }

    if (MpsSliceEquals(Field, Equals, L"Action"))
    {
        if (Rule->HasAction)
            return ERROR_INVALID_DATA;
        Rule->HasAction = TRUE;

        if (MpsSliceEquals(Value, ValueLength, L"Allow"))
            Rule->Action = MpsRuleActionAllow;
        else if (MpsSliceEquals(Value, ValueLength, L"Block"))
            Rule->Action = MpsRuleActionBlock;
        else if (MpsSliceEquals(Value, ValueLength, L"ByPass"))
        {
            Rule->Action = MpsRuleActionBypass;
            Rule->NeverApplies = TRUE;
        }
        else
            return ERROR_INVALID_DATA;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"Dir"))
    {
        if (Rule->HasDirection)
            return ERROR_INVALID_DATA;
        Rule->HasDirection = TRUE;
        if (MpsSliceEquals(Value, ValueLength, L"In"))
            Rule->Inbound = TRUE;
        else if (MpsSliceEquals(Value, ValueLength, L"Out"))
            Rule->Inbound = FALSE;
        else
            return ERROR_INVALID_DATA;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"Active"))
    {
        if (Rule->HasActive)
            return ERROR_INVALID_DATA;
        Rule->HasActive = TRUE;
        if (MpsSliceEquals(Value, ValueLength, L"TRUE"))
            Rule->Active = TRUE;
        else if (!MpsSliceEquals(Value, ValueLength, L"FALSE"))
            return ERROR_INVALID_DATA;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"Protocol"))
    {
        if (Rule->HasProtocol || ValueLength > 3)
            return ERROR_INVALID_DATA;
        Error = MpsParseNumber(Value, ValueLength, 256, &Number);
        if (Error != ERROR_SUCCESS)
            return Error;
        Rule->Protocol = Number;
        Rule->HasProtocol = TRUE;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"LPort") ||
        MpsSliceEquals(Field, Equals, L"LPort2_10"))
    {
        if (!Rule->HasProtocol || (Rule->Protocol != 6 && Rule->Protocol != 17))
            return ERROR_INVALID_DATA;
        return MpsAddPorts(Value,
                          ValueLength,
                          TRUE,
                          MpsSliceEquals(Field, Equals, L"LPort2_10") ? 1 : 0,
                          Rule);
    }

    if (MpsSliceEquals(Field, Equals, L"RPort") ||
        MpsSliceEquals(Field, Equals, L"RPort2_10"))
    {
        if (!Rule->HasProtocol || (Rule->Protocol != 6 && Rule->Protocol != 17))
            return ERROR_INVALID_DATA;
        return MpsAddPorts(Value,
                          ValueLength,
                          FALSE,
                          MpsSliceEquals(Field, Equals, L"RPort2_10") ? 1 : 0,
                          Rule);
    }

    if (MpsSliceEquals(Field, Equals, L"LPort2_20"))
    {
        if (!Rule->HasProtocol || (Rule->Protocol != 6 && Rule->Protocol != 17))
            return ERROR_INVALID_DATA;
        if (!MpsIsPortKeyword(Value, ValueLength, TRUE, 2))
            return ERROR_INVALID_DATA;
        Rule->Unsupported = TRUE;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"Profile"))
    {
        Rule->HasProfile = TRUE;
        if (MpsSliceEquals(Value, ValueLength, L"Domain"))
            Rule->ProfileMask |= MPS_PROFILE_DOMAIN;
        else if (MpsSliceEquals(Value, ValueLength, L"Private"))
            Rule->ProfileMask |= MPS_PROFILE_PRIVATE;
        else if (MpsSliceEquals(Value, ValueLength, L"Public"))
            Rule->ProfileMask |= MPS_PROFILE_PUBLIC;
        else
            return ERROR_INVALID_DATA;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"LA4") || MpsSliceEquals(Field, Equals, L"LA6"))
        return MpsAddAddress(Value, ValueLength, Field[2] == L'6', &Rule->LocalAddresses);

    if (MpsSliceEquals(Field, Equals, L"RA4") || MpsSliceEquals(Field, Equals, L"RA6"))
        return MpsAddAddress(Value, ValueLength, Field[2] == L'6', &Rule->RemoteAddresses);

    if (MpsSliceEquals(Field, Equals, L"ICMP4") || MpsSliceEquals(Field, Equals, L"ICMP6"))
    {
        if (!Rule->HasProtocol || Rule->Protocol != (Field[4] == L'6' ? 58 : 1))
            return ERROR_INVALID_DATA;
        return MpsAddIcmp(Value, ValueLength, Rule);
    }

    if (MpsSliceEquals(Field, Equals, L"IFType"))
    {
        if (MpsSliceEquals(Value, ValueLength, L"Lan"))
            Rule->InterfaceTypes |= MPS_INTERFACE_LAN;
        else if (MpsSliceEquals(Value, ValueLength, L"Wireless"))
            Rule->InterfaceTypes |= MPS_INTERFACE_WIRELESS;
        else if (MpsSliceEquals(Value, ValueLength, L"RemoteAccess"))
            Rule->InterfaceTypes |= MPS_INTERFACE_REMOTE_ACCESS;
        else
            return ERROR_INVALID_DATA;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"LUAuth"))
        return MpsCopySlice(Rule->Users, ARRAYSIZE(Rule->Users), Value, ValueLength);

    if (MpsSliceEquals(Field, Equals, L"Platform"))
        return MpsParsePlatform(Value, ValueLength, Rule);

    if (MpsSliceEquals(Field, Equals, L"Platform2"))
    {
        if (!MpsSliceEquals(Value, ValueLength, L"GTEQ"))
            return ERROR_INVALID_DATA;
        Rule->PlatformOrLater = TRUE;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"Edge") ||
        MpsSliceEquals(Field, Equals, L"Defer") ||
        MpsSliceEquals(Field, Equals, L"LSM") ||
        MpsSliceEquals(Field, Equals, L"SkipVer") ||
        MpsSliceEquals(Field, Equals, L"PCross"))
        return ERROR_SUCCESS;

    /* A package or a verified peer: there are no app containers and no IPsec to match them */
    if (MpsSliceEquals(Field, Equals, L"Security") ||
        MpsSliceEquals(Field, Equals, L"Security2") ||
        MpsSliceEquals(Field, Equals, L"Security2_9") ||
        MpsSliceEquals(Field, Equals, L"RMAuth") ||
        MpsSliceEquals(Field, Equals, L"RUAuth") ||
        MpsSliceEquals(Field, Equals, L"AppPkgId") ||
        MpsSliceEquals(Field, Equals, L"PFN"))
    {
        Rule->NeverApplies = TRUE;
        return ERROR_SUCCESS;
    }

    if (MpsSliceEquals(Field, Equals, L"App"))
    {
        if (Rule->HasApplication)
            return ERROR_INVALID_DATA;
        Error = MpsCopySlice(Rule->Application,
                             ARRAYSIZE(Rule->Application),
                             Value,
                             ValueLength);
        if (Error == ERROR_SUCCESS)
            Rule->HasApplication = TRUE;
        return Error;
    }

    if (MpsSliceEquals(Field, Equals, L"Svc"))
    {
        if (Rule->HasService)
            return ERROR_INVALID_DATA;
        Rule->HasService = TRUE;
        if (MpsSliceEquals(Value, ValueLength, L"*"))
            return ERROR_SUCCESS;
        return MpsCopySlice(Rule->Service, ARRAYSIZE(Rule->Service), Value, ValueLength);
    }

    if (MpsSliceEquals(Field, Equals, L"Name") ||
        MpsSliceEquals(Field, Equals, L"Desc") ||
        MpsSliceEquals(Field, Equals, L"EmbedCtxt"))
        return ERROR_SUCCESS;

    Rule->Unsupported = TRUE;
    return ERROR_SUCCESS;
}

DWORD
MpsParseFirewallRule(
    _In_reads_(TextLength) PCWSTR Text,
    _In_ SIZE_T TextLength,
    _Out_ MPS_FIREWALL_RULE *Rule)
{
    SIZE_T Position, End;
    DWORD Error;

    if (Text == NULL || Rule == NULL)
        return ERROR_INVALID_PARAMETER;
    if (TextLength > MPS_MAX_RULE_CHARS)
        return ERROR_BUFFER_OVERFLOW;

    ZeroMemory(Rule, sizeof(*Rule));
    Rule->Protocol = 256;

    Error = MpsParseVersion(Text, TextLength, &Position);
    if (Error != ERROR_SUCCESS)
        return Error;

    while (Position < TextLength)
    {
        End = Position;
        while (End < TextLength && Text[End] != L'|')
            End++;

        if (End == TextLength || End == Position)
            return ERROR_INVALID_DATA;

        Error = MpsParseField(Text + Position, End - Position, Rule);
        if (Error != ERROR_SUCCESS)
            return Error;

        Position = End + 1;
    }

    if (!Rule->HasAction || !Rule->HasDirection)
        return ERROR_INVALID_DATA;

    if (!Rule->HasProfile)
        Rule->ProfileMask = MPS_PROFILE_ALL;

    if (Rule->PlatformMajor != 0 &&
        (Rule->PlatformOrLater ? Rule->PlatformMajor > MPS_VERSION_MAJOR :
                                 Rule->PlatformMajor != MPS_VERSION_MAJOR || Rule->PlatformMinor != MPS_VERSION_MINOR))
        Rule->NeverApplies = TRUE;

    /* Any program could own a dynamic port, so the port range alone does not mean RPC */
    if (Rule->DynamicRpc && !Rule->HasApplication)
        Rule->Unsupported = TRUE;

    return ERROR_SUCCESS;
}
