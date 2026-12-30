/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Profile settings, address keywords and program identifiers of the firewall policy
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <winsock2.h>
#include <ws2ipdef.h>
#include <windows.h>
#include <iphlpapi.h>
#include <fwpmu.h>

#include "mpssvc_policy.h"

#define MPS_POLICY_KEY L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\"
#define MPS_GROUP_POLICY_KEY L"SOFTWARE\\Policies\\Microsoft\\WindowsFirewall\\"

static VOID
MpsAddSocketAddress(
    _Inout_ MPS_ADDRESSES *Addresses,
    _In_ const SOCKET_ADDRESS *Address,
    _In_ UINT32 PrefixLength)
{
    const SOCKADDR_INET *Inet = (const SOCKADDR_INET *)Address->lpSockaddr;

    if (Inet == NULL)
        return;
    if (Inet->si_family == AF_INET)
        MpsAddV4Subnet(Addresses, _byteswap_ulong(Inet->Ipv4.sin_addr.s_addr), min(PrefixLength, 32));
    else if (Inet->si_family == AF_INET6)
        MpsAddV6Subnet(Addresses, Inet->Ipv6.sin6_addr.s6_addr, PrefixLength);
}

DWORD
MpsQueryNetwork(
    _In_ UINT32 Profiles,
    _Out_ MPS_NETWORK *Network)
{
    PIP_ADAPTER_ADDRESSES Adapters = NULL, Adapter;
    PIP_ADAPTER_UNICAST_ADDRESS Unicast;
    PIP_ADAPTER_DNS_SERVER_ADDRESS Dns;
    PIP_ADAPTER_WINS_SERVER_ADDRESS Wins;
    PIP_ADAPTER_GATEWAY_ADDRESS Gateway;
    ULONG Size = 16384;
    DWORD Error;

    ZeroMemory(Network, sizeof(*Network));
    Network->Profiles = Profiles;
    do
    {
        HeapFree(GetProcessHeap(), 0, Adapters);
        Adapters = HeapAlloc(GetProcessHeap(), 0, Size);
        if (Adapters == NULL)
            return ERROR_NOT_ENOUGH_MEMORY;
        Error = GetAdaptersAddresses(AF_UNSPEC, GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_INCLUDE_WINS_INFO, NULL, Adapters,
                                     &Size);
    } while (Error == ERROR_BUFFER_OVERFLOW);

    for (Adapter = Error == ERROR_SUCCESS ? Adapters : NULL; Adapter != NULL; Adapter = Adapter->Next)
    {
        if (Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK)
            continue;
        for (Unicast = Adapter->FirstUnicastAddress; Unicast != NULL; Unicast = Unicast->Next)
            MpsAddSocketAddress(&Network->Sets[MpsAddressLocalSubnet], &Unicast->Address, Unicast->OnLinkPrefixLength);
        for (Dns = Adapter->FirstDnsServerAddress; Dns != NULL; Dns = Dns->Next)
            MpsAddSocketAddress(&Network->Sets[MpsAddressDns], &Dns->Address, 128);
        for (Wins = Adapter->FirstWinsServerAddress; Wins != NULL; Wins = Wins->Next)
            MpsAddSocketAddress(&Network->Sets[MpsAddressWins], &Wins->Address, 128);
        for (Gateway = Adapter->FirstGatewayAddress; Gateway != NULL; Gateway = Gateway->Next)
            MpsAddSocketAddress(&Network->Sets[MpsAddressDefaultGateway], &Gateway->Address, 128);
        MpsAddSocketAddress(&Network->Sets[MpsAddressDhcp], &Adapter->Dhcpv4Server, 128);
        MpsAddSocketAddress(&Network->Sets[MpsAddressDhcp], &Adapter->Dhcpv6Server, 128);
    }
    HeapFree(GetProcessHeap(), 0, Adapters);
    return ERROR_SUCCESS;
}

static BOOL
MpsReadProfileValue(
    _In_ PCWSTR Root,
    _In_ UINT32 Profile,
    _In_ PCWSTR Name,
    _Out_ DWORD *Value)
{
    WCHAR Path[MAX_PATH];
    DWORD Size = sizeof(*Value);

    lstrcpyW(Path, Root);
    lstrcatW(Path, Profile == MPS_PROFILE_DOMAIN ? L"DomainProfile" :
                   Profile == MPS_PROFILE_PUBLIC ? L"PublicProfile" :
                   Root[1] == L'O' ? L"PrivateProfile" : L"StandardProfile");
    return RegGetValueW(HKEY_LOCAL_MACHINE, Path, Name, RRF_RT_REG_DWORD, NULL, Value, &Size) == ERROR_SUCCESS;
}

static BOOL
MpsReadProfileFlag(
    _In_ UINT32 Profile,
    _In_ PCWSTR Name,
    _In_ BOOL Default)
{
    DWORD Value;

    if (!MpsReadProfileValue(MPS_GROUP_POLICY_KEY, Profile, Name, &Value) &&
        !MpsReadProfileValue(MPS_POLICY_KEY, Profile, Name, &Value))
        return Default;
    return Value != 0;
}

/* TODO: with networks of different profiles the strictest one holds for all of them, Windows decides per network card */
VOID
MpsReadSettings(
    _In_ UINT32 Profiles,
    _Out_ MPS_SETTINGS *Settings)
{
    UINT32 Profile;

    ZeroMemory(Settings, sizeof(*Settings));
    for (Profile = MPS_PROFILE_DOMAIN; Profile <= MPS_PROFILE_PUBLIC; Profile <<= 1)
    {
        if (!(Profiles & Profile) || !MpsReadProfileFlag(Profile, L"EnableFirewall", TRUE))
            continue;
        Settings->Enabled = TRUE;
        Settings->BlockAllInbound |= MpsReadProfileFlag(Profile, L"DoNotAllowExceptions", FALSE);
        Settings->DefaultInboundBlock |= MpsReadProfileFlag(Profile, L"DefaultInboundAction", TRUE);
        Settings->DefaultOutboundBlock |= MpsReadProfileFlag(Profile, L"DefaultOutboundAction", FALSE);
        Settings->Notify |= !MpsReadProfileFlag(Profile, L"DisableNotifications", FALSE);
        Settings->Stealth |= !MpsReadProfileFlag(Profile, L"DisableStealthMode", FALSE);
    }
}

BOOL
MpsGetServiceImage(
    _In_ PCWSTR Service,
    _Out_writes_(Length) PWSTR Image,
    _In_ DWORD Length)
{
    WCHAR Path[MAX_PATH], Command[MPS_MAX_APP_PATH];
    PWSTR Start = Command, End;
    DWORD Size = sizeof(Command);

    if (wcslen(Service) > 200)
        return FALSE;
    lstrcpyW(Path, L"SYSTEM\\CurrentControlSet\\Services\\");
    lstrcatW(Path, Service);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"ImagePath", RRF_RT_REG_SZ, NULL, Command,
                     &Size) != ERROR_SUCCESS)
        return FALSE;

    if (*Start == L'"')
    {
        End = wcschr(++Start, L'"');
    }
    else
    {
        End = Start;
        while (*End != UNICODE_NULL && (*End != L' ' || End - Start < 4 || _wcsnicmp(End - 4, L".exe", 4) != 0))
            End++;
    }
    if (End != NULL)
        *End = UNICODE_NULL;
    if (wcslen(Start) >= Length)
        return FALSE;
    lstrcpyW(Image, Start);
    return TRUE;
}

static BOOL
MpsDeviceOfDrive(
    _In_ WCHAR Letter,
    _Out_writes_(Length) PWSTR Device,
    _In_ DWORD Length)
{
    WCHAR Drive[] = { Letter, L':', UNICODE_NULL };

    return QueryDosDeviceW(Drive, Device, Length) != 0;
}

/* Rules may name programs that are not there, FwpmGetAppIdFromFileName0 cannot */
DWORD
MpsGetApplicationId(
    _In_ PCWSTR Path,
    _Outptr_ PWSTR *ApplicationId)
{
    WCHAR Expanded[MPS_MAX_APP_PATH], Device[MAX_PATH] = L"";
    FWP_BYTE_BLOB *Blob;
    PCWSTR Rest = Expanded;
    SIZE_T Size;
    DWORD Length;

    *ApplicationId = NULL;
    Length = ExpandEnvironmentStringsW(Path, Expanded, ARRAYSIZE(Expanded));
    if (Length == 0 || Length > ARRAYSIZE(Expanded))
        return ERROR_INVALID_NAME;

    if (_wcsicmp(Expanded, L"System") == 0)
    {
        *ApplicationId = HeapAlloc(GetProcessHeap(), 0, sizeof(L"System"));
        if (*ApplicationId == NULL)
            return ERROR_NOT_ENOUGH_MEMORY;
        lstrcpyW(*ApplicationId, L"System");
        return ERROR_SUCCESS;
    }

    if (FwpmGetAppIdFromFileName0(Expanded, &Blob) == ERROR_SUCCESS)
    {
        *ApplicationId = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Blob->size + sizeof(WCHAR));
        if (*ApplicationId != NULL)
            CopyMemory(*ApplicationId, Blob->data, Blob->size);
        FwpmFreeMemory0((void **)&Blob);
        return *ApplicationId != NULL ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY;
    }

    if (Expanded[0] != UNICODE_NULL && Expanded[1] == L':')
    {
        if (!MpsDeviceOfDrive(Expanded[0], Device, ARRAYSIZE(Device)))
            return ERROR_INVALID_NAME;
        Rest = Expanded + 2;
    }
    Size = (wcslen(Device) + wcslen(Rest) + 1) * sizeof(WCHAR);
    *ApplicationId = HeapAlloc(GetProcessHeap(), 0, Size);
    if (*ApplicationId == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    lstrcpyW(*ApplicationId, Device);
    lstrcatW(*ApplicationId, Rest);
    CharLowerW(*ApplicationId);
    return ERROR_SUCCESS;
}

BOOL
MpsGetDosPath(
    _In_ PCWSTR ApplicationId,
    _Out_writes_(Length) PWSTR Path,
    _In_ DWORD Length)
{
    WCHAR Device[MAX_PATH], Letter;
    SIZE_T Prefix;

    for (Letter = L'A'; Letter <= L'Z'; Letter++)
    {
        if (!MpsDeviceOfDrive(Letter, Device, ARRAYSIZE(Device)))
            continue;
        Prefix = wcslen(Device);
        if (_wcsnicmp(ApplicationId, Device, Prefix) != 0 || ApplicationId[Prefix] != L'\\' ||
            wcslen(ApplicationId + Prefix) + 3 > Length)
            continue;
        Path[0] = Letter;
        Path[1] = L':';
        lstrcpyW(Path + 2, ApplicationId + Prefix);
        return TRUE;
    }
    return FALSE;
}
