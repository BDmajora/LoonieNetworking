/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The network interface of a connection: its adapter, addresses, routes and name servers
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#include <initguid.h>
#include <devguid.h>
#include <setupapi.h>
#include <newdev.h>
#include <objbase.h>

#define NDEBUG
#include <debug.h>

#define CLASS_KEY   L"SYSTEM\\CurrentControlSet\\Control\\Network\\{4D36E972-E325-11CE-BFC1-08002BE10318}\\"
#define TCPIP_KEY   L"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\"
#define SAVED_KEY   L"SYSTEM\\CurrentControlSet\\Services\\RasMan\\SavedInterfaces"

/* What Windows 11 adds to the metric of the interface a VPN takes the default route from */
#define DISPLACED_METRIC 4225

static const WCHAR HardwareIds[] = RASVPN_HARDWARE_ID L"\0";
static CRITICAL_SECTION InstallLock;
static INIT_ONCE InstallOnce = INIT_ONCE_STATIC_INIT;

static
BOOL
CALLBACK
InitializeInstallLock(
    _Inout_ PINIT_ONCE Once,
    _In_ PVOID Parameter,
    _Out_ PVOID *Context)
{
    InitializeCriticalSection(&InstallLock);
    return TRUE;
}

static
VOID
RemoveDevice(
    _In_ HDEVINFO Devices,
    _In_ PSP_DEVINFO_DATA Device)
{
    if (!SetupDiCallClassInstaller(DIF_REMOVE, Devices, Device))
        DPRINT1("The tunnel adapter could not be removed: %lu\n", GetLastError());
}

static
VOID
SaveInterface(
    _In_ const MIB_IPINTERFACE_ROW *Row,
    _In_ BOOL Changed)
{
    WCHAR Name[32];
    HKEY Key;

    if (RegCreateKeyExW(HKEY_LOCAL_MACHINE, SAVED_KEY, 0, NULL, REG_OPTION_VOLATILE, KEY_SET_VALUE, NULL, &Key, NULL) != ERROR_SUCCESS)
        return;
    _snwprintf(Name, ARRAYSIZE(Name), L"%I64x-%u", Row->InterfaceLuid.Value, Row->Family);
    if (Changed)
        RegSetValueExW(Key, Name, 0, REG_BINARY, (const BYTE *)Row, sizeof(*Row));
    else
        RegDeleteValueW(Key, Name);
    RegCloseKey(Key);
}

static
VOID
RestoreInterface(
    _In_ const MIB_IPINTERFACE_ROW *Saved)
{
    MIB_IPINTERFACE_ROW Row = *Saved;

    Row.SitePrefixLength = 0;
    if (Row.Family == AF_INET6)
        Row.SitePrefixLength = Saved->SitePrefixLength;
    SetIpInterfaceEntry(&Row);
    SaveInterface(Saved, FALSE);
}

/* What a service that ended without its cleanup left behind */
VOID
TunnelRemoveStale(VOID)
{
    WCHAR Ids[256], Name[32];
    SP_DEVINFO_DATA Device = {sizeof(Device)};
    MIB_IPINTERFACE_ROW Row;
    DWORD Index, Size, NameLength;
    HDEVINFO Devices;
    HKEY Key;

    Devices = SetupDiGetClassDevsW(&GUID_DEVCLASS_NET, NULL, NULL, 0);
    if (Devices != INVALID_HANDLE_VALUE)
    {
        for (Index = 0; SetupDiEnumDeviceInfo(Devices, Index, &Device); Index++)
        {
            if (SetupDiGetDeviceRegistryPropertyW(Devices, &Device, SPDRP_HARDWAREID, NULL, (PBYTE)Ids, sizeof(Ids) - sizeof(WCHAR), NULL) &&
                !_wcsicmp(Ids, RASVPN_HARDWARE_ID))
                RemoveDevice(Devices, &Device);
        }
        SetupDiDestroyDeviceInfoList(Devices);
    }

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, SAVED_KEY, 0, KEY_QUERY_VALUE | KEY_SET_VALUE, &Key) != ERROR_SUCCESS)
        return;
    for (;;)
    {
        NameLength = ARRAYSIZE(Name);
        Size = sizeof(Row);
        if (RegEnumValueW(Key, 0, Name, &NameLength, NULL, NULL, (PBYTE)&Row, &Size) != ERROR_SUCCESS)
            break;
        if (Size == sizeof(Row))
            SetIpInterfaceEntry(&Row);
        if (RegDeleteValueW(Key, Name) != ERROR_SUCCESS)
            break;
    }
    RegCloseKey(Key);
}

DWORD
TunnelCreate(
    PTUNNEL Tunnel,
    PCWSTR Name)
{
    WCHAR InfPath[MAX_PATH], Text[64], Path[MAX_PATH + 64];
    DWORD Error = NO_ERROR, Size, Zero = 0;
    RASVPN_ATTACH Attach;
    BOOL Reboot;
    HKEY Key;

    ASSERT(!Tunnel->Installed);
    ASSERT(!Tunnel->File);
    InitOnceExecuteOnce(&InstallOnce, InitializeInstallLock, NULL, NULL);
    if (!GetWindowsDirectoryW(InfPath, MAX_PATH - 32))
        return GetLastError();
    wcscat(InfPath, L"\\inf\\netrasvpn.inf");

    Tunnel->Devices = SetupDiCreateDeviceInfoList(&GUID_DEVCLASS_NET, NULL);
    if (Tunnel->Devices == INVALID_HANDLE_VALUE)
    {
        Tunnel->Devices = NULL;
        return GetLastError();
    }

    /* The update looks at every device with the hardware id, so only one at a time is installed */
    EnterCriticalSection(&InstallLock);
    Tunnel->Device.cbSize = sizeof(Tunnel->Device);
    if (!SetupDiCreateDeviceInfoW(Tunnel->Devices, L"RASVPN", &GUID_DEVCLASS_NET, NULL, NULL, DICD_GENERATE_ID, &Tunnel->Device) ||
        !SetupDiSetDeviceRegistryPropertyW(Tunnel->Devices, &Tunnel->Device, SPDRP_HARDWAREID, (const BYTE *)HardwareIds, sizeof(HardwareIds)) ||
        !SetupDiCallClassInstaller(DIF_REGISTERDEVICE, Tunnel->Devices, &Tunnel->Device))
    {
        Error = GetLastError();
    }
    else
    {
        Tunnel->Installed = TRUE;
        if (!UpdateDriverForPlugAndPlayDevicesW(NULL, HardwareIds, InfPath, INSTALLFLAG_NONINTERACTIVE, &Reboot) &&
            GetLastError() != ERROR_NO_MORE_ITEMS)
            Error = GetLastError();
    }
    LeaveCriticalSection(&InstallLock);
    if (Error != NO_ERROR)
    {
        DPRINT1("The tunnel adapter could not be installed: 0x%lx\n", Error);
        return ERROR_NO_IP_RAS_ADAPTER;
    }

    Key = SetupDiOpenDevRegKey(Tunnel->Devices, &Tunnel->Device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
    if (Key == INVALID_HANDLE_VALUE)
        return ERROR_NO_IP_RAS_ADAPTER;
    Size = sizeof(Text) - sizeof(WCHAR);
    RtlZeroMemory(Text, sizeof(Text));
    Error = RegQueryValueExW(Key, L"NetCfgInstanceId", NULL, NULL, (PBYTE)Text, &Size);
    RegCloseKey(Key);
    if (Error != ERROR_SUCCESS || CLSIDFromString(Text, &Tunnel->Guid) != S_OK ||
        ConvertInterfaceGuidToLuid(&Tunnel->Guid, &Tunnel->Luid) != NO_ERROR)
        return ERROR_NO_IP_RAS_ADAPTER;

    /* The interface carries the name of the connection, and its address comes from the server */
    _snwprintf(Path, ARRAYSIZE(Path), CLASS_KEY L"%s\\Connection", Text);
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, Path, L"Name", REG_SZ, Name, (DWORD)(wcslen(Name) + 1) * sizeof(WCHAR));
    _snwprintf(Path, ARRAYSIZE(Path), TCPIP_KEY L"%s", Text);
    RegSetKeyValueW(HKEY_LOCAL_MACHINE, Path, L"EnableDHCP", REG_DWORD, &Zero, sizeof(Zero));

    Tunnel->ReadBuffer = malloc(PPP_HEADROOM + 64 + TUNNEL_READ_SIZE);
    Tunnel->WriteBuffer = malloc(TUNNEL_WRITE_SIZE);
    Tunnel->ReadOverlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    Tunnel->WriteOverlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    if (!Tunnel->ReadBuffer || !Tunnel->WriteBuffer || !Tunnel->ReadOverlapped.hEvent || !Tunnel->WriteOverlapped.hEvent)
        return ERROR_NOT_ENOUGH_MEMORY;
    Tunnel->ReadBuffer += PPP_HEADROOM + 64;

    Tunnel->File = CreateFileW(RASVPN_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    if (Tunnel->File == INVALID_HANDLE_VALUE)
    {
        Tunnel->File = NULL;
        return ERROR_NO_IP_RAS_ADAPTER;
    }
    Attach.NetLuid = Tunnel->Luid.Value;
    if (!DeviceIoControl(Tunnel->File, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach), NULL, 0, &Size, &Tunnel->WriteOverlapped))
        return ERROR_NO_IP_RAS_ADAPTER;
    return NO_ERROR;
}

static
VOID
AddRoute(
    _Inout_ PTUNNEL Tunnel,
    _In_ const NET_LUID *Interface,
    _In_ ADDRESS_FAMILY Family,
    _In_opt_ const VOID *Prefix,
    _In_ UCHAR PrefixLength,
    _In_opt_ const VOID *NextHop,
    _In_ ULONG Metric)
{
    MIB_IPFORWARD_ROW2 Route;
    DWORD Error;

    if (Tunnel->RouteCount >= TUNNEL_MAX_ROUTES)
        return;
    InitializeIpForwardEntry(&Route);
    Route.InterfaceLuid = *Interface;
    Route.DestinationPrefix.Prefix.si_family = Family;
    Route.DestinationPrefix.PrefixLength = PrefixLength;
    Route.NextHop.si_family = Family;
    if (Family == AF_INET)
    {
        if (Prefix)
            RtlCopyMemory(&Route.DestinationPrefix.Prefix.Ipv4.sin_addr, Prefix, sizeof(IN_ADDR));
        if (NextHop)
            RtlCopyMemory(&Route.NextHop.Ipv4.sin_addr, NextHop, sizeof(IN_ADDR));
    }
    else
    {
        if (Prefix)
            RtlCopyMemory(&Route.DestinationPrefix.Prefix.Ipv6.sin6_addr, Prefix, sizeof(IN6_ADDR));
        if (NextHop)
            RtlCopyMemory(&Route.NextHop.Ipv6.sin6_addr, NextHop, sizeof(IN6_ADDR));
    }
    Route.Metric = Metric;
    Route.Protocol = MIB_IPPROTO_NETMGMT;
    Error = CreateIpForwardEntry2(&Route);
    if (Error == NO_ERROR)
        Tunnel->Routes[Tunnel->RouteCount++] = Route;
    else if (Error != ERROR_OBJECT_ALREADY_EXISTS)
        DPRINT1("A route of the connection could not be added: %lu\n", Error);
}

/* Lets the tunnel's default route win over the one of an interface */
static
VOID
Displace(
    _Inout_ PTUNNEL Tunnel,
    _In_ const NET_LUID *Interface,
    _In_ ADDRESS_FAMILY Family)
{
    MIB_IPINTERFACE_ROW Row;
    ULONG i;

    for (i = 0; i < Tunnel->PhysicalCount; i++)
    {
        if (Tunnel->Physical[i].InterfaceLuid.Value == Interface->Value && Tunnel->Physical[i].Family == Family)
            return;
    }
    InitializeIpInterfaceEntry(&Row);
    Row.Family = Family;
    Row.InterfaceLuid = *Interface;
    if (Tunnel->PhysicalCount >= ARRAYSIZE(Tunnel->Physical) || GetIpInterfaceEntry(&Row) != NO_ERROR)
        return;
    SaveInterface(&Row, TRUE);
    Tunnel->Physical[Tunnel->PhysicalCount++] = Row;
    if (Family == AF_INET)
        Row.SitePrefixLength = 0;
    Row.Metric += DISPLACED_METRIC;
    Row.UseAutomaticMetric = FALSE;
    Row.DisableDefaultRoutes = TRUE;
    SetIpInterfaceEntry(&Row);
}

/* The way to the server has to stay outside of the tunnel, whatever part of the network the tunnel leads to */
static
VOID
AddServerRoute(
    _Inout_ PTUNNEL Tunnel,
    _In_ const SOCKADDR_INET *Server)
{
    MIB_IPFORWARD_ROW2 Best;
    SOCKADDR_INET Source;

    ASSERT(Tunnel->RouteCount == 0);
    if (GetBestRoute2(NULL, 0, NULL, Server, 0, &Best, &Source) != NO_ERROR || Best.InterfaceLuid.Value == Tunnel->Luid.Value)
        return;
    if (Server->si_family == AF_INET)
        AddRoute(Tunnel, &Best.InterfaceLuid, AF_INET, &Server->Ipv4.sin_addr, 32, &Best.NextHop.Ipv4.sin_addr, 1);
    else
        AddRoute(Tunnel, &Best.InterfaceLuid, AF_INET6, &Server->Ipv6.sin6_addr, 128, &Best.NextHop.Ipv6.sin6_addr, 1);
    Tunnel->ServerRoute = Tunnel->RouteCount != 0;
}

/* Other traffic must not take the way of the packets to the server */
static
VOID
TakeDefaultRoute(
    _Inout_ PTUNNEL Tunnel,
    _In_ const SOCKADDR_INET *Server,
    _In_ ADDRESS_FAMILY Family)
{
    MIB_IPFORWARD_ROW2 Best;
    SOCKADDR_INET Source;

    if (Server->si_family == Family && GetBestRoute2(NULL, 0, NULL, Server, 0, &Best, &Source) == NO_ERROR &&
        Best.InterfaceLuid.Value != Tunnel->Luid.Value && Best.InterfaceLuid.Info.IfType != IF_TYPE_SOFTWARE_LOOPBACK && !Best.Loopback)
        Displace(Tunnel, &Best.InterfaceLuid, Family);
    AddRoute(Tunnel, &Tunnel->Luid, Family, NULL, 0, NULL, 1);
    Tunnel->DefaultRoute = TRUE;
}

/* The best way to the server that does not lead through the tunnel, taken from the table as the default routes of displaced interfaces do not count */
static
BOOL
FindWayOutside(
    _In_ const TUNNEL *Tunnel,
    _In_ const SOCKADDR_INET *Server,
    _Out_ PMIB_IPFORWARD_ROW2 Best)
{
    const UCHAR *Address = Server->si_family == AF_INET ? (const UCHAR *)&Server->Ipv4.sin_addr : (const UCHAR *)&Server->Ipv6.sin6_addr, *Prefix;
    ULONG Bits = Server->si_family == AF_INET ? 32 : 128, Length, Cost, BestCost = 0, i, j;
    PMIB_IPFORWARD_TABLE2 Table;
    MIB_IPINTERFACE_ROW Row;
    BOOL Found = FALSE;

    if (GetIpForwardTable2(Server->si_family, &Table) != NO_ERROR)
        return FALSE;
    for (i = 0; i < Table->NumEntries; i++)
    {
        const MIB_IPFORWARD_ROW2 *Route = &Table->Table[i];

        Length = Route->DestinationPrefix.PrefixLength;
        if (Route->InterfaceLuid.Value == Tunnel->Luid.Value || Length > Bits)
            continue;
        /* The one that was added for the old way */
        if (Tunnel->ServerRoute && Length == Bits && Route->InterfaceLuid.Value == Tunnel->Routes[0].InterfaceLuid.Value &&
            Route->Protocol == MIB_IPPROTO_NETMGMT)
            continue;
        Prefix = Bits == 32 ? (const UCHAR *)&Route->DestinationPrefix.Prefix.Ipv4.sin_addr : (const UCHAR *)&Route->DestinationPrefix.Prefix.Ipv6.sin6_addr;
        if (memcmp(Prefix, Address, Length / 8) || (Length % 8 && (Prefix[Length / 8] ^ Address[Length / 8]) >> (8 - Length % 8)))
            continue;
        InitializeIpInterfaceEntry(&Row);
        Row.Family = Server->si_family;
        Row.InterfaceLuid = Route->InterfaceLuid;
        if (GetIpInterfaceEntry(&Row) != NO_ERROR || !Row.Connected)
            continue;
        Cost = Route->Metric + Row.Metric;
        for (j = 0; j < Tunnel->PhysicalCount; j++)
        {
            if (Tunnel->Physical[j].InterfaceLuid.Value == Route->InterfaceLuid.Value && Tunnel->Physical[j].Family == Server->si_family)
                Cost -= DISPLACED_METRIC;
        }
        if (Found && (Length < Best->DestinationPrefix.PrefixLength || (Length == Best->DestinationPrefix.PrefixLength && Cost >= BestCost)))
            continue;
        *Best = *Route;
        BestCost = Cost;
        Found = TRUE;
    }
    FreeMibTable(Table);
    return Found;
}

/* Lays the way to the server through the network the computer is in now. Local becomes the address packets leave from */
DWORD
TunnelFollow(
    PTUNNEL Tunnel,
    const SOCKADDR_INET *Server,
    SOCKADDR_INET *Local)
{
    MIB_IPFORWARD_ROW2 Best, Row;
    PMIB_IPFORWARD_ROW2 Old = &Tunnel->Routes[0];
    const SIZE_T Address = Server->si_family == AF_INET ? FIELD_OFFSET(SOCKADDR_INET, Ipv4.sin_addr) : FIELD_OFFSET(SOCKADDR_INET, Ipv6.sin6_addr);
    const SIZE_T Size = Server->si_family == AF_INET ? sizeof(IN_ADDR) : sizeof(IN6_ADDR);
    DWORD Error;

    if (!FindWayOutside(Tunnel, Server, &Best))
        return ERROR_NETWORK_UNREACHABLE;
    if (Tunnel->ServerRoute)
    {
        ASSERT(Tunnel->RouteCount != 0);
        ASSERT(Old->DestinationPrefix.Prefix.si_family == Server->si_family);
        Row = *Old;
        if (Old->InterfaceLuid.Value != Best.InterfaceLuid.Value ||
            memcmp((const UCHAR *)&Old->NextHop + Address, (const UCHAR *)&Best.NextHop + Address, Size) || GetIpForwardEntry2(&Row) != NO_ERROR)
        {
            DeleteIpForwardEntry2(Old);
            Old->InterfaceLuid = Best.InterfaceLuid;
            Old->InterfaceIndex = 0;
            Old->NextHop = Best.NextHop;
            Error = CreateIpForwardEntry2(Old);
            if (Error != NO_ERROR && Error != ERROR_OBJECT_ALREADY_EXISTS)
            {
                DPRINT1("The new way to the server could not be added: %lu\n", Error);
                return Error;
            }
            if (Tunnel->DefaultRoute)
                Displace(Tunnel, &Best.InterfaceLuid, Server->si_family);
        }
    }
    return SocketLocalAddress(Server, Local);
}

static
VOID
SetNameServers(
    _In_ const GUID *Guid,
    _In_ ADDRESS_FAMILY Family,
    _In_ const VOID *First,
    _In_ const VOID *Second,
    _In_opt_ PCWSTR Suffix)
{
    DNS_INTERFACE_SETTINGS Settings;
    WCHAR Servers[2 * INET6_ADDRSTRLEN + 2], One[INET6_ADDRSTRLEN];
    static const IN6_ADDR None;
    SIZE_T Size = Family == AF_INET ? sizeof(IN_ADDR) : sizeof(IN6_ADDR);

    Servers[0] = 0;
    if (memcmp(First, &None, Size) && InetNtopW(Family, First, Servers, INET6_ADDRSTRLEN) &&
        memcmp(Second, &None, Size) && InetNtopW(Family, Second, One, ARRAYSIZE(One)))
    {
        wcscat(Servers, L",");
        wcscat(Servers, One);
    }

    RtlZeroMemory(&Settings, sizeof(Settings));
    Settings.Version = DNS_INTERFACE_SETTINGS_VERSION1;
    if (Servers[0])
        Settings.Flags |= DNS_SETTING_NAMESERVER;
    if (Family == AF_INET6)
        Settings.Flags |= DNS_SETTING_IPV6;
    Settings.NameServer = Servers;
    if (Suffix && Suffix[0])
    {
        Settings.Flags |= DNS_SETTING_DOMAIN;
        Settings.Domain = (PWSTR)Suffix;
    }
    if (Settings.Flags & (DNS_SETTING_NAMESERVER | DNS_SETTING_DOMAIN))
        SetInterfaceDnsSettings(*Guid, &Settings);
}

DWORD
TunnelConfigure(
    PTUNNEL Tunnel,
    const RASRPC_DIAL *Dial,
    const TUNNEL_CONFIG *Config,
    const SOCKADDR_INET *Server)
{
    static const IN6_ADDR None;
    MIB_UNICASTIPADDRESS_ROW Address;
    MIB_IPINTERFACE_ROW Row;
    ULONG Network, Multicast = htonl(0xE0000000);
    RASVPN_LINK Link = {0};
    ADDRESS_FAMILY Family;
    DWORD Error, Count;
    UCHAR Class;

    Link.BitsPerSecond = Config->Speed;
    Link.Connected = TRUE;
    if (!DeviceIoControl(Tunnel->File, IOCTL_RASVPN_SET_LINK, &Link, sizeof(Link), NULL, 0, &Count, &Tunnel->WriteOverlapped))
        return GetLastError();
    Tunnel->LinkUp = TRUE;
    AddServerRoute(Tunnel, Server);

    for (Family = AF_INET; ; Family = AF_INET6)
    {
        InitializeIpInterfaceEntry(&Row);
        Row.Family = Family;
        Row.InterfaceLuid = Tunnel->Luid;
        if ((Family == AF_INET ? Config->Ipv4 : Config->Ipv6) && GetIpInterfaceEntry(&Row) == NO_ERROR)
        {
            Row.SitePrefixLength = 0;
            Row.NlMtu = Config->Mtu;
            Count = Family == AF_INET ? Dial->Metric : Dial->Metric6;
            if (Count)
            {
                Row.UseAutomaticMetric = FALSE;
                Row.Metric = Count;
            }
            Error = SetIpInterfaceEntry(&Row);
            if (Error != NO_ERROR)
                DPRINT1("The interface of the connection could not be set up: %lu\n", Error);
        }
        if (Family == AF_INET6)
            break;
    }

    if (Config->Ipv4)
    {
        InitializeUnicastIpAddressEntry(&Address);
        Address.InterfaceLuid = Tunnel->Luid;
        Address.Address.si_family = AF_INET;
        Address.Address.Ipv4.sin_addr.s_addr = Config->Address;
        Address.OnLinkPrefixLength = 32;
        Address.DadState = IpDadStatePreferred;
        Error = CreateUnicastIpAddressEntry(&Address);
        if (Error != NO_ERROR && Error != ERROR_OBJECT_ALREADY_EXISTS)
        {
            DPRINT1("The address of the connection could not be set: %lu\n", Error);
            return ERROR_IP_CONFIGURATION;
        }

        SetNameServers(&Tunnel->Guid, AF_INET, &Config->Dns[0], &Config->Dns[1], Dial->DnsSuffix);
        if (Dial->Options & RASEO_RemoteDefaultGateway)
        {
            TakeDefaultRoute(Tunnel, Server, AF_INET);
            AddRoute(Tunnel, &Tunnel->Luid, AF_INET, &Multicast, 4, NULL, 1);
        }
        else if (!(Dial->Options2 & RASEO2_DisableClassBasedStaticRoute))
        {
            /* The network the address would be in without a mask */
            Class = (UCHAR)(ntohl(Config->Address) >> 24);
            Class = Class < 128 ? 8 : Class < 192 ? 16 : 24;
            Network = Config->Address & htonl(0xFFFFFFFF << (32 - Class));
            AddRoute(Tunnel, &Tunnel->Luid, AF_INET, &Network, Class, Config->Peer ? &Config->Peer : NULL, 1);
        }
    }

    if (Config->Ipv6)
    {
        InitializeUnicastIpAddressEntry(&Address);
        Address.InterfaceLuid = Tunnel->Luid;
        Address.Address.si_family = AF_INET6;
        Address.OnLinkPrefixLength = 64;
        Address.DadState = IpDadStatePreferred;
        if (memcmp(&Config->LinkLocal, &None, sizeof(None)))
        {
            Address.Address.Ipv6.sin6_addr = Config->LinkLocal;
            CreateUnicastIpAddressEntry(&Address);
        }
        if (memcmp(&Config->Address6, &None, sizeof(None)))
        {
            Address.Address.Ipv6.sin6_addr = Config->Address6;
            CreateUnicastIpAddressEntry(&Address);
        }
        SetNameServers(&Tunnel->Guid, AF_INET6, &Config->Dns6[0], &Config->Dns6[1], NULL);
        if (Dial->Options2 & RASEO2_IPv6RemoteDefaultGateway)
            TakeDefaultRoute(Tunnel, Server, AF_INET6);
    }
    return NO_ERROR;
}

VOID
TunnelDestroy(
    PTUNNEL Tunnel)
{
    ULONG i;

    for (i = 0; i < Tunnel->PhysicalCount; i++)
        RestoreInterface(&Tunnel->Physical[i]);
    while (Tunnel->RouteCount)
        DeleteIpForwardEntry2(&Tunnel->Routes[--Tunnel->RouteCount]);

    if (Tunnel->File)
    {
        if (Tunnel->Reading)
        {
            CancelIoEx(Tunnel->File, &Tunnel->ReadOverlapped);
            GetOverlappedResult(Tunnel->File, &Tunnel->ReadOverlapped, &i, TRUE);
        }
        CloseHandle(Tunnel->File);
    }
    if (Tunnel->Installed)
        RemoveDevice(Tunnel->Devices, &Tunnel->Device);
    if (Tunnel->Devices)
        SetupDiDestroyDeviceInfoList(Tunnel->Devices);
    if (Tunnel->ReadOverlapped.hEvent)
        CloseHandle(Tunnel->ReadOverlapped.hEvent);
    if (Tunnel->WriteOverlapped.hEvent)
        CloseHandle(Tunnel->WriteOverlapped.hEvent);
    if (Tunnel->ReadBuffer)
        free(Tunnel->ReadBuffer - PPP_HEADROOM - 64);
    free(Tunnel->WriteBuffer);
    RtlZeroMemory(Tunnel, sizeof(*Tunnel));
}

DWORD
TunnelStartRead(
    PTUNNEL Tunnel)
{
    ASSERT(!Tunnel->Reading);
    if (!ReadFile(Tunnel->File, Tunnel->ReadBuffer, TUNNEL_READ_SIZE, NULL, &Tunnel->ReadOverlapped) && GetLastError() != ERROR_IO_PENDING)
        return GetLastError();
    Tunnel->Reading = TRUE;
    return NO_ERROR;
}

DWORD
TunnelFinishRead(
    PTUNNEL Tunnel,
    ULONG *Length)
{
    ASSERT(Tunnel->Reading);
    if (!GetOverlappedResult(Tunnel->File, &Tunnel->ReadOverlapped, Length, TRUE))
    {
        Tunnel->Reading = FALSE;
        return GetLastError();
    }
    Tunnel->Reading = FALSE;
    return NO_ERROR;
}

DWORD
TunnelFlushWrite(
    PTUNNEL Tunnel)
{
    DWORD Count, Used = Tunnel->WriteUsed;

    Tunnel->WriteUsed = 0;
    if (!Used || !Tunnel->LinkUp)
        return NO_ERROR;
    if (!WriteFile(Tunnel->File, Tunnel->WriteBuffer, Used, NULL, &Tunnel->WriteOverlapped) && GetLastError() != ERROR_IO_PENDING)
        return GetLastError();
    return GetOverlappedResult(Tunnel->File, &Tunnel->WriteOverlapped, &Count, TRUE) ? NO_ERROR : GetLastError();
}

DWORD
TunnelQueueWrite(
    PTUNNEL Tunnel,
    const UCHAR *Packet,
    ULONG Length)
{
    RASVPN_PACKET Header;
    DWORD Error = NO_ERROR;

    ASSERT(Length != 0);
    if (Length > RASVPN_MAX_PACKET)
        return NO_ERROR;
    if (RASVPN_PACKET_SPACE(Length) > TUNNEL_WRITE_SIZE - Tunnel->WriteUsed)
        Error = TunnelFlushWrite(Tunnel);
    Header.Length = Length;
    RtlCopyMemory(Tunnel->WriteBuffer + Tunnel->WriteUsed, &Header, sizeof(Header));
    RtlCopyMemory(Tunnel->WriteBuffer + Tunnel->WriteUsed + sizeof(Header), Packet, Length);
    Tunnel->WriteUsed += RASVPN_PACKET_SPACE(Length);
    return Error;
}
