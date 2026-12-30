/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The tunnel adapter that carries VPN connections
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <winreg.h>
#include <winuser.h>
#include <setupapi.h>
#include <newdev.h>
#include <winioctl.h>
#include <libernt/rasvpn.h>

#define LOCAL_ADDRESS   0x0A630002  /* 10.99.0.2 */
#define PEER_ADDRESS    0x0A630009

static const GUID NetClass = {0x4d36e972, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};

typedef struct
{
    UCHAR VersionAndLength, Service;
    USHORT TotalLength, Id, Fragment;
    UCHAR Ttl, Protocol;
    USHORT Checksum;
    ULONG Source, Destination;
    USHORT SourcePort, DestinationPort, UdpLength, UdpChecksum;
    CHAR Data[4];
} UDP_PACKET;

static HANDLE AddressReady, LinkReady;

static
BOOL
CreateTunnel(HDEVINFO *Devices, SP_DEVINFO_DATA *Device, NET_LUID *Luid)
{
    static const WCHAR Ids[] = RASVPN_HARDWARE_ID L"\0";
    WCHAR InfPath[MAX_PATH], Text[64];
    DWORD Size = sizeof(Text), Type;
    BOOL Reboot;
    GUID Guid;
    HKEY Key;

    GetWindowsDirectoryW(InfPath, _countof(InfPath));
    wcscat(InfPath, L"\\inf\\netrasvpn.inf");
    if (GetFileAttributesW(InfPath) == INVALID_FILE_ATTRIBUTES)
    {
        skip("The tunnel adapter is part of LiberNT\n");
        return FALSE;
    }

    *Devices = SetupDiCreateDeviceInfoList(&NetClass, NULL);
    Device->cbSize = sizeof(*Device);
    ok(SetupDiCreateDeviceInfoW(*Devices, L"RASVPN", &NetClass, NULL, NULL, DICD_GENERATE_ID, Device), "error %lu\n", GetLastError());
    ok(SetupDiSetDeviceRegistryPropertyW(*Devices, Device, SPDRP_HARDWAREID, (const BYTE *)Ids, sizeof(Ids)), "error %lu\n", GetLastError());
    ok(SetupDiCallClassInstaller(DIF_REGISTERDEVICE, *Devices, Device), "error %lu\n", GetLastError());
    ok(UpdateDriverForPlugAndPlayDevicesW(NULL, Ids, InfPath, INSTALLFLAG_FORCE | INSTALLFLAG_NONINTERACTIVE, &Reboot), "error %lu\n", GetLastError());

    Key = SetupDiOpenDevRegKey(*Devices, Device, DICS_FLAG_GLOBAL, 0, DIREG_DRV, KEY_READ);
    ok(Key != INVALID_HANDLE_VALUE, "error %lu\n", GetLastError());
    if (Key == INVALID_HANDLE_VALUE)
        return FALSE;
    ok_long(RegQueryValueExW(Key, L"NetCfgInstanceId", NULL, &Type, (BYTE *)Text, &Size), ERROR_SUCCESS);
    RegCloseKey(Key);
    ok_long(CLSIDFromString(Text, &Guid), S_OK);
    ok_long(ConvertInterfaceGuidToLuid(&Guid, Luid), NO_ERROR);
    ok(Luid->Info.IfType == IF_TYPE_PPP, "type %u\n", (unsigned)Luid->Info.IfType);
    return TRUE;
}

static
VOID
CALLBACK
AddressChange(PVOID Context, PMIB_UNICASTIPADDRESS_ROW Row, MIB_NOTIFICATION_TYPE Type)
{
    if (Row && Row->InterfaceLuid.Value == ((NET_LUID *)Context)->Value)
        SetEvent(AddressReady);
}

/* The network takes the state of the link over some time after the driver told it */
static
VOID
CALLBACK
InterfaceChange(PVOID Context, PMIB_IPINTERFACE_ROW Row, MIB_NOTIFICATION_TYPE Type)
{
    MIB_IF_ROW2 Interface = {{0}};

    if (!Row || Row->InterfaceLuid.Value != ((NET_LUID *)Context)->Value)
        return;
    Interface.InterfaceLuid = Row->InterfaceLuid;
    if (GetIfEntry2(&Interface) == NO_ERROR && Interface.OperStatus == IfOperStatusUp)
        SetEvent(LinkReady);
}

static
USHORT
Checksum(const void *Data, ULONG Length)
{
    const UCHAR *Bytes = Data;
    ULONG Sum = 0, i;

    for (i = 0; i < Length; i += 2)
        Sum += Bytes[i] << 8 | Bytes[i + 1];
    while (Sum >> 16)
        Sum = (Sum & 0xFFFF) + (Sum >> 16);
    return htons((USHORT)~Sum);
}

/* The system may send its own multicast through the new adapter; the packet asked for is the one to the peer */
static
BOOL
ReadToPeer(HANDLE Tunnel, UDP_PACKET *Packet, DWORD *Length)
{
    static UCHAR Buffer[65536];
    OVERLAPPED Overlapped = {0};
    RASVPN_PACKET Header;
    DWORD Count, Offset;
    BOOL Found = FALSE;

    Overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    while (!Found)
    {
        if ((!ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped) && GetLastError() != ERROR_IO_PENDING) ||
            !GetOverlappedResult(Tunnel, &Overlapped, &Count, TRUE))
        {
            ok(FALSE, "read error %lu\n", GetLastError());
            break;
        }
        ok(Count != 0, "empty read\n");
        for (Offset = 0; Offset < Count; Offset += RASVPN_PACKET_SPACE(Header.Length))
        {
            memcpy(&Header, Buffer + Offset, sizeof(Header));
            ok(Header.Length != 0 && Offset + RASVPN_PACKET_SPACE(Header.Length) <= Count, "packet of %lu at %lu of %lu\n", Header.Length, Offset, Count);
            if (Header.Length >= sizeof(*Packet) && ((UDP_PACKET *)(Buffer + Offset + sizeof(Header)))->Destination == htonl(PEER_ADDRESS))
            {
                memcpy(Packet, Buffer + Offset + sizeof(Header), sizeof(*Packet));
                *Length = Header.Length;
                Found = TRUE;
            }
        }
    }
    CloseHandle(Overlapped.hEvent);
    return Found;
}

START_TEST(TunnelAdapter)
{
    struct { RASVPN_PACKET Header; UDP_PACKET Packet; } Frame[2];
    MIB_UNICASTIPADDRESS_ROW Address;
    HANDLE Tunnel, Second, Notify = NULL, LinkNotify = NULL;
    OVERLAPPED Overlapped = {0};
    RASVPN_ATTACH Attach;
    RASVPN_LINK Link = {0};
    SOCKADDR_IN Local = {0}, Peer = {0}, From;
    static UCHAR Buffer[65536];
    HDEVINFO Devices;
    SP_DEVINFO_DATA Device;
    MIB_IF_ROW2 Row;
    DWORD Count, Length;
    int FromLength = sizeof(From);
    WSADATA Winsock;
    UDP_PACKET Packet;
    ULONG Swap;
    USHORT Port;
    CHAR Text[16];
    SOCKET Socket;
    NET_LUID Luid;
    BOOL Pending;

    if (!CreateTunnel(&Devices, &Device, &Luid))
        return;

    Tunnel = CreateFileW(RASVPN_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, FILE_FLAG_OVERLAPPED, NULL);
    ok(Tunnel != INVALID_HANDLE_VALUE, "error %lu\n", GetLastError());
    Second = CreateFileW(RASVPN_DEVICE_PATH, GENERIC_READ | GENERIC_WRITE, FILE_SHARE_READ | FILE_SHARE_WRITE, NULL, OPEN_EXISTING, 0, NULL);
    ok(Second != INVALID_HANDLE_VALUE, "error %lu\n", GetLastError());

    /* Nothing works before the handle has an adapter, and an adapter has one handle */
    Overlapped.hEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok(!ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "error %lu\n", GetLastError());
    ok(!DeviceIoControl(Second, IOCTL_RASVPN_SET_LINK, &Link, sizeof(Link), NULL, 0, &Count, NULL) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "error %lu\n", GetLastError());
    Attach.NetLuid = 0;
    ok(!DeviceIoControl(Second, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach), NULL, 0, &Count, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());
    Attach.NetLuid = 1;
    ok(!DeviceIoControl(Second, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach), NULL, 0, &Count, NULL) && GetLastError() == ERROR_NOT_FOUND, "error %lu\n", GetLastError());
    Attach.NetLuid = Luid.Value;
    ok(!DeviceIoControl(Second, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach) - 1, NULL, 0, &Count, NULL) && GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());
    ok(DeviceIoControl(Tunnel, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach), NULL, 0, &Count, &Overlapped), "error %lu\n", GetLastError());
    ok(!DeviceIoControl(Second, IOCTL_RASVPN_ATTACH, &Attach, sizeof(Attach), NULL, 0, &Count, NULL) && GetLastError() == ERROR_SHARING_VIOLATION, "error %lu\n", GetLastError());
    ok(!ReadFile(Tunnel, Buffer, 100, NULL, &Overlapped) && GetLastError() == ERROR_INSUFFICIENT_BUFFER, "error %lu\n", GetLastError());

    memset(&Row, 0, sizeof(Row));
    Row.InterfaceLuid = Luid;
    ok_long(GetIfEntry2(&Row), NO_ERROR);
    ok_long(Row.Type, IF_TYPE_PPP);
    ok_long(Row.OperStatus, IfOperStatusDown);
    ok_long(Row.PhysicalAddressLength, 0);
    ok_long(Row.AccessType, NET_IF_ACCESS_POINT_TO_POINT);
    ok_long(Row.InterfaceAndOperStatusFlags.HardwareInterface, FALSE);
    ok_long(Row.InterfaceAndOperStatusFlags.ConnectorPresent, FALSE);

    AddressReady = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok_long(NotifyUnicastIpAddressChange(AF_INET, AddressChange, &Luid, FALSE, &Notify), NO_ERROR);
    LinkReady = CreateEventW(NULL, TRUE, FALSE, NULL);
    ok_long(NotifyIpInterfaceChange(AF_INET, InterfaceChange, &Luid, FALSE, &LinkNotify), NO_ERROR);
    Link.Connected = TRUE;
    Link.BitsPerSecond = 123000000;
    ok(DeviceIoControl(Tunnel, IOCTL_RASVPN_SET_LINK, &Link, sizeof(Link), NULL, 0, &Count, &Overlapped), "error %lu\n", GetLastError());
    ok_long(WaitForSingleObject(LinkReady, INFINITE), WAIT_OBJECT_0);
    ok_long(GetIfEntry2(&Row), NO_ERROR);
    ok_long(Row.OperStatus, IfOperStatusUp);
    ok(Row.TransmitLinkSpeed == 123000000, "speed %I64u\n", Row.TransmitLinkSpeed);

    InitializeUnicastIpAddressEntry(&Address);
    Address.InterfaceLuid = Luid;
    Address.Address.si_family = AF_INET;
    Address.Address.Ipv4.sin_addr.s_addr = htonl(LOCAL_ADDRESS);
    Address.OnLinkPrefixLength = 24;
    Address.DadState = IpDadStatePreferred;
    ok_long(CreateUnicastIpAddressEntry(&Address), NO_ERROR);
    ok_long(WaitForSingleObject(AddressReady, INFINITE), WAIT_OBJECT_0);

    WSAStartup(MAKEWORD(2, 2), &Winsock);
    Socket = socket(AF_INET, SOCK_DGRAM, 0);
    Local.sin_family = Peer.sin_family = AF_INET;
    Local.sin_addr.s_addr = htonl(LOCAL_ADDRESS);
    Peer.sin_addr.s_addr = htonl(PEER_ADDRESS);
    Peer.sin_port = htons(7777);
    ok_int(bind(Socket, (SOCKADDR *)&Local, sizeof(Local)), 0);
    ok_int(sendto(Socket, "ping", 4, 0, (SOCKADDR *)&Peer, sizeof(Peer)), 4);
    if (ReadToPeer(Tunnel, &Packet, &Length))
    {
        ok_long(Length, sizeof(Packet));
        ok_hex(Packet.VersionAndLength, 0x45);
        ok_long(Packet.Protocol, IPPROTO_UDP);
        ok_hex(ntohl(Packet.Source), LOCAL_ADDRESS);
        ok_long(ntohs(Packet.DestinationPort), 7777);
        ok(!memcmp(Packet.Data, "ping", 4), "wrong data\n");

        /* Two answers in one write */
        Swap = Packet.Source;
        Packet.Source = Packet.Destination;
        Packet.Destination = Swap;
        Port = Packet.SourcePort;
        Packet.SourcePort = Packet.DestinationPort;
        Packet.DestinationPort = Port;
        Packet.UdpChecksum = 0;
        Packet.Checksum = 0;
        Packet.Checksum = Checksum(&Packet, 20);
        memcpy(Packet.Data, "one!", 4);
        Frame[0].Header.Length = Frame[1].Header.Length = sizeof(Packet);
        Frame[0].Packet = Packet;
        memcpy(Packet.Data, "two!", 4);
        Frame[1].Packet = Packet;
        ok(WriteFile(Tunnel, Frame, sizeof(Frame), NULL, &Overlapped) || GetLastError() == ERROR_IO_PENDING, "error %lu\n", GetLastError());
        ok(GetOverlappedResult(Tunnel, &Overlapped, &Count, TRUE) && Count == sizeof(Frame), "count %lu error %lu\n", Count, GetLastError());
        ok_int(recvfrom(Socket, Text, sizeof(Text), 0, (SOCKADDR *)&From, &FromLength), 4);
        ok(!memcmp(Text, "one!", 4), "wrong data\n");
        ok_hex(ntohl(From.sin_addr.s_addr), PEER_ADDRESS);
        ok_int(recvfrom(Socket, Text, sizeof(Text), 0, (SOCKADDR *)&From, &FromLength), 4);
        ok(!memcmp(Text, "two!", 4), "wrong data\n");
    }

    /* Lengths that point outside the buffer */
    Frame[0].Header.Length = sizeof(Frame);
    ok(!WriteFile(Tunnel, Frame, sizeof(Frame), NULL, &Overlapped) && GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());
    Frame[0].Header.Length = 0;
    ok(!WriteFile(Tunnel, Frame, sizeof(Frame), NULL, &Overlapped) && GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());
    ok(!WriteFile(Tunnel, Frame, 3, NULL, &Overlapped) && GetLastError() == ERROR_INVALID_PARAMETER, "error %lu\n", GetLastError());

    /* A cancelled read, then one that waits while the adapter goes away */
    do
    {
        ResetEvent(Overlapped.hEvent);
        ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped);
        CancelIoEx(Tunnel, &Overlapped);
    } while (GetOverlappedResult(Tunnel, &Overlapped, &Count, TRUE));
    ok_long(GetLastError(), ERROR_OPERATION_ABORTED);

    closesocket(Socket);
    CancelMibChangeNotify2(Notify);
    CancelMibChangeNotify2(LinkNotify);
    CloseHandle(LinkReady);
    Pending = !ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped) && GetLastError() == ERROR_IO_PENDING;
    ok(SetupDiCallClassInstaller(DIF_REMOVE, Devices, &Device), "error %lu\n", GetLastError());
    /* Packets of the system may come first. A read that is refused at once has no result to wait for */
    while (!Pending || GetOverlappedResult(Tunnel, &Overlapped, &Count, TRUE))
    {
        Pending = !ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped) && GetLastError() == ERROR_IO_PENDING;
        if (!Pending && GetLastError() == ERROR_DEVICE_NOT_CONNECTED)
            break;
    }
    ok_long(GetLastError(), ERROR_DEVICE_NOT_CONNECTED);
    ok(!ReadFile(Tunnel, Buffer, sizeof(Buffer), NULL, &Overlapped) && GetLastError() == ERROR_DEVICE_NOT_CONNECTED, "error %lu\n", GetLastError());
    memset(&Row, 0, sizeof(Row));
    Row.InterfaceLuid = Luid;
    ok_long(GetIfEntry2(&Row), ERROR_FILE_NOT_FOUND);

    CloseHandle(Tunnel);
    CloseHandle(Second);
    SetupDiDestroyDeviceInfoList(Devices);
    WSACleanup();
}
