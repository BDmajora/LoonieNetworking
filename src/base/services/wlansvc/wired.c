/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Finds out whether a wired connection makes Wi-Fi unnecessary
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <winreg.h>
#include <winsock2.h>
#include <iphlpapi.h>
#include <netioapi.h>

BOOL WlanSvcWiredConnected(VOID);

/* Automatic Wi-Fi connections wait while a wired one already leads somewhere */
BOOL
WlanSvcWiredConnected(VOID)
{
    const ULONG Flags = GAA_FLAG_INCLUDE_GATEWAYS | GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST |
                        GAA_FLAG_SKIP_DNS_SERVER | GAA_FLAG_SKIP_FRIENDLY_NAME;
    PIP_ADAPTER_ADDRESSES Addresses = NULL, Adapter;
    DWORD Minimize, Size = sizeof(Minimize), Error;
    BOOL Wired = FALSE;
    MIB_IF_ROW2 Row;

    if (RegGetValueW(HKEY_LOCAL_MACHINE, L"SOFTWARE\\Policies\\Microsoft\\Windows\\WcmSvc\\GroupPolicy",
                     L"fMinimizeConnections", RRF_RT_REG_DWORD, NULL, &Minimize, &Size) == ERROR_SUCCESS && !Minimize)
        return FALSE;

    Size = 16 * 1024;
    do
    {
        if (Addresses)
            HeapFree(GetProcessHeap(), 0, Addresses);
        Addresses = HeapAlloc(GetProcessHeap(), 0, Size);
        if (!Addresses)
            return FALSE;
        Error = GetAdaptersAddresses(AF_UNSPEC, Flags, NULL, Addresses, &Size);
    } while (Error == ERROR_BUFFER_OVERFLOW);

    for (Adapter = Error == ERROR_SUCCESS ? Addresses : NULL; Adapter && !Wired; Adapter = Adapter->Next)
    {
        if (Adapter->IfType != IF_TYPE_ETHERNET_CSMACD || Adapter->OperStatus != IfOperStatusUp ||
            !Adapter->FirstGatewayAddress)
            continue;
        ZeroMemory(&Row, sizeof(Row));
        Row.InterfaceLuid = Adapter->Luid;
        Wired = GetIfEntry2(&Row) == NO_ERROR && Row.InterfaceAndOperStatusFlags.HardwareInterface &&
                Row.PhysicalMediumType != NdisPhysicalMediumNative802_11;
    }
    HeapFree(GetProcessHeap(), 0, Addresses);
    return Wired;
}
