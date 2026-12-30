/*
 * PROJECT:     LiberNT VPN tunnel adapter
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Interface between the tunnel adapter driver and the Remote Access Connection Manager
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#define RASVPN_DEVICE_PATH      L"\\\\.\\LiberNTRasVpn"
#define RASVPN_HARDWARE_ID      L"ROOT\\RASVPN"

/* Makes the handle the far end of the adapter with this NET_LUID; the link goes down when the handle is closed */
#define IOCTL_RASVPN_ATTACH     CTL_CODE(FILE_DEVICE_NETWORK, 0x900, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)
#define IOCTL_RASVPN_SET_LINK   CTL_CODE(FILE_DEVICE_NETWORK, 0x901, METHOD_BUFFERED, FILE_READ_ACCESS | FILE_WRITE_ACCESS)

typedef struct _RASVPN_ATTACH
{
    ULONG64 NetLuid;
} RASVPN_ATTACH, *PRASVPN_ATTACH;

typedef struct _RASVPN_LINK
{
    ULONG64 BitsPerSecond;
    ULONG Connected;
    ULONG Reserved;
} RASVPN_LINK, *PRASVPN_LINK;

/* A read returns, and a write takes, one or more IP packets, each behind this header and padded to four bytes */
typedef struct _RASVPN_PACKET
{
    ULONG Length;
} RASVPN_PACKET, *PRASVPN_PACKET;

#define RASVPN_MAX_PACKET       9000
#define RASVPN_PACKET_SPACE(Length) (sizeof(RASVPN_PACKET) + (((Length) + 3) & ~3))
