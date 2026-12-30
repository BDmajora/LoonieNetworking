/*
 * PROJECT:     LiberNT TCP/IP protocol driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Describes endpoints and connections to the packet filter engine
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

extern PWFP_SHIM_PROCESS TiWfpSystemProcess;

VOID
TiWfpDescribeFlow(
    _Out_ PWFP_SHIM_FLOW Flow,
    _In_opt_ PADDRESS_FILE AddrFile,
    _In_ UCHAR Protocol,
    _In_ BOOLEAN Outbound,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ const IP_ADDRESS *Remote,
    _In_ USHORT RemotePort);

VOID
TiWfpDescribeEndpoint(
    _Out_ PWFP_SHIM_ENDPOINT Endpoint,
    _In_ ULONG64 EndpointId,
    _In_ UCHAR Protocol,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ HANDLE ProcessId,
    _In_opt_ PWFP_SHIM_PROCESS Process);

BOOLEAN
TiWfpAuthorizeIcmp(
    _In_opt_ PIP_INTERFACE Interface,
    _In_ const IP_ADDRESS *Local,
    _In_ const IP_ADDRESS *Remote,
    _In_ UCHAR Type,
    _In_ UCHAR Code);

BOOLEAN
TiWfpAnswerClosedPort(
    _In_opt_ PIP_INTERFACE Interface,
    _In_ UCHAR Protocol,
    _In_ const IP_ADDRESS *Local,
    _In_ USHORT LocalPort,
    _In_ const IP_ADDRESS *Remote,
    _In_ USHORT RemotePort);
