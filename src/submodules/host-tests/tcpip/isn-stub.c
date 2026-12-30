/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A fixed initial sequence number for tests that follow one connection
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "lwip/tcp.h"
#include "test-hooks.h"

u32_t LibTCPInitialSequence(const ip_addr_t *LocalIp, u16_t LocalPort, const ip_addr_t *RemoteIp, u16_t RemotePort)
{
    LWIP_UNUSED_ARG(LocalIp);
    LWIP_UNUSED_ARG(LocalPort);
    LWIP_UNUSED_ARG(RemoteIp);
    LWIP_UNUSED_ARG(RemotePort);
    return 6510;
}
