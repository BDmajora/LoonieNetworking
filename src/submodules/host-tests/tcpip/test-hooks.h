/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Declare the TCP port hook used by the lwIP output path
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "lwip/ip_addr.h"

struct tcp_pcb;
void LibTCPInitialRto(struct tcp_pcb *pcb);
u32_t LibTCPInitialSequence(const ip_addr_t *LocalIp, u16_t LocalPort, const ip_addr_t *RemoteIp, u16_t RemotePort);
