/*
 * PROJECT:     LiberNT DHCP Client Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IPv4 frames for messages sent before the client owns an address
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#include <stddef.h>

#define DHCP_FRAME_HEADER 28

int dhcp_needs_unaddressed(const void *message, size_t size, const void *destination);
size_t dhcp_build_unaddressed(unsigned char *frame, size_t capacity, const void *message, size_t size,
                              unsigned short source_port, unsigned short destination_port, unsigned short id);
