/*
 * PROJECT:     LiberNT DHCP client
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What the options of a lease mean: times, mask, routes, DNS search list
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#include <stdint.h>

#define DHCP_LEASE_INFINITE     0xFFFFFFFFU
#define DHCP_LEASE_DEFAULT      3600
#define DHCP_MAX_ROUTES         64
#define DHCP_MAX_SEARCH_LIST    1024
#define DHCP_AUTOCONFIG_FIRST   0xA9FE0100U
#define DHCP_AUTOCONFIG_LAST    0xA9FEFEFFU

/* Network byte order */
typedef struct _DHCP_ROUTE
{
    uint32_t Destination;
    uint32_t Mask;
    uint32_t Gateway;
} DHCP_ROUTE;

typedef struct _DHCP_LEASE_TIMES
{
    uint32_t Lease;
    uint32_t Renewal;
    uint32_t Rebind;
} DHCP_LEASE_TIMES;

uint32_t dhcp_class_mask(uint32_t address);
void dhcp_lease_times(DHCP_LEASE_TIMES *times);
unsigned int dhcp_classless_routes(const unsigned char *data, int length, DHCP_ROUTE *routes, unsigned int max);
unsigned int dhcp_host_routes(const unsigned char *data, int length, DHCP_ROUTE *routes, unsigned int max);
int dhcp_search_list(const unsigned char *data, int length, char *list, unsigned int size);
uint32_t dhcp_autoconfig_address(const unsigned char *hardware, unsigned int length, unsigned int attempt);
