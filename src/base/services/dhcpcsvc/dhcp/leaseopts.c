/*
 * PROJECT:     LiberNT DHCP client
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What the options of a lease mean: times, mask, routes, DNS search list
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <assert.h>
#include <string.h>
#include "leaseopts.h"

static uint32_t
dhcp_network_order(uint32_t value)
{
    const unsigned char bytes[4] = { value >> 24, value >> 16, value >> 8, value };
    uint32_t result;

    memcpy(&result, bytes, sizeof(result));
    return result;
}

/* Windows 11 gives a lease without a subnet mask the mask of its address class */
uint32_t
dhcp_class_mask(uint32_t address)
{
    unsigned char first;

    memcpy(&first, &address, sizeof(first));
    if (first < 128)
        return dhcp_network_order(0xFF000000);
    if (first < 192)
        return dhcp_network_order(0xFFFF0000);
    return dhcp_network_order(0xFFFFFF00);
}

/* Zero means that the server sent no time. Windows 11 ignores T1 and T2 when they are out of order */
void
dhcp_lease_times(DHCP_LEASE_TIMES *times)
{
    if (times->Lease == 0)
        times->Lease = DHCP_LEASE_DEFAULT;
    if (times->Lease == DHCP_LEASE_INFINITE)
    {
        times->Renewal = DHCP_LEASE_INFINITE;
        times->Rebind = DHCP_LEASE_INFINITE;
        return;
    }

    if (times->Renewal == 0)
        times->Renewal = times->Lease / 2;
    if (times->Rebind == 0)
        times->Rebind = times->Lease / 8 * 7 + times->Lease % 8 * 7 / 8;
    if (times->Renewal > times->Rebind || times->Rebind > times->Lease)
    {
        times->Renewal = times->Lease / 2;
        times->Rebind = times->Lease / 8 * 7 + times->Lease % 8 * 7 / 8;
    }

    assert(times->Renewal <= times->Rebind);
    assert(times->Rebind <= times->Lease);
}

/* RFC 3442, options 121 and 249. A damaged option gives no route at all */
unsigned int
dhcp_classless_routes(const unsigned char *data, int length, DHCP_ROUTE *routes, unsigned int max)
{
    unsigned int count = 0;
    int offset = 0;

    while (offset < length)
    {
        unsigned int width = data[offset++], octets = (width + 7) / 8;
        uint32_t mask;

        if (width > 32 || length - offset < (int)octets + 4)
            return 0;
        if (count == max)
            break;

        mask = width ? dhcp_network_order(0xFFFFFFFFU << (32 - width)) : 0;
        routes[count].Destination = 0;
        memcpy(&routes[count].Destination, data + offset, octets);
        routes[count].Destination &= mask;
        routes[count].Mask = mask;
        memcpy(&routes[count].Gateway, data + offset + octets, 4);
        offset += octets + 4;
        count++;
    }

    assert(count <= max);
    return count;
}

/* RFC 2132 5.8, option 33. Windows 11 makes host routes of them */
unsigned int
dhcp_host_routes(const unsigned char *data, int length, DHCP_ROUTE *routes, unsigned int max)
{
    unsigned int count = 0;
    int offset;

    if (length < 0 || length % 8)
        return 0;

    for (offset = 0; offset < length && count < max; offset += 8)
    {
        memcpy(&routes[count].Destination, data + offset, 4);
        memcpy(&routes[count].Gateway, data + offset + 4, 4);
        routes[count].Mask = 0xFFFFFFFFU;
        if (routes[count].Destination != 0)
            count++;
    }

    assert(count <= max);
    return count;
}

/* RFC 3397: compressed DNS names, given back separated by commas. Returns the length, 0 for a damaged option */
int
dhcp_search_list(const unsigned char *data, int length, char *list, unsigned int size)
{
    unsigned int used = 0;
    int offset = 0;

    assert(size != 0);
    list[0] = 0;
    while (offset < length)
    {
        int position = offset, jumped = 0, labels = 0;
        unsigned int start = used;

        for (;;)
        {
            int label, index;

            if (position >= length)
                goto damaged;
            label = data[position++];
            if ((label & 0xC0) == 0xC0)
            {
                int target;

                if (position >= length)
                    goto damaged;
                target = (label & 0x3F) << 8 | data[position++];
                if (!jumped)
                    offset = position;
                /* A pointer only ever goes back, so the walk ends */
                if (target >= position - 2)
                    goto damaged;
                position = target;
                if (++jumped > 127)
                    goto damaged;
                continue;
            }
            if (label & 0xC0)
                goto damaged;
            if (!label)
                break;
            if (label > length - position || used - start + label + 1 > 254)
                goto damaged;
            if (used + label + 2 > size)
                goto damaged;
            if (used)
                list[used++] = labels ? '.' : ',';
            for (index = 0; index < label; index++)
            {
                unsigned char c = data[position++];

                /* The list goes to the registry, where these would split a name */
                if (c <= ' ' || c == ',' || c == '.' || c >= 0x7F)
                    goto damaged;
                list[used++] = c;
            }
            labels++;
        }
        if (!jumped)
            offset = position;
    }

    assert(used < size);
    list[used] = 0;
    return used;

damaged:
    list[0] = 0;
    return 0;
}

/* RFC 3927 2.1: spread over the whole range and the same for a machine after every start */
uint32_t
dhcp_autoconfig_address(const unsigned char *hardware, unsigned int length, unsigned int attempt)
{
    uint32_t hash = 2166136261U, address;
    unsigned int index;

    for (index = 0; index < length; index++)
        hash = (hash ^ hardware[index]) * 16777619U;
    for (index = 0; index < 4; index++)
        hash = (hash ^ (attempt >> (index * 8) & 0xFF)) * 16777619U;
    hash ^= hash >> 16;

    address = DHCP_AUTOCONFIG_FIRST + hash % (DHCP_AUTOCONFIG_LAST - DHCP_AUTOCONFIG_FIRST + 1);
    assert(address >= DHCP_AUTOCONFIG_FIRST);
    assert(address <= DHCP_AUTOCONFIG_LAST);
    return dhcp_network_order(address);
}
