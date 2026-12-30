/*
 * PROJECT:     LiberNT DHCP Client Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IPv4 frames for messages sent before the client owns an address
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <assert.h>
#include <string.h>
#include "frame.h"

#define IP_HEADER 20
#define UDP_HEADER 8
#define UDP_PROTOCOL 17
#define DHCP_CIADDR 12

static void
put16(unsigned char *at, unsigned long value)
{
    at[0] = (unsigned char)(value >> 8);
    at[1] = (unsigned char)value;
}

static unsigned long
sum16(const unsigned char *data, size_t size, unsigned long sum)
{
    size_t i;

    for (i = 0; i + 1 < size; i += 2)
        sum += (unsigned long)data[i] << 8 | data[i + 1];
    if (size & 1)
        sum += (unsigned long)data[size - 1] << 8;
    return sum;
}

static unsigned long
fold16(unsigned long sum)
{
    while (sum >> 16)
        sum = (sum & 0xffff) + (sum >> 16);
    return ~sum & 0xffff;
}

/* RFC 2131 section 4.1: the source of a broadcast is 0 until the client owns its address, which it then puts in ciaddr */
int
dhcp_needs_unaddressed(const void *message, size_t size, const void *destination)
{
    static const unsigned char broadcast[4] = { 255, 255, 255, 255 }, none[4];

    return size >= DHCP_CIADDR + sizeof(none) && !memcmp(destination, broadcast, sizeof(broadcast)) &&
           !memcmp((const unsigned char *)message + DHCP_CIADDR, none, sizeof(none));
}

size_t
dhcp_build_unaddressed(unsigned char *frame, size_t capacity, const void *message, size_t size,
                       unsigned short source_port, unsigned short destination_port, unsigned short id)
{
    unsigned char *udp = frame + IP_HEADER;
    unsigned long sum;

    assert(DHCP_FRAME_HEADER == IP_HEADER + UDP_HEADER);

    if (capacity < DHCP_FRAME_HEADER || size > capacity - DHCP_FRAME_HEADER || size > 0xffff - DHCP_FRAME_HEADER)
        return 0;

    memset(frame, 0, DHCP_FRAME_HEADER);
    memcpy(frame + DHCP_FRAME_HEADER, message, size);
    frame[0] = 0x45;
    put16(frame + 2, (unsigned long)size + DHCP_FRAME_HEADER);
    put16(frame + 4, id);
    frame[8] = 128;
    frame[9] = UDP_PROTOCOL;
    memset(frame + 16, 255, 4);
    put16(frame + 10, fold16(sum16(frame, IP_HEADER, 0)));

    put16(udp, source_port);
    put16(udp + 2, destination_port);
    put16(udp + 4, (unsigned long)size + UDP_HEADER);
    sum = sum16(frame + 12, 8, UDP_PROTOCOL + (unsigned long)size + UDP_HEADER);
    sum = fold16(sum16(udp, size + UDP_HEADER, sum));
    put16(udp + 6, sum ? sum : 0xffff);
    return size + DHCP_FRAME_HEADER;
}
