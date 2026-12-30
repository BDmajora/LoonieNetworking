/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     DHCP broadcasts leave with source 0.0.0.0 until the client owns its address, as on Windows 11
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#undef NDEBUG
#include <assert.h>
#include <stdio.h>
#include <string.h>
#include "frame.h"

static unsigned long
Sum(const unsigned char *Data, size_t Size, unsigned long Start)
{
    size_t i;

    for (i = 0; i < Size; i++)
        Start += (unsigned long)Data[i] << (i & 1 ? 0 : 8);
    while (Start >> 16)
        Start = (Start & 0xffff) + (Start >> 16);
    return Start;
}

static void
CheckFrame(size_t Size)
{
    unsigned char Message[1600], Frame[1700];
    size_t Length, i;

    for (i = 0; i < Size; i++)
        Message[i] = (unsigned char)(i * 7 + 3);
    memset(Frame, 0xcc, sizeof(Frame));
    Length = dhcp_build_unaddressed(Frame, sizeof(Frame), Message, Size, 68, 67, 0x1234);
    assert(Length == Size + 28);
    assert(Frame[Length] == 0xcc);
    assert(Frame[0] == 0x45);
    assert(Frame[2] == Length >> 8 && Frame[3] == (Length & 255));
    assert(Frame[4] == 0x12 && Frame[5] == 0x34);
    assert(!Frame[6] && !Frame[7]);
    assert(Frame[8] == 128 && Frame[9] == 17);
    assert(!memcmp(Frame + 12, "\0\0\0\0\xff\xff\xff\xff\0\x44\0\x43", 12));
    assert(Frame[24] == (Size + 8) >> 8 && Frame[25] == ((Size + 8) & 255));
    assert(Sum(Frame, 20, 0) == 0xffff);
    assert(Frame[26] || Frame[27]);
    assert(Sum(Frame + 20, Size + 8, Sum(Frame + 12, 8, 17 + Size + 8)) == 0xffff);
    assert(!memcmp(Frame + 28, Message, Size));
}

int
main(void)
{
    static const unsigned char Broadcast[4] = { 255, 255, 255, 255 }, Server[4] = { 10, 9, 0, 1 };
    unsigned char Message[300] = { 1, 1, 6 }, Frame[328];
    size_t Size;

    assert(dhcp_needs_unaddressed(Message, sizeof(Message), Broadcast));
    assert(!dhcp_needs_unaddressed(Message, sizeof(Message), Server));
    assert(!dhcp_needs_unaddressed(Message, 15, Broadcast));
    Message[15] = 1;
    assert(!dhcp_needs_unaddressed(Message, sizeof(Message), Broadcast));

    for (Size = 0; Size < 64; Size++)
        CheckFrame(Size);
    CheckFrame(300);
    CheckFrame(303);
    CheckFrame(1472);

    assert(dhcp_build_unaddressed(Frame, sizeof(Frame), Message, sizeof(Message), 68, 67, 1) == sizeof(Frame));
    assert(!dhcp_build_unaddressed(Frame, sizeof(Frame) - 1, Message, sizeof(Message), 68, 67, 1));
    assert(!dhcp_build_unaddressed(Frame, 27, Message, 0, 68, 67, 1));
    puts("dhcp frame: passed");
    return 0;
}
