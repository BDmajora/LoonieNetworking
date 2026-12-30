/*
 * PROJECT:     LiberNT host-native network tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Check send-window replacement and retention of pending data
 * COPYRIGHT:   Copyright 2026 Igor Zateryukin <xor2003@users.noreply.github.com>
 */
#include "afd.h"
#include <assert.h>
#include <stdlib.h>

static int Outstanding, FailAllocation;
static PCHAR TransportWindow;

PCHAR Allocate(size_t Size)
{
    if (FailAllocation) return NULL;
    PCHAR Pointer = malloc(Size);
    assert(Pointer != NULL);
    ++Outstanding;
    return Pointer;
}

void Release(PCHAR Pointer)
{
    assert(Pointer && Pointer != TransportWindow);
    --Outstanding;
    free(Pointer);
}

/* A long send leaves through the window in order, and a resize waits until it is all in */
static void Overflow(void)
{
    AFD_FCB Fcb = {0};
    ULONG i, Sent = 0;

    assert(AfdSetSendWindowSize(&Fcb, 32) == STATUS_SUCCESS);
    for (i = 0; i < 32; i++)
        Fcb.Send.Window[i] = (char)i;
    Fcb.Send.BytesUsed = 32;
    Fcb.SendOverflow = (PUCHAR)Allocate(100);
    Fcb.SendOverflowLength = 100;
    for (i = 0; i < 100; i++)
        Fcb.SendOverflow[i] = (unsigned char)(32 + i);
    assert(AfdSetSendWindowSize(&Fcb, 64) == STATUS_SUCCESS);
    assert(Fcb.Send.Size == 32 && Fcb.PendingSendWindow);

    while (Fcb.Send.BytesUsed)
    {
        ULONG Taken = Fcb.Send.BytesUsed < 7 ? Fcb.Send.BytesUsed : 7;

        for (i = 0; i < Taken; i++)
            assert(Fcb.Send.Window[i] == (char)(Sent + i));
        Sent += Taken;
        Fcb.Send.BytesUsed -= Taken;
        memmove(Fcb.Send.Window, Fcb.Send.Window + Taken, Fcb.Send.BytesUsed);
        AfdApplySendWindow(&Fcb);
        AfdRefillSendWindow(&Fcb);
        assert(!Fcb.SendOverflow || Fcb.Send.BytesUsed >= Fcb.Send.Size);
    }
    assert(Sent == 132 && Fcb.Send.Size == 64 && !Fcb.SendOverflow && Outstanding == 1);
    Fcb.SendOverflow = (PUCHAR)Allocate(10);
    AfdDropSendOverflow(&Fcb);
    AfdDropSendOverflow(&Fcb);
    Release(Fcb.Send.Window);
    assert(Outstanding == 0);
}

int main(void)
{
    Overflow();
    AFD_FCB Fcb = {0};
    assert(AfdSetSendWindowSize(&Fcb, 32) == STATUS_SUCCESS);
    for (ULONG i = 0; i < 48; ++i)
        Fcb.Send.Window[i] = (char)i;
    Fcb.Send.BytesUsed = 48;
    Fcb.SendIrp.InFlightRequest = &Fcb;
    TransportWindow = Fcb.Send.Window;

    assert(AfdSetSendWindowSize(&Fcb, 8) == STATUS_SUCCESS);
    assert(Fcb.Send.Window == TransportWindow && Fcb.PendingSendWindowSize == 8);
    assert(AfdSetSendWindowSize(&Fcb, 16) == STATUS_SUCCESS);
    assert(Fcb.Send.Window == TransportWindow && Fcb.PendingSendWindowSize == 16);
    assert(Outstanding == 2);
    FailAllocation = 1;
    assert(AfdSetSendWindowSize(&Fcb, 24) == STATUS_NO_MEMORY);
    assert(Fcb.PendingSendWindowSize == 16 && Fcb.Send.BytesUsed == 48);
    FailAllocation = 0;
    assert(AfdSetSendWindowSize(&Fcb, 32) == STATUS_SUCCESS);
    assert(!Fcb.PendingSendWindow && Outstanding == 1);
    assert(AfdSetSendWindowSize(&Fcb, 8) == STATUS_SUCCESS);

    TransportWindow = NULL;
    Fcb.SendIrp.InFlightRequest = NULL;
    AfdApplySendWindow(&Fcb);
    assert(Fcb.Send.Size == 32 && Fcb.Send.BytesUsed == 48);
    memmove(Fcb.Send.Window, Fcb.Send.Window + 32, 16);
    Fcb.Send.BytesUsed = 16;
    AfdApplySendWindow(&Fcb);
    assert(Fcb.Send.Size == 8 && Fcb.Send.BytesUsed == 16 && !Fcb.PendingSendWindow);
    for (ULONG i = 0; i < 16; ++i)
        assert(Fcb.Send.Window[i] == (char)(32 + i));
    assert(AfdSetSendWindowSize(&Fcb, 128) == STATUS_SUCCESS);
    assert(Fcb.Send.Size == 128 && Fcb.Send.BytesUsed == 16);
    Release(Fcb.Send.Window);
    assert(Outstanding == 0);
    return 0;
}
