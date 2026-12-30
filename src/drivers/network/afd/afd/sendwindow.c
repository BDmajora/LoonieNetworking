/*
 * PROJECT:     LiberNT Ancillary Function Driver
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Resize a socket send window after its transport request releases the backing pages
 * COPYRIGHT:   Copyright 2026 Igor Zateryukin <xor2003@users.noreply.github.com>
 */

#include "afd.h"

VOID
AfdApplySendWindow(PAFD_FCB FCB)
{
    if (!FCB->PendingSendWindow || FCB->SendIrp.InFlightRequest || FCB->SendOverflow ||
        FCB->Send.BytesUsed > FCB->PendingSendWindowSize * 2)
        return;
    if (FCB->Send.Window)
    {
        RtlCopyMemory(FCB->PendingSendWindow, FCB->Send.Window, FCB->Send.BytesUsed);
        ExFreePoolWithTag(FCB->Send.Window, TAG_AFD_DATA_BUFFER);
    }
    FCB->Send.Size = FCB->PendingSendWindowSize;
    FCB->Send.Window = FCB->PendingSendWindow;
    FCB->PendingSendWindow = NULL;
    FCB->PendingSendWindowSize = 0;
}

VOID
AfdDropSendOverflow(PAFD_FCB FCB)
{
    if (FCB->SendOverflow)
        ExFreePoolWithTag(FCB->SendOverflow, TAG_AFD_DATA_BUFFER);
    FCB->SendOverflow = NULL;
    FCB->SendOverflowLength = 0;
    FCB->SendOverflowSent = 0;
}

/* The window stays full for as long as part of an accepted send waits outside it */
VOID
AfdRefillSendWindow(PAFD_FCB FCB)
{
    SIZE_T Length;

    if (!FCB->SendOverflow)
        return;

    ASSERT(FCB->SendOverflowSent < FCB->SendOverflowLength);
    if (FCB->Send.BytesUsed < FCB->Send.Size)
    {
        Length = FCB->SendOverflowLength - FCB->SendOverflowSent;
        if (Length > FCB->Send.Size - FCB->Send.BytesUsed)
            Length = FCB->Send.Size - FCB->Send.BytesUsed;
        RtlCopyMemory(FCB->Send.Window + FCB->Send.BytesUsed, FCB->SendOverflow + FCB->SendOverflowSent, Length);
        FCB->Send.BytesUsed += (UINT)Length;
        FCB->SendOverflowSent += Length;
    }

    if (FCB->SendOverflowSent == FCB->SendOverflowLength)
    {
        AfdDropSendOverflow(FCB);
        return;
    }
    ASSERT(FCB->Send.BytesUsed >= FCB->Send.Size);
}

NTSTATUS
AfdSetSendWindowSize(PAFD_FCB FCB, ULONG Size)
{
    PCHAR Replacement = NULL;
    if (!Size || Size >= 0xffff || FCB->PendingSendWindowSize == Size)
        return STATUS_SUCCESS;
    if (Size != FCB->Send.Size)
    {
        Replacement = ExAllocatePoolWithTag(NonPagedPool, Size * 2, TAG_AFD_DATA_BUFFER);
        if (!Replacement)
            return STATUS_NO_MEMORY;
    }
    if (FCB->PendingSendWindow)
        ExFreePoolWithTag(FCB->PendingSendWindow, TAG_AFD_DATA_BUFFER);
    FCB->PendingSendWindow = Replacement;
    FCB->PendingSendWindowSize = Replacement ? Size : 0;
    AfdApplySendWindow(FCB);
    return STATUS_SUCCESS;
}
