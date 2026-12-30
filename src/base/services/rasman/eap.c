/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     EAP peer (RFC 3748) with EAP-MSCHAPv2
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define EAP_REQUEST         1
#define EAP_RESPONSE        2

#define EAP_IDENTITY        1
#define EAP_NOTIFICATION    2
#define EAP_NAK             3
#define EAP_MSCHAPV2        26

/* TODO: EAP-TLS, PEAP and the DLLs under Services\RasMan\PPP\EAP */

VOID
EapInitialize(
    PEAP_CLIENT Eap,
    const PPP_CREDENTIALS *Credentials)
{
    RtlZeroMemory(Eap, sizeof(*Eap));
    Eap->Credentials = Credentials;
}

ULONG
PppFullName(
    _In_ const PPP_CREDENTIALS *Credentials,
    _Out_writes_(2 * PPP_MAX_USER + 2) PCHAR Name)
{
    Name[0] = 0;
    if (Credentials->Domain[0])
    {
        strcpy(Name, Credentials->Domain);
        strcat(Name, "\\");
    }
    strcat(Name, Credentials->User);
    return (ULONG)strlen(Name);
}

static
ULONG
EapMsChapReceive(
    _Inout_ PEAP_CLIENT Eap,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _Out_ PUCHAR Reply,
    _In_ VOID (*Random)(PVOID, ULONG))
{
    CHAR Name[2 * PPP_MAX_USER + 2];
    ULONG NameLength;
    BOOLEAN Retry;

    if (Length < 1)
        return 0;

    switch (Data[0])
    {
        case 1:     /* Challenge: opcode, id, length, 16, challenge, name */
            if (Length < 21 || Data[4] != 16)
                return 0;
            RtlCopyMemory(Eap->ServerChallenge, Data + 5, 16);
            Random(Eap->PeerChallenge, sizeof(Eap->PeerChallenge));
            MsChapNtResponse(Eap->ServerChallenge, Eap->PeerChallenge, Eap->Credentials, Eap->NtResponse);
            Eap->Challenged = TRUE;
            Eap->Verified = FALSE;

            NameLength = PppFullName(Eap->Credentials, Name);
            Reply[0] = 2;
            Reply[1] = Data[1];
            Reply[2] = (UCHAR)((54 + NameLength) >> 8);
            Reply[3] = (UCHAR)(54 + NameLength);
            Reply[4] = 49;
            RtlCopyMemory(Reply + 5, Eap->PeerChallenge, 16);
            RtlZeroMemory(Reply + 21, 8);
            RtlCopyMemory(Reply + 29, Eap->NtResponse, 24);
            Reply[53] = 0;
            RtlCopyMemory(Reply + 54, Name, NameLength);
            return 54 + NameLength;

        case 3:     /* Success */
            if (!Eap->Challenged || Length < 4)
                return 0;
            if (!MsChapCheckSuccess(Eap->ServerChallenge, Eap->PeerChallenge, Eap->Credentials, Eap->NtResponse, Data + 4, Length - 4))
            {
                Eap->Error = ERROR_UNABLE_TO_AUTHENTICATE_SERVER;
                return 0;
            }
            /* RFC 3079 and draft-kamath: the MSK is the key the server receives with, then the one it sends with */
            RtlZeroMemory(Eap->Msk, sizeof(Eap->Msk));
            MsChapMasterKeys(Eap->Credentials, Eap->NtResponse, Eap->Msk, Eap->Msk + 16);
            Eap->Verified = TRUE;
            Reply[0] = 3;
            return 1;

        case 4:     /* Failure */
            Eap->Error = Length > 4 ? MsChapErrorCode(Data + 4, Length - 4, &Retry) : ERROR_AUTHENTICATION_FAILURE;
            Reply[0] = 4;
            return 1;
    }
    return 0;
}

ULONG
EapReceive(
    PEAP_CLIENT Eap,
    const UCHAR *Packet,
    ULONG Length,
    PUCHAR Reply,
    ULONG ReplySize,
    VOID (*Random)(PVOID, ULONG))
{
    CHAR Name[2 * PPP_MAX_USER + 2];
    ULONG Size, Data = 0;

    ASSERT(ReplySize >= 5 + 54 + sizeof(Name));
    if (Length < 5 || Packet[0] != EAP_REQUEST)
        return 0;
    Size = Packet[2] << 8 | Packet[3];
    if (Size < 5 || Size > Length)
        return 0;

    Reply[4] = Packet[4];
    switch (Packet[4])
    {
        case EAP_IDENTITY:
            Data = PppFullName(Eap->Credentials, Name);
            RtlCopyMemory(Reply + 5, Name, Data);
            break;

        case EAP_NOTIFICATION:
            break;

        case EAP_MSCHAPV2:
            Data = EapMsChapReceive(Eap, Packet + 5, Size - 5, Reply + 5, Random);
            if (!Data)
                return 0;
            break;

        default:
            Reply[4] = EAP_NAK;
            Reply[5] = EAP_MSCHAPV2;
            Data = 1;
            break;
    }

    Reply[0] = EAP_RESPONSE;
    Reply[1] = Packet[1];
    Reply[2] = (UCHAR)((5 + Data) >> 8);
    Reply[3] = (UCHAR)(5 + Data);
    return 5 + Data;
}
