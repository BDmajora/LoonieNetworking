/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     MS-CHAPv2 (RFC 2759), CHAP with MD5 (RFC 1994) and MPPE (RFC 3078, RFC 3079)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#include <md4.h>
#include <md5.h>
#include <sha1.h>
#include <rc4.h>
#include <tomcrypt.h>

typedef struct { const VOID *Data; ULONG Length; } PART;

static
VOID
Sha1(
    _In_reads_(Count) const PART *Parts,
    _In_ ULONG Count,
    _Out_writes_(20) UCHAR *Digest)
{
    SHA_CTX Context;
    ULONG Result[5], i;

    A_SHAInit(&Context);
    for (i = 0; i < Count; i++)
        A_SHAUpdate(&Context, Parts[i].Data, Parts[i].Length);
    A_SHAFinal(&Context, Result);
    RtlCopyMemory(Digest, Result, 20);
}

static
VOID
PasswordHash(
    _In_ const PPP_CREDENTIALS *Credentials,
    _Out_writes_(16) UCHAR *Hash,
    _Out_writes_(16) UCHAR *HashHash)
{
    MD4_CTX Context;

    MD4Init(&Context);
    MD4Update(&Context, (const UCHAR *)Credentials->Password, (ULONG)wcslen(Credentials->Password) * sizeof(WCHAR));
    MD4Final(&Context);
    RtlCopyMemory(Hash, Context.digest, 16);

    MD4Init(&Context);
    MD4Update(&Context, Hash, 16);
    MD4Final(&Context);
    RtlCopyMemory(HashHash, Context.digest, 16);
}

static
VOID
ChallengeHash(
    _In_reads_(16) const UCHAR *AuthChallenge,
    _In_reads_(16) const UCHAR *PeerChallenge,
    _In_ const PPP_CREDENTIALS *Credentials,
    _Out_writes_(8) UCHAR *Challenge)
{
    const PART Parts[] = {{PeerChallenge, 16}, {AuthChallenge, 16}, {Credentials->User, (ULONG)strlen(Credentials->User)}};
    UCHAR Digest[20];

    Sha1(Parts, 3, Digest);
    RtlCopyMemory(Challenge, Digest, 8);
}

VOID
MsChapNtResponse(
    const UCHAR AuthChallenge[16],
    const UCHAR PeerChallenge[16],
    const PPP_CREDENTIALS *Credentials,
    UCHAR Response[24])
{
    UCHAR Hash[21] = {0}, HashHash[16], Challenge[8], Key[8];
    const UCHAR *Seven;
    des_key Schedule;
    ULONG i, j;

    ChallengeHash(AuthChallenge, PeerChallenge, Credentials, Challenge);
    PasswordHash(Credentials, Hash, HashHash);
    for (i = 0; i < 3; i++)
    {
        /* Seven bytes of key spread over eight, above the parity bits */
        Seven = Hash + 7 * i;
        Key[0] = Seven[0];
        for (j = 1; j < 7; j++)
            Key[j] = (UCHAR)(Seven[j - 1] << (8 - j) | Seven[j] >> j);
        Key[7] = (UCHAR)(Seven[6] << 1);
        des_setup(Key, 8, 0, &Schedule);
        des_ecb_encrypt(Challenge, Response + 8 * i, &Schedule);
    }
    SecureZeroMemory(Hash, sizeof(Hash));
    SecureZeroMemory(HashHash, sizeof(HashHash));
}

BOOLEAN
MsChapCheckSuccess(
    const UCHAR AuthChallenge[16],
    const UCHAR PeerChallenge[16],
    const PPP_CREDENTIALS *Credentials,
    const UCHAR Response[24],
    const UCHAR *Message,
    ULONG Length)
{
    static const CHAR Magic1[] = "Magic server to client signing constant";
    static const CHAR Magic2[] = "Pad to make it do more than one iteration";
    static const CHAR Digits[] = "0123456789ABCDEF";
    UCHAR Hash[16], HashHash[16], Challenge[8], Digest[20], Difference = 0;
    const PART First[] = {{HashHash, 16}, {Response, 24}, {Magic1, sizeof(Magic1) - 1}};
    const PART Second[] = {{Digest, 20}, {Challenge, 8}, {Magic2, sizeof(Magic2) - 1}};
    ULONG i;

    if (Length < 42 || Message[0] != 'S' || Message[1] != '=')
        return FALSE;

    PasswordHash(Credentials, Hash, HashHash);
    ChallengeHash(AuthChallenge, PeerChallenge, Credentials, Challenge);
    Sha1(First, 3, Digest);
    Sha1(Second, 3, Digest);
    for (i = 0; i < 40; i++)
        Difference |= Digits[Digest[i / 2] >> (i & 1 ? 0 : 4) & 15] ^ (UCHAR)toupper(Message[2 + i]);
    SecureZeroMemory(Hash, sizeof(Hash));
    SecureZeroMemory(HashHash, sizeof(HashHash));
    return Difference == 0;
}

VOID
MsChapMasterKeys(
    const PPP_CREDENTIALS *Credentials,
    const UCHAR Response[24],
    UCHAR SendKey[16],
    UCHAR ReceiveKey[16])
{
    static const CHAR Master[] = "This is the MPPE Master Key";
    static const CHAR Send[] = "On the client side, this is the send key; on the server side, it is the receive key.";
    static const CHAR Receive[] = "On the client side, this is the receive key; on the server side, it is the send key.";
    UCHAR Hash[16], HashHash[16], MasterKey[20], Digest[20], Pad1[40], Pad2[40];
    const PART First[] = {{HashHash, 16}, {Response, 24}, {Master, sizeof(Master) - 1}};
    PART Second[] = {{MasterKey, 16}, {Pad1, 40}, {Send, sizeof(Send) - 1}, {Pad2, 40}};

    RtlFillMemory(Pad1, sizeof(Pad1), 0);
    RtlFillMemory(Pad2, sizeof(Pad2), 0xF2);
    PasswordHash(Credentials, Hash, HashHash);
    Sha1(First, 3, MasterKey);
    Sha1(Second, 4, Digest);
    RtlCopyMemory(SendKey, Digest, 16);
    Second[2].Data = Receive;
    Second[2].Length = sizeof(Receive) - 1;
    Sha1(Second, 4, Digest);
    RtlCopyMemory(ReceiveKey, Digest, 16);
    SecureZeroMemory(Hash, sizeof(Hash));
    SecureZeroMemory(HashHash, sizeof(HashHash));
    SecureZeroMemory(MasterKey, sizeof(MasterKey));
    SecureZeroMemory(Digest, sizeof(Digest));
}

/* "E=691 R=1 C=... V=3 M=..." */
ULONG
MsChapErrorCode(
    const UCHAR *Message,
    ULONG Length,
    BOOLEAN *Retry)
{
    ULONG Error = 0, i;

    *Retry = FALSE;
    for (i = 0; i + 2 < Length; i++)
    {
        if (i && Message[i - 1] != ' ')
            continue;
        if (Message[i] == 'E' && Message[i + 1] == '=')
        {
            for (i += 2; i < Length && Message[i] >= '0' && Message[i] <= '9' && Error < 100000; i++)
                Error = Error * 10 + Message[i] - '0';
        }
        else if (Message[i] == 'R' && Message[i + 1] == '=')
        {
            *Retry = Message[i + 2] == '1';
        }
        else if (Message[i] == 'M' && Message[i + 1] == '=')
        {
            break;
        }
    }
    return Error ? Error : ERROR_AUTHENTICATION_FAILURE;
}

VOID
ChapMd5Response(
    UCHAR Id,
    const PPP_CREDENTIALS *Credentials,
    const UCHAR *Challenge,
    ULONG Length,
    UCHAR Response[16])
{
    CHAR Password[PPP_MAX_USER * 3 + 1];
    MD5_CTX Context;

    WideCharToMultiByte(CP_ACP, 0, Credentials->Password, -1, Password, sizeof(Password), NULL, NULL);
    MD5Init(&Context);
    MD5Update(&Context, &Id, 1);
    MD5Update(&Context, (const UCHAR *)Password, (ULONG)strlen(Password));
    MD5Update(&Context, Challenge, Length);
    MD5Final(&Context);
    RtlCopyMemory(Response, Context.digest, 16);
    SecureZeroMemory(Password, sizeof(Password));
}

static
VOID
MppeChangeKey(
    _Inout_ PPPP_MPPE Mppe,
    _In_ BOOLEAN First)
{
    UCHAR Pad1[40], Pad2[40], Digest[20];
    const PART Parts[] = {{Mppe->Start, 16}, {Pad1, 40}, {First ? Mppe->Start : Mppe->Key, 16}, {Pad2, 40}};
    RC4_CONTEXT Cipher;

    RtlFillMemory(Pad1, sizeof(Pad1), 0);
    RtlFillMemory(Pad2, sizeof(Pad2), 0xF2);
    Sha1(Parts, 4, Digest);
    RtlCopyMemory(Mppe->Key, Digest, 16);
    if (!First)
    {
        rc4_init(&Cipher, Digest, 16);
        rc4_crypt(&Cipher, Mppe->Key, 16);
    }
}

/* Only 128-bit keys without state are negotiated: the key changes before every packet */
VOID
MppeInitialize(
    PPPP_MPPE Mppe,
    const UCHAR StartKey[16])
{
    RtlCopyMemory(Mppe->Start, StartKey, 16);
    MppeChangeKey(Mppe, TRUE);
    Mppe->Count = 0xFFF;
    Mppe->Ready = TRUE;
}

VOID
MppeEncrypt(
    PPPP_MPPE Mppe,
    PUCHAR Header,
    PUCHAR Data,
    ULONG Length)
{
    RC4_CONTEXT Cipher;

    ASSERT(Mppe->Ready);
    Mppe->Count = (Mppe->Count + 1) & 0xFFF;
    MppeChangeKey(Mppe, FALSE);
    rc4_init(&Cipher, Mppe->Key, 16);
    rc4_crypt(&Cipher, Data, Length);
    Header[0] = (UCHAR)(0x90 | Mppe->Count >> 8);
    Header[1] = (UCHAR)Mppe->Count;
}

BOOLEAN
MppeDecrypt(
    PPPP_MPPE Mppe,
    USHORT Header,
    PUCHAR Data,
    ULONG Length)
{
    RC4_CONTEXT Cipher;
    USHORT Count = Header & 0xFFF;

    /* An older packet cannot be read any more, its key is gone; a jump past half the range is an older packet */
    if (!Mppe->Ready || !(Header & 0x1000) || ((Count - Mppe->Count - 1) & 0xFFF) >= 0x800)
        return FALSE;

    while (Mppe->Count != Count)
    {
        Mppe->Count = (Mppe->Count + 1) & 0xFFF;
        MppeChangeKey(Mppe, FALSE);
    }
    rc4_init(&Cipher, Mppe->Key, 16);
    rc4_crypt(&Cipher, Data, Length);
    return TRUE;
}
