/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Random numbers and message authentication from CNG
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

VOID
CryptoRandom(
    PVOID Buffer,
    ULONG Length)
{
    if (!BCRYPT_SUCCESS(BCryptGenRandom(NULL, Buffer, Length, BCRYPT_USE_SYSTEM_PREFERRED_RNG)))
        RtlRaiseStatus(STATUS_INTERNAL_ERROR);
}

DWORD
CryptoHmac(
    PCWSTR Hash,
    const VOID *Key,
    ULONG KeyLength,
    const CRYPTO_PART *Parts,
    ULONG Count,
    PUCHAR Digest,
    ULONG DigestLength)
{
    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_HASH_HANDLE Context;
    NTSTATUS Status;
    ULONG i;

    Status = BCryptOpenAlgorithmProvider(&Algorithm, Hash, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG);
    if (!BCRYPT_SUCCESS(Status))
        return ERROR_AUTH_INTERNAL;
    Status = BCryptCreateHash(Algorithm, &Context, NULL, 0, (PUCHAR)Key, KeyLength, 0);
    if (BCRYPT_SUCCESS(Status))
    {
        for (i = 0; i < Count && BCRYPT_SUCCESS(Status); i++)
            Status = BCryptHashData(Context, (PUCHAR)Parts[i].Data, Parts[i].Length, 0);
        if (BCRYPT_SUCCESS(Status))
            Status = BCryptFinishHash(Context, Digest, DigestLength, 0);
        BCryptDestroyHash(Context);
    }
    BCryptCloseAlgorithmProvider(Algorithm, 0);
    return BCRYPT_SUCCESS(Status) ? NO_ERROR : ERROR_AUTH_INTERNAL;
}

DWORD
CryptoHash(
    PCWSTR Name,
    const CRYPTO_PART *Parts,
    ULONG Count,
    PUCHAR Digest,
    ULONG Length)
{
    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_HASH_HANDLE Context;
    NTSTATUS Status;
    ULONG i;

    Status = BCryptOpenAlgorithmProvider(&Algorithm, Name, NULL, 0);
    if (!BCRYPT_SUCCESS(Status))
        return ERROR_AUTH_INTERNAL;
    Status = BCryptCreateHash(Algorithm, &Context, NULL, 0, NULL, 0, 0);
    if (BCRYPT_SUCCESS(Status))
    {
        for (i = 0; i < Count && BCRYPT_SUCCESS(Status); i++)
            Status = BCryptHashData(Context, (PUCHAR)Parts[i].Data, Parts[i].Length, 0);
        if (BCRYPT_SUCCESS(Status))
            Status = BCryptFinishHash(Context, Digest, Length, 0);
        BCryptDestroyHash(Context);
    }
    BCryptCloseAlgorithmProvider(Algorithm, 0);
    return BCRYPT_SUCCESS(Status) ? NO_ERROR : ERROR_AUTH_INTERNAL;
}
