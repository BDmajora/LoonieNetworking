/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Keys and ciphers of IKE and ESP (RFC 7296, 3602, 4106, 4868, 5903)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

/* The primes of the groups 2 (RFC 7296, B.2) and 14 (RFC 3526, 3); both have the generator 2 */
static const UCHAR Prime1024[128] =
{
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xC9, 0x0F, 0xDA, 0xA2, 0x21, 0x68, 0xC2, 0x34, 0xC4, 0xC6, 0x62, 0x8B, 0x80, 0xDC, 0x1C, 0xD1,
    0x29, 0x02, 0x4E, 0x08, 0x8A, 0x67, 0xCC, 0x74, 0x02, 0x0B, 0xBE, 0xA6, 0x3B, 0x13, 0x9B, 0x22, 0x51, 0x4A, 0x08, 0x79, 0x8E, 0x34, 0x04, 0xDD,
    0xEF, 0x95, 0x19, 0xB3, 0xCD, 0x3A, 0x43, 0x1B, 0x30, 0x2B, 0x0A, 0x6D, 0xF2, 0x5F, 0x14, 0x37, 0x4F, 0xE1, 0x35, 0x6D, 0x6D, 0x51, 0xC2, 0x45,
    0xE4, 0x85, 0xB5, 0x76, 0x62, 0x5E, 0x7E, 0xC6, 0xF4, 0x4C, 0x42, 0xE9, 0xA6, 0x37, 0xED, 0x6B, 0x0B, 0xFF, 0x5C, 0xB6, 0xF4, 0x06, 0xB7, 0xED,
    0xEE, 0x38, 0x6B, 0xFB, 0x5A, 0x89, 0x9F, 0xA5, 0xAE, 0x9F, 0x24, 0x11, 0x7C, 0x4B, 0x1F, 0xE6, 0x49, 0x28, 0x66, 0x51, 0xEC, 0xE6, 0x53, 0x81,
    0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};
static const UCHAR Prime2048Tail[] =
{
    0xEC, 0xE4, 0x5B, 0x3D, 0xC2, 0x00, 0x7C, 0xB8, 0xA1, 0x63, 0xBF, 0x05, 0x98, 0xDA, 0x48, 0x36, 0x1C, 0x55, 0xD3, 0x9A, 0x69, 0x16, 0x3F, 0xA8,
    0xFD, 0x24, 0xCF, 0x5F, 0x83, 0x65, 0x5D, 0x23, 0xDC, 0xA3, 0xAD, 0x96, 0x1C, 0x62, 0xF3, 0x56, 0x20, 0x85, 0x52, 0xBB, 0x9E, 0xD5, 0x29, 0x07,
    0x70, 0x96, 0x96, 0x6D, 0x67, 0x0C, 0x35, 0x4E, 0x4A, 0xBC, 0x98, 0x04, 0xF1, 0x74, 0x6C, 0x08, 0xCA, 0x18, 0x21, 0x7C, 0x32, 0x90, 0x5E, 0x46,
    0x2E, 0x36, 0xCE, 0x3B, 0xE3, 0x9E, 0x77, 0x2C, 0x18, 0x0E, 0x86, 0x03, 0x9B, 0x27, 0x83, 0xA2, 0xEC, 0x07, 0xA2, 0x8F, 0xB5, 0xC5, 0x5D, 0xF0,
    0x6F, 0x4C, 0x52, 0xC9, 0xDE, 0x2B, 0xCB, 0xF6, 0x95, 0x58, 0x17, 0x18, 0x39, 0x95, 0x49, 0x7C, 0xEA, 0x95, 0x6A, 0xE5, 0x15, 0xD2, 0x26, 0x18,
    0x98, 0xFA, 0x05, 0x10, 0x15, 0x72, 0x8E, 0x5A, 0x8A, 0xAC, 0xAA, 0x68, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF, 0xFF
};

/* How much of the 1024-bit prime the 2048-bit one starts with */
#define PRIME_COMMON 116

typedef struct _HASH_INFO
{
    USHORT Prf;
    USHORT Integrity;
    PCWSTR Name;
    UCHAR Length;
    UCHAR Tag;
} HASH_INFO;

static const HASH_INFO Hashes[] =
{
    {PRF_HMAC_SHA1, AUTH_HMAC_SHA1_96, BCRYPT_SHA1_ALGORITHM, 20, 12},
    {PRF_HMAC_SHA2_256, AUTH_HMAC_SHA2_256_128, BCRYPT_SHA256_ALGORITHM, 32, 16},
    {PRF_HMAC_SHA2_384, AUTH_HMAC_SHA2_384_192, BCRYPT_SHA384_ALGORITHM, 48, 24},
    {PRF_HMAC_SHA2_512, AUTH_HMAC_SHA2_512_256, BCRYPT_SHA512_ALGORITHM, 64, 32},
};

static
const HASH_INFO *
FindHash(
    _In_ USHORT Prf,
    _In_ USHORT Integrity)
{
    ULONG i;

    for (i = 0; i < ARRAYSIZE(Hashes); i++)
    {
        if (Prf ? Hashes[i].Prf == Prf : Hashes[i].Integrity == Integrity)
            return &Hashes[i];
    }
    return NULL;
}

ULONG
PrfLength(
    USHORT Prf)
{
    return FindHash(Prf, 0)->Length;
}

PCWSTR
PrfHash(
    USHORT Prf)
{
    return FindHash(Prf, 0)->Name;
}

ULONG
CipherKeyLength(
    const IKE_SUITE *Suite)
{
    switch (Suite->Transform[IKE_TRANSFORM_ENCRYPTION])
    {
        case ENCR_3DES:
            return 24;
        case ENCR_AES_GCM_16:
            return Suite->KeyBits / 8 + 4;
        default:
            return Suite->KeyBits / 8;
    }
}

ULONG
IntegrityKeyLength(
    const IKE_SUITE *Suite)
{
    return Suite->Transform[IKE_TRANSFORM_INTEGRITY] ? FindHash(0, Suite->Transform[IKE_TRANSFORM_INTEGRITY])->Length : 0;
}

BOOL
IkeSuiteSupported(
    const IKE_SUITE *Suite)
{
    USHORT Integrity = Suite->Transform[IKE_TRANSFORM_INTEGRITY], Prf = Suite->Transform[IKE_TRANSFORM_PRF];
    USHORT Bits = Suite->KeyBits;

    if (Prf && !FindHash(Prf, 0))
        return FALSE;
    switch (Suite->Transform[IKE_TRANSFORM_ENCRYPTION])
    {
        case ENCR_3DES:
            return !Bits && FindHash(0, Integrity);
        case ENCR_AES_CBC:
            return (Bits == 128 || Bits == 192 || Bits == 256) && FindHash(0, Integrity);
        case ENCR_AES_GCM_16:
            return (Bits == 128 || Bits == 192 || Bits == 256) && !Integrity;
    }
    return FALSE;
}

DWORD
PrfPlus(
    USHORT Prf,
    const VOID *Key,
    ULONG KeyLength,
    const CRYPTO_PART *Seed,
    ULONG Count,
    PUCHAR Output,
    ULONG Length)
{
    const HASH_INFO *Hash = FindHash(Prf, 0);
    CRYPTO_PART Parts[8];
    UCHAR Block[IKE_MAX_HASH], Number = 0;
    ULONG Chunk;
    DWORD Error = NO_ERROR;

    ASSERT(Count + 2 <= ARRAYSIZE(Parts));
    ASSERT(Length <= 255u * Hash->Length);
    Parts[0].Data = Block;
    RtlCopyMemory(&Parts[1], Seed, Count * sizeof(*Seed));
    Parts[Count + 1].Data = &Number;
    Parts[Count + 1].Length = 1;
    while (Length && Error == NO_ERROR)
    {
        Parts[0].Length = Number ? Hash->Length : 0;
        Number++;
        Error = CryptoHmac(Hash->Name, Key, KeyLength, Parts, Count + 2, Block, Hash->Length);
        Chunk = min(Length, Hash->Length);
        RtlCopyMemory(Output, Block, Chunk);
        Output += Chunk;
        Length -= Chunk;
    }
    SecureZeroMemory(Block, sizeof(Block));
    return Error;
}

DWORD
CipherCreate(
    PSA_CIPHER Cipher,
    const IKE_SUITE *Suite,
    const UCHAR *Key,
    const UCHAR *IntegrityKey)
{
    USHORT Encryption = Suite->Transform[IKE_TRANSFORM_ENCRYPTION], Integrity = Suite->Transform[IKE_TRANSFORM_INTEGRITY];
    BOOL Gcm = Encryption == ENCR_AES_GCM_16;
    ULONG KeyLength = CipherKeyLength(Suite) - (Gcm ? 4 : 0);
    PCWSTR Mode = Gcm ? BCRYPT_CHAIN_MODE_GCM : BCRYPT_CHAIN_MODE_CBC;
    BCRYPT_ALG_HANDLE Algorithm;
    const HASH_INFO *Hash;
    NTSTATUS Status;

    ASSERT(IkeSuiteSupported(Suite));
    RtlZeroMemory(Cipher, sizeof(*Cipher));
    Cipher->Encryption = Encryption;
    Cipher->Block = Gcm ? 4 : Encryption == ENCR_3DES ? 8 : 16;
    Cipher->IvLength = Gcm ? 8 : Cipher->Block;
    if (Gcm)
        RtlCopyMemory(Cipher->Salt, Key + KeyLength, 4);

    Status = BCryptOpenAlgorithmProvider(&Algorithm, Encryption == ENCR_3DES ? BCRYPT_3DES_ALGORITHM : BCRYPT_AES_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(Status))
        return ERROR_AUTH_INTERNAL;
    Status = BCryptSetProperty(Algorithm, BCRYPT_CHAINING_MODE, (PUCHAR)Mode, (ULONG)(wcslen(Mode) + 1) * sizeof(WCHAR), 0);
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptGenerateSymmetricKey(Algorithm, &Cipher->Key, NULL, 0, (PUCHAR)Key, KeyLength, 0);
    BCryptCloseAlgorithmProvider(Algorithm, 0);
    if (!BCRYPT_SUCCESS(Status))
        return ERROR_AUTH_INTERNAL;
    if (Gcm)
    {
        Cipher->TagLength = 16;
        return NO_ERROR;
    }

    Hash = FindHash(0, Integrity);
    Cipher->HashLength = Hash->Length;
    Cipher->TagLength = Hash->Tag;
    Status = BCryptOpenAlgorithmProvider(&Algorithm, Hash->Name, NULL, BCRYPT_ALG_HANDLE_HMAC_FLAG | BCRYPT_HASH_REUSABLE_FLAG);
    if (BCRYPT_SUCCESS(Status))
    {
        Status = BCryptCreateHash(Algorithm, &Cipher->Hash, NULL, 0, (PUCHAR)IntegrityKey, Hash->Length, BCRYPT_HASH_REUSABLE_FLAG);
        BCryptCloseAlgorithmProvider(Algorithm, 0);
    }
    return BCRYPT_SUCCESS(Status) ? NO_ERROR : ERROR_AUTH_INTERNAL;
}

VOID
CipherDelete(
    PSA_CIPHER Cipher)
{
    if (Cipher->Key)
        BCryptDestroyKey(Cipher->Key);
    if (Cipher->Hash)
        BCryptDestroyHash(Cipher->Hash);
    SecureZeroMemory(Cipher, sizeof(*Cipher));
}

static
BOOL
Digest(
    _In_ PSA_CIPHER Cipher,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _Out_ UCHAR Result[IKE_MAX_HASH])
{
    return BCRYPT_SUCCESS(BCryptHashData(Cipher->Hash, (PUCHAR)Data, Length, 0)) &&
           BCRYPT_SUCCESS(BCryptFinishHash(Cipher->Hash, Result, Cipher->HashLength, 0));
}

ULONG
CipherSeal(
    PSA_CIPHER Cipher,
    PUCHAR Buffer,
    ULONG Additional,
    ULONG PlainLength)
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO Info;
    PUCHAR Iv = Buffer + Additional, Plain = Iv + Cipher->IvLength, Tag = Plain + PlainLength;
    UCHAR Nonce[12], Chain[16], Result[IKE_MAX_HASH];
    ULONG Done;

    ASSERT(PlainLength % Cipher->Block == 0);
    if (Cipher->Encryption == ENCR_AES_GCM_16)
    {
        Cipher->Counter++;
        RtlCopyMemory(Iv, &Cipher->Counter, 8);
        RtlCopyMemory(Nonce, Cipher->Salt, 4);
        RtlCopyMemory(Nonce + 4, Iv, 8);
        BCRYPT_INIT_AUTH_MODE_INFO(Info);
        Info.pbNonce = Nonce;
        Info.cbNonce = sizeof(Nonce);
        Info.pbAuthData = Buffer;
        Info.cbAuthData = Additional;
        Info.pbTag = Tag;
        Info.cbTag = Cipher->TagLength;
        if (!BCRYPT_SUCCESS(BCryptEncrypt(Cipher->Key, Plain, PlainLength, &Info, NULL, 0, Plain, PlainLength, &Done, 0)))
            return 0;
    }
    else
    {
        CryptoRandom(Iv, Cipher->IvLength);
        RtlCopyMemory(Chain, Iv, Cipher->IvLength);
        if (!BCRYPT_SUCCESS(BCryptEncrypt(Cipher->Key, Plain, PlainLength, NULL, Chain, Cipher->IvLength, Plain, PlainLength, &Done, 0)) ||
            !Digest(Cipher, Buffer, (ULONG)(Tag - Buffer), Result))
            return 0;
        RtlCopyMemory(Tag, Result, Cipher->TagLength);
    }
    ASSERT(Done == PlainLength);
    return (ULONG)(Tag - Buffer) + Cipher->TagLength;
}

BOOL
CipherOpen(
    PSA_CIPHER Cipher,
    PUCHAR Buffer,
    ULONG Additional,
    ULONG Length,
    PUCHAR *Plain,
    ULONG *PlainLength)
{
    BCRYPT_AUTHENTICATED_CIPHER_MODE_INFO Info;
    UCHAR Nonce[12], Result[IKE_MAX_HASH], Difference = 0;
    PUCHAR Iv = Buffer + Additional, Tag;
    ULONG Size, Done, i;

    if (Length < Additional + Cipher->IvLength + Cipher->TagLength)
        return FALSE;
    Size = Length - Additional - Cipher->IvLength - Cipher->TagLength;
    *Plain = Iv + Cipher->IvLength;
    *PlainLength = Size;
    Tag = *Plain + Size;
    if (Cipher->Encryption == ENCR_AES_GCM_16)
    {
        RtlCopyMemory(Nonce, Cipher->Salt, 4);
        RtlCopyMemory(Nonce + 4, Iv, 8);
        BCRYPT_INIT_AUTH_MODE_INFO(Info);
        Info.pbNonce = Nonce;
        Info.cbNonce = sizeof(Nonce);
        Info.pbAuthData = Buffer;
        Info.cbAuthData = Additional;
        Info.pbTag = Tag;
        Info.cbTag = Cipher->TagLength;
        return BCRYPT_SUCCESS(BCryptDecrypt(Cipher->Key, *Plain, Size, &Info, NULL, 0, *Plain, Size, &Done, 0)) && Done == Size;
    }
    if (!Size || Size % Cipher->Block || !Digest(Cipher, Buffer, Length - Cipher->TagLength, Result))
        return FALSE;
    for (i = 0; i < Cipher->TagLength; i++)
        Difference |= Result[i] ^ Tag[i];
    return !Difference &&
           BCRYPT_SUCCESS(BCryptDecrypt(Cipher->Key, *Plain, Size, NULL, Iv, Cipher->IvLength, *Plain, Size, &Done, 0)) && Done == Size;
}

DWORD
DhCreate(
    PDH_KEY Key,
    ULONG Group)
{
    struct
    {
        BCRYPT_DH_PARAMETER_HEADER Header;
        UCHAR Numbers[2 * IKE_MAX_DH];
    } Parameters;
    union
    {
        BCRYPT_DH_KEY_BLOB Dh;
        BCRYPT_ECCKEY_BLOB Ecc;
        UCHAR Bytes[sizeof(BCRYPT_DH_KEY_BLOB) + 3 * IKE_MAX_DH];
    } Blob;
    PCWSTR Name = Group == 19 ? BCRYPT_ECDH_P256_ALGORITHM : Group == 20 ? BCRYPT_ECDH_P384_ALGORITHM : BCRYPT_DH_ALGORITHM;
    ULONG Bits = Group == 19 ? 256 : Group == 20 ? 384 : Group == 2 ? 1024 : 2048, Bytes = Bits / 8, Size;
    BOOL Ecc = Group == 19 || Group == 20;
    NTSTATUS Status;

    ASSERT(Group == 2 || Group == 14 || Ecc);
    RtlZeroMemory(Key, sizeof(*Key));
    Key->Group = Group;
    Status = BCryptOpenAlgorithmProvider(&Key->Algorithm, Name, NULL, 0);
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptGenerateKeyPair(Key->Algorithm, &Key->Key, Bits, 0);
    if (BCRYPT_SUCCESS(Status) && !Ecc)
    {
        Size = sizeof(Parameters.Header) + 2 * Bytes;
        Parameters.Header.cbLength = Size;
        Parameters.Header.dwMagic = BCRYPT_DH_PARAMETERS_MAGIC;
        Parameters.Header.cbKeyLength = Bytes;
        RtlZeroMemory(Parameters.Numbers, sizeof(Parameters.Numbers));
        C_ASSERT(PRIME_COMMON + sizeof(Prime2048Tail) == 256);
        RtlCopyMemory(Parameters.Numbers, Prime1024, sizeof(Prime1024));
        if (Group == 14)
            RtlCopyMemory(Parameters.Numbers + PRIME_COMMON, Prime2048Tail, sizeof(Prime2048Tail));
        Parameters.Numbers[2 * Bytes - 1] = 2;
        Status = BCryptSetProperty(Key->Key, BCRYPT_DH_PARAMETERS, (PUCHAR)&Parameters, Size, 0);
    }
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptFinalizeKeyPair(Key->Key, 0);
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptExportKey(Key->Key, NULL, Ecc ? BCRYPT_ECCPUBLIC_BLOB : BCRYPT_DH_PUBLIC_BLOB, (PUCHAR)&Blob, sizeof(Blob), &Size, 0);
    if (!BCRYPT_SUCCESS(Status))
    {
        DPRINT1("No key for the group %lu: 0x%lx\n", Group, Status);
        DhDelete(Key);
        return ERROR_AUTH_INTERNAL;
    }
    if (Ecc)
    {
        Key->Length = 2 * Bytes;
        RtlCopyMemory(Key->Public, Blob.Bytes + sizeof(Blob.Ecc), 2 * Bytes);
    }
    else
    {
        /* The prime and the generator come before the public value */
        Key->Length = Bytes;
        RtlCopyMemory(Key->Public, Blob.Bytes + sizeof(Blob.Dh) + 2 * Bytes, Bytes);
    }
    return NO_ERROR;
}

DWORD
DhAgree(
    PDH_KEY Key,
    const UCHAR *Peer,
    ULONG PeerLength,
    PUCHAR Secret,
    ULONG *SecretLength)
{
    union
    {
        BCRYPT_DH_KEY_BLOB Dh;
        BCRYPT_ECCKEY_BLOB Ecc;
        UCHAR Bytes[sizeof(BCRYPT_DH_KEY_BLOB) + 3 * IKE_MAX_DH];
    } Blob;
    BOOL Ecc = Key->Group == 19 || Key->Group == 20;
    ULONG Bytes = Ecc ? Key->Length / 2 : Key->Length, Size, i;
    BCRYPT_KEY_HANDLE Public = NULL;
    BCRYPT_SECRET_HANDLE Agreement = NULL;
    UCHAR Swap;
    NTSTATUS Status;

    if (PeerLength != Key->Length)
        return ERROR_INVALID_DATA;
    if (Ecc)
    {
        Blob.Ecc.dwMagic = Key->Group == 19 ? BCRYPT_ECDH_PUBLIC_P256_MAGIC : BCRYPT_ECDH_PUBLIC_P384_MAGIC;
        Blob.Ecc.cbKey = Bytes;
        RtlCopyMemory(Blob.Bytes + sizeof(Blob.Ecc), Peer, PeerLength);
        Size = sizeof(Blob.Ecc) + PeerLength;
    }
    else
    {
        Status = BCryptExportKey(Key->Key, NULL, BCRYPT_DH_PUBLIC_BLOB, (PUCHAR)&Blob, sizeof(Blob), &Size, 0);
        if (!BCRYPT_SUCCESS(Status))
            return ERROR_AUTH_INTERNAL;
        RtlCopyMemory(Blob.Bytes + sizeof(Blob.Dh) + 2 * Bytes, Peer, PeerLength);
    }
    Status = BCryptImportKeyPair(Key->Algorithm, NULL, Ecc ? BCRYPT_ECCPUBLIC_BLOB : BCRYPT_DH_PUBLIC_BLOB, &Public, (PUCHAR)&Blob, Size, 0);
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptSecretAgreement(Key->Key, Public, &Agreement, 0);
    if (BCRYPT_SUCCESS(Status))
        Status = BCryptDeriveKey(Agreement, BCRYPT_KDF_RAW_SECRET, NULL, Secret, IKE_MAX_DH, SecretLength, 0);
    if (Agreement)
        BCryptDestroySecret(Agreement);
    if (Public)
        BCryptDestroyKey(Public);
    if (!BCRYPT_SUCCESS(Status) || *SecretLength > Bytes)
    {
        DPRINT1("No secret from the group %lu: 0x%lx\n", Key->Group, Status);
        return ERROR_INVALID_DATA;
    }
    /* It comes with the lowest byte first; IKE takes it in network byte order and as long as the prime */
    RtlZeroMemory(Secret + *SecretLength, Bytes - *SecretLength);
    for (i = 0; i < Bytes / 2; i++)
    {
        Swap = Secret[i];
        Secret[i] = Secret[Bytes - 1 - i];
        Secret[Bytes - 1 - i] = Swap;
    }
    *SecretLength = Bytes;
    return NO_ERROR;
}

VOID
DhDelete(
    PDH_KEY Key)
{
    if (Key->Key)
        BCryptDestroyKey(Key->Key);
    if (Key->Algorithm)
        BCryptCloseAlgorithmProvider(Key->Algorithm, 0);
    SecureZeroMemory(Key, sizeof(*Key));
}

VOID
EspDelete(
    PESP_PAIR Pair)
{
    CipherDelete(&Pair->In);
    CipherDelete(&Pair->Out);
    SecureZeroMemory(Pair, sizeof(*Pair));
    free(Pair);
}

PUCHAR
EspWrap(
    PESP_PAIR Pair,
    PUCHAR Packet,
    ULONG Length,
    UCHAR NextHeader,
    ULONG *Total)
{
    ULONG Padding = (0 - (Length + 2)) & (Pair->Out.Block - 1), Sequence, i;
    PUCHAR Start = Packet - Pair->Out.IvLength - 8;

    if (Pair->Sequence == MAXULONG)
        return NULL;
    for (i = 0; i < Padding; i++)
        Packet[Length + i] = (UCHAR)(i + 1);
    Packet[Length + Padding] = (UCHAR)Padding;
    Packet[Length + Padding + 1] = NextHeader;
    Sequence = htonl(++Pair->Sequence);
    RtlCopyMemory(Start, &Pair->OutSpi, 4);
    RtlCopyMemory(Start + 4, &Sequence, 4);
    *Total = CipherSeal(&Pair->Out, Start, 8, Length + Padding + 2);
    return *Total ? Start : NULL;
}

BOOL
EspUnwrap(
    PESP_PAIR Pair,
    PUCHAR Packet,
    ULONG Length,
    PUCHAR *Inner,
    ULONG *InnerLength,
    UCHAR *NextHeader)
{
    ULONG Sequence, PlainLength;

    if (Length < 8)
        return FALSE;
    RtlCopyMemory(&Sequence, Packet + 4, 4);
    Sequence = ntohl(Sequence);
    if (!EspReplayCheck(&Pair->Replay, Sequence) || !CipherOpen(&Pair->In, Packet, 8, Length, Inner, &PlainLength))
        return FALSE;
    EspReplayAccept(&Pair->Replay, Sequence);
    return EspUnpad(*Inner, PlainLength, InnerLength, NextHeader);
}
