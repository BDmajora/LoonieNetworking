/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IPsec for L2TP: IKEv1 main and quick mode, ESP transport mode in UDP (RFC 2409, 3193, 3706, 3947 and 3948)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

#define MODE_MAIN               2
#define MODE_INFORMATIONAL      5
#define MODE_QUICK              32

#define METHOD_SHARED_KEY       1
#define METHOD_SIGNATURE        3

#define PROTOCOL_IKE            1
#define PROTOCOL_ESP            3

#define ID_IPV4                 1
#define ID_IPV6                 5
#define ID_SUBJECT              9
#define PORT_L2TP               1701

#define UDP_TRANSPORT           4       /* RFC 3947, 5.1 */

#define N1_INITIAL_CONTACT      24578
#define N1_ALIVE                36136
#define N1_ALIVE_ACK            36137

#define MARKER                  4       /* zeros before an IKE message on port 4500 */
#define MESSAGE_SIZE            (32 * 1024)
#define NONCE_SIZE              32
#define UDP_HEADER              8

#define GIVE_UP_TIME            60000
#define RETIRE_TIME             5000
#define KEEPALIVE_TIME          20000
#define SA_SECONDS              28800
#define ESP_SECONDS             3600
#define ESP_KILOBYTES           250000

typedef struct _IKE_HEADER
{
    UCHAR Cookies[16];
    UCHAR Next;
    UCHAR Version;
    UCHAR Exchange;
    UCHAR Flags;
    ULONG Id;                   /* as it is on the wire, like the length */
    ULONG Length;
} IKE_HEADER, *PIKE_HEADER;
C_ASSERT(sizeof(IKE_HEADER) == IKE_HEADER_SIZE);

/* The last message of an exchange, kept for a side that did not get it */
typedef struct _OUTGOING
{
    PUCHAR Data;
    ULONG Length;
    BOOL Float;
    BOOL Waiting;               /* for an answer */
    ULONG Tries;
    ULONGLONG RetryAt;
    ULONGLONG GiveUpAt;
    UCHAR Answered[20];         /* the hash of the message it answers */
} OUTGOING, *POUTGOING;

typedef struct _PHASE1
{
    UCHAR Cookies[16];
    BOOL Initiator;
    BOOL Up;
    ULONG Step;                 /* messages of the other side that were taken */
    ULONG Method;
    ULONG Encryption;
    ULONG KeyBits;
    PCWSTR Hash;
    ULONG HashLength;
    ULONG Group;
    ULONG Block;
    BCRYPT_KEY_HANDLE Key;
    UCHAR Iv[16];
    DH_KEY Dh;
    UCHAR Nonce[NONCE_SIZE];
    PUCHAR Offer;               /* the body of the first SA payload; every hash covers it */
    ULONG OfferLength;
    UCHAR PeerPublic[IKE_MAX_DH];
    UCHAR SkeyId[IKE_MAX_HASH];
    UCHAR SkeyD[IKE_MAX_HASH];
    UCHAR SkeyA[IKE_MAX_HASH];
    PCCERT_CONTEXT Certificate;
    OUTGOING Last;
    ULONGLONG RenewAt;
} PHASE1, *PPHASE1;

typedef struct _QUICK
{
    BOOL Active;
    BOOL Done;
    PPHASE1 Sa;
    ULONG Id;
    UCHAR Iv[16];
    UCHAR Nonce[NONCE_SIZE];
    UCHAR PeerNonce[IKE_MAX_NONCE];
    ULONG PeerNonceLength;
    ULONG Spi;
    PESP_PAIR Pair;             /* waits for the third message of an exchange the server began */
    OUTGOING Last;
} QUICK, *PQUICK;

struct _IKEV1
{
    PCONNECTION Connection;
    PCWSTR Host;
    SOCKET Sockets[2];          /* ports 500 and 4500 */
    SOCKADDR_INET Server[2];
    SOCKADDR_INET Local;
    ULONG AddressLength;
    ULONG Method;
    BOOL Strong;                /* only the longest keys */
    BOOL Float;                 /* everything goes over port 4500 */
    DWORD Error;

    PPHASE1 Sa;
    PPHASE1 New;
    QUICK Mine;
    QUICK Theirs;
    LIST_ENTRY Pairs;           /* the one to send with comes first */
    ULONGLONG SentAt;

    IKE_WRITER Writer;
    UCHAR First;
    PUCHAR Plain;               /* the marker, the header and the payloads of a message on its way out */
    PUCHAR Datagram;
};

typedef struct _MESSAGE
{
    UCHAR First;
    PUCHAR Data;
    ULONG Length;               /* without padding */
    UCHAR Digest[20];
} MESSAGE, *PMESSAGE;

static const UCHAR NatVendor[16] = {0x4A, 0x13, 0x1C, 0x81, 0x07, 0x03, 0x58, 0x45, 0x5C, 0x57, 0x28, 0xF2, 0x0E, 0x95, 0x45, 0x2F};
static const UCHAR AliveVendor[16] = {0xAF, 0xCA, 0xD7, 0x13, 0x68, 0xA1, 0xF1, 0xC9, 0x6B, 0x86, 0x96, 0xFC, 0x77, 0x57, 0x01, 0x00};

static
VOID
Finish(
    _Inout_ PIKEV1 Ike,
    _In_ DWORD Error)
{
    ASSERT(Error != NO_ERROR);
    if (!Ike->Error)
        Ike->Error = Error;
}

static
ULONG
Read32(
    _In_reads_(4) const UCHAR *Data)
{
    ULONG Value;

    RtlCopyMemory(&Value, Data, 4);
    return ntohl(Value);
}

static
VOID
PutPayload(
    _Inout_ PIKE_WRITER Writer,
    _In_ UCHAR Type,
    _In_reads_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    IkeBegin(Writer, Type);
    IkePut(Writer, Data, Length);
    IkeEnd(Writer);
}

static
PIKE_WRITER
Compose(
    _Inout_ PIKEV1 Ike)
{
    IkeWriterInitialize(&Ike->Writer, Ike->Plain + MARKER + IKE_HEADER_SIZE, MESSAGE_SIZE - MARKER - IKE_HEADER_SIZE - 16, &Ike->First);
    return &Ike->Writer;
}

static
BOOL
Find(
    _In_ const MESSAGE *Message,
    _In_ UCHAR Type,
    _In_ ULONG Skip,
    _Out_ PIKE_PAYLOAD Payload)
{
    IKE_READER Reader;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, Payload))
    {
        if (Payload->Type == Type && !Skip--)
            return TRUE;
    }
    return FALSE;
}

static
BOOL
Same(
    _In_reads_(Length) const UCHAR *A,
    _In_reads_(Length) const UCHAR *B,
    _In_ ULONG Length)
{
    UCHAR Difference = 0;

    while (Length--)
        Difference |= A[Length] ^ B[Length];
    return !Difference;
}

/* CBC that goes on over the messages of an exchange: Iv becomes the last block that was sent */
static
BOOL
Encrypt(
    _In_ PPHASE1 Sa,
    _Inout_updates_(16) PUCHAR Iv,
    _Inout_updates_(Length) PUCHAR Data,
    _In_ ULONG Length)
{
    UCHAR Chain[16];
    ULONG Done;

    ASSERT(Length && Length % Sa->Block == 0);
    RtlCopyMemory(Chain, Iv, Sa->Block);
    if (!BCRYPT_SUCCESS(BCryptEncrypt(Sa->Key, Data, Length, NULL, Chain, Sa->Block, Data, Length, &Done, 0)))
        return FALSE;
    RtlCopyMemory(Iv, Data + Length - Sa->Block, Sa->Block);
    return TRUE;
}

static
BOOL
Decrypt(
    _In_ PPHASE1 Sa,
    _Inout_updates_(16) PUCHAR Iv,
    _Inout_updates_(Length) PUCHAR Data,
    _In_ ULONG Length)
{
    UCHAR Chain[16];
    ULONG Done;

    if (!Length || Length % Sa->Block)
        return FALSE;
    RtlCopyMemory(Chain, Iv, Sa->Block);
    RtlCopyMemory(Iv, Data + Length - Sa->Block, Sa->Block);
    return BCRYPT_SUCCESS(BCryptDecrypt(Sa->Key, Data, Length, NULL, Chain, Sa->Block, Data, Length, &Done, 0));
}

/* The chain of a later exchange begins with the end of the first one and its own number */
static
DWORD
ExchangeIv(
    _In_ PPHASE1 Sa,
    _In_ ULONG Id,
    _Out_writes_(16) PUCHAR Iv)
{
    const CRYPTO_PART Parts[] = {{Sa->Iv, Sa->Block}, {&Id, 4}};
    UCHAR Digest[IKE_MAX_HASH];
    DWORD Error = CryptoHash(Sa->Hash, Parts, 2, Digest, Sa->HashLength);

    RtlCopyMemory(Iv, Digest, 16);
    return Error;
}

static
VOID
Transmit(
    _In_ PIKEV1 Ike,
    _In_ const OUTGOING *Last)
{
    ULONG Skip = Last->Float ? 0 : MARKER;

    ASSERT(Last->Data && Last->Length > Skip);
    sendto(Ike->Sockets[Last->Float], (const char *)Last->Data + Skip, Last->Length - Skip, 0,
           (const struct sockaddr *)&Ike->Server[Last->Float], sizeof(Ike->Server[0]));
    Ike->SentAt = GetTickCount64();
}

/* Sends what was composed. With an Iv it is encrypted. Last keeps it, for a second try or for a second question */
static
VOID
Post(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ UCHAR Exchange,
    _In_ ULONG Id,
    _Inout_opt_ PUCHAR Iv,
    _Inout_opt_ POUTGOING Last,
    _In_ BOOL Waiting)
{
    PIKE_HEADER Header = (PIKE_HEADER)(Ike->Plain + MARKER);
    PUCHAR Body = Ike->Plain + MARKER + IKE_HEADER_SIZE;
    ULONG Length = Ike->Writer.Used, Padding;
    OUTGOING Once = {0};

    if (Ike->Writer.Overflow)
    {
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        return;
    }
    if (Iv)
    {
        Padding = (0 - Length) & (Sa->Block - 1);
        RtlZeroMemory(Body + Length, Padding);
        Length += Padding;
        if (!Encrypt(Sa, Iv, Body, Length))
        {
            Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
            return;
        }
    }
    RtlZeroMemory(Ike->Plain, MARKER);
    RtlCopyMemory(Header->Cookies, Sa->Cookies, 16);
    Header->Next = Ike->First;
    Header->Version = 0x10;
    Header->Exchange = Exchange;
    Header->Flags = Iv != NULL;
    Header->Id = Id;
    Header->Length = htonl(IKE_HEADER_SIZE + Length);

    Length += MARKER + IKE_HEADER_SIZE;
    if (!Last)
    {
        Once.Data = Ike->Plain;
        Once.Length = Length;
        Once.Float = TRUE;
        Transmit(Ike, &Once);
        return;
    }
    free(Last->Data);
    Last->Data = malloc(Length);
    if (!Last->Data)
    {
        Finish(Ike, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    RtlCopyMemory(Last->Data, Ike->Plain, Length);
    Last->Length = Length;
    /* The first two rounds of the first association go to port 500 */
    Last->Float = Ike->Float || Sa->Step >= 2;
    Last->Waiting = Waiting;
    Last->Tries = 0;
    Last->RetryAt = GetTickCount64() + 1000;
    Last->GiveUpAt = GetTickCount64() + GIVE_UP_TIME;
    Transmit(Ike, Last);
}

static
DWORD
Prf(
    _In_ PPHASE1 Sa,
    _In_reads_(Sa->HashLength) const UCHAR *Key,
    _In_ const CRYPTO_PART *Parts,
    _In_ ULONG Count,
    _Out_writes_(Sa->HashLength) PUCHAR Result)
{
    return CryptoHmac(Sa->Hash, Key, Sa->HashLength, Parts, Count, Result, Sa->HashLength);
}

static
VOID
Phase1Delete(
    _In_opt_ PPHASE1 Sa)
{
    if (!Sa)
        return;
    if (Sa->Key)
        BCryptDestroyKey(Sa->Key);
    if (Sa->Certificate)
        CertFreeCertificateContext(Sa->Certificate);
    DhDelete(&Sa->Dh);
    free(Sa->Offer);
    free(Sa->Last.Data);
    SecureZeroMemory(Sa, sizeof(*Sa));
    free(Sa);
}

static
VOID
QuickEnd(
    _Inout_ PQUICK Quick)
{
    /* The pair is on the list and goes with that */
    free(Quick->Last.Data);
    SecureZeroMemory(Quick, sizeof(*Quick));
}

static
VOID
PairRemove(
    _In_ PESP_PAIR Pair)
{
    RemoveEntryList(&Pair->ListEntry);
    EspDelete(Pair);
}

static
PESP_PAIR
CurrentPair(
    _In_ PIKEV1 Ike)
{
    PESP_PAIR Pair;

    if (IsListEmpty(&Ike->Pairs))
        return NULL;
    Pair = CONTAINING_RECORD(Ike->Pairs.Flink, ESP_PAIR, ListEntry);
    return Pair->RetireAt || Pair == Ike->Theirs.Pair ? NULL : Pair;
}

/* An exchange of one message, authenticated by the hash at its front. Rest begins behind that */
static
VOID
PostInformation(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ UCHAR Type,
    _In_reads_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    PIKE_WRITER Writer = Compose(Ike);
    UCHAR Hash[IKE_MAX_HASH] = {0}, Iv[16];
    CRYPTO_PART Parts[2];
    ULONG Id;

    if (!Sa || !Sa->Up)
        return;
    CryptoRandom(&Id, sizeof(Id));
    Id |= 1;
    PutPayload(Writer, IKE1_HASH, Hash, Sa->HashLength);
    PutPayload(Writer, Type, Data, Length);
    Parts[0].Data = &Id;
    Parts[0].Length = 4;
    Parts[1].Data = Writer->Buffer + 4 + Sa->HashLength;
    Parts[1].Length = Writer->Used - 4 - Sa->HashLength;
    if (Prf(Sa, Sa->SkeyA, Parts, 2, Writer->Buffer + 4) == NO_ERROR && ExchangeIv(Sa, Id, Iv) == NO_ERROR)
        Post(Ike, Sa, MODE_INFORMATIONAL, Id, Iv, NULL, FALSE);
}

static
VOID
PostDelete(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_opt_ const ESP_PAIR *Pair)
{
    UCHAR Data[8 + 16] = {0, 0, 0, 1, PROTOCOL_IKE, 16, 0, 1};

    if (Pair)
    {
        Data[4] = PROTOCOL_ESP;
        Data[5] = 4;
        RtlCopyMemory(Data + 8, &Pair->InSpi, 4);
    }
    else
    {
        RtlCopyMemory(Data + 8, Sa->Cookies, 16);
    }
    PostInformation(Ike, Sa, IKE1_DELETE, Data, 8 + Data[5]);
}

/* Fits the algorithms into the association, or says that they cannot be used */
static
BOOL
TakePhase1(
    _In_ PIKEV1 Ike,
    _In_ const IKE1_TRANSFORM *Transform,
    _Inout_ PPHASE1 Sa)
{
    static const struct { ULONG Kind; PCWSTR Name; ULONG Length; } Hashes[] =
    {
        {2, BCRYPT_SHA1_ALGORITHM, 20}, {4, BCRYPT_SHA256_ALGORITHM, 32}, {5, BCRYPT_SHA384_ALGORITHM, 48}, {6, BCRYPT_SHA512_ALGORITHM, 64}
    };
    ULONG Bits = Transform->Value[IKE1_KEY_BITS], Group = Transform->Value[IKE1_GROUP], i;

    if (Transform->Protocol != PROTOCOL_IKE || Transform->Id != 1 || Transform->Value[IKE1_METHOD] != Ike->Method ||
        (Group != 2 && Group != 14 && Group != 19 && Group != 20))
        return FALSE;
    if (Transform->Value[IKE1_ENCRYPTION] == 5)
        Bits = 192;
    else if (Transform->Value[IKE1_ENCRYPTION] != 7 || (Bits && Bits != 128 && Bits != 192 && Bits != 256))
        return FALSE;
    for (i = 0; i < ARRAYSIZE(Hashes) && Hashes[i].Kind != Transform->Value[IKE1_HASH_KIND]; i++);
    if (i == ARRAYSIZE(Hashes))
        return FALSE;
    Sa->Method = Ike->Method;
    Sa->Encryption = Transform->Value[IKE1_ENCRYPTION];
    Sa->KeyBits = Bits ? Bits : 128;
    Sa->Block = Sa->Encryption == 5 ? 8 : 16;
    Sa->Hash = Hashes[i].Name;
    Sa->HashLength = Hashes[i].Length;
    Sa->Group = Group;
    Sa->RenewAt = GetTickCount64() + min(Transform->Seconds ? Transform->Seconds : SA_SECONDS, SA_SECONDS) * 900ull;
    return TRUE;
}

static
BOOL
TakePhase2(
    _In_ PIKEV1 Ike,
    _In_ const IKE1_TRANSFORM *Transform,
    _Out_ PIKE_SUITE Suite)
{
    ULONG Bits = Transform->Value[ESP1_KEY_BITS];

    RtlZeroMemory(Suite, sizeof(*Suite));
    if (Transform->Protocol != PROTOCOL_ESP || Transform->Value[ESP1_MODE] != UDP_TRANSPORT || Bits > 256)
        return FALSE;
    if (Transform->Id == 12)
    {
        Suite->Transform[IKE_TRANSFORM_ENCRYPTION] = ENCR_AES_CBC;
        Suite->KeyBits = Bits ? (USHORT)Bits : 128;
        if (Ike->Strong && Suite->KeyBits != 256)
            return FALSE;
    }
    else if (Transform->Id == 3)
    {
        Suite->Transform[IKE_TRANSFORM_ENCRYPTION] = ENCR_3DES;
    }
    switch (Transform->Value[ESP1_INTEGRITY])
    {
        case 2: Suite->Transform[IKE_TRANSFORM_INTEGRITY] = AUTH_HMAC_SHA1_96; break;
        case 5: Suite->Transform[IKE_TRANSFORM_INTEGRITY] = AUTH_HMAC_SHA2_256_128; break;
        case 6: Suite->Transform[IKE_TRANSFORM_INTEGRITY] = AUTH_HMAC_SHA2_384_192; break;
        case 7: Suite->Transform[IKE_TRANSFORM_INTEGRITY] = AUTH_HMAC_SHA2_512_256; break;
    }
    return IkeSuiteSupported(Suite);
}

static
VOID
PutVendors(
    _Inout_ PIKE_WRITER Writer)
{
    PutPayload(Writer, IKE1_VENDOR, NatVendor, sizeof(NatVendor));
    PutPayload(Writer, IKE1_VENDOR, AliveVendor, sizeof(AliveVendor));
}

static
VOID
StartPhase1(
    _Inout_ PIKEV1 Ike)
{
    /* What Windows 11 offers, and before it the same with SHA-2 */
    static const struct { UCHAR Encryption, Hash, Group; USHORT Bits; } Offers[] =
    {
        {7, 5, 20, 256}, {7, 4, 19, 128}, {7, 4, 14, 256}, {7, 2, 20, 256}, {7, 2, 19, 128}, {7, 2, 14, 256}, {5, 2, 14, 0}, {5, 2, 2, 0}
    };
    IKE1_ATTRIBUTE Attributes[7];
    PIKE_WRITER Writer = Compose(Ike);
    PPHASE1 Sa = calloc(1, sizeof(*Sa));
    ULONG Start, Count, i;

    ASSERT(!Ike->New);
    if (!Sa)
    {
        Finish(Ike, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    Ike->New = Sa;
    Sa->Initiator = TRUE;
    do
        CryptoRandom(Sa->Cookies, 8);
    while (!Read32(Sa->Cookies));

    IkeBegin(Writer, IKE1_SA);
    Ike1PutSituation(Writer);
    Start = Ike1BeginProposal(Writer, 1, PROTOCOL_IKE, NULL, 0, ARRAYSIZE(Offers));
    for (i = 0; i < ARRAYSIZE(Offers); i++)
    {
        Count = 0;
#define ADD(t, v) (Attributes[Count].Type = (t), Attributes[Count++].Value = (v))
        ADD(IKE1_ENCRYPTION, Offers[i].Encryption);
        if (Offers[i].Bits)
            ADD(IKE1_KEY_BITS, Offers[i].Bits);
        ADD(IKE1_HASH_KIND, Offers[i].Hash);
        ADD(IKE1_GROUP, Offers[i].Group);
        ADD(IKE1_METHOD, Ike->Method);
        ADD(IKE1_LIFE_TYPE, 1);
        ADD(IKE1_LIFE_TYPE + 1, SA_SECONDS);
        ASSERT(Count <= ARRAYSIZE(Attributes));
        Ike1PutTransform(Writer, (UCHAR)(i + 1), 1, Attributes, Count, i == ARRAYSIZE(Offers) - 1);
    }
    Ike1EndProposal(Writer, Start, TRUE);
    IkeEnd(Writer);
    ASSERT(!Writer->Overflow);
    Sa->OfferLength = Writer->Used - 4;
    Sa->Offer = malloc(Sa->OfferLength);
    if (!Sa->Offer)
    {
        Finish(Ike, ERROR_NOT_ENOUGH_MEMORY);
        return;
    }
    RtlCopyMemory(Sa->Offer, Writer->Buffer + 4, Sa->OfferLength);
    PutVendors(Writer);
    Post(Ike, Sa, MODE_MAIN, 0, NULL, &Sa->Last, TRUE);
}

static
VOID
PutNatHash(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_opt_ const SOCKADDR_INET *Address)
{
    const CRYPTO_PART Parts[] =
    {
        {Sa->Cookies, 16},
        {Address && Address->si_family == AF_INET6 ? (const VOID *)&Address->Ipv6.sin6_addr : &Ike->Server[0].Ipv4.sin_addr, Ike->AddressLength},
        {&Ike->Server[0].Ipv4.sin_port, 2}
    };
    UCHAR Hash[IKE_MAX_HASH];

    /* A hash that fits no address makes the server see a translator on the way, and then ESP travels in UDP.
       TODO: ESP of its own, for servers that know no translators */
    if (!Address)
        CryptoRandom(Hash, sizeof(Hash));
    else if (CryptoHash(Sa->Hash, Parts, 3, Hash, Sa->HashLength) != NO_ERROR)
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
    PutPayload(&Ike->Writer, IKE1_NAT_D, Hash, Sa->HashLength);
}

/* The second message of either side: the public value, the random number and what is known of the addresses */
static
VOID
PostKey(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa)
{
    PIKE_WRITER Writer = Compose(Ike);

    CryptoRandom(Sa->Nonce, sizeof(Sa->Nonce));
    if (DhCreate(&Sa->Dh, Sa->Group) != NO_ERROR)
    {
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        return;
    }
    PutPayload(Writer, IKE1_KE, Sa->Dh.Public, Sa->Dh.Length);
    PutPayload(Writer, IKE1_NONCE, Sa->Nonce, sizeof(Sa->Nonce));
    if (!Sa->Initiator && Sa->Method == METHOD_SIGNATURE)
        PutPayload(Writer, IKE1_CERTREQ, "\4", 1);
    PutNatHash(Ike, Sa, &Ike->Server[0]);
    PutNatHash(Ike, Sa, NULL);
    Post(Ike, Sa, MODE_MAIN, 0, NULL, &Sa->Last, TRUE);
}

/* The keys of phase 1 (RFC 2409, 5 and appendix B) */
static
DWORD
DeriveKeys(
    _In_ PIKEV1 Ike,
    _Inout_ PPHASE1 Sa,
    _In_ const IKE_PAYLOAD *PeerNonce)
{
    UCHAR Secret[IKE_MAX_DH], Key[2 * IKE_MAX_HASH], E[IKE_MAX_HASH], Digest[IKE_MAX_HASH], Zero = 0, One = 1, Two = 2;
    CHAR Shared[3 * 257];
    CRYPTO_PART Mine = {Sa->Nonce, sizeof(Sa->Nonce)}, Theirs = {PeerNonce->Data, PeerNonce->Length};
    CRYPTO_PART Nonces[2], Parts[4], Publics[2], Agreed;
    CRYPTO_PART Own = {Sa->Dh.Public, Sa->Dh.Length}, Peer = {Sa->PeerPublic, Sa->Dh.Length};
    UCHAR Joined[2 * IKE_MAX_NONCE];
    BCRYPT_ALG_HANDLE Algorithm;
    ULONG SecretLength, KeyLength = Sa->KeyBits / 8, Have, Length;
    DWORD Error;

    Nonces[0] = Sa->Initiator ? Mine : Theirs;
    Nonces[1] = Sa->Initiator ? Theirs : Mine;
    Publics[0] = Sa->Initiator ? Own : Peer;
    Publics[1] = Sa->Initiator ? Peer : Own;
    Error = DhAgree(&Sa->Dh, Sa->PeerPublic, Sa->Dh.Length, Secret, &SecretLength);
    if (Error != NO_ERROR)
        return Error;
    /* The secret of an elliptic curve is only the first coordinate */
    Agreed.Data = Secret;
    Agreed.Length = SecretLength;

    if (Sa->Method == METHOD_SHARED_KEY)
    {
        Length = WideCharToMultiByte(CP_UTF8, 0, Ike->Connection->Dial.PreSharedKey, -1, Shared, sizeof(Shared), NULL, NULL);
        ASSERT(Length != 0);
        Error = CryptoHmac(Sa->Hash, Shared, Length - 1, Nonces, 2, Sa->SkeyId, Sa->HashLength);
        SecureZeroMemory(Shared, sizeof(Shared));
    }
    else
    {
        ASSERT(Nonces[0].Length + Nonces[1].Length <= sizeof(Joined));
        RtlCopyMemory(Joined, Nonces[0].Data, Nonces[0].Length);
        RtlCopyMemory(Joined + Nonces[0].Length, Nonces[1].Data, Nonces[1].Length);
        Error = CryptoHmac(Sa->Hash, Joined, Nonces[0].Length + Nonces[1].Length, &Agreed, 1, Sa->SkeyId, Sa->HashLength);
    }

    Parts[0] = Agreed;
    Parts[1].Data = Sa->Cookies;
    Parts[1].Length = 16;
    Parts[2].Data = &Zero;
    Parts[2].Length = 1;
    if (Error == NO_ERROR)
        Error = Prf(Sa, Sa->SkeyId, Parts, 3, Sa->SkeyD);
    Parts[0].Data = Sa->SkeyD;
    Parts[0].Length = Sa->HashLength;
    Parts[1] = Agreed;
    Parts[2].Data = Sa->Cookies;
    Parts[2].Length = 16;
    Parts[3].Data = &One;
    Parts[3].Length = 1;
    if (Error == NO_ERROR)
        Error = Prf(Sa, Sa->SkeyId, Parts, 4, Sa->SkeyA);
    Parts[0].Data = Sa->SkeyA;
    Parts[3].Data = &Two;
    if (Error == NO_ERROR)
        Error = Prf(Sa, Sa->SkeyId, Parts, 4, E);

    RtlCopyMemory(Key, E, sizeof(E));
    if (KeyLength > Sa->HashLength)
    {
        Parts[0].Data = &Zero;
        Parts[0].Length = 1;
        for (Have = 0; Have < KeyLength && Error == NO_ERROR; Have += Sa->HashLength)
        {
            Error = Prf(Sa, E, Parts, 1, Key + Have);
            Parts[0].Data = Key + Have;
            Parts[0].Length = Sa->HashLength;
        }
    }
    if (Error == NO_ERROR)
        Error = CryptoHash(Sa->Hash, Publics, 2, Digest, Sa->HashLength);
    RtlCopyMemory(Sa->Iv, Digest, 16);
    if (Error == NO_ERROR)
    {
        Error = ERROR_AUTH_INTERNAL;
        if (BCRYPT_SUCCESS(BCryptOpenAlgorithmProvider(&Algorithm, Sa->Encryption == 5 ? BCRYPT_3DES_ALGORITHM : BCRYPT_AES_ALGORITHM, NULL, 0)))
        {
            /* Chained blocks are what the provider does by itself */
            if (BCRYPT_SUCCESS(BCryptGenerateSymmetricKey(Algorithm, &Sa->Key, NULL, 0, Key, KeyLength, 0)))
                Error = NO_ERROR;
            BCryptCloseAlgorithmProvider(Algorithm, 0);
        }
    }
    SecureZeroMemory(Secret, sizeof(Secret));
    SecureZeroMemory(Key, sizeof(Key));
    SecureZeroMemory(E, sizeof(E));
    return Error;
}

/* What a side proves that it knows: its own values come first */
static
DWORD
IdentityHash(
    _In_ PPHASE1 Sa,
    _In_ BOOL Mine,
    _In_reads_(IdLength) const UCHAR *Id,
    _In_ ULONG IdLength,
    _Out_writes_(IKE_MAX_HASH) PUCHAR Hash)
{
    const UCHAR *Own = Mine ? Sa->Dh.Public : Sa->PeerPublic, *Peer = Mine ? Sa->PeerPublic : Sa->Dh.Public;
    BOOL First = Mine == Sa->Initiator;
    const CRYPTO_PART Parts[] =
    {
        {Own, Sa->Dh.Length},
        {Peer, Sa->Dh.Length},
        {Sa->Cookies + (First ? 0 : 8), 8},
        {Sa->Cookies + (First ? 8 : 0), 8},
        {Sa->Offer, Sa->OfferLength},
        {Id, IdLength}
    };

    return Prf(Sa, Sa->SkeyId, Parts, ARRAYSIZE(Parts), Hash);
}

static
BOOL
KnownIssuer(
    PVOID Context,
    PCCERT_CONTEXT Issuer)
{
    const MESSAGE *Message = Context;
    CERT_NAME_BLOB Name;
    IKE_PAYLOAD Payload;
    ULONG i;

    for (i = 0; Find(Message, IKE1_CERTREQ, i, &Payload); i++)
    {
        if (!Payload.Length || Payload.Data[0] != 4)
            continue;
        Name.cbData = Payload.Length - 1;
        Name.pbData = (PUCHAR)Payload.Data + 1;
        if (!Name.cbData || CertCompareCertificateName(X509_ASN_ENCODING, &Name, &Issuer->pCertInfo->Subject))
            return TRUE;
    }
    return !i;
}

/* The third message of either side: who it is, and the proof */
static
VOID
PostIdentity(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa)
{
    PIKE_WRITER Writer = Compose(Ike);
    UCHAR Address[4 + 16] = {Ike->AddressLength == 4 ? ID_IPV4 : ID_IPV6}, Hash[IKE_MAX_HASH], Signature[MACHINE_MAX_SIGNATURE];
    PCCERT_CONTEXT Certificate = Sa->Certificate;
    ULONG Length;
    DWORD Error;

    IkeBegin(Writer, IKE1_ID);
    if (Certificate)
    {
        IkePutNumber(Writer, (ULONG)ID_SUBJECT << 24, 4);
        IkePut(Writer, Certificate->pCertInfo->Subject.pbData, Certificate->pCertInfo->Subject.cbData);
    }
    else
    {
        RtlCopyMemory(Address + 4, Ike->AddressLength == 4 ? (const VOID *)&Ike->Local.Ipv4.sin_addr : &Ike->Local.Ipv6.sin6_addr, Ike->AddressLength);
        IkePut(Writer, Address, 4 + Ike->AddressLength);
    }
    IkeEnd(Writer);
    Error = Writer->Overflow ? ERROR_AUTH_INTERNAL : IdentityHash(Sa, TRUE, Writer->Buffer + 4, Writer->Used - 4, Hash);
    if (Error == NO_ERROR && Certificate)
    {
        IkeBegin(Writer, IKE1_CERT);
        IkePutNumber(Writer, 4, 1);
        IkePut(Writer, Certificate->pbCertEncoded, Certificate->cbCertEncoded);
        IkeEnd(Writer);
        Error = MachineSign(Certificate, NULL, Hash, Sa->HashLength, Signature, &Length);
        if (Error == NO_ERROR)
            PutPayload(Writer, IKE1_SIGNATURE, Signature, Length);
        /* Any root will do here: the certificate that comes is checked */
        PutPayload(Writer, IKE1_CERTREQ, "\4", 1);
    }
    else if (Error == NO_ERROR)
    {
        PutPayload(Writer, IKE1_HASH, Hash, Sa->HashLength);
    }
    if (Error != NO_ERROR)
    {
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        return;
    }
    Post(Ike, Sa, MODE_MAIN, 0, Sa->Iv, &Sa->Last, Sa->Initiator);
}

static
DWORD
CheckCertificate(
    _In_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ const MESSAGE *Message,
    _In_ PUCHAR Hash)
{
    BCRYPT_PKCS1_PADDING_INFO Padding = {NULL};
    PCCERT_CONTEXT Leaf = NULL;
    IKE_PAYLOAD Payload, Signature;
    BCRYPT_KEY_HANDLE Key;
    HCERTSTORE Store;
    BOOL Good = FALSE;
    ULONG i;
    DWORD Error;

    if (!Find(Message, IKE1_SIGNATURE, 0, &Signature))
        return ERROR_OAKLEY_AUTH_FAIL;
    Store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!Store)
        return ERROR_NOT_ENOUGH_MEMORY;
    for (i = 0; Find(Message, IKE1_CERT, i, &Payload); i++)
    {
        if (Payload.Length > 1 && Payload.Data[0] == 4)
            CertAddEncodedCertificateToStore(Store, X509_ASN_ENCODING, Payload.Data + 1, Payload.Length - 1, CERT_STORE_ADD_ALWAYS, Leaf ? NULL : &Leaf);
    }
    if (Leaf && CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &Leaf->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &Key))
    {
        Good = BCRYPT_SUCCESS(BCryptVerifySignature(Key, &Padding, Hash, Sa->HashLength, (PUCHAR)Signature.Data, Signature.Length, BCRYPT_PAD_PKCS1));
        BCryptDestroyKey(Key);
    }
    if (!Leaf)
        Error = ERROR_OAKLEY_NO_PEER_CERT;
    else if (!Good)
        Error = ERROR_OAKLEY_AUTH_FAIL;
    else
        Error = CertificateCheck(Leaf, Ike->Connection->Dial.Options2 & RASEO2_DisableIKENameEkuCheck ? NULL : Ike->Host, FALSE);
    if (Error != NO_ERROR)
        DPRINT1("The certificate of the server does not do: 0x%lx\n", Error);
    if (Leaf)
        CertFreeCertificateContext(Leaf);
    CertCloseStore(Store, 0);
    return Error == NO_ERROR ? NO_ERROR : ERROR_OAKLEY_AUTH_FAIL;
}

static
DWORD
CheckIdentity(
    _In_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ const MESSAGE *Message)
{
    IKE_PAYLOAD Id, Payload;
    UCHAR Hash[IKE_MAX_HASH];

    if (!Find(Message, IKE1_ID, 0, &Id) || Id.Length < 4 || IdentityHash(Sa, FALSE, Id.Data, Id.Length, Hash) != NO_ERROR)
        return ERROR_OAKLEY_GENERAL_PROCESSING;
    if (Sa->Method == METHOD_SIGNATURE)
        return CheckCertificate(Ike, Sa, Message, Hash);
    if (!Find(Message, IKE1_HASH, 0, &Payload) || Payload.Length != Sa->HashLength || !Same(Payload.Data, Hash, Sa->HashLength))
        return ERROR_OAKLEY_AUTH_FAIL;
    return NO_ERROR;
}

static
VOID
PutAddress(
    _Inout_ PIKEV1 Ike,
    _In_ UCHAR Type,
    _In_ BOOL Port,
    _In_ const SOCKADDR_INET *Address)
{
    UCHAR Data[4 + 16] = {Ike->AddressLength == 4 ? ID_IPV4 : ID_IPV6};

    if (Port)
    {
        Data[1] = IPPROTO_UDP;
        Data[2] = PORT_L2TP >> 8;
        Data[3] = PORT_L2TP & 0xFF;
    }
    RtlCopyMemory(Data + 4, Ike->AddressLength == 4 ? (const VOID *)&Address->Ipv4.sin_addr : &Address->Ipv6.sin6_addr, Ike->AddressLength);
    PutPayload(&Ike->Writer, Type, Data, 4 + Ike->AddressLength);
}

static
VOID
StartQuick(
    _Inout_ PIKEV1 Ike)
{
    static const struct { UCHAR Id; USHORT Bits; UCHAR Integrity; } Offers[] =
    {
        {12, 256, 2}, {12, 128, 2}, {3, 0, 2}, {12, 256, 5}, {12, 128, 5}
    };
    PQUICK Quick = &Ike->Mine;
    PPHASE1 Sa = Ike->Sa;
    IKE1_ATTRIBUTE Attributes[7];
    UCHAR Zero[IKE_MAX_HASH] = {0};
    CRYPTO_PART Parts[2];
    PIKE_WRITER Writer;
    ULONG Start, Count, Left, i;
    UCHAR Number = 0;

    ASSERT(Sa && Sa->Up);
    QuickEnd(Quick);
    Quick->Active = TRUE;
    Quick->Sa = Sa;
    do
        CryptoRandom(&Quick->Id, sizeof(Quick->Id));
    while (!Quick->Id);
    do
        CryptoRandom(&Quick->Spi, sizeof(Quick->Spi));
    while (ntohl(Quick->Spi) < 256);
    CryptoRandom(Quick->Nonce, sizeof(Quick->Nonce));

    Writer = Compose(Ike);
    PutPayload(Writer, IKE1_HASH, Zero, Sa->HashLength);
    IkeBegin(Writer, IKE1_SA);
    Ike1PutSituation(Writer);
    for (i = 0, Left = 0; i < ARRAYSIZE(Offers); i++)
        Left += !Ike->Strong || Offers[i].Bits != 128;
    for (i = 0; i < ARRAYSIZE(Offers); i++)
    {
        if (Ike->Strong && Offers[i].Bits == 128)
            continue;
        Count = 0;
        ADD(ESP1_MODE, UDP_TRANSPORT);
        if (Offers[i].Bits)
            ADD(ESP1_KEY_BITS, Offers[i].Bits);
        ADD(ESP1_INTEGRITY, Offers[i].Integrity);
        ADD(ESP1_LIFE_TYPE, 1);
        ADD(ESP1_LIFE_TYPE + 1, ESP_SECONDS);
        ADD(ESP1_LIFE_TYPE, 2);
        ADD(ESP1_LIFE_TYPE + 1, ESP_KILOBYTES);
        ASSERT(Count <= ARRAYSIZE(Attributes));
        Start = Ike1BeginProposal(Writer, ++Number, PROTOCOL_ESP, (const UCHAR *)&Quick->Spi, 4, 1);
        Ike1PutTransform(Writer, 1, Offers[i].Id, Attributes, Count, TRUE);
        Ike1EndProposal(Writer, Start, Number == Left);
    }
    IkeEnd(Writer);
    PutPayload(Writer, IKE1_NONCE, Quick->Nonce, sizeof(Quick->Nonce));
    PutAddress(Ike, IKE1_ID, TRUE, &Ike->Local);
    PutAddress(Ike, IKE1_ID, TRUE, &Ike->Server[0]);
    PutAddress(Ike, IKE1_NAT_OA, FALSE, &Ike->Local);
    PutAddress(Ike, IKE1_NAT_OA, FALSE, &Ike->Server[0]);
    ASSERT(!Writer->Overflow);

    Parts[0].Data = &Quick->Id;
    Parts[0].Length = 4;
    Parts[1].Data = Writer->Buffer + 4 + Sa->HashLength;
    Parts[1].Length = Writer->Used - 4 - Sa->HashLength;
    if (Prf(Sa, Sa->SkeyA, Parts, 2, Writer->Buffer + 4) != NO_ERROR || ExchangeIv(Sa, Quick->Id, Quick->Iv) != NO_ERROR)
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
    else
        Post(Ike, Sa, MODE_QUICK, Quick->Id, Quick->Iv, &Quick->Last, TRUE);
}

/* The keys of both directions; each comes with the number of the side that receives (RFC 2409, 5.5) */
static
PESP_PAIR
CreatePair(
    _In_ PIKEV1 Ike,
    _In_ const QUICK *Quick,
    _In_ BOOL Initiator,
    _In_ const IKE1_TRANSFORM *Transform,
    _In_ const IKE_SUITE *Suite,
    _In_opt_ const CRYPTO_PART *Shared)
{
    static const UCHAR Protocol = PROTOCOL_ESP;
    const CRYPTO_PART Mine = {Quick->Nonce, sizeof(Quick->Nonce)}, Theirs = {Quick->PeerNonce, Quick->PeerNonceLength};
    ULONG KeyLength = CipherKeyLength(Suite), Need = KeyLength + IntegrityKeyLength(Suite), Have, Way;
    UCHAR Material[4 * IKE_MAX_HASH];
    CRYPTO_PART Parts[6] = {{NULL, 0}};
    PESP_PAIR Pair = calloc(1, sizeof(*Pair));
    DWORD Error = NO_ERROR;

    if (!Pair)
        return NULL;
    ASSERT(Need + Quick->Sa->HashLength <= sizeof(Material));
    Pair->InSpi = Quick->Spi;
    RtlCopyMemory(&Pair->OutSpi, Transform->Spi, 4);
    Pair->Suite = *Suite;
    Pair->CreatedAt = GetTickCount64();
    Pair->Seconds = min(Transform->Seconds ? Transform->Seconds : ESP_SECONDS, ESP_SECONDS);
    if (Shared)
        Parts[1] = *Shared;
    Parts[2].Data = &Protocol;
    Parts[2].Length = 1;
    Parts[4] = Initiator ? Mine : Theirs;
    Parts[5] = Initiator ? Theirs : Mine;
    for (Way = 0; Way < 2 && Error == NO_ERROR; Way++)
    {
        Parts[0].Length = 0;
        Parts[3].Data = Way ? &Pair->OutSpi : &Pair->InSpi;
        Parts[3].Length = 4;
        for (Have = 0; Have < Need && Error == NO_ERROR; Have += Quick->Sa->HashLength)
        {
            Error = Prf(Quick->Sa, Quick->Sa->SkeyD, Parts, ARRAYSIZE(Parts), Material + Have);
            Parts[0].Data = Material + Have;
            Parts[0].Length = Quick->Sa->HashLength;
        }
        if (Error == NO_ERROR)
            Error = CipherCreate(Way ? &Pair->Out : &Pair->In, Suite, Material, Material + KeyLength);
    }
    SecureZeroMemory(Material, sizeof(Material));
    if (Error != NO_ERROR)
    {
        EspDelete(Pair);
        return NULL;
    }
    return Pair;
}

/* The new pair is the one to send with. What is still on its way in the old one arrives before that goes */
static
VOID
UsePair(
    _Inout_ PIKEV1 Ike,
    _In_ PESP_PAIR New)
{
    PLIST_ENTRY Entry;
    PESP_PAIR Pair;

    for (Entry = Ike->Pairs.Flink; Entry != &Ike->Pairs; Entry = Entry->Flink)
    {
        Pair = CONTAINING_RECORD(Entry, ESP_PAIR, ListEntry);
        if (!Pair->RetireAt)
            Pair->RetireAt = GetTickCount64() + RETIRE_TIME;
    }
    ASSERT(!New->RetireAt);
    InsertHeadList(&Ike->Pairs, &New->ListEntry);
}

/* Whether the hash at the front of a message fits the rest of it */
static
BOOL
CheckHash(
    _In_ PPHASE1 Sa,
    _In_ ULONG Id,
    _In_opt_ const CRYPTO_PART *Nonce,
    _In_ const MESSAGE *Message)
{
    UCHAR Hash[IKE_MAX_HASH];
    CRYPTO_PART Parts[3] = {{&Id, 4}};
    IKE_PAYLOAD Payload;
    ULONG Offset = 4 + Sa->HashLength;

    if (Message->First != IKE1_HASH || !Find(Message, IKE1_HASH, 0, &Payload) || Payload.Length != Sa->HashLength)
        return FALSE;
    if (Nonce)
        Parts[1] = *Nonce;
    Parts[2].Data = Message->Data + Offset;
    Parts[2].Length = Message->Length - Offset;
    return Prf(Sa, Sa->SkeyA, Parts, 3, Hash) == NO_ERROR && Same(Payload.Data, Hash, Sa->HashLength);
}

/* The last message says that this side has the keys too (RFC 2409, 5.5) */
static
DWORD
LastHash(
    _In_ const QUICK *Quick,
    _In_ BOOL Initiator,
    _Out_writes_(IKE_MAX_HASH) PUCHAR Hash)
{
    static const UCHAR Zero = 0;
    const CRYPTO_PART Mine = {Quick->Nonce, sizeof(Quick->Nonce)}, Theirs = {Quick->PeerNonce, Quick->PeerNonceLength};
    const CRYPTO_PART Parts[] = {{&Zero, 1}, {&Quick->Id, 4}, Initiator ? Mine : Theirs, Initiator ? Theirs : Mine};

    return Prf(Quick->Sa, Quick->Sa->SkeyA, Parts, ARRAYSIZE(Parts), Hash);
}

/* The answer to the exchange this side began */
static
VOID
FinishQuick(
    _Inout_ PIKEV1 Ike,
    _In_ const MESSAGE *Message)
{
    PQUICK Quick = &Ike->Mine;
    const CRYPTO_PART Nonce = {Quick->Nonce, sizeof(Quick->Nonce)};
    IKE1_TRANSFORM Transform;
    IKE_PAYLOAD Payload;
    UCHAR Hash[IKE_MAX_HASH];
    PESP_PAIR Pair;
    IKE_SUITE Suite;
    IKE1_LIST List;

    if (Quick->Done || !CheckHash(Quick->Sa, Quick->Id, &Nonce, Message))
        return;
    if (!Find(Message, IKE1_SA, 0, &Payload))
        return;
    Ike1ListInitialize(&List, Payload.Data, Payload.Length);
    if (!Ike1Next(&List, &Transform) || !TakePhase2(Ike, &Transform, &Suite) || Transform.Value[ESP1_GROUP] ||
        !Find(Message, IKE1_NONCE, 0, &Payload) || !Payload.Length || Payload.Length > IKE_MAX_NONCE)
    {
        DPRINT1("The server chose something that was not offered\n");
        Finish(Ike, ERROR_OAKLEY_ATTRIB_FAIL);
        return;
    }
    RtlCopyMemory(Quick->PeerNonce, Payload.Data, Payload.Length);
    Quick->PeerNonceLength = Payload.Length;
    Pair = CreatePair(Ike, Quick, TRUE, &Transform, &Suite, NULL);
    if (!Pair || LastHash(Quick, TRUE, Hash) != NO_ERROR)
    {
        if (Pair)
            EspDelete(Pair);
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        return;
    }
    UsePair(Ike, Pair);
    PutPayload(Compose(Ike), IKE1_HASH, Hash, Quick->Sa->HashLength);
    Post(Ike, Quick->Sa, MODE_QUICK, Quick->Id, Quick->Iv, &Quick->Last, FALSE);
    RtlCopyMemory(Quick->Last.Answered, Message->Digest, sizeof(Message->Digest));
    Quick->Done = TRUE;
}

/* The server wants new keys. Only the port of this connection is of interest, whatever the addresses it names look like from there */
static
VOID
AnswerQuick(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ ULONG Id,
    _In_reads_(16) const UCHAR *Iv,
    _In_ const MESSAGE *Message)
{
    PQUICK Quick = &Ike->Theirs;
    UCHAR Secret[IKE_MAX_DH], Zero[IKE_MAX_HASH] = {0};
    CRYPTO_PART Shared = {Secret, 0}, Parts[3];
    IKE1_TRANSFORM Transform;
    IKE_PAYLOAD Payload, First, Second, Public;
    PIKE_WRITER Writer;
    DH_KEY Dh = {0};
    IKE_SUITE Suite;
    IKE1_LIST List;
    ULONG Start;
    BOOL Found = FALSE;

    if (!CheckHash(Sa, Id, NULL, Message) || !Find(Message, IKE1_SA, 0, &Payload))
        return;
    if (!Find(Message, IKE1_ID, 0, &First) || !Find(Message, IKE1_ID, 1, &Second) || First.Length < 8 || Second.Length < 8 ||
        (First.Data[1] && First.Data[1] != IPPROTO_UDP) || (Second.Data[1] && Second.Data[1] != IPPROTO_UDP))
        return;
    Ike1ListInitialize(&List, Payload.Data, Payload.Length);
    while (!Found && Ike1Next(&List, &Transform))
    {
        ULONG Group = Transform.Value[ESP1_GROUP];

        Found = TakePhase2(Ike, &Transform, &Suite) && (!Group || Group == 2 || Group == 14 || Group == 19 || Group == 20);
    }
    if (!Found || !Find(Message, IKE1_NONCE, 0, &Payload) || !Payload.Length || Payload.Length > IKE_MAX_NONCE)
    {
        DPRINT1("Nothing the server offers can be used\n");
        return;
    }

    /* A pair whose third message never came is not wanted anymore */
    if (Quick->Pair)
        PairRemove(Quick->Pair);
    QuickEnd(Quick);
    Quick->Active = TRUE;
    Quick->Sa = Sa;
    Quick->Id = Id;
    RtlCopyMemory(Quick->Iv, Iv, 16);
    RtlCopyMemory(Quick->PeerNonce, Payload.Data, Payload.Length);
    Quick->PeerNonceLength = Payload.Length;
    CryptoRandom(Quick->Nonce, sizeof(Quick->Nonce));
    do
        CryptoRandom(&Quick->Spi, sizeof(Quick->Spi));
    while (ntohl(Quick->Spi) < 256);
    if (Transform.Value[ESP1_GROUP] &&
        (!Find(Message, IKE1_KE, 0, &Public) || DhCreate(&Dh, Transform.Value[ESP1_GROUP]) != NO_ERROR ||
         DhAgree(&Dh, Public.Data, Public.Length, Secret, &Shared.Length) != NO_ERROR))
    {
        DhDelete(&Dh);
        QuickEnd(Quick);
        return;
    }
    Quick->Pair = CreatePair(Ike, Quick, FALSE, &Transform, &Suite, Shared.Length ? &Shared : NULL);
    SecureZeroMemory(Secret, sizeof(Secret));
    if (!Quick->Pair)
    {
        DhDelete(&Dh);
        QuickEnd(Quick);
        return;
    }
    /* The server may use it as soon as it has this answer */
    InsertTailList(&Ike->Pairs, &Quick->Pair->ListEntry);

    Writer = Compose(Ike);
    PutPayload(Writer, IKE1_HASH, Zero, Sa->HashLength);
    IkeBegin(Writer, IKE1_SA);
    Ike1PutSituation(Writer);
    Start = Ike1BeginProposal(Writer, Transform.Proposal, PROTOCOL_ESP, (const UCHAR *)&Quick->Spi, 4, 1);
    Ike1PutRawTransform(Writer, Transform.Raw, Transform.RawLength);
    Ike1EndProposal(Writer, Start, TRUE);
    IkeEnd(Writer);
    PutPayload(Writer, IKE1_NONCE, Quick->Nonce, sizeof(Quick->Nonce));
    if (Shared.Length)
        PutPayload(Writer, IKE1_KE, Dh.Public, Dh.Length);
    PutPayload(Writer, IKE1_ID, First.Data, First.Length);
    PutPayload(Writer, IKE1_ID, Second.Data, Second.Length);
    PutAddress(Ike, IKE1_NAT_OA, FALSE, &Ike->Server[0]);
    PutAddress(Ike, IKE1_NAT_OA, FALSE, &Ike->Local);
    DhDelete(&Dh);
    Parts[0].Data = &Quick->Id;
    Parts[0].Length = 4;
    Parts[1].Data = Quick->PeerNonce;
    Parts[1].Length = Quick->PeerNonceLength;
    Parts[2].Data = Writer->Buffer + 4 + Sa->HashLength;
    Parts[2].Length = Writer->Overflow ? 0 : Writer->Used - 4 - Sa->HashLength;
    if (Writer->Overflow || Prf(Sa, Sa->SkeyA, Parts, 3, Writer->Buffer + 4) != NO_ERROR)
    {
        PairRemove(Quick->Pair);
        QuickEnd(Quick);
        return;
    }
    Post(Ike, Sa, MODE_QUICK, Id, Quick->Iv, &Quick->Last, FALSE);
    RtlCopyMemory(Quick->Last.Answered, Message->Digest, sizeof(Message->Digest));
}

static
VOID
ConfirmQuick(
    _Inout_ PIKEV1 Ike,
    _In_ const MESSAGE *Message)
{
    PQUICK Quick = &Ike->Theirs;
    UCHAR Hash[IKE_MAX_HASH];
    IKE_PAYLOAD Payload;

    if (Quick->Done || !Quick->Pair || !Find(Message, IKE1_HASH, 0, &Payload) || Payload.Length != Quick->Sa->HashLength ||
        LastHash(Quick, FALSE, Hash) != NO_ERROR || !Same(Payload.Data, Hash, Payload.Length))
        return;
    RemoveEntryList(&Quick->Pair->ListEntry);
    UsePair(Ike, Quick->Pair);
    Quick->Pair = NULL;
    Quick->Done = TRUE;
}

static
VOID
DropPhase1(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa)
{
    ASSERT(Sa && Sa != Ike->New);
    if (Ike->Mine.Sa == Sa)
    {
        /* An exchange that is not over begins again with the next association */
        QuickEnd(&Ike->Mine);
    }
    if (Ike->Theirs.Sa == Sa)
    {
        if (Ike->Theirs.Pair)
            PairRemove(Ike->Theirs.Pair);
        QuickEnd(&Ike->Theirs);
    }
    if (Ike->Sa == Sa)
        Ike->Sa = NULL;
    Phase1Delete(Sa);
}

/* Main mode, either side of it. FALSE when the message is of no use, so that it changes nothing */
static
BOOL
HandleMain(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ const MESSAGE *Message)
{
    IKE_PAYLOAD Payload, Nonce;
    IKE1_TRANSFORM Transform;
    IKE1_LIST List;
    PIKE_WRITER Writer;
    PPHASE1 Old;
    BOOL Found = FALSE;
    ULONG Start, i;
    DWORD Error;

    switch (Sa->Step)
    {
        case 0:
            if (!Find(Message, IKE1_SA, 0, &Payload))
                return FALSE;
            for (i = 0; !Found && Find(Message, IKE1_VENDOR, i, &Nonce); i++)
                Found = Nonce.Length == sizeof(NatVendor) && !memcmp(Nonce.Data, NatVendor, sizeof(NatVendor));
            if (!Found)
            {
                DPRINT1("The server does not take ESP in UDP\n");
                if (Sa->Initiator)
                    Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
                return FALSE;
            }
            Found = FALSE;
            Ike1ListInitialize(&List, Payload.Data, Payload.Length);
            while (!Found && Ike1Next(&List, &Transform))
                Found = TakePhase1(Ike, &Transform, Sa);
            if (!Found)
            {
                DPRINT1("No proposal of phase 1 that can be used\n");
                if (Sa->Initiator)
                    Finish(Ike, ERROR_OAKLEY_ATTRIB_FAIL);
                return FALSE;
            }
            Sa->Step = 1;
            if (Sa->Initiator)
            {
                PostKey(Ike, Sa);
                return TRUE;
            }
            Sa->OfferLength = Payload.Length;
            Sa->Offer = malloc(Payload.Length);
            if (!Sa->Offer)
            {
                Finish(Ike, ERROR_NOT_ENOUGH_MEMORY);
                return FALSE;
            }
            RtlCopyMemory(Sa->Offer, Payload.Data, Payload.Length);
            Writer = Compose(Ike);
            IkeBegin(Writer, IKE1_SA);
            Ike1PutSituation(Writer);
            Start = Ike1BeginProposal(Writer, Transform.Proposal, PROTOCOL_IKE, NULL, 0, 1);
            Ike1PutRawTransform(Writer, Transform.Raw, Transform.RawLength);
            Ike1EndProposal(Writer, Start, TRUE);
            IkeEnd(Writer);
            PutVendors(Writer);
            Post(Ike, Sa, MODE_MAIN, 0, NULL, &Sa->Last, TRUE);
            return TRUE;

        case 1:
            if (!Find(Message, IKE1_KE, 0, &Payload) || !Find(Message, IKE1_NONCE, 0, &Nonce) || Payload.Length > IKE_MAX_DH ||
                !Nonce.Length || Nonce.Length > IKE_MAX_NONCE)
                return FALSE;
            RtlCopyMemory(Sa->PeerPublic, Payload.Data, Payload.Length);
            if (Sa->Method == METHOD_SIGNATURE)
            {
                Sa->Certificate = MachineCertificate(KnownIssuer, (PVOID)Message);
                if (!Sa->Certificate)
                {
                    Finish(Ike, ERROR_OAKLEY_NO_CERT);
                    return FALSE;
                }
            }
            if (!Sa->Initiator)
                PostKey(Ike, Sa);
            Error = Payload.Length == Sa->Dh.Length ? DeriveKeys(Ike, Sa, &Nonce) : ERROR_INVALID_DATA;
            if (Error != NO_ERROR)
            {
                Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
                return FALSE;
            }
            Sa->Step = 2;
            if (Sa->Initiator)
                PostIdentity(Ike, Sa);
            return TRUE;

        case 2:
            Error = CheckIdentity(Ike, Sa, Message);
            if (Error != NO_ERROR)
            {
                DPRINT1("The server could not prove who it is: %lu\n", Error);
                Finish(Ike, Error);
                return FALSE;
            }
            Sa->Step = 3;
            Sa->Last.Waiting = FALSE;
            if (!Sa->Initiator)
                PostIdentity(Ike, Sa);
            Sa->Up = TRUE;
            Ike->Float = TRUE;
            ASSERT(Ike->New == Sa);
            Old = Ike->Sa;
            Ike->Sa = Sa;
            Ike->New = NULL;
            if (Old)
            {
                PostDelete(Ike, Old, NULL);
                DropPhase1(Ike, Old);
            }
            return TRUE;
    }
    return FALSE;
}

static
VOID
HandleInformation(
    _Inout_ PIKEV1 Ike,
    _In_ PPHASE1 Sa,
    _In_ ULONG Id,
    _In_ const MESSAGE *Message)
{
    IKE_PAYLOAD Payload;
    PLIST_ENTRY Entry;
    PESP_PAIR Pair;
    UCHAR Answer[8 + 16 + 4];
    ULONG Count, Size, Kind, i;
    BOOL Gone = FALSE;

    if (!CheckHash(Sa, Id, NULL, Message))
        return;
    for (i = 0; Find(Message, IKE1_NOTIFY, i, &Payload); i++)
    {
        if (Payload.Length < 8)
            return;
        Kind = Payload.Data[6] << 8 | Payload.Data[7];
        if (Kind == N1_ALIVE && Payload.Length == 8 + 16 + 4)
        {
            RtlCopyMemory(Answer, Payload.Data, sizeof(Answer));
            Answer[7] = N1_ALIVE_ACK & 0xFF;
            C_ASSERT(N1_ALIVE >> 8 == N1_ALIVE_ACK >> 8);
            PostInformation(Ike, Sa, IKE1_NOTIFY, Answer, sizeof(Answer));
        }
        else if (Kind && Kind < 16384)
        {
            /* All that can still be refused here are the ESP associations */
            DPRINT1("The server reports the error %lu\n", Kind);
            if (Ike->Mine.Active && !Ike->Mine.Done)
                Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        }
    }
    for (i = 0; Find(Message, IKE1_DELETE, i, &Payload); i++)
    {
        if (Payload.Length < 8)
            return;
        Size = Payload.Data[5];
        Count = Payload.Data[6] << 8 | Payload.Data[7];
        if (Payload.Data[4] == PROTOCOL_IKE && Size == 16 && Count && Payload.Length >= 8 + 16)
            Gone |= !memcmp(Payload.Data + 8, Sa->Cookies, 16);
        if (Payload.Data[4] != PROTOCOL_ESP || Size != 4 || Count > (Payload.Length - 8) / 4)
            continue;
        while (Count--)
        {
            for (Entry = Ike->Pairs.Flink; Entry != &Ike->Pairs; Entry = Entry->Flink)
            {
                Pair = CONTAINING_RECORD(Entry, ESP_PAIR, ListEntry);
                if (memcmp(&Pair->OutSpi, Payload.Data + 8 + 4 * Count, 4))
                    continue;
                if (Ike->Theirs.Pair == Pair)
                    Ike->Theirs.Pair = NULL;
                PairRemove(Pair);
                break;
            }
        }
    }
    if (Gone)
        DropPhase1(Ike, Sa);
}

/* Checks the payloads and leaves the padding out */
static
BOOL
Measure(
    _Inout_ PMESSAGE Message,
    _In_ BOOL Padded)
{
    IKE_PAYLOAD Payload;
    IKE_READER Reader;

    if (!Message->First)
        return FALSE;
    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, &Payload));
    if (Reader.Bad || (!Padded && Reader.Length))
        return FALSE;
    Message->Length -= Reader.Length;
    return TRUE;
}

static
VOID
HandleMessage(
    _Inout_ PIKEV1 Ike,
    _Inout_updates_(Length) PUCHAR Data,
    _In_ ULONG Length)
{
    PIKE_HEADER Header = (PIKE_HEADER)Data;
    const CRYPTO_PART All = {Data, Length};
    BOOL Encrypted = Header->Flags & 1;
    MESSAGE Message;
    PPHASE1 Sa = NULL;
    PQUICK Quick;
    UCHAR Iv[16];
    ULONG Id = Header->Id;

    if (CryptoHash(BCRYPT_SHA1_ALGORITHM, &All, 1, Message.Digest, sizeof(Message.Digest)) != NO_ERROR)
        return;
    Message.First = Header->Next;
    Message.Data = Data + IKE_HEADER_SIZE;
    Message.Length = Length - IKE_HEADER_SIZE;

    if (Header->Exchange == MODE_MAIN)
    {
        if (Ike->New && !memcmp(Ike->New->Cookies, Header->Cookies, 8))
            Sa = Ike->New;
        else if (Ike->Sa && !memcmp(Ike->Sa->Cookies, Header->Cookies, 16))
            Sa = Ike->Sa;
        else if (Ike->Sa && !Ike->New && !Encrypted && !Read32(Header->Cookies + 8) && !Read32(Header->Cookies + 12))
        {
            /* The server renews the association */
            Sa = calloc(1, sizeof(*Sa));
            if (!Sa)
                return;
            RtlCopyMemory(Sa->Cookies, Header->Cookies, 8);
            CryptoRandom(Sa->Cookies + 8, 8);
            Ike->New = Sa;
            if (!Measure(&Message, FALSE) || !HandleMain(Ike, Sa, &Message))
            {
                Ike->New = NULL;
                Phase1Delete(Sa);
                return;
            }
            RtlCopyMemory(Sa->Last.Answered, Message.Digest, sizeof(Message.Digest));
            return;
        }
        if (!Sa || Id)
            return;
        /* The same again: the answer to it was lost */
        if (Sa->Last.Data && !memcmp(Sa->Last.Answered, Message.Digest, sizeof(Message.Digest)))
        {
            Transmit(Ike, &Sa->Last);
            return;
        }
        if (Sa->Up || Encrypted != (Sa->Step == 2) || (Sa->Step && memcmp(Sa->Cookies, Header->Cookies, 16)) || (Sa->Initiator && !Read32(Header->Cookies + 8)))
            return;
        RtlCopyMemory(Iv, Sa->Iv, sizeof(Iv));
        if ((Encrypted && !Decrypt(Sa, Sa->Iv, Message.Data, Message.Length)) || !Measure(&Message, Encrypted))
        {
            RtlCopyMemory(Sa->Iv, Iv, sizeof(Iv));
            return;
        }
        if (!Sa->Step)
            RtlCopyMemory(Sa->Cookies + 8, Header->Cookies + 8, 8);
        if (HandleMain(Ike, Sa, &Message))
            RtlCopyMemory(Sa->Last.Answered, Message.Digest, sizeof(Message.Digest));
        return;
    }

    /* The rest is protected by an association that is up. An error in the clear could come from anybody */
    Sa = Ike->Sa;
    if (!Sa || !Encrypted || !Id || memcmp(Sa->Cookies, Header->Cookies, 16))
        return;
    if (Header->Exchange == MODE_INFORMATIONAL)
    {
        if (ExchangeIv(Sa, Id, Iv) == NO_ERROR && Decrypt(Sa, Iv, Message.Data, Message.Length) && Measure(&Message, TRUE))
            HandleInformation(Ike, Sa, Id, &Message);
        return;
    }
    if (Header->Exchange != MODE_QUICK)
        return;
    Quick = Ike->Mine.Active && Ike->Mine.Id == Id ? &Ike->Mine : Ike->Theirs.Active && Ike->Theirs.Id == Id ? &Ike->Theirs : NULL;
    if (Quick && Quick->Last.Data && !memcmp(Quick->Last.Answered, Message.Digest, sizeof(Message.Digest)))
    {
        Transmit(Ike, &Quick->Last);
        return;
    }
    if (Quick)
        RtlCopyMemory(Iv, Quick->Iv, sizeof(Iv));
    else if (ExchangeIv(Sa, Id, Iv) != NO_ERROR)
        return;
    if (!Decrypt(Sa, Iv, Message.Data, Message.Length) || !Measure(&Message, TRUE))
        return;
    if (!Quick)
    {
        AnswerQuick(Ike, Sa, Id, Iv, &Message);
    }
    else if (Quick == &Ike->Theirs)
    {
        ConfirmQuick(Ike, &Message);
    }
    else
    {
        UCHAR Before[16];

        RtlCopyMemory(Before, Quick->Iv, sizeof(Before));
        RtlCopyMemory(Quick->Iv, Iv, sizeof(Iv));
        FinishQuick(Ike, &Message);
        if (!Quick->Done)
            RtlCopyMemory(Quick->Iv, Before, sizeof(Before));
    }
}

BOOL
Ikev1Receive(
    PIKEV1 Ike,
    PUCHAR *Payload,
    ULONG *PayloadLength,
    PBOOL Empty)
{
    SOCKADDR_INET From;
    INT FromLength, Length = SOCKET_ERROR;
    PUCHAR Data = Ike->Datagram, Inner;
    PIKE_HEADER Header;
    PLIST_ENTRY Entry;
    PESP_PAIR Pair;
    ULONG InnerLength, Size, Port;
    BOOL Again = FALSE;
    UCHAR Next;

    *Empty = FALSE;
    /* Port 4500 first; the other one carries only the beginning */
    for (Port = 2; Port-- > 0 && Length == SOCKET_ERROR;)
    {
        FromLength = sizeof(From);
        Length = recvfrom(Ike->Sockets[Port], (char *)Data, 65535, 0, (struct sockaddr *)&From, &FromLength);
        if (Length != SOCKET_ERROR)
            break;
        Again |= WSAGetLastError() == WSAECONNRESET || WSAGetLastError() == WSAENETRESET || WSAGetLastError() == WSAEMSGSIZE;
    }
    if (Length == SOCKET_ERROR)
    {
        *Empty = !Again;
        return FALSE;
    }
    if (From.si_family != Ike->Server[0].si_family ||
        (From.si_family == AF_INET ? From.Ipv4.sin_addr.s_addr != Ike->Server[0].Ipv4.sin_addr.s_addr
                                   : memcmp(&From.Ipv6.sin6_addr, &Ike->Server[0].Ipv6.sin6_addr, 16) != 0))
        return FALSE;

    if (Port == 1)
    {
        if (Length < 8)
            return FALSE;
        if (Read32(Data))
        {
            for (Entry = Ike->Pairs.Flink; Entry != &Ike->Pairs; Entry = Entry->Flink)
            {
                Pair = CONTAINING_RECORD(Entry, ESP_PAIR, ListEntry);
                if (memcmp(&Pair->InSpi, Data, 4))
                    continue;
                if (!EspUnwrap(Pair, Data, Length, &Inner, &InnerLength, &Next) || Next != IPPROTO_UDP || InnerLength < UDP_HEADER)
                    return FALSE;
                /* The checksum covers addresses that a translator changed; the integrity of ESP stands in for it (RFC 3948, 3.1.2) */
                Size = Inner[4] << 8 | Inner[5];
                if (Size < UDP_HEADER || Size > InnerLength || (Inner[2] << 8 | Inner[3]) != PORT_L2TP)
                    return FALSE;
                Pair->Bytes += InnerLength;
                *Payload = Inner + UDP_HEADER;
                *PayloadLength = Size - UDP_HEADER;
                return TRUE;
            }
            return FALSE;
        }
        Data += MARKER;
        Length -= MARKER;
    }
    Header = (PIKE_HEADER)Data;
    if (Length >= IKE_HEADER_SIZE && Header->Version == 0x10 && ntohl(Header->Length) == (ULONG)Length && !Ike->Error)
        HandleMessage(Ike, Data, Length);
    return FALSE;
}

VOID
Ikev1Send(
    PIKEV1 Ike,
    PUCHAR Payload,
    ULONG Length)
{
    PESP_PAIR Pair = CurrentPair(Ike);
    PUCHAR Udp = Payload - UDP_HEADER, Start;
    ULONG Total, Sum, Size = Length + UDP_HEADER, i;

    if (!Pair)
        return;
    ASSERT(Size <= MAXUSHORT);
    Udp[0] = Udp[2] = PORT_L2TP >> 8;
    Udp[1] = Udp[3] = PORT_L2TP & 0xFF;
    Udp[4] = (UCHAR)(Size >> 8);
    Udp[5] = (UCHAR)Size;
    Udp[6] = Udp[7] = 0;
    if (Ike->AddressLength == 16)
    {
        /* Only IPv4 may leave it out */
        const USHORT *Mine = (const USHORT *)&Ike->Local.Ipv6.sin6_addr, *Theirs = (const USHORT *)&Ike->Server[0].Ipv6.sin6_addr;

        Sum = IPPROTO_UDP + Size;
        for (i = 0; i < 8; i++)
            Sum += ntohs(Mine[i]) + ntohs(Theirs[i]);
        for (i = 0; i < Size; i++)
            Sum += i & 1 ? Udp[i] : (ULONG)Udp[i] << 8;
        while (Sum >> 16)
            Sum = (Sum & 0xFFFF) + (Sum >> 16);
        Sum = Sum == 0xFFFF ? Sum : ~Sum & 0xFFFF;
        Udp[6] = (UCHAR)(Sum >> 8);
        Udp[7] = (UCHAR)Sum;
    }
    Start = EspWrap(Pair, Udp, Size, IPPROTO_UDP, &Total);
    if (!Start)
        return;
    Pair->Bytes += Size;
    sendto(Ike->Sockets[1], (const char *)Start, Total, 0, (const struct sockaddr *)&Ike->Server[1], sizeof(Ike->Server[1]));
}

static
ULONGLONG
Retry(
    _Inout_ PIKEV1 Ike,
    _Inout_ POUTGOING Last,
    _In_ ULONGLONG Now)
{
    if (!Last->Waiting)
        return MAXULONGLONG;
    if (Now >= Last->GiveUpAt)
    {
        Last->Waiting = FALSE;
        Finish(Ike, ERROR_OAKLEY_GENERAL_PROCESSING);
        return MAXULONGLONG;
    }
    if (Now >= Last->RetryAt)
    {
        /* After 1, 2, 4 and 8 seconds, as the network may be the reason */
        Last->Tries++;
        Last->RetryAt = Now + (1000ull << min(Last->Tries, 3));
        Transmit(Ike, Last);
    }
    return min(Last->RetryAt, Last->GiveUpAt);
}

ULONGLONG
Ikev1Timer(
    PIKEV1 Ike,
    ULONGLONG Now)
{
    static const UCHAR Alive = 0xFF;
    ULONGLONG Next = MAXULONGLONG, Due;
    PLIST_ENTRY Entry, Following;
    PESP_PAIR Pair;

    if (Ike->Error)
        return Now;
    if (Ike->New)
    {
        Next = Retry(Ike, &Ike->New->Last, Now);
        /* A server that does not go on with what it began */
        if (!Ike->New->Initiator && Ike->Error)
        {
            Ike->Error = NO_ERROR;
            Phase1Delete(Ike->New);
            Ike->New = NULL;
        }
    }
    Due = Retry(Ike, &Ike->Mine.Last, Now);
    Next = min(Next, Due);
    if (Ike->Error)
        return Now;

    for (Entry = Ike->Pairs.Flink; Entry != &Ike->Pairs; Entry = Following)
    {
        Following = Entry->Flink;
        Pair = CONTAINING_RECORD(Entry, ESP_PAIR, ListEntry);
        if (Pair->RetireAt && Now >= Pair->RetireAt)
        {
            PostDelete(Ike, Ike->Sa, Pair);
            PairRemove(Pair);
        }
        else if (Pair->RetireAt)
        {
            Next = min(Next, Pair->RetireAt);
        }
    }

    if (!Ike->New && (!Ike->Sa || Now >= Ike->Sa->RenewAt))
        StartPhase1(Ike);
    else if (Ike->Sa)
        Next = min(Next, Ike->Sa->RenewAt);
    Pair = CurrentPair(Ike);
    if (Ike->Sa && (!Ike->Mine.Active || Ike->Mine.Done) &&
        (!Pair || Now - Pair->CreatedAt >= Pair->Seconds * 900ull || Pair->Bytes >= ESP_KILOBYTES * 900ull || Pair->Sequence >= 0xF0000000))
        StartQuick(Ike);
    if (Pair)
        Next = min(Next, max(Now + 1000, Pair->CreatedAt + Pair->Seconds * 900ull));
    if (Ike->Error)
        return Now;
    if (Ike->New)
        Next = min(Next, Ike->New->Last.RetryAt);
    if (Ike->Mine.Last.Waiting)
        Next = min(Next, Ike->Mine.Last.RetryAt);

    if (Pair)
    {
        if (Now - Ike->SentAt >= KEEPALIVE_TIME && Now > Ike->SentAt)
        {
            sendto(Ike->Sockets[1], (const char *)&Alive, 1, 0, (const struct sockaddr *)&Ike->Server[1], sizeof(Ike->Server[1]));
            Ike->SentAt = Now;
        }
        Next = min(Next, Ike->SentAt + KEEPALIVE_TIME);
    }
    return Next;
}

BOOL
Ikev1Ready(
    PIKEV1 Ike)
{
    return CurrentPair(Ike) != NULL;
}

DWORD
Ikev1Error(
    PIKEV1 Ike)
{
    return Ike->Error;
}

ULONG
Ikev1Encryption(
    PIKEV1 Ike)
{
    PESP_PAIR Pair = CurrentPair(Ike);

    if (!Pair)
        return 0;
    /* IPSEC_CIPHER_TYPE of the WDK: 2 is 3DES, then AES with 128, 192 and 256 bits */
    return Pair->Suite.Transform[IKE_TRANSFORM_ENCRYPTION] == ENCR_3DES ? 2 : 3 + (Pair->Suite.KeyBits - 128) / 64;
}

DWORD
Ikev1Open(
    PCONNECTION Connection,
    const SOCKADDR_INET *Server,
    PCWSTR Host,
    WSAEVENT Event,
    PIKEV1 *Result)
{
    PIKEV1 Ike = calloc(1, sizeof(*Ike));
    DWORD Error;

    *Result = NULL;
    if (!Ike)
        return ERROR_NOT_ENOUGH_MEMORY;
    Ike->Connection = Connection;
    Ike->Host = Host;
    Ike->Sockets[0] = Ike->Sockets[1] = INVALID_SOCKET;
    Ike->Method = Connection->Dial.Options2 & RASEO2_UsePreSharedKey ? METHOD_SHARED_KEY : METHOD_SIGNATURE;
    Ike->Strong = Connection->Dial.Encryption == ET_RequireMax;
    Ike->AddressLength = Server->si_family == AF_INET ? 4 : 16;
    Ike->Server[0] = Ike->Server[1] = *Server;
    Ike->Server[0].Ipv4.sin_port = htons(500);
    Ike->Server[1].Ipv4.sin_port = htons(4500);
    InitializeListHead(&Ike->Pairs);
    Ike->Plain = malloc(MESSAGE_SIZE);
    Ike->Datagram = malloc(65536);
    Error = Ike->Plain && Ike->Datagram ? SocketLocalAddress(Server, &Ike->Local) : ERROR_NOT_ENOUGH_MEMORY;
    if (Error == NO_ERROR)
        Error = SocketOpenIke(Ike->Server, Event, Ike->Sockets);
    if (Error == NO_ERROR)
    {
        SocketRemember(Connection, Ike->Sockets[1], &Ike->Server[1]);
        RtlCopyMemory(Connection->Status.Local, &Ike->Local, sizeof(Ike->Local));
        *Result = Ike;
        return NO_ERROR;
    }
    Ikev1Close(Ike);
    return Error;
}

/* Tells the server that the keys are not in use anymore; there is no answer to that */
VOID
Ikev1Close(
    PIKEV1 Ike)
{
    PESP_PAIR Pair;
    ULONG i;

    if (Ike->Theirs.Pair)
        PairRemove(Ike->Theirs.Pair);
    Ike->Theirs.Pair = NULL;
    while (!IsListEmpty(&Ike->Pairs))
    {
        Pair = CONTAINING_RECORD(Ike->Pairs.Flink, ESP_PAIR, ListEntry);
        PostDelete(Ike, Ike->Sa, Pair);
        PairRemove(Pair);
    }
    if (Ike->Sa)
        PostDelete(Ike, Ike->Sa, NULL);
    QuickEnd(&Ike->Mine);
    QuickEnd(&Ike->Theirs);
    Phase1Delete(Ike->New);
    Phase1Delete(Ike->Sa);
    for (i = 0; i < 2; i++)
    {
        if (Ike->Sockets[i] != INVALID_SOCKET)
            closesocket(Ike->Sockets[i]);
    }
    free(Ike->Plain);
    free(Ike->Datagram);
    SecureZeroMemory(Ike, sizeof(*Ike));
    free(Ike);
}
