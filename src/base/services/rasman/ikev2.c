/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IKEv2 tunnels (RFC 7296, 7383, 7427, 4555 and 3948)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

#define IKE_SA_INIT             34
#define IKE_AUTH                35
#define IKE_CREATE_CHILD        36
#define IKE_INFORMATIONAL       37

#define IKE_FLAG_INITIATOR      0x08
#define IKE_FLAG_RESPONSE       0x20

#define N_INVALID_SYNTAX        7
#define N_NO_PROPOSAL_CHOSEN    14
#define N_INVALID_KE_PAYLOAD    17
#define N_AUTHENTICATION_FAILED 24
#define N_TEMPORARY_FAILURE     43
#define N_CHILD_SA_NOT_FOUND    44
#define N_FIRST_STATUS          16384
#define N_NAT_SOURCE            16388
#define N_NAT_DESTINATION       16389
#define N_COOKIE                16390
#define N_REKEY_SA              16393
#define N_MOBIKE_SUPPORTED      16396
#define N_UPDATE_SA_ADDRESSES   16400
#define N_COOKIE2               16401
#define N_FRAGMENTATION         16430
#define N_SIGNATURE_HASHES      16431

#define CP_ADDRESS              1
#define CP_DNS                  3
#define CP_NBNS                 4
#define CP_ADDRESS6             8
#define CP_DNS6                 10
/* From the range for private use, asked for by Windows 11 */
#define CP_SERVER               23456
#define CP_SERVER6              23457

#define AUTH_RSA                1
#define AUTH_SHARED_KEY         2
#define AUTH_ECDSA_256          9
#define AUTH_ECDSA_384          10
#define AUTH_ECDSA_521          11
#define AUTH_SIGNATURE          14

#define MAX_FRAGMENTS           32
#define FRAGMENT_SIZE           1100
#define PACKETS_SIZE            (64 * 1024)
#define MESSAGE_SIZE            (32 * 1024)
#define NONCE_SIZE              48
#define RECEIVE_BATCH           64
#define TUNNEL_MTU              1400

#define INIT_TIME               5000        /* what Windows 11 waits for a first answer */
#define ANSWER_TIME             30000
#define GOODBYE_TIME            1000
#define KEEPALIVE_TIME          20000       /* RFC 3948, 4 */
#define PROBE_TIME              60000
#define CHILD_LIFE              (60 * 60)
#define IKE_LIFE                (8 * 60 * 60)

typedef struct _IKE_HEADER
{
    UCHAR SpiI[8];
    UCHAR SpiR[8];
    UCHAR Next;
    UCHAR Version;
    UCHAR Exchange;
    UCHAR Flags;
    UCHAR Id[4];
    UCHAR Length[4];
} IKE_HEADER, *PIKE_HEADER;
C_ASSERT(sizeof(IKE_HEADER) == IKE_HEADER_SIZE);

/* One message, cut into what goes into a datagram each. Each begins with the four zeros of port 4500 */
typedef struct _PACKETS
{
    PUCHAR Buffer;
    ULONG Count;
    ULONG Offset[MAX_FRAGMENTS + 1];
} PACKETS, *PPACKETS;

typedef struct _IKE_SA
{
    UCHAR SpiI[8];
    UCHAR SpiR[8];
    BOOL Initiator;             /* who sent the first message of it */
    IKE_SUITE Suite;
    SA_CIPHER In;
    SA_CIPHER Out;
    UCHAR SkD[IKE_MAX_HASH];
    UCHAR SkPi[IKE_MAX_HASH];
    UCHAR SkPr[IKE_MAX_HASH];
    ULONG SendId;
    ULONG ReceiveId;
    ULONGLONG CreatedAt;
    PACKETS Reply;              /* to the last request */
} IKE_SA, *PIKE_SA;

typedef struct _IKE_MESSAGE
{
    PIKE_SA Sa;
    UCHAR Exchange;
    BOOL Response;
    ULONG Id;
    UCHAR First;
    const UCHAR *Data;
    ULONG Length;
} IKE_MESSAGE, *PIKE_MESSAGE;

typedef enum _IKE_PENDING
{
    PendingNone,
    PendingExchange,            /* somebody waits for the answer */
    PendingProbe,
    PendingChild,
    PendingSa,
    PendingDelete,
    PendingMove
} IKE_PENDING;

typedef struct _IKEV2
{
    PCONNECTION Connection;
    SOCKET Sockets[2];          /* ports 500 and 4500 */
    WSAEVENT Event;
    SOCKADDR_INET Server[2];
    BOOL Float;                 /* on port 4500 */
    BOOL Fragments;
    BOOL Mobike;
    BOOL Moved;                 /* the server has not been told of the new address yet */
    BOOL Away;                  /* nothing leads to the server */
    HANDLE Change;              /* set when addresses or routes changed */
    SOCKADDR_INET Local;
    BOOL Sha2;                  /* the server verifies RFC 7427 signatures */
    BOOL Done;
    DWORD Error;

    PIKE_SA Sa;
    PIKE_SA Old;
    LIST_ENTRY Children;        /* the newest first; it is the one to send with */

    PACKETS Request;
    PIKE_SA RequestSa;
    ULONG RequestId;
    IKE_PENDING Pending;
    ULONG Tries;
    ULONGLONG RetryAt;
    ULONGLONG GiveUpAt;

    ULONG AuthMethod;           /* RASIKEv2_AUTH_* */
    IKE_WRITER Writer;
    UCHAR First;
    PUCHAR Plain;
    PUCHAR Datagram;            /* of 64 KB */
    PUCHAR Packet;              /* an ESP packet on its way out */

    PIKE_SA PieceSa;
    ULONG PieceId;
    BOOL PieceResponse;
    ULONG PieceTotal;
    ULONG PieceCount;
    ULONG PieceLength[MAX_FRAGMENTS];
    PUCHAR Piece[MAX_FRAGMENTS];
    UCHAR PieceFirst;
    PUCHAR Whole;

    /* The exchange of keys that is on its way */
    DH_KEY Dh;
    UCHAR Nonce[NONCE_SIZE];
    ULONG NewSpi;
    UCHAR NewSaSpi[8];

    UCHAR ServerNonce[IKE_MAX_NONCE];
    ULONG ServerNonceLength;
    PUCHAR InitRequest;
    ULONG InitRequestLength;
    PUCHAR InitReply;
    ULONG InitReplyLength;

    TUNNEL_CONFIG Config;
    ULONG PeerAddress;
    IN6_ADDR PeerAddress6;
    ULONG ChildLife;
    ULONG SaLife;
    ULONGLONG SentAt;
    ULONGLONG HeardAt;
} IKEV2, *PIKEV2;

static const IKE_OFFER IkeOffers[] =
{
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 256},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 128},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_3DES, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_256, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_384, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_512, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA1, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA2_256_128, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA2_384_192, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA2_512_256, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA1_96, 0},
    {IKE_TRANSFORM_GROUP, 14, 0},
    {IKE_TRANSFORM_GROUP, 19, 0},
    {IKE_TRANSFORM_GROUP, 20, 0},
    {IKE_TRANSFORM_GROUP, 2, 0},
};

static const IKE_OFFER IkeGcmOffers[] =
{
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_GCM_16, 256},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_GCM_16, 128},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_256, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_384, 0},
    {IKE_TRANSFORM_PRF, PRF_HMAC_SHA2_512, 0},
    {IKE_TRANSFORM_GROUP, 14, 0},
    {IKE_TRANSFORM_GROUP, 19, 0},
    {IKE_TRANSFORM_GROUP, 20, 0},
    {IKE_TRANSFORM_GROUP, 2, 0},
};

static const IKE_OFFER EspGcmOffers[] =
{
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_GCM_16, 256},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_GCM_16, 128},
    {IKE_TRANSFORM_ESN, 0, 0},
};

static const IKE_OFFER EspOffers[] =
{
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 256},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 128},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_3DES, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA2_256_128, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA1_96, 0},
    {IKE_TRANSFORM_ESN, 0, 0},
};

static
ULONG
Get16(
    _In_ const UCHAR *Data)
{
    return Data[0] << 8 | Data[1];
}

static
ULONG
Get32(
    _In_ const UCHAR *Data)
{
    return Get16(Data) << 16 | Get16(Data + 2);
}

static
VOID
Put32(
    _Out_ PUCHAR Data,
    _In_ ULONG Value)
{
    Value = htonl(Value);
    RtlCopyMemory(Data, &Value, 4);
}

static
VOID
Finish(
    _Inout_ PIKEV2 Ike,
    _In_ DWORD Error)
{
    ASSERT(Error != NO_ERROR);
    if (!Ike->Done)
        Ike->Error = Error;
    Ike->Done = TRUE;
}

static
VOID
SaDelete(
    _Inout_ PIKEV2 Ike,
    _In_opt_ PIKE_SA Sa)
{
    if (!Sa)
        return;
    if (Ike->RequestSa == Sa)
    {
        Ike->RequestSa = NULL;
        Ike->Pending = PendingNone;
    }
    if (Ike->PieceSa == Sa)
        Ike->PieceSa = NULL;
    CipherDelete(&Sa->In);
    CipherDelete(&Sa->Out);
    free(Sa->Reply.Buffer);
    SecureZeroMemory(Sa, sizeof(*Sa));
    free(Sa);
}

/* Payloads */

static
PIKE_WRITER
Compose(
    _Inout_ PIKEV2 Ike)
{
    IkeWriterInitialize(&Ike->Writer, Ike->Plain, MESSAGE_SIZE, &Ike->First);
    return &Ike->Writer;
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
VOID
PutNotify(
    _Inout_ PIKE_WRITER Writer,
    _In_ USHORT Type,
    _In_reads_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    IkeBegin(Writer, IKE_PAYLOAD_NOTIFY);
    IkePutNumber(Writer, 0, 2);
    IkePutNumber(Writer, Type, 2);
    IkePut(Writer, Data, Length);
    IkeEnd(Writer);
}

static
VOID
PutSelectors(
    _Inout_ PIKE_WRITER Writer,
    _In_ UCHAR Type,
    _In_ ULONG Protocols)
{
    static const UCHAR Low[16];
    UCHAR High[16];
    BOOL V4 = (Protocols & RASNP_Ip) || !(Protocols & RASNP_Ipv6), V6 = (Protocols & RASNP_Ipv6) != 0;

    RtlFillMemory(High, sizeof(High), 0xFF);
    IkeBegin(Writer, Type);
    IkePutNumber(Writer, V4 + V6, 1);
    IkePutNumber(Writer, 0, 3);
    if (V4)
    {
        IkePutNumber(Writer, 0x07000010, 4);
        IkePutNumber(Writer, 0x0000FFFF, 4);
        IkePut(Writer, Low, 4);
        IkePut(Writer, High, 4);
    }
    if (V6)
    {
        IkePutNumber(Writer, 0x08000028, 4);
        IkePutNumber(Writer, 0x0000FFFF, 4);
        IkePut(Writer, Low, 16);
        IkePut(Writer, High, 16);
    }
    IkeEnd(Writer);
}

static
VOID
PutKey(
    _Inout_ PIKE_WRITER Writer,
    _In_ const DH_KEY *Key)
{
    IkeBegin(Writer, IKE_PAYLOAD_KE);
    IkePutNumber(Writer, Key->Group, 2);
    IkePutNumber(Writer, 0, 2);
    IkePut(Writer, Key->Public, Key->Length);
    IkeEnd(Writer);
}

static
VOID
PutEspOffer(
    _Inout_ PIKEV2 Ike)
{
    PIKE_WRITER Writer = &Ike->Writer;

    do
        CryptoRandom(&Ike->NewSpi, sizeof(Ike->NewSpi));
    while (ntohl(Ike->NewSpi) < 256);
    IkeBegin(Writer, IKE_PAYLOAD_SA);
    IkePutProposal(Writer, 1, 3, (PUCHAR)&Ike->NewSpi, 4, EspGcmOffers, ARRAYSIZE(EspGcmOffers), FALSE);
    IkePutProposal(Writer, 2, 3, (PUCHAR)&Ike->NewSpi, 4, EspOffers, ARRAYSIZE(EspOffers), TRUE);
    IkeEnd(Writer);
}

static
BOOLEAN
Find(
    _In_ const IKE_MESSAGE *Message,
    _In_ UCHAR Type,
    _Out_ PIKE_PAYLOAD Payload)
{
    IKE_READER Reader;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, Payload))
    {
        if (Payload->Type == Type)
            return TRUE;
    }
    return FALSE;
}

static
BOOLEAN
FindNotify(
    _In_ const IKE_MESSAGE *Message,
    _In_ ULONG Type,
    _Out_ PIKE_PAYLOAD Payload)
{
    IKE_READER Reader;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, Payload))
    {
        if (Payload->Type == IKE_PAYLOAD_NOTIFY && Payload->Length >= 4u + Payload->Data[1] && Get16(Payload->Data + 2) == Type)
        {
            Payload->Length -= 4 + Payload->Data[1];
            Payload->Data += 4 + Payload->Data[1];
            return TRUE;
        }
    }
    return FALSE;
}

/* The error a peer reports, zero for none */
static
ULONG
FindError(
    _In_ const IKE_MESSAGE *Message)
{
    IKE_READER Reader;
    IKE_PAYLOAD Payload;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, &Payload))
    {
        if (Payload.Type == IKE_PAYLOAD_NOTIFY && Payload.Length >= 4 && Get16(Payload.Data + 2) < N_FIRST_STATUS)
            return Get16(Payload.Data + 2);
    }
    return 0;
}

/* Everything has to be readable before anything of it counts */
static
BOOLEAN
WellFormed(
    _In_ const IKE_MESSAGE *Message)
{
    IKE_READER Reader;
    IKE_PAYLOAD Payload;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, &Payload))
    {
        if (Payload.Critical && (Payload.Type < IKE_PAYLOAD_SA || Payload.Type > IKE_PAYLOAD_EAP))
            return FALSE;
    }
    return !Reader.Bad;
}

/* Datagrams */

static
VOID
SendPackets(
    _Inout_ PIKEV2 Ike,
    _In_ const PACKETS *Packets)
{
    ULONG Skip = Ike->Float ? 0 : 4, i;
    const SOCKADDR_INET *Server = &Ike->Server[Ike->Float];

    for (i = 0; i < Packets->Count; i++)
    {
        ASSERT(Packets->Offset[i + 1] > Packets->Offset[i] + 4);
        sendto(Ike->Sockets[Ike->Float], (const char *)Packets->Buffer + Packets->Offset[i] + Skip,
               Packets->Offset[i + 1] - Packets->Offset[i] - Skip, 0, (const struct sockaddr *)Server, sizeof(*Server));
    }
    Ike->SentAt = GetTickCount64();
}

static
BOOL
Seal(
    _Inout_ PIKEV2 Ike,
    _Inout_ PIKE_SA Sa,
    _Inout_ PPACKETS Packets,
    _In_ UCHAR Exchange,
    _In_ BOOL Response,
    _In_ ULONG Id)
{
    PSA_CIPHER Cipher = &Sa->Out;
    ULONG Total = Ike->Writer.Used, Done = 0, Used = 0, Chunk, Padding, Additional, Length, Pieces, i;
    PIKE_HEADER Header;
    PUCHAR Start, Payload;
    BOOL Cut = Ike->Fragments && Total > FRAGMENT_SIZE;

    if (Ike->Writer.Overflow)
        return FALSE;
    Pieces = Cut ? (Total + FRAGMENT_SIZE - 1) / FRAGMENT_SIZE : 1;
    if (Pieces > MAX_FRAGMENTS)
        return FALSE;
    for (i = 0; i < Pieces; i++)
    {
        Chunk = Cut ? min(Total - Done, FRAGMENT_SIZE) : Total;
        Additional = IKE_HEADER_SIZE + (Cut ? 8 : 4);
        Padding = (0 - (Chunk + 1)) & (Cipher->Block - 1);
        Length = Additional + Cipher->IvLength + Chunk + Padding + 1 + Cipher->TagLength;
        if (Used + 4 + Length > PACKETS_SIZE)
            return FALSE;
        Packets->Offset[i] = Used;
        Put32(Packets->Buffer + Used, 0);
        Start = Packets->Buffer + Used + 4;
        Header = (PIKE_HEADER)Start;
        RtlCopyMemory(Header->SpiI, Sa->SpiI, 8);
        RtlCopyMemory(Header->SpiR, Sa->SpiR, 8);
        Header->Next = Cut ? IKE_PAYLOAD_SKF : IKE_PAYLOAD_SK;
        Header->Version = 0x20;
        Header->Exchange = Exchange;
        Header->Flags = (Sa->Initiator ? IKE_FLAG_INITIATOR : 0) | (Response ? IKE_FLAG_RESPONSE : 0);
        Put32(Header->Id, Id);
        Put32(Header->Length, Length);
        Payload = Start + IKE_HEADER_SIZE;
        Put32(Payload, Length - IKE_HEADER_SIZE);
        Payload[0] = i ? IKE_PAYLOAD_NONE : Ike->First;
        if (Cut)
            Put32(Payload + 4, (i + 1) << 16 | Pieces);
        Payload = Start + Additional + Cipher->IvLength;
        RtlCopyMemory(Payload, Ike->Plain + Done, Chunk);
        RtlZeroMemory(Payload + Chunk, Padding);
        Payload[Chunk + Padding] = (UCHAR)Padding;
        if (CipherSeal(Cipher, Start, Additional, Chunk + Padding + 1) != Length)
            return FALSE;
        Done += Chunk;
        Used += 4 + Length;
    }
    ASSERT(Done == Total);
    Packets->Offset[Pieces] = Used;
    Packets->Count = Pieces;
    return TRUE;
}

static
VOID
SendRequest(
    _Inout_ PIKEV2 Ike,
    _Inout_ PIKE_SA Sa,
    _In_ UCHAR Exchange,
    _In_ IKE_PENDING Pending,
    _In_ ULONG Patience)
{
    ULONGLONG Now = GetTickCount64();

    ASSERT(Ike->Pending == PendingNone);
    if (!Seal(Ike, Sa, &Ike->Request, Exchange, FALSE, Sa->SendId))
    {
        Finish(Ike, ERROR_AUTH_INTERNAL);
        return;
    }
    Ike->RequestSa = Sa;
    Ike->RequestId = Sa->SendId++;
    Ike->Pending = Pending;
    Ike->Tries = 0;
    Ike->RetryAt = Now + 1000;
    Ike->GiveUpAt = Now + Patience;
    SendPackets(Ike, &Ike->Request);
}

static
VOID
SendReply(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message)
{
    if (Seal(Ike, Message->Sa, &Message->Sa->Reply, Message->Exchange, TRUE, Message->Id))
        SendPackets(Ike, &Message->Sa->Reply);
    else
        Finish(Ike, ERROR_AUTH_INTERNAL);
}

static
VOID
DropPieces(
    _Inout_ PIKEV2 Ike)
{
    ULONG i;

    for (i = 0; i < MAX_FRAGMENTS; i++)
    {
        free(Ike->Piece[i]);
        Ike->Piece[i] = NULL;
    }
    Ike->PieceSa = NULL;
    Ike->PieceCount = Ike->PieceTotal = 0;
}

/* Decrypts a message or one piece of it. TRUE when a whole message is there */
static
BOOL
Unseal(
    _Inout_ PIKEV2 Ike,
    _In_reads_(Length) PUCHAR Data,
    _In_ ULONG Length,
    _Out_ PIKE_MESSAGE Message)
{
    PIKE_HEADER Header = (PIKE_HEADER)Data;
    ULONG Number, Total, Additional, PlainLength, i;
    BOOL Cut = Header->Next == IKE_PAYLOAD_SKF;
    PUCHAR Payload = Data + IKE_HEADER_SIZE, Plain;
    PIKE_SA Sa;

    Sa = Ike->Sa && !memcmp(Header, Ike->Sa->SpiI, 16) ? Ike->Sa : Ike->Old && !memcmp(Header, Ike->Old->SpiI, 16) ? Ike->Old : NULL;
    C_ASSERT(FIELD_OFFSET(IKE_SA, SpiR) == FIELD_OFFSET(IKE_SA, SpiI) + 8);
    Additional = IKE_HEADER_SIZE + (Cut ? 8 : 4);
    if (!Sa || !Sa->In.Key || Length <= Additional || (!Cut && Header->Next != IKE_PAYLOAD_SK) ||
        Get16(Payload + 2) != Length - IKE_HEADER_SIZE || (Header->Flags & IKE_FLAG_INITIATOR ? FALSE : TRUE) != Sa->Initiator)
        return FALSE;

    Message->Sa = Sa;
    Message->Exchange = Header->Exchange;
    Message->Response = (Header->Flags & IKE_FLAG_RESPONSE) != 0;
    Message->Id = Get32(Header->Id);
    if (!CipherOpen(&Sa->In, Data, Additional, Length, &Plain, &PlainLength) || !PlainLength || Plain[PlainLength - 1] >= PlainLength)
        return FALSE;
    PlainLength -= 1 + Plain[PlainLength - 1];
    Ike->HeardAt = GetTickCount64();

    Message->First = Payload[0];
    Message->Data = Plain;
    Message->Length = PlainLength;
    if (!Cut)
        return TRUE;

    Number = Get16(Payload + 4);
    Total = Get16(Payload + 6);
    if (!Number || Number > Total || Total > MAX_FRAGMENTS)
        return FALSE;
    if (Ike->PieceSa != Sa || Ike->PieceId != Message->Id || Ike->PieceResponse != Message->Response || Total > Ike->PieceTotal)
    {
        DropPieces(Ike);
        Ike->PieceSa = Sa;
        Ike->PieceId = Message->Id;
        Ike->PieceResponse = Message->Response;
        Ike->PieceTotal = Total;
    }
    if (Total != Ike->PieceTotal || Ike->Piece[Number - 1])
        return FALSE;
    Ike->Piece[Number - 1] = malloc(PlainLength + 1);
    if (!Ike->Piece[Number - 1])
        return FALSE;
    RtlCopyMemory(Ike->Piece[Number - 1], Plain, PlainLength);
    Ike->PieceLength[Number - 1] = PlainLength;
    if (Number == 1)
        Ike->PieceFirst = Payload[0];
    if (++Ike->PieceCount < Total)
        return FALSE;

    for (i = Length = 0; i < Total; i++)
    {
        ASSERT(Ike->Piece[i]);
        if (Ike->PieceLength[i] > PACKETS_SIZE - Length)
        {
            DropPieces(Ike);
            return FALSE;
        }
        RtlCopyMemory(Ike->Whole + Length, Ike->Piece[i], Ike->PieceLength[i]);
        Length += Ike->PieceLength[i];
    }
    Message->First = Ike->PieceFirst;
    Message->Data = Ike->Whole;
    Message->Length = Length;
    DropPieces(Ike);
    return TRUE;
}

/* Keys */

static
PIKE_SA
SaCreate(
    _In_ const IKE_SUITE *Suite,
    _In_reads_(8) const UCHAR *SpiI,
    _In_reads_(8) const UCHAR *SpiR,
    _In_ BOOL Initiator,
    _In_opt_ const IKE_SA *From,
    _In_ const CRYPTO_PART *Secret,
    _In_ const CRYPTO_PART *NonceI,
    _In_ const CRYPTO_PART *NonceR)
{
    USHORT Prf = Suite->Transform[IKE_TRANSFORM_PRF];
    ULONG Hash = PrfLength(Prf), Integrity = IntegrityKeyLength(Suite), Key = CipherKeyLength(Suite), Total;
    UCHAR Seed[IKE_MAX_HASH], Nonces[2 * IKE_MAX_NONCE], Keys[7 * IKE_MAX_HASH], *Next = Keys, *Ai, *Ar, *Ei, *Er;
    CRYPTO_PART Parts[4];
    ULONG SeedLength = Hash;
    PIKE_SA Sa;
    DWORD Error;

    Sa = calloc(1, sizeof(*Sa));
    if (!Sa)
        return NULL;
    Sa->Reply.Buffer = malloc(PACKETS_SIZE);
    Sa->Suite = *Suite;
    Sa->Initiator = Initiator;
    Sa->CreatedAt = GetTickCount64();
    RtlCopyMemory(Sa->SpiI, SpiI, 8);
    RtlCopyMemory(Sa->SpiR, SpiR, 8);

    if (From)
    {
        SeedLength = PrfLength(From->Suite.Transform[IKE_TRANSFORM_PRF]);
        Parts[0] = *Secret;
        Parts[1] = *NonceI;
        Parts[2] = *NonceR;
        Error = CryptoHmac(PrfHash(From->Suite.Transform[IKE_TRANSFORM_PRF]), From->SkD, SeedLength, Parts, 3, Seed, SeedLength);
    }
    else
    {
        ASSERT(NonceI->Length <= IKE_MAX_NONCE && NonceR->Length <= IKE_MAX_NONCE);
        RtlCopyMemory(Nonces, NonceI->Data, NonceI->Length);
        RtlCopyMemory(Nonces + NonceI->Length, NonceR->Data, NonceR->Length);
        Error = CryptoHmac(PrfHash(Prf), Nonces, NonceI->Length + NonceR->Length, Secret, 1, Seed, Hash);
    }
    Total = 3 * Hash + 2 * Integrity + 2 * Key;
    ASSERT(Total <= sizeof(Keys));
    Parts[0] = *NonceI;
    Parts[1] = *NonceR;
    Parts[2].Data = SpiI;
    Parts[2].Length = 8;
    Parts[3].Data = SpiR;
    Parts[3].Length = 8;
    if (Error == NO_ERROR)
        Error = PrfPlus(Prf, Seed, SeedLength, Parts, 4, Keys, Total);
    if (Error == NO_ERROR)
    {
        RtlCopyMemory(Sa->SkD, Next, Hash);
        Ai = Next + Hash;
        Ar = Ai + Integrity;
        Ei = Ar + Integrity;
        Er = Ei + Key;
        RtlCopyMemory(Sa->SkPi, Er + Key, Hash);
        RtlCopyMemory(Sa->SkPr, Er + Key + Hash, Hash);
        Error = CipherCreate(&Sa->Out, Suite, Initiator ? Ei : Er, Initiator ? Ai : Ar);
        if (Error == NO_ERROR)
            Error = CipherCreate(&Sa->In, Suite, Initiator ? Er : Ei, Initiator ? Ar : Ai);
    }
    SecureZeroMemory(Keys, sizeof(Keys));
    SecureZeroMemory(Seed, sizeof(Seed));
    if (Error != NO_ERROR || !Sa->Reply.Buffer)
    {
        CipherDelete(&Sa->In);
        CipherDelete(&Sa->Out);
        free(Sa->Reply.Buffer);
        free(Sa);
        return NULL;
    }
    return Sa;
}

/* Ours tells whether this side began the exchange that made the pair */
static
DWORD
AddChild(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_SA *Sa,
    _In_ const IKE_SUITE *Suite,
    _In_ ULONG InSpi,
    _In_ BOOL Ours,
    _In_opt_ const CRYPTO_PART *Secret,
    _In_ const CRYPTO_PART *NonceI,
    _In_ const CRYPTO_PART *NonceR)
{
    USHORT Prf = Sa->Suite.Transform[IKE_TRANSFORM_PRF];
    ULONG Key = CipherKeyLength(Suite), Side = Key + IntegrityKeyLength(Suite), Count = 0;
    UCHAR Keys[4 * IKE_MAX_HASH], *Out = Ours ? Keys : Keys + Side, *In = Ours ? Keys + Side : Keys;
    CRYPTO_PART Parts[3];
    PESP_PAIR Pair;
    DWORD Error;

    Pair = calloc(1, sizeof(*Pair));
    if (!Pair)
        return ERROR_NOT_ENOUGH_MEMORY;
    Pair->Suite = *Suite;
    Pair->InSpi = InSpi;
    ASSERT(Suite->SpiLength == 4);
    RtlCopyMemory(&Pair->OutSpi, Suite->Spi, 4);
    Pair->CreatedAt = GetTickCount64();

    if (Secret)
        Parts[Count++] = *Secret;
    Parts[Count++] = *NonceI;
    Parts[Count++] = *NonceR;
    ASSERT(2 * Side <= sizeof(Keys));
    Error = PrfPlus(Prf, Sa->SkD, PrfLength(Prf), Parts, Count, Keys, 2 * Side);
    if (Error == NO_ERROR)
        Error = CipherCreate(&Pair->Out, Suite, Out, Out + Key);
    if (Error == NO_ERROR)
        Error = CipherCreate(&Pair->In, Suite, In, In + Key);
    SecureZeroMemory(Keys, sizeof(Keys));
    if (Error != NO_ERROR)
        EspDelete(Pair);
    else
        InsertHeadList(&Ike->Children, &Pair->ListEntry);
    return Error;
}

static
PESP_PAIR
FindChild(
    _In_ PIKEV2 Ike,
    _In_ ULONG Spi,
    _In_ BOOL Incoming)
{
    PLIST_ENTRY Entry;
    PESP_PAIR Pair;

    for (Entry = Ike->Children.Flink; Entry != &Ike->Children; Entry = Entry->Flink)
    {
        Pair = CONTAINING_RECORD(Entry, ESP_PAIR, ListEntry);
        if ((Incoming ? Pair->InSpi : Pair->OutSpi) == Spi)
            return Pair;
    }
    return NULL;
}

static
VOID
RemoveChild(
    _In_ PESP_PAIR Pair)
{
    RemoveEntryList(&Pair->ListEntry);
    EspDelete(Pair);
}

/* What the server chose must be something that was offered */
static
BOOL
TakeEspChoice(
    _In_ const IKE_MESSAGE *Message,
    _Out_ PIKE_SUITE Suite)
{
    IKE_PAYLOAD Payload;

    return Find(Message, IKE_PAYLOAD_SA, &Payload) && IkeParseChoice(Payload.Data, Payload.Length, Suite) &&
           Suite->Protocol == 3 && Suite->SpiLength == 4 && IkeSuiteSupported(Suite) &&
           (IkeOffered(Suite, EspGcmOffers, ARRAYSIZE(EspGcmOffers)) || IkeOffered(Suite, EspOffers, ARRAYSIZE(EspOffers)));
}

static
BOOL
TakeNonce(
    _In_ const IKE_MESSAGE *Message,
    _Out_ CRYPTO_PART *Nonce)
{
    IKE_PAYLOAD Payload;

    if (!Find(Message, IKE_PAYLOAD_NONCE, &Payload) || Payload.Length < 16 || Payload.Length > IKE_MAX_NONCE)
        return FALSE;
    Nonce->Data = Payload.Data;
    Nonce->Length = Payload.Length;
    return TRUE;
}

/* Exchanges the server or this side begins once the tunnel stands */

static
VOID
StartChild(
    _Inout_ PIKEV2 Ike,
    _In_opt_ const ESP_PAIR *Replaced)
{
    PIKE_WRITER Writer = Compose(Ike);

    if (Replaced)
    {
        IkeBegin(Writer, IKE_PAYLOAD_NOTIFY);
        IkePutNumber(Writer, 0x0304, 2);
        IkePutNumber(Writer, N_REKEY_SA, 2);
        IkePut(Writer, &Replaced->InSpi, 4);
        IkeEnd(Writer);
    }
    PutEspOffer(Ike);
    CryptoRandom(Ike->Nonce, sizeof(Ike->Nonce));
    PutPayload(Writer, IKE_PAYLOAD_NONCE, Ike->Nonce, sizeof(Ike->Nonce));
    PutSelectors(Writer, IKE_PAYLOAD_TSI, Ike->Connection->Dial.Protocols);
    PutSelectors(Writer, IKE_PAYLOAD_TSR, Ike->Connection->Dial.Protocols);
    SendRequest(Ike, Ike->Sa, IKE_CREATE_CHILD, PendingChild, ANSWER_TIME);
}

static
VOID
StartDelete(
    _Inout_ PIKEV2 Ike,
    _Inout_ PIKE_SA Sa,
    _In_opt_ const ESP_PAIR *Pair,
    _In_ IKE_PENDING Pending,
    _In_ ULONG Patience)
{
    PIKE_WRITER Writer = Compose(Ike);

    IkeBegin(Writer, IKE_PAYLOAD_DELETE);
    IkePutNumber(Writer, Pair ? 0x03040001 : 0x01000000, 4);
    if (Pair)
        IkePut(Writer, &Pair->InSpi, 4);
    IkeEnd(Writer);
    SendRequest(Ike, Sa, IKE_INFORMATIONAL, Pending, Patience);
}

static
VOID
StartSa(
    _Inout_ PIKEV2 Ike)
{
    PIKE_WRITER Writer = Compose(Ike);
    const IKE_SUITE *Suite = &Ike->Sa->Suite;
    IKE_OFFER Offers[4];
    ULONG Count = 0;
    UCHAR Type;

    DhDelete(&Ike->Dh);
    if (DhCreate(&Ike->Dh, Suite->Transform[IKE_TRANSFORM_GROUP]) != NO_ERROR)
    {
        Finish(Ike, ERROR_AUTH_INTERNAL);
        return;
    }
    for (Type = IKE_TRANSFORM_ENCRYPTION; Type <= IKE_TRANSFORM_GROUP; Type++)
    {
        if (!Suite->Transform[Type])
            continue;
        Offers[Count].Type = Type;
        Offers[Count].Id = Suite->Transform[Type];
        Offers[Count++].KeyBits = Type == IKE_TRANSFORM_ENCRYPTION ? Suite->KeyBits : 0;
    }
    CryptoRandom(Ike->NewSaSpi, sizeof(Ike->NewSaSpi));
    CryptoRandom(Ike->Nonce, sizeof(Ike->Nonce));
    IkeBegin(Writer, IKE_PAYLOAD_SA);
    IkePutProposal(Writer, 1, 1, Ike->NewSaSpi, 8, Offers, Count, TRUE);
    IkeEnd(Writer);
    PutPayload(Writer, IKE_PAYLOAD_NONCE, Ike->Nonce, sizeof(Ike->Nonce));
    PutKey(Writer, &Ike->Dh);
    SendRequest(Ike, Ike->Sa, IKE_CREATE_CHILD, PendingSa, ANSWER_TIME);
}

static
BOOL
TakeSecret(
    _Inout_ PDH_KEY Key,
    _In_ const IKE_MESSAGE *Message,
    _Out_writes_(IKE_MAX_DH) PUCHAR Buffer,
    _Out_ CRYPTO_PART *Secret)
{
    IKE_PAYLOAD Payload;

    if (!Find(Message, IKE_PAYLOAD_KE, &Payload) || Payload.Length < 4 || Get16(Payload.Data) != Key->Group ||
        DhAgree(Key, Payload.Data + 4, Payload.Length - 4, Buffer, &Secret->Length) != NO_ERROR)
        return FALSE;
    Secret->Data = Buffer;
    return TRUE;
}

static
VOID
ReplaceSa(
    _Inout_ PIKEV2 Ike,
    _In_ PIKE_SA Sa)
{
    SaDelete(Ike, Ike->Old);
    Ike->Old = Ike->Sa;
    Ike->Sa = Sa;
}

static
VOID
HandleCreateChild(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message)
{
    UCHAR Nonce[NONCE_SIZE], Buffer[IKE_MAX_DH], Spi[8];
    CRYPTO_PART NonceI, NonceR = {Nonce, sizeof(Nonce)}, Secret = {NULL, 0};
    IKE_PAYLOAD Offer, Key;
    IKE_SUITE Wanted, Suite;
    BOOL ForSa, HaveKey, Fits;
    PIKE_WRITER Writer;
    DH_KEY Dh = {0};
    PIKE_SA Sa = NULL;
    PESP_PAIR Pair;
    ULONG i, NewSpi;
    IKE_OFFER Offers[5];
    ULONG Count = 0;
    UCHAR Type;

    if (Message->Sa != Ike->Sa)
    {
        PutNotify(Compose(Ike), N_TEMPORARY_FAILURE, NULL, 0);
        SendReply(Ike, Message);
        return;
    }
    if (!Find(Message, IKE_PAYLOAD_SA, &Offer) || Offer.Length < 8 || !TakeNonce(Message, &NonceI))
    {
        PutNotify(Compose(Ike), N_INVALID_SYNTAX, NULL, 0);
        SendReply(Ike, Message);
        return;
    }
    HaveKey = Find(Message, IKE_PAYLOAD_KE, &Key) && Key.Length >= 4;
    ForSa = Offer.Data[5] == 1;
    if (ForSa)
    {
        Wanted = Message->Sa->Suite;
        if (HaveKey)
            Wanted.Transform[IKE_TRANSFORM_GROUP] = (USHORT)Get16(Key.Data);
        Fits = HaveKey && IkeParseRequest(Offer.Data, Offer.Length, 1, &Wanted, &Suite) && Suite.SpiLength == 8;
    }
    else
    {
        Fits = FALSE;
        for (i = 0; i < ARRAYSIZE(EspGcmOffers) + ARRAYSIZE(EspOffers) * ARRAYSIZE(EspOffers) && !Fits; i++)
        {
            const IKE_OFFER *Cipher, *Integrity = NULL;

            if (i < ARRAYSIZE(EspGcmOffers))
            {
                Cipher = &EspGcmOffers[i];
            }
            else
            {
                Cipher = &EspOffers[(i - ARRAYSIZE(EspGcmOffers)) / ARRAYSIZE(EspOffers)];
                Integrity = &EspOffers[(i - ARRAYSIZE(EspGcmOffers)) % ARRAYSIZE(EspOffers)];
                if (Integrity->Type != IKE_TRANSFORM_INTEGRITY)
                    continue;
            }
            if (Cipher->Type != IKE_TRANSFORM_ENCRYPTION)
                continue;
            RtlZeroMemory(&Wanted, sizeof(Wanted));
            Wanted.Transform[IKE_TRANSFORM_ENCRYPTION] = Cipher->Id;
            Wanted.KeyBits = Cipher->KeyBits;
            Wanted.Transform[IKE_TRANSFORM_INTEGRITY] = Integrity ? Integrity->Id : 0;
            Wanted.Transform[IKE_TRANSFORM_GROUP] = HaveKey ? (USHORT)Get16(Key.Data) : 0;
            Fits = IkeParseRequest(Offer.Data, Offer.Length, 3, &Wanted, &Suite) && Suite.SpiLength == 4 && IkeSuiteSupported(&Suite);
        }
    }
    if (Fits && HaveKey)
    {
        i = Suite.Transform[IKE_TRANSFORM_GROUP];
        Fits = (i == 2 || i == 14 || i == 19 || i == 20) && DhCreate(&Dh, i) == NO_ERROR && TakeSecret(&Dh, Message, Buffer, &Secret);
    }
    if (!Fits)
    {
        DhDelete(&Dh);
        PutNotify(Compose(Ike), N_NO_PROPOSAL_CHOSEN, NULL, 0);
        SendReply(Ike, Message);
        return;
    }

    CryptoRandom(Nonce, sizeof(Nonce));
    CryptoRandom(Spi, sizeof(Spi));
    CryptoRandom(&NewSpi, sizeof(NewSpi));
    NewSpi |= 1;        /* never one of the 256 reserved ones, whose first three bytes are zero */
    for (Type = IKE_TRANSFORM_ENCRYPTION; Type < IKE_TRANSFORM_TYPES; Type++)
    {
        if (!Suite.Transform[Type] && Type != IKE_TRANSFORM_ESN)
            continue;
        if (Type == IKE_TRANSFORM_ESN && ForSa)
            continue;
        Offers[Count].Type = Type;
        Offers[Count].Id = Suite.Transform[Type];
        Offers[Count++].KeyBits = Type == IKE_TRANSFORM_ENCRYPTION ? Suite.KeyBits : 0;
    }
    if (ForSa)
        Sa = SaCreate(&Suite, Suite.Spi, Spi, FALSE, Message->Sa, &Secret, &NonceI, &NonceR);
    else if (AddChild(Ike, Message->Sa, &Suite, NewSpi, FALSE, HaveKey ? &Secret : NULL, &NonceI, &NonceR) != NO_ERROR)
        Fits = FALSE;
    if (!Fits || (ForSa && !Sa))
    {
        DhDelete(&Dh);
        PutNotify(Compose(Ike), N_TEMPORARY_FAILURE, NULL, 0);
        SendReply(Ike, Message);
        return;
    }

    Writer = Compose(Ike);
    IkeBegin(Writer, IKE_PAYLOAD_SA);
    IkePutProposal(Writer, Suite.Proposal, Suite.Protocol, ForSa ? Spi : (PUCHAR)&NewSpi, ForSa ? 8 : 4, Offers, Count, TRUE);
    IkeEnd(Writer);
    PutPayload(Writer, IKE_PAYLOAD_NONCE, Nonce, sizeof(Nonce));
    if (HaveKey)
        PutKey(Writer, &Dh);
    if (!ForSa)
    {
        for (Type = IKE_PAYLOAD_TSI; Type <= IKE_PAYLOAD_TSR; Type++)
        {
            if (Find(Message, Type, &Key))
                PutPayload(Writer, Type, Key.Data, Key.Length);
        }
    }
    SendReply(Ike, Message);
    DhDelete(&Dh);
    SecureZeroMemory(Buffer, sizeof(Buffer));
    if (ForSa)
    {
        ReplaceSa(Ike, Sa);
    }
    else
    {
        /* The old pair goes when the server deletes it */
        ASSERT(!IsListEmpty(&Ike->Children));
        Pair = CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
        ASSERT(Pair->InSpi == NewSpi);
        DBG_UNREFERENCED_LOCAL_VARIABLE(Pair);
    }
}

static
VOID
HandleInformational(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message)
{
    PIKE_WRITER Writer = Compose(Ike);
    IKE_READER Reader;
    IKE_PAYLOAD Payload;
    PESP_PAIR Pair;
    BOOL Close = FALSE;
    ULONG Spis[16], Count = 0, Spi, i;

    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, &Payload))
    {
        if (Payload.Type != IKE_PAYLOAD_DELETE || Payload.Length < 4)
            continue;
        if (Payload.Data[0] == 1)
            Close = TRUE;
        if (Payload.Data[0] != 3 || Payload.Data[1] != 4)
            continue;
        for (i = 4; i + 4 <= Payload.Length; i += 4)
        {
            RtlCopyMemory(&Spi, Payload.Data + i, 4);
            Pair = FindChild(Ike, Spi, FALSE);
            if (!Pair)
                continue;
            if (Count < ARRAYSIZE(Spis))
                Spis[Count++] = Pair->InSpi;
            RemoveChild(Pair);
        }
    }
    if (!Close && Count)
    {
        IkeBegin(Writer, IKE_PAYLOAD_DELETE);
        IkePutNumber(Writer, 0x03040000 | Count, 4);
        IkePut(Writer, Spis, Count * 4);
        IkeEnd(Writer);
    }
    if (FindNotify(Message, N_COOKIE2, &Payload))
        PutNotify(Writer, N_COOKIE2, Payload.Data, Payload.Length);
    SendReply(Ike, Message);

    if (Close && Message->Sa == Ike->Old)
    {
        SaDelete(Ike, Ike->Old);
        Ike->Old = NULL;
    }
    else if (Close)
    {
        Finish(Ike, ERROR_DISCONNECTION);
    }
}

/* Handles a request of the server and what nobody waits for. TRUE leaves an answer to the caller */
static
BOOL
Dispatch(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message)
{
    if (!Message->Response)
    {
        if (Message->Sa->ReceiveId && Message->Id == Message->Sa->ReceiveId - 1)
        {
            SendPackets(Ike, &Message->Sa->Reply);
            return FALSE;
        }
        if (Message->Id != Message->Sa->ReceiveId)
            return FALSE;
        Message->Sa->ReceiveId++;
        if (!WellFormed(Message))
        {
            PutNotify(Compose(Ike), N_INVALID_SYNTAX, NULL, 0);
            SendReply(Ike, Message);
        }
        else if (Message->Exchange == IKE_CREATE_CHILD && Ike->Config.Mtu)
        {
            HandleCreateChild(Ike, Message);
        }
        else if (Message->Exchange == IKE_INFORMATIONAL)
        {
            HandleInformational(Ike, Message);
        }
        else
        {
            PutNotify(Compose(Ike), N_INVALID_SYNTAX, NULL, 0);
            SendReply(Ike, Message);
        }
        return FALSE;
    }
    return Ike->Pending != PendingNone && Message->Sa == Ike->RequestSa && Message->Id == Ike->RequestId && WellFormed(Message);
}

static
VOID
HandleAnswer(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message,
    _In_ IKE_PENDING Pending)
{
    UCHAR Buffer[IKE_MAX_DH];
    CRYPTO_PART NonceI = {Ike->Nonce, sizeof(Ike->Nonce)}, NonceR, Secret;
    IKE_PAYLOAD Payload;
    IKE_SUITE Suite;
    PESP_PAIR Previous;
    PIKE_SA Sa;
    ULONG Error = FindError(Message);

    if (Pending == PendingChild)
    {
        Previous = IsListEmpty(&Ike->Children) ? NULL : CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
        if (Error || !TakeEspChoice(Message, &Suite) || !TakeNonce(Message, &NonceR) ||
            AddChild(Ike, Message->Sa, &Suite, Ike->NewSpi, TRUE, NULL, &NonceI, &NonceR) != NO_ERROR)
        {
            DPRINT1("The server refused new keys: %lu\n", Error);
            if (!Previous && Error != N_TEMPORARY_FAILURE)
                Finish(Ike, ERROR_DISCONNECTION);
            else if (Previous)
                Previous->CreatedAt = GetTickCount64() - Ike->ChildLife * 1000ull + PROBE_TIME;
            return;
        }
        if (Previous)
            StartDelete(Ike, Ike->Sa, Previous, PendingDelete, ANSWER_TIME);
    }
    else if (Pending == PendingSa)
    {
        if (!Error && Find(Message, IKE_PAYLOAD_SA, &Payload) && IkeParseChoice(Payload.Data, Payload.Length, &Suite) &&
            Suite.Protocol == 1 && Suite.SpiLength == 8 && !memcmp(Suite.Transform, Message->Sa->Suite.Transform, sizeof(Suite.Transform)) &&
            Suite.KeyBits == Message->Sa->Suite.KeyBits && TakeNonce(Message, &NonceR) && TakeSecret(&Ike->Dh, Message, Buffer, &Secret))
        {
            Sa = SaCreate(&Suite, Ike->NewSaSpi, Suite.Spi, TRUE, Message->Sa, &Secret, &NonceI, &NonceR);
            SecureZeroMemory(Buffer, sizeof(Buffer));
            if (Sa)
            {
                ReplaceSa(Ike, Sa);
                StartDelete(Ike, Ike->Old, NULL, PendingDelete, ANSWER_TIME);
                return;
            }
        }
        DPRINT1("The server refused a new association: %lu\n", Error);
        Ike->Sa->CreatedAt = GetTickCount64() - Ike->SaLife * 1000ull + PROBE_TIME;
    }
    else if (Pending == PendingMove)
    {
        if (Error)
        {
            DPRINT1("The server refuses the new address: %lu\n", Error);
            Finish(Ike, ERROR_DISCONNECTION);
        }
    }
    else if (Pending == PendingDelete)
    {
        IKE_READER Reader;

        if (Message->Sa == Ike->Old)
        {
            SaDelete(Ike, Ike->Old);
            Ike->Old = NULL;
            return;
        }
        IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
        while (IkeRead(&Reader, &Payload))
        {
            ULONG Spi;

            if (Payload.Type != IKE_PAYLOAD_DELETE || Payload.Length < 8 || Payload.Data[0] != 3)
                continue;
            RtlCopyMemory(&Spi, Payload.Data + 4, 4);
            Previous = FindChild(Ike, Spi, FALSE);
            if (Previous)
                RemoveChild(Previous);
        }
        /* A server that does not name its half has dropped it all the same */
        while (!IsListEmpty(&Ike->Children) && Ike->Children.Flink != Ike->Children.Blink)
            RemoveChild(CONTAINING_RECORD(Ike->Children.Blink, ESP_PAIR, ListEntry));
    }
}

/* One datagram. TRUE with a message in the clear or decrypted */
static
BOOL
ReceiveOne(
    _Inout_ PIKEV2 Ike,
    _Out_ PIKE_MESSAGE Message,
    _Out_ PBOOL Empty)
{
    SOCKADDR_INET From;
    INT FromLength = sizeof(From), Length;
    PUCHAR Data = Ike->Datagram, Inner;
    PIKE_HEADER Header;
    PESP_PAIR Pair;
    ULONG InnerLength, Spi;
    UCHAR Next;

    *Empty = FALSE;
    Length = recvfrom(Ike->Sockets[Ike->Float], (char *)Data, 65535, 0, (struct sockaddr *)&From, &FromLength);
    if (Length == SOCKET_ERROR)
    {
        /* A port that nobody listens on shows up here as well; the time to give up covers it */
        *Empty = WSAGetLastError() != WSAECONNRESET && WSAGetLastError() != WSAENETRESET && WSAGetLastError() != WSAEMSGSIZE;
        return FALSE;
    }
    if (From.si_family != Ike->Server[Ike->Float].si_family ||
        (From.si_family == AF_INET ? From.Ipv4.sin_addr.s_addr != Ike->Server[0].Ipv4.sin_addr.s_addr
                                   : memcmp(&From.Ipv6.sin6_addr, &Ike->Server[0].Ipv6.sin6_addr, 16) != 0))
        return FALSE;

    if (Ike->Float)
    {
        if (Length < 8)
            return FALSE;
        if (Get32(Data))
        {
            RtlCopyMemory(&Spi, Data, 4);
            Pair = FindChild(Ike, Spi, TRUE);
            if (!Pair || !EspUnwrap(Pair, Data, Length, &Inner, &InnerLength, &Next))
                return FALSE;
            Ike->HeardAt = GetTickCount64();
            if (InnerLength >= 20 && ((Next == IPPROTO_IPV4 && Inner[0] >> 4 == 4) || (Next == IPPROTO_IPV6 && Inner[0] >> 4 == 6 && InnerLength >= 40)) &&
                Ike->Connection->Tunnel.WriteBuffer && TunnelQueueWrite(&Ike->Connection->Tunnel, Inner, InnerLength) != NO_ERROR)
                Finish(Ike, ERROR_HARDWARE_FAILURE);
            return FALSE;
        }
        Data += 4;
        Length -= 4;
    }
    Header = (PIKE_HEADER)Data;
    if (Length < IKE_HEADER_SIZE || Header->Version >> 4 != 2 || Get32(Header->Length) != (ULONG)Length)
        return FALSE;
    if (Ike->Float)
        return Unseal(Ike, Data, Length, Message);

    if (Header->Exchange != IKE_SA_INIT || !(Header->Flags & IKE_FLAG_RESPONSE) || memcmp(Header->SpiI, Ike->NewSaSpi, 8))
        return FALSE;
    RtlZeroMemory(Message, sizeof(*Message));
    Message->Exchange = IKE_SA_INIT;
    Message->Response = TRUE;
    Message->First = Header->Next;
    Message->Data = Data + IKE_HEADER_SIZE;
    Message->Length = Length - IKE_HEADER_SIZE;
    return WellFormed(Message);
}

/* Sends the request again when it is time to. FALSE when it is hopeless */
static
BOOL
Retry(
    _Inout_ PIKEV2 Ike,
    _In_ ULONGLONG Now)
{
    if (Ike->Pending == PendingNone)
        return TRUE;
    if (Now >= Ike->GiveUpAt)
    {
        /* A server that knows of moves keeps the tunnel, too, while this side has no network */
        if (!Ike->Mobike || !Ike->Config.Mtu || Ike->Pending == PendingExchange ||
            Now - Ike->HeardAt >= Ike->Connection->Dial.OutageTime * 1000ull)
            return FALSE;
        Ike->GiveUpAt = Now + ANSWER_TIME;
    }
    if (Now >= Ike->RetryAt)
    {
        Ike->Tries++;
        Ike->RetryAt = Now + (1000ull << min(Ike->Tries, 4));
        SendPackets(Ike, &Ike->Request);
    }
    return TRUE;
}

/* Waits for the answer to the request that was sent */
static
DWORD
Await(
    _Inout_ PIKEV2 Ike,
    _Out_ PIKE_MESSAGE Message,
    _In_ BOOL Leaving)
{
    HANDLE Handles[2] = {Ike->Event, Ike->Connection->Stop};
    WSANETWORKEVENTS Events;
    ULONGLONG Now;
    BOOL Empty;

    ASSERT(Ike->Pending == PendingExchange);
    while (!Ike->Done)
    {
        if (ReceiveOne(Ike, Message, &Empty) && (!Ike->Float || Dispatch(Ike, Message)))
        {
            Ike->Pending = PendingNone;
            return NO_ERROR;
        }
        if (!Empty)
            continue;
        Now = GetTickCount64();
        if (!Retry(Ike, Now))
        {
            Ike->Pending = PendingNone;
            return ERROR_DISCONNECTION;
        }
        switch (WaitForMultipleObjects(Leaving ? 1 : 2, Handles, FALSE, (DWORD)(min(Ike->RetryAt, Ike->GiveUpAt) - Now)))
        {
            case WAIT_OBJECT_0:
                WSAEnumNetworkEvents(Ike->Sockets[Ike->Float], Ike->Event, &Events);
                break;
            case WAIT_OBJECT_0 + 1:
                Ike->Pending = PendingNone;
                return ERROR_USER_DISCONNECTION;
        }
    }
    return Ike->Error;
}

static
DWORD
Exchange(
    _Inout_ PIKEV2 Ike,
    _In_ UCHAR Type,
    _Out_ PIKE_MESSAGE Message)
{
    SendRequest(Ike, Ike->Sa, Type, PendingExchange, ANSWER_TIME);
    return Ike->Done ? Ike->Error : Await(Ike, Message, FALSE);
}

/* The first exchange */

static
BOOL
AddressHash(
    _In_reads_(8) const UCHAR *SpiI,
    _In_reads_(8) const UCHAR *SpiR,
    _In_ const SOCKADDR_INET *Address,
    _Out_writes_(20) PUCHAR Hash)
{
    UCHAR Data[16 + 16 + 2];
    ULONG Length = Address->si_family == AF_INET ? 4 : 16;
    BCRYPT_ALG_HANDLE Algorithm;
    NTSTATUS Status;

    RtlCopyMemory(Data, SpiI, 8);
    RtlCopyMemory(Data + 8, SpiR, 8);
    RtlCopyMemory(Data + 16, Length == 4 ? (const VOID *)&Address->Ipv4.sin_addr : &Address->Ipv6.sin6_addr, Length);
    RtlCopyMemory(Data + 16 + Length, &Address->Ipv4.sin_port, 2);
    Status = BCryptOpenAlgorithmProvider(&Algorithm, BCRYPT_SHA1_ALGORITHM, NULL, 0);
    if (!BCRYPT_SUCCESS(Status))
        return FALSE;
    Status = BCryptHash(Algorithm, NULL, 0, Data, 18 + Length, Hash, 20);
    BCryptCloseAlgorithmProvider(Algorithm, 0);
    return BCRYPT_SUCCESS(Status);
}

static
DWORD
Init(
    _Inout_ PIKEV2 Ike,
    _In_ const SOCKADDR_INET *Local)
{
    static const UCHAR Hashes[] = {0, 2, 0, 3, 0, 4}, NoSpi[8];
    UCHAR Cookie[64], Hash[20], Buffer[IKE_MAX_DH];
    ULONG CookieLength = 0, Group = 14, Tries, Length, Type, i;
    CRYPTO_PART Secret, NonceI = {Ike->Nonce, sizeof(Ike->Nonce)}, NonceR = {Ike->ServerNonce, 0};
    SOCKADDR_INET Address;
    IKE_MESSAGE Message;
    IKE_PAYLOAD Payload;
    PIKE_WRITER Writer;
    PIKE_HEADER Header;
    IKE_SUITE Suite;
    ULONG Behind = 0;
    DWORD Error;

    CryptoRandom(Ike->NewSaSpi, sizeof(Ike->NewSaSpi));
    CryptoRandom(Ike->Nonce, sizeof(Ike->Nonce));
    Error = DhCreate(&Ike->Dh, Group);
    for (Tries = 0; Error == NO_ERROR; Tries++)
    {
        Writer = Compose(Ike);
        if (CookieLength)
            PutNotify(Writer, N_COOKIE, Cookie, CookieLength);
        IkeBegin(Writer, IKE_PAYLOAD_SA);
        IkePutProposal(Writer, 1, 1, NULL, 0, IkeOffers, ARRAYSIZE(IkeOffers), FALSE);
        IkePutProposal(Writer, 2, 1, NULL, 0, IkeGcmOffers, ARRAYSIZE(IkeGcmOffers), TRUE);
        IkeEnd(Writer);
        PutKey(Writer, &Ike->Dh);
        PutPayload(Writer, IKE_PAYLOAD_NONCE, Ike->Nonce, sizeof(Ike->Nonce));
        PutNotify(Writer, N_FRAGMENTATION, NULL, 0);
        PutNotify(Writer, N_SIGNATURE_HASHES, Hashes, sizeof(Hashes));
        /* A hash of nothing: the server takes this side to be behind a NAT and sends ESP in UDP, the only kind a program can receive */
        CryptoRandom(Hash, sizeof(Hash));
        PutNotify(Writer, N_NAT_SOURCE, Hash, sizeof(Hash));
        if (!AddressHash(Ike->NewSaSpi, NoSpi, &Ike->Server[0], Hash))
            return ERROR_AUTH_INTERNAL;
        PutNotify(Writer, N_NAT_DESTINATION, Hash, sizeof(Hash));
        if (Writer->Overflow)
            return ERROR_AUTH_INTERNAL;

        Length = IKE_HEADER_SIZE + Writer->Used;
        Header = (PIKE_HEADER)(Ike->Request.Buffer + 4);
        Put32(Ike->Request.Buffer, 0);
        RtlZeroMemory(Header, sizeof(*Header));
        RtlCopyMemory(Header->SpiI, Ike->NewSaSpi, 8);
        Header->Next = Ike->First;
        Header->Version = 0x20;
        Header->Exchange = IKE_SA_INIT;
        Header->Flags = IKE_FLAG_INITIATOR;
        Put32(Header->Length, Length);
        RtlCopyMemory(Header + 1, Ike->Plain, Writer->Used);
        Ike->Request.Count = 1;
        Ike->Request.Offset[0] = 0;
        Ike->Request.Offset[1] = 4 + Length;
        Ike->Pending = PendingExchange;
        Ike->Tries = 0;
        Ike->RetryAt = GetTickCount64() + 1000;
        Ike->GiveUpAt = GetTickCount64() + INIT_TIME;
        SendPackets(Ike, &Ike->Request);
        Error = Await(Ike, &Message, FALSE);
        if (Error != NO_ERROR)
            return Error;

        if (Tries < 4 && FindNotify(&Message, N_COOKIE, &Payload) && Payload.Length && Payload.Length <= sizeof(Cookie))
        {
            CookieLength = Payload.Length;
            RtlCopyMemory(Cookie, Payload.Data, CookieLength);
            continue;
        }
        if (Tries < 4 && FindNotify(&Message, N_INVALID_KE_PAYLOAD, &Payload) && Payload.Length == 2)
        {
            Type = Get16(Payload.Data);
            if (Type == Group || (Type != 2 && Type != 14 && Type != 19 && Type != 20))
                return ERROR_DISCONNECTION;
            Group = Type;
            DhDelete(&Ike->Dh);
            Error = DhCreate(&Ike->Dh, Group);
            continue;
        }
        break;
    }
    if (Error != NO_ERROR)
        return Error;
    if (FindError(&Message) || !Find(&Message, IKE_PAYLOAD_SA, &Payload) || !IkeParseChoice(Payload.Data, Payload.Length, &Suite) ||
        Suite.Protocol != 1 || !IkeSuiteSupported(&Suite) || Suite.Transform[IKE_TRANSFORM_GROUP] != Group ||
        (!IkeOffered(&Suite, IkeOffers, ARRAYSIZE(IkeOffers)) && !IkeOffered(&Suite, IkeGcmOffers, ARRAYSIZE(IkeGcmOffers))) ||
        !TakeNonce(&Message, &NonceR) || !TakeSecret(&Ike->Dh, &Message, Buffer, &Secret))
    {
        DPRINT1("The server took no proposal: %lu\n", FindError(&Message));
        return ERROR_DISCONNECTION;
    }
    if (!FindNotify(&Message, N_NAT_SOURCE, &Payload))
    {
        /* TODO: ESP without UDP, for servers that know nothing of NAT */
        DPRINT1("The server cannot send ESP in UDP\n");
        return ERROR_DISCONNECTION;
    }

    Header = (PIKE_HEADER)(Message.Data - IKE_HEADER_SIZE);
    Ike->Fragments = FindNotify(&Message, N_FRAGMENTATION, &Payload);
    if (FindNotify(&Message, N_SIGNATURE_HASHES, &Payload))
    {
        for (i = 0; i + 2 <= Payload.Length; i += 2)
            Ike->Sha2 |= Get16(Payload.Data + i) == 2;
    }
    if (FindNotify(&Message, N_NAT_SOURCE, &Payload) && Payload.Length == 20 &&
        AddressHash(Header->SpiI, Header->SpiR, &Ike->Server[0], Hash) && memcmp(Hash, Payload.Data, 20))
        Behind |= RASIKEv2_FLAGS_SERVERBEHIND_NAT;
    Address = *Local;
    Address.Ipv4.sin_port = htons(500);
    if (FindNotify(&Message, N_NAT_DESTINATION, &Payload) && Payload.Length == 20 &&
        AddressHash(Header->SpiI, Header->SpiR, &Address, Hash) && memcmp(Hash, Payload.Data, 20))
        Behind |= RASIKEv2_FLAGS_BEHIND_NAT;
    Ike->Connection->Status.LcpOptions = Behind;

    /* Both messages are signed later on */
    Ike->InitRequestLength = Ike->Request.Offset[1] - 4;
    Ike->InitRequest = malloc(Ike->InitRequestLength);
    Ike->InitReplyLength = Message.Length + IKE_HEADER_SIZE;
    Ike->InitReply = malloc(Ike->InitReplyLength);
    if (!Ike->InitRequest || !Ike->InitReply)
        return ERROR_NOT_ENOUGH_MEMORY;
    RtlCopyMemory(Ike->InitRequest, Ike->Request.Buffer + 4, Ike->InitRequestLength);
    RtlCopyMemory(Ike->InitReply, Header, Ike->InitReplyLength);
    Ike->ServerNonceLength = NonceR.Length;
    RtlCopyMemory(Ike->ServerNonce, NonceR.Data, NonceR.Length);

    Ike->Sa = SaCreate(&Suite, Header->SpiI, Header->SpiR, TRUE, NULL, &Secret, &NonceI, &NonceR);
    SecureZeroMemory(Buffer, sizeof(Buffer));
    DhDelete(&Ike->Dh);
    if (!Ike->Sa)
        return ERROR_AUTH_INTERNAL;
    Ike->Sa->SendId = 1;
    Ike->Float = TRUE;
    return NO_ERROR;
}

/* Who is who */

/* What each side signs: its first message, the nonce of the other and a hash of its name */
static
DWORD
SignedParts(
    _In_ PIKEV2 Ike,
    _In_ BOOL Server,
    _In_reads_(IdLength) const UCHAR *Id,
    _In_ ULONG IdLength,
    _Out_writes_(IKE_MAX_HASH) PUCHAR IdHash,
    _Out_writes_(3) CRYPTO_PART *Parts)
{
    USHORT Prf = Ike->Sa->Suite.Transform[IKE_TRANSFORM_PRF];
    CRYPTO_PART Name = {Id, IdLength};

    Parts[0].Data = Server ? Ike->InitReply : Ike->InitRequest;
    Parts[0].Length = Server ? Ike->InitReplyLength : Ike->InitRequestLength;
    Parts[1].Data = Server ? Ike->Nonce : Ike->ServerNonce;
    Parts[1].Length = Server ? sizeof(Ike->Nonce) : Ike->ServerNonceLength;
    Parts[2].Data = IdHash;
    Parts[2].Length = PrfLength(Prf);
    return CryptoHmac(PrfHash(Prf), Server ? Ike->Sa->SkPr : Ike->Sa->SkPi, PrfLength(Prf), &Name, 1, IdHash, PrfLength(Prf));
}

static
DWORD
SharedKeyAuth(
    _In_ PIKEV2 Ike,
    _In_reads_(KeyLength) const VOID *Key,
    _In_ ULONG KeyLength,
    _In_ const CRYPTO_PART *Parts,
    _Out_writes_(IKE_MAX_HASH) PUCHAR Auth)
{
    static const CHAR Pad[] = "Key Pad for IKEv2";
    USHORT Prf = Ike->Sa->Suite.Transform[IKE_TRANSFORM_PRF];
    CRYPTO_PART PadPart = {Pad, sizeof(Pad) - 1};
    UCHAR Padded[IKE_MAX_HASH];
    DWORD Error;

    Error = CryptoHmac(PrfHash(Prf), Key, KeyLength, &PadPart, 1, Padded, PrfLength(Prf));
    if (Error == NO_ERROR)
        Error = CryptoHmac(PrfHash(Prf), Padded, PrfLength(Prf), Parts, 3, Auth, PrfLength(Prf));
    SecureZeroMemory(Padded, sizeof(Padded));
    return Error;
}

static
BOOL
CheckSharedKey(
    _In_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message,
    _In_reads_(KeyLength) const VOID *Key,
    _In_ ULONG KeyLength,
    _In_ const CRYPTO_PART *Parts)
{
    ULONG Length = PrfLength(Ike->Sa->Suite.Transform[IKE_TRANSFORM_PRF]), i;
    UCHAR Auth[IKE_MAX_HASH], Difference = 0;
    IKE_PAYLOAD Payload;

    if (!Find(Message, IKE_PAYLOAD_AUTH, &Payload) || Payload.Length != 4 + Length || Payload.Data[0] != AUTH_SHARED_KEY ||
        SharedKeyAuth(Ike, Key, KeyLength, Parts, Auth) != NO_ERROR)
        return FALSE;
    for (i = 0; i < Length; i++)
        Difference |= Auth[i] ^ Payload.Data[4 + i];
    return !Difference;
}

/* The two numbers of a DER signature, each filled up to Size */
static
BOOL
UnpackSignature(
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _In_ ULONG Size,
    _Out_writes_(2 * Size) PUCHAR Raw)
{
    ULONG i, Part;

    if (Length < 3 || Data[0] != 0x30)
        return FALSE;
    i = Data[1] == 0x81 ? 3 : 2;
    if (Data[i - 1] != Length - i)
        return FALSE;
    Data += i;
    Length -= i;
    RtlZeroMemory(Raw, 2 * Size);
    for (i = 0; i < 2; i++)
    {
        if (Length < 2 || Data[0] != 2 || Data[1] > Length - 2)
            return FALSE;
        Part = Data[1];
        Data += 2;
        Length -= 2 + Part;
        for (; Part && !*Data; Part--)
            Data++;
        if (Part > Size)
            return FALSE;
        RtlCopyMemory(Raw + (i + 1) * Size - Part, Data, Part);
        Data += Part;
    }
    return Length == 0;
}

/* AlgorithmIdentifiers of RFC 7427, appendix A */
typedef struct _SIGNATURE_KIND
{
    PCWSTR Hash;
    UCHAR HashLength;
    UCHAR Padding;              /* BCRYPT_PAD_*, zero for ECDSA */
    UCHAR Length;
    UCHAR Der[15];
} SIGNATURE_KIND;

static const SIGNATURE_KIND SignatureKinds[] =
{
    {BCRYPT_SHA256_ALGORITHM, 32, BCRYPT_PAD_PKCS1, 15, {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0B, 0x05, 0x00}},
    {BCRYPT_SHA384_ALGORITHM, 48, BCRYPT_PAD_PKCS1, 15, {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0C, 0x05, 0x00}},
    {BCRYPT_SHA512_ALGORITHM, 64, BCRYPT_PAD_PKCS1, 15, {0x30, 0x0D, 0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0D, 0x05, 0x00}},
    {BCRYPT_SHA256_ALGORITHM, 32, 0, 12, {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02}},
    {BCRYPT_SHA384_ALGORITHM, 48, 0, 12, {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x03}},
    {BCRYPT_SHA512_ALGORITHM, 64, 0, 12, {0x30, 0x0A, 0x06, 0x08, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x04}},
};

/* The start of the parameters of RSASSA-PSS: the OID, then a SEQUENCE that names the hash */
static const UCHAR PssOid[] = {0x06, 0x09, 0x2A, 0x86, 0x48, 0x86, 0xF7, 0x0D, 0x01, 0x01, 0x0A};
static const UCHAR ShaOid[] = {0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02};

static
BOOL
CheckSignature(
    _In_ PCCERT_CONTEXT Certificate,
    _In_ const IKE_PAYLOAD *Auth,
    _In_ const CRYPTO_PART *Parts)
{
    const UCHAR *Signature = Auth->Data + 4;
    ULONG Length = Auth->Length - 4, Padding = BCRYPT_PAD_PKCS1, HashLength = 20, Size, i, j;
    PCWSTR Hash = BCRYPT_SHA1_ALGORITHM;
    BCRYPT_PKCS1_PADDING_INFO Pkcs1;
    BCRYPT_PSS_PADDING_INFO Pss;
    BCRYPT_KEY_HANDLE Key;
    UCHAR Digest[IKE_MAX_HASH], Raw[2 * 66];
    BOOL Der = FALSE, Good;

    if (Auth->Data[0] == AUTH_SIGNATURE)
    {
        const UCHAR *Name = Signature + 1;
        ULONG NameLength = Length ? Signature[0] : 0;

        if (!Length || NameLength > Length - 1)
            return FALSE;
        Signature += 1 + NameLength;
        Length -= 1 + NameLength;
        Hash = NULL;
        for (i = 0; i < ARRAYSIZE(SignatureKinds); i++)
        {
            if (NameLength != SignatureKinds[i].Length || memcmp(Name, SignatureKinds[i].Der, NameLength))
                continue;
            Hash = SignatureKinds[i].Hash;
            HashLength = SignatureKinds[i].HashLength;
            Padding = SignatureKinds[i].Padding;
            Der = !Padding;
        }
        if (!Hash && NameLength > 13 && !memcmp(Name + 2, PssOid, sizeof(PssOid)))
        {
            for (i = 13; i + sizeof(ShaOid) < NameLength && !Hash; i++)
            {
                if (memcmp(Name + i, ShaOid, sizeof(ShaOid)))
                    continue;
                j = Name[i + sizeof(ShaOid)];
                if (j < 1 || j > 3)
                    return FALSE;
                Hash = SignatureKinds[j - 1].Hash;
                HashLength = SignatureKinds[j - 1].HashLength;
                Padding = BCRYPT_PAD_PSS;
            }
        }
        if (!Hash)
            return FALSE;
    }
    else if (Auth->Data[0] >= AUTH_ECDSA_256 && Auth->Data[0] <= AUTH_ECDSA_521)
    {
        i = Auth->Data[0] - AUTH_ECDSA_256;
        Hash = SignatureKinds[i].Hash;
        HashLength = SignatureKinds[i].HashLength;
        Padding = 0;
    }
    else if (Auth->Data[0] != AUTH_RSA)
    {
        return FALSE;
    }

    if (CryptoHash(Hash, Parts, 3, Digest, HashLength) != NO_ERROR ||
        !CryptImportPublicKeyInfoEx2(X509_ASN_ENCODING, &Certificate->pCertInfo->SubjectPublicKeyInfo, 0, NULL, &Key))
        return FALSE;
    if (Padding)
    {
        Pkcs1.pszAlgId = Hash;
        Pss.pszAlgId = Hash;
        Pss.cbSalt = HashLength;
        Good = BCRYPT_SUCCESS(BCryptVerifySignature(Key, Padding == BCRYPT_PAD_PSS ? (PVOID)&Pss : &Pkcs1, Digest, HashLength, (PUCHAR)Signature, Length, Padding));
    }
    else
    {
        Good = TRUE;
        if (Der)
        {
            Good = BCRYPT_SUCCESS(BCryptGetProperty(Key, BCRYPT_KEY_STRENGTH, (PUCHAR)&Size, sizeof(Size), &i, 0)) && Size <= 521;
            Size = Good ? (Size + 7) / 8 : 0;
            Good = Good && UnpackSignature(Signature, Length, Size, Raw);
            Signature = Raw;
            Length = 2 * Size;
        }
        Good = Good && BCRYPT_SUCCESS(BCryptVerifySignature(Key, NULL, Digest, HashLength, (PUCHAR)Signature, Length, 0));
    }
    BCryptDestroyKey(Key);
    return Good;
}

static
DWORD
CheckServer(
    _In_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message,
    _In_ const CRYPTO_PART *Parts,
    _In_ PCWSTR Host)
{
    PCCERT_CONTEXT Leaf = NULL;
    IKE_READER Reader;
    IKE_PAYLOAD Payload, Auth;
    HCERTSTORE Store;
    DWORD Error;

    if (!Find(Message, IKE_PAYLOAD_AUTH, &Auth) || Auth.Length <= 4)
        return ERROR_IPSEC_IKE_AUTH_FAIL;
    Store = CertOpenStore(CERT_STORE_PROV_MEMORY, 0, 0, CERT_STORE_CREATE_NEW_FLAG, NULL);
    if (!Store)
        return ERROR_NOT_ENOUGH_MEMORY;
    IkeReaderInitialize(&Reader, Message->First, Message->Data, Message->Length);
    while (IkeRead(&Reader, &Payload))
    {
        /* X.509 certificates; the one that signs comes first */
        if (Payload.Type == IKE_PAYLOAD_CERT && Payload.Length > 1 && Payload.Data[0] == 4)
            CertAddEncodedCertificateToStore(Store, X509_ASN_ENCODING, Payload.Data + 1, Payload.Length - 1, CERT_STORE_ADD_ALWAYS, Leaf ? NULL : &Leaf);
    }
    if (!Leaf)
        Error = ERROR_IPSEC_IKE_NO_CERT;
    else if (!CheckSignature(Leaf, &Auth, Parts))
        Error = ERROR_IPSEC_IKE_AUTH_FAIL;
    else
        Error = CertificateCheck(Leaf, Host, FALSE);
    if (Leaf)
        CertFreeCertificateContext(Leaf);
    CertCloseStore(Store, 0);
    return Error;
}

/* The hashes of the keys of the roots, so that the server knows which of its certificates to send */
static
VOID
PutRoots(
    _Inout_ PIKE_WRITER Writer)
{
    HCERTSTORE Store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"Root");
    PCCERT_CONTEXT Certificate = NULL;
    UCHAR Hash[20];
    DWORD Size;

    IkeBegin(Writer, IKE_PAYLOAD_CERTREQ);
    IkePutNumber(Writer, 4, 1);
    while (Store && (Certificate = CertEnumCertificatesInStore(Store, Certificate)))
    {
        Size = sizeof(Hash);
        if (CryptHashPublicKeyInfo(0, CALG_SHA1, 0, X509_ASN_ENCODING, &Certificate->pCertInfo->SubjectPublicKeyInfo, Hash, &Size))
            IkePut(Writer, Hash, sizeof(Hash));
    }
    IkeEnd(Writer);
    if (Store)
        CertCloseStore(Store, 0);
}

typedef struct _ROOTS
{
    const UCHAR *Hashes;
    ULONG Length;
} ROOTS;

static
BOOL
KnownRoot(
    PVOID Context,
    PCCERT_CONTEXT Issuer)
{
    const ROOTS *Roots = Context;
    DWORD Size = 20;
    UCHAR Hash[20];
    ULONG i;

    if (!CryptHashPublicKeyInfo(0, CALG_SHA1, 0, X509_ASN_ENCODING, &Issuer->pCertInfo->SubjectPublicKeyInfo, Hash, &Size))
        return FALSE;
    for (i = 0; i + 20 <= Roots->Length; i += 20)
    {
        if (!memcmp(Roots->Hashes + i, Hash, 20))
            return TRUE;
    }
    return FALSE;
}

/* RSA with SHA-1, which every server takes, or with SHA-256 for those that say they can */
static
DWORD
PutMachineSignature(
    _In_ PIKEV2 Ike,
    _In_ PCCERT_CONTEXT Certificate,
    _In_ const CRYPTO_PART *Parts)
{
    const SIGNATURE_KIND *Kind = &SignatureKinds[0];
    PCWSTR Hash = Ike->Sha2 ? BCRYPT_SHA256_ALGORITHM : BCRYPT_SHA1_ALGORITHM;
    ULONG HashLength = Ike->Sha2 ? 32 : 20, Size;
    UCHAR Digest[IKE_MAX_HASH], Signature[MACHINE_MAX_SIGNATURE];
    DWORD Error;

    Error = CryptoHash(Hash, Parts, 3, Digest, HashLength);
    if (Error == NO_ERROR)
        Error = MachineSign(Certificate, Hash, Digest, HashLength, Signature, &Size);
    if (Error != NO_ERROR)
        return Error;
    IkeBegin(&Ike->Writer, IKE_PAYLOAD_AUTH);
    IkePutNumber(&Ike->Writer, (ULONG)(Ike->Sha2 ? AUTH_SIGNATURE : AUTH_RSA) << 24, 4);
    if (Ike->Sha2)
    {
        IkePutNumber(&Ike->Writer, Kind->Length, 1);
        IkePut(&Ike->Writer, Kind->Der, Kind->Length);
    }
    IkePut(&Ike->Writer, Signature, Size);
    IkeEnd(&Ike->Writer);
    return NO_ERROR;
}

static
VOID
TakeConfiguration(
    _Inout_ PIKEV2 Ike,
    _In_ const IKE_MESSAGE *Message)
{
    TUNNEL_CONFIG *Config = &Ike->Config;
    const RASRPC_DIAL *Dial = &Ike->Connection->Dial;
    ULONG Dns = 0, Dns6 = 0, Offset, Type, Length;
    const UCHAR *Data;
    IKE_PAYLOAD Payload;

    if (!Find(Message, IKE_PAYLOAD_CP, &Payload) || Payload.Length < 4 || Payload.Data[0] != 2)
        return;
    for (Offset = 4; Offset + 4 <= Payload.Length; Offset += 4 + Length)
    {
        Type = Get16(Payload.Data + Offset) & 0x7FFF;
        Length = Get16(Payload.Data + Offset + 2);
        Data = Payload.Data + Offset + 4;
        if (Length > Payload.Length - Offset - 4)
            return;
        if (Type == CP_ADDRESS && Length == 4 && !Config->Ipv4 && Get32(Data))
        {
            Config->Ipv4 = TRUE;
            RtlCopyMemory(&Config->Address, Data, 4);
        }
        else if (Type == CP_DNS && Length == 4 && Dns < ARRAYSIZE(Config->Dns))
        {
            RtlCopyMemory(&Config->Dns[Dns++], Data, 4);
        }
        else if (Type == CP_SERVER && Length == 4)
        {
            RtlCopyMemory(&Ike->PeerAddress, Data, 4);
        }
        else if (Type == CP_ADDRESS6 && Length >= 16 && !Config->Ipv6)
        {
            Config->Ipv6 = TRUE;
            RtlCopyMemory(&Config->Address6, Data, 16);
            RtlCopyMemory(&Ike->PeerAddress6, Data, 8);
            Config->LinkLocal.s6_addr[0] = 0xFE;
            Config->LinkLocal.s6_addr[1] = 0x80;
            RtlCopyMemory(Config->LinkLocal.s6_addr + 8, Data + 8, 8);
        }
        else if (Type == CP_DNS6 && Length == 16 && Dns6 < ARRAYSIZE(Config->Dns6))
        {
            RtlCopyMemory(&Config->Dns6[Dns6++], Data, 16);
        }
        else if (Type == CP_SERVER6 && Length == 16)
        {
            RtlCopyMemory(&Ike->PeerAddress6, Data, 16);
        }
    }
    if (Dial->Dns[0])
        RtlCopyMemory(Config->Dns, Dial->Dns, sizeof(Config->Dns));
}

static
DWORD
Authenticate(
    _Inout_ PIKEV2 Ike,
    _In_ const SOCKADDR_INET *Local,
    _In_ PCWSTR Host)
{
    static const USHORT Attributes[] = {CP_ADDRESS, CP_DNS, CP_NBNS, CP_SERVER, CP_ADDRESS6, CP_DNS6, CP_SERVER6};
    PCONNECTION Connection = Ike->Connection;
    RASRPC_DIAL *Dial = &Connection->Dial;
    BOOL SharedKey = (Dial->Options2 & RASEO2_UsePreSharedKeyForIkev2Initiator) && Dial->PreSharedKey[0], Eap;
    BOOL Machine = !SharedKey && !(Dial->Options & RASEO_RequireEAP) && (Dial->Options2 & RASEO2_RequireMachineCertificates);
    PIKE_WRITER Writer;
    EAP_CLIENT Client;
    CRYPTO_PART Mine[3], Theirs[3], NonceI = {Ike->Nonce, sizeof(Ike->Nonce)}, NonceR = {Ike->ServerNonce, Ike->ServerNonceLength};
    UCHAR MyIdHash[IKE_MAX_HASH], TheirIdHash[IKE_MAX_HASH], Auth[IKE_MAX_HASH], Id[20] = {0}, Reply[5 + 54 + 2 * PPP_MAX_USER + 2];
    CHAR Key[3 * 257];
    ULONG IdLength, Length, Rounds, KeyLength = 0, ChildSpi, i;
    PCCERT_CONTEXT Certificate = NULL;
    ROOTS Roots;
    IKE_MESSAGE Message;
    IKE_PAYLOAD Payload;
    IKE_SUITE Suite;
    DWORD Error;

    Eap = !SharedKey && !Machine;
    Ike->AuthMethod = Eap ? RASIKEv2_AUTH_EAP : Machine ? RASIKEv2_AUTH_MACHINECERTIFICATES : RASIKEv2_AUTH_PSK;
    IdLength = Local->si_family == AF_INET ? 8 : 20;
    Id[0] = Local->si_family == AF_INET ? 1 : 5;
    RtlCopyMemory(Id + 4, Local->si_family == AF_INET ? (const VOID *)&Local->Ipv4.sin_addr : &Local->Ipv6.sin6_addr, IdLength - 4);
    Error = SignedParts(Ike, FALSE, Id, IdLength, MyIdHash, Mine);
    if (Error != NO_ERROR)
        return Error;
    if (SharedKey)
        KeyLength = WideCharToMultiByte(CP_UTF8, 0, Dial->PreSharedKey, -1, Key, sizeof(Key), NULL, NULL) - 1;

    Writer = Compose(Ike);
    if (Machine)
    {
        /* Which roots the server trusts came with its first answer, in the clear */
        Message.First = ((PIKE_HEADER)Ike->InitReply)->Next;
        Message.Data = Ike->InitReply + IKE_HEADER_SIZE;
        Message.Length = Ike->InitReplyLength - IKE_HEADER_SIZE;
        if (Find(&Message, IKE_PAYLOAD_CERTREQ, &Payload) && Payload.Length > 20 && Payload.Data[0] == 4)
        {
            Roots.Hashes = Payload.Data + 1;
            Roots.Length = Payload.Length - 1;
            Certificate = MachineCertificate(KnownRoot, &Roots);
        }
        else
        {
            Certificate = MachineCertificate(NULL, NULL);
        }
        if (!Certificate)
            return ERROR_IPSEC_IKE_NO_CERT;
        /* A certificate goes with its own subject as the name */
        IdLength = 4 + Certificate->pCertInfo->Subject.cbData;
        IkeBegin(Writer, IKE_PAYLOAD_IDI);
        IkePutNumber(Writer, 9u << 24, 4);
        IkePut(Writer, Certificate->pCertInfo->Subject.pbData, Certificate->pCertInfo->Subject.cbData);
        IkeEnd(Writer);
        if (Writer->Overflow)
            Error = ERROR_AUTH_INTERNAL;
        else
            Error = SignedParts(Ike, FALSE, Ike->Plain + 4, IdLength, MyIdHash, Mine);
        IkeBegin(Writer, IKE_PAYLOAD_CERT);
        IkePutNumber(Writer, 4, 1);
        IkePut(Writer, Certificate->pbCertEncoded, Certificate->cbCertEncoded);
        IkeEnd(Writer);
    }
    else
    {
        PutPayload(Writer, IKE_PAYLOAD_IDI, Id, IdLength);
    }
    if (!SharedKey)
        PutRoots(Writer);
    if (Machine && Error == NO_ERROR)
        Error = PutMachineSignature(Ike, Certificate, Mine);
    if (Certificate)
        CertFreeCertificateContext(Certificate);
    if (SharedKey && Error == NO_ERROR)
    {
        Error = SharedKeyAuth(Ike, Key, KeyLength, Mine, Auth);
        IkeBegin(Writer, IKE_PAYLOAD_AUTH);
        IkePutNumber(Writer, (ULONG)AUTH_SHARED_KEY << 24, 4);
        IkePut(Writer, Auth, PrfLength(Ike->Sa->Suite.Transform[IKE_TRANSFORM_PRF]));
        IkeEnd(Writer);
    }
    if (Error != NO_ERROR)
        return Error;
    if (!(Dial->Options2 & RASEO2_DisableMobility))
        PutNotify(Writer, N_MOBIKE_SUPPORTED, NULL, 0);
    IkeBegin(Writer, IKE_PAYLOAD_CP);
    IkePutNumber(Writer, 1u << 24, 4);
    for (i = 0; i < ARRAYSIZE(Attributes); i++)
        IkePutNumber(Writer, (ULONG)Attributes[i] << 16, 4);
    IkeEnd(Writer);
    PutEspOffer(Ike);
    ChildSpi = Ike->NewSpi;
    PutSelectors(Writer, IKE_PAYLOAD_TSI, Dial->Protocols);
    PutSelectors(Writer, IKE_PAYLOAD_TSR, Dial->Protocols);
    Error = Exchange(Ike, IKE_AUTH, &Message);
    if (Error != NO_ERROR)
        return Error;

    if (FindError(&Message) || !Find(&Message, IKE_PAYLOAD_IDR, &Payload) || Payload.Length < 4)
    {
        DPRINT1("The server refused this computer: %lu\n", FindError(&Message));
        return ERROR_IPSEC_IKE_AUTH_FAIL;
    }
    Error = SignedParts(Ike, TRUE, Payload.Data, Payload.Length, TheirIdHash, Theirs);
    if (Error == NO_ERROR && SharedKey)
        Error = CheckSharedKey(Ike, &Message, Key, KeyLength, Theirs) ? NO_ERROR : ERROR_IPSEC_IKE_AUTH_FAIL;
    else if (Error == NO_ERROR)
        Error = CheckServer(Ike, &Message, Theirs, Host);
    SecureZeroMemory(Key, sizeof(Key));
    if (Error != NO_ERROR)
    {
        DPRINT1("The server could not prove who it is: 0x%lx\n", Error);
        return Error;
    }

    if (Eap)
    {
        ConnectionPreparePpp(Connection);
        EapInitialize(&Client, &Connection->Ppp.Credentials);
        Error = ERROR_IPSEC_IKE_AUTH_FAIL;
        for (Rounds = 0; Rounds < 32; Rounds++)
        {
            if (FindError(&Message) || !Find(&Message, IKE_PAYLOAD_EAP, &Payload) || Payload.Length < 4)
                break;
            if (Payload.Data[0] == 3)
            {
                Error = Client.Verified ? NO_ERROR : ERROR_UNABLE_TO_AUTHENTICATE_SERVER;
                break;
            }
            Length = Payload.Data[0] == 1 ? EapReceive(&Client, Payload.Data, Payload.Length, Reply, sizeof(Reply), CryptoRandom) : 0;
            if (!Length)
                break;
            PutPayload(Compose(Ike), IKE_PAYLOAD_EAP, Reply, Length);
            Error = Exchange(Ike, IKE_AUTH, &Message);
            if (Error != NO_ERROR)
                break;
            Error = ERROR_IPSEC_IKE_AUTH_FAIL;
        }
        if (Client.Error)
            Error = Client.Error;
        if (Error == NO_ERROR)
        {
            Writer = Compose(Ike);
            Error = SharedKeyAuth(Ike, Client.Msk, sizeof(Client.Msk), Mine, Auth);
            IkeBegin(Writer, IKE_PAYLOAD_AUTH);
            IkePutNumber(Writer, (ULONG)AUTH_SHARED_KEY << 24, 4);
            IkePut(Writer, Auth, PrfLength(Ike->Sa->Suite.Transform[IKE_TRANSFORM_PRF]));
            IkeEnd(Writer);
        }
        if (Error == NO_ERROR)
            Error = Exchange(Ike, IKE_AUTH, &Message);
        if (Error == NO_ERROR && (FindError(&Message) || !CheckSharedKey(Ike, &Message, Client.Msk, sizeof(Client.Msk), Theirs)))
            Error = ERROR_IPSEC_IKE_AUTH_FAIL;
        SecureZeroMemory(&Client, sizeof(Client));
        if (Error != NO_ERROR)
            return Error;
    }

    ConnectionReport(Connection, RASCS_AuthNotify, 0);
    ConnectionReport(Connection, RASCS_AuthProject, 0);
    Ike->Mobike = !(Dial->Options2 & RASEO2_DisableMobility) && FindNotify(&Message, N_MOBIKE_SUPPORTED, &Payload);
    TakeConfiguration(Ike, &Message);
    if (FindError(&Message) || !TakeEspChoice(&Message, &Suite) || (!Ike->Config.Ipv4 && !Ike->Config.Ipv6) ||
        !Find(&Message, IKE_PAYLOAD_TSI, &Payload) || !Find(&Message, IKE_PAYLOAD_TSR, &Payload))
    {
        DPRINT1("The server gave no tunnel: %lu\n", FindError(&Message));
        return ERROR_DISCONNECTION;
    }
    return AddChild(Ike, Ike->Sa, &Suite, ChildSpi, TRUE, NULL, &NonceI, &NonceR);
}

static
DWORD
Project(
    _Inout_ PIKEV2 Ike)
{
    RASRPC_STATUS *Status = &Ike->Connection->Status;
    TUNNEL_CONFIG *Config = &Ike->Config;
    PESP_PAIR Pair = CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
    const IKE_SUITE *Suite = &Pair->Suite;

    ASSERT(!IsListEmpty(&Ike->Children));
    Config->Mtu = TUNNEL_MTU;
    Config->Speed = 1000000000;
    /* As the lock keeps readers out of half of it, nothing else writes here */
    Status->Ipv4Error = Config->Ipv4 ? NO_ERROR : ERROR_PROTOCOL_NOT_CONFIGURED;
    Status->Ipv6Error = Config->Ipv6 ? NO_ERROR : ERROR_PROTOCOL_NOT_CONFIGURED;
    Status->Address = Config->Address;
    Status->PeerAddress = Ike->PeerAddress;
    RtlCopyMemory(Status->Address6, &Config->Address6, 16);
    RtlCopyMemory(Status->PeerAddress6, &Ike->PeerAddress6, 16);
    RtlCopyMemory(Status->InterfaceId, Config->Address6.s6_addr + 8, 8);
    Status->AuthProtocol = Ike->AuthMethod;
    Status->EapType = Status->AuthProtocol == RASIKEv2_AUTH_EAP ? 26 : 0;
    if (Ike->Mobike)
        Status->LcpOptions |= RASIKEv2_FLAGS_MOBIKESUPPORTED;
    /* IPSEC_CIPHER_TYPE of the WDK: 2 is 3DES, then AES with 128, 192 and 256 bits */
    Status->Encryption = Suite->Transform[IKE_TRANSFORM_ENCRYPTION] == ENCR_3DES ? 2 : 3 + (Suite->KeyBits - 128) / 64;
    Config->Peer = Ike->PeerAddress;
    return ConnectionProject(Ike->Connection, Config);
}

static
VOID
SendTunnelPackets(
    _Inout_ PIKEV2 Ike,
    _In_ ULONG Length)
{
    PUCHAR Buffer = Ike->Connection->Tunnel.ReadBuffer, Start;
    const SOCKADDR_INET *Server = &Ike->Server[1];
    ULONG Offset = 0, Total;
    RASVPN_PACKET Header;
    PESP_PAIR Pair;

    if (IsListEmpty(&Ike->Children))
        return;
    Pair = CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
    while (Offset + sizeof(Header) < Length)
    {
        RtlCopyMemory(&Header, Buffer + Offset, sizeof(Header));
        ASSERT(Header.Length != 0 && Offset + sizeof(Header) + Header.Length <= Length);
        ASSERT(Header.Length <= RASVPN_MAX_PACKET);
        RtlCopyMemory(Ike->Packet + ESP_HEADROOM, Buffer + Offset + sizeof(Header), Header.Length);
        Start = EspWrap(Pair, Ike->Packet + ESP_HEADROOM, Header.Length, Ike->Packet[ESP_HEADROOM] >> 4 == 6 ? IPPROTO_IPV6 : IPPROTO_IPV4, &Total);
        if (Start)
            sendto(Ike->Sockets[1], (const char *)Start, Total, 0, (const struct sockaddr *)Server, sizeof(*Server));
        Offset += RASVPN_PACKET_SPACE(Header.Length);
    }
    Ike->SentAt = GetTickCount64();
}

static
VOID
WINAPI
AddressChanged(
    _In_ PVOID Context,
    _In_opt_ PMIB_UNICASTIPADDRESS_ROW Row,
    _In_ MIB_NOTIFICATION_TYPE Type)
{
    SetEvent(Context);
}

static
VOID
WINAPI
RouteChanged(
    _In_ PVOID Context,
    _In_opt_ PMIB_IPFORWARD_ROW2 Row,
    _In_ MIB_NOTIFICATION_TYPE Type)
{
    SetEvent(Context);
}

/* Leads the tunnel through the network the computer is in now (RFC 4555) */
static
VOID
Follow(
    _Inout_ PIKEV2 Ike,
    _In_ ULONGLONG Now)
{
    SOCKADDR_INET Local;

    if (TunnelFollow(&Ike->Connection->Tunnel, &Ike->Server[1], &Local) != NO_ERROR)
    {
        Ike->Away = TRUE;
        return;
    }
    Local.Ipv4.sin_port = 0;
    if (!Ike->Away && !memcmp(&Local, &Ike->Local, sizeof(Local)))
        return;
    /* Even at the address of old, a translator in between may use another one now */
    Ike->Away = FALSE;
    DPRINT1("The tunnel moves to another network\n");
    Ike->Local = Local;
    Ike->Moved = Ike->Mobike;
    ConnectionMoved(Ike->Connection, &Local);
    /* What waits for an answer may have been lost with the old network */
    Ike->RetryAt = Now;
}

static
VOID
TellMove(
    _Inout_ PIKEV2 Ike)
{
    PIKE_WRITER Writer = Compose(Ike);
    UCHAR Hash[20];

    Ike->Moved = FALSE;
    PutNotify(Writer, N_UPDATE_SA_ADDRESSES, NULL, 0);
    /* The server's address is not the source, so that it keeps to ESP in UDP as after the first exchange */
    if (AddressHash(Ike->Sa->SpiI, Ike->Sa->SpiR, &Ike->Server[1], Hash))
    {
        PutNotify(Writer, N_NAT_SOURCE, Hash, sizeof(Hash));
        PutNotify(Writer, N_NAT_DESTINATION, Hash, sizeof(Hash));
    }
    SendRequest(Ike, Ike->Sa, IKE_INFORMATIONAL, PendingMove, ANSWER_TIME);
}

/* Begins what is due. The time of the next */
static
ULONGLONG
Housekeeping(
    _Inout_ PIKEV2 Ike,
    _In_ ULONGLONG Now)
{
    static const UCHAR Alive = 0xFF;
    ULONGLONG Next;
    PESP_PAIR Pair;

    if (Ike->Pending == PendingNone)
    {
        Pair = IsListEmpty(&Ike->Children) ? NULL : CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
        if (Ike->Moved)
        {
            TellMove(Ike);
        }
        else if (!Pair)
        {
            StartChild(Ike, NULL);
        }
        else if (Now - Ike->Sa->CreatedAt >= Ike->SaLife * 1000ull)
        {
            StartSa(Ike);
        }
        else if (Now - Pair->CreatedAt >= Ike->ChildLife * 1000ull || Pair->Sequence >= 0xF0000000)
        {
            StartChild(Ike, Pair);
        }
        else if (Now - Ike->HeardAt >= PROBE_TIME)
        {
            Compose(Ike);
            SendRequest(Ike, Ike->Sa, IKE_INFORMATIONAL, PendingProbe, ANSWER_TIME);
        }
    }
    if (Now - Ike->SentAt >= KEEPALIVE_TIME)
    {
        sendto(Ike->Sockets[1], (const char *)&Alive, 1, 0, (const struct sockaddr *)&Ike->Server[1], sizeof(Ike->Server[1]));
        Ike->SentAt = Now;
    }

    Next = Ike->SentAt + KEEPALIVE_TIME;
    if (Ike->Pending != PendingNone)
        return min(Next, min(Ike->RetryAt, Ike->GiveUpAt));
    Pair = CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry);
    Next = min(Next, Ike->HeardAt + PROBE_TIME);
    Next = min(Next, Pair->CreatedAt + Ike->ChildLife * 1000ull);
    return min(Next, Ike->Sa->CreatedAt + Ike->SaLife * 1000ull);
}

static
VOID
Pump(
    _Inout_ PIKEV2 Ike)
{
    PTUNNEL Tunnel = &Ike->Connection->Tunnel;
    WSANETWORKEVENTS Events;
    IKE_MESSAGE Message;
    IKE_PENDING Pending;
    HANDLE Handles[4];
    ULONGLONG Now, Deadline;
    ULONG Batch, Length;
    DWORD Wait;
    BOOL Empty;

    while (!Ike->Done)
    {
        for (Batch = 0, Empty = FALSE; Batch < RECEIVE_BATCH && !Empty && !Ike->Done; Batch++)
        {
            if (ReceiveOne(Ike, &Message, &Empty) && Dispatch(Ike, &Message))
            {
                Pending = Ike->Pending;
                Ike->Pending = PendingNone;
                HandleAnswer(Ike, &Message, Pending);
            }
        }
        if (TunnelFlushWrite(Tunnel) != NO_ERROR)
            Finish(Ike, ERROR_HARDWARE_FAILURE);
        Now = GetTickCount64();
        if (!Retry(Ike, Now))
            Finish(Ike, ERROR_DISCONNECTION);
        if (Ike->Done)
            break;
        Deadline = Housekeeping(Ike, Now);
        if (!Ike->Done && !Tunnel->Reading && TunnelStartRead(Tunnel) != NO_ERROR)
            Finish(Ike, ERROR_HARDWARE_FAILURE);
        if (Ike->Done)
            break;

        Handles[0] = Ike->Connection->Stop;
        Handles[1] = Tunnel->ReadOverlapped.hEvent;
        Handles[2] = Ike->Event;
        Handles[3] = Ike->Change;
        Wait = WaitForMultipleObjects(4, Handles, FALSE, !Empty ? 0 : Deadline > Now ? (DWORD)(Deadline - Now) : 0);
        if (Wait == WAIT_OBJECT_0)
        {
            Finish(Ike, ERROR_USER_DISCONNECTION);
        }
        else if (Wait == WAIT_OBJECT_0 + 1)
        {
            if (TunnelFinishRead(Tunnel, &Length) != NO_ERROR)
                Finish(Ike, ERROR_HARDWARE_FAILURE);
            else
                SendTunnelPackets(Ike, Length);
        }
        else if (Wait == WAIT_OBJECT_0 + 2)
        {
            WSAEnumNetworkEvents(Ike->Sockets[1], Ike->Event, &Events);
        }
        else if (Wait == WAIT_OBJECT_0 + 3)
        {
            Follow(Ike, GetTickCount64());
        }
    }
}

/* Tells the server that this side is gone, first the tunnel and then the association */
static
VOID
Goodbye(
    _Inout_ PIKEV2 Ike)
{
    DWORD Error = Ike->Error;
    IKE_MESSAGE Message;

    if (!Ike->Sa || (Ike->Done && Error == ERROR_DISCONNECTION))
        return;
    Ike->Done = FALSE;
    Ike->Pending = PendingNone;
    if (!IsListEmpty(&Ike->Children))
    {
        StartDelete(Ike, Ike->Sa, CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry), PendingExchange, GOODBYE_TIME);
        if (Ike->Done || Await(Ike, &Message, TRUE) != NO_ERROR)
            return;
    }
    StartDelete(Ike, Ike->Sa, NULL, PendingExchange, GOODBYE_TIME);
    if (!Ike->Done)
        Await(Ike, &Message, TRUE);
}

static
VOID
ReadLifetimes(
    _Inout_ PIKEV2 Ike)
{
    static const WCHAR Path[] = L"SYSTEM\\CurrentControlSet\\Services\\RasMan\\Parameters\\Ikev2";
    DWORD Size = sizeof(ULONG);

    Ike->ChildLife = CHILD_LIFE;
    Ike->SaLife = IKE_LIFE;
    RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"ChildLifetimeSeconds", RRF_RT_REG_DWORD, NULL, &Ike->ChildLife, &Size);
    Size = sizeof(ULONG);
    RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"LifetimeSeconds", RRF_RT_REG_DWORD, NULL, &Ike->SaLife, &Size);
    if (!Ike->ChildLife || Ike->ChildLife > MAXDWORD / 1000)
        Ike->ChildLife = CHILD_LIFE;
    if (!Ike->SaLife || Ike->SaLife > MAXDWORD / 1000)
        Ike->SaLife = IKE_LIFE;
}

DWORD
Ikev2Run(
    PCONNECTION Connection)
{
    SOCKADDR_INET Addresses[8], Local;
    WCHAR Host[257];
    HANDLE Notifications[2] = {NULL, NULL};
    ULONG Count = 0, i;
    PIKEV2 Ike;
    DWORD Error;

    Ike = calloc(1, sizeof(*Ike));
    if (!Ike)
        return ERROR_NOT_ENOUGH_MEMORY;
    Ike->Connection = Connection;
    Ike->Sockets[0] = Ike->Sockets[1] = INVALID_SOCKET;
    InitializeListHead(&Ike->Children);
    ReadLifetimes(Ike);
    Ike->Event = WSACreateEvent();
    Ike->Request.Buffer = malloc(PACKETS_SIZE);
    Ike->Plain = malloc(MESSAGE_SIZE);
    Ike->Datagram = malloc(65536);
    Ike->Whole = malloc(PACKETS_SIZE);
    Ike->Packet = malloc(ESP_HEADROOM + RASVPN_MAX_PACKET + ESP_TAILROOM);
    if (Ike->Event == WSA_INVALID_EVENT || !Ike->Request.Buffer || !Ike->Plain || !Ike->Datagram || !Ike->Whole || !Ike->Packet)
        Error = ERROR_NOT_ENOUGH_MEMORY;
    else
        Error = SocketResolve(Connection, 500, Addresses, &Count, Host);
    if (Error == NO_ERROR)
    {
        Connection->Linked = TRUE;
        ConnectionReport(Connection, RASCS_DeviceConnected, 0);
        ConnectionReport(Connection, RASCS_AllDevicesConnected, 0);
        ConnectionReport(Connection, RASCS_Authenticate, 0);
    }
    for (i = 0; i < Count; i++)
    {
        Ike->Server[0] = Ike->Server[1] = Addresses[i];
        Ike->Server[0].Ipv4.sin_port = htons(500);
        Ike->Server[1].Ipv4.sin_port = htons(4500);
        Error = SocketLocalAddress(&Ike->Server[0], &Local);
        if (Error == NO_ERROR)
            Error = SocketOpenIke(Ike->Server, Ike->Event, Ike->Sockets);
        if (Error == NO_ERROR)
        {
            SocketRemember(Connection, Ike->Sockets[1], &Ike->Server[1]);
            RtlCopyMemory(Connection->Status.Local, &Local, sizeof(Local));
            Error = Init(Ike, &Local);
        }
        if (Error == NO_ERROR || Error == ERROR_USER_DISCONNECTION || Ike->Done)
            break;
        DhDelete(&Ike->Dh);
    }
    if (Error == NO_ERROR)
        Error = Authenticate(Ike, &Local, Host);
    if (Error == NO_ERROR)
        Error = Project(Ike);
    if (Error == NO_ERROR)
    {
        Ike->HeardAt = GetTickCount64();
        Ike->Local = Local;
        Ike->Local.Ipv4.sin_port = 0;
        Ike->Change = CreateEventW(NULL, FALSE, TRUE, NULL);
        if (Ike->Change && NotifyUnicastIpAddressChange(AF_UNSPEC, AddressChanged, Ike->Change, FALSE, &Notifications[0]) == NO_ERROR &&
            NotifyRouteChange2(AF_UNSPEC, RouteChanged, Ike->Change, FALSE, &Notifications[1]) == NO_ERROR)
            Pump(Ike);
        else
            Ike->Error = ERROR_NOT_ENOUGH_MEMORY;
        Error = Ike->Error;
        for (i = 0; i < ARRAYSIZE(Notifications); i++)
        {
            if (Notifications[i])
                CancelMibChangeNotify2(Notifications[i]);
        }
        if (Ike->Change)
            CloseHandle(Ike->Change);
    }
    Goodbye(Ike);
    /* Windows 11 has this one error for all that goes wrong between the two computers */
    if (HRESULT_FACILITY(Error) != 0 || (Error >= ERROR_IPSEC_QM_POLICY_EXISTS && Error <= ERROR_IPSEC_IKE_NEG_STATUS_END))
        Error = ERROR_DISCONNECTION;

    while (!IsListEmpty(&Ike->Children))
        RemoveChild(CONTAINING_RECORD(Ike->Children.Flink, ESP_PAIR, ListEntry));
    DropPieces(Ike);
    SaDelete(Ike, Ike->Old);
    SaDelete(Ike, Ike->Sa);
    DhDelete(&Ike->Dh);
    for (i = 0; i < 2; i++)
    {
        if (Ike->Sockets[i] != INVALID_SOCKET)
            closesocket(Ike->Sockets[i]);
    }
    if (Ike->Event != WSA_INVALID_EVENT)
        WSACloseEvent(Ike->Event);
    free(Ike->Request.Buffer);
    free(Ike->Plain);
    free(Ike->Datagram);
    free(Ike->Whole);
    free(Ike->Packet);
    free(Ike->InitRequest);
    free(Ike->InitReply);
    SecureZeroMemory(Ike, sizeof(*Ike));
    free(Ike);
    return Error;
}
