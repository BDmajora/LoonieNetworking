/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IKE messages, IPsec keys and ESP in UDP
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

/* Payload types (RFC 7296, 3.2 and RFC 7383) */
#define IKE_PAYLOAD_NONE        0
#define IKE_PAYLOAD_SA          33
#define IKE_PAYLOAD_KE          34
#define IKE_PAYLOAD_IDI         35
#define IKE_PAYLOAD_IDR         36
#define IKE_PAYLOAD_CERT        37
#define IKE_PAYLOAD_CERTREQ     38
#define IKE_PAYLOAD_AUTH        39
#define IKE_PAYLOAD_NONCE       40
#define IKE_PAYLOAD_NOTIFY      41
#define IKE_PAYLOAD_DELETE      42
#define IKE_PAYLOAD_VENDOR      43
#define IKE_PAYLOAD_TSI         44
#define IKE_PAYLOAD_TSR         45
#define IKE_PAYLOAD_SK          46
#define IKE_PAYLOAD_CP          47
#define IKE_PAYLOAD_EAP         48
#define IKE_PAYLOAD_SKF         53

#define IKE_HEADER_SIZE         28

/* Transform types and numbers of RFC 7296, 3.3.2 */
#define IKE_TRANSFORM_ENCRYPTION 1
#define IKE_TRANSFORM_PRF       2
#define IKE_TRANSFORM_INTEGRITY 3
#define IKE_TRANSFORM_GROUP     4
#define IKE_TRANSFORM_ESN       5
#define IKE_TRANSFORM_TYPES     6

#define ENCR_3DES               3
#define ENCR_AES_CBC            12
#define ENCR_AES_GCM_16         20

#define AUTH_HMAC_SHA1_96       2
#define AUTH_HMAC_SHA2_256_128  12
#define AUTH_HMAC_SHA2_384_192  13
#define AUTH_HMAC_SHA2_512_256  14

#define PRF_HMAC_SHA1           2
#define PRF_HMAC_SHA2_256       5
#define PRF_HMAC_SHA2_384       6
#define PRF_HMAC_SHA2_512       7

#define IKE_MAX_HASH            64
#define IKE_MAX_DH              256
#define IKE_MAX_NONCE           256

typedef struct _IKE_READER
{
    const UCHAR *Data;
    ULONG Length;
    UCHAR Next;
    BOOLEAN Bad;                /* a length did not fit; what was read before it must not be used */
} IKE_READER, *PIKE_READER;

typedef struct _IKE_PAYLOAD
{
    const UCHAR *Data;
    ULONG Length;
    UCHAR Type;
    UCHAR Next;
    BOOLEAN Critical;
} IKE_PAYLOAD, *PIKE_PAYLOAD;

typedef struct _IKE_WRITER
{
    PUCHAR Buffer;
    ULONG Size;
    ULONG Used;
    PUCHAR NextField;           /* where the type of the next payload goes */
    PUCHAR Open;                /* the payload that is being written */
    BOOLEAN Overflow;
} IKE_WRITER, *PIKE_WRITER;

/* A choice of algorithms; a zero means that the kind is not used */
typedef struct _IKE_SUITE
{
    USHORT Transform[IKE_TRANSFORM_TYPES];
    USHORT KeyBits;
    UCHAR Proposal;
    UCHAR Protocol;
    UCHAR SpiLength;
    UCHAR Spi[8];
} IKE_SUITE, *PIKE_SUITE;

typedef struct _IKE_OFFER
{
    UCHAR Type;
    USHORT Id;
    USHORT KeyBits;
} IKE_OFFER;

/* ikemsg.c */
VOID IkeReaderInitialize(PIKE_READER Reader, UCHAR First, const UCHAR *Data, ULONG Length);
BOOLEAN IkeRead(PIKE_READER Reader, PIKE_PAYLOAD Payload);
VOID IkeWriterInitialize(PIKE_WRITER Writer, PUCHAR Buffer, ULONG Size, PUCHAR FirstField);
VOID IkeBegin(PIKE_WRITER Writer, UCHAR Type);
VOID IkePut(PIKE_WRITER Writer, const VOID *Data, ULONG Length);
VOID IkePutNumber(PIKE_WRITER Writer, ULONG Value, ULONG Bytes);
VOID IkeEnd(PIKE_WRITER Writer);
/* One proposal; Offers are sorted by type. Last says that no other follows */
VOID IkePutProposal(PIKE_WRITER Writer, UCHAR Number, UCHAR Protocol, const UCHAR *Spi, UCHAR SpiLength, const IKE_OFFER *Offers, ULONG Count, BOOLEAN Last);
/* The proposal a server chose */
BOOLEAN IkeParseChoice(const UCHAR *Data, ULONG Length, PIKE_SUITE Suite);
/* The first proposal of a request that this side can take */
BOOLEAN IkeParseRequest(const UCHAR *Data, ULONG Length, UCHAR Protocol, const IKE_SUITE *Wanted, PIKE_SUITE Suite);
BOOLEAN IkeOffered(const IKE_SUITE *Suite, const IKE_OFFER *Offers, ULONG Count);

/* IKEv1 (RFC 2408, 2409 and 2407). The payloads are built alike, only their numbers differ */
#define IKE1_SA                 1
#define IKE1_KE                 4
#define IKE1_ID                 5
#define IKE1_CERT               6
#define IKE1_CERTREQ            7
#define IKE1_HASH               8
#define IKE1_SIGNATURE          9
#define IKE1_NONCE              10
#define IKE1_NOTIFY             11
#define IKE1_DELETE             12
#define IKE1_VENDOR             13
#define IKE1_NAT_D              20
#define IKE1_NAT_OA             21

/* Attributes of phase 1 (RFC 2409, appendix A) and of phase 2 (RFC 2407, 4.5) */
#define IKE1_ENCRYPTION         1
#define IKE1_HASH_KIND          2
#define IKE1_METHOD             3
#define IKE1_GROUP              4
#define IKE1_LIFE_TYPE          11
#define IKE1_KEY_BITS           14
#define ESP1_LIFE_TYPE          1
#define ESP1_GROUP              3
#define ESP1_MODE               4
#define ESP1_INTEGRITY          5
#define ESP1_KEY_BITS           6
#define IKE1_ATTRIBUTES         16

typedef struct _IKE1_ATTRIBUTE
{
    USHORT Type;
    ULONG Value;
} IKE1_ATTRIBUTE;

typedef struct _IKE1_TRANSFORM
{
    UCHAR Proposal;
    UCHAR Protocol;             /* 1 for ISAKMP, 3 for ESP */
    UCHAR Id;
    UCHAR Spi[4];
    ULONG Value[IKE1_ATTRIBUTES];
    ULONG Seconds;              /* zero when it says nothing */
    ULONG Kilobytes;
    const UCHAR *Raw;           /* from its number on, to send it back as it came */
    ULONG RawLength;
} IKE1_TRANSFORM, *PIKE1_TRANSFORM;

typedef struct _IKE1_LIST
{
    const UCHAR *Proposals;
    ULONG ProposalsLength;
    const UCHAR *Transforms;
    ULONG TransformsLength;
    IKE1_TRANSFORM Head;
    BOOLEAN Bad;
} IKE1_LIST, *PIKE1_LIST;

/* Transforms of an SA payload, those of one proposal after the other */
VOID Ike1ListInitialize(PIKE1_LIST List, const UCHAR *Data, ULONG Length);
BOOLEAN Ike1Next(PIKE1_LIST List, PIKE1_TRANSFORM Transform);
/* The domain and situation at the front of an SA payload */
VOID Ike1PutSituation(PIKE_WRITER Writer);
/* A proposal has its transforms behind it: say how many come and then put them */
ULONG Ike1BeginProposal(PIKE_WRITER Writer, UCHAR Number, UCHAR Protocol, const UCHAR *Spi, UCHAR SpiLength, UCHAR Transforms);
VOID Ike1PutTransform(PIKE_WRITER Writer, UCHAR Number, UCHAR Id, const IKE1_ATTRIBUTE *Attributes, ULONG Count, BOOLEAN Last);
VOID Ike1PutRawTransform(PIKE_WRITER Writer, const UCHAR *Raw, ULONG Length);
VOID Ike1EndProposal(PIKE_WRITER Writer, ULONG Start, BOOLEAN Last);

/* Sequence numbers seen by a receiver (RFC 4303, 3.4.3) */
#define ESP_WINDOW              1024
typedef struct _ESP_REPLAY
{
    ULONG Top;
    ULONG Bits[ESP_WINDOW / 32];
} ESP_REPLAY, *PESP_REPLAY;

BOOLEAN EspReplayCheck(const ESP_REPLAY *Replay, ULONG Sequence);
VOID EspReplayAccept(PESP_REPLAY Replay, ULONG Sequence);
/* Takes the padding off; the length of what is left */
BOOLEAN EspUnpad(const UCHAR *Data, ULONG Length, ULONG *Left, UCHAR *NextHeader);

#ifndef IKE_MESSAGES_ONLY

/* One direction of a security association, for IKE messages and for ESP */
typedef struct _SA_CIPHER
{
    BCRYPT_KEY_HANDLE Key;
    BCRYPT_HASH_HANDLE Hash;
    UCHAR Salt[4];
    ULONG64 Counter;
    USHORT Encryption;
    UCHAR HashLength;
    UCHAR TagLength;
    UCHAR IvLength;
    UCHAR Block;
} SA_CIPHER, *PSA_CIPHER;

typedef struct _DH_KEY
{
    BCRYPT_ALG_HANDLE Algorithm;
    BCRYPT_KEY_HANDLE Key;
    ULONG Group;
    ULONG Length;               /* of the public value */
    UCHAR Public[IKE_MAX_DH];
} DH_KEY, *PDH_KEY;

/* ipsec.c */
ULONG CipherKeyLength(const IKE_SUITE *Suite);
ULONG IntegrityKeyLength(const IKE_SUITE *Suite);
ULONG PrfLength(USHORT Prf);
PCWSTR PrfHash(USHORT Prf);
BOOL IkeSuiteSupported(const IKE_SUITE *Suite);
DWORD PrfPlus(USHORT Prf, const VOID *Key, ULONG KeyLength, const CRYPTO_PART *Seed, ULONG Count, PUCHAR Output, ULONG Length);
DWORD CipherCreate(PSA_CIPHER Cipher, const IKE_SUITE *Suite, const UCHAR *Key, const UCHAR *IntegrityKey);
VOID CipherDelete(PSA_CIPHER Cipher);
/* The IV goes behind Additional bytes, the plaintext with its padding is behind that already. Returns the length of all */
ULONG CipherSeal(PSA_CIPHER Cipher, PUCHAR Buffer, ULONG Additional, ULONG PlainLength);
BOOL CipherOpen(PSA_CIPHER Cipher, PUCHAR Buffer, ULONG Additional, ULONG Length, PUCHAR *Plain, ULONG *PlainLength);
DWORD DhCreate(PDH_KEY Key, ULONG Group);
DWORD DhAgree(PDH_KEY Key, const UCHAR *Peer, ULONG PeerLength, PUCHAR Secret, ULONG *SecretLength);
VOID DhDelete(PDH_KEY Key);

/* A pair of ESP associations */
#define ESP_HEADROOM            (8 + 16)
#define ESP_TAILROOM            (2 + 255 + 32)
typedef struct _ESP_PAIR
{
    LIST_ENTRY ListEntry;
    ULONG InSpi;                /* network byte order */
    ULONG OutSpi;
    IKE_SUITE Suite;
    SA_CIPHER In;
    SA_CIPHER Out;
    ESP_REPLAY Replay;
    ULONG Sequence;
    ULONGLONG CreatedAt;
    ULONGLONG RetireAt;         /* zero while it is in use */
    ULONG64 Bytes;
    ULONG Seconds;
} ESP_PAIR, *PESP_PAIR;

VOID EspDelete(PESP_PAIR Pair);
/* Packet has ESP_HEADROOM bytes before it and ESP_TAILROOM behind it. Returns the start of the ESP packet, NULL when no numbers are left */
PUCHAR EspWrap(PESP_PAIR Pair, PUCHAR Packet, ULONG Length, UCHAR NextHeader, ULONG *Total);
BOOL EspUnwrap(PESP_PAIR Pair, PUCHAR Packet, ULONG Length, PUCHAR *Inner, ULONG *InnerLength, UCHAR *NextHeader);

#endif
