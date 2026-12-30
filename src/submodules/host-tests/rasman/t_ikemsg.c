/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     IKE payloads, proposals, ESP sequence numbers and padding (RFC 7296, 2407, 2408, 4303)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

static int Checks, Failures;
#define CHECK(c) do { Checks++; if (!(c)) { Failures++; printf("FAIL line %d: %s\n", __LINE__, #c); } } while (0)

static uint64_t Seed = 88172645463325252ull;
static ULONG Random(void) { Seed ^= Seed << 13; Seed ^= Seed >> 7; Seed ^= Seed << 17; return (ULONG)(Seed >> 16); }

static const IKE_OFFER Offers[] =
{
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 256},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_AES_CBC, 128},
    {IKE_TRANSFORM_ENCRYPTION, ENCR_3DES, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA2_256_128, 0},
    {IKE_TRANSFORM_INTEGRITY, AUTH_HMAC_SHA1_96, 0},
    {IKE_TRANSFORM_ESN, 0, 0},
};

static IKE_SUITE Suite(USHORT Encryption, USHORT Bits, USHORT Integrity, USHORT Group)
{
    IKE_SUITE s;

    memset(&s, 0, sizeof(s));
    s.Transform[IKE_TRANSFORM_ENCRYPTION] = Encryption;
    s.KeyBits = Bits;
    s.Transform[IKE_TRANSFORM_INTEGRITY] = Integrity;
    s.Transform[IKE_TRANSFORM_GROUP] = Group;
    return s;
}

/* The body of an SA payload with one proposal of these transforms */
static ULONG Proposal(PUCHAR Buffer, const IKE_OFFER *List, ULONG Count, UCHAR Protocol, UCHAR SpiLength)
{
    static const UCHAR Spi[8] = {1, 2, 3, 4, 5, 6, 7, 8};
    IKE_WRITER Writer;
    UCHAR First;

    IkeWriterInitialize(&Writer, Buffer, 512, &First);
    IkePutProposal(&Writer, 1, Protocol, Spi, SpiLength, List, Count, TRUE);
    CHECK(!Writer.Overflow);
    return Writer.Used;
}

static void Writing(void)
{
    /* RFC 7296, 3.3: one proposal for ESP with AES-CBC-256, HMAC-SHA1-96 and no extended numbers */
    static const UCHAR Expected[] =
    {
        0, 0, 0, 44, 0, 0, 0, 40, 1, 3, 4, 3, 1, 2, 3, 4,
        3, 0, 0, 12, 1, 0, 0, 12, 0x80, 14, 1, 0,
        3, 0, 0, 8, 3, 0, 0, 2,
        0, 0, 0, 8, 5, 0, 0, 0
    };
    static const IKE_OFFER Three[] = {{1, ENCR_AES_CBC, 256}, {3, AUTH_HMAC_SHA1_96, 0}, {5, 0, 0}};
    UCHAR Buffer[64], First = 99;
    IKE_READER Reader;
    IKE_PAYLOAD Payload;
    IKE_WRITER Writer;
    ULONG Size;

    IkeWriterInitialize(&Writer, Buffer, sizeof(Buffer), &First);
    CHECK(First == IKE_PAYLOAD_NONE);
    IkeBegin(&Writer, IKE_PAYLOAD_SA);
    IkePutProposal(&Writer, 1, 3, (const UCHAR *)"\1\2\3\4", 4, Three, 3, TRUE);
    IkeEnd(&Writer);
    CHECK(First == IKE_PAYLOAD_SA);
    CHECK(Writer.Used == sizeof(Expected) && !memcmp(Buffer, Expected, sizeof(Expected)));
    IkeBegin(&Writer, IKE_PAYLOAD_NONCE);
    IkePut(&Writer, "abcdefgh", 8);
    IkeEnd(&Writer);
    CHECK(Buffer[0] == IKE_PAYLOAD_NONCE);

    IkeReaderInitialize(&Reader, First, Buffer, Writer.Used);
    CHECK(IkeRead(&Reader, &Payload) && Payload.Type == IKE_PAYLOAD_SA && Payload.Length == 40);
    CHECK(IkeRead(&Reader, &Payload) && Payload.Type == IKE_PAYLOAD_NONCE && Payload.Length == 8 && !memcmp(Payload.Data, "abcdefgh", 8));
    CHECK(!IkeRead(&Reader, &Payload) && !Reader.Bad);

    /* No byte is written behind the end, whatever the room */
    for (Size = 0; Size < sizeof(Buffer); Size++)
    {
        PUCHAR Exact = malloc(Size + 1);

        IkeWriterInitialize(&Writer, Exact, Size, &First);
        IkeBegin(&Writer, IKE_PAYLOAD_SA);
        IkePutProposal(&Writer, 1, 3, (const UCHAR *)"\1\2\3\4", 4, Three, 3, TRUE);
        IkeEnd(&Writer);
        CHECK(Writer.Overflow == (Size < sizeof(Expected)));
        CHECK(Writer.Used <= Size);
        free(Exact);
    }
}

static void Reading(void)
{
    static const UCHAR Short[] = {0, 0, 0, 3}, Long[] = {0, 0, 0, 9, 1, 2, 3, 4}, Chain[] = {41, 0x80, 0, 4}, Sealed[] = {33, 0, 0, 6, 7, 7, 9, 9};
    IKE_READER Reader;
    IKE_PAYLOAD Payload;

    IkeReaderInitialize(&Reader, IKE_PAYLOAD_SA, Short, 4);
    CHECK(!IkeRead(&Reader, &Payload) && Reader.Bad);
    IkeReaderInitialize(&Reader, IKE_PAYLOAD_SA, Long, 8);
    CHECK(!IkeRead(&Reader, &Payload) && Reader.Bad);
    IkeReaderInitialize(&Reader, IKE_PAYLOAD_SA, Long, 0);
    CHECK(!IkeRead(&Reader, &Payload) && Reader.Bad);
    IkeReaderInitialize(&Reader, IKE_PAYLOAD_NONE, Long, 0);
    CHECK(!IkeRead(&Reader, &Payload) && !Reader.Bad);
    /* A payload that is announced but does not come */
    IkeReaderInitialize(&Reader, IKE_PAYLOAD_SA, Chain, 4);
    CHECK(IkeRead(&Reader, &Payload) && Payload.Critical && !Payload.Length);
    CHECK(!IkeRead(&Reader, &Payload) && Reader.Bad);
    /* What an encrypted payload names is inside it */
    IkeReaderInitialize(&Reader, IKE_PAYLOAD_SK, Sealed, 8);
    CHECK(IkeRead(&Reader, &Payload) && Payload.Length == 2 && Payload.Next == IKE_PAYLOAD_SA);
    CHECK(!IkeRead(&Reader, &Payload) && !Reader.Bad);
}

static void Choosing(void)
{
    static const IKE_OFFER Good[] = {{1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}, {5, 0, 0}};
    static const IKE_OFFER NoEsn[] = {{1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}};
    static const IKE_OFFER Twice[] = {{1, ENCR_AES_CBC, 256}, {1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}};
    static const IKE_OFFER Bits[] = {{1, ENCR_AES_CBC, 192}, {3, AUTH_HMAC_SHA1_96, 0}, {5, 0, 0}};
    static const IKE_OFFER Extra[] = {{1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}, {4, 14, 0}, {5, 0, 0}};
    static const IKE_OFFER Naked[] = {{1, ENCR_AES_CBC, 128}, {5, 0, 0}};
    static const IKE_OFFER Esn[] = {{1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}, {5, 1, 0}};
    static const IKE_OFFER Unknown[] = {{1, ENCR_AES_CBC, 128}, {3, AUTH_HMAC_SHA1_96, 0}, {6, 1, 0}};
    UCHAR Buffer[1024];
    IKE_SUITE Chosen, Wanted;
    ULONG Length, Second;

    Length = Proposal(Buffer, Good, 3, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen));
    CHECK(Chosen.Protocol == 3 && Chosen.SpiLength == 4 && !memcmp(Chosen.Spi, "\1\2\3\4", 4) && Chosen.Proposal == 1);
    CHECK(Chosen.Transform[1] == ENCR_AES_CBC && Chosen.KeyBits == 128 && Chosen.Transform[3] == AUTH_HMAC_SHA1_96);
    CHECK(IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));
    CHECK(!IkeParseChoice(Buffer, Length - 1, &Chosen));
    CHECK(!IkeParseChoice(Buffer, 7, &Chosen));
    /* A server answers with one proposal */
    Buffer[0] = 2;
    CHECK(!IkeParseChoice(Buffer, Length, &Chosen));

    Length = Proposal(Buffer, NoEsn, 2, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen) && IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));
    Length = Proposal(Buffer, Twice, 3, 3, 4);
    CHECK(!IkeParseChoice(Buffer, Length, &Chosen));
    Length = Proposal(Buffer, Unknown, 3, 3, 4);
    CHECK(!IkeParseChoice(Buffer, Length, &Chosen));
    /* What was never offered: another key length, a group, extended numbers, and leaving the integrity out */
    Length = Proposal(Buffer, Bits, 3, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen) && !IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));
    Length = Proposal(Buffer, Extra, 4, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen) && !IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));
    Length = Proposal(Buffer, Esn, 3, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen) && !IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));
    Length = Proposal(Buffer, Naked, 2, 3, 4);
    CHECK(IkeParseChoice(Buffer, Length, &Chosen) && !IkeOffered(&Chosen, Offers, ARRAYSIZE(Offers)));

    /* Requests: the wanted transform is found among several and in a later proposal */
    Length = Proposal(Buffer, Offers, ARRAYSIZE(Offers), 3, 4);
    Wanted = Suite(ENCR_AES_CBC, 128, AUTH_HMAC_SHA1_96, 0);
    CHECK(IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen) && Chosen.KeyBits == 128 && Chosen.Transform[3] == AUTH_HMAC_SHA1_96);
    CHECK(!IkeParseRequest(Buffer, Length, 1, &Wanted, &Chosen));
    Wanted.KeyBits = 192;
    CHECK(!IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen));
    Buffer[0] = 2;
    Second = Proposal(Buffer + Length, Bits, 3, 3, 4);
    CHECK(IkeParseRequest(Buffer, Length + Second, 3, &Wanted, &Chosen) && Chosen.KeyBits == 192);
    CHECK(!IkeParseRequest(Buffer, Length + Second - 1, 3, &Wanted, &Chosen));
    /* No integrity where some is wanted, and a group where no key came with the request */
    Wanted = Suite(ENCR_AES_CBC, 128, AUTH_HMAC_SHA1_96, 0);
    Length = Proposal(Buffer, Naked, 2, 3, 4);
    CHECK(!IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen));
    Length = Proposal(Buffer, Extra, 4, 3, 4);
    CHECK(!IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen));
    Wanted.Transform[IKE_TRANSFORM_GROUP] = 14;
    CHECK(IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen) && Chosen.Transform[IKE_TRANSFORM_GROUP] == 14);
    /* An SPI longer than any there is */
    Buffer[6] = 9;
    CHECK(!IkeParseRequest(Buffer, Length, 3, &Wanted, &Chosen));
}

/* Damaged messages in buffers of their exact size, so that the sanitizer sees a byte read too far */
static void Damaged(void)
{
    IKE_SUITE Wanted = Suite(ENCR_AES_CBC, 128, AUTH_HMAC_SHA1_96, 0), Chosen;
    UCHAR Clean[1024];
    ULONG Length, Round, i;

    Length = Proposal(Clean, Offers, ARRAYSIZE(Offers), 3, 4);
    for (Round = 0; Round < 200000; Round++)
    {
        ULONG Size = Random() % 4 ? Length : Random() % (Length + 1);
        PUCHAR Exact = malloc(Size ? Size : 1);
        IKE_READER Reader;
        IKE_PAYLOAD Payload;
        ULONG Seen = 0;

        memcpy(Exact, Clean, Size);
        for (i = Random() % 4; i && Size; i--)
            Exact[Random() % Size] = (UCHAR)(Random() % 3 ? Random() % 48 : Random());
        IkeParseChoice(Exact, Size, &Chosen);
        IkeParseRequest(Exact, Size, 3, &Wanted, &Chosen);
        IkeReaderInitialize(&Reader, (UCHAR)(33 + Random() % 21), Exact, Size);
        while (IkeRead(&Reader, &Payload))
        {
            Seen++;
            Checks++;
            if (Payload.Data < Exact + 4 || Payload.Data + Payload.Length > Exact + Size || Seen > Size / 4)
            {
                Failures++;
                printf("FAIL: a payload outside its message\n");
            }
        }
        free(Exact);
    }
}

static void Replays(void)
{
    static UCHAR Seen[300000];
    ESP_REPLAY Replay;
    ULONG Top = 0, Sequence, Round, Wrong = 0;

    memset(&Replay, 0, sizeof(Replay));
    CHECK(!EspReplayCheck(&Replay, 0));
    CHECK(EspReplayCheck(&Replay, 1));
    for (Round = 0; Round < 400000; Round++)
    {
        ULONG Back = Random() % (2 * ESP_WINDOW);
        BOOLEAN Expected;

        /* Mostly near the top, now and then a jump of around a window */
        Sequence = Random() % 3 ? Top + Random() % 3 : Random() % 200 ? (Top > Back ? Top - Back : 1) : Top + ESP_WINDOW - 2 + Random() % 5;
        if (Sequence >= sizeof(Seen))
            break;
        Expected = Sequence && !Seen[Sequence] && (Sequence > Top || Top - Sequence < ESP_WINDOW);
        if (EspReplayCheck(&Replay, Sequence) != Expected)
            Wrong++;
        if (Expected)
        {
            EspReplayAccept(&Replay, Sequence);
            Seen[Sequence] = 1;
            Top = max(Top, Sequence);
            if (EspReplayCheck(&Replay, Sequence))
                Wrong++;
        }
        Checks += 2;
    }
    CHECK(Wrong == 0);
    CHECK(Top > 10 * ESP_WINDOW);

    memset(&Replay, 0, sizeof(Replay));
    EspReplayAccept(&Replay, 0xFFFFFFFE);
    CHECK(EspReplayCheck(&Replay, 0xFFFFFFFF));
    EspReplayAccept(&Replay, 0xFFFFFFFF);
    CHECK(!EspReplayCheck(&Replay, 1));
    CHECK(EspReplayCheck(&Replay, 0xFFFFFFFF - ESP_WINDOW + 1));
    CHECK(!EspReplayCheck(&Replay, 0xFFFFFFFF - ESP_WINDOW));
}

static void Padding(void)
{
    static const UCHAR Good[] = {0x45, 9, 1, 2, 3, 3, 4}, None[] = {0x45, 0, 4}, All[] = {1, 2, 2, 59}, Wrong[] = {0x45, 1, 3, 3, 3, 4}, Long[] = {1, 2, 3, 4};
    ULONG Left = 99;
    UCHAR Next = 0;

    CHECK(EspUnpad(Good, sizeof(Good), &Left, &Next) && Left == 2 && Next == 4);
    CHECK(EspUnpad(None, sizeof(None), &Left, &Next) && Left == 1 && Next == 4);
    CHECK(EspUnpad(All, sizeof(All), &Left, &Next) && Left == 0 && Next == 59);
    CHECK(!EspUnpad(Wrong, sizeof(Wrong), &Left, &Next));
    CHECK(!EspUnpad(Long, sizeof(Long), &Left, &Next));
    CHECK(!EspUnpad(Long, 1, &Left, &Next));
    CHECK(!EspUnpad(Long, 0, &Left, &Next));
}

/* Two proposals of phase 2 as Windows 11 sends them, AES with a length in kilobytes that needs four bytes, then 3DES */
static const UCHAR Phase2[] =
{
    0, 0, 0, 1, 0, 0, 0, 1,
    2, 0, 0, 52, 1, 3, 4, 1, 0x67, 0xD6, 0xBB, 0x3E,
    0, 0, 0, 40, 1, 12, 0, 0,
    0x80, 4, 0, 4, 0x80, 6, 0, 128, 0x80, 5, 0, 2, 0x80, 1, 0, 1, 0x80, 2, 0x0E, 0x10, 0x80, 1, 0, 2, 0, 2, 0, 4, 0, 3, 0xD0, 0x90,
    0, 0, 0, 48, 2, 3, 4, 1, 0x67, 0xD6, 0xBB, 0x3E,
    0, 0, 0, 36, 1, 3, 0, 0,
    0x80, 4, 0, 4, 0x80, 5, 0, 2, 0x80, 1, 0, 1, 0x80, 2, 0x0E, 0x10, 0x80, 1, 0, 2, 0, 2, 0, 4, 0, 3, 0xD0, 0x90
};

static void OldWriting(void)
{
    static const IKE1_ATTRIBUTE Aes[] = {{ESP1_MODE, 4}, {ESP1_KEY_BITS, 128}, {ESP1_INTEGRITY, 2}, {1, 1}, {2, 3600}, {1, 2}, {2, 250000}};
    static const IKE1_ATTRIBUTE Des[] = {{ESP1_MODE, 4}, {ESP1_INTEGRITY, 2}, {1, 1}, {2, 3600}, {1, 2}, {2, 250000}};
    static const UCHAR Spi[4] = {0x67, 0xD6, 0xBB, 0x3E};
    IKE_WRITER Writer;
    PUCHAR Buffer;
    UCHAR First;
    ULONG Size, Start;

    for (Size = 0; Size < sizeof(Phase2) + 8; Size++)
    {
        Buffer = malloc(Size + 1);
        IkeWriterInitialize(&Writer, Buffer, Size, &First);
        Ike1PutSituation(&Writer);
        Start = Ike1BeginProposal(&Writer, 1, 3, Spi, 4, 1);
        Ike1PutTransform(&Writer, 1, 12, Aes, 7, TRUE);
        Ike1EndProposal(&Writer, Start, FALSE);
        Start = Ike1BeginProposal(&Writer, 2, 3, Spi, 4, 1);
        Ike1PutTransform(&Writer, 1, 3, Des, 6, TRUE);
        Ike1EndProposal(&Writer, Start, TRUE);
        CHECK(Writer.Overflow == (Size < sizeof(Phase2)));
        if (!Writer.Overflow)
            CHECK(Writer.Used == sizeof(Phase2) && !memcmp(Buffer, Phase2, sizeof(Phase2)));
        free(Buffer);
    }
}

static void OldReading(void)
{
    static const UCHAR Two[] =
    {
        0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 56, 1, 1, 0, 2,
        3, 0, 0, 28, 1, 1, 0, 0, 0x80, 1, 0, 7, 0x80, 14, 1, 0, 0x80, 2, 0, 2, 0x80, 4, 0, 20, 0x80, 99, 0, 1,
        0, 0, 0, 20, 2, 1, 0, 0, 0x80, 11, 0, 1, 0, 12, 0, 4, 0, 0, 0x70, 0x80
    };
    static const UCHAR Long[] = {0, 0, 0, 1, 0, 0, 0, 1, 0, 0, 0, 34, 1, 1, 0, 1, 0, 0, 0, 26, 1, 1, 0, 0, 0x80, 11, 0, 1, 0, 12, 0, 10, 0, 0, 0, 0, 0, 1, 0, 0, 0, 0};
    IKE1_TRANSFORM t;
    IKE1_LIST List;
    IKE_WRITER Writer;
    UCHAR Copy[64], First;
    ULONG Start;

    Ike1ListInitialize(&List, Phase2, sizeof(Phase2));
    CHECK(Ike1Next(&List, &t) && t.Proposal == 1 && t.Protocol == 3 && t.Id == 12 && !memcmp(t.Spi, "\x67\xD6\xBB\x3E", 4));
    CHECK(t.Value[ESP1_MODE] == 4 && t.Value[ESP1_KEY_BITS] == 128 && t.Value[ESP1_INTEGRITY] == 2 && !t.Value[ESP1_GROUP]);
    CHECK(t.Seconds == 3600 && t.Kilobytes == 250000);
    /* An answer has the transform just as it came */
    IkeWriterInitialize(&Writer, Copy, sizeof(Copy), &First);
    Ike1PutSituation(&Writer);
    Start = Ike1BeginProposal(&Writer, 1, 3, t.Spi, 4, 1);
    Ike1PutRawTransform(&Writer, t.Raw, t.RawLength);
    Ike1EndProposal(&Writer, Start, TRUE);
    CHECK(Writer.Used == 60 && Copy[8] == 0 && !memcmp(Copy + 9, Phase2 + 9, 51));
    CHECK(Ike1Next(&List, &t) && t.Proposal == 2 && t.Id == 3 && !t.Value[ESP1_KEY_BITS] && t.Kilobytes == 250000);
    CHECK(!Ike1Next(&List, &t) && !List.Bad);

    Ike1ListInitialize(&List, Two, sizeof(Two));
    CHECK(Ike1Next(&List, &t) && t.Protocol == 1 && t.Value[IKE1_ENCRYPTION] == 7 && t.Value[IKE1_KEY_BITS] == 256 && t.Value[IKE1_GROUP] == 20 && !t.Seconds);
    CHECK(Ike1Next(&List, &t) && t.Proposal == 1 && t.Seconds == 28800 && !t.Value[IKE1_ENCRYPTION]);
    CHECK(!Ike1Next(&List, &t) && !List.Bad);

    Ike1ListInitialize(&List, Long, sizeof(Long));
    CHECK(Ike1Next(&List, &t) && t.Seconds == 0xFFFFFFFF);

    Ike1ListInitialize(&List, Two, 7);
    CHECK(List.Bad && !Ike1Next(&List, &t));
    memcpy(Copy, Two, 8);
    Copy[3] = 2;
    Ike1ListInitialize(&List, Copy, 8);
    CHECK(List.Bad);
    Ike1ListInitialize(&List, Two, 8);
    CHECK(!Ike1Next(&List, &t) && !List.Bad);
}

/* Whatever comes, nothing outside of it is read and the list ends */
static void OldDamaged(void)
{
    IKE1_TRANSFORM t;
    IKE1_LIST List;
    ULONG Round, Length, Count, i;
    PUCHAR Exact;

    for (Round = 0; Round < 200000; Round++)
    {
        Length = Round < sizeof(Phase2) ? Round : sizeof(Phase2);
        Exact = malloc(Length + !Length);
        memcpy(Exact, Phase2, Length);
        for (i = 0; Round >= sizeof(Phase2) && i < 1 + Round % 3; i++)
            Exact[8 + Random() % (Length - 8)] = (UCHAR)Random();
        Ike1ListInitialize(&List, Exact, Length);
        for (Count = 0; Ike1Next(&List, &t); Count++)
        {
            if (t.Raw < Exact || t.RawLength < 4 || t.Raw + t.RawLength > Exact + Length)
                CHECK(!"outside");
        }
        CHECK(Count <= Length / 8);
        if (Round < sizeof(Phase2))
            CHECK((Count == 0) == (Length < 60) && List.Bad == (Length != 8 && Length != 60));
        free(Exact);
    }
}

int main(void)
{
    Writing();
    Reading();
    Choosing();
    Damaged();
    Replays();
    Padding();
    OldWriting();
    OldReading();
    OldDamaged();
    printf("%d checks, %d failures\n", Checks, Failures);
    return Failures != 0;
}
