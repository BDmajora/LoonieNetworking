/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Reading and writing IKE payloads, and the checks on ESP packets that need no key
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

static
ULONG
Get(
    _In_ const UCHAR *Data,
    _In_ ULONG Bytes)
{
    ULONG Value = 0;

    while (Bytes--)
        Value = Value << 8 | *Data++;
    return Value;
}

static
VOID
Put(
    _Out_ PUCHAR Data,
    _In_ ULONG Value,
    _In_ ULONG Bytes)
{
    while (Bytes--)
    {
        Data[Bytes] = (UCHAR)Value;
        Value >>= 8;
    }
}

VOID
IkeReaderInitialize(
    PIKE_READER Reader,
    UCHAR First,
    const UCHAR *Data,
    ULONG Length)
{
    Reader->Data = Data;
    Reader->Length = Length;
    Reader->Next = First;
    Reader->Bad = FALSE;
}

BOOLEAN
IkeRead(
    PIKE_READER Reader,
    PIKE_PAYLOAD Payload)
{
    ULONG Length;

    if (Reader->Bad || Reader->Next == IKE_PAYLOAD_NONE)
        return FALSE;
    Length = Reader->Length >= 4 ? Get(Reader->Data + 2, 2) : 0;
    if (Length < 4 || Length > Reader->Length)
    {
        Reader->Bad = TRUE;
        return FALSE;
    }
    Payload->Type = Reader->Next;
    Payload->Next = Reader->Data[0];
    Payload->Critical = Reader->Data[1] >> 7;
    Payload->Data = Reader->Data + 4;
    Payload->Length = Length - 4;
    /* The next payload an encrypted one names is the first inside it */
    Reader->Next = Payload->Type == IKE_PAYLOAD_SK || Payload->Type == IKE_PAYLOAD_SKF ? IKE_PAYLOAD_NONE : Payload->Next;
    Reader->Data += Length;
    Reader->Length -= Length;
    return TRUE;
}

VOID
IkeWriterInitialize(
    PIKE_WRITER Writer,
    PUCHAR Buffer,
    ULONG Size,
    PUCHAR FirstField)
{
    Writer->Buffer = Buffer;
    Writer->Size = Size;
    Writer->Used = 0;
    Writer->NextField = FirstField;
    Writer->Open = NULL;
    Writer->Overflow = FALSE;
    *FirstField = IKE_PAYLOAD_NONE;
}

VOID
IkePut(
    PIKE_WRITER Writer,
    const VOID *Data,
    ULONG Length)
{
    if (Writer->Overflow || Length > Writer->Size - Writer->Used)
    {
        Writer->Overflow = TRUE;
        return;
    }
    RtlCopyMemory(Writer->Buffer + Writer->Used, Data, Length);
    Writer->Used += Length;
}

VOID
IkePutNumber(
    PIKE_WRITER Writer,
    ULONG Value,
    ULONG Bytes)
{
    UCHAR Data[4];

    ASSERT(Bytes <= sizeof(Data));
    Put(Data, Value, Bytes);
    IkePut(Writer, Data, Bytes);
}

VOID
IkeBegin(
    PIKE_WRITER Writer,
    UCHAR Type)
{
    PUCHAR Header = Writer->Buffer + Writer->Used;

    ASSERT(!Writer->Open);
    IkePutNumber(Writer, 0, 4);
    if (Writer->Overflow)
        return;
    *Writer->NextField = Type;
    Writer->NextField = Header;
    Writer->Open = Header;
}

VOID
IkeEnd(
    PIKE_WRITER Writer)
{
    ULONG Length;

    if (Writer->Overflow)
        return;
    ASSERT(Writer->Open);
    Length = (ULONG)(Writer->Buffer + Writer->Used - Writer->Open);
    if (Length > MAXUSHORT)
        Writer->Overflow = TRUE;
    else
        Put(Writer->Open + 2, Length, 2);
    Writer->Open = NULL;
}

VOID
IkePutProposal(
    PIKE_WRITER Writer,
    UCHAR Number,
    UCHAR Protocol,
    const UCHAR *Spi,
    UCHAR SpiLength,
    const IKE_OFFER *Offers,
    ULONG Count,
    BOOLEAN Last)
{
    ULONG Start = Writer->Used, i;

    IkePutNumber(Writer, Last ? 0 : 2, 2);
    IkePutNumber(Writer, 0, 2);
    IkePutNumber(Writer, Number, 1);
    IkePutNumber(Writer, Protocol, 1);
    IkePutNumber(Writer, SpiLength, 1);
    IkePutNumber(Writer, Count, 1);
    IkePut(Writer, Spi, SpiLength);
    for (i = 0; i < Count; i++)
    {
        ASSERT(!i || Offers[i].Type >= Offers[i - 1].Type);
        IkePutNumber(Writer, i + 1 < Count ? 3 : 0, 1);
        IkePutNumber(Writer, 0, 1);
        IkePutNumber(Writer, Offers[i].KeyBits ? 12 : 8, 2);
        IkePutNumber(Writer, Offers[i].Type, 1);
        IkePutNumber(Writer, 0, 1);
        IkePutNumber(Writer, Offers[i].Id, 2);
        if (Offers[i].KeyBits)
        {
            IkePutNumber(Writer, 0x800E, 2);
            IkePutNumber(Writer, Offers[i].KeyBits, 2);
        }
    }
    if (!Writer->Overflow)
        Put(Writer->Buffer + Start + 2, Writer->Used - Start, 2);
}

/* Reads one proposal. Wanted, when given, says which transform to take where a kind has several */
static
BOOLEAN
ParseProposal(
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _In_opt_ const IKE_SUITE *Wanted,
    _Out_ PIKE_SUITE Suite,
    _Out_ PBOOLEAN Fits)
{
    BOOLEAN Named[IKE_TRANSFORM_TYPES] = {0}, Taken[IKE_TRANSFORM_TYPES] = {0};
    ULONG Count, Size, Attribute, Bits, Offset, i;
    UCHAR Type;
    USHORT Id;

    RtlZeroMemory(Suite, sizeof(*Suite));
    *Fits = TRUE;
    Suite->Proposal = Data[4];
    Suite->Protocol = Data[5];
    Suite->SpiLength = Data[6];
    Count = Data[7];
    if (Suite->SpiLength > sizeof(Suite->Spi) || 8u + Suite->SpiLength > Length)
        return FALSE;
    RtlCopyMemory(Suite->Spi, Data + 8, Suite->SpiLength);
    Data += 8 + Suite->SpiLength;
    Length -= 8 + Suite->SpiLength;

    for (i = 0; i < Count; i++)
    {
        Size = Length >= 8 ? Get(Data + 2, 2) : 0;
        if (Size < 8 || Size > Length)
            return FALSE;
        Type = Data[4];
        Id = (USHORT)Get(Data + 6, 2);
        Bits = 0;
        for (Offset = 8; Offset + 4 <= Size; Offset += Attribute)
        {
            Attribute = 4;
            if (Data[Offset] & 0x80)
            {
                if (Get(Data + Offset, 2) == 0x800E)
                    Bits = Get(Data + Offset + 2, 2);
            }
            else
            {
                Attribute += Get(Data + Offset + 2, 2);
            }
        }
        if (Type && Type < IKE_TRANSFORM_TYPES)
        {
            Named[Type] = TRUE;
            if (!Taken[Type] && (!Wanted || (Id == Wanted->Transform[Type] && (Type != IKE_TRANSFORM_ENCRYPTION || Bits == Wanted->KeyBits))))
            {
                Taken[Type] = TRUE;
                Suite->Transform[Type] = Id;
                if (Type == IKE_TRANSFORM_ENCRYPTION)
                    Suite->KeyBits = (USHORT)Bits;
            }
            else if (!Wanted)
            {
                *Fits = FALSE;      /* a choice has one of each kind */
            }
        }
        else
        {
            *Fits = FALSE;
        }
        Data += Size;
        Length -= Size;
    }
    for (Type = 1; Type < IKE_TRANSFORM_TYPES; Type++)
    {
        /* No integrity and no group are said by leaving them out as well */
        if (Named[Type] && !Taken[Type])
            *Fits = FALSE;
        if (Wanted && !Named[Type] && Wanted->Transform[Type] && Type != IKE_TRANSFORM_GROUP)
            *Fits = FALSE;
    }
    return Length == 0;
}

BOOLEAN
IkeParseChoice(
    const UCHAR *Data,
    ULONG Length,
    PIKE_SUITE Suite)
{
    BOOLEAN Fits;

    if (Length < 8 || Data[0] != 0 || Get(Data + 2, 2) != Length)
        return FALSE;
    return ParseProposal(Data, Length, NULL, Suite, &Fits) && Fits;
}

BOOLEAN
IkeParseRequest(
    const UCHAR *Data,
    ULONG Length,
    UCHAR Protocol,
    const IKE_SUITE *Wanted,
    PIKE_SUITE Suite)
{
    BOOLEAN Fits;
    ULONG Size;

    while (Length)
    {
        Size = Length >= 8 ? Get(Data + 2, 2) : 0;
        if (Size < 8 || Size > Length || !ParseProposal(Data, Size, Wanted, Suite, &Fits))
            return FALSE;
        if (Fits && Suite->Protocol == Protocol)
            return TRUE;
        Data += Size;
        Length -= Size;
    }
    return FALSE;
}

BOOLEAN
IkeOffered(
    const IKE_SUITE *Suite,
    const IKE_OFFER *Offers,
    ULONG Count)
{
    BOOLEAN Named, Found;
    UCHAR Type;
    ULONG i;

    for (Type = 1; Type < IKE_TRANSFORM_TYPES; Type++)
    {
        Named = Found = FALSE;
        for (i = 0; i < Count; i++)
        {
            if (Offers[i].Type != Type)
                continue;
            Named = TRUE;
            if (Offers[i].Id == Suite->Transform[Type] && (Type != IKE_TRANSFORM_ENCRYPTION || Offers[i].KeyBits == Suite->KeyBits))
                Found = TRUE;
        }
        if (Named ? !Found : Suite->Transform[Type] != 0)
            return FALSE;
    }
    return TRUE;
}

BOOLEAN
EspReplayCheck(
    const ESP_REPLAY *Replay,
    ULONG Sequence)
{
    if (!Sequence)
        return FALSE;
    if (Sequence > Replay->Top)
        return TRUE;
    if (Replay->Top - Sequence >= ESP_WINDOW)
        return FALSE;
    return !(Replay->Bits[Sequence % ESP_WINDOW / 32] >> (Sequence % 32) & 1);
}

VOID
EspReplayAccept(
    PESP_REPLAY Replay,
    ULONG Sequence)
{
    ULONG Next;

    ASSERT(EspReplayCheck(Replay, Sequence));
    if (Sequence > Replay->Top)
    {
        /* The places between the old top and the new one belonged to numbers a window ago */
        if (Sequence - Replay->Top >= ESP_WINDOW)
            RtlZeroMemory(Replay->Bits, sizeof(Replay->Bits));
        else
            for (Next = Replay->Top + 1; Next != Sequence; Next++)
                Replay->Bits[Next % ESP_WINDOW / 32] &= ~(1u << (Next % 32));
        Replay->Top = Sequence;
    }
    Replay->Bits[Sequence % ESP_WINDOW / 32] |= 1u << (Sequence % 32);
}

BOOLEAN
EspUnpad(
    const UCHAR *Data,
    ULONG Length,
    ULONG *Left,
    UCHAR *NextHeader)
{
    ULONG Padding, i;

    if (Length < 2)
        return FALSE;
    *NextHeader = Data[Length - 1];
    Padding = Data[Length - 2];
    if (Padding > Length - 2)
        return FALSE;
    *Left = Length - 2 - Padding;
    for (i = 0; i < Padding; i++)
    {
        if (Data[*Left + i] != (UCHAR)(i + 1))
            return FALSE;
    }
    return TRUE;
}

VOID
Ike1ListInitialize(
    PIKE1_LIST List,
    const UCHAR *Data,
    ULONG Length)
{
    RtlZeroMemory(List, sizeof(*List));
    /* The IPsec domain with a situation of identity only; anything else has labels that nobody uses */
    if (Length < 8 || Get(Data, 4) != 1 || Get(Data + 4, 4) != 1)
    {
        List->Bad = TRUE;
        return;
    }
    List->Proposals = Data + 8;
    List->ProposalsLength = Length - 8;
}

/* The substructures all begin with a reserved word and their length. Zero when it does not fit */
static
ULONG
PartLength(
    _In_reads_(Left) const UCHAR *Data,
    _In_ ULONG Left)
{
    ULONG Length;

    if (Left < 8)
        return 0;
    Length = Get(Data + 2, 2);
    return Length >= 8 && Length <= Left ? Length : 0;
}

static
BOOLEAN
ReadAttributes(
    _Inout_ PIKE1_TRANSFORM Transform,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    ULONG LifeType = Transform->Protocol == 1 ? IKE1_LIFE_TYPE : ESP1_LIFE_TYPE, Type, Value, Size, Skip, Kind = 0;

    while (Length)
    {
        if (Length < 4)
            return FALSE;
        Type = Get(Data, 2);
        Value = Get(Data + 2, 2);
        Data += 4;
        Length -= 4;
        if (!(Type & 0x8000))
        {
            Size = Value;
            if (!Size || Size > Length)
                return FALSE;
            /* Numbers may be longer than needed. One that does not fit means the most there is */
            for (Skip = 0; Skip < Size - 1 && !Data[Skip]; Skip++);
            Value = Size - Skip > 4 ? 0xFFFFFFFF : Get(Data + Skip, Size - Skip);
            Data += Size;
            Length -= Size;
        }
        Type &= 0x7FFF;
        if (Type == LifeType)
            Kind = Value;
        else if (Type == LifeType + 1 && Kind == 1)
            Transform->Seconds = Value;
        else if (Type == LifeType + 1 && Kind == 2)
            Transform->Kilobytes = Value;
        else if (Type < IKE1_ATTRIBUTES)
            Transform->Value[Type] = Value;
    }
    return TRUE;
}

BOOLEAN
Ike1Next(
    PIKE1_LIST List,
    PIKE1_TRANSFORM Transform)
{
    ULONG Length, SpiLength;

    while (!List->Bad && !List->TransformsLength && List->ProposalsLength)
    {
        Length = PartLength(List->Proposals, List->ProposalsLength);
        SpiLength = Length ? List->Proposals[6] : 0;
        if (!Length || SpiLength > Length - 8)
        {
            List->Bad = TRUE;
            break;
        }
        RtlZeroMemory(&List->Head, sizeof(List->Head));
        List->Head.Proposal = List->Proposals[4];
        List->Head.Protocol = List->Proposals[5];
        if (SpiLength == 4)
            RtlCopyMemory(List->Head.Spi, List->Proposals + 8, 4);
        List->Transforms = List->Proposals + 8 + SpiLength;
        List->TransformsLength = Length - 8 - SpiLength;
        List->Proposals += Length;
        List->ProposalsLength -= Length;
    }
    if (List->Bad || !List->TransformsLength)
        return FALSE;

    Length = PartLength(List->Transforms, List->TransformsLength);
    *Transform = List->Head;
    if (!Length || !ReadAttributes(Transform, List->Transforms + 8, Length - 8))
    {
        List->Bad = TRUE;
        return FALSE;
    }
    Transform->Id = List->Transforms[5];
    Transform->Raw = List->Transforms + 4;
    Transform->RawLength = Length - 4;
    List->Transforms += Length;
    List->TransformsLength -= Length;
    return TRUE;
}

VOID
Ike1PutSituation(
    PIKE_WRITER Writer)
{
    IkePutNumber(Writer, 1, 4);
    IkePutNumber(Writer, 1, 4);
}

ULONG
Ike1BeginProposal(
    PIKE_WRITER Writer,
    UCHAR Number,
    UCHAR Protocol,
    const UCHAR *Spi,
    UCHAR SpiLength,
    UCHAR Transforms)
{
    ULONG Start = Writer->Used;

    IkePutNumber(Writer, 0, 4);
    IkePutNumber(Writer, Number, 1);
    IkePutNumber(Writer, Protocol, 1);
    IkePutNumber(Writer, SpiLength, 1);
    IkePutNumber(Writer, Transforms, 1);
    IkePut(Writer, Spi, SpiLength);
    return Start;
}

VOID
Ike1PutRawTransform(
    PIKE_WRITER Writer,
    const UCHAR *Raw,
    ULONG Length)
{
    ASSERT(Length >= 4 && Length <= MAXUSHORT - 4);
    IkePutNumber(Writer, Length + 4, 4);
    IkePut(Writer, Raw, Length);
}

VOID
Ike1PutTransform(
    PIKE_WRITER Writer,
    UCHAR Number,
    UCHAR Id,
    const IKE1_ATTRIBUTE *Attributes,
    ULONG Count,
    BOOLEAN Last)
{
    ULONG Length = 8, i;

    for (i = 0; i < Count; i++)
        Length += Attributes[i].Value > MAXUSHORT ? 8 : 4;
    IkePutNumber(Writer, (Last ? 0 : 3u << 24) | Length, 4);
    IkePutNumber(Writer, Number, 1);
    IkePutNumber(Writer, Id, 1);
    IkePutNumber(Writer, 0, 2);
    for (i = 0; i < Count; i++)
    {
        ASSERT(Attributes[i].Type && Attributes[i].Type < 0x8000);
        if (Attributes[i].Value > MAXUSHORT)
        {
            IkePutNumber(Writer, (ULONG)Attributes[i].Type << 16 | 4, 4);
            IkePutNumber(Writer, Attributes[i].Value, 4);
        }
        else
        {
            IkePutNumber(Writer, (0x8000u | Attributes[i].Type) << 16 | Attributes[i].Value, 4);
        }
    }
}

VOID
Ike1EndProposal(
    PIKE_WRITER Writer,
    ULONG Start,
    BOOLEAN Last)
{
    if (!Writer->Overflow)
        Put(Writer->Buffer + Start, (Last ? 0 : 2u << 24) | (Writer->Used - Start), 4);
}
