/*
 * PROJECT:     LiberNT DNS API
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     DNS messages: writing questions, reading records, carrying records between processes
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif193@gmail.com>
 *              Copyright 2026 LiberNT
 */

#include <stdarg.h>
#include <string.h>

#define WIN32_NO_STATUS
#define _INC_WINDOWS
#define COM_NO_WINDOWS_H
#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <windns.h>
#define NTOS_MODE_USER
#include <ndk/rtlfuncs.h>

#define NDEBUG
#include <debug.h>

#include "message.h"

#define DNS_MESSAGE_HEADER 12
#define DNS_MESSAGE_BLOB 0xFF
#define DNS_MESSAGE_NAME_BYTES (DNS_MAX_NAME_BUFFER_LENGTH * 3)

typedef struct _DNS_MESSAGE_PACKED
{
    WORD Type;
    WORD Section;
    DWORD Flags;
    DWORD Ttl;
    DWORD Head;
    DWORD Strings;
    DWORD Tail;
} DNS_MESSAGE_PACKED, *PDNS_MESSAGE_PACKED;

C_ASSERT(sizeof(DNS_MESSAGE_PACKED) == 24);

static const DNS_MESSAGE_LAYOUT DnsMessageLayouts[] =
{
    {DNS_TYPE_NS, 0, 1, 0},
    {DNS_TYPE_MD, 0, 1, 0},
    {DNS_TYPE_MF, 0, 1, 0},
    {DNS_TYPE_CNAME, 0, 1, 0},
    {DNS_TYPE_SOA, 0, 2, 20},
    {DNS_TYPE_MB, 0, 1, 0},
    {DNS_TYPE_MG, 0, 1, 0},
    {DNS_TYPE_MR, 0, 1, 0},
    {DNS_TYPE_PTR, 0, 1, 0},
    {DNS_TYPE_MINFO, 0, 2, 0},
    {DNS_TYPE_MX, 0, 1, 4},
    {DNS_TYPE_RP, 0, 2, 0},
    {DNS_TYPE_AFSDB, 0, 1, 4},
    {DNS_TYPE_RT, 0, 1, 4},
    {DNS_TYPE_SIG, 20, 1, DNS_MESSAGE_BLOB},
    {DNS_TYPE_NXT, 0, 1, DNS_MESSAGE_BLOB},
    {DNS_TYPE_SRV, 0, 1, 8},
    {DNS_TYPE_NAPTR, 4, 4, 0},
    {DNS_TYPE_DNAME, 0, 1, 0},
    {DNS_MESSAGE_TYPE_RRSIG, 20, 1, DNS_MESSAGE_BLOB},
    {DNS_MESSAGE_TYPE_NSEC, 0, 1, DNS_MESSAGE_BLOB},
};

C_ASSERT(FIELD_OFFSET(DNS_MX_DATAW, wPreference) == sizeof(PVOID));
C_ASSERT(FIELD_OFFSET(DNS_SRV_DATAW, wPriority) == sizeof(PVOID));
C_ASSERT(FIELD_OFFSET(DNS_SOA_DATAW, dwSerialNo) == 2 * sizeof(PVOID));
C_ASSERT(FIELD_OFFSET(DNS_RRSIG_DATAW, pNameSigner) == ALIGN_UP_BY(20, sizeof(PVOID)));
C_ASSERT(FIELD_OFFSET(DNS_RRSIG_DATAW, Signature) == ALIGN_UP_BY(20, sizeof(PVOID)) + sizeof(PVOID));
C_ASSERT(FIELD_OFFSET(DNS_NSEC_DATAW, wTypeBitMapsLength) == sizeof(PVOID));
C_ASSERT(FIELD_OFFSET(DNS_TXT_DATAW, pStringArray) == sizeof(PVOID));

static
BOOL
DnsMessageIsText(WORD Type)
{
    return Type == DNS_TYPE_HINFO || Type == DNS_TYPE_TEXT || Type == DNS_TYPE_X25 || Type == DNS_TYPE_ISDN;
}

static
const DNS_MESSAGE_LAYOUT *
DnsMessageFindLayout(WORD Type)
{
    ULONG i;

    for (i = 0; i < ARRAYSIZE(DnsMessageLayouts); i++)
    {
        if (DnsMessageLayouts[i].Type == Type)
            return &DnsMessageLayouts[i];
    }
    return NULL;
}

VOID
DnsMessageFields(const DNS_RECORDW *Record, PDNS_MESSAGE_FIELDS Fields)
{
    PBYTE Data = (PBYTE)&Record->Data;
    const DNS_MESSAGE_LAYOUT *Layout;
    DWORD First, After;

    RtlZeroMemory(Fields, sizeof(*Fields));
    if (DnsMessageIsText(Record->wType))
    {
        Fields->Head = sizeof(DWORD);
        Fields->Pointers = Record->Data.TXT.dwStringCount;
        Fields->Strings = (PVOID *)Record->Data.TXT.pStringArray;
        return;
    }

    Layout = DnsMessageFindLayout(Record->wType);
    if (!Layout)
    {
        Fields->Head = Record->wDataLength;
        return;
    }

    First = ALIGN_UP_BY(Layout->Head, sizeof(PVOID));
    After = First + Layout->Pointers * sizeof(PVOID);
    Fields->Head = Layout->Head;
    Fields->Pointers = Layout->Pointers;
    Fields->Strings = (PVOID *)(Data + First);
    Fields->Tail = Data + After;
    if (Layout->Tail != DNS_MESSAGE_BLOB)
        Fields->TailLength = Layout->Tail;
    else if (Record->wDataLength > After)
        Fields->TailLength = Record->wDataLength - After;
}

static
PDNS_RECORDW
DnsMessageAllocateRecord(WORD Type, DWORD Head, DWORD Pointers, DWORD Tail)
{
    const DNS_MESSAGE_LAYOUT *Layout = DnsMessageFindLayout(Type);
    PDNS_RECORDW Record;
    DWORD Length;

    if (DnsMessageIsText(Type))
        Length = (Type == DNS_TYPE_TEXT ? sizeof(DNS_TXT_DATAW) : FIELD_OFFSET(DNS_TXT_DATAW, pStringArray)) + Pointers * sizeof(PVOID);
    else if (Layout)
        Length = ALIGN_UP_BY(Head, sizeof(PVOID)) + Pointers * sizeof(PVOID) + Tail;
    else
        Length = Head;
    if (Layout && Layout->Tail != DNS_MESSAGE_BLOB)
        Length = ALIGN_UP_BY(Length, sizeof(PVOID));
    if (Length > MAXWORD)
        return NULL;

    Record = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY,
                             max(sizeof(DNS_RECORDW), FIELD_OFFSET(DNS_RECORDW, Data) + Length));
    if (!Record)
        return NULL;
    Record->wType = Type;
    Record->wDataLength = (WORD)Length;
    Record->Flags.S.CharSet = DnsCharSetUnicode;
    if (DnsMessageIsText(Type))
        Record->Data.TXT.dwStringCount = Pointers;
    return Record;
}

VOID
DnsMessageFreeRecords(PDNS_RECORDW Records)
{
    PDNS_RECORDW Next;
    DNS_MESSAGE_FIELDS Fields;
    DWORD i;

    for (; Records; Records = Next)
    {
        Next = Records->pNext;
        if (Records->pName)
            RtlFreeHeap(RtlGetProcessHeap(), 0, Records->pName);
        DnsMessageFields(Records, &Fields);
        for (i = 0; i < Fields.Pointers; i++)
        {
            if (Fields.Strings[i])
                RtlFreeHeap(RtlGetProcessHeap(), 0, Fields.Strings[i]);
        }
        RtlFreeHeap(RtlGetProcessHeap(), 0, Records);
    }
}

INT
DnsMessageWriteQuery(PCWSTR Name, WORD Type, WORD Id, DWORD Flags, PUCHAR Packet, INT Capacity)
{
    CHAR Utf8[DNS_MESSAGE_NAME_BYTES];
    PCHAR Label, Next;
    INT Offset = DNS_MESSAGE_HEADER;

    if (Capacity < DNS_MESSAGE_HEADER + 5 + 11 ||
        !WideCharToMultiByte(CP_UTF8, 0, Name, -1, Utf8, sizeof(Utf8), NULL, NULL))
        return -1;

    RtlZeroMemory(Packet, DNS_MESSAGE_HEADER);
    Packet[0] = (UCHAR)(Id >> 8);
    Packet[1] = (UCHAR)Id;
    Packet[2] = (Flags & DNS_MESSAGE_RECURSION) ? 0x01 : 0x00;
    Packet[3] = (Flags & DNS_MESSAGE_CHECKING_DISABLED) ? 0x10 : 0x00;
    Packet[5] = 1;

    for (Label = Utf8; *Label && strcmp(Label, "."); Label = Next)
    {
        SIZE_T Length;

        Next = strchr(Label, '.');
        Length = Next ? (SIZE_T)(Next - Label) : strlen(Label);
        if (!Length || Length > 63 || Offset + (INT)Length + 1 > Capacity - 5 - 11 ||
            Offset + (INT)Length + 2 - DNS_MESSAGE_HEADER > 255)
            return -1;
        Packet[Offset++] = (UCHAR)Length;
        RtlCopyMemory(Packet + Offset, Label, Length);
        Offset += (INT)Length;
        if (!Next)
            break;
        Next++;
    }
    Packet[Offset++] = 0;
    Packet[Offset++] = (UCHAR)(Type >> 8);
    Packet[Offset++] = (UCHAR)Type;
    Packet[Offset++] = 0;
    Packet[Offset++] = 1;

    if (Flags & DNS_MESSAGE_DNSSEC_OK)
    {
        static const UCHAR Extended[11] = {0, 0, 41, 0x04, 0xD0, 0, 0, 0x80, 0, 0, 0};

        RtlCopyMemory(Packet + Offset, Extended, sizeof(Extended));
        Offset += sizeof(Extended);
        Packet[11] = 1;
    }
    ASSERT(Offset <= Capacity);
    return Offset;
}

INT
DnsMessageReadName(const UCHAR *Packet, INT Length, INT Offset, PWSTR Name, INT Count)
{
    CHAR Utf8[DNS_MESSAGE_NAME_BYTES];
    INT Out = 0, End = -1, Jumps = 0;

    for (;;)
    {
        UCHAR Label;

        if (Offset >= Length)
            return -1;
        Label = Packet[Offset];
        if ((Label & 0xC0) == 0xC0)
        {
            if (Offset + 1 >= Length || ++Jumps > 32)
                return -1;
            if (End < 0)
                End = Offset + 2;
            Offset = ((Label & 0x3F) << 8) | Packet[Offset + 1];
            continue;
        }
        if (Label & 0xC0)
            return -1;
        Offset++;
        if (!Label)
            break;
        if (Offset + Label > Length || Out + Label + 2 >= (INT)sizeof(Utf8))
            return -1;
        if (Out)
            Utf8[Out++] = '.';
        RtlCopyMemory(Utf8 + Out, Packet + Offset, Label);
        Out += Label;
        Offset += Label;
    }
    if (!Out)
        Utf8[Out++] = '.';
    Utf8[Out] = 0;
    if (!MultiByteToWideChar(CP_UTF8, 0, Utf8, -1, Name, Count))
        return -1;
    return End >= 0 ? End : Offset;
}

WORD
DnsMessageWord(const UCHAR *Data)
{
    return (WORD)((Data[0] << 8) | Data[1]);
}

DWORD
DnsMessageDword(const UCHAR *Data)
{
    return ((DWORD)Data[0] << 24) | ((DWORD)Data[1] << 16) | ((DWORD)Data[2] << 8) | Data[3];
}

static
PWSTR
DnsMessageCopyText(const UCHAR *Text, INT Length)
{
    INT Count = Length ? MultiByteToWideChar(CP_UTF8, 0, (PCSTR)Text, Length, NULL, 0) : 0;
    PWSTR Copy = RtlAllocateHeap(RtlGetProcessHeap(), 0, (Count + 1) * sizeof(WCHAR));

    if (!Copy)
        return NULL;
    if (Count)
        MultiByteToWideChar(CP_UTF8, 0, (PCSTR)Text, Length, Copy, Count);
    Copy[Count] = UNICODE_NULL;
    return Copy;
}

static
INT
DnsMessageCopyName(const UCHAR *Packet, INT Length, INT Offset, PVOID *Copy)
{
    WCHAR Name[DNS_MAX_NAME_BUFFER_LENGTH];
    SIZE_T Size;

    Offset = DnsMessageReadName(Packet, Length, Offset, Name, ARRAYSIZE(Name));
    if (Offset < 0)
        return -1;
    Size = (wcslen(Name) + 1) * sizeof(WCHAR);
    *Copy = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
    if (!*Copy)
        return -1;
    RtlCopyMemory(*Copy, Name, Size);
    return Offset;
}

static
DNS_STATUS
DnsMessageReadText(const UCHAR *Data, INT Length, WORD Type, PDNS_RECORDW *Result)
{
    PDNS_RECORDW Record;
    DWORD Strings = 0, i;
    INT Offset;

    for (Offset = 0; Offset < Length; Offset += Data[Offset] + 1)
        Strings++;
    if (Offset != Length || !Strings)
        return DNS_ERROR_BAD_PACKET;
    Record = DnsMessageAllocateRecord(Type, 0, Strings, 0);
    if (!Record)
        return ERROR_OUTOFMEMORY;
    *Result = Record;
    for (i = 0, Offset = 0; i < Strings; i++)
    {
        Record->Data.TXT.pStringArray[i] = DnsMessageCopyText(Data + Offset + 1, Data[Offset]);
        if (!Record->Data.TXT.pStringArray[i])
            return ERROR_OUTOFMEMORY;
        Offset += Data[Offset] + 1;
    }
    ASSERT(Offset == Length);
    return ERROR_SUCCESS;
}

/* The fixed values in front of a variable part, each at the offset the public structure gives it */
static
DNS_STATUS
DnsMessageReadBinary(const UCHAR *Data, INT Length, WORD Type, PDNS_RECORDW *Result)
{
    PDNS_RECORDW Record;
    PBYTE Out;
    INT Skip = 0, Head = 0;

    switch (Type)
    {
    case DNS_TYPE_A:
        if (Length != sizeof(DNS_A_DATA))
            return DNS_ERROR_BAD_PACKET;
        break;
    case DNS_TYPE_AAAA:
        if (Length != sizeof(DNS_AAAA_DATA))
            return DNS_ERROR_BAD_PACKET;
        break;
    case DNS_TYPE_ATMA:
        if (Length < 1 || Length > 1 + DNS_ATMA_MAX_ADDR_LENGTH)
            return DNS_ERROR_BAD_PACKET;
        break;
    case DNS_MESSAGE_TYPE_DS:
        Skip = 4;
        Head = 8;
        break;
    case DNS_MESSAGE_TYPE_DNSKEY:
        Skip = 4;
        Head = 8;
        break;
    case DNS_MESSAGE_TYPE_TLSA:
        Skip = 3;
        Head = 9;
        break;
    case DNS_MESSAGE_TYPE_NSEC3:
    case DNS_MESSAGE_TYPE_NSEC3PARAM:
        Skip = 5;
        Head = 8;
        break;
    case DNS_TYPE_NULL:
    case DNS_TYPE_WKS:
    case DNS_TYPE_KEY:
    case DNS_TYPE_OPT:
        return DNS_ERROR_BAD_PACKET;
    }
    if (Length < Skip)
        return DNS_ERROR_BAD_PACKET;

    if (Type == DNS_MESSAGE_TYPE_NSEC3)
    {
        if (Length < 5 + Data[4] + 1 || Length < 5 + Data[4] + 1 + Data[5 + Data[4]])
            return DNS_ERROR_BAD_PACKET;
        Record = DnsMessageAllocateRecord(Type, Head + Length - Skip - 1, 0, 0);
    }
    else if (Type == DNS_TYPE_ATMA)
    {
        Record = DnsMessageAllocateRecord(Type, sizeof(DNS_ATMA_DATA), 0, 0);
    }
    else
    {
        Record = DnsMessageAllocateRecord(Type, Head + Length - Skip, 0, 0);
    }
    if (!Record)
        return ERROR_OUTOFMEMORY;
    *Result = Record;
    Out = (PBYTE)&Record->Data;

    switch (Type)
    {
    case DNS_MESSAGE_TYPE_DS:
        *(PWORD)Out = DnsMessageWord(Data);
        Out[2] = Data[2];
        Out[3] = Data[3];
        *(PWORD)(Out + 4) = (WORD)(Length - Skip);
        break;
    case DNS_MESSAGE_TYPE_DNSKEY:
        *(PWORD)Out = DnsMessageWord(Data);
        Out[2] = Data[2];
        Out[3] = Data[3];
        *(PWORD)(Out + 4) = (WORD)(Length - Skip);
        break;
    case DNS_MESSAGE_TYPE_TLSA:
        RtlCopyMemory(Out, Data, 3);
        *(PWORD)(Out + 4) = (WORD)(Length - Skip);
        break;
    case DNS_MESSAGE_TYPE_NSEC3:
    {
        INT Salt = Data[4], Hash = Data[5 + Salt];

        Out[0] = Data[0];
        Out[1] = Data[1];
        *(PWORD)(Out + 2) = DnsMessageWord(Data + 2);
        Out[4] = (BYTE)Salt;
        Out[5] = (BYTE)Hash;
        *(PWORD)(Out + 6) = (WORD)(Length - 6 - Salt - Hash);
        RtlCopyMemory(Out + 8, Data + 5, Salt);
        RtlCopyMemory(Out + 8 + Salt, Data + 6 + Salt, Length - 6 - Salt);
        return ERROR_SUCCESS;
    }
    case DNS_MESSAGE_TYPE_NSEC3PARAM:
        Out[0] = Data[0];
        Out[1] = Data[1];
        *(PWORD)(Out + 2) = DnsMessageWord(Data + 2);
        Out[4] = Data[4];
        break;
    case DNS_TYPE_A:
    case DNS_TYPE_AAAA:
    case DNS_TYPE_ATMA:
        break;
    default:
        Record->Flags.DW |= DNS_MESSAGE_FLAG_RAW;
        break;
    }
    RtlCopyMemory(Out + Head, Data + Skip, Length - Skip);
    return ERROR_SUCCESS;
}

static
DNS_STATUS
DnsMessageReadNames(const UCHAR *Packet, INT Length, INT Data, INT DataLength, const DNS_MESSAGE_LAYOUT *Layout,
                    PDNS_RECORDW *Result)
{
    INT Offset = Data, End = Data + DataLength, Rest;
    WCHAR Name[DNS_MAX_NAME_BUFFER_LENGTH];
    PDNS_RECORDW Record;
    PBYTE Out;
    PVOID *Strings;
    DWORD Wire = Layout->Type == DNS_TYPE_MX || Layout->Type == DNS_TYPE_AFSDB || Layout->Type == DNS_TYPE_RT ? 2 :
                 Layout->Type == DNS_TYPE_SRV ? 6 :
                 Layout->Type == DNS_TYPE_SIG || Layout->Type == DNS_MESSAGE_TYPE_RRSIG ? 18 :
                 Layout->Type == DNS_TYPE_NAPTR ? 4 : 0;
    ULONG i;

    if (DataLength <= (INT)Wire || Layout->Type == DNS_TYPE_NXT)
        return DNS_ERROR_BAD_PACKET;

    Offset += Wire;
    for (i = 0; i < Layout->Pointers; i++)
    {
        if (Layout->Type == DNS_TYPE_NAPTR && i < 3)
            Offset = Offset < End ? Offset + Packet[Offset] + 1 : -1;
        else
            Offset = DnsMessageReadName(Packet, Length, Offset, Name, ARRAYSIZE(Name));
        if (Offset < 0 || Offset > End)
            return DNS_ERROR_BAD_PACKET;
    }
    Rest = End - Offset;
    if (Layout->Type == DNS_TYPE_SOA ? Rest < 20 : Layout->Tail != DNS_MESSAGE_BLOB && Rest != 0)
        return DNS_ERROR_BAD_PACKET;

    Record = DnsMessageAllocateRecord(Layout->Type, Layout->Head, Layout->Pointers,
                                      Layout->Type == DNS_MESSAGE_TYPE_NSEC ? 4 + Rest :
                                      Layout->Tail == DNS_MESSAGE_BLOB ? Rest : Layout->Tail);
    if (!Record)
        return ERROR_OUTOFMEMORY;
    *Result = Record;
    Out = (PBYTE)&Record->Data;
    Strings = (PVOID *)(Out + ALIGN_UP_BY(Layout->Head, sizeof(PVOID)));

    Offset = Data + Wire;
    for (i = 0; i < Layout->Pointers; i++)
    {
        if (Layout->Type == DNS_TYPE_NAPTR && i < 3)
        {
            Strings[i] = DnsMessageCopyText(Packet + Offset + 1, Packet[Offset]);
            Offset += Packet[Offset] + 1;
        }
        else
        {
            Offset = DnsMessageCopyName(Packet, Length, Offset, &Strings[i]);
        }
        if (Offset < 0 || !Strings[i])
            return ERROR_OUTOFMEMORY;
    }
    ASSERT(End - Offset == Rest);

    Packet += Data;
    Offset -= Data;
    switch (Layout->Type)
    {
    case DNS_TYPE_MX:
    case DNS_TYPE_AFSDB:
    case DNS_TYPE_RT:
        Record->Data.MX.wPreference = DnsMessageWord(Packet);
        break;
    case DNS_TYPE_SRV:
        Record->Data.SRV.wPriority = DnsMessageWord(Packet);
        Record->Data.SRV.wWeight = DnsMessageWord(Packet + 2);
        Record->Data.SRV.wPort = DnsMessageWord(Packet + 4);
        break;
    case DNS_TYPE_SOA:
        Record->Data.SOA.dwSerialNo = DnsMessageDword(Packet + Offset);
        Record->Data.SOA.dwRefresh = DnsMessageDword(Packet + Offset + 4);
        Record->Data.SOA.dwRetry = DnsMessageDword(Packet + Offset + 8);
        Record->Data.SOA.dwExpire = DnsMessageDword(Packet + Offset + 12);
        Record->Data.SOA.dwDefaultTtl = DnsMessageDword(Packet + Offset + 16);
        break;
    case DNS_TYPE_NAPTR:
        *(PWORD)Out = DnsMessageWord(Packet);
        *(PWORD)(Out + 2) = DnsMessageWord(Packet + 2);
        break;
    case DNS_TYPE_SIG:
    case DNS_MESSAGE_TYPE_RRSIG:
        *(PWORD)Out = DnsMessageWord(Packet);
        Out[2] = Packet[2];
        Out[3] = Packet[3];
        *(PDWORD)(Out + 4) = DnsMessageDword(Packet + 4);
        *(PDWORD)(Out + 8) = DnsMessageDword(Packet + 8);
        *(PDWORD)(Out + 12) = DnsMessageDword(Packet + 12);
        *(PWORD)(Out + 16) = DnsMessageWord(Packet + 16);
        RtlCopyMemory(&Strings[1], Packet + Offset, Rest);
        break;
    case DNS_MESSAGE_TYPE_NSEC:
        *(PWORD)&Strings[1] = (WORD)Rest;
        RtlCopyMemory((PBYTE)&Strings[1] + 4, Packet + Offset, Rest);
        break;
    }
    return ERROR_SUCCESS;
}

/* Record is NULL with success for a record that is skipped: another class, or data that does not fit its type */
DNS_STATUS
DnsMessageReadRecord(const UCHAR *Packet, INT Length, INT *Offset, DWORD Section, PDNS_RECORDW *Record)
{
    INT Name = *Offset, Data, DataLength;
    const DNS_MESSAGE_LAYOUT *Layout;
    WCHAR Owner[DNS_MAX_NAME_BUFFER_LENGTH];
    DNS_STATUS Status;
    WORD Type;

    *Record = NULL;
    Data = DnsMessageReadName(Packet, Length, Name, Owner, ARRAYSIZE(Owner));
    if (Data < 0 || Data + 10 > Length)
        return DNS_ERROR_BAD_PACKET;
    DataLength = DnsMessageWord(Packet + Data + 8);
    Data += 10;
    if (Data + DataLength > Length)
        return DNS_ERROR_BAD_PACKET;
    *Offset = Data + DataLength;
    if (DnsMessageWord(Packet + Data - 8) != DNS_CLASS_INTERNET)
        return ERROR_SUCCESS;

    Type = DnsMessageWord(Packet + Data - 10);
    Layout = DnsMessageFindLayout(Type);
    if (DnsMessageIsText(Type))
        Status = DnsMessageReadText(Packet + Data, DataLength, Type, Record);
    else if (Layout)
        Status = DnsMessageReadNames(Packet, Length, Data, DataLength, Layout, Record);
    else
        Status = DnsMessageReadBinary(Packet + Data, DataLength, Type, Record);

    if (*Record)
    {
        PVOID Copy = NULL;

        (*Record)->Flags.S.Section = Section;
        (*Record)->dwTtl = DnsMessageDword(Packet + Data - 6);
        if (Status == ERROR_SUCCESS && DnsMessageCopyName(Packet, Length, Name, &Copy) < 0)
            Status = ERROR_OUTOFMEMORY;
        (*Record)->pName = Copy;
        if (Status != ERROR_SUCCESS)
        {
            DnsMessageFreeRecords(*Record);
            *Record = NULL;
        }
    }
    return Status == DNS_ERROR_BAD_PACKET ? ERROR_SUCCESS : Status;
}

static
DWORD
DnsMessagePackBytes(PBYTE Buffer, DWORD Offset, const VOID *Data, DWORD Length)
{
    if (Buffer && Length)
        RtlCopyMemory(Buffer + Offset, Data, Length);
    return Offset + Length;
}

static
DWORD
DnsMessagePackString(PBYTE Buffer, DWORD Offset, PCWSTR String)
{
    DWORD Length = String ? (DWORD)(wcslen(String) + 1) * sizeof(WCHAR) : 0;

    Offset = DnsMessagePackBytes(Buffer, Offset, &Length, sizeof(Length));
    return DnsMessagePackBytes(Buffer, Offset, String, Length);
}

static
DWORD
DnsMessagePackAll(const DNS_RECORDW *Records, PBYTE Buffer)
{
    DWORD Offset = 0, i;

    for (; Records; Records = Records->pNext)
    {
        DNS_MESSAGE_PACKED Packed;
        DNS_MESSAGE_FIELDS Fields;

        DnsMessageFields(Records, &Fields);
        Packed.Type = Records->wType;
        Packed.Section = (WORD)Records->Flags.S.Section;
        Packed.Flags = Records->Flags.DW & DNS_MESSAGE_FLAG_RAW;
        Packed.Ttl = Records->dwTtl;
        Packed.Head = Fields.Head;
        Packed.Strings = Fields.Pointers;
        Packed.Tail = Fields.TailLength;
        Offset = DnsMessagePackBytes(Buffer, Offset, &Packed, sizeof(Packed));
        Offset = DnsMessagePackString(Buffer, Offset, Records->pName);
        Offset = DnsMessagePackBytes(Buffer, Offset, &Records->Data, Fields.Head);
        for (i = 0; i < Fields.Pointers; i++)
            Offset = DnsMessagePackString(Buffer, Offset, Fields.Strings[i]);
        Offset = DnsMessagePackBytes(Buffer, Offset, Fields.Tail, Fields.TailLength);
    }
    return Offset;
}

/* One form for the 32-bit and 64-bit callers of the resolver service, whose DNS_RECORD differ */
DNS_STATUS
DnsMessagePack(const DNS_RECORDW *Records, PBYTE *Buffer, PDWORD Length)
{
    DWORD Size = DnsMessagePackAll(Records, NULL);

    *Buffer = NULL;
    *Length = 0;
    if (!Size)
        return ERROR_SUCCESS;
    *Buffer = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
    if (!*Buffer)
        return ERROR_OUTOFMEMORY;
    *Length = DnsMessagePackAll(Records, *Buffer);
    ASSERT(*Length == Size);
    return ERROR_SUCCESS;
}

static
BOOL
DnsMessageUnpackBytes(const BYTE *Buffer, DWORD Size, PDWORD Offset, PVOID Data, DWORD Length)
{
    ASSERT(*Offset <= Size);
    if (Length > Size - *Offset)
        return FALSE;
    if (Length)
        RtlCopyMemory(Data, Buffer + *Offset, Length);
    *Offset += Length;
    return TRUE;
}

static
BOOL
DnsMessageUnpackString(const BYTE *Buffer, DWORD Size, PDWORD Offset, PVOID *String)
{
    DWORD Length;

    if (!DnsMessageUnpackBytes(Buffer, Size, Offset, &Length, sizeof(Length)))
        return FALSE;
    if (!Length)
        return TRUE;
    if (Length % sizeof(WCHAR) || Length > Size - *Offset)
        return FALSE;
    *String = RtlAllocateHeap(RtlGetProcessHeap(), 0, Length);
    if (!*String || !DnsMessageUnpackBytes(Buffer, Size, Offset, *String, Length))
        return FALSE;
    return ((PWSTR)*String)[Length / sizeof(WCHAR) - 1] == UNICODE_NULL;
}

DNS_STATUS
DnsMessageUnpack(const BYTE *Buffer, DWORD Length, PDNS_RECORDW *Records)
{
    PDNS_RECORDW *Tail = Records;
    DWORD Offset = 0, i;

    *Records = NULL;
    while (Offset < Length)
    {
        DNS_MESSAGE_PACKED Packed;
        DNS_MESSAGE_FIELDS Fields;
        PDNS_RECORDW Record;
        PVOID Name = NULL;
        BOOL Ok;

        if (!DnsMessageUnpackBytes(Buffer, Length, &Offset, &Packed, sizeof(Packed)) ||
            Packed.Head > MAXWORD || Packed.Strings > MAXWORD || Packed.Tail > MAXWORD)
            goto Fail;
        Record = DnsMessageAllocateRecord(Packed.Type, Packed.Head, Packed.Strings, Packed.Tail);
        if (!Record)
            goto Fail;
        *Tail = Record;
        Tail = &Record->pNext;
        DnsMessageFields(Record, &Fields);
        if (Fields.Head != Packed.Head || Fields.Pointers != Packed.Strings || Fields.TailLength != Packed.Tail)
        {
            Record->wType = 0;
            goto Fail;
        }
        Record->Flags.DW |= Packed.Flags & DNS_MESSAGE_FLAG_RAW;
        Record->Flags.S.Section = Packed.Section;
        Record->dwTtl = Packed.Ttl;
        Ok = DnsMessageUnpackString(Buffer, Length, &Offset, &Name);
        Record->pName = Name;
        if (!Ok || !DnsMessageUnpackBytes(Buffer, Length, &Offset, &Record->Data, Packed.Head))
            goto Fail;
        if (DnsMessageIsText(Packed.Type) && Record->Data.TXT.dwStringCount != Packed.Strings)
        {
            Record->Data.TXT.dwStringCount = Packed.Strings;
            goto Fail;
        }
        for (i = 0; i < Packed.Strings; i++)
        {
            if (!DnsMessageUnpackString(Buffer, Length, &Offset, &Fields.Strings[i]))
                goto Fail;
        }
        if (!DnsMessageUnpackBytes(Buffer, Length, &Offset, Fields.Tail, Packed.Tail))
            goto Fail;
    }
    return ERROR_SUCCESS;

Fail:
    DnsMessageFreeRecords(*Records);
    *Records = NULL;
    return ERROR_INVALID_DATA;
}
