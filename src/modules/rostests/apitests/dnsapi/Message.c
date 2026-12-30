/*
 * PROJECT:     LiberNT DNS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Records read from DNS messages, questions written to them
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>
#include <winsock2.h>
#include <windns.h>

#define OWNER "\1a\4test"
#define POINTER "\xc0\x0c"

typedef struct _SAMPLE
{
    WORD Type;
    const char *Data;
    WORD DataLength;
    WORD Size32;
    WORD Size64;
    BYTE Head[24];
    WORD HeadLength;
    PCWSTR Strings[4];
    WORD StringOffset32;
    WORD StringOffset64;
    const char *Tail;
    WORD TailLength;
} SAMPLE;

#define BYTES(x) x, sizeof(x) - 1

static const SAMPLE Samples[] =
{
    {DNS_TYPE_A, BYTES("\1\2\3\4"), 4, 4, {1, 2, 3, 4}, 4},
    {DNS_TYPE_PTR, BYTES("\1b" POINTER), 4, 8, {0}, 0, {L"b.a.test"}, 0, 0},
    {DNS_TYPE_MX, BYTES("\0\5\1m" POINTER), 8, 16, {0}, 0, {L"m.a.test"}, 0, 0, BYTES("\5\0")},
    {DNS_TYPE_SRV, BYTES("\0\1\0\2\0\120\1s" POINTER), 12, 16, {0}, 0, {L"s.a.test"}, 0, 0, BYTES("\1\0\2\0\120\0")},
    {DNS_TYPE_SOA, BYTES("\1n" POINTER "\1r" POINTER "\0\0\0\1\0\0\0\2\0\0\0\3\0\0\0\4\0\0\0\5"), 28, 40, {0}, 0,
     {L"n.a.test", L"r.a.test"}, 0, 0, BYTES("\1\0\0\0\2\0\0\0\3\0\0\0\4\0\0\0\5\0\0\0")},
    {DNS_TYPE_NAPTR, BYTES("\0\144\0\12\1U\3sip\0\1p" POINTER), 20, 40, {100, 0, 10, 0}, 4,
     {L"U", L"sip", L"", L"p.a.test"}, 4, 8},
    {DNS_TYPE_DNAME, BYTES("\1d" POINTER), 4, 8, {0}, 0, {L"d.a.test"}, 0, 0},
    {43, BYTES("\x12\x34\10\2ABCD"), 12, 12, {0x34, 0x12, 8, 2, 4, 0}, 6, {0}, 0, 0, BYTES("ABCD")},
    {46, BYTES("\0\1\10\3\0\0\0\74\0\0\0\310\0\0\0\144\x12\x34\1k\0SIGN"), 28, 36,
     {1, 0, 8, 3, 60, 0, 0, 0, 200, 0, 0, 0, 100, 0, 0, 0, 0x34, 0x12}, 18, {L"k"}, 20, 24, BYTES("SIGN")},
    {47, BYTES("\1x" POINTER "\0\2\x40\1"), 12, 16, {0}, 0, {L"x.a.test"}, 0, 0, BYTES("\4\0\0\0\0\2\x40\1")},
    {48, BYTES("\1\1\3\10KEYS"), 12, 12, {1, 1, 3, 8, 4, 0}, 6, {0}, 0, 0, BYTES("KEYS")},
    {50, BYTES("\1\0\0\5\2sa\3abc\0\1\x40"), 16, 16, {1, 0, 5, 0, 2, 3, 3, 0, 's', 'a', 'a', 'b', 'c', 0, 1, 0x40}, 16},
    {51, BYTES("\1\0\0\5\2sa"), 10, 10, {1, 0, 5, 0, 2}, 5, {0}, 0, 0, BYTES("sa")},
    {52, BYTES("\3\1\1ABCD"), 13, 13, {3, 1, 1, 0, 4, 0}, 6, {0}, 0, 0, BYTES("ABCD")},
    {257, BYTES("\0\5issueca.test"), 14, 14, {0, 5, 'i', 's', 's', 'u', 'e', 'c', 'a', '.', 't', 'e', 's', 't'}, 14},
};

typedef union _PACKET
{
    DNS_MESSAGE_BUFFER Message;
    BYTE Bytes[1500];
} PACKET;

static
WORD
Build(PACKET *Packet, WORD Answers, WORD Authority, WORD Additional)
{
    static const BYTE Question[] = OWNER "\0\0\1\0\1";

    memset(Packet, 0, sizeof(*Packet));
    Packet->Bytes[2] = 0x81;
    Packet->Bytes[3] = 0x80;
    Packet->Message.MessageHead.QuestionCount = 1;
    Packet->Message.MessageHead.AnswerCount = Answers;
    Packet->Message.MessageHead.NameServerCount = Authority;
    Packet->Message.MessageHead.AdditionalCount = Additional;
    memcpy(Packet->Bytes + 12, Question, sizeof(Question) - 1);
    return 12 + sizeof(Question) - 1;
}

static
WORD
Append(PACKET *Packet, WORD Length, WORD Type, const char *Data, WORD DataLength)
{
    BYTE Header[12] = {0xc0, 0x0c, (BYTE)(Type >> 8), (BYTE)Type, 0, 1, 0, 0, 0, 9, (BYTE)(DataLength >> 8), (BYTE)DataLength};

    memcpy(Packet->Bytes + Length, Header, sizeof(Header));
    memcpy(Packet->Bytes + Length + sizeof(Header), Data, DataLength);
    return Length + sizeof(Header) + DataLength;
}

static
VOID
TestSample(const SAMPLE *Sample)
{
    WORD Size = sizeof(PVOID) == 8 ? Sample->Size64 : Sample->Size32;
    WORD Strings = sizeof(PVOID) == 8 ? Sample->StringOffset64 : Sample->StringOffset32;
    DNS_STATUS Status;
    PDNS_RECORD Record = NULL, Copy;
    PBYTE Data;
    PACKET Packet;
    WORD Length;
    ULONG i;

    Length = Append(&Packet, Build(&Packet, 1, 0, 0), Sample->Type, Sample->Data, Sample->DataLength);
    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, Length, &Record);
    ok(Status == ERROR_SUCCESS, "type %u: %ld\n", Sample->Type, Status);
    if (Status != ERROR_SUCCESS || !Record)
    {
        skip("type %u: no record\n", Sample->Type);
        return;
    }
    ok(!wcscmp((PCWSTR)Record->pName, L"a.test"), "type %u: owner %S\n", Sample->Type, (PCWSTR)Record->pName);
    ok(Record->wType == Sample->Type, "type %u: read as %u\n", Sample->Type, Record->wType);
    /* Windows 11 counts the text of the strings too when it takes a message apart, and not when it looks a name up */
    ok(Record->wDataLength == Size || (Sample->Strings[0] && Record->wDataLength > Size), "type %u: %u bytes, expected %u\n", Sample->Type, Record->wDataLength, Size);
    ok(Record->Flags.S.Section == DnsSectionAnswer, "type %u: section %u\n", Sample->Type, Record->Flags.S.Section);
    ok(Record->Flags.S.CharSet == DnsCharSetUnicode, "type %u: charset %u\n", Sample->Type, Record->Flags.S.CharSet);
    ok(Record->dwTtl == 9, "type %u: lifetime %lu\n", Sample->Type, Record->dwTtl);
    ok(Record->pNext == NULL, "type %u: more than one record\n", Sample->Type);

    Data = (PBYTE)&Record->Data;
    ok(!memcmp(Data, Sample->Head, Sample->HeadLength), "type %u: values differ\n", Sample->Type);
    for (i = 0; i < ARRAYSIZE(Sample->Strings) && Sample->Strings[i]; i++)
    {
        PCWSTR String = ((PCWSTR *)(Data + Strings))[i];

        ok(String && !wcscmp(String, Sample->Strings[i]), "type %u: string %lu is %S\n", Sample->Type, i, String);
    }
    if (Sample->Tail)
    {
        PBYTE Tail = i ? Data + Strings + i * sizeof(PVOID) : Data + (Sample->Type == 52 ? 9 : 8);

        ok(!memcmp(Tail, Sample->Tail, Sample->TailLength), "type %u: rest differs\n", Sample->Type);
    }

    Copy = DnsRecordCopyEx(Record, DnsCharSetUnicode, DnsCharSetUtf8);
    ok(Copy != NULL, "type %u: no copy\n", Sample->Type);
    if (Copy && Sample->Type != DNS_TYPE_NAPTR && Sample->Type != DNS_TYPE_DNAME && Sample->Type < 40)
    {
        for (i = 0; i < ARRAYSIZE(Sample->Strings) && Sample->Strings[i]; i++)
        {
            PCSTR String = ((PCSTR *)((PBYTE)&Copy->Data + Strings))[i];
            CHAR Expected[40];

            WideCharToMultiByte(CP_UTF8, 0, Sample->Strings[i], -1, Expected, sizeof(Expected), NULL, NULL);
            ok(!strcmp(String, Expected), "type %u: copied string %lu is %s\n", Sample->Type, i, String);
        }
        DnsRecordListFree(Copy, DnsFreeRecordList);
    }
    DnsRecordListFree(Record, DnsFreeRecordList);
}

static
VOID
TestText(VOID)
{
    static const char Text[] = "\2hi\0\3you";
    PDNS_RECORD Record = NULL;
    PDNS_TXT_DATAW Data;
    DNS_STATUS Status;
    PACKET Packet;
    WORD Length;

    Length = Append(&Packet, Build(&Packet, 1, 0, 0), DNS_TYPE_TEXT, Text, sizeof(Text) - 1);
    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, Length, &Record);
    ok(Status == ERROR_SUCCESS, "Status %ld\n", Status);
    if (Status != ERROR_SUCCESS || !Record)
        return;
    Data = (PDNS_TXT_DATAW)&Record->Data;
    ok(Record->wDataLength >= FIELD_OFFSET(DNS_TXT_DATAW, pStringArray[3]), "%u bytes\n", Record->wDataLength);
    ok(Data->dwStringCount == 3, "%lu strings\n", Data->dwStringCount);
    if (Data->dwStringCount == 3)
    {
        ok(!wcscmp(Data->pStringArray[0], L"hi"), "%S\n", Data->pStringArray[0]);
        ok(!wcscmp(Data->pStringArray[1], L""), "%S\n", Data->pStringArray[1]);
        ok(!wcscmp(Data->pStringArray[2], L"you"), "%S\n", Data->pStringArray[2]);
    }
    DnsRecordListFree(Record, DnsFreeRecordList);
}

static
VOID
TestSections(VOID)
{
    PDNS_RECORD Records = NULL, Record;
    DNS_STATUS Status;
    PACKET Packet;
    WORD Length, Whole;
    ULONG i;

    Length = Build(&Packet, 1, 1, 1);
    Length = Append(&Packet, Length, DNS_TYPE_A, "\1\2\3\4", 4);
    Length = Append(&Packet, Length, DNS_TYPE_NS, POINTER, 2);
    Whole = Append(&Packet, Length, DNS_TYPE_A, "\1\2\3\5", 4);

    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, Whole, &Records);
    ok(Status == ERROR_SUCCESS, "Status %ld\n", Status);
    for (i = 0, Record = Status == ERROR_SUCCESS ? Records : NULL; Record; Record = Record->pNext, i++)
        ok(Record->Flags.S.Section == i + 1, "record %lu is of section %u\n", i, Record->Flags.S.Section);
    ok(i == 3, "%lu records\n", i);
    if (Status == ERROR_SUCCESS)
        DnsRecordListFree(Records, DnsFreeRecordList);

    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, Whole - 1, &Records);
    ok(Status == DNS_ERROR_BAD_PACKET, "Cut inside the last record: %ld\n", Status);
    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, Length + 5, &Records);
    ok(Status == DNS_ERROR_BAD_PACKET, "Cut inside a header: %ld\n", Status);
    Status = DnsExtractRecordsFromMessage_W(&Packet.Message, 16, &Records);
    ok(Status == DNS_ERROR_BAD_PACKET, "Cut inside the question: %ld\n", Status);
}

static
VOID
TestQuestion(VOID)
{
    static const BYTE Expected[] = "\x12\x34\1\0\0\1\0\0\0\0\0\0\1a\4test\0\0\34\0\1";
    static const BYTE Root[] = "\x12\x34\0\0\0\1\0\0\0\0\0\0\0\0\2\0\1";
    static const BYTE Umlaut[] = "\x12\x34\1\0\0\1\0\0\0\0\0\0\3b\xc3\xbc\4test\0\0\1\0\1";
    PACKET Packet;
    DWORD Size;
    BOOL Ok;

    Size = sizeof(Packet);
    Ok = DnsWriteQuestionToBuffer_W(&Packet.Message, &Size, (PWSTR)L"a.test", DNS_TYPE_AAAA, 0x1234, TRUE);
    ok(Ok, "Failed\n");
    ok(Size == sizeof(Expected) - 1, "%lu bytes\n", Size);
    ok(!memcmp(&Packet, Expected, sizeof(Expected) - 1), "Question differs\n");

    Size = sizeof(Packet);
    Ok = DnsWriteQuestionToBuffer_W(&Packet.Message, &Size, (PWSTR)L".", DNS_TYPE_NS, 0x1234, FALSE);
    ok(Ok && Size == sizeof(Root) - 1 && !memcmp(&Packet, Root, sizeof(Root) - 1), "Root question: %d, %lu bytes\n", Ok, Size);

    Size = sizeof(Packet);
    Ok = DnsWriteQuestionToBuffer_W(&Packet.Message, &Size, (PWSTR)L"b\x00fc.test", DNS_TYPE_A, 0x1234, TRUE);
    ok(Ok && Size == sizeof(Umlaut) - 1 && !memcmp(&Packet, Umlaut, sizeof(Umlaut) - 1), "UTF-8 question: %d, %lu bytes\n", Ok, Size);

    Size = 20;
    Ok = DnsWriteQuestionToBuffer_W(&Packet.Message, &Size, (PWSTR)L"a.test", DNS_TYPE_A, 0x1234, TRUE);
    ok(!Ok && Size == 1472, "Short buffer: %d, %lu bytes\n", Ok, Size);
    Size = sizeof(Packet);
    Ok = DnsWriteQuestionToBuffer_W(&Packet.Message, &Size, (PWSTR)L"a..test", DNS_TYPE_A, 0x1234, TRUE);
    ok(!Ok, "An empty label was written\n");
}

START_TEST(Message)
{
    ULONG i;

    for (i = 0; i < ARRAYSIZE(Samples); i++)
        TestSample(&Samples[i]);
    TestText();
    TestSections();
    TestQuestion();
}
