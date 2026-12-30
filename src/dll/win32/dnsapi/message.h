/*
 * PROJECT:     LiberNT DNS API
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     DNS messages: writing questions, reading records, carrying records between processes
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#include <windef.h>
#include <winbase.h>
#include <windns.h>

#define DNS_MESSAGE_TYPE_DS 43
#define DNS_MESSAGE_TYPE_RRSIG 46
#define DNS_MESSAGE_TYPE_NSEC 47
#define DNS_MESSAGE_TYPE_DNSKEY 48
#define DNS_MESSAGE_TYPE_NSEC3 50
#define DNS_MESSAGE_TYPE_NSEC3PARAM 51
#define DNS_MESSAGE_TYPE_TLSA 52
#define DNS_MESSAGE_TYPE_SVCB 64
#define DNS_MESSAGE_TYPE_HTTPS 65

#define DNS_MESSAGE_FLAG_RAW 0x10000

#define DNS_MESSAGE_RECURSION 0x1
#define DNS_MESSAGE_CHECKING_DISABLED 0x2
#define DNS_MESSAGE_DNSSEC_OK 0x4
#define DNS_MESSAGE_MAX_QUERY 512

/* Where the strings of a record sit: Head bytes of values, Pointers strings, Tail bytes of values */
typedef struct _DNS_MESSAGE_LAYOUT
{
    WORD Type;
    BYTE Head;
    BYTE Pointers;
    BYTE Tail;
} DNS_MESSAGE_LAYOUT, *PDNS_MESSAGE_LAYOUT;

typedef struct _DNS_MESSAGE_FIELDS
{
    DWORD Head;
    DWORD Pointers;
    PVOID *Strings;
    PBYTE Tail;
    DWORD TailLength;
} DNS_MESSAGE_FIELDS, *PDNS_MESSAGE_FIELDS;

VOID DnsMessageFields(const DNS_RECORDW *Record, PDNS_MESSAGE_FIELDS Fields);

INT DnsMessageWriteQuery(PCWSTR Name, WORD Type, WORD Id, DWORD Flags, PUCHAR Packet, INT Capacity);
INT DnsMessageReadName(const UCHAR *Packet, INT Length, INT Offset, PWSTR Name, INT Count);
WORD DnsMessageWord(const UCHAR *Data);
DWORD DnsMessageDword(const UCHAR *Data);

DNS_STATUS
DnsMessageReadRecord(const UCHAR *Packet, INT Length, INT *Offset, DWORD Section, PDNS_RECORDW *Record);

DNS_STATUS
DnsMessagePack(const DNS_RECORDW *Records, PBYTE *Buffer, PDWORD Length);

DNS_STATUS
DnsMessageUnpack(const BYTE *Buffer, DWORD Length, PDNS_RECORDW *Records);

VOID DnsMessageFreeRecords(PDNS_RECORDW Records);
