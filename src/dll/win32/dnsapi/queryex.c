/*
 * PROJECT:     LiberNT DNS API
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     DnsQueryEx, raw DNS messages and parsed service binding records
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"

#include <winsock2.h>

#define NDEBUG
#include <debug.h>

#define DNS_QUERY_MESSAGE_SIZE 1472

typedef struct _DNS_ASYNC_QUERY
{
    LIST_ENTRY Link;
    ULONG64 Id;
    BOOL Cancelled;
    LONG References;
    PWSTR Name;
    WORD Type;
    ULONG64 Options;
    PDNS_ADDR_ARRAY Servers;
    PDNS_QUERY_COMPLETION_ROUTINE Callback;
    PVOID Context;
} DNS_ASYNC_QUERY, *PDNS_ASYNC_QUERY;

C_ASSERT(sizeof(ULONG64) <= sizeof(DNS_QUERY_CANCEL));

static RTL_SRWLOCK AsyncQueryLock = RTL_SRWLOCK_INIT;
static LIST_ENTRY AsyncQueries = {&AsyncQueries, &AsyncQueries};
static ULONG64 AsyncQueryId;

BOOL
DnsIntIsServiceBinding(const DNS_RECORD *Record)
{
    return (Record->wType == DNS_TYPE_SVCB || Record->wType == DNS_TYPE_HTTPS) &&
           !(Record->Flags.DW & DNS_MESSAGE_FLAG_RAW);
}

VOID
DnsIntFreeServiceBinding(PDNS_RECORD Record)
{
    PDNS_SVCB_DATA Data = (PDNS_SVCB_DATA)&Record->Data;

    ASSERT(DnsIntIsServiceBinding(Record));
    if (Data->pszTargetName)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Data->pszTargetName);
    if (Data->pSvcParams)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Data->pSvcParams);
    Data->pszTargetName = NULL;
    Data->pSvcParams = NULL;
}

/* Lays the parameters out behind their array; with Params NULL it only measures */
static
BOOL
ReadServiceParameters(const BYTE *Wire, DWORD Length, PDNS_SVCB_PARAM Params, PDWORD Count, PDWORD Size)
{
    DWORD Offset, Out = 0, i = 0;
    LONG Last = -1;

    if (Params)
        Out = *Count * sizeof(*Params);
    for (Offset = 0; Offset < Length; i++)
    {
        const BYTE *Value;
        PBYTE Target;
        DWORD ValueLength, n, k;
        WORD Key;

        if (Length - Offset < 4)
            return FALSE;
        Key = DnsMessageWord(Wire + Offset);
        ValueLength = DnsMessageWord(Wire + Offset + 2);
        Offset += 4;
        if (Length - Offset < ValueLength || (LONG)Key <= Last)
            return FALSE;
        Last = Key;
        Value = Wire + Offset;
        Offset += ValueLength;

        Out = ALIGN_UP_BY(Out, sizeof(PVOID));
        Target = Params ? (PBYTE)Params + Out : NULL;
        if (Params)
        {
            Params[i].wSvcParamKey = Key;
            Params[i].pReserved = Target;
        }

        switch (Key)
        {
        case DnsSvcbParamMandatory:
            if (!ValueLength || ValueLength % sizeof(WORD))
                return FALSE;
            n = ValueLength / sizeof(WORD);
            if (Params)
            {
                Params[i].pMandatory->cMandatoryKeys = (WORD)n;
                for (k = 0; k < n; k++)
                    Params[i].pMandatory->rgwMandatoryKeys[k] = DnsMessageWord(Value + k * sizeof(WORD));
            }
            Out += FIELD_OFFSET(DNS_SVCB_PARAM_MANDATORY, rgwMandatoryKeys[n]);
            break;

        case DnsSvcbParamAlpn:
            for (n = 0, k = 0; k < ValueLength; k += Value[k] + 1)
                n++;
            if (k != ValueLength || !n)
                return FALSE;
            if (Params)
            {
                PBYTE Text = Target + FIELD_OFFSET(DNS_SVCB_PARAM_ALPN, rgIds[n]);

                Params[i].pAlpn->cIds = (WORD)n;
                RtlCopyMemory(Text, Value, ValueLength);
                for (n = 0, k = 0; k < ValueLength; k += Value[k] + 1, n++)
                {
                    Params[i].pAlpn->rgIds[n].cBytes = Value[k];
                    Params[i].pAlpn->rgIds[n].pbId = Text + k + 1;
                }
            }
            Out += FIELD_OFFSET(DNS_SVCB_PARAM_ALPN, rgIds[n]) + ValueLength;
            break;

        case DnsSvcbParamPort:
            if (ValueLength != sizeof(WORD))
                return FALSE;
            if (Params)
            {
                Params[i].pReserved = NULL;
                Params[i].wPort = DnsMessageWord(Value);
            }
            break;

        case DnsSvcbParamIpv4Hint:
            if (!ValueLength || ValueLength % sizeof(IP4_ADDRESS))
                return FALSE;
            if (Params)
            {
                Params[i].pIpv4Hints->cIps = (WORD)(ValueLength / sizeof(IP4_ADDRESS));
                RtlCopyMemory(Params[i].pIpv4Hints->rgIps, Value, ValueLength);
            }
            Out += FIELD_OFFSET(DNS_SVCB_PARAM_IPV4, rgIps) + ValueLength;
            break;

        case DnsSvcbParamIpv6Hint:
            if (!ValueLength || ValueLength % sizeof(IP6_ADDRESS))
                return FALSE;
            if (Params)
            {
                Params[i].pIpv6Hints->cIps = (WORD)(ValueLength / sizeof(IP6_ADDRESS));
                RtlCopyMemory(Params[i].pIpv6Hints->rgIps, Value, ValueLength);
            }
            Out += FIELD_OFFSET(DNS_SVCB_PARAM_IPV6, rgIps) + ValueLength;
            break;

        case DnsSvcbParamDohPath:
            if (Params)
            {
                RtlCopyMemory(Target, Value, ValueLength);
                Target[ValueLength] = 0;
            }
            Out += ValueLength + 1;
            break;

        default:
            if (Params)
            {
                Params[i].pUnknown->cBytes = (WORD)ValueLength;
                RtlCopyMemory(Params[i].pUnknown->pbSvcParamValue, Value, ValueLength);
            }
            Out += FIELD_OFFSET(DNS_SVCB_PARAM_UNKNOWN, pbSvcParamValue) + ValueLength;
            break;
        }
    }

    if (Params)
    {
        ASSERT(i == *Count);
        ASSERT(Out <= *Size);
        return TRUE;
    }
    *Count = i;
    *Size = i * sizeof(*Params) + Out;
    return TRUE;
}

static
DNS_STATUS
ParseServiceBinding(PDNS_RECORDW Record)
{
    const BYTE *Wire = (const BYTE *)&Record->Data;
    CHAR Target[DNS_MAX_NAME_BUFFER_LENGTH];
    DWORD Length = Record->wDataLength, Offset = 2, Out = 0, Count = 0, Size = 0;
    DNS_SVCB_DATA Data = {0};

    if (Length < 3)
        return DNS_ERROR_BAD_PACKET;
    Data.wSvcPriority = DnsMessageWord(Wire);
    while (Offset < Length && Wire[Offset])
    {
        DWORD Label = Wire[Offset++];

        if (Label > DNS_MAX_LABEL_LENGTH || Label > Length - Offset || Out + Label + 2 > sizeof(Target))
            return DNS_ERROR_BAD_PACKET;
        if (Out)
            Target[Out++] = '.';
        RtlCopyMemory(Target + Out, Wire + Offset, Label);
        Out += Label;
        Offset += Label;
    }
    if (Offset++ >= Length)
        return DNS_ERROR_BAD_PACKET;
    if (!Out)
        Target[Out++] = '.';
    Target[Out++] = 0;

    if (!ReadServiceParameters(Wire + Offset, Length - Offset, NULL, &Count, &Size))
        return DNS_ERROR_BAD_PACKET;
    Data.pszTargetName = RtlAllocateHeap(RtlGetProcessHeap(), 0, Out);
    if (!Data.pszTargetName)
        return ERROR_OUTOFMEMORY;
    RtlCopyMemory(Data.pszTargetName, Target, Out);
    if (Count)
    {
        Data.cSvcParams = (WORD)Count;
        Data.pSvcParams = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY, Size);
        if (!Data.pSvcParams)
        {
            RtlFreeHeap(RtlGetProcessHeap(), 0, Data.pszTargetName);
            return ERROR_OUTOFMEMORY;
        }
        ReadServiceParameters(Wire + Offset, Length - Offset, Data.pSvcParams, &Count, &Size);
    }

    C_ASSERT(sizeof(Data) <= sizeof(Record->Data));
    RtlCopyMemory(&Record->Data, &Data, sizeof(Data));
    Record->wDataLength = sizeof(Data);
    Record->Flags.DW &= ~DNS_MESSAGE_FLAG_RAW;
    return ERROR_SUCCESS;
}

DNS_STATUS
DnsIntParseServiceBindings(PDNS_RECORDW Records)
{
    DNS_STATUS Status;

    for (; Records; Records = Records->pNext)
    {
        if (Records->wType != DNS_TYPE_SVCB && Records->wType != DNS_TYPE_HTTPS)
            continue;
        Status = ParseServiceBinding(Records);
        if (Status != ERROR_SUCCESS)
            return Status;
    }
    return ERROR_SUCCESS;
}

static
VOID
RunQuery(PCWSTR Name, WORD Type, ULONG64 Options, const DNS_ADDR_ARRAY *Servers, PDNS_QUERY_RESULT Result)
{
    PDNS_RECORDW Records = NULL;

    Result->QueryStatus = DnsIntQuery(Name, Type, (DWORD)Options, Servers, &Records);
    if (Result->QueryStatus == ERROR_SUCCESS && (Options & DNS_QUERY_PARSE_ALL_RECORDS))
    {
        Result->QueryStatus = DnsIntParseServiceBindings(Records);
        if (Result->QueryStatus != ERROR_SUCCESS)
        {
            DnsIntFreeRecordList((PDNS_RECORD)Records);
            Records = NULL;
        }
    }
    Result->QueryOptions = Options;
    Result->pQueryRecords = (PDNS_RECORD)Records;
}

static
VOID
ReleaseAsyncQuery(PDNS_ASYNC_QUERY Query)
{
    LONG References = InterlockedDecrement(&Query->References);

    ASSERT(References >= 0);
    if (References)
        return;
    if (Query->Name)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Query->Name);
    if (Query->Servers)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Query->Servers);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Query);
}

static
DWORD
WINAPI
AsyncQueryThread(PVOID Parameter)
{
    PDNS_ASYNC_QUERY Query = Parameter;
    DNS_QUERY_RESULT Result = {DNS_QUERY_REQUEST_VERSION1};
    BOOL Cancelled;

    RunQuery(Query->Name, Query->Type, Query->Options, Query->Servers, &Result);
    RtlAcquireSRWLockExclusive(&AsyncQueryLock);
    Cancelled = Query->Cancelled;
    if (!Cancelled)
        RemoveEntryList(&Query->Link);
    RtlReleaseSRWLockExclusive(&AsyncQueryLock);

    if (!Cancelled)
        Query->Callback(Query->Context, &Result);
    else if (Result.pQueryRecords)
        DnsIntFreeRecordList(Result.pQueryRecords);
    ReleaseAsyncQuery(Query);
    return 0;
}

/* The function is declared with the first request version; later versions only add fields */
DNS_STATUS
WINAPI
DnsQueryEx(PDNS_QUERY_REQUEST pQueryRequest, PDNS_QUERY_RESULT pQueryResults, PDNS_QUERY_CANCEL pCancelHandle)
{
    PDNS_ASYNC_QUERY Query;
    PCWSTR Name;
    DNS_STATUS Status;
    SIZE_T Size;
    ULONG64 Id;

    if (!pQueryRequest || !pQueryResults || pQueryResults->Version != DNS_QUERY_REQUEST_VERSION1 ||
        pQueryRequest->Version < DNS_QUERY_REQUEST_VERSION1 || pQueryRequest->Version > DNS_QUERY_REQUEST_VERSION3)
        return ERROR_INVALID_PARAMETER;
    /* TODO: custom servers of the third version, which include DNS over HTTPS, are refused */
    if (pQueryRequest->Version == DNS_QUERY_REQUEST_VERSION3 && ((PDNS_QUERY_REQUEST3)pQueryRequest)->cCustomServers)
        return ERROR_NOT_SUPPORTED;

    Name = pQueryRequest->QueryName ? pQueryRequest->QueryName : L"";
    if (!pQueryRequest->pQueryCompletionCallback)
    {
        RunQuery(Name, pQueryRequest->QueryType, pQueryRequest->QueryOptions, pQueryRequest->pDnsServerList, pQueryResults);
        return pQueryResults->QueryStatus;
    }

    Status = DnsIntCheckQueryName(Name, pQueryRequest->QueryType);
    if (Status != ERROR_SUCCESS)
    {
        pQueryResults->QueryStatus = Status;
        pQueryResults->pQueryRecords = NULL;
        return Status;
    }

    Query = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Query));
    if (!Query)
        return ERROR_OUTOFMEMORY;
    Query->References = 1;
    Query->Type = pQueryRequest->QueryType;
    Query->Options = pQueryRequest->QueryOptions;
    Query->Callback = pQueryRequest->pQueryCompletionCallback;
    Query->Context = pQueryRequest->pQueryContext;
    Query->Name = dns_strdup_w(Name);
    if (!Query->Name)
        goto Fail;
    if (pQueryRequest->pDnsServerList)
    {
        Size = FIELD_OFFSET(DNS_ADDR_ARRAY, AddrArray) + pQueryRequest->pDnsServerList->AddrCount * sizeof(DNS_ADDR);
        Query->Servers = RtlAllocateHeap(RtlGetProcessHeap(), 0, max(Size, sizeof(DNS_ADDR_ARRAY)));
        if (!Query->Servers)
            goto Fail;
        RtlCopyMemory(Query->Servers, pQueryRequest->pDnsServerList, Size);
    }

    RtlAcquireSRWLockExclusive(&AsyncQueryLock);
    Id = Query->Id = ++AsyncQueryId;
    InsertTailList(&AsyncQueries, &Query->Link);
    RtlReleaseSRWLockExclusive(&AsyncQueryLock);
    if (pCancelHandle)
    {
        RtlZeroMemory(pCancelHandle, sizeof(*pCancelHandle));
        RtlCopyMemory(pCancelHandle, &Id, sizeof(Id));
    }
    if (QueueUserWorkItem(AsyncQueryThread, Query, WT_EXECUTELONGFUNCTION))
        return DNS_REQUEST_PENDING;

    RtlAcquireSRWLockExclusive(&AsyncQueryLock);
    RemoveEntryList(&Query->Link);
    RtlReleaseSRWLockExclusive(&AsyncQueryLock);

Fail:
    ReleaseAsyncQuery(Query);
    return ERROR_OUTOFMEMORY;
}

DNS_STATUS
WINAPI
DnsCancelQuery(PDNS_QUERY_CANCEL pCancelHandle)
{
    DNS_QUERY_RESULT Result = {DNS_QUERY_REQUEST_VERSION1, ERROR_CANCELLED};
    PDNS_ASYNC_QUERY Query = NULL;
    PLIST_ENTRY Entry;
    ULONG64 Id;

    if (!pCancelHandle)
        return ERROR_INVALID_PARAMETER;
    RtlCopyMemory(&Id, pCancelHandle, sizeof(Id));

    RtlAcquireSRWLockExclusive(&AsyncQueryLock);
    for (Entry = AsyncQueries.Flink; Entry != &AsyncQueries; Entry = Entry->Flink)
    {
        Query = CONTAINING_RECORD(Entry, DNS_ASYNC_QUERY, Link);
        if (Query->Id == Id)
            break;
    }
    if (Entry == &AsyncQueries)
    {
        RtlReleaseSRWLockExclusive(&AsyncQueryLock);
        return ERROR_SUCCESS;
    }
    ASSERT(!Query->Cancelled);
    Query->Cancelled = TRUE;
    RemoveEntryList(&Query->Link);
    InterlockedIncrement(&Query->References);
    RtlReleaseSRWLockExclusive(&AsyncQueryLock);

    /* Windows 11 has called the callback by the time it returns */
    Result.QueryOptions = Query->Options;
    Query->Callback(Query->Context, &Result);
    ReleaseAsyncQuery(Query);
    return ERROR_SUCCESS;
}

BOOL
WINAPI
DnsWriteQuestionToBuffer_W(PDNS_MESSAGE_BUFFER pDnsBuffer, LPDWORD pdwBufferSize, LPWSTR pszName, WORD wType, WORD Xid,
                           BOOL fRecursionDesired)
{
    UCHAR Packet[DNS_MESSAGE_MAX_QUERY];
    INT Length;

    if (!pDnsBuffer || !pdwBufferSize || !pszName)
        return FALSE;
    Length = DnsMessageWriteQuery(pszName, wType, Xid, fRecursionDesired ? DNS_MESSAGE_RECURSION : 0, Packet, sizeof(Packet));
    if (Length < 0)
        return FALSE;
    if (*pdwBufferSize < (DWORD)Length)
    {
        *pdwBufferSize = DNS_QUERY_MESSAGE_SIZE;
        return FALSE;
    }
    RtlCopyMemory(pDnsBuffer, Packet, Length);
    *pdwBufferSize = Length;
    return TRUE;
}

BOOL
WINAPI
DnsWriteQuestionToBuffer_UTF8(PDNS_MESSAGE_BUFFER pDnsBuffer, LPDWORD pdwBufferSize, LPSTR pszName, WORD wType, WORD Xid,
                              BOOL fRecursionDesired)
{
    PWSTR Name = dns_strdup_uw(pszName);
    BOOL Result = Name && DnsWriteQuestionToBuffer_W(pDnsBuffer, pdwBufferSize, Name, wType, Xid, fRecursionDesired);

    if (Name)
        RtlFreeHeap(RtlGetProcessHeap(), 0, Name);
    return Result;
}

/* The caller has put the counts of the header into host byte order */
DNS_STATUS
WINAPI
DnsExtractRecordsFromMessage_W(PDNS_MESSAGE_BUFFER pDnsBuffer, WORD wMessageLength, PDNS_RECORD *ppRecord)
{
    static const DWORD Sections[] = {DnsSectionAnswer, DnsSectionAuthority, DnsSectionAdditional};
    const UCHAR *Packet = (const UCHAR *)pDnsBuffer;
    WCHAR Name[DNS_MAX_NAME_BUFFER_LENGTH];
    PDNS_RECORDW Records = NULL, *Tail = &Records;
    DNS_STATUS Status;
    WORD Counts[4], i, Section;
    INT Offset = sizeof(DNS_HEADER);

    if (!pDnsBuffer || !ppRecord || wMessageLength < sizeof(DNS_HEADER))
        return ERROR_INVALID_PARAMETER;
    C_ASSERT(FIELD_OFFSET(DNS_HEADER, QuestionCount) == 4 && sizeof(DNS_HEADER) == 12);
    RtlCopyMemory(Counts, &pDnsBuffer->MessageHead.QuestionCount, sizeof(Counts));

    for (i = 0; i < Counts[0]; i++)
    {
        Offset = DnsMessageReadName(Packet, wMessageLength, Offset, Name, ARRAYSIZE(Name));
        if (Offset < 0 || Offset + 4 > wMessageLength)
            return DNS_ERROR_BAD_PACKET;
        Offset += 4;
    }
    for (Section = 0; Section < ARRAYSIZE(Sections); Section++)
    {
        for (i = 0; i < Counts[Section + 1]; i++)
        {
            Status = DnsMessageReadRecord(Packet, wMessageLength, &Offset, Sections[Section], Tail);
            if (Status != ERROR_SUCCESS)
            {
                DnsMessageFreeRecords(Records);
                return Status;
            }
            if (*Tail)
                Tail = &(*Tail)->pNext;
        }
    }
    *ppRecord = (PDNS_RECORD)Records;
    return ERROR_SUCCESS;
}

DNS_STATUS
WINAPI
DnsExtractRecordsFromMessage_UTF8(PDNS_MESSAGE_BUFFER pDnsBuffer, WORD wMessageLength, PDNS_RECORD *ppRecord)
{
    PDNS_RECORD Wide = NULL;
    DNS_STATUS Status;

    if (!ppRecord)
        return ERROR_INVALID_PARAMETER;
    Status = DnsExtractRecordsFromMessage_W(pDnsBuffer, wMessageLength, &Wide);
    if (Status != ERROR_SUCCESS)
        return Status;
    *ppRecord = NULL;
    if (Wide)
    {
        *ppRecord = DnsRecordSetCopyEx(Wide, DnsCharSetUnicode, DnsCharSetUtf8);
        DnsIntFreeRecordList(Wide);
        if (!*ppRecord)
            return ERROR_OUTOFMEMORY;
    }
    return ERROR_SUCCESS;
}
