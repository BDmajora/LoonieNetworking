/*
 * PROJECT:     LiberNT DNS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What the resolver service remembers, for how long, and that equal questions share a query
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>
#include <winsvc.h>
#include <windns.h>
#include <libernt/windns_undoc.h>
#define NTOS_MODE_USER
#include <ndk/rtlfuncs.h>

static ULONGLONG CacheNow = 1000000;

static
ULONGLONG
CacheTickCount(VOID)
{
    return CacheNow;
}

#define GetTickCount64 CacheTickCount
#include "../../../../base/services/dnsrslvr/cache.c"
#undef GetTickCount64

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T Size)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size);
}

void __RPC_USER midl_user_free(void __RPC_FAR *Pointer)
{
    HeapFree(GetProcessHeap(), 0, Pointer);
}

static
VOID
MakeRecord(PDNS_RECORDW Record, PDNS_RECORDW Next, DWORD Ttl, DWORD Section)
{
    memset(Record, 0, sizeof(*Record));
    Record->pNext = Next;
    Record->pName = (PWSTR)L"a.test";
    Record->wType = DNS_TYPE_A;
    Record->wDataLength = sizeof(DNS_A_DATA);
    Record->Flags.S.CharSet = DnsCharSetUnicode;
    Record->Flags.S.Section = Section;
    Record->dwTtl = Ttl;
    Record->Data.A.IpAddress = Ttl;
}

static
VOID
CheckEntry(PCWSTR Name, BOOL ExpectedFound, DNS_STATUS ExpectedStatus, DWORD ExpectedTtl, int Line)
{
    PDNS_RECORDW Record;
    BOOL Found;
    DNS_STATUS Status = DnsIntCacheGetEntryByName(Name, DNS_TYPE_A, 0, &Record, &Found);

    ok_(__FILE__, Line)(Found == ExpectedFound, "Found %d\n", Found);
    ok_(__FILE__, Line)(Status == ExpectedStatus, "Status %ld\n", Status);
    ok_(__FILE__, Line)(Status != ERROR_SUCCESS || Record->dwTtl == ExpectedTtl, "Lifetime %lu\n", Record ? Record->dwTtl : 0);
    if (Record)
        DnsRecordListFree((PDNS_RECORD)Record, DnsFreeRecordList);
}

static
VOID
TestLifetimes(VOID)
{
    DNS_RECORDW Records[2];

    MakeRecord(&Records[1], NULL, 3, DnsSectionAdditional);
    MakeRecord(&Records[0], &Records[1], 60, DnsSectionAnswer);
    DnsIntCacheAddEntry(L"a.test", DNS_TYPE_A, Records, FALSE);
    CheckEntry(L"A.test.", TRUE, ERROR_SUCCESS, 60, __LINE__);
    CacheNow += 2500;
    CheckEntry(L"a.test", TRUE, ERROR_SUCCESS, 58, __LINE__);
    CacheNow += 57499;
    CheckEntry(L"a.test", TRUE, ERROR_SUCCESS, 1, __LINE__);
    CacheNow += 1;
    CheckEntry(L"a.test", FALSE, DNS_INFO_NO_RECORDS, 0, __LINE__);

    MakeRecord(&Records[0], NULL, 0, DnsSectionAnswer);
    DnsIntCacheAddEntry(L"a.test", DNS_TYPE_A, Records, FALSE);
    CheckEntry(L"a.test", FALSE, DNS_INFO_NO_RECORDS, 0, __LINE__);

    DnsIntCacheAddEntry(L"none.test", DNS_TYPE_A, NULL, FALSE);
    CacheNow += 4999;
    CheckEntry(L"none.test", TRUE, DNS_INFO_NO_RECORDS, 0, __LINE__);
    CacheNow += 1;
    CheckEntry(L"none.test", FALSE, DNS_INFO_NO_RECORDS, 0, __LINE__);
}

#define CALLERS 4

static LONG Queries;
static HANDLE QueryStarted, QueryAnswer;
static DNS_STATUS Results[CALLERS];
static ULONG Addresses[CALLERS];

static
DNS_STATUS
SlowQuery(LPCWSTR Name, WORD Type, DWORD Options, PDNS_RECORDW *Records)
{
    DNS_RECORDW Record;

    InterlockedIncrement(&Queries);
    SetEvent(QueryStarted);
    WaitForSingleObject(QueryAnswer, INFINITE);
    MakeRecord(&Record, NULL, 7, DnsSectionAnswer);
    *Records = (PDNS_RECORDW)DnsRecordSetCopyEx((PDNS_RECORD)&Record, DnsCharSetUnicode, DnsCharSetUnicode);
    return ERROR_SUCCESS;
}

static
DWORD
WINAPI
Caller(PVOID Parameter)
{
    ULONG Index = (ULONG)(ULONG_PTR)Parameter;
    PDNS_RECORDW Record;

    Results[Index] = DnsIntQueryOnce(L"b.test", DNS_TYPE_A, 0, SlowQuery, &Record);
    Addresses[Index] = Record ? Record->Data.A.IpAddress : 0;
    if (Record)
        DnsRecordListFree((PDNS_RECORD)Record, DnsFreeRecordList);
    return 0;
}

static
ULONG
PendingCallers(VOID)
{
    ULONG Count = 0;

    RtlAcquireSRWLockExclusive(&PendingLock);
    if (!IsListEmpty(&PendingQueries))
        Count = CONTAINING_RECORD(PendingQueries.Flink, RESOLVER_PENDING_QUERY, Link)->References;
    RtlReleaseSRWLockExclusive(&PendingLock);
    return Count;
}

static
VOID
TestSharedQuery(VOID)
{
    HANDLE Threads[CALLERS];
    ULONG i;

    QueryStarted = CreateEventW(NULL, FALSE, FALSE, NULL);
    QueryAnswer = CreateEventW(NULL, TRUE, FALSE, NULL);
    for (i = 0; i < CALLERS; i++)
    {
        Threads[i] = CreateThread(NULL, 0, Caller, (PVOID)(ULONG_PTR)i, 0, NULL);
        if (i == 0)
            WaitForSingleObject(QueryStarted, INFINITE);
    }
    while (PendingCallers() != CALLERS)
        SwitchToThread();
    SetEvent(QueryAnswer);
    WaitForMultipleObjects(CALLERS, Threads, TRUE, INFINITE);

    ok(Queries == 1, "%ld queries for %d callers\n", Queries, CALLERS);
    ok(IsListEmpty(&PendingQueries), "The query is still listed\n");
    for (i = 0; i < CALLERS; i++)
    {
        ok(Results[i] == ERROR_SUCCESS && Addresses[i] == 7, "Caller %lu: %ld, address %lu\n", i, Results[i], Addresses[i]);
        CloseHandle(Threads[i]);
    }
    Caller(0);
    ok(Queries == 2, "A later question used an old answer\n");
    CloseHandle(QueryStarted);
    CloseHandle(QueryAnswer);
}

START_TEST(Cache)
{
    DnsIntCacheInitialize();
    TestLifetimes();
    TestSharedQuery();
    DnsIntCacheFree();
}
