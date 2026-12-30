/*
 * PROJECT:     LiberNT DNS API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     DnsQueryEx with and without a callback, cancelling, and which names are looked up at all
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>
#include <winsock2.h>
#include <windns.h>

typedef DNS_STATUS (WINAPI *QUERY_EX)(PDNS_QUERY_REQUEST, PDNS_QUERY_RESULT, PDNS_QUERY_CANCEL);
typedef DNS_STATUS (WINAPI *CANCEL_QUERY)(PDNS_QUERY_CANCEL);

static HANDLE Finished;
static LONG Callbacks;
static DNS_STATUS CallbackStatus;
static ULONG CallbackAddress;

static
VOID
WINAPI
QueryDone(PVOID Context, PDNS_QUERY_RESULT Result)
{
    ok(Context == (PVOID)&Callbacks, "Context %p\n", Context);
    CallbackStatus = Result->QueryStatus;
    CallbackAddress = Result->pQueryRecords ? Result->pQueryRecords->Data.A.IpAddress : 0;
    if (Result->pQueryRecords)
        DnsRecordListFree(Result->pQueryRecords, DnsFreeRecordList);
    InterlockedIncrement(&Callbacks);
    SetEvent(Finished);
}

static
VOID
TestNames(VOID)
{
    static const struct { PCWSTR Name; DNS_STATUS Status; } Names[] =
    {
        {L"a..test", ERROR_INVALID_NAME},
        {L".a.test", ERROR_INVALID_NAME},
        {L"10.0.0", ERROR_INVALID_NAME},
        {L"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa.test", ERROR_INVALID_NAME},
        {L"a,b.test", DNS_ERROR_INVALID_NAME_CHAR},
        {L"a/b.test", DNS_ERROR_INVALID_NAME_CHAR},
        {L"*.test", DNS_ERROR_INVALID_NAME_CHAR},
        {L"a%41.test", DNS_ERROR_INVALID_NAME_CHAR},
        {L"a@b.test", DNS_ERROR_INVALID_NAME_CHAR},
        {L"::1", DNS_ERROR_INVALID_NAME_CHAR},
    };
    PDNS_RECORD Records;
    DNS_STATUS Status;
    ULONG i;

    for (i = 0; i < ARRAYSIZE(Names); i++)
    {
        Records = NULL;
        Status = DnsQuery_W(Names[i].Name, DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, &Records, NULL);
        ok(Status == Names[i].Status, "%S: %ld, expected %ld\n", Names[i].Name, Status, Names[i].Status);
        ok(Records == NULL, "%S: records\n", Names[i].Name);
    }

    /* Service names start with an underscore */
    Status = DnsQuery_W(L"_sip._tcp.localhost", DNS_TYPE_A, DNS_QUERY_STANDARD, NULL, &Records, NULL);
    ok(Status != ERROR_INVALID_NAME && Status != DNS_ERROR_INVALID_NAME_CHAR, "_sip._tcp: %ld\n", Status);
    if (Status == ERROR_SUCCESS)
        DnsRecordListFree(Records, DnsFreeRecordList);
}

START_TEST(QueryEx)
{
    HMODULE Module = GetModuleHandleA("dnsapi.dll");
    QUERY_EX Query = (QUERY_EX)GetProcAddress(Module, "DnsQueryEx");
    CANCEL_QUERY Cancel = (CANCEL_QUERY)GetProcAddress(Module, "DnsCancelQuery");
    DNS_QUERY_REQUEST Request = {DNS_QUERY_REQUEST_VERSION1};
    DNS_QUERY_RESULT Result = {DNS_QUERY_RESULTS_VERSION1};
    DNS_QUERY_CANCEL Handle;
    DNS_STATUS Status;

    TestNames();
    ok(Query != NULL, "No DnsQueryEx\n");
    ok(Cancel != NULL, "No DnsCancelQuery\n");
    if (!Query || !Cancel)
        return;

    Request.QueryName = L"localhost";
    Request.QueryType = DNS_TYPE_A;
    Status = Query(&Request, &Result, NULL);
    ok(Status == ERROR_SUCCESS, "Status %ld\n", Status);
    ok(Result.QueryStatus == Status, "Result status %ld\n", Result.QueryStatus);
    ok(Result.pQueryRecords && Result.pQueryRecords->Data.A.IpAddress == htonl(INADDR_LOOPBACK), "No loopback address\n");
    if (Result.pQueryRecords)
        DnsRecordListFree(Result.pQueryRecords, DnsFreeRecordList);

    Finished = CreateEventW(NULL, FALSE, FALSE, NULL);
    Request.pQueryCompletionCallback = QueryDone;
    Request.pQueryContext = &Callbacks;
    memset(&Result, 0, sizeof(Result));
    Result.Version = DNS_QUERY_RESULTS_VERSION1;
    Status = Query(&Request, &Result, &Handle);
    ok(Status == DNS_REQUEST_PENDING || Status == ERROR_SUCCESS, "Status %ld\n", Status);
    if (Status == DNS_REQUEST_PENDING)
    {
        WaitForSingleObject(Finished, INFINITE);
        ok(CallbackStatus == ERROR_SUCCESS, "Callback status %ld\n", CallbackStatus);
        ok(CallbackAddress == htonl(INADDR_LOOPBACK), "Callback address %lx\n", CallbackAddress);
        ok(Callbacks == 1, "%ld callbacks\n", Callbacks);
        Status = Cancel(&Handle);
        ok(Status == ERROR_SUCCESS, "Cancelling a finished query: %ld\n", Status);
        ok(Callbacks == 1, "%ld callbacks\n", Callbacks);
    }

    /* Whichever way the race between answer and cancel goes, there is one callback and it has run by the time cancelling returns
       or it carries the answer */
    Callbacks = 0;
    ResetEvent(Finished);
    Request.QueryName = L"cancelled.invalid";
    Request.QueryOptions = DNS_QUERY_BYPASS_CACHE;
    Status = Query(&Request, &Result, &Handle);
    ok(Status == DNS_REQUEST_PENDING, "Status %ld\n", Status);
    if (Status == DNS_REQUEST_PENDING)
    {
        Status = Cancel(&Handle);
        ok(Status == ERROR_SUCCESS, "Cancel: %ld\n", Status);
        WaitForSingleObject(Finished, INFINITE);
        ok(Callbacks == 1, "%ld callbacks\n", Callbacks);
        ok(CallbackStatus != ERROR_SUCCESS, "Callback status %ld\n", CallbackStatus);
    }
    Request.QueryOptions = DNS_QUERY_STANDARD;

    Request.QueryName = L"a,b.test";
    Status = Query(&Request, &Result, &Handle);
    ok(Status == DNS_ERROR_INVALID_NAME_CHAR, "Status %ld\n", Status);
    ok(Result.QueryStatus == DNS_ERROR_INVALID_NAME_CHAR, "Result status %ld\n", Result.QueryStatus);

    Request.QueryName = L"localhost";
    Request.Version = 9;
    Status = Query(&Request, &Result, &Handle);
    ok(Status == ERROR_INVALID_PARAMETER, "Request version 9: %ld\n", Status);
    Request.Version = DNS_QUERY_REQUEST_VERSION1;
    Result.Version = 9;
    Status = Query(&Request, &Result, &Handle);
    ok(Status == ERROR_INVALID_PARAMETER, "Result version 9: %ld\n", Status);
    CloseHandle(Finished);
}
