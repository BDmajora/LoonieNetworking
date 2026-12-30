/*
 * PROJECT:     ReactOS DNS Resolver
 * LICENSE:     GPL - See COPYING in the top level directory
 * FILE:        base/services/dnsrslvr/rpcserver.c
 * PURPOSE:     RPC server interface
 * COPYRIGHT:   Copyright 2016 Christoph von Wittich
 */

#include "precomp.h"
#include <message.h>

#define NDEBUG
#include <debug.h>

DWORD
WINAPI
RpcThreadRoutine(LPVOID lpParameter)
{
    RPC_STATUS Status;

    Status = RpcServerUseProtseqEpW(L"ncalrpc", 20, L"DNSResolver", NULL);
    if (Status != RPC_S_OK)
    {
        DPRINT("RpcServerUseProtseqEpW() failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerRegisterIf(DnsResolver_v2_0_s_ifspec, NULL, NULL);
    if (Status != RPC_S_OK)
    {
        DPRINT("RpcServerRegisterIf() failed (Status %lx)\n", Status);
        return 0;
    }

    Status = RpcServerListen(1, RPC_C_LISTEN_MAX_CALLS_DEFAULT, 0);
    if (Status != RPC_S_OK)
    {
        DPRINT("RpcServerListen() failed (Status %lx)\n", Status);
    }

    DPRINT("RpcServerListen finished\n");
    return 0;
}


/* Function: 0x00 */
DWORD
__stdcall
CRrReadCache(
    _In_ DNSRSLVR_HANDLE pwszServerName,
    _Out_ DNS_CACHE_ENTRY **ppCacheEntries)
{
    DPRINT("CRrReadCache(%S %p)\n",
           pwszServerName, ppCacheEntries);

    return DnsIntCacheGetEntries(ppCacheEntries);
}


/* Function: 0x04 */
DWORD
__stdcall
R_ResolverFlushCache(
    _In_ DNSRSLVR_HANDLE pszServerName)
{
    DPRINT("R_ResolverFlushCache(%S)\n",
           pszServerName);

    return DnsIntCacheFlush(CACHE_FLUSH_NON_HOSTS_FILE_ENTRIES);
}


/* Function: 0x05 */
DWORD
__stdcall
R_ResolverFlushCacheEntry(
    _In_ DNSRSLVR_HANDLE pszServerName,
    _In_ LPCWSTR pszName,
    _In_ WORD wType)
{
    DPRINT("R_ResolverFlushCacheEntry(%S %S %x)\n",
           pszServerName, pszName, wType);

    if (pszName == NULL)
        return ERROR_INVALID_PARAMETER;

    return DnsIntFlushCacheEntry(pszName, wType);
}


static
DNS_STATUS
ResolverAskServers(LPCWSTR Name, WORD Type, DWORD Options, PDNS_RECORDW *Records)
{
    DNS_STATUS Status = Query_Main(Name, Type, Options, (PDNS_RECORD *)Records);

    if (Status == ERROR_SUCCESS || Status == DNS_INFO_NO_RECORDS)
        DnsIntCacheAddEntry(Name, Type, *Records, FALSE);
    return Status;
}


/* Function: 0x07 */
DWORD
__stdcall
R_ResolverQuery(
    _In_ DNSRSLVR_HANDLE pszServerName,
    _In_ LPCWSTR pszName,
    _In_ WORD wType,
    _In_ DWORD dwFlags,
    _Out_ DWORD *pdwLength,
    _Out_ BYTE **ppPacked)
{
    PDNS_RECORDW Records = NULL;
    DNS_STATUS Status = DNS_INFO_NO_RECORDS;
    BOOL Found = FALSE;

    DPRINT("R_ResolverQuery(%S %S %x %lx)\n", pszServerName, pszName, wType, dwFlags);

    *pdwLength = 0;
    *ppPacked = NULL;
    if (pszName == NULL || wType == 0)
        return ERROR_INVALID_PARAMETER;
    if ((dwFlags & DNS_QUERY_WIRE_ONLY) && (dwFlags & DNS_QUERY_NO_WIRE_QUERY))
        return ERROR_INVALID_PARAMETER;

    if (!(dwFlags & (DNS_QUERY_WIRE_ONLY | DNS_QUERY_BYPASS_CACHE)))
        Status = DnsIntCacheGetEntryByName(pszName, wType, dwFlags, &Records, &Found);
    if (!Found && !(dwFlags & DNS_QUERY_NO_WIRE_QUERY))
        Status = DnsIntQueryOnce(pszName, wType, dwFlags, ResolverAskServers, &Records);

    DnsIntUseCallerSpelling(pszName, Records);
    if (Status == ERROR_SUCCESS)
        Status = DnsMessagePack(Records, ppPacked, pdwLength);
    if (Records)
        DnsRecordListFree((PDNS_RECORD)Records, DnsFreeRecordList);

    DPRINT("R_ResolverQuery result %ld, %lu bytes\n", Status, *pdwLength);

    return Status;
}

void __RPC_FAR * __RPC_USER midl_user_allocate(SIZE_T len)
{
    return HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, len);
}

void __RPC_USER midl_user_free(void __RPC_FAR * ptr)
{
    HeapFree(GetProcessHeap(), 0, ptr);
}

void __RPC_USER DNSRSLVR_RPC_HANDLE_rundown(DNSRSLVR_HANDLE hClientHandle)
{
}
