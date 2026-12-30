/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS system libraries
 * FILE:        base/services/dnsrslvr/cache.c
 * PURPOSE:     DNS cache functions
 * PROGRAMMER:  Peter Hater
 */

#include "precomp.h"

#define NDEBUG
#include <debug.h>

/* Windows 11 remembers for this long that a name exists without records of a type; a name that does not exist is asked again */
#define CACHE_NO_RECORDS_LIFETIME 5000

typedef struct _RESOLVER_PENDING_QUERY
{
    LIST_ENTRY Link;
    LPCWSTR Name;
    WORD Type;
    DWORD Options;
    ULONG References;
    BOOL Done;
    DNS_STATUS Status;
    PDNS_RECORDW Records;
    RTL_CONDITION_VARIABLE Finished;
} RESOLVER_PENDING_QUERY, *PRESOLVER_PENDING_QUERY;

static RTL_SRWLOCK PendingLock = RTL_SRWLOCK_INIT;
static LIST_ENTRY PendingQueries = {&PendingQueries, &PendingQueries};

static RESOLVER_CACHE DnsCache;
static BOOL DnsCacheInitialized = FALSE;

static
BOOL
DnsIntCacheNameEqual(
    _In_ LPCWSTR CacheName,
    _In_ LPCWSTR Name)
{
    SIZE_T CacheLength = wcslen(CacheName);
    SIZE_T Length = wcslen(Name);

    if (CacheLength != 0 && CacheName[CacheLength - 1] == L'.')
        CacheLength--;
    if (Length != 0 && Name[Length - 1] == L'.')
        Length--;

    return CacheLength == Length && _wcsnicmp(CacheName, Name, Length) == 0;
}

/* An answer spells the name the way the caller asked for it, whoever asked first */
VOID
DnsIntUseCallerSpelling(
    _In_ LPCWSTR Name,
    _Inout_opt_ PDNS_RECORDW Records)
{
    SIZE_T Length;

    for (; Records; Records = Records->pNext)
    {
        if (!Records->pName || !DnsIntCacheNameEqual(Records->pName, Name))
            continue;
        Length = min(wcslen(Records->pName), wcslen(Name));
        memcpy(Records->pName, Name, Length * sizeof(WCHAR));
    }
}

#define DnsCacheLock()          do { EnterCriticalSection(&DnsCache.Lock); } while (0)
#define DnsCacheUnlock()        do { LeaveCriticalSection(&DnsCache.Lock); } while (0)

VOID
DnsIntCacheInitialize(VOID)
{
    DPRINT("DnsIntCacheInitialize()\n");

    /* Check if we're initialized */
    if (DnsCacheInitialized)
        return;

    /* Initialize the cache lock and namespace list */
    InitializeCriticalSection((LPCRITICAL_SECTION)&DnsCache.Lock);
    InitializeListHead(&DnsCache.RecordList);
    DnsCacheInitialized = TRUE;
}

VOID
DnsIntCacheFree(VOID)
{
    DPRINT("DnsIntCacheFree()\n");

    /* Check if we're initialized */
    if (!DnsCacheInitialized)
        return;

    if (!DnsCache.RecordList.Flink)
        return;

    DnsIntCacheFlush(CACHE_FLUSH_ALL);

    DeleteCriticalSection(&DnsCache.Lock);
    DnsCacheInitialized = FALSE;
}

VOID
DnsIntCacheRemoveEntryItem(PRESOLVER_CACHE_ENTRY CacheEntry)
{
    DPRINT("DnsIntCacheRemoveEntryItem(%p)\n", CacheEntry);

    /* Remove the entry from the list */
    RemoveEntryList(&CacheEntry->CacheLink);

    /* Free record */
    DnsRecordListFree((PDNS_RECORD)CacheEntry->Record, DnsFreeRecordList);

    /* Delete us */
    HeapFree(GetProcessHeap(), 0, CacheEntry);
}

DNS_STATUS
DnsIntCacheFlush(
    _In_ ULONG ulFlags)
{
    PLIST_ENTRY Entry, NextEntry;
    PRESOLVER_CACHE_ENTRY CacheEntry;

    DPRINT("DnsIntCacheFlush(%lu)\n", ulFlags);

    /* Lock the cache */
    DnsCacheLock();

    /* Loop every entry */
    Entry = DnsCache.RecordList.Flink;
    while (Entry != &DnsCache.RecordList)
    {
        NextEntry = Entry->Flink;

        /* Get this entry */
        CacheEntry = CONTAINING_RECORD(Entry, RESOLVER_CACHE_ENTRY, CacheLink);

        /* Remove it from list */
        if (((ulFlags & CACHE_FLUSH_HOSTS_FILE_ENTRIES) && (CacheEntry->bHostsFileEntry != FALSE)) ||
            ((ulFlags & CACHE_FLUSH_NON_HOSTS_FILE_ENTRIES) && (CacheEntry->bHostsFileEntry == FALSE)))
            DnsIntCacheRemoveEntryItem(CacheEntry);

        /* Move to the next entry */
        Entry = NextEntry;
    }

    /* Unlock the cache */
    DnsCacheUnlock();

    return ERROR_SUCCESS;
}


DNS_STATUS
DnsIntFlushCacheEntry(
    _In_ LPCWSTR pszName,
    _In_ WORD wType)
{
    PLIST_ENTRY Entry, NextEntry;
    PRESOLVER_CACHE_ENTRY CacheEntry;

    DPRINT("DnsIntFlushCacheEntry(%S %x)\n", pszName, wType);

    /* Lock the cache */
    DnsCacheLock();

    /* Loop every entry */
    Entry = DnsCache.RecordList.Flink;
    while (Entry != &DnsCache.RecordList)
    {
        NextEntry = Entry->Flink;

        /* Get this entry */
        CacheEntry = CONTAINING_RECORD(Entry, RESOLVER_CACHE_ENTRY, CacheLink);

        /* Remove it from the list */
        if (DnsIntCacheNameEqual(CacheEntry->Name, pszName) &&
            (CacheEntry->bHostsFileEntry == FALSE))
        {
            if ((wType == DNS_TYPE_ANY) ||
                (CacheEntry->Type == wType))
            {
                DnsIntCacheRemoveEntryItem(CacheEntry);
            }
        }

        /* Move to the next entry */
        Entry = NextEntry;
    }

    /* Unlock the cache */
    DnsCacheUnlock();

    return ERROR_SUCCESS;
}


static
PRESOLVER_CACHE_ENTRY
DnsIntCacheFindEntry(
    _In_ LPCWSTR Name,
    _In_ WORD Type)
{
    ULONGLONG Now = GetTickCount64();
    PRESOLVER_CACHE_ENTRY CacheEntry;
    PLIST_ENTRY NextEntry = DnsCache.RecordList.Flink;

    while (NextEntry != &DnsCache.RecordList)
    {
        CacheEntry = CONTAINING_RECORD(NextEntry, RESOLVER_CACHE_ENTRY, CacheLink);
        NextEntry = NextEntry->Flink;

        if (!CacheEntry->bHostsFileEntry && CacheEntry->Expires <= Now)
        {
            DnsIntCacheRemoveEntryItem(CacheEntry);
            continue;
        }
        if (CacheEntry->Type == Type && DnsIntCacheNameEqual(CacheEntry->Name, Name))
            return CacheEntry;
    }

    return NULL;
}

DNS_STATUS
DnsIntCacheGetEntryByName(
    LPCWSTR Name,
    WORD wType,
    DWORD dwFlags,
    PDNS_RECORDW *Record,
    BOOL *Found)
{
    DNS_STATUS Status = DNS_INFO_NO_RECORDS;
    PRESOLVER_CACHE_ENTRY CacheEntry;
    PDNS_RECORDW Aged;

    DPRINT("DnsIntCacheGetEntryByName(%S %hu 0x%lx %p)\n",
           Name, wType, dwFlags, Record);

    *Record = NULL;
    *Found = FALSE;

    DnsCacheLock();

    CacheEntry = DnsIntCacheFindEntry(Name, wType);
    if (CacheEntry && !CacheEntry->Record)
    {
        ASSERT(!CacheEntry->bHostsFileEntry);
        Status = DNS_INFO_NO_RECORDS;
        *Found = TRUE;
    }
    else if (!CacheEntry && (wType == DNS_TYPE_A || wType == DNS_TYPE_AAAA))
    {
        /* The hosts file names every address of its hosts, so the other family is not asked for on the network */
        CacheEntry = DnsIntCacheFindEntry(Name, wType == DNS_TYPE_A ? DNS_TYPE_AAAA : DNS_TYPE_A);
        *Found = CacheEntry && CacheEntry->bHostsFileEntry;
    }
    else if (CacheEntry)
    {
        *Record = (PDNS_RECORDW)DnsRecordSetCopyEx((PDNS_RECORD)CacheEntry->Record, DnsCharSetUnicode, DnsCharSetUnicode);
        Status = *Record ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        *Found = TRUE;
        if (!CacheEntry->bHostsFileEntry)
        {
            ULONGLONG Age = (GetTickCount64() - CacheEntry->Added) / 1000;

            for (Aged = *Record; Aged; Aged = Aged->pNext)
                Aged->dwTtl -= (DWORD)min(Age, Aged->dwTtl);
        }
    }

    DnsCacheUnlock();

    return Status;
}

BOOL
DnsIntCacheRemoveEntryByName(LPCWSTR Name)
{
    BOOL Ret = FALSE;
    PRESOLVER_CACHE_ENTRY CacheEntry;
    PLIST_ENTRY NextEntry;

    DPRINT("DnsIntCacheRemoveEntryByName(%S)\n", Name);

    DnsCacheLock();

    NextEntry = DnsCache.RecordList.Flink;
    while (NextEntry != &DnsCache.RecordList)
    {
        CacheEntry = CONTAINING_RECORD(NextEntry, RESOLVER_CACHE_ENTRY, CacheLink);
        NextEntry = NextEntry->Flink;

        if (DnsIntCacheNameEqual(CacheEntry->Name, Name))
        {
            DnsIntCacheRemoveEntryItem(CacheEntry);
            Ret = TRUE;
        }
    }

    DnsCacheUnlock();

    return Ret;
}

VOID
DnsIntCacheAddEntry(
    _In_ LPCWSTR Name,
    _In_ WORD Type,
    _In_opt_ PDNS_RECORDW Record,
    _In_ BOOL bHostsFileEntry)
{
    PRESOLVER_CACHE_ENTRY Entry;
    PDNS_RECORDW Copy = NULL, Tail;
    ULONGLONG Now = GetTickCount64(), Expires = MAXULONGLONG;
    DWORD Ttl = MAXDWORD;
    SIZE_T NameSize;

    DPRINT("DnsIntCacheAddEntry(%S %u %p %u)\n", Name, Type, Record, bHostsFileEntry);

    ASSERT(Record || !bHostsFileEntry);
    if (!Record)
    {
        Expires = Now + CACHE_NO_RECORDS_LIFETIME;
    }
    else if (!bHostsFileEntry)
    {
        for (Tail = Record; Tail; Tail = Tail->pNext)
        {
            if (Tail->Flags.S.Section != DnsSectionAdditional)
                Ttl = min(Ttl, Tail->dwTtl);
        }
        if (!Ttl)
            return;
        Expires = Now + (ULONGLONG)min(Ttl, 86400) * 1000;
    }

    if (Record)
    {
        Copy = (PDNS_RECORDW)DnsRecordSetCopyEx((PDNS_RECORD)Record, DnsCharSetUnicode, DnsCharSetUnicode);
        if (!Copy)
            return;
    }

    DnsCacheLock();

    Entry = DnsIntCacheFindEntry(Name, Type);
    if (Entry && Entry->bHostsFileEntry)
    {
        if (bHostsFileEntry)
        {
            for (Tail = Entry->Record; Tail->pNext; Tail = Tail->pNext);
            Tail->pNext = Copy;
        }
        else
        {
            DnsRecordListFree((PDNS_RECORD)Copy, DnsFreeRecordList);
        }
        DnsCacheUnlock();
        return;
    }
    if (Entry)
        DnsIntCacheRemoveEntryItem(Entry);

    NameSize = (wcslen(Name) + 1) * sizeof(WCHAR);
    Entry = HeapAlloc(GetProcessHeap(), 0, FIELD_OFFSET(RESOLVER_CACHE_ENTRY, Name) + NameSize);
    if (!Entry)
    {
        DnsRecordListFree((PDNS_RECORD)Copy, DnsFreeRecordList);
        DnsCacheUnlock();
        return;
    }

    Entry->bHostsFileEntry = bHostsFileEntry;
    Entry->Record = Copy;
    Entry->Type = Type;
    Entry->Added = Now;
    Entry->Expires = Expires;
    CopyMemory(Entry->Name, Name, NameSize);
    InsertTailList(&DnsCache.RecordList, &Entry->CacheLink);

    DnsCacheUnlock();
}

DNS_STATUS
DnsIntCacheGetEntries(
    _Out_ DNS_CACHE_ENTRY **ppCacheEntries)
{
    PRESOLVER_CACHE_ENTRY CacheEntry;
    PLIST_ENTRY NextEntry;
    PDNS_CACHE_ENTRY pLastEntry = NULL, pNewEntry;

    /* Lock the cache */
    DnsCacheLock();

    *ppCacheEntries = NULL;

    NextEntry = DnsCache.RecordList.Flink;
    while (NextEntry != &DnsCache.RecordList)
    {
        /* Get the Current Entry */
        CacheEntry = CONTAINING_RECORD(NextEntry, RESOLVER_CACHE_ENTRY, CacheLink);

        pNewEntry = midl_user_allocate(sizeof(DNS_CACHE_ENTRY));
        if (pNewEntry == NULL)
        {
            DnsCacheUnlock();
            return ERROR_OUTOFMEMORY;
        }

        pNewEntry->pNext = NULL;
        pNewEntry->pszName = midl_user_allocate((wcslen(CacheEntry->Name) + 1) * sizeof(WCHAR));
        if (pNewEntry->pszName == NULL)
        {
            midl_user_free(pNewEntry);
            DnsCacheUnlock();
            return ERROR_OUTOFMEMORY;
        }

        wcscpy(pNewEntry->pszName, CacheEntry->Name);
        pNewEntry->wType1 = CacheEntry->Type;
        pNewEntry->wType2 = 0;
        pNewEntry->wFlags = 0;

        if (pLastEntry == NULL)
            *ppCacheEntries = pNewEntry;
        else
            pLastEntry->pNext = pNewEntry;
        pLastEntry = pNewEntry;

        NextEntry = NextEntry->Flink;
    }

    /* Release the cache */
    DnsCacheUnlock();

    return ERROR_SUCCESS;
}

/* Callers that ask the same question at the same time share one query */
DNS_STATUS
DnsIntQueryOnce(
    _In_ LPCWSTR Name,
    _In_ WORD Type,
    _In_ DWORD Options,
    _In_ RESOLVER_QUERY_ROUTINE Query,
    _Out_ PDNS_RECORDW *Records)
{
    PRESOLVER_PENDING_QUERY Pending = NULL;
    PLIST_ENTRY Entry;
    DNS_STATUS Status;
    BOOL Last;

    *Records = NULL;
    RtlAcquireSRWLockExclusive(&PendingLock);
    for (Entry = PendingQueries.Flink; Entry != &PendingQueries; Entry = Entry->Flink)
    {
        Pending = CONTAINING_RECORD(Entry, RESOLVER_PENDING_QUERY, Link);
        if (Pending->Type == Type && Pending->Options == Options && DnsIntCacheNameEqual(Pending->Name, Name))
            break;
    }
    if (Entry != &PendingQueries)
    {
        ASSERT(!Pending->Done);
        ASSERT(Pending->References != 0);
        Pending->References++;
        while (!Pending->Done)
            RtlSleepConditionVariableSRW(&Pending->Finished, &PendingLock, NULL, 0);
    }
    else
    {
        Pending = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Pending));
        if (!Pending)
        {
            RtlReleaseSRWLockExclusive(&PendingLock);
            return Query(Name, Type, Options, Records);
        }
        Pending->Name = Name;
        Pending->Type = Type;
        Pending->Options = Options;
        Pending->References = 1;
        RtlInitializeConditionVariable(&Pending->Finished);
        InsertTailList(&PendingQueries, &Pending->Link);
        RtlReleaseSRWLockExclusive(&PendingLock);

        Status = Query(Name, Type, Options, &Pending->Records);

        RtlAcquireSRWLockExclusive(&PendingLock);
        ASSERT(!Pending->Done);
        Pending->Status = Status;
        Pending->Name = NULL;
        Pending->Done = TRUE;
        RemoveEntryList(&Pending->Link);
        RtlWakeAllConditionVariable(&Pending->Finished);
    }

    ASSERT(Pending->References != 0);
    Last = --Pending->References == 0;
    Status = Pending->Status;
    if (Last)
    {
        *Records = Pending->Records;
    }
    else if (Pending->Records)
    {
        *Records = (PDNS_RECORDW)DnsRecordSetCopyEx((PDNS_RECORD)Pending->Records, DnsCharSetUnicode, DnsCharSetUnicode);
        if (!*Records)
            Status = ERROR_OUTOFMEMORY;
    }
    RtlReleaseSRWLockExclusive(&PendingLock);
    if (Last)
        HeapFree(GetProcessHeap(), 0, Pending);
    return Status;
}
