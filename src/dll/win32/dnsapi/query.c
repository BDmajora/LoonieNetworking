/*
 * COPYRIGHT:   See COPYING in the top level directory
 * PROJECT:     ReactOS system libraries
 * FILE:        lib/dnsapi/dnsapi/query.c
 * PURPOSE:     DNSAPI functions built on the ADNS library.
 * PROGRAMER:   Art Yerkes
 * UPDATE HISTORY:
 *              12/15/03 -- Created
 */

#include "precomp.h"
#include <winreg.h>
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <strsafe.h>

#define NDEBUG
#include <debug.h>

static
BOOL
ParseIpv4Address(
    _In_ PCWSTR AddressString,
    _Out_ PIN_ADDR pAddress)
{
    PCWSTR pTerminator = NULL;
    NTSTATUS Status;

    Status = RtlIpv4StringToAddressW(AddressString,
                                     TRUE,
                                     &pTerminator,
                                     pAddress);
    if (NT_SUCCESS(Status) && pTerminator != NULL && *pTerminator == L'\0')
        return TRUE;

    return FALSE;
}


static
BOOL
ParseIpv6Address(
    _In_ PCWSTR AddressString,
    _Out_ PIN6_ADDR pAddress)
{
    PCWSTR pTerminator = NULL;
    NTSTATUS Status;

    Status = RtlIpv6StringToAddressW(AddressString,
                                     &pTerminator,
                                     pAddress);
    if (NT_SUCCESS(Status) && pTerminator != NULL && *pTerminator == L'\0')
        return TRUE;

    return FALSE;
}


static
PDNS_RECORDW
CreateRecordForIpAddress(
    _In_ PCWSTR Name,
    _In_ WORD Type)
{
    IN_ADDR Ip4Address;
    IN6_ADDR Ip6Address;
    PDNS_RECORDW pRecord = NULL;

    if (Type == DNS_TYPE_A)
    {
        if (ParseIpv4Address(Name, &Ip4Address))
        {
            pRecord = RtlAllocateHeap(RtlGetProcessHeap(),
                                      HEAP_ZERO_MEMORY,
                                      sizeof(DNS_RECORDW));
            if (pRecord == NULL)
                return NULL;

            pRecord->pName = RtlAllocateHeap(RtlGetProcessHeap(),
                                             0,
                                             (wcslen(Name) + 1) * sizeof(WCHAR));
            if (pRecord->pName == NULL)
            {
                RtlFreeHeap(RtlGetProcessHeap(), 0, pRecord);
                return NULL;
            }

            wcscpy(pRecord->pName, Name);
            pRecord->wType = DNS_TYPE_A;
            pRecord->wDataLength = sizeof(DNS_A_DATA);
            pRecord->Flags.S.Section = DnsSectionQuestion;
            pRecord->Flags.S.CharSet = DnsCharSetUnicode;
            pRecord->dwTtl = 7 * 24 * 60 * 60;

            pRecord->Data.A.IpAddress = Ip4Address.S_un.S_addr;

            return pRecord;
        }
    }
    else if (Type == DNS_TYPE_AAAA)
    {
        if (ParseIpv6Address(Name, &Ip6Address))
        {
            pRecord = RtlAllocateHeap(RtlGetProcessHeap(),
                                      HEAP_ZERO_MEMORY,
                                      sizeof(DNS_RECORDW));
            if (pRecord == NULL)
                return NULL;

            pRecord->pName = RtlAllocateHeap(RtlGetProcessHeap(),
                                             0,
                                             (wcslen(Name) + 1) * sizeof(WCHAR));
            if (pRecord->pName == NULL)
            {
                RtlFreeHeap(RtlGetProcessHeap(), 0, pRecord);
                return NULL;
            }

            wcscpy(pRecord->pName, Name);
            pRecord->wType = DNS_TYPE_AAAA;
            pRecord->wDataLength = sizeof(DNS_AAAA_DATA);
            pRecord->Flags.S.Section = DnsSectionQuestion;
            pRecord->Flags.S.CharSet = DnsCharSetUnicode;
            pRecord->dwTtl = 7 * 24 * 60 * 60;

            CopyMemory(&pRecord->Data.AAAA.Ip6Address,
                       &Ip6Address.u.Byte,
                       sizeof(IN6_ADDR));

            return pRecord;
        }
    }

    return NULL;
}


/* DnsQuery ****************************
 * Begin a DNS query, and allow the result to be placed in the application
 * supplied result pointer.  The result can be manipulated with the record
 * functions.
 *
 * Name                 -- The DNS object to be queried.
 * Type                 -- The type of records to be returned.  These are
 *                          listed in windns.h
 * Options              -- Query options.  DNS_QUERY_STANDARD is the base
 *                          state, and every other option takes precedence.
 *                          multiple options can be combined.  Listed in
 *                          windns.h
 * Servers              -- List of alternate servers (optional)
 * QueryResultSet       -- Pointer to the result pointer that will be filled
 *                          when the response is available.
 * Reserved             -- Response as it appears on the wire.  Optional.
 */


static PWCHAR
DnsCToW(const CHAR *NarrowString)
{
    PWCHAR WideString;
    int WideLen = MultiByteToWideChar(CP_ACP,
                                      0,
                                      NarrowString,
                                      -1,
                                      NULL,
                                      0);
    if (WideLen == 0)
        return NULL;
    WideString = RtlAllocateHeap(RtlGetProcessHeap(), 0, WideLen * sizeof(WCHAR));
    if (WideString == NULL)
    {
        return NULL;
    }
    MultiByteToWideChar(CP_ACP,
                        0,
                        NarrowString,
                        -1,
                        WideString,
                        WideLen);

    return WideString;
}


static PWCHAR
DnsUTF8ToW(const CHAR *NarrowString)
{
    PWCHAR WideString;
    int WideLen = MultiByteToWideChar(CP_UTF8,
                                      0,
                                      NarrowString,
                                      -1,
                                      NULL,
                                      0);
    if (WideLen == 0)
        return NULL;
    WideString = RtlAllocateHeap(RtlGetProcessHeap(), 0, WideLen * sizeof(WCHAR));
    if (WideString == NULL)
    {
        return NULL;
    }
    MultiByteToWideChar(CP_UTF8,
                        0,
                        NarrowString,
                        -1,
                        WideString,
                        WideLen);

    return WideString;
}

DNS_STATUS WINAPI
DnsQuery_CodePage(UINT CodePage,
           LPCSTR Name,
           WORD Type,
           DWORD Options,
           PVOID Extra,
           PDNS_RECORD *QueryResultSet,
           PVOID *Reserved)
{
    PWCHAR Buffer;
    DNS_STATUS Status;
    PDNS_RECORD QueryResultWide = NULL;

    if (Name == NULL)
        return ERROR_INVALID_PARAMETER;
    if (QueryResultSet == NULL)
        return ERROR_INVALID_PARAMETER;

    switch (CodePage)
    {
    case CP_ACP:
        Buffer = DnsCToW(Name);
        break;

    case CP_UTF8:
        Buffer = DnsUTF8ToW(Name);
        break;

    default:
        return ERROR_INVALID_PARAMETER;
    }

    Status = DnsQuery_W(Buffer, Type, Options, Extra, &QueryResultWide, Reserved);
    RtlFreeHeap(RtlGetProcessHeap(), 0, Buffer);

    *QueryResultSet = NULL;
    if (Status == ERROR_SUCCESS && QueryResultWide)
    {
        *QueryResultSet = DnsRecordSetCopyEx(QueryResultWide, DnsCharSetUnicode,
                                             CodePage == CP_ACP ? DnsCharSetAnsi : DnsCharSetUtf8);
        DnsRecordListFree(QueryResultWide, DnsFreeRecordList);
        if (!*QueryResultSet)
            Status = ERROR_OUTOFMEMORY;
    }

    return Status;
}

DNS_STATUS WINAPI
DnsQuery_A(LPCSTR Name,
           WORD Type,
           DWORD Options,
           PVOID Extra,
           PDNS_RECORD *QueryResultSet,
           PVOID *Reserved)
{
    return DnsQuery_CodePage(CP_ACP, Name, Type, Options, Extra, QueryResultSet, Reserved);
}

DNS_STATUS WINAPI
DnsQuery_UTF8(LPCSTR Name,
              WORD Type,
              DWORD Options,
              PVOID Extra,
              PDNS_RECORD *QueryResultSet,
              PVOID *Reserved)
{
    return DnsQuery_CodePage(CP_UTF8, Name, Type, Options, Extra, QueryResultSet, Reserved);
}

DNS_STATUS
DnsIntCheckQueryName(_In_ PCWSTR Name, _In_ WORD Type)
{
    SIZE_T Label = 0, i;
    BOOL Numeric = TRUE;
    IN6_ADDR Address;

    if ((Type == DNS_TYPE_A && ParseIpv4Address(Name, (PIN_ADDR)&Address)) ||
        (Type == DNS_TYPE_AAAA && ParseIpv6Address(Name, &Address)))
        return ERROR_SUCCESS;

    for (i = 0; Name[i]; i++)
    {
        WCHAR Char = Name[i];

        if (Char == L'.')
        {
            if (!Label && Name[1])
                return ERROR_INVALID_NAME;
            Label = 0;
            continue;
        }
        if (Char < 0x80 && !iswalnum(Char) && Char != L'-' && Char != L'_')
            return DNS_ERROR_INVALID_NAME_CHAR;
        if (Char < L'0' || Char > L'9')
            Numeric = FALSE;
        if (++Label > DNS_MAX_LABEL_LENGTH)
            return ERROR_INVALID_NAME;
    }
    if (i > DNS_MAX_NAME_LENGTH || (Numeric && wcschr(Name, L'.') && Name[1]))
        return ERROR_INVALID_NAME;
    return ERROR_SUCCESS;
}

/* Every record of one type gets the shortest lifetime found for that type */
static
VOID
ShareLifetimes(PDNS_RECORDW Records)
{
    PDNS_RECORDW Record, Other;

    for (Record = Records; Record; Record = Record->pNext)
    {
        for (Other = Records; Other; Other = Other->pNext)
        {
            if (Other->wType == Record->wType && Other->Flags.S.Section == Record->Flags.S.Section)
                Record->dwTtl = min(Record->dwTtl, Other->dwTtl);
        }
    }
}

static
DNS_STATUS
QueryService(PCWSTR Name, WORD Type, DWORD Options, PDNS_RECORDW *Records)
{
    DNS_STATUS Status = ERROR_SUCCESS;
    DWORD Length = 0;
    PBYTE Packed = NULL;

    RpcTryExcept
    {
        Status = R_ResolverQuery(NULL, Name, Type, Options, &Length, &Packed);
        DPRINT("R_ResolverQuery() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    if (Status == ERROR_SUCCESS)
        Status = DnsMessageUnpack(Packed, Length, Records);
    if (Packed)
        midl_user_free(Packed);
    if (Status == RPC_S_SERVER_UNAVAILABLE || Status == RPC_S_UNKNOWN_IF || Status == EPT_S_NOT_REGISTERED)
        Status = Query_Main(Name, Type, Options, (PDNS_RECORD *)Records);
    return Status;
}

static
DNS_STATUS
QueryDualAddresses(PCWSTR Name, DWORD Options, const DNS_ADDR_ARRAY *Servers, PDNS_RECORDW *Records)
{
    PDNS_RECORDW Ip4 = NULL, *Tail = Records, Record;
    DNS_STATUS Status, Status4;

    Options &= ~DNS_QUERY_DUAL_ADDR;
    Status = DnsIntQuery(Name, DNS_TYPE_AAAA, Options, Servers, Records);
    Status4 = DnsIntQuery(Name, DNS_TYPE_A, Options, Servers, &Ip4);
    for (Record = Ip4; Record; Record = Record->pNext)
    {
        if (Record->wType == DNS_TYPE_A)
        {
            IP4_ADDRESS Address = Record->Data.A.IpAddress;

            RtlZeroMemory(&Record->Data.AAAA, sizeof(Record->Data.AAAA));
            Record->Data.AAAA.Ip6Address.IP6Dword[2] = htonl(0xFFFF);
            Record->Data.AAAA.Ip6Address.IP6Dword[3] = Address;
            Record->wType = DNS_TYPE_AAAA;
            Record->wDataLength = sizeof(DNS_AAAA_DATA);
        }
    }
    while (*Tail)
        Tail = &(*Tail)->pNext;
    *Tail = Ip4;
    return Status == ERROR_SUCCESS || Status4 != ERROR_SUCCESS ? Status : ERROR_SUCCESS;
}

DNS_STATUS
DnsIntQuery(PCWSTR Name, WORD Type, DWORD Options, const DNS_ADDR_ARRAY *Servers, PDNS_RECORDW *Records)
{
    WCHAR Lower[DNS_MAX_NAME_BUFFER_LENGTH];
    DNS_STATUS Status;
    SIZE_T i;

    *Records = CreateRecordForIpAddress(Name, Type);
    if (*Records)
        return ERROR_SUCCESS;

    Status = DnsIntCheckQueryName(Name, Type);
    if (Status != ERROR_SUCCESS)
        return Status;
    if (Options & DNS_QUERY_DUAL_ADDR)
        return Type == DNS_TYPE_AAAA ? QueryDualAddresses(Name, Options, Servers, Records) : ERROR_INVALID_PARAMETER;

    for (i = 0; Name[i]; i++)
    {
        if (Name[i] >= 0x80)
        {
            StringCchCopyW(Lower, ARRAYSIZE(Lower), Name);
            CharLowerW(Lower);
            Name = Lower;
            break;
        }
    }

    if (Servers)
        Status = DnsIntResolve(Name, Type, Options, Servers, Records);
    else
        Status = QueryService(Name, Type, Options, Records);
    if (Status == ERROR_SUCCESS && !(Options & DNS_QUERY_DONT_RESET_TTL_VALUES))
        ShareLifetimes(*Records);
    ASSERT(Status == ERROR_SUCCESS || *Records == NULL);
    return Status;
}

DNS_STATUS
WINAPI
DnsQuery_W(LPCWSTR Name,
           WORD Type,
           DWORD Options,
           PVOID Extra,
           PDNS_RECORD *QueryResultSet,
           PVOID *Reserved)
{
    DPRINT("DnsQuery_W()\n");

    if (Name == NULL || QueryResultSet == NULL)
        return ERROR_INVALID_PARAMETER;

    return DnsIntQuery(Name, Type, Options, NULL, (PDNS_RECORDW *)QueryResultSet);
}

static
BOOL
IsLocalHostName(LPCWSTR Name)
{
    WCHAR Host[MAX_HOSTNAME_LEN + 1], Domain[MAX_DOMAIN_NAME_LEN + 1], Full[MAX_HOSTNAME_LEN + MAX_DOMAIN_NAME_LEN + 2];
    PFIXED_INFO Info;
    ULONG Size = 0;
    SIZE_T Length = wcslen(Name);
    WCHAR Query[DNS_MAX_NAME_BUFFER_LENGTH];
    BOOL Found = FALSE;

    if (!Length || Length >= ARRAYSIZE(Query))
        return FALSE;
    StringCchCopyW(Query, ARRAYSIZE(Query), Name);
    if (Query[Length - 1] == L'.')
        Query[Length - 1] = UNICODE_NULL;

    if (GetNetworkParams(NULL, &Size) != ERROR_BUFFER_OVERFLOW)
        return FALSE;
    Info = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
    if (!Info)
        return FALSE;
    if (GetNetworkParams(Info, &Size) == ERROR_SUCCESS)
    {
        MultiByteToWideChar(CP_ACP, 0, Info->HostName, -1, Host, ARRAYSIZE(Host));
        MultiByteToWideChar(CP_ACP, 0, Info->DomainName, -1, Domain, ARRAYSIZE(Domain));
        Found = !_wcsicmp(Query, Host);
        if (!Found && Domain[0] &&
            SUCCEEDED(StringCchPrintfW(Full, ARRAYSIZE(Full), L"%s.%s", Host, Domain)))
            Found = !_wcsicmp(Query, Full);
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, Info);
    return Found;
}

static
BOOL
AppendAddressRecord(LPCWSTR Name, WORD Type, const VOID *Address, PDNS_RECORD **Tail, DWORD Ttl, DWORD Section)
{
    PDNS_RECORD Record = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DNS_RECORD));

    if (!Record)
        return FALSE;
    Record->pName = (LPSTR)dns_strdup_w(Name);
    if (!Record->pName)
    {
        RtlFreeHeap(RtlGetProcessHeap(), 0, Record);
        return FALSE;
    }
    Record->wType = Type;
    Record->Flags.S.Section = Section;
    Record->Flags.S.CharSet = DnsCharSetUnicode;
    Record->dwTtl = Ttl;
    if (Type == DNS_TYPE_A)
    {
        Record->wDataLength = sizeof(DNS_A_DATA);
        CopyMemory(&Record->Data.A.IpAddress, Address, sizeof(IP4_ADDRESS));
    }
    else
    {
        Record->wDataLength = sizeof(DNS_AAAA_DATA);
        CopyMemory(&Record->Data.AAAA.Ip6Address, Address, sizeof(IP6_ADDRESS));
    }
    **Tail = Record;
    *Tail = &Record->pNext;
    return TRUE;
}

static
LPCWSTR
FindLoopbackReverseName(LPCWSTR Name)
{
    static const LPCWSTR Names[] =
    {
        L"1.0.0.127.in-addr.arpa.",
        L"1.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.0.ip6.arpa."
    };
    SIZE_T Length = wcslen(Name);
    ULONG Index;

    if (Length && Name[Length - 1] == L'.')
        Length--;
    for (Index = 0; Index < ARRAYSIZE(Names); Index++)
    {
        if (Length == wcslen(Names[Index]) - 1 && !_wcsnicmp(Name, Names[Index], Length))
            return Names[Index];
    }
    return NULL;
}

static
DNS_STATUS
QueryLoopbackPointer(LPCWSTR Name, PDNS_RECORD *Result)
{
    WCHAR Host[MAX_HOSTNAME_LEN + 1];
    DWORD HostLength = ARRAYSIZE(Host);
    PDNS_RECORD Record;

    ASSERT(*Result == NULL);
    if (!GetComputerNameExW(ComputerNameDnsHostname, Host, &HostLength))
        return GetLastError();
    Record = RtlAllocateHeap(RtlGetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(DNS_RECORD));
    if (!Record)
        return ERROR_OUTOFMEMORY;
    Record->wType = DNS_TYPE_PTR;
    Record->wDataLength = sizeof(DNS_PTR_DATAW);
    Record->Flags.S.Section = DnsSectionQuestion;
    Record->Flags.S.CharSet = DnsCharSetUnicode;
    Record->dwTtl = 1200;
    Record->pName = (LPSTR)dns_strdup_w(Name);
    Record->Data.PTR.pNameHost = (LPSTR)dns_strdup_w(Host);
    if (!Record->pName || !Record->Data.PTR.pNameHost)
    {
        DnsIntFreeRecordList(Record);
        return ERROR_OUTOFMEMORY;
    }
    *Result = Record;
    return ERROR_SUCCESS;
}

/* RFC 6761: everything below localhost is the loopback address and never leaves the machine */
static
BOOL
IsBelowLocalhost(LPCWSTR Name)
{
    SIZE_T Length = wcslen(Name);

    if (Length && Name[Length - 1] == L'.')
        Length--;
    return Length > 10 && !_wcsnicmp(Name + Length - 10, L".localhost", 10);
}

static
DNS_STATUS
QueryLocalName(LPCWSTR Name, WORD Type, PDNS_RECORD *Result)
{
    static const IN6_ADDR Loopback6 = {{IN6ADDR_LOOPBACK_INIT}};
    PDNS_RECORD *Tail = Result;
    PIP_ADAPTER_ADDRESSES List, Adapter;
    ULONG Size = 16384;
    DWORD Error;
    IP4_ADDRESS Loopback4 = htonl(INADDR_LOOPBACK);

    if (!Name[0])
    {
        WCHAR Host[MAX_HOSTNAME_LEN + 1];
        DWORD HostLength = ARRAYSIZE(Host);

        /* FIXME: the AAAA address and the other record types of the empty name are not measured on Windows */
        if (Type != DNS_TYPE_A && Type != DNS_TYPE_AAAA)
            return DNS_INFO_NO_RECORDS;
        if (!GetComputerNameExW(ComputerNameDnsHostname, Host, &HostLength))
            return GetLastError();
        if (Type == DNS_TYPE_A)
            return AppendAddressRecord(Host, Type, &Loopback4, &Tail, 1200, DnsSectionQuestion) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        return AppendAddressRecord(Host, Type, &Loopback6, &Tail, 1200, DnsSectionQuestion) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
    }

    if (!_wcsicmp(Name, L"localhost") || !_wcsicmp(Name, L"localhost."))
    {
        if (Type == DNS_TYPE_A)
            return AppendAddressRecord(Name, Type, &Loopback4, &Tail, 1200, DnsSectionQuestion) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        if (Type == DNS_TYPE_AAAA)
            return AppendAddressRecord(Name, Type, &Loopback6, &Tail, 1200, DnsSectionQuestion) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        return DNS_INFO_NO_RECORDS;
    }

    if (IsBelowLocalhost(Name))
    {
        if (Type == DNS_TYPE_A)
            return AppendAddressRecord(Name, Type, &Loopback4, &Tail, 0, DnsSectionAnswer) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        if (Type == DNS_TYPE_AAAA)
            return AppendAddressRecord(Name, Type, &Loopback6, &Tail, 0, DnsSectionAnswer) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        return DNS_INFO_NO_RECORDS;
    }

    if (Type == DNS_TYPE_PTR)
    {
        Name = FindLoopbackReverseName(Name);
        return Name ? QueryLoopbackPointer(Name, Result) : ERROR_FILE_NOT_FOUND;
    }

    if ((Type != DNS_TYPE_A && Type != DNS_TYPE_AAAA) || !IsLocalHostName(Name))
        return ERROR_FILE_NOT_FOUND;

    for (;;)
    {
        List = RtlAllocateHeap(RtlGetProcessHeap(), 0, Size);
        if (!List)
            return ERROR_OUTOFMEMORY;
        Error = GetAdaptersAddresses(Type == DNS_TYPE_A ? AF_INET : AF_INET6,
                                     GAA_FLAG_SKIP_FRIENDLY_NAME | GAA_FLAG_SKIP_DNS_SERVER |
                                     GAA_FLAG_SKIP_ANYCAST | GAA_FLAG_SKIP_MULTICAST,
                                     NULL, List, &Size);
        if (Error != ERROR_BUFFER_OVERFLOW)
            break;
        RtlFreeHeap(RtlGetProcessHeap(), 0, List);
    }

    if (Error == ERROR_SUCCESS)
    {
        for (Adapter = List; Adapter; Adapter = Adapter->Next)
        {
            PIP_ADAPTER_UNICAST_ADDRESS Unicast;

            if (Adapter->IfType == IF_TYPE_SOFTWARE_LOOPBACK || Adapter->OperStatus != IfOperStatusUp)
                continue;
            for (Unicast = Adapter->FirstUnicastAddress; Unicast; Unicast = Unicast->Next)
            {
                const SOCKADDR *Address = Unicast->Address.lpSockaddr;

                if (Unicast->DadState != IpDadStatePreferred && Unicast->DadState != IpDadStateDeprecated)
                    continue;
                if (Type == DNS_TYPE_A && Address->sa_family == AF_INET)
                    AppendAddressRecord(Name, Type, &((const SOCKADDR_IN *)Address)->sin_addr, &Tail, 0, DnsSectionAnswer);
                else if (Type == DNS_TYPE_AAAA && Address->sa_family == AF_INET6)
                    AppendAddressRecord(Name, Type, &((const SOCKADDR_IN6 *)Address)->sin6_addr, &Tail, 0, DnsSectionAnswer);
            }
        }
    }
    RtlFreeHeap(RtlGetProcessHeap(), 0, List);

    if (!*Result)
    {
        if (Type == DNS_TYPE_A)
            return AppendAddressRecord(Name, Type, &Loopback4, &Tail, 0, DnsSectionAnswer) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
        return AppendAddressRecord(Name, Type, &Loopback6, &Tail, 0, DnsSectionAnswer) ? ERROR_SUCCESS : ERROR_OUTOFMEMORY;
    }
    return ERROR_SUCCESS;
}

DNS_STATUS
WINAPI
Query_Main(LPCWSTR Name,
           WORD Type,
           DWORD Options,
           PDNS_RECORD *QueryResultSet)
{
    DNS_STATUS Status;

    if (Name == NULL || QueryResultSet == NULL)
        return ERROR_INVALID_PARAMETER;

    *QueryResultSet = NULL;

    Status = QueryLocalName(Name, Type, QueryResultSet);
    if (Status != ERROR_FILE_NOT_FOUND)
        return Status;

    return DnsIntResolve(Name, Type, Options, NULL, (PDNS_RECORDW *)QueryResultSet);
}

void
DnsIntFreeRecordList(PDNS_RECORD ToDelete)
{
    PDNS_RECORD Record;

    for (Record = ToDelete; Record; Record = Record->pNext)
    {
        if (DnsIntIsServiceBinding(Record))
            DnsIntFreeServiceBinding(Record);
    }
    DnsMessageFreeRecords((PDNS_RECORDW)ToDelete);
}

BOOL
WINAPI
DnsFlushResolverCache(VOID)
{
    DNS_STATUS Status = ERROR_SUCCESS;

    DPRINT("DnsFlushResolverCache()\n");

    RpcTryExcept
    {
        Status = R_ResolverFlushCache(NULL);
        DPRINT("R_ResolverFlushCache() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    return (Status == ERROR_SUCCESS);
}


BOOL
WINAPI
DnsFlushResolverCacheEntry_A(
    _In_ LPCSTR pszEntry)
{
    DNS_STATUS Status = ERROR_SUCCESS;
    LPWSTR pszUnicodeEntry;

    DPRINT1("DnsFlushResolverCacheEntry_A(%s)\n", pszEntry);

    if (pszEntry == NULL)
        return FALSE;

    pszUnicodeEntry = DnsCToW(pszEntry);
    if (pszUnicodeEntry == NULL)
        return FALSE;

    RpcTryExcept
    {
        Status = R_ResolverFlushCacheEntry(NULL, pszUnicodeEntry, DNS_TYPE_ANY);
        DPRINT("R_ResolverFlushCacheEntry() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    RtlFreeHeap(RtlGetProcessHeap(), 0, pszUnicodeEntry);

    return (Status == ERROR_SUCCESS);
}


BOOL
WINAPI
DnsFlushResolverCacheEntry_UTF8(
    _In_ LPCSTR pszEntry)
{
    DNS_STATUS Status = ERROR_SUCCESS;
    LPWSTR pszUnicodeEntry;

    DPRINT1("DnsFlushResolverCacheEntry_UTF8(%s)\n", pszEntry);

    if (pszEntry == NULL)
        return FALSE;

    pszUnicodeEntry = DnsUTF8ToW(pszEntry);
    if (pszUnicodeEntry == NULL)
        return FALSE;

    RpcTryExcept
    {
        Status = R_ResolverFlushCacheEntry(NULL, pszUnicodeEntry, DNS_TYPE_ANY);
        DPRINT("R_ResolverFlushCacheEntry() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    RtlFreeHeap(RtlGetProcessHeap(), 0, pszUnicodeEntry);

    return (Status == ERROR_SUCCESS);
}


BOOL
WINAPI
DnsFlushResolverCacheEntry_W(
    _In_ LPCWSTR pszEntry)
{
    DNS_STATUS Status = ERROR_SUCCESS;

    DPRINT1("DnsFlushResolverCacheEntry_W(%S)\n", pszEntry);

    if (pszEntry == NULL)
        return FALSE;

    RpcTryExcept
    {
        Status = R_ResolverFlushCacheEntry(NULL, pszEntry, DNS_TYPE_ANY);
        DPRINT("R_ResolverFlushCacheEntry() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    return (Status == ERROR_SUCCESS);
}


BOOL
WINAPI
DnsGetCacheDataTable(
    _Out_ PDNS_CACHE_ENTRY *DnsCache)
{
    DNS_STATUS Status = ERROR_SUCCESS;
    PDNS_CACHE_ENTRY CacheEntries = NULL;

    if (DnsCache == NULL)
        return FALSE;

    RpcTryExcept
    {
        Status = CRrReadCache(NULL,
                              &CacheEntries);
        DPRINT("CRrReadCache() returned %lu\n", Status);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Status = RpcExceptionCode();
        DPRINT1("Exception returned %lu\n", Status);
    }
    RpcEndExcept;

    if (Status != ERROR_SUCCESS)
        return FALSE;

    if (CacheEntries == NULL)
        return FALSE;

    *DnsCache = CacheEntries;

    return TRUE;
}

DWORD
WINAPI
GetCurrentTimeInSeconds(VOID)
{
    FILETIME Time;
    FILETIME Adjustment;
    ULARGE_INTEGER lTime, lAdj;
    SYSTEMTIME st = {1970, 1, 0, 1, 0, 0, 0};

    SystemTimeToFileTime(&st, &Adjustment);
    memcpy(&lAdj, &Adjustment, sizeof(lAdj));
    GetSystemTimeAsFileTime(&Time);
    memcpy(&lTime, &Time, sizeof(lTime));
    lTime.QuadPart -= lAdj.QuadPart;
    return (DWORD)(lTime.QuadPart/10000000ULL);
}
