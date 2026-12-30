/*
 * PROJECT:     LiberNT Home Networking Configuration Manager
 * LICENSE:     LGPL-2.1-or-later (https://spdx.org/licenses/LGPL-2.1-or-later)
 * PURPOSE:     The firewall interfaces of Windows XP, which setup programs still use, on top of the firewall rules
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define COBJMACROS
#include <stdarg.h>
#include <stdio.h>
#include <wchar.h>
#include "windef.h"
#include "winbase.h"
#include "winerror.h"
#include "ole2.h"
#include "netfw.h"
#include "wine/debug.h"
#include "hnetcfg_private.h"

WINE_DEFAULT_DEBUG_CHANNEL(hnetcfg);

#define PROTOCOL_ICMP4 1
#define PROTOCOL_TCP   6
#define PROTOCOL_UDP   17
#define PROTOCOL_ICMP6 58
#define NOT_FOUND HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
#define DENIED HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)

/* The object behind every interface of this file, the fields after the vtable are the ones its kind needs */
typedef struct _LEGACY
{
    const void *Vtbl;
    LONG References;
    const IID *Iid;
    enum type_id Type;
    LONG Profiles;
    LONG Index;
    LONG Port;
    LONG Protocol;
    const struct _XP_SERVICE *Service;
    ULONG RuleCount;
    INetFwRule *Rules[2];
} LEGACY, *PLEGACY;

typedef struct _LIST
{
    IEnumVARIANT IEnumVARIANT_iface;
    LONG References;
    ULONG Position;
    ULONG Count;
    IDispatch **Items;
} LIST, *PLIST;

typedef struct _XP_SERVICE
{
    PCWSTR Name;
    NET_FW_SCOPE Scope;
    ULONG PortCount;
    struct
    {
        LONG Protocol;
        LONG Port;
        PCWSTR Name;
    } Ports[4];
} XP_SERVICE;

/* The three services of Windows XP are rule groups today */
static const XP_SERVICE Services[] =
{
    { L"File and Printer Sharing", NET_FW_SCOPE_LOCAL_SUBNET, 4,
      { { PROTOCOL_TCP, 139, L"File and Printer Sharing (NB-Session-In)" },
        { PROTOCOL_TCP, 445, L"File and Printer Sharing (SMB-In)" },
        { PROTOCOL_UDP, 137, L"File and Printer Sharing (NB-Name-In)" },
        { PROTOCOL_UDP, 138, L"File and Printer Sharing (NB-Datagram-In)" } } },
    { L"Network Discovery", NET_FW_SCOPE_LOCAL_SUBNET, 2,
      { { PROTOCOL_TCP, 2869, L"Network Discovery (UPnP-In)" },
        { PROTOCOL_UDP, 1900, L"Network Discovery (SSDP-In)" } } },
    { L"Remote Desktop", NET_FW_SCOPE_ALL, 2,
      { { PROTOCOL_TCP, 3389, L"Remote Desktop - User Mode (TCP-In)" },
        { PROTOCOL_UDP, 3389, L"Remote Desktop - User Mode (UDP-In)" } } },
};

static ULONG WINAPI
Legacy_AddRef(void *iface)
{
    return InterlockedIncrement(&((PLEGACY)iface)->References);
}

static ULONG WINAPI
Legacy_Release(void *iface)
{
    PLEGACY This = iface;
    LONG References = InterlockedDecrement(&This->References);

    if (!References)
    {
        while (This->RuleCount)
            INetFwRule_Release(This->Rules[--This->RuleCount]);
        free(This);
    }
    return References;
}

static HRESULT WINAPI
Legacy_QueryInterface(void *iface, REFIID riid, void **Object)
{
    PLEGACY This = iface;

    TRACE("%p %s %p\n", iface, debugstr_guid(riid), Object);

    if (!Object)
        return E_POINTER;
    if (IsEqualGUID(riid, This->Iid) || IsEqualGUID(riid, &IID_IDispatch) || IsEqualGUID(riid, &IID_IUnknown))
    {
        Legacy_AddRef(iface);
        *Object = iface;
        return S_OK;
    }
    *Object = NULL;
    return E_NOINTERFACE;
}

static HRESULT WINAPI
Legacy_GetTypeInfoCount(void *iface, UINT *Count)
{
    *Count = 1;
    return S_OK;
}

static HRESULT WINAPI
Legacy_GetTypeInfo(void *iface, UINT Index, LCID Lcid, ITypeInfo **TypeInfo)
{
    return get_typeinfo(((PLEGACY)iface)->Type, TypeInfo);
}

static HRESULT WINAPI
Legacy_GetIDsOfNames(void *iface, REFIID riid, LPOLESTR *Names, UINT Count, LCID Lcid, DISPID *Ids)
{
    ITypeInfo *TypeInfo;
    HRESULT hr;

    hr = get_typeinfo(((PLEGACY)iface)->Type, &TypeInfo);
    if (SUCCEEDED(hr))
    {
        hr = ITypeInfo_GetIDsOfNames(TypeInfo, Names, Count, Ids);
        ITypeInfo_Release(TypeInfo);
    }
    return hr;
}

static HRESULT WINAPI
Legacy_Invoke(void *iface, DISPID Id, REFIID riid, LCID Lcid, WORD Flags, DISPPARAMS *Parameters, VARIANT *Result,
              EXCEPINFO *Exception, UINT *ArgumentError)
{
    ITypeInfo *TypeInfo;
    HRESULT hr;

    hr = get_typeinfo(((PLEGACY)iface)->Type, &TypeInfo);
    if (SUCCEEDED(hr))
    {
        hr = ITypeInfo_Invoke(TypeInfo, iface, Id, Flags, Parameters, Result, Exception, ArgumentError);
        ITypeInfo_Release(TypeInfo);
    }
    return hr;
}

#define LEGACY_DISPATCH \
    (void *)Legacy_QueryInterface, (void *)Legacy_AddRef, (void *)Legacy_Release, (void *)Legacy_GetTypeInfoCount, \
    (void *)Legacy_GetTypeInfo, (void *)Legacy_GetIDsOfNames, (void *)Legacy_Invoke

static PLEGACY
CreateLegacy(const void *Vtbl, REFIID Iid, enum type_id Type, LONG Profiles)
{
    PLEGACY This = calloc(1, sizeof(*This));

    if (This)
    {
        This->Vtbl = Vtbl;
        This->References = 1;
        This->Iid = Iid;
        This->Type = Type;
        This->Profiles = Profiles;
        This->Protocol = PROTOCOL_TCP;
    }
    return This;
}

/* Every kind of list */
static HRESULT WINAPI
List_QueryInterface(IEnumVARIANT *iface, REFIID riid, void **Object)
{
    if (IsEqualGUID(riid, &IID_IEnumVARIANT) || IsEqualGUID(riid, &IID_IUnknown))
    {
        IEnumVARIANT_AddRef(iface);
        *Object = iface;
        return S_OK;
    }
    *Object = NULL;
    return E_NOINTERFACE;
}

static ULONG WINAPI
List_AddRef(IEnumVARIANT *iface)
{
    return InterlockedIncrement(&((PLIST)iface)->References);
}

static void
FreeItems(IDispatch **Items, ULONG Count)
{
    while (Count)
        IDispatch_Release(Items[--Count]);
    free(Items);
}

static ULONG WINAPI
List_Release(IEnumVARIANT *iface)
{
    PLIST List = (PLIST)iface;
    LONG References = InterlockedDecrement(&List->References);

    if (!References)
    {
        FreeItems(List->Items, List->Count);
        free(List);
    }
    return References;
}

static HRESULT WINAPI
List_Next(IEnumVARIANT *iface, ULONG Count, VARIANT *Items, ULONG *Fetched)
{
    PLIST List = (PLIST)iface;
    ULONG Done;

    if (!Items || (!Fetched && Count != 1))
        return E_INVALIDARG;
    for (Done = 0; Done < Count && List->Position < List->Count; Done++)
    {
        V_VT(&Items[Done]) = VT_DISPATCH;
        V_DISPATCH(&Items[Done]) = List->Items[List->Position++];
        IDispatch_AddRef(V_DISPATCH(&Items[Done]));
    }
    if (Fetched)
        *Fetched = Done;
    return Done == Count ? S_OK : S_FALSE;
}

static HRESULT WINAPI
List_Skip(IEnumVARIANT *iface, ULONG Count)
{
    PLIST List = (PLIST)iface;
    ULONG Skipped = min(Count, List->Count - List->Position);

    List->Position += Skipped;
    return Skipped == Count ? S_OK : S_FALSE;
}

static HRESULT WINAPI
List_Reset(IEnumVARIANT *iface)
{
    ((PLIST)iface)->Position = 0;
    return S_OK;
}

static HRESULT
CreateList(IDispatch **Items, ULONG Count, ULONG Position, IUnknown **Object);

static HRESULT WINAPI
List_Clone(IEnumVARIANT *iface, IEnumVARIANT **Object)
{
    PLIST List = (PLIST)iface;
    IDispatch **Items;
    ULONG Index;

    if (!Object)
        return E_POINTER;
    *Object = NULL;
    Items = malloc((List->Count + 1) * sizeof(*Items));
    if (!Items)
        return E_OUTOFMEMORY;
    for (Index = 0; Index < List->Count; Index++)
    {
        Items[Index] = List->Items[Index];
        IDispatch_AddRef(Items[Index]);
    }
    return CreateList(Items, List->Count, List->Position, (IUnknown **)Object);
}

static const IEnumVARIANTVtbl ListVtbl =
{
    List_QueryInterface,
    List_AddRef,
    List_Release,
    List_Next,
    List_Skip,
    List_Reset,
    List_Clone,
};

/* Takes over the items */
static HRESULT
CreateList(IDispatch **Items, ULONG Count, ULONG Position, IUnknown **Object)
{
    PLIST List = malloc(sizeof(*List));

    if (!List)
    {
        FreeItems(Items, Count);
        return E_OUTOFMEMORY;
    }
    List->IEnumVARIANT_iface.lpVtbl = &ListVtbl;
    List->References = 1;
    List->Position = Position;
    List->Count = Count;
    List->Items = Items;
    *Object = (IUnknown *)&List->IEnumVARIANT_iface;
    return S_OK;
}

/* What applications, ports and services have in common. Windows takes changes nobody may make without an error. */
static HRESULT
ForgiveDenied(HRESULT hr)
{
    return hr == DENIED ? S_OK : hr;
}

static HRESULT WINAPI
Entry_get_IpVersion(void *iface, NET_FW_IP_VERSION *Version)
{
    if (!Version)
        return E_POINTER;
    *Version = NET_FW_IP_VERSION_ANY;
    return S_OK;
}

static HRESULT WINAPI
Entry_put_IpVersion(void *iface, NET_FW_IP_VERSION Version)
{
    return Version == NET_FW_IP_VERSION_ANY ? S_OK : E_NOTIMPL;
}

static HRESULT WINAPI
Entry_get_Name(void *iface, BSTR *Name)
{
    PLEGACY This = iface;

    return Name ? INetFwRule_get_Name(This->Rules[0], Name) : E_POINTER;
}

static HRESULT WINAPI
Entry_put_Name(void *iface, BSTR Name)
{
    PLEGACY This = iface;
    HRESULT hr = S_OK;
    ULONG Index;
    PWSTR Bar;
    BSTR Copy;

    if (!Name || !Name[0])
        return E_INVALIDARG;
    Copy = SysAllocString(Name);
    if (!Copy)
        return E_OUTOFMEMORY;
    while ((Bar = wcschr(Copy, '|')))
        *Bar = ' ';
    for (Index = 0; Index < This->RuleCount && SUCCEEDED(hr); Index++)
        hr = INetFwRule_put_Name(This->Rules[Index], Copy);
    SysFreeString(Copy);
    return ForgiveDenied(hr);
}

static HRESULT WINAPI
Entry_get_RemoteAddresses(void *iface, BSTR *Addresses)
{
    PLEGACY This = iface;

    return Addresses ? INetFwRule_get_RemoteAddresses(This->Rules[0], Addresses) : E_POINTER;
}

static HRESULT WINAPI
Entry_put_RemoteAddresses(void *iface, BSTR Addresses)
{
    PLEGACY This = iface;
    HRESULT hr = S_OK;
    ULONG Index;

    if (!Addresses || !Addresses[0])
        return E_INVALIDARG;
    for (Index = 0; Index < This->RuleCount && SUCCEEDED(hr); Index++)
        hr = INetFwRule_put_RemoteAddresses(This->Rules[Index], Addresses);
    return ForgiveDenied(hr);
}

static HRESULT WINAPI
Entry_get_Scope(void *iface, NET_FW_SCOPE *Scope)
{
    BSTR Addresses;
    HRESULT hr;

    if (!Scope)
        return E_POINTER;
    hr = Entry_get_RemoteAddresses(iface, &Addresses);
    if (FAILED(hr))
        return hr;
    if (!Addresses || !wcscmp(Addresses, L"*"))
        *Scope = NET_FW_SCOPE_ALL;
    else
        *Scope = _wcsicmp(Addresses, L"LocalSubnet") ? NET_FW_SCOPE_CUSTOM : NET_FW_SCOPE_LOCAL_SUBNET;
    SysFreeString(Addresses);
    return S_OK;
}

static HRESULT WINAPI
Entry_put_Scope(void *iface, NET_FW_SCOPE Scope)
{
    BSTR Addresses;
    HRESULT hr;

    if (Scope != NET_FW_SCOPE_ALL && Scope != NET_FW_SCOPE_LOCAL_SUBNET)
        return E_INVALIDARG;
    Addresses = SysAllocString(Scope == NET_FW_SCOPE_ALL ? L"*" : L"LocalSubnet");
    if (!Addresses)
        return E_OUTOFMEMORY;
    hr = Entry_put_RemoteAddresses(iface, Addresses);
    SysFreeString(Addresses);
    return hr;
}

static HRESULT WINAPI
Entry_get_Enabled(void *iface, VARIANT_BOOL *Enabled)
{
    PLEGACY This = iface;
    VARIANT_BOOL Active;
    NET_FW_ACTION Action;
    ULONG Index;

    if (!Enabled)
        return E_POINTER;
    *Enabled = VARIANT_TRUE;
    for (Index = 0; Index < This->RuleCount; Index++)
    {
        if (FAILED(INetFwRule_get_Enabled(This->Rules[Index], &Active)) || !Active ||
            FAILED(INetFwRule_get_Action(This->Rules[Index], &Action)) || Action != NET_FW_ACTION_ALLOW)
            *Enabled = VARIANT_FALSE;
    }
    return S_OK;
}

static HRESULT WINAPI
Entry_put_Enabled(void *iface, VARIANT_BOOL Enabled)
{
    PLEGACY This = iface;
    HRESULT hr = S_OK;
    ULONG Index;

    for (Index = 0; Index < This->RuleCount && SUCCEEDED(hr); Index++)
    {
        if (Enabled)
            hr = INetFwRule_put_Action(This->Rules[Index], NET_FW_ACTION_ALLOW);
        if (SUCCEEDED(hr))
            hr = INetFwRule_put_Enabled(This->Rules[Index], Enabled ? VARIANT_TRUE : VARIANT_FALSE);
    }
    return ForgiveDenied(hr);
}

/* A new inbound rule that allows everything */
static HRESULT
CreateInboundRule(LONG Protocol, LONG Profiles, INetFwRule **Rule)
{
    HRESULT hr;

    hr = NetFwRule_create(NULL, (void **)Rule);
    if (FAILED(hr))
        return hr;
    hr = INetFwRule_put_Protocol(*Rule, Protocol);
    if (SUCCEEDED(hr))
        hr = INetFwRule_put_Direction(*Rule, NET_FW_RULE_DIR_IN);
    if (SUCCEEDED(hr))
        hr = INetFwRule_put_Action(*Rule, NET_FW_ACTION_ALLOW);
    if (SUCCEEDED(hr))
        hr = INetFwRule_put_Profiles(*Rule, Profiles);
    if (SUCCEEDED(hr))
        hr = INetFwRule_put_Enabled(*Rule, VARIANT_TRUE);
    if (FAILED(hr))
        INetFwRule_Release(*Rule);
    return hr;
}

/* Adds rules like these to the store, the objects of the caller stay apart from it */
static HRESULT
StoreEntry(PLEGACY This, LONG Profiles)
{
    BSTR Name = NULL, Image = NULL, Addresses = NULL, Ports = NULL;
    INetFwRules *Store = NULL;
    VARIANT_BOOL Enabled;
    INetFwRule *Rule;
    LONG Protocol;
    ULONG Index;
    HRESULT hr;

    hr = NetFwRules_create(FirewallRulesKey, &Store);
    for (Index = 0; Index < This->RuleCount && SUCCEEDED(hr); Index++)
    {
        INetFwRule_get_Protocol(This->Rules[Index], &Protocol);
        INetFwRule_get_Enabled(This->Rules[Index], &Enabled);
        hr = CreateInboundRule(Protocol, Profiles, &Rule);
        if (FAILED(hr))
            break;
        if (SUCCEEDED(hr = INetFwRule_get_Name(This->Rules[Index], &Name)) &&
            SUCCEEDED(hr = INetFwRule_get_ApplicationName(This->Rules[Index], &Image)) &&
            SUCCEEDED(hr = INetFwRule_get_RemoteAddresses(This->Rules[Index], &Addresses)) &&
            SUCCEEDED(hr = INetFwRule_get_LocalPorts(This->Rules[Index], &Ports)) &&
            SUCCEEDED(hr = INetFwRule_put_Name(Rule, Name)) &&
            SUCCEEDED(hr = INetFwRule_put_Description(Rule, Name)) &&
            SUCCEEDED(hr = INetFwRule_put_RemoteAddresses(Rule, Addresses)) &&
            SUCCEEDED(hr = INetFwRule_put_LocalPorts(Rule, Ports)) &&
            SUCCEEDED(hr = INetFwRule_put_Enabled(Rule, Enabled)) &&
            (!Image || SUCCEEDED(hr = INetFwRule_put_ApplicationName(Rule, Image))))
            hr = INetFwRules_Add(Store, Rule);
        INetFwRule_Release(Rule);
        SysFreeString(Name);
        SysFreeString(Image);
        SysFreeString(Addresses);
        SysFreeString(Ports);
        Name = Image = Addresses = Ports = NULL;
    }
    if (Store)
        INetFwRules_Release(Store);
    return hr;
}

/* The stored rules a program or a port has, grouped to one object each */
static HRESULT
CollectEntries(LONG Profiles, BOOL ForPorts, const void *Vtbl, REFIID Iid, enum type_id Type, IDispatch ***Result,
               ULONG *ResultCount)
{
    BSTR Image, Other;
    INetFwRule **Rules;
    ULONG Count, Index, Search, Entries = 0;
    PLEGACY *Items, Entry;
    LONG Protocol;
    HRESULT hr;

    *Result = NULL;
    *ResultCount = 0;
    hr = QueryPlainRules(Profiles, ForPorts, &Rules, &Count);
    if (FAILED(hr))
        return hr;
    Items = malloc((Count + 1) * sizeof(*Items));
    if (!Items)
        hr = E_OUTOFMEMORY;
    for (Index = 0; Index < Count && SUCCEEDED(hr); Index++)
    {
        Entry = NULL;
        INetFwRule_get_Protocol(Rules[Index], &Protocol);
        if (ForPorts)
        {
            hr = INetFwRule_get_LocalPorts(Rules[Index], &Other);
        }
        else
        {
            hr = INetFwRule_get_ApplicationName(Rules[Index], &Image);
            for (Search = 0; Search < Entries && !Entry && SUCCEEDED(hr); Search++)
            {
                hr = INetFwRule_get_ApplicationName(Items[Search]->Rules[0], &Other);
                if (SUCCEEDED(hr) && !_wcsicmp(Other, Image))
                    Entry = Items[Search];
                SysFreeString(Other);
            }
            SysFreeString(Image);
        }
        if (FAILED(hr))
            break;
        if (!Entry)
        {
            Entry = CreateLegacy(Vtbl, Iid, Type, Profiles);
            if (Entry)
                Items[Entries++] = Entry;
            else
                hr = E_OUTOFMEMORY;
        }
        if (Entry && ForPorts)
        {
            Entry->Port = wcstoul(Other, NULL, 10);
            Entry->Protocol = Protocol;
        }
        if (ForPorts)
            SysFreeString(Other);
        if (Entry && Entry->RuleCount < RTL_NUMBER_OF(Entry->Rules))
        {
            INetFwRule_AddRef(Rules[Index]);
            Entry->Rules[Entry->RuleCount++] = Rules[Index];
        }
    }
    while (Count)
        INetFwRule_Release(Rules[--Count]);
    free(Rules);
    if (FAILED(hr))
    {
        if (Items)
            FreeItems((IDispatch **)Items, Entries);
        return hr;
    }
    *Result = (IDispatch **)Items;
    *ResultCount = Entries;
    return S_OK;
}

/* The full path of a file that has to exist */
static HRESULT
NormalizeImage(PCWSTR Image, BSTR *Result)
{
    WCHAR Full[1024], Long[1024];
    DWORD Length;

    *Result = NULL;
    if (!Image || !Image[0])
        return E_INVALIDARG;
    Length = GetFullPathNameW(Image, RTL_NUMBER_OF(Full), Full, NULL);
    if (!Length || Length >= RTL_NUMBER_OF(Full))
        return E_INVALIDARG;
    Length = GetLongPathNameW(Full, Long, RTL_NUMBER_OF(Long));
    if (!Length)
        return HRESULT_FROM_WIN32(GetLastError());
    if (Length >= RTL_NUMBER_OF(Long))
        return E_INVALIDARG;
    *Result = SysAllocString(Long);
    return *Result ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI
App_get_ProcessImageFileName(INetFwAuthorizedApplication *iface, BSTR *Image)
{
    PLEGACY This = (PLEGACY)iface;

    return Image ? INetFwRule_get_ApplicationName(This->Rules[0], Image) : E_POINTER;
}

static HRESULT WINAPI
App_put_ProcessImageFileName(INetFwAuthorizedApplication *iface, BSTR Image)
{
    PLEGACY This = (PLEGACY)iface;
    ULONG Index;
    BSTR Path;
    HRESULT hr;

    TRACE("%p %s\n", iface, debugstr_w(Image));

    hr = NormalizeImage(Image, &Path);
    for (Index = 0; Index < This->RuleCount && SUCCEEDED(hr); Index++)
        hr = INetFwRule_put_ApplicationName(This->Rules[Index], Path);
    SysFreeString(Path);
    return ForgiveDenied(hr);
}

static const INetFwAuthorizedApplicationVtbl AppVtbl =
{
    LEGACY_DISPATCH,
    (void *)Entry_get_Name,
    (void *)Entry_put_Name,
    App_get_ProcessImageFileName,
    App_put_ProcessImageFileName,
    (void *)Entry_get_IpVersion,
    (void *)Entry_put_IpVersion,
    (void *)Entry_get_Scope,
    (void *)Entry_put_Scope,
    (void *)Entry_get_RemoteAddresses,
    (void *)Entry_put_RemoteAddresses,
    (void *)Entry_get_Enabled,
    (void *)Entry_put_Enabled,
};

static HRESULT
CreateEntry(const void *Vtbl, REFIID Iid, enum type_id Type, const LONG *Protocols, ULONG Count, void **Object)
{
    PLEGACY This = CreateLegacy(Vtbl, Iid, Type, NET_FW_PROFILE2_ALL);
    HRESULT hr = S_OK;

    if (!This)
        return E_OUTOFMEMORY;
    while (This->RuleCount < Count && SUCCEEDED(hr))
    {
        hr = CreateInboundRule(Protocols[This->RuleCount], NET_FW_PROFILE2_ALL, &This->Rules[This->RuleCount]);
        if (SUCCEEDED(hr))
            This->RuleCount++;
    }
    if (FAILED(hr))
    {
        Legacy_Release(This);
        return hr;
    }
    *Object = This;
    return S_OK;
}

HRESULT
NetFwAuthorizedApplication_create(IUnknown *Outer, void **Object)
{
    static const LONG Protocols[] = { PROTOCOL_TCP, PROTOCOL_UDP };

    return CreateEntry(&AppVtbl, &IID_INetFwAuthorizedApplication, INetFwAuthorizedApplication_tid, Protocols,
                       RTL_NUMBER_OF(Protocols), Object);
}

static HRESULT
CollectApps(void *iface, IDispatch ***Items, ULONG *Count)
{
    return CollectEntries(((PLEGACY)iface)->Profiles, FALSE, &AppVtbl, &IID_INetFwAuthorizedApplication,
                          INetFwAuthorizedApplication_tid, Items, Count);
}

/* S_FALSE when there is none */
static HRESULT
FindApp(void *iface, PCWSTR Path, PLEGACY *App)
{
    ULONG Count, Index;
    IDispatch **Items;
    BSTR Image;
    HRESULT hr;

    *App = NULL;
    hr = CollectApps(iface, &Items, &Count);
    if (FAILED(hr))
        return hr;
    for (Index = 0; Index < Count && !*App; Index++)
    {
        if (FAILED(INetFwRule_get_ApplicationName(((PLEGACY)Items[Index])->Rules[0], &Image)))
            continue;
        if (!_wcsicmp(Image, Path))
        {
            *App = (PLEGACY)Items[Index];
            Legacy_AddRef(*App);
        }
        SysFreeString(Image);
    }
    FreeItems(Items, Count);
    return *App ? S_OK : S_FALSE;
}

static HRESULT
RemoveEntry(PLEGACY Entry)
{
    HRESULT hr = S_OK;
    ULONG Index;

    for (Index = 0; Index < Entry->RuleCount && SUCCEEDED(hr); Index++)
        hr = DeleteStoredRule(Entry->Rules[Index]);
    return hr;
}

static HRESULT WINAPI
Apps_get_Count(INetFwAuthorizedApplications *iface, LONG *Count)
{
    IDispatch **Items;
    ULONG Found;
    HRESULT hr;

    if (!Count)
        return E_POINTER;
    hr = CollectApps(iface, &Items, &Found);
    if (FAILED(hr))
        return hr;
    FreeItems(Items, Found);
    *Count = Found;
    return S_OK;
}

static HRESULT WINAPI
Apps_Add(INetFwAuthorizedApplications *iface, INetFwAuthorizedApplication *Object)
{
    PLEGACY App = (PLEGACY)Object, Existing;
    BSTR Name = NULL, Image = NULL;
    HRESULT hr;

    TRACE("%p %p\n", iface, Object);

    if (!Object)
        return E_INVALIDARG;
    if (App->Vtbl != &AppVtbl)
        return E_NOTIMPL;
    hr = INetFwRule_get_ApplicationName(App->Rules[0], &Image);
    if (SUCCEEDED(hr))
        hr = INetFwRule_get_Name(App->Rules[0], &Name);
    if (SUCCEEDED(hr) && !Image)
        hr = E_UNEXPECTED;
    if (SUCCEEDED(hr) && !Name)
        hr = E_POINTER;
    if (SUCCEEDED(hr))
    {
        hr = FindApp(iface, Image, &Existing);
        if (hr == S_OK)
        {
            hr = RemoveEntry(Existing);
            Legacy_Release(Existing);
        }
        else if (hr == S_FALSE && CheckMayWriteRules() == DENIED)
        {
            hr = E_UNEXPECTED;
        }
        if (SUCCEEDED(hr))
            hr = StoreEntry(App, ((PLEGACY)iface)->Profiles);
    }
    SysFreeString(Name);
    SysFreeString(Image);
    return ForgiveDenied(hr);
}

static HRESULT WINAPI
Apps_Remove(INetFwAuthorizedApplications *iface, BSTR Path)
{
    PLEGACY Existing;
    HRESULT hr;

    TRACE("%p %s\n", iface, debugstr_w(Path));

    if (!Path || !Path[0])
        return E_INVALIDARG;
    hr = CheckMayWriteRules();
    if (SUCCEEDED(hr))
        hr = FindApp(iface, Path, &Existing);
    if (hr == S_OK)
    {
        hr = RemoveEntry(Existing);
        Legacy_Release(Existing);
    }
    return FAILED(hr) ? hr : S_OK;
}

static HRESULT WINAPI
Apps_Item(INetFwAuthorizedApplications *iface, BSTR Path, INetFwAuthorizedApplication **Object)
{
    HRESULT hr;

    TRACE("%p %s %p\n", iface, debugstr_w(Path), Object);

    if (!Object)
        return E_POINTER;
    *Object = NULL;
    if (!Path || !Path[0])
        return E_INVALIDARG;
    hr = FindApp(iface, Path, (PLEGACY *)Object);
    return hr == S_FALSE ? NOT_FOUND : hr;
}

static HRESULT WINAPI
Apps_get__NewEnum(INetFwAuthorizedApplications *iface, IUnknown **Object)
{
    IDispatch **Items;
    ULONG Count;
    HRESULT hr;

    if (!Object)
        return E_POINTER;
    hr = CollectApps(iface, &Items, &Count);
    return FAILED(hr) ? hr : CreateList(Items, Count, 0, Object);
}

static const INetFwAuthorizedApplicationsVtbl AppsVtbl =
{
    LEGACY_DISPATCH,
    Apps_get_Count,
    Apps_Add,
    Apps_Remove,
    Apps_Item,
    Apps_get__NewEnum,
};

static HRESULT WINAPI
Port_get_Protocol(INetFwOpenPort *iface, NET_FW_IP_PROTOCOL *Protocol)
{
    if (!Protocol)
        return E_POINTER;
    *Protocol = ((PLEGACY)iface)->Protocol;
    return S_OK;
}

static HRESULT
UpdatePort(PLEGACY This, LONG Port, LONG Protocol)
{
    WCHAR Text[12];
    BSTR Ports;
    HRESULT hr;

    swprintf(Text, RTL_NUMBER_OF(Text), L"%ld", Port);
    Ports = SysAllocString(Text);
    if (!Ports)
        return E_OUTOFMEMORY;
    hr = INetFwRule_put_Protocol(This->Rules[0], Protocol);
    if (SUCCEEDED(hr) && Port)
        hr = INetFwRule_put_LocalPorts(This->Rules[0], Ports);
    SysFreeString(Ports);
    if (SUCCEEDED(hr))
    {
        This->Port = Port;
        This->Protocol = Protocol;
    }
    return ForgiveDenied(hr);
}

static BOOL
IsPortProtocol(LONG Protocol)
{
    return Protocol == PROTOCOL_TCP || Protocol == PROTOCOL_UDP;
}

static HRESULT WINAPI
Port_put_Protocol(INetFwOpenPort *iface, NET_FW_IP_PROTOCOL Protocol)
{
    PLEGACY This = (PLEGACY)iface;

    return IsPortProtocol(Protocol) ? UpdatePort(This, This->Port, Protocol) : E_INVALIDARG;
}

static HRESULT WINAPI
Port_get_Port(INetFwOpenPort *iface, LONG *Port)
{
    if (!Port)
        return E_POINTER;
    *Port = ((PLEGACY)iface)->Port;
    return S_OK;
}

static HRESULT WINAPI
Port_put_Port(INetFwOpenPort *iface, LONG Port)
{
    PLEGACY This = (PLEGACY)iface;

    return Port >= 0 && Port <= 0xFFFF ? UpdatePort(This, Port, This->Protocol) : E_INVALIDARG;
}

static HRESULT WINAPI
Port_get_BuiltIn(INetFwOpenPort *iface, VARIANT_BOOL *BuiltIn)
{
    if (!BuiltIn)
        return E_POINTER;
    *BuiltIn = ((PLEGACY)iface)->Service ? VARIANT_TRUE : VARIANT_FALSE;
    return S_OK;
}

static const INetFwOpenPortVtbl PortVtbl =
{
    LEGACY_DISPATCH,
    (void *)Entry_get_Name,
    (void *)Entry_put_Name,
    (void *)Entry_get_IpVersion,
    (void *)Entry_put_IpVersion,
    Port_get_Protocol,
    Port_put_Protocol,
    Port_get_Port,
    Port_put_Port,
    (void *)Entry_get_Scope,
    (void *)Entry_put_Scope,
    (void *)Entry_get_RemoteAddresses,
    (void *)Entry_put_RemoteAddresses,
    (void *)Entry_get_Enabled,
    (void *)Entry_put_Enabled,
    Port_get_BuiltIn,
};

HRESULT
NetFwOpenPort_create(IUnknown *Outer, void **Object)
{
    static const LONG Protocol = PROTOCOL_TCP;

    return CreateEntry(&PortVtbl, &IID_INetFwOpenPort, INetFwOpenPort_tid, &Protocol, 1, Object);
}

static HRESULT
CollectServicePorts(PLEGACY This, IDispatch ***Result, ULONG *Count)
{
    const XP_SERVICE *Service = This->Service;
    INetFwOpenPort *Port;
    VARIANT_BOOL Enabled;
    IDispatch **Items;
    HRESULT hr;

    *Count = 0;
    hr = QueryRuleGroup(This->Profiles, Service->Name, &Enabled);
    if (FAILED(hr))
        return hr;
    Items = malloc(Service->PortCount * sizeof(*Items));
    if (!Items)
        return E_OUTOFMEMORY;
    while (*Count < Service->PortCount)
    {
        hr = NetFwOpenPort_create(NULL, (void **)&Port);
        if (FAILED(hr))
            break;
        Items[*Count] = (IDispatch *)Port;
        if (FAILED(hr = UpdatePort((PLEGACY)Port, Service->Ports[*Count].Port, Service->Ports[*Count].Protocol)) ||
            FAILED(hr = Entry_put_Name(Port, (BSTR)Service->Ports[*Count].Name)) ||
            FAILED(hr = Entry_put_Scope(Port, Service->Scope)) ||
            FAILED(hr = Entry_put_Enabled(Port, Enabled)))
        {
            INetFwOpenPort_Release(Port);
            break;
        }
        ((PLEGACY)Port)->Service = Service;
        ++*Count;
    }
    if (FAILED(hr))
    {
        FreeItems(Items, *Count);
        return hr;
    }
    *Result = Items;
    return S_OK;
}

static HRESULT
CollectPorts(void *iface, IDispatch ***Items, ULONG *Count)
{
    if (((PLEGACY)iface)->Service)
        return CollectServicePorts(iface, Items, Count);
    return CollectEntries(((PLEGACY)iface)->Profiles, TRUE, &PortVtbl, &IID_INetFwOpenPort, INetFwOpenPort_tid, Items,
                          Count);
}

static HRESULT
FindPort(void *iface, LONG Port, LONG Protocol, PLEGACY *Result)
{
    ULONG Count, Index;
    IDispatch **Items;
    PLEGACY Item;
    HRESULT hr;

    *Result = NULL;
    hr = CollectPorts(iface, &Items, &Count);
    if (FAILED(hr))
        return hr;
    for (Index = 0; Index < Count && !*Result; Index++)
    {
        Item = (PLEGACY)Items[Index];
        if (Item->Port == Port && Item->Protocol == Protocol)
        {
            *Result = Item;
            Legacy_AddRef(Item);
        }
    }
    FreeItems(Items, Count);
    return *Result ? S_OK : S_FALSE;
}

static HRESULT WINAPI
Ports_get_Count(INetFwOpenPorts *iface, LONG *Count)
{
    IDispatch **Items;
    ULONG Found;
    HRESULT hr;

    if (!Count)
        return E_POINTER;
    hr = CollectPorts(iface, &Items, &Found);
    if (FAILED(hr))
        return hr;
    FreeItems(Items, Found);
    *Count = Found;
    return S_OK;
}

static HRESULT WINAPI
Ports_Add(INetFwOpenPorts *iface, INetFwOpenPort *Object)
{
    PLEGACY Port = (PLEGACY)Object, Existing;
    BSTR Name;
    HRESULT hr;

    TRACE("%p %p\n", iface, Object);

    if (!Object)
        return E_INVALIDARG;
    if (Port->Vtbl != &PortVtbl || ((PLEGACY)iface)->Service)
        return E_NOTIMPL;
    if (!Port->Port)
        return E_UNEXPECTED;
    hr = INetFwRule_get_Name(Port->Rules[0], &Name);
    if (FAILED(hr))
        return hr;
    if (!Name)
        return E_POINTER;
    SysFreeString(Name);
    hr = FindPort(iface, Port->Port, Port->Protocol, &Existing);
    if (hr == S_OK)
    {
        hr = RemoveEntry(Existing);
        Legacy_Release(Existing);
    }
    if (SUCCEEDED(hr))
        hr = StoreEntry(Port, ((PLEGACY)iface)->Profiles);
    return ForgiveDenied(hr);
}

static HRESULT WINAPI
Ports_Remove(INetFwOpenPorts *iface, LONG Port, NET_FW_IP_PROTOCOL Protocol)
{
    PLEGACY Existing;
    HRESULT hr;

    TRACE("%p %ld %d\n", iface, Port, Protocol);

    if (Port < 0 || Port > 0xFFFF || !IsPortProtocol(Protocol))
        return E_INVALIDARG;
    if (((PLEGACY)iface)->Service)
        return E_NOTIMPL;
    hr = CheckMayWriteRules();
    if (SUCCEEDED(hr))
        hr = FindPort(iface, Port, Protocol, &Existing);
    if (hr == S_OK)
    {
        hr = RemoveEntry(Existing);
        Legacy_Release(Existing);
    }
    return FAILED(hr) ? hr : S_OK;
}

static HRESULT WINAPI
Ports_Item(INetFwOpenPorts *iface, LONG Port, NET_FW_IP_PROTOCOL Protocol, INetFwOpenPort **Object)
{
    HRESULT hr;

    if (!Object)
        return E_POINTER;
    *Object = NULL;
    if (Port < 0 || Port > 0xFFFF || !IsPortProtocol(Protocol))
        return E_INVALIDARG;
    hr = FindPort(iface, Port, Protocol, (PLEGACY *)Object);
    return hr == S_FALSE ? NOT_FOUND : hr;
}

static HRESULT WINAPI
Ports_get__NewEnum(INetFwOpenPorts *iface, IUnknown **Object)
{
    IDispatch **Items;
    ULONG Count;
    HRESULT hr;

    if (!Object)
        return E_POINTER;
    hr = CollectPorts(iface, &Items, &Count);
    return FAILED(hr) ? hr : CreateList(Items, Count, 0, Object);
}

static const INetFwOpenPortsVtbl PortsVtbl =
{
    LEGACY_DISPATCH,
    Ports_get_Count,
    Ports_Add,
    Ports_Remove,
    Ports_Item,
    Ports_get__NewEnum,
};

static HRESULT
CreateChild(const void *Vtbl, REFIID Iid, enum type_id Type, LONG Profiles, void **Object)
{
    if (!Object)
        return E_POINTER;
    *Object = CreateLegacy(Vtbl, Iid, Type, Profiles);
    return *Object ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI
Service_get_Name(INetFwService *iface, BSTR *Name)
{
    if (!Name)
        return E_POINTER;
    *Name = SysAllocString(Services[((PLEGACY)iface)->Index].Name);
    return *Name ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI
Service_get_Type(INetFwService *iface, NET_FW_SERVICE_TYPE *Type)
{
    if (!Type)
        return E_POINTER;
    *Type = ((PLEGACY)iface)->Index;
    return S_OK;
}

static HRESULT WINAPI
Service_get_Customized(INetFwService *iface, VARIANT_BOOL *Customized)
{
    if (!Customized)
        return E_POINTER;
    *Customized = VARIANT_FALSE;
    return S_OK;
}

static HRESULT WINAPI
Service_get_Scope(INetFwService *iface, NET_FW_SCOPE *Scope)
{
    if (!Scope)
        return E_POINTER;
    *Scope = Services[((PLEGACY)iface)->Index].Scope;
    return S_OK;
}

static HRESULT WINAPI
Service_put_Scope(INetFwService *iface, NET_FW_SCOPE Scope)
{
    /* TODO: change the addresses of the rules of the group */
    return Scope == Services[((PLEGACY)iface)->Index].Scope ? S_OK : E_NOTIMPL;
}

static HRESULT WINAPI
Service_get_RemoteAddresses(INetFwService *iface, BSTR *Addresses)
{
    if (!Addresses)
        return E_POINTER;
    *Addresses = SysAllocString(Services[((PLEGACY)iface)->Index].Scope == NET_FW_SCOPE_ALL ? L"*" : L"LocalSubnet");
    return *Addresses ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI
Service_put_RemoteAddresses(INetFwService *iface, BSTR Addresses)
{
    /* TODO: change the addresses of the rules of the group */
    FIXME("%p %s\n", iface, debugstr_w(Addresses));
    return E_NOTIMPL;
}

static HRESULT WINAPI
Service_get_Enabled(INetFwService *iface, VARIANT_BOOL *Enabled)
{
    PLEGACY This = (PLEGACY)iface;
    HRESULT hr = QueryRuleGroup(This->Profiles, Services[This->Index].Name, Enabled);

    return FAILED(hr) ? hr : S_OK;
}

static HRESULT WINAPI
Service_put_Enabled(INetFwService *iface, VARIANT_BOOL Enabled)
{
    PLEGACY This = (PLEGACY)iface;
    HRESULT hr = EnableRuleGroup(This->Profiles, Services[This->Index].Name, Enabled);

    return FAILED(hr) ? hr : S_OK;
}

static HRESULT WINAPI
Service_get_GloballyOpenPorts(INetFwService *iface, INetFwOpenPorts **Ports)
{
    HRESULT hr;

    hr = CreateChild(&PortsVtbl, &IID_INetFwOpenPorts, INetFwOpenPorts_tid, ((PLEGACY)iface)->Profiles, (void **)Ports);
    if (SUCCEEDED(hr))
        ((PLEGACY)*Ports)->Service = &Services[((PLEGACY)iface)->Index];
    return hr;
}

static const INetFwServiceVtbl ServiceVtbl =
{
    LEGACY_DISPATCH,
    Service_get_Name,
    Service_get_Type,
    Service_get_Customized,
    (void *)Entry_get_IpVersion,
    (void *)Entry_put_IpVersion,
    Service_get_Scope,
    Service_put_Scope,
    Service_get_RemoteAddresses,
    Service_put_RemoteAddresses,
    Service_get_Enabled,
    Service_put_Enabled,
    Service_get_GloballyOpenPorts,
};

static HRESULT WINAPI
Services_get_Count(INetFwServices *iface, LONG *Count)
{
    if (!Count)
        return E_POINTER;
    *Count = RTL_NUMBER_OF(Services);
    return S_OK;
}

static HRESULT WINAPI
Services_Item(INetFwServices *iface, NET_FW_SERVICE_TYPE Type, INetFwService **Object)
{
    HRESULT hr;

    if (!Object)
        return E_POINTER;
    *Object = NULL;
    if ((ULONG)Type >= RTL_NUMBER_OF(Services))
        return NOT_FOUND;
    hr = CreateChild(&ServiceVtbl, &IID_INetFwService, INetFwService_tid, ((PLEGACY)iface)->Profiles, (void **)Object);
    if (SUCCEEDED(hr))
        ((PLEGACY)*Object)->Index = Type;
    return hr;
}

static HRESULT WINAPI
Services_get__NewEnum(INetFwServices *iface, IUnknown **Object)
{
    IDispatch **Items;
    ULONG Count;
    HRESULT hr = S_OK;

    if (!Object)
        return E_POINTER;
    Items = malloc(RTL_NUMBER_OF(Services) * sizeof(*Items));
    if (!Items)
        return E_OUTOFMEMORY;
    for (Count = 0; Count < RTL_NUMBER_OF(Services); Count++)
    {
        hr = Services_Item(iface, Count, (INetFwService **)&Items[Count]);
        if (FAILED(hr))
        {
            FreeItems(Items, Count);
            return hr;
        }
    }
    return CreateList(Items, Count, 0, Object);
}

static const INetFwServicesVtbl ServicesVtbl =
{
    LEGACY_DISPATCH,
    Services_get_Count,
    Services_Item,
    Services_get__NewEnum,
};

/* TODO: remote administration has no rules here, so it is always off */
static HRESULT WINAPI
Admin_get_Scope(INetFwRemoteAdminSettings *iface, NET_FW_SCOPE *Scope)
{
    if (!Scope)
        return E_POINTER;
    *Scope = NET_FW_SCOPE_ALL;
    return S_OK;
}

static HRESULT WINAPI
Admin_put_Scope(INetFwRemoteAdminSettings *iface, NET_FW_SCOPE Scope)
{
    return Scope == NET_FW_SCOPE_ALL ? S_OK : E_NOTIMPL;
}

static HRESULT WINAPI
Admin_get_RemoteAddresses(INetFwRemoteAdminSettings *iface, BSTR *Addresses)
{
    if (!Addresses)
        return E_POINTER;
    *Addresses = SysAllocString(L"*");
    return *Addresses ? S_OK : E_OUTOFMEMORY;
}

static HRESULT WINAPI
Admin_put_RemoteAddresses(INetFwRemoteAdminSettings *iface, BSTR Addresses)
{
    FIXME("%p %s\n", iface, debugstr_w(Addresses));
    return E_NOTIMPL;
}

static HRESULT WINAPI
Admin_get_Enabled(INetFwRemoteAdminSettings *iface, VARIANT_BOOL *Enabled)
{
    if (!Enabled)
        return E_POINTER;
    *Enabled = VARIANT_FALSE;
    return S_OK;
}

static HRESULT WINAPI
Admin_put_Enabled(INetFwRemoteAdminSettings *iface, VARIANT_BOOL Enabled)
{
    HRESULT hr = CheckMayWriteRules();

    return FAILED(hr) || !Enabled ? hr : E_NOTIMPL;
}

static const INetFwRemoteAdminSettingsVtbl AdminVtbl =
{
    LEGACY_DISPATCH,
    (void *)Entry_get_IpVersion,
    (void *)Entry_put_IpVersion,
    Admin_get_Scope,
    Admin_put_Scope,
    Admin_get_RemoteAddresses,
    Admin_put_RemoteAddresses,
    Admin_get_Enabled,
    Admin_put_Enabled,
};

/* A type is allowed by a rule of ours with a name of its own */
static HRESULT
GetIcmpRule(PCWSTR Name, INetFwRules **Store, INetFwRule **Rule)
{
    BSTR Copy = SysAllocString(Name);
    HRESULT hr;

    *Rule = NULL;
    if (!Copy)
        return E_OUTOFMEMORY;
    hr = NetFwRules_create(FirewallRulesKey, Store);
    if (SUCCEEDED(hr))
    {
        hr = INetFwRules_Item(*Store, Copy, Rule);
        if (hr == NOT_FOUND)
            hr = S_FALSE;
        if (FAILED(hr))
            INetFwRules_Release(*Store);
    }
    SysFreeString(Copy);
    return hr;
}

static HRESULT
GetIcmp(PCWSTR Name, VARIANT_BOOL *Allowed)
{
    INetFwRules *Store;
    INetFwRule *Rule;
    HRESULT hr;

    if (!Allowed)
        return E_POINTER;
    *Allowed = VARIANT_FALSE;
    hr = GetIcmpRule(Name, &Store, &Rule);
    if (FAILED(hr))
        return hr;
    if (hr == S_OK)
    {
        hr = INetFwRule_get_Enabled(Rule, Allowed);
        INetFwRule_Release(Rule);
    }
    INetFwRules_Release(Store);
    return FAILED(hr) ? hr : S_OK;
}

static HRESULT
PutIcmp(void *iface, PCWSTR Name, LONG Protocol, PCWSTR Type, NET_FW_RULE_DIRECTION Direction, VARIANT_BOOL Allow)
{
    BSTR Title = SysAllocString(Name), Icmp = SysAllocString(Type);
    VARIANT_BOOL Allowed;
    INetFwRules *Store;
    INetFwRule *Rule;
    HRESULT hr;

    hr = Title && Icmp ? GetIcmp(Name, &Allowed) : E_OUTOFMEMORY;
    if (SUCCEEDED(hr) && !Allowed != !Allow)
        hr = CheckMayWriteRules();
    if (SUCCEEDED(hr))
        hr = GetIcmpRule(Name, &Store, &Rule);
    if (SUCCEEDED(hr))
    {
        if (hr == S_OK)
        {
            hr = INetFwRule_put_Enabled(Rule, Allow ? VARIANT_TRUE : VARIANT_FALSE);
            INetFwRule_Release(Rule);
        }
        else if (Allow)
        {
            hr = CreateInboundRule(Protocol, ((PLEGACY)iface)->Profiles, &Rule);
            if (SUCCEEDED(hr))
            {
                if (SUCCEEDED(hr = INetFwRule_put_Name(Rule, Title)) &&
                    SUCCEEDED(hr = INetFwRule_put_Direction(Rule, Direction)) &&
                    SUCCEEDED(hr = INetFwRule_put_IcmpTypesAndCodes(Rule, Icmp)))
                    hr = INetFwRules_Add(Store, Rule);
                INetFwRule_Release(Rule);
            }
        }
        INetFwRules_Release(Store);
    }
    SysFreeString(Title);
    SysFreeString(Icmp);
    return FAILED(hr) ? hr : S_OK;
}

#define ICMP_PROPERTY(Property, Name, Protocol, Type, Direction) \
static HRESULT WINAPI \
Icmp_get_##Property(INetFwIcmpSettings *iface, VARIANT_BOOL *Allowed) \
{ \
    return GetIcmp(Name, Allowed); \
} \
\
static HRESULT WINAPI \
Icmp_put_##Property(INetFwIcmpSettings *iface, VARIANT_BOOL Allow) \
{ \
    return PutIcmp(iface, Name, Protocol, Type, Direction, Allow); \
}

ICMP_PROPERTY(AllowOutboundDestinationUnreachable, L"Allow outbound destination unreachable", PROTOCOL_ICMP4, L"3:*", NET_FW_RULE_DIR_OUT)
ICMP_PROPERTY(AllowRedirect, L"Allow redirect", PROTOCOL_ICMP4, L"5:*", NET_FW_RULE_DIR_IN)
ICMP_PROPERTY(AllowInboundEchoRequest, L"Allow inbound echo request", PROTOCOL_ICMP4, L"8:*", NET_FW_RULE_DIR_IN)
ICMP_PROPERTY(AllowOutboundTimeExceeded, L"Allow outbound time exceeded", PROTOCOL_ICMP4, L"11:*", NET_FW_RULE_DIR_OUT)
ICMP_PROPERTY(AllowOutboundParameterProblem, L"Allow outbound parameter problem", PROTOCOL_ICMP4, L"12:*", NET_FW_RULE_DIR_OUT)
ICMP_PROPERTY(AllowOutboundSourceQuench, L"Allow outbound source quench", PROTOCOL_ICMP4, L"4:*", NET_FW_RULE_DIR_OUT)
ICMP_PROPERTY(AllowInboundRouterRequest, L"Allow inbound router request", PROTOCOL_ICMP4, L"10:*", NET_FW_RULE_DIR_IN)
ICMP_PROPERTY(AllowInboundTimestampRequest, L"Allow inbound timestamp request", PROTOCOL_ICMP4, L"13:*", NET_FW_RULE_DIR_IN)
ICMP_PROPERTY(AllowInboundMaskRequest, L"Allow inbound mask request", PROTOCOL_ICMP4, L"17:*", NET_FW_RULE_DIR_IN)
ICMP_PROPERTY(AllowOutboundPacketTooBig, L"Allow outbound packet too big", PROTOCOL_ICMP6, L"2:*", NET_FW_RULE_DIR_OUT)

static const INetFwIcmpSettingsVtbl IcmpVtbl =
{
    LEGACY_DISPATCH,
    Icmp_get_AllowOutboundDestinationUnreachable,
    Icmp_put_AllowOutboundDestinationUnreachable,
    Icmp_get_AllowRedirect,
    Icmp_put_AllowRedirect,
    Icmp_get_AllowInboundEchoRequest,
    Icmp_put_AllowInboundEchoRequest,
    Icmp_get_AllowOutboundTimeExceeded,
    Icmp_put_AllowOutboundTimeExceeded,
    Icmp_get_AllowOutboundParameterProblem,
    Icmp_put_AllowOutboundParameterProblem,
    Icmp_get_AllowOutboundSourceQuench,
    Icmp_put_AllowOutboundSourceQuench,
    Icmp_get_AllowInboundRouterRequest,
    Icmp_put_AllowInboundRouterRequest,
    Icmp_get_AllowInboundTimestampRequest,
    Icmp_put_AllowInboundTimestampRequest,
    Icmp_get_AllowInboundMaskRequest,
    Icmp_put_AllowInboundMaskRequest,
    Icmp_get_AllowOutboundPacketTooBig,
    Icmp_put_AllowOutboundPacketTooBig,
};

static HRESULT WINAPI
Profile_get_Type(INetFwProfile *iface, NET_FW_PROFILE_TYPE *Type)
{
    if (!Type)
        return E_POINTER;
    *Type = ((PLEGACY)iface)->Profiles == NET_FW_PROFILE2_DOMAIN ? NET_FW_PROFILE_DOMAIN : NET_FW_PROFILE_STANDARD;
    return S_OK;
}

static HRESULT
GetProfileFlag(void *iface, PCWSTR Name, DWORD Default, VARIANT_BOOL *Value)
{
    LONG Profiles = ((PLEGACY)iface)->Profiles, Profile;
    DWORD Setting;
    HRESULT hr;

    if (!Value)
        return E_POINTER;
    *Value = VARIANT_FALSE;
    for (Profile = NET_FW_PROFILE2_DOMAIN; Profile <= NET_FW_PROFILE2_PUBLIC; Profile <<= 1)
    {
        if (!(Profiles & Profile))
            continue;
        hr = GetProfileSetting(Profile, Name, Default, &Setting);
        if (FAILED(hr))
            return hr;
        if (Setting)
            *Value = VARIANT_TRUE;
    }
    return S_OK;
}

static HRESULT
PutProfileFlag(void *iface, PCWSTR Name, VARIANT_BOOL Value)
{
    LONG Profiles = ((PLEGACY)iface)->Profiles, Profile;
    HRESULT hr = S_OK;

    for (Profile = NET_FW_PROFILE2_DOMAIN; Profile <= NET_FW_PROFILE2_PUBLIC && SUCCEEDED(hr); Profile <<= 1)
    {
        if (Profiles & Profile)
            hr = PutProfileSetting(Profile, Name, Value != VARIANT_FALSE);
    }
    return hr;
}

#define PROFILE_PROPERTY(Property, Name, Default) \
static HRESULT WINAPI \
Profile_get_##Property(INetFwProfile *iface, VARIANT_BOOL *Value) \
{ \
    return GetProfileFlag(iface, Name, Default, Value); \
} \
\
static HRESULT WINAPI \
Profile_put_##Property(INetFwProfile *iface, VARIANT_BOOL Value) \
{ \
    return PutProfileFlag(iface, Name, Value); \
}

PROFILE_PROPERTY(FirewallEnabled, L"EnableFirewall", TRUE)
PROFILE_PROPERTY(ExceptionsNotAllowed, L"DoNotAllowExceptions", FALSE)
PROFILE_PROPERTY(NotificationsDisabled, L"DisableNotifications", FALSE)
PROFILE_PROPERTY(UnicastResponsesToMulticastBroadcastDisabled, L"DisableUnicastResponsesToMulticastBroadcast", FALSE)

static HRESULT WINAPI
Profile_get_RemoteAdminSettings(INetFwProfile *iface, INetFwRemoteAdminSettings **Object)
{
    return CreateChild(&AdminVtbl, &IID_INetFwRemoteAdminSettings, INetFwRemoteAdminSettings_tid,
                       ((PLEGACY)iface)->Profiles, (void **)Object);
}

static HRESULT WINAPI
Profile_get_IcmpSettings(INetFwProfile *iface, INetFwIcmpSettings **Object)
{
    return CreateChild(&IcmpVtbl, &IID_INetFwIcmpSettings, INetFwIcmpSettings_tid, ((PLEGACY)iface)->Profiles,
                       (void **)Object);
}

static HRESULT WINAPI
Profile_get_GloballyOpenPorts(INetFwProfile *iface, INetFwOpenPorts **Object)
{
    return CreateChild(&PortsVtbl, &IID_INetFwOpenPorts, INetFwOpenPorts_tid, ((PLEGACY)iface)->Profiles,
                       (void **)Object);
}

static HRESULT WINAPI
Profile_get_Services(INetFwProfile *iface, INetFwServices **Object)
{
    return CreateChild(&ServicesVtbl, &IID_INetFwServices, INetFwServices_tid, ((PLEGACY)iface)->Profiles,
                       (void **)Object);
}

static HRESULT WINAPI
Profile_get_AuthorizedApplications(INetFwProfile *iface, INetFwAuthorizedApplications **Object)
{
    return CreateChild(&AppsVtbl, &IID_INetFwAuthorizedApplications, INetFwAuthorizedApplications_tid,
                       ((PLEGACY)iface)->Profiles, (void **)Object);
}

static const INetFwProfileVtbl ProfileVtbl =
{
    LEGACY_DISPATCH,
    Profile_get_Type,
    Profile_get_FirewallEnabled,
    Profile_put_FirewallEnabled,
    Profile_get_ExceptionsNotAllowed,
    Profile_put_ExceptionsNotAllowed,
    Profile_get_NotificationsDisabled,
    Profile_put_NotificationsDisabled,
    Profile_get_UnicastResponsesToMulticastBroadcastDisabled,
    Profile_put_UnicastResponsesToMulticastBroadcastDisabled,
    Profile_get_RemoteAdminSettings,
    Profile_get_IcmpSettings,
    Profile_get_GloballyOpenPorts,
    Profile_get_Services,
    Profile_get_AuthorizedApplications,
};

/* The current profile that is not the one of a domain, or the private one */
static LONG
StandardProfiles(void)
{
    LONG Profiles = QueryCurrentProfiles() & (NET_FW_PROFILE2_PRIVATE | NET_FW_PROFILE2_PUBLIC);

    return Profiles ? Profiles : NET_FW_PROFILE2_PRIVATE;
}

static NET_FW_PROFILE_TYPE
CurrentProfileType(void)
{
    return QueryCurrentProfiles() == NET_FW_PROFILE2_DOMAIN ? NET_FW_PROFILE_DOMAIN : NET_FW_PROFILE_STANDARD;
}

static HRESULT WINAPI
LocalPolicy_GetProfileByType(INetFwPolicy *iface, NET_FW_PROFILE_TYPE Type, INetFwProfile **Object)
{
    if (!Object)
        return E_POINTER;
    *Object = NULL;
    if (Type == NET_FW_PROFILE_CURRENT)
        Type = CurrentProfileType();
    if (Type != NET_FW_PROFILE_DOMAIN && Type != NET_FW_PROFILE_STANDARD)
        return E_INVALIDARG;
    return CreateChild(&ProfileVtbl, &IID_INetFwProfile, INetFwProfile_tid,
                       Type == NET_FW_PROFILE_DOMAIN ? NET_FW_PROFILE2_DOMAIN : StandardProfiles(), (void **)Object);
}

static HRESULT WINAPI
LocalPolicy_get_CurrentProfile(INetFwPolicy *iface, INetFwProfile **Object)
{
    return LocalPolicy_GetProfileByType(iface, NET_FW_PROFILE_CURRENT, Object);
}

static const INetFwPolicyVtbl LocalPolicyVtbl =
{
    LEGACY_DISPATCH,
    LocalPolicy_get_CurrentProfile,
    LocalPolicy_GetProfileByType,
};

static HRESULT WINAPI
Manager_get_LocalPolicy(INetFwMgr *iface, INetFwPolicy **Object)
{
    return CreateChild(&LocalPolicyVtbl, &IID_INetFwPolicy, INetFwPolicy_tid, NET_FW_PROFILE2_ALL, (void **)Object);
}

static HRESULT WINAPI
Manager_get_CurrentProfileType(INetFwMgr *iface, NET_FW_PROFILE_TYPE *Type)
{
    if (!Type)
        return E_POINTER;
    *Type = CurrentProfileType();
    return S_OK;
}

static HRESULT WINAPI
Manager_RestoreDefaults(INetFwMgr *iface)
{
    /* TODO: put the rules of a new installation back */
    FIXME("%p\n", iface);
    return E_NOTIMPL;
}

static HRESULT
SetAnswer(VARIANT *Variant, VARIANT_BOOL Value)
{
    if (!Variant)
        return E_POINTER;
    V_VT(Variant) = VT_BOOL;
    V_BOOL(Variant) = Value;
    return S_OK;
}

/* Windows 11 calls every port allowed, whatever the rules say */
static HRESULT WINAPI
Manager_IsPortAllowed(INetFwMgr *iface, BSTR Image, NET_FW_IP_VERSION Version, LONG Port, BSTR LocalAddress,
                      NET_FW_IP_PROTOCOL Protocol, VARIANT *Allowed, VARIANT *Restricted)
{
    HRESULT hr;

    TRACE("%p %s %d %ld %s %d\n", iface, debugstr_w(Image), Version, Port, debugstr_w(LocalAddress), Protocol);

    hr = SetAnswer(Allowed, VARIANT_TRUE);
    return SUCCEEDED(hr) ? SetAnswer(Restricted, VARIANT_FALSE) : hr;
}

static HRESULT WINAPI
Manager_IsIcmpTypeAllowed(INetFwMgr *iface, NET_FW_IP_VERSION Version, BSTR LocalAddress, BYTE Type, VARIANT *Allowed,
                          VARIANT *Restricted)
{
    HRESULT hr;

    TRACE("%p %d %s %u\n", iface, Version, debugstr_w(LocalAddress), Type);

    hr = SetAnswer(Allowed, VARIANT_FALSE);
    if (SUCCEEDED(hr) && Version == NET_FW_IP_VERSION_V4 && Type == 8)
        hr = GetIcmp(L"Allow inbound echo request", &V_BOOL(Allowed));
    return SUCCEEDED(hr) ? SetAnswer(Restricted, VARIANT_FALSE) : hr;
}

static const INetFwMgrVtbl ManagerVtbl =
{
    LEGACY_DISPATCH,
    Manager_get_LocalPolicy,
    Manager_get_CurrentProfileType,
    Manager_RestoreDefaults,
    Manager_IsPortAllowed,
    Manager_IsIcmpTypeAllowed,
};

HRESULT
NetFwMgr_create(IUnknown *Outer, void **Object)
{
    return CreateChild(&ManagerVtbl, &IID_INetFwMgr, INetFwMgr_tid, NET_FW_PROFILE2_ALL, Object);
}
