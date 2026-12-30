/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Proximity service discovery data of the clients
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "precomp.h"

#define NDEBUG
#include <debug.h>

typedef struct _WLANSVC_PROXIMITY
{
    LIST_ENTRY Link;
    LPWSTR Format;
    DWORD Items;
    LPBYTE Data;
} WLANSVC_PROXIMITY, *PWLANSVC_PROXIMITY;

static DWORD ProximityItems;

static BOOL
ProximityListValid(const WLAN_RAW_DATA_LIST *List, DWORD Size)
{
    DWORD Index, Start, Header;

    if (Size < FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) || List->dwTotalSize != Size ||
        List->dwNumberOfItems > DOT11_PSD_IE_MAX_ENTRY_NUMBER)
        return FALSE;
    Header = FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) + List->dwNumberOfItems * sizeof(List->DataList[0]);
    if (Size < Header)
        return FALSE;
    for (Index = 0; Index < List->dwNumberOfItems; Index++)
    {
        /* The offset of an item counts from its own entry */
        Start = FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) + Index * sizeof(List->DataList[0]);
        if (List->DataList[Index].dwDataSize == 0 || List->DataList[Index].dwDataSize > DOT11_PSD_IE_MAX_DATA_SIZE ||
            List->DataList[Index].dwDataSize > Size - Start ||
            List->DataList[Index].dwDataOffset > Size - Start - List->DataList[Index].dwDataSize)
            return FALSE;
    }
    return TRUE;
}

static VOID
FreeProximity(PWLANSVC_PROXIMITY Entry)
{
    ASSERT(ProximityItems >= Entry->Items);
    ProximityItems -= Entry->Items;
    RemoveEntryList(&Entry->Link);
    HeapFree(GetProcessHeap(), 0, Entry);
}

static PWLANSVC_PROXIMITY
FindProximity(PWLANSVCHANDLE Client, LPCWSTR Format)
{
    PLIST_ENTRY Link;

    for (Link = Client->ProximityList.Flink; Link != &Client->ProximityList; Link = Link->Flink)
    {
        PWLANSVC_PROXIMITY Entry = CONTAINING_RECORD(Link, WLANSVC_PROXIMITY, Link);

        if (!wcscmp(Entry->Format, Format))
            return Entry;
    }
    return NULL;
}

/* TODO: the data is not transmitted, only independent networks and access points carry it and neither is supported */
DWORD
WlanSvcSetProximityData(PWLANSVCHANDLE Client, LPCWSTR Format, const BYTE *Data, DWORD Size)
{
    const WLAN_RAW_DATA_LIST *List = (const WLAN_RAW_DATA_LIST *)Data;
    PWLANSVC_PROXIMITY Entry, Old;
    SIZE_T FormatSize;

    if (Data && (!Format || !ProximityListValid(List, Size)))
        return ERROR_INVALID_PARAMETER;
    if (!Format)
        return ERROR_SUCCESS;

    Old = FindProximity(Client, Format);
    ASSERT(ProximityItems <= DOT11_PSD_IE_MAX_ENTRY_NUMBER);
    ASSERT(!Old || Old->Items <= ProximityItems);
    if (!Data || !List->dwNumberOfItems)
    {
        if (Old)
            FreeProximity(Old);
        return ERROR_SUCCESS;
    }
    if (ProximityItems - (Old ? Old->Items : 0) + List->dwNumberOfItems > DOT11_PSD_IE_MAX_ENTRY_NUMBER)
        return ERROR_PARAMETER_QUOTA_EXCEEDED;

    FormatSize = (wcslen(Format) + 1) * sizeof(WCHAR);
    Entry = HeapAlloc(GetProcessHeap(), 0, sizeof(*Entry) + FormatSize + Size);
    if (!Entry)
        return ERROR_NOT_ENOUGH_MEMORY;
    Entry->Format = (LPWSTR)(Entry + 1);
    memcpy(Entry->Format, Format, FormatSize);
    Entry->Data = (LPBYTE)Entry->Format + FormatSize;
    memcpy(Entry->Data, Data, Size);
    Entry->Items = List->dwNumberOfItems;
    if (Old)
        FreeProximity(Old);
    InsertTailList(&Client->ProximityList, &Entry->Link);
    ProximityItems += Entry->Items;
    return ERROR_SUCCESS;
}

VOID
WlanSvcClearProximityData(PWLANSVCHANDLE Client)
{
    while (!IsListEmpty(&Client->ProximityList))
        FreeProximity(CONTAINING_RECORD(Client->ProximityList.Flink, WLANSVC_PROXIMITY, Link));
}
