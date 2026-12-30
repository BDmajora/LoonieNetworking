/*
 * PROJECT:     LiberNT Wireless LAN API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Proximity service discovery data in 802.11 information elements (MS-PSDP)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define WIN32_NO_STATUS
#define _INC_WINDOWS
#define COM_NO_WINDOWS_H
#include <stdarg.h>
#include <windef.h>
#include <winbase.h>
#include <winternl.h>
#include <bcrypt.h>
#include <wlansvc_c.h>
#include "wlanapi_local.h"

#define NDEBUG
#include <debug.h>

#define PSD_ELEMENT_ID 221
#define PSD_ELEMENT_HEADER 2
#define PSD_PREFIX 8

static const BYTE PsdVendor[] = { 0x00, 0x50, 0xf2, 0x06 };

C_ASSERT(sizeof(PsdVendor) + sizeof(DWORD) == PSD_PREFIX);

static DWORD
FormatPrefix(LPCWSTR Format, BYTE Prefix[PSD_PREFIX])
{
    BYTE Hash[32];
    NTSTATUS Status;

    Status = BCryptHash(BCRYPT_HMAC_SHA256_ALG_HANDLE, NULL, 0, (PUCHAR)Format, wcslen(Format) * sizeof(WCHAR),
                        Hash, sizeof(Hash));
    if (Status < 0)
        return RtlNtStatusToDosError(Status);
    memcpy(Prefix, PsdVendor, sizeof(PsdVendor));
    memcpy(Prefix + sizeof(PsdVendor), Hash, PSD_PREFIX - sizeof(PsdVendor));
    return ERROR_SUCCESS;
}

static BOOL
NextElement(const BYTE *Data, DWORD Size, DWORD *Offset, DWORD *Length)
{
    DWORD Left = Size - *Offset;

    ASSERT(*Offset <= Size);
    if (Left < PSD_ELEMENT_HEADER || Left - PSD_ELEMENT_HEADER < Data[*Offset + 1])
        return FALSE;
    *Length = Data[*Offset + 1];
    return TRUE;
}

static BOOL
HasData(const BYTE *Element, DWORD Length, const BYTE Prefix[PSD_PREFIX])
{
    return Element[0] == PSD_ELEMENT_ID && Length > PSD_PREFIX &&
           !memcmp(Element + PSD_ELEMENT_HEADER, Prefix, PSD_PREFIX);
}

DWORD
WINAPI
WlanExtractPsdIEDataList(HANDLE hClientHandle,
                         DWORD dwIeDataSize,
                         const PBYTE pRawIeData,
                         LPCWSTR strFormat,
                         PVOID pReserved,
                         PWLAN_RAW_DATA_LIST *ppPsdIEDataList)
{
    DWORD Error, Offset, Length, Header, Item, Count = 0;
    PWLAN_RAW_DATA_LIST List;
    BYTE Prefix[PSD_PREFIX];

    if (!hClientHandle || !dwIeDataSize || !pRawIeData || !strFormat || pReserved || !ppPsdIEDataList)
        return ERROR_INVALID_PARAMETER;

    Error = WlanCheckHandle(hClientHandle);
    if (Error != ERROR_SUCCESS)
        return Error;
    Error = FormatPrefix(strFormat, Prefix);
    if (Error != ERROR_SUCCESS)
        return Error;

    for (Offset = 0; Offset < dwIeDataSize; Offset += PSD_ELEMENT_HEADER + Length)
    {
        if (!NextElement(pRawIeData, dwIeDataSize, &Offset, &Length))
            return ERROR_INVALID_PARAMETER;
        if (HasData(pRawIeData + Offset, Length, Prefix))
            Count++;
    }
    ASSERT(Offset == dwIeDataSize);

    /* The offsets point into a copy of all the elements behind the list */
    Header = FIELD_OFFSET(WLAN_RAW_DATA_LIST, DataList) + Count * sizeof(List->DataList[0]);
    if (!Count)
        Header = sizeof(*List);
    else if (dwIeDataSize > MAXDWORD - Header)
        return ERROR_INVALID_PARAMETER;
    List = WlanAllocateMemory(Header + (Count ? dwIeDataSize : 0));
    if (!List)
        return ERROR_NOT_ENOUGH_MEMORY;
    ZeroMemory(List, Header);
    List->dwTotalSize = Header;
    if (Count)
    {
        List->dwTotalSize += dwIeDataSize;
        memcpy((PBYTE)List + Header, pRawIeData, dwIeDataSize);
        for (Offset = 0, Item = 0; Offset < dwIeDataSize; Offset += PSD_ELEMENT_HEADER + Length)
        {
            Length = pRawIeData[Offset + 1];
            if (!HasData(pRawIeData + Offset, Length, Prefix))
                continue;
            ASSERT(Item < Count);
            List->DataList[Item].dwDataSize = Length - PSD_PREFIX;
            List->DataList[Item].dwDataOffset = (PBYTE)List + Header + Offset + PSD_ELEMENT_HEADER + PSD_PREFIX -
                                                (PBYTE)&List->DataList[Item];
            Item++;
        }
        ASSERT(Item == Count);
        List->dwNumberOfItems = Count;
    }
    *ppPsdIEDataList = List;
    return ERROR_SUCCESS;
}

DWORD
WINAPI
WlanSetPsdIEDataList(HANDLE hClientHandle,
                     LPCWSTR strFormat,
                     const PWLAN_RAW_DATA_LIST pPsdIEDataList,
                     PVOID pReserved)
{
    DWORD Error;

    if (!hClientHandle || pReserved || (!strFormat && pPsdIEDataList) ||
        (pPsdIEDataList && pPsdIEDataList->dwTotalSize < sizeof(DWORD)))
        return ERROR_INVALID_PARAMETER;

    RpcTryExcept
    {
        Error = _RpcSetPsdIEDataList(hClientHandle, (LPWSTR)strFormat, pPsdIEDataList ? pPsdIEDataList->dwTotalSize : 0,
                                     (LPBYTE)pPsdIEDataList);
    }
    RpcExcept(EXCEPTION_EXECUTE_HANDLER)
    {
        Error = WlanRpcStatusToWinError(RpcExceptionCode());
    }
    RpcEndExcept;

    return Error;
}
