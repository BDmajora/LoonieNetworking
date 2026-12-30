/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Element tree of a wireless profile document
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#define WLANSVC_PROFILE_NAMESPACE L"http://www.microsoft.com/networking/WLAN/profile/v1"
#define WLANSVC_PROFILE_NAMESPACE_V4 L"http://www.microsoft.com/networking/WLAN/profile/v4"

typedef struct _WLANXML_NODE
{
    struct _WLANXML_NODE *Parent;
    struct _WLANXML_NODE *Child;
    struct _WLANXML_NODE *Next;
    LPWSTR Name;
    LPWSTR Attributes;
    LPWSTR Namespace;
    LPWSTR Text;
    BOOL CharacterData;
    SIZE_T Start;
    SIZE_T End;
} WLANXML_NODE, *PWLANXML_NODE;

PWLANXML_NODE WlanXmlParse(LPCWSTR Xml);
VOID WlanXmlFree(PWLANXML_NODE Node);
PWLANXML_NODE WlanXmlChild(const WLANXML_NODE *Node, LPCWSTR Name);
LPCWSTR WlanXmlChildText(const WLANXML_NODE *Node, LPCWSTR Name);
BOOL WlanXmlSetText(PWLANXML_NODE Node, LPCWSTR Text);
PWLANXML_NODE WlanXmlInsertFirst(PWLANXML_NODE Parent, LPCWSTR Name, LPCWSTR Text);
LPWSTR WlanXmlWrite(const WLANXML_NODE *Root);
LPWSTR WlanXmlWriteOver(LPCWSTR Xml, const WLANXML_NODE *Node);
