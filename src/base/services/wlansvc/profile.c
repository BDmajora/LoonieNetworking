/*
 * PROJECT:     LiberNT WLAN Service
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * FILE:        base/services/wlansvc/profile.c
 * PURPOSE:     Wireless profile rules and storage
 * COPYRIGHT:   Copyright 2026 Ahmed ARIF <arif.ing@outlook.com>
 *
 * All store routines run with WlanSvcLock held by the caller.
 */

#include "precomp.h"
#include "profilexml.h"
#include <winnls.h>
#include <winreg.h>
#include <wincrypt.h>
#include <sddl.h>

#define NDEBUG
#include <debug.h>

#define WLANSVC_PARAMETERS_KEY L"SYSTEM\\CurrentControlSet\\Services\\WlanSvc\\Parameters\\Interfaces"

static int
HexDigit(WCHAR c)
{
    if (c >= L'0' && c <= L'9')
        return c - L'0';
    if (c >= L'a' && c <= L'f')
        return c - L'a' + 10;
    if (c >= L'A' && c <= L'F')
        return c - L'A' + 10;
    return -1;
}

static PBYTE
BytesFromHex(LPCWSTR Text, PDWORD Size)
{
    size_t Length = wcslen(Text), i;
    PBYTE Bytes;

    *Size = 0;
    if (Length == 0 || (Length & 1))
        return NULL;
    for (i = 0; i < Length; i++)
    {
        if (HexDigit(Text[i]) < 0)
            return NULL;
    }
    Bytes = HeapAlloc(GetProcessHeap(), 0, Length / 2);
    if (Bytes == NULL)
        return NULL;
    for (i = 0; i < Length / 2; i++)
        Bytes[i] = (BYTE)(HexDigit(Text[2 * i]) << 4 | HexDigit(Text[2 * i + 1]));
    *Size = (DWORD)(Length / 2);
    return Bytes;
}

static LPWSTR
HexFromBytes(const BYTE *Bytes, DWORD Size)
{
    static const WCHAR Digits[] = L"0123456789ABCDEF";
    LPWSTR Text = HeapAlloc(GetProcessHeap(), 0, (Size * 2 + 1) * sizeof(WCHAR));
    DWORD i;

    if (Text == NULL)
        return NULL;
    for (i = 0; i < Size; i++)
    {
        Text[2 * i] = Digits[Bytes[i] >> 4];
        Text[2 * i + 1] = Digits[Bytes[i] & 15];
    }
    Text[2 * Size] = L'\0';
    return Text;
}

static VOID
FreeSecretText(LPWSTR Text)
{
    if (Text == NULL)
        return;
    SecureZeroMemory(Text, wcslen(Text) * sizeof(WCHAR));
    HeapFree(GetProcessHeap(), 0, Text);
}

VOID
WlanSvcFreeProfile(PWLANSVC_PROFILE Profile)
{
    if (Profile == NULL)
        return;
    FreeSecretText(Profile->Xml);
    FreeSecretText(Profile->ProtectedXml);
    if (Profile->CustomData != NULL)
        HeapFree(GetProcessHeap(), 0, Profile->CustomData);
    SecureZeroMemory(Profile, sizeof(*Profile));
    HeapFree(GetProcessHeap(), 0, Profile);
}

typedef struct _WLANSVC_ELEMENT
{
    LPCWSTR Name;
    LPCWSTR Values;
    BOOL Required;
} WLANSVC_ELEMENT;

/* The sequences of the WLAN_profile v1 schema; values are separated by a bar, NULL accepts any content */
static const WLANSVC_ELEMENT ProfileElements[] =
{
    { L"name", NULL, TRUE }, { L"SSIDConfig", NULL, TRUE }, { L"connectionType", L"|ESS|IBSS|", TRUE },
    { L"connectionMode", L"|auto|manual|", FALSE }, { L"autoSwitch", L"|true|false|1|0|", FALSE },
    { L"MSM", NULL, FALSE }, { L"IHV", NULL, FALSE }
};
static const WLANSVC_ELEMENT SsidConfigElements[] =
{
    { L"SSID", NULL, TRUE }, { L"nonBroadcast", L"|true|false|1|0|", FALSE }
};
static const WLANSVC_ELEMENT SsidElements[] = { { L"hex", NULL, FALSE }, { L"name", NULL, FALSE } };
static const WLANSVC_ELEMENT MsmElements[] = { { L"connectivity", NULL, FALSE }, { L"security", NULL, FALSE } };
static const WLANSVC_ELEMENT SecurityElements[] =
{
    { L"authEncryption", NULL, TRUE }, { L"sharedKey", NULL, FALSE }, { L"keyIndex", L"|0|1|2|3|", FALSE },
    { L"PMKCacheMode", L"|enabled|disabled|", FALSE }, { L"PMKCacheTTL", NULL, FALSE },
    { L"PMKCacheSize", NULL, FALSE }, { L"preAuthMode", L"|enabled|disabled|", FALSE }, { L"preAuthThrottle", NULL, FALSE }
};
static const WLANSVC_ELEMENT AuthEncryptionElements[] =
{
    { L"authentication", L"|open|shared|WPA|WPAPSK|WPA2|WPA2PSK|WPA3|WPA3ENT192|WPA3ENT|WPA3SAE|OWE|", TRUE },
    { L"encryption", L"|none|WEP|TKIP|AES|GCMP256|", TRUE }, { L"useOneX", L"|true|false|1|0|", FALSE }
};
static const WLANSVC_ELEMENT SharedKeyElements[] =
{
    { L"keyType", L"|networkKey|passPhrase|", TRUE }, { L"protected", L"|true|false|1|0|", TRUE }, { L"keyMaterial", NULL, TRUE }
};

static BOOL
TextListed(LPCWSTR Values, LPCWSTR Text)
{
    WCHAR Quoted[32];

    if (wcschr(Text, L'|') || wcslen(Text) + 3 > ARRAYSIZE(Quoted))
        return FALSE;
    _snwprintf(Quoted, ARRAYSIZE(Quoted), L"|%ls|", Text);
    return wcsstr(Values, Quoted) != NULL;
}

static BOOL
ElementsValid(const WLANXML_NODE *Node, const WLANSVC_ELEMENT *Elements, ULONG Count, BOOL FirstRepeats)
{
    const WLANXML_NODE *Child;
    BOOL Seen[8] = { FALSE };
    ULONG At = 0, i;

    ASSERT(Count <= ARRAYSIZE(Seen));
    if (Node->Text[0])
        return FALSE;
    for (Child = Node->Child; Child; Child = Child->Next)
    {
        if (Child->Namespace == NULL || wcscmp(Child->Namespace, WLANSVC_PROFILE_NAMESPACE) != 0 || wcschr(Child->Name, L':'))
            continue;
        for (i = At; i < Count && wcscmp(Elements[i].Name, Child->Name) != 0; i++)
            ;
        if (i == Count || (Elements[i].Values && !TextListed(Elements[i].Values, Child->Text)))
            return FALSE;
        Seen[i] = TRUE;
        At = (i == 0 && FirstRepeats) ? 0 : i + 1;
    }
    for (i = 0; i < Count; i++)
    {
        if (Elements[i].Required && !Seen[i])
            return FALSE;
    }
    return TRUE;
}

static BOOL
TextTrue(LPCWSTR Text)
{
    return Text && (wcscmp(Text, L"true") == 0 || wcscmp(Text, L"1") == 0);
}

static BOOL
ProfileMatchesSchema(const WLANXML_NODE *Root)
{
    const WLANXML_NODE *Config, *Ssid, *Msm, *Security, *Node;
    LPCWSTR Text;
    size_t Length, i;

    if (!ElementsValid(Root, ProfileElements, ARRAYSIZE(ProfileElements), FALSE))
        return FALSE;
    Length = wcslen(WlanXmlChildText(Root, L"name"));
    if (Length == 0 || Length >= WLAN_MAX_NAME_LENGTH)
        return FALSE;

    Config = WlanXmlChild(Root, L"SSIDConfig");
    if (!ElementsValid(Config, SsidConfigElements, ARRAYSIZE(SsidConfigElements), TRUE))
        return FALSE;
    for (Ssid = Config->Child; Ssid; Ssid = Ssid->Next)
    {
        if (wcscmp(Ssid->Name, L"SSID") != 0)
            continue;
        if (!ElementsValid(Ssid, SsidElements, ARRAYSIZE(SsidElements), FALSE))
            return FALSE;
        Text = WlanXmlChildText(Ssid, L"hex");
        if (Text)
        {
            Length = wcslen(Text);
            if (Length == 0 || (Length & 1) || Length > 2 * DOT11_SSID_MAX_LENGTH)
                return FALSE;
            for (i = 0; i < Length; i++)
            {
                if (HexDigit(Text[i]) < 0)
                    return FALSE;
            }
        }
        Text = WlanXmlChildText(Ssid, L"name");
        if (Text && (!Text[0] || wcslen(Text) > DOT11_SSID_MAX_LENGTH))
            return FALSE;
    }

    Msm = WlanXmlChild(Root, L"MSM");
    if (Msm == NULL)
        return TRUE;
    if (!ElementsValid(Msm, MsmElements, ARRAYSIZE(MsmElements), FALSE))
        return FALSE;
    Security = WlanXmlChild(Msm, L"security");
    if (Security == NULL)
        return TRUE;
    if (!ElementsValid(Security, SecurityElements, ARRAYSIZE(SecurityElements), FALSE) ||
        !ElementsValid(WlanXmlChild(Security, L"authEncryption"), AuthEncryptionElements,
                       ARRAYSIZE(AuthEncryptionElements), FALSE))
        return FALSE;
    Node = WlanXmlChild(Security, L"sharedKey");
    return Node == NULL || ElementsValid(Node, SharedKeyElements, ARRAYSIZE(SharedKeyElements), FALSE);
}

static DWORD
ReadSsid(PWLANXML_NODE Root, PWLANSVC_PROFILE Profile, PBOOL Changed, PDWORD Reason)
{
    PWLANXML_NODE Ssid;
    BOOL First = TRUE;

    /* TODO: a profile can name several networks; only the first one is connected to */
    for (Ssid = WlanXmlChild(Root, L"SSIDConfig")->Child; Ssid; Ssid = Ssid->Next)
    {
        LPCWSTR Hex, Name;
        DOT11_SSID Value = { 0 };

        if (wcscmp(Ssid->Name, L"SSID") != 0)
            continue;
        Hex = WlanXmlChildText(Ssid, L"hex");
        Name = WlanXmlChildText(Ssid, L"name");
        if (Hex)
        {
            DWORD Size;
            PBYTE Bytes = BytesFromHex(Hex, &Size);

            if (Bytes == NULL)
                return ERROR_NOT_ENOUGH_MEMORY;
            ASSERT(Size <= DOT11_SSID_MAX_LENGTH);
            memcpy(Value.ucSSID, Bytes, Size);
            Value.uSSIDLength = Size;
            HeapFree(GetProcessHeap(), 0, Bytes);
        }
        else if (Name)
        {
            LPWSTR Text;
            BOOL Inserted;
            int Size = WideCharToMultiByte(CP_ACP, 0, Name, (int)wcslen(Name), (LPSTR)Value.ucSSID,
                                           sizeof(Value.ucSSID), NULL, NULL);

            if (Size <= 0)
            {
                *Reason = WLAN_REASON_CODE_PROFILE_SSID_INVALID;
                return ERROR_BAD_PROFILE;
            }
            Value.uSSIDLength = Size;
            Text = HexFromBytes(Value.ucSSID, Size);
            Inserted = Text && WlanXmlInsertFirst(Ssid, L"hex", Text) != NULL;
            if (Text)
                HeapFree(GetProcessHeap(), 0, Text);
            if (!Inserted)
                return ERROR_NOT_ENOUGH_MEMORY;
            *Changed = TRUE;
        }
        else
        {
            *Reason = WLAN_REASON_CODE_PROFILE_SSID_INVALID;
            return ERROR_NOT_FOUND;
        }
        if (First)
            Profile->Ssid = Value;
        First = FALSE;
    }
    return ERROR_SUCCESS;
}

/* Replaces the protected key material of the document by the key itself */
static DWORD
UnprotectKey(PWLANXML_NODE Protected, PWLANXML_NODE Material, PDWORD Reason)
{
    DATA_BLOB In, Out;
    LPWSTR Text;
    int Length;
    DWORD Error = ERROR_BAD_PROFILE;

    *Reason = WLAN_REASON_CODE_SUCCESS;
    if (Material->Text[0] == L'\0')
        return ERROR_INVALID_PARAMETER;
    In.pbData = BytesFromHex(Material->Text, &In.cbData);
    if (In.pbData == NULL)
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_KEYMATERIAL_CHAR;
        return ERROR_BAD_PROFILE;
    }
    if (CryptUnprotectData(&In, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &Out))
    {
        Length = Out.cbData ? MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)Out.pbData, Out.cbData, NULL, 0) : 0;
        Text = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, (Length + 1) * sizeof(WCHAR));
        if (Text)
        {
            if (Length)
                MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)Out.pbData, Out.cbData, Text, Length);
            if (WlanXmlSetText(Material, Text) && WlanXmlSetText(Protected, L"false"))
                Error = ERROR_SUCCESS;
            FreeSecretText(Text);
        }
        SecureZeroMemory(Out.pbData, Out.cbData);
        LocalFree(Out.pbData);
    }
    else
    {
        /* A key protected on another computer is kept, but nobody can use it */
        Error = ERROR_SUCCESS;
    }
    HeapFree(GetProcessHeap(), 0, In.pbData);
    return Error;
}

static LPWSTR
ProtectKey(LPCWSTR Key)
{
    DATA_BLOB In, Out;
    LPWSTR Text = NULL;
    int Size = WideCharToMultiByte(CP_UTF8, 0, Key, -1, NULL, 0, NULL, NULL);

    In.cbData = Size;
    In.pbData = HeapAlloc(GetProcessHeap(), 0, max(Size, 1));
    if (In.pbData == NULL)
        return NULL;
    if (Size > 0 && WideCharToMultiByte(CP_UTF8, 0, Key, -1, (LPSTR)In.pbData, Size, NULL, NULL) == Size &&
        CryptProtectData(&In, NULL, NULL, NULL, NULL, CRYPTPROTECT_LOCAL_MACHINE | CRYPTPROTECT_UI_FORBIDDEN, &Out))
    {
        Text = HexFromBytes(Out.pbData, Out.cbData);
        LocalFree(Out.pbData);
    }
    SecureZeroMemory(In.pbData, Size);
    HeapFree(GetProcessHeap(), 0, In.pbData);
    return Text;
}

static DWORD
ReadKey(PWLANXML_NODE Shared, PWLANSVC_PROFILE Profile, PDWORD Reason)
{
    PWLANXML_NODE Material = WlanXmlChild(Shared, L"keyMaterial");
    BOOL NetworkKey = wcscmp(WlanXmlChildText(Shared, L"keyType"), L"networkKey") == 0;
    BOOL Psk = Profile->Auth == DOT11_AUTH_ALGO_RSNA_PSK || Profile->Auth == DOT11_AUTH_ALGO_WPA_PSK;
    size_t Length, i;
    int Size;

    if (Profile->Cipher == DOT11_CIPHER_ALGO_WEP && !NetworkKey)
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_WRONG_KEYTYPE;
        return ERROR_BAD_PROFILE;
    }
    if (TextTrue(WlanXmlChildText(Shared, L"protected")))
    {
        DWORD Error = UnprotectKey(WlanXmlChild(Shared, L"protected"), Material, Reason);

        if (Error != ERROR_SUCCESS)
            return Error;
        if (TextTrue(WlanXmlChildText(Shared, L"protected")))
            return ERROR_SUCCESS;
    }

    Length = wcslen(Material->Text);
    if (Psk && (NetworkKey ? Length != NWIFI_MAX_PSK_BYTES : (Length < 8 || Length > NWIFI_MAX_PSK_BYTES)))
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_PSK_LENGTH;
        return ERROR_BAD_PROFILE;
    }
    if (Psk && NetworkKey)
    {
        for (i = 0; i < Length; i++)
        {
            if (HexDigit(Material->Text[i]) < 0)
            {
                *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_KEYMATERIAL_CHAR;
                return ERROR_BAD_PROFILE;
            }
        }
        _wcsupr(Material->Text);
    }
    if (Profile->Auth == DOT11_AUTH_ALGO_WPA3_SAE && (Length == 0 || Length >= NWIFI_MAX_PSK_BYTES))
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_PSK_LENGTH;
        return ERROR_BAD_PROFILE;
    }
    Size = Length ? WideCharToMultiByte(CP_ACP, 0, Material->Text, (int)Length, (LPSTR)Profile->Key,
                                        sizeof(Profile->Key), NULL, NULL) : 0;
    if (Length && Size <= 0)
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_PASSPHRASE_CHAR;
        return ERROR_BAD_PROFILE;
    }
    Profile->KeyLength = Size;
    return ERROR_SUCCESS;
}

static DWORD
ReadSecurity(PWLANXML_NODE Security, PWLANSVC_PROFILE Profile, PDWORD Reason)
{
    static const struct { LPCWSTR Name; DOT11_AUTH_ALGORITHM Algorithm; BOOL OneX; LPCWSTR Ciphers; } Authentications[] =
    {
        { L"open", DOT11_AUTH_ALGO_80211_OPEN, FALSE, L"|none|WEP|" },
        { L"shared", DOT11_AUTH_ALGO_80211_SHARED_KEY, FALSE, L"|WEP|" },
        { L"WPA", DOT11_AUTH_ALGO_WPA, TRUE, L"|TKIP|AES|" },
        { L"WPAPSK", DOT11_AUTH_ALGO_WPA_PSK, FALSE, L"|TKIP|AES|" },
        { L"WPA2", DOT11_AUTH_ALGO_RSNA, TRUE, L"|TKIP|AES|" },
        { L"WPA2PSK", DOT11_AUTH_ALGO_RSNA_PSK, FALSE, L"|TKIP|AES|" },
        { L"WPA3", DOT11_AUTH_ALGO_WPA3, TRUE, L"|GCMP256|" },
        { L"WPA3ENT192", DOT11_AUTH_ALGO_WPA3, TRUE, L"|GCMP256|" },
        { L"WPA3ENT", DOT11_AUTH_ALGO_WPA3_ENT, TRUE, L"|AES|GCMP256|" },
        { L"WPA3SAE", DOT11_AUTH_ALGO_WPA3_SAE, FALSE, L"|AES|GCMP256|" },
        { L"OWE", DOT11_AUTH_ALGO_OWE, FALSE, L"|AES|GCMP256|" }
    };
    static const struct { LPCWSTR Name; DOT11_CIPHER_ALGORITHM Algorithm; } Ciphers[] =
    {
        { L"none", DOT11_CIPHER_ALGO_NONE }, { L"WEP", DOT11_CIPHER_ALGO_WEP }, { L"TKIP", DOT11_CIPHER_ALGO_TKIP },
        { L"AES", DOT11_CIPHER_ALGO_CCMP }, { L"GCMP256", DOT11_CIPHER_ALGO_GCMP_256 }
    };
    PWLANXML_NODE Both = WlanXmlChild(Security, L"authEncryption"), Transition, Shared;
    LPCWSTR Cipher = WlanXmlChildText(Both, L"encryption");
    BOOL OneX = TextTrue(WlanXmlChildText(Both, L"useOneX"));
    ULONG i, j;

    for (i = 0; wcscmp(Authentications[i].Name, WlanXmlChildText(Both, L"authentication")) != 0; i++)
        ASSERT(i + 1 < ARRAYSIZE(Authentications));
    for (j = 0; wcscmp(Ciphers[j].Name, Cipher) != 0; j++)
        ASSERT(j + 1 < ARRAYSIZE(Ciphers));
    Profile->Auth = Authentications[i].Algorithm;
    Profile->Cipher = Ciphers[j].Algorithm;
    Profile->SecurityEnabled = Profile->Auth != DOT11_AUTH_ALGO_80211_OPEN || Profile->Cipher != DOT11_CIPHER_ALGO_NONE;

    if (!TextListed(Authentications[i].Ciphers, Cipher))
    {
        *Reason = Profile->Auth == DOT11_AUTH_ALGO_80211_OPEN ? WLAN_REASON_CODE_SUCCESS
                                                              : WLAN_REASON_CODE_MSMSEC_PROFILE_INVALID_AUTH_CIPHER;
        return ERROR_BAD_PROFILE;
    }
    if (Authentications[i].OneX && !OneX)
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_ONEX_DISABLED;
        return ERROR_BAD_PROFILE;
    }
    if (OneX && !Authentications[i].OneX && Profile->Cipher != DOT11_CIPHER_ALGO_WEP)
    {
        *Reason = WLAN_REASON_CODE_MSMSEC_PROFILE_ONEX_ENABLED;
        return ERROR_BAD_PROFILE;
    }
    Transition = WlanXmlChild(Both, L"transitionMode");
    Profile->Transition = Transition && Transition->Namespace &&
                          wcscmp(Transition->Namespace, WLANSVC_PROFILE_NAMESPACE_V4) == 0 && TextTrue(Transition->Text);

    Shared = WlanXmlChild(Security, L"sharedKey");
    return Shared ? ReadKey(Shared, Profile, Reason) : ERROR_SUCCESS;
}

static LPWSTR
CopyText(LPCWSTR Text)
{
    size_t Size = (wcslen(Text) + 1) * sizeof(WCHAR);
    LPWSTR Copy = HeapAlloc(GetProcessHeap(), 0, Size);

    if (Copy)
        memcpy(Copy, Text, Size);
    return Copy;
}

/* Writes the document of a profile twice: with its key, and with the key protected for storage and unprivileged callers */
static DWORD
WriteProfileXml(PWLANSVC_PROFILE Profile, LPCWSTR Given, PWLANXML_NODE Root, BOOL SsidChanged, BOOL Rewrite)
{
    PWLANXML_NODE Shared = WlanXmlChild(WlanXmlChild(WlanXmlChild(Root, L"MSM"), L"security"), L"sharedKey");
    LPWSTR Hidden;
    BOOL Done;

    ASSERT(Profile->Xml == NULL && Profile->ProtectedXml == NULL);
    if (Shared == NULL)
    {
        Profile->Xml = Rewrite ? WlanXmlWrite(Root)
                               : SsidChanged ? WlanXmlWriteOver(Given, WlanXmlChild(Root, L"SSIDConfig")) : CopyText(Given);
        Profile->ProtectedXml = Profile->Xml ? CopyText(Profile->Xml) : NULL;
        return Profile->ProtectedXml ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY;
    }

    Profile->Xml = WlanXmlWrite(Root);
    Hidden = ProtectKey(WlanXmlChildText(Shared, L"keyMaterial"));
    if (Profile->Xml == NULL || Hidden == NULL)
    {
        FreeSecretText(Hidden);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    Done = WlanXmlSetText(WlanXmlChild(Shared, L"protected"), L"true") &&
           WlanXmlSetText(WlanXmlChild(Shared, L"keyMaterial"), Hidden);
    HeapFree(GetProcessHeap(), 0, Hidden);
    if (Done)
        Profile->ProtectedXml = WlanXmlWrite(Root);
    return Profile->ProtectedXml ? ERROR_SUCCESS : ERROR_NOT_ENOUGH_MEMORY;
}

/* The results and reason codes of this routine are the ones Windows 11 gives */
static DWORD
ParseProfile(LPCWSTR Xml, LPCWSTR NewName, PWLANSVC_PROFILE *Result, PDWORD Reason)
{
    PWLANXML_NODE Root, Security;
    PWLANSVC_PROFILE Profile;
    BOOL SsidChanged = FALSE;
    LPCWSTR Text;
    DWORD Error;

    *Result = NULL;
    *Reason = WLAN_REASON_CODE_INVALID_PROFILE_SCHEMA;
    if (Xml == NULL)
        return ERROR_INVALID_PARAMETER;
    Root = WlanXmlParse(Xml);
    if (Root == NULL)
        return ERROR_BAD_PROFILE;
    if (wcscmp(Root->Name, L"WLANProfile") != 0 || Root->Namespace == NULL ||
        wcscmp(Root->Namespace, WLANSVC_PROFILE_NAMESPACE) != 0)
    {
        *Reason = WLAN_REASON_CODE_PROFILE_MISSING;
        WlanXmlFree(Root);
        return ERROR_BAD_PROFILE;
    }
    if (!ProfileMatchesSchema(Root))
    {
        WlanXmlFree(Root);
        return ERROR_BAD_PROFILE;
    }
    *Reason = WLAN_REASON_CODE_SUCCESS;

    Profile = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Profile));
    if (Profile == NULL || (NewName && !WlanXmlSetText(WlanXmlChild(Root, L"name"), NewName)))
    {
        WlanSvcFreeProfile(Profile);
        WlanXmlFree(Root);
        return ERROR_NOT_ENOUGH_MEMORY;
    }
    Text = WlanXmlChildText(Root, L"name");
    ASSERT(Text[0] && wcslen(Text) < ARRAYSIZE(Profile->Name));
    wcscpy(Profile->Name, Text);
    Profile->BssType = wcscmp(WlanXmlChildText(Root, L"connectionType"), L"IBSS") == 0 ? dot11_BSS_type_independent
                                                                                       : dot11_BSS_type_infrastructure;
    Text = WlanXmlChildText(Root, L"connectionMode");
    Profile->AutoConnect = Text == NULL || wcscmp(Text, L"manual") != 0;
    Profile->AutoSwitch = TextTrue(WlanXmlChildText(Root, L"autoSwitch"));
    Profile->Hidden = TextTrue(WlanXmlChildText(WlanXmlChild(Root, L"SSIDConfig"), L"nonBroadcast"));
    Profile->Auth = DOT11_AUTH_ALGO_80211_OPEN;
    Profile->Cipher = DOT11_CIPHER_ALGO_NONE;

    Error = ReadSsid(Root, Profile, &SsidChanged, Reason);
    Security = WlanXmlChild(WlanXmlChild(Root, L"MSM"), L"security");
    if (Error == ERROR_SUCCESS && Security)
        Error = ReadSecurity(Security, Profile, Reason);
    if (Error == ERROR_SUCCESS)
        Error = WriteProfileXml(Profile, Xml, Root, SsidChanged, NewName != NULL);
    WlanXmlFree(Root);
    if (Error != ERROR_SUCCESS)
    {
        WlanSvcFreeProfile(Profile);
        return Error;
    }
    ASSERT(Profile->Ssid.uSSIDLength > 0 && Profile->Ssid.uSSIDLength <= DOT11_SSID_MAX_LENGTH);
    ASSERT(Profile->KeyLength <= sizeof(Profile->Key));
    ASSERT(Profile->Xml && Profile->ProtectedXml);
    *Result = Profile;
    return ERROR_SUCCESS;
}

DWORD
WlanSvcParseProfileXml(LPCWSTR Xml, PWLANSVC_PROFILE *ppProfile, PDWORD pdwReasonCode)
{
    DWORD Scratch;

    return ParseProfile(Xml, NULL, ppProfile, pdwReasonCode ? pdwReasonCode : &Scratch);
}

/* Lock held by caller. */
PWLANSVC_PROFILE
WlanSvcFindProfile(PWLANSVC_INTERFACE Iface, LPCWSTR Name)
{
    PLIST_ENTRY entry;

    if (Name == NULL)
        return NULL;

    for (entry = Iface->ProfileListHead.Flink;
         entry != &Iface->ProfileListHead;
         entry = entry->Flink)
    {
        PWLANSVC_PROFILE prof =
            CONTAINING_RECORD(entry, WLANSVC_PROFILE, ListEntry);
        if (wcscmp(prof->Name, Name) == 0)
            return prof;
    }
    return NULL;
}

static VOID
WlanSvcGuidText(const GUID *Guid, LPWSTR Text, size_t Chars)
{
    _snwprintf(Text, Chars, L"{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}",
               Guid->Data1, Guid->Data2, Guid->Data3, Guid->Data4[0], Guid->Data4[1], Guid->Data4[2],
               Guid->Data4[3], Guid->Data4[4], Guid->Data4[5], Guid->Data4[6], Guid->Data4[7]);
    Text[Chars - 1] = L'\0';
}

static const GUID *
WlanSvcStoreGuid(PWLANSVC_INTERFACE Iface)
{
    static const GUID Zero;

    return memcmp(&Iface->AdapterGuid, &Zero, sizeof(Zero)) ? &Iface->AdapterGuid : &Iface->InterfaceGuid;
}

static BOOL
WlanSvcProfileDirectory(PWLANSVC_INTERFACE Iface, LPWSTR Path, DWORD Chars, BOOL Create)
{
    static const LPCWSTR Parts[] = { L"\\Microsoft", L"\\Wlansvc", L"\\Profiles", L"\\Interfaces" };
    SECURITY_ATTRIBUTES Security = { sizeof(Security) };
    PSECURITY_DESCRIPTOR Descriptor = NULL;
    WCHAR Guid[48];
    DWORD Used;
    UINT i;

    Used = ExpandEnvironmentStringsW(L"%ProgramData%", Path, Chars);
    if (!Used || Used + 96 > Chars || Path[0] == L'%')
        return FALSE;
    if (Create &&
        ConvertStringSecurityDescriptorToSecurityDescriptorW(L"D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)", SDDL_REVISION_1,
                                                             &Descriptor, NULL))
        Security.lpSecurityDescriptor = Descriptor;
    for (i = 0; i < ARRAYSIZE(Parts); i++)
    {
        wcscat(Path, Parts[i]);
        if (Create)
            CreateDirectoryW(Path, (i && Descriptor) ? &Security : NULL);
    }
    wcscat(Path, L"\\");
    WlanSvcGuidText(WlanSvcStoreGuid(Iface), Guid, ARRAYSIZE(Guid));
    wcscat(Path, Guid);
    if (Create)
        CreateDirectoryW(Path, Descriptor ? &Security : NULL);
    if (Descriptor)
        LocalFree(Descriptor);
    return TRUE;
}

static BOOL
WlanSvcProfilePath(PWLANSVC_INTERFACE Iface, LPCWSTR FileName, LPCWSTR Extension, BOOL Create, LPWSTR Path)
{
    LPWSTR Dot;

    if (!WlanSvcProfileDirectory(Iface, Path, MAX_PATH, Create) || wcslen(Path) + wcslen(FileName) + 8 > MAX_PATH)
        return FALSE;
    wcscat(Path, L"\\");
    wcscat(Path, FileName);
    Dot = wcsrchr(Path, L'.');
    if (Dot)
        *Dot = L'\0';
    wcscat(Path, Extension);
    return TRUE;
}

static BOOL
WlanSvcWriteFile(LPCWSTR Path, const VOID *Data, DWORD Size)
{
    HANDLE File = CreateFileW(Path, GENERIC_WRITE, 0, NULL, CREATE_ALWAYS, FILE_ATTRIBUTE_NORMAL, NULL);
    DWORD Written = 0;
    BOOL Ok;

    if (File == INVALID_HANDLE_VALUE)
        return FALSE;
    Ok = WriteFile(File, Data, Size, &Written, NULL) && Written == Size;
    CloseHandle(File);
    if (!Ok)
        DeleteFileW(Path);
    return Ok;
}

static PBYTE
WlanSvcReadFile(LPCWSTR Path, PDWORD Size)
{
    HANDLE File = CreateFileW(Path, GENERIC_READ, FILE_SHARE_READ, NULL, OPEN_EXISTING, FILE_ATTRIBUTE_NORMAL, NULL);
    PBYTE Data = NULL;
    DWORD Read = 0;

    *Size = 0;
    if (File == INVALID_HANDLE_VALUE)
        return NULL;
    *Size = GetFileSize(File, NULL);
    if (*Size != INVALID_FILE_SIZE && *Size < 0x100000)
        Data = HeapAlloc(GetProcessHeap(), 0, *Size + sizeof(WCHAR));
    if (Data && (!ReadFile(File, Data, *Size, &Read, NULL) || Read != *Size))
    {
        HeapFree(GetProcessHeap(), 0, Data);
        Data = NULL;
    }
    CloseHandle(File);
    return Data;
}

static VOID
WlanSvcStoreProfile(PWLANSVC_INTERFACE Iface, PWLANSVC_PROFILE Profile)
{
    WCHAR Path[MAX_PATH];
    LPSTR Utf8;
    int Bytes;

    ASSERT(Profile->ProtectedXml != NULL);
    if (!Profile->FileName[0])
    {
        UUID Id;

        if (UuidCreate(&Id) != RPC_S_OK)
            return;
        WlanSvcGuidText(&Id, Profile->FileName, ARRAYSIZE(Profile->FileName) - 4);
        wcscat(Profile->FileName, L".xml");
    }
    if (!WlanSvcProfilePath(Iface, Profile->FileName, L".xml", TRUE, Path))
        return;

    Bytes = WideCharToMultiByte(CP_UTF8, 0, Profile->ProtectedXml, -1, NULL, 0, NULL, NULL);
    Utf8 = Bytes > 0 ? HeapAlloc(GetProcessHeap(), 0, Bytes) : NULL;
    if (Utf8 && WideCharToMultiByte(CP_UTF8, 0, Profile->ProtectedXml, -1, Utf8, Bytes, NULL, NULL) == Bytes &&
        WlanSvcWriteFile(Path, Utf8, Bytes - 1) && WlanSvcProfilePath(Iface, Profile->FileName, L".key", FALSE, Path))
        DeleteFileW(Path);
    if (Utf8)
        HeapFree(GetProcessHeap(), 0, Utf8);
}

static VOID
WlanSvcRemoveProfileFiles(PWLANSVC_INTERFACE Iface, PWLANSVC_PROFILE Profile)
{
    WCHAR Path[MAX_PATH];

    if (!Profile->FileName[0])
        return;
    if (WlanSvcProfilePath(Iface, Profile->FileName, L".xml", FALSE, Path))
        DeleteFileW(Path);
    if (WlanSvcProfilePath(Iface, Profile->FileName, L".key", FALSE, Path))
        DeleteFileW(Path);
    if (WlanSvcProfilePath(Iface, Profile->FileName, L".usr", FALSE, Path))
        DeleteFileW(Path);
}

static BOOL WlanSvcInterfaceKey(PWLANSVC_INTERFACE Iface, LPWSTR Path, size_t Chars);

static VOID
WlanSvcStoreProfileOrder(PWLANSVC_INTERFACE Iface)
{
    WCHAR Path[MAX_PATH];
    PLIST_ENTRY Entry;
    LPWSTR Names, Next;
    HKEY Key;

    Names = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY,
                      (Iface->ProfileCount * RTL_FIELD_SIZE(WLANSVC_PROFILE, FileName)) + 2 * sizeof(WCHAR));
    if (Names == NULL)
        return;
    Next = Names;
    for (Entry = Iface->ProfileListHead.Flink; Entry != &Iface->ProfileListHead; Entry = Entry->Flink)
    {
        PWLANSVC_PROFILE Profile = CONTAINING_RECORD(Entry, WLANSVC_PROFILE, ListEntry);

        if (!Profile->FileName[0])
            continue;
        wcscpy(Next, Profile->FileName);
        Next += wcslen(Next) + 1;
        ASSERT(Next <= Names + Iface->ProfileCount * ARRAYSIZE(Profile->FileName));
    }
    if (WlanSvcInterfaceKey(Iface, Path, ARRAYSIZE(Path)) &&
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, Path, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL) == ERROR_SUCCESS)
    {
        RegSetValueExW(Key, L"ProfileOrder", 0, REG_MULTI_SZ, (const BYTE *)Names,
                       (DWORD)((Next + 1 - Names) * sizeof(WCHAR)));
        RegCloseKey(Key);
    }
    HeapFree(GetProcessHeap(), 0, Names);
}

static VOID
WlanSvcLoadProfileOrder(PWLANSVC_INTERFACE Iface)
{
    WCHAR Path[MAX_PATH];
    LIST_ENTRY Sorted;
    LPWSTR Names = NULL, Name;
    DWORD Size = 0;

    if (!WlanSvcInterfaceKey(Iface, Path, ARRAYSIZE(Path)) ||
        RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"ProfileOrder", RRF_RT_REG_MULTI_SZ, NULL, NULL, &Size) != ERROR_SUCCESS)
        return;
    Names = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, Size + 2 * sizeof(WCHAR));
    if (Names == NULL)
        return;
    InitializeListHead(&Sorted);
    if (RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"ProfileOrder", RRF_RT_REG_MULTI_SZ, NULL, Names, &Size) == ERROR_SUCCESS)
    {
        for (Name = Names; *Name; Name += wcslen(Name) + 1)
        {
            PLIST_ENTRY Entry;

            for (Entry = Iface->ProfileListHead.Flink; Entry != &Iface->ProfileListHead; Entry = Entry->Flink)
            {
                if (_wcsicmp(CONTAINING_RECORD(Entry, WLANSVC_PROFILE, ListEntry)->FileName, Name) != 0)
                    continue;
                RemoveEntryList(Entry);
                InsertTailList(&Sorted, Entry);
                break;
            }
        }
    }
    while (!IsListEmpty(&Sorted))
    {
        PLIST_ENTRY Entry = RemoveTailList(&Sorted);

        InsertHeadList(&Iface->ProfileListHead, Entry);
    }
    HeapFree(GetProcessHeap(), 0, Names);
}

/* Puts a key that was stored beside its profile back into the document */
static LPWSTR
WlanSvcInsertKeyMaterial(LPCWSTR Xml, const BYTE *Key, DWORD KeyLength)
{
    PWLANXML_NODE Root = WlanXmlParse(Xml);
    PWLANXML_NODE Shared = WlanXmlChild(WlanXmlChild(WlanXmlChild(Root, L"MSM"), L"security"), L"sharedKey");
    PWLANXML_NODE Material = WlanXmlChild(Shared, L"keyMaterial"), Protected = WlanXmlChild(Shared, L"protected");
    WCHAR Text[NWIFI_MAX_PSK_BYTES + 1];
    LPWSTR Result = NULL;
    DWORD i;

    if (Material && KeyLength < ARRAYSIZE(Text))
    {
        for (i = 0; i < KeyLength; i++)
            Text[i] = (WCHAR)Key[i];
        Text[KeyLength] = L'\0';
        if (WlanXmlSetText(Material, Text) && (Protected == NULL || WlanXmlSetText(Protected, L"false")))
            Result = WlanXmlWrite(Root);
        SecureZeroMemory(Text, sizeof(Text));
    }
    WlanXmlFree(Root);
    return Result;
}

VOID
WlanSvcLoadProfiles(PWLANSVC_INTERFACE Iface)
{
    WCHAR Pattern[MAX_PATH], Path[MAX_PATH];
    WIN32_FIND_DATAW Find;
    HANDLE Search;

    if (!WlanSvcProfileDirectory(Iface, Pattern, MAX_PATH, FALSE) || wcslen(Pattern) + 8 > MAX_PATH)
        return;
    wcscat(Pattern, L"\\*.xml");
    Search = FindFirstFileW(Pattern, &Find);
    if (Search == INVALID_HANDLE_VALUE)
        return;
    do
    {
        PWLANSVC_PROFILE Profile = NULL;
        LPWSTR Xml = NULL, Keyed = NULL;
        PBYTE Data, Protected;
        DWORD Size, KeySize;
        int Chars;

        if (wcslen(Find.cFileName) >= ARRAYSIZE(Profile->FileName) ||
            !WlanSvcProfilePath(Iface, Find.cFileName, L".xml", FALSE, Path))
            continue;
        Data = WlanSvcReadFile(Path, &Size);
        if (Data == NULL)
            continue;
        Chars = MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)Data, (int)Size, NULL, 0);
        Xml = Chars > 0 ? HeapAlloc(GetProcessHeap(), 0, (Chars + 1) * sizeof(WCHAR)) : NULL;
        if (Xml)
        {
            MultiByteToWideChar(CP_UTF8, 0, (LPCSTR)Data, (int)Size, Xml, Chars);
            Xml[Chars] = L'\0';
        }
        HeapFree(GetProcessHeap(), 0, Data);
        if (Xml == NULL)
            continue;

        if (WlanSvcProfilePath(Iface, Find.cFileName, L".key", FALSE, Path) &&
            (Protected = WlanSvcReadFile(Path, &KeySize)) != NULL)
        {
            DATA_BLOB In = { KeySize, Protected }, Out;

            if (CryptUnprotectData(&In, NULL, NULL, NULL, NULL, CRYPTPROTECT_UI_FORBIDDEN, &Out))
            {
                Keyed = WlanSvcInsertKeyMaterial(Xml, Out.pbData, Out.cbData);
                SecureZeroMemory(Out.pbData, Out.cbData);
                LocalFree(Out.pbData);
            }
            HeapFree(GetProcessHeap(), 0, Protected);
        }

        if (WlanSvcParseProfileXml(Keyed ? Keyed : Xml, &Profile, NULL) == ERROR_SUCCESS &&
            WlanSvcFindProfile(Iface, Profile->Name) == NULL)
        {
            wcscpy(Profile->FileName, Find.cFileName);
            if (WlanSvcProfilePath(Iface, Find.cFileName, L".usr", FALSE, Path))
                Profile->CustomData = WlanSvcReadFile(Path, &Profile->CustomDataSize);
            InsertTailList(&Iface->ProfileListHead, &Profile->ListEntry);
            Iface->ProfileCount++;
        }
        else if (Profile)
        {
            WlanSvcFreeProfile(Profile);
        }
        if (Keyed)
        {
            SecureZeroMemory(Keyed, wcslen(Keyed) * sizeof(WCHAR));
            HeapFree(GetProcessHeap(), 0, Keyed);
        }
        HeapFree(GetProcessHeap(), 0, Xml);
    } while (FindNextFileW(Search, &Find));
    FindClose(Search);
    WlanSvcLoadProfileOrder(Iface);
}

static BOOL
WlanSvcInterfaceKey(PWLANSVC_INTERFACE Iface, LPWSTR Path, size_t Chars)
{
    WCHAR Guid[48];

    WlanSvcGuidText(WlanSvcStoreGuid(Iface), Guid, ARRAYSIZE(Guid));
    _snwprintf(Path, Chars, L"%s\\%s", WLANSVC_PARAMETERS_KEY, Guid);
    Path[Chars - 1] = L'\0';
    return TRUE;
}

VOID
WlanSvcLoadRadioState(PWLANSVC_INTERFACE Iface)
{
    WCHAR Path[MAX_PATH];
    DWORD Off = 0, Size = sizeof(Off);

    if (WlanSvcInterfaceKey(Iface, Path, ARRAYSIZE(Path)) &&
        RegGetValueW(HKEY_LOCAL_MACHINE, Path, L"RadioOff", RRF_RT_REG_DWORD, NULL, &Off, &Size) == ERROR_SUCCESS)
        Iface->RadioOn = (Off == 0);
}

VOID
WlanSvcStoreRadioState(PWLANSVC_INTERFACE Iface)
{
    WCHAR Path[MAX_PATH];
    DWORD Off = Iface->RadioOn ? 0 : 1;
    HKEY Key;

    if (!WlanSvcInterfaceKey(Iface, Path, ARRAYSIZE(Path)) ||
        RegCreateKeyExW(HKEY_LOCAL_MACHINE, Path, 0, NULL, 0, KEY_SET_VALUE, NULL, &Key, NULL) != ERROR_SUCCESS)
        return;
    RegSetValueExW(Key, L"RadioOff", 0, REG_DWORD, (const BYTE *)&Off, sizeof(Off));
    RegCloseKey(Key);
}

static DWORD
WlanSvcStoreParsedProfile(PWLANSVC_INTERFACE Iface, PWLANSVC_PROFILE Profile, DWORD Flags, BOOL Overwrite)
{
    PWLANSVC_PROFILE Existing = WlanSvcFindProfile(Iface, Profile->Name);

    ASSERT(Profile->CustomData == NULL);
    if (Existing != NULL && !Overwrite)
        return ERROR_ALREADY_EXISTS;

    Profile->Flags = Flags;
    if (Existing != NULL)
    {
        wcscpy(Profile->FileName, Existing->FileName);
        Profile->CustomData = Existing->CustomData;
        Profile->CustomDataSize = Existing->CustomDataSize;
        Existing->CustomData = NULL;
        InsertHeadList(&Existing->ListEntry, &Profile->ListEntry);
        RemoveEntryList(&Existing->ListEntry);
        WlanSvcFreeProfile(Existing);
    }
    else
    {
        InsertHeadList(&Iface->ProfileListHead, &Profile->ListEntry);
        Iface->ProfileCount++;
    }
    WlanSvcStoreProfile(Iface, Profile);
    WlanSvcStoreProfileOrder(Iface);

    WlanSvcIndicateAcm(Iface, wlan_notification_acm_profile_change);
    return ERROR_SUCCESS;
}

/* A card that does not say which pairs it supports gets the benefit of the doubt */
static BOOL
PairSupported(PWLANSVC_INTERFACE Iface, const WLANSVC_PROFILE *Profile)
{
    PNWIFI_AUTH_CIPHER_PAIRS Pairs;
    BOOL Supported = FALSE;
    ULONG i;

    if (NwifiGetAuthCipherPairs(Iface->NwifiIndex, Iface->UpperLuid, &Pairs) != ERROR_SUCCESS)
        return TRUE;
    for (i = 0; i < Pairs->NumberOfItems && !Supported; i++)
    {
        DOT11_AUTH_ALGORITHM Auth = Pairs->Pairs[i].AuthAlgoId;

        Supported = Pairs->Pairs[i].CipherAlgoId == Profile->Cipher &&
                    (Auth == Profile->Auth ||
                     (Profile->Transition && Profile->Auth == DOT11_AUTH_ALGO_WPA3_SAE && Auth == DOT11_AUTH_ALGO_RSNA_PSK));
    }
    Supported = Supported || Pairs->NumberOfItems == 0;
    HeapFree(GetProcessHeap(), 0, Pairs);
    return Supported;
}

DWORD
WlanSvcSetProfile(PWLANSVC_INTERFACE Iface,
                  DWORD dwFlags,
                  LPCWSTR Xml,
                  BOOL bOverwrite,
                  PDWORD pdwReasonCode)
{
    PWLANSVC_PROFILE prof;
    DWORD dwResult;

    if (pdwReasonCode)
        *pdwReasonCode = WLAN_REASON_CODE_SUCCESS;

    dwResult = WlanSvcParseProfileXml(Xml, &prof, pdwReasonCode);
    if (dwResult != ERROR_SUCCESS)
        return dwResult;

    if (!PairSupported(Iface, prof))
    {
        if (pdwReasonCode)
            *pdwReasonCode = WLAN_REASON_CODE_MSMSEC_CAPABILITY_PROFILE_CIPHER;
        WlanSvcFreeProfile(prof);
        return ERROR_NO_MATCH;
    }

    dwResult = WlanSvcStoreParsedProfile(Iface, prof, dwFlags, bOverwrite);
    if (dwResult != ERROR_SUCCESS)
        WlanSvcFreeProfile(prof);
    return dwResult;
}

DWORD
WlanSvcGetProfile(PWLANSVC_INTERFACE Iface,
                  LPCWSTR Name,
                  BOOL bPlaintextKey,
                  LPWSTR *ppXml,
                  PDWORD pdwFlags)
{
    PWLANSVC_PROFILE prof;
    size_t len;
    LPCWSTR xml;
    LPWSTR copy;

    *ppXml = NULL;

    prof = WlanSvcFindProfile(Iface, Name);
    if (prof == NULL)
        return ERROR_NOT_FOUND;

    /* Never hand the key itself to an unprivileged caller */
    xml = bPlaintextKey ? prof->Xml : prof->ProtectedXml;
    len = (wcslen(xml) + 1) * sizeof(WCHAR);
    copy = midl_user_allocate(len);
    if (copy == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(copy, xml, len);

    *ppXml = copy;
    if (pdwFlags)
        *pdwFlags = prof->Flags;
    return ERROR_SUCCESS;
}

DWORD
WlanSvcDeleteProfile(PWLANSVC_INTERFACE Iface, LPCWSTR Name)
{
    PWLANSVC_PROFILE prof = WlanSvcFindProfile(Iface, Name);

    if (prof == NULL)
        return ERROR_NOT_FOUND;

    /* A connection does not outlive its profile */
    WlanSvcIndicateAcm(Iface, wlan_notification_acm_profile_change);
    if (WlanSvcConnectionProfile(Iface) == prof && (Iface->Connected || Iface->ConnectPending))
        WlanSvcDisconnect(Iface);

    RemoveEntryList(&prof->ListEntry);
    Iface->ProfileCount--;
    WlanSvcRemoveProfileFiles(Iface, prof);
    WlanSvcFreeProfile(prof);
    WlanSvcStoreProfileOrder(Iface);
    return ERROR_SUCCESS;
}

DWORD
WlanSvcSetProfilePosition(PWLANSVC_INTERFACE Iface, LPCWSTR Name, DWORD Position)
{
    PWLANSVC_PROFILE prof = WlanSvcFindProfile(Iface, Name);
    PLIST_ENTRY next;
    DWORD index;

    if (prof == NULL)
        return ERROR_NOT_FOUND;

    ASSERT(Iface->ProfileCount != 0);
    if (Position >= Iface->ProfileCount)
        return ERROR_NOT_FOUND;

    RemoveEntryList(&prof->ListEntry);
    next = Iface->ProfileListHead.Flink;
    for (index = 0; index < Position; index++)
    {
        ASSERT(next != &Iface->ProfileListHead);
        next = next->Flink;
    }
    InsertTailList(next, &prof->ListEntry);
    ASSERT(WlanSvcFindProfile(Iface, Name) == prof);

    WlanSvcStoreProfileOrder(Iface);
    return ERROR_SUCCESS;
}

/* Every stored profile has to be named; a name given twice counts once */
DWORD
WlanSvcSetProfileList(PWLANSVC_INTERFACE Iface, DWORD Count, const LPCWSTR *Names)
{
    PLIST_ENTRY Entry;
    LIST_ENTRY Ordered;
    DWORD i;

    for (i = 0; i < Count; i++)
    {
        if (Names[i] == NULL)
            return ERROR_INVALID_PARAMETER;
        if (WlanSvcFindProfile(Iface, Names[i]) == NULL)
            return ERROR_NOT_FOUND;
    }
    for (Entry = Iface->ProfileListHead.Flink; Entry != &Iface->ProfileListHead; Entry = Entry->Flink)
    {
        PWLANSVC_PROFILE Profile = CONTAINING_RECORD(Entry, WLANSVC_PROFILE, ListEntry);

        for (i = 0; i < Count && wcscmp(Names[i], Profile->Name) != 0; i++)
            ;
        if (i == Count)
            return ERROR_NOT_FOUND;
    }

    InitializeListHead(&Ordered);
    for (i = 0; i < Count; i++)
    {
        PWLANSVC_PROFILE Profile = WlanSvcFindProfile(Iface, Names[i]);

        if (Profile == NULL)
            continue;
        RemoveEntryList(&Profile->ListEntry);
        InsertTailList(&Ordered, &Profile->ListEntry);
    }
    ASSERT(IsListEmpty(&Iface->ProfileListHead));
    while (!IsListEmpty(&Ordered))
    {
        Entry = RemoveHeadList(&Ordered);
        InsertTailList(&Iface->ProfileListHead, Entry);
    }
    WlanSvcStoreProfileOrder(Iface);
    WlanSvcIndicateAcm(Iface, wlan_notification_acm_profile_change);
    return ERROR_SUCCESS;
}

/* Gives the profile another name, in its document too */
static DWORD
ReplaceName(PWLANSVC_PROFILE Profile, LPCWSTR Name)
{
    PWLANSVC_PROFILE Renamed;
    DWORD Error, Reason;
    LPWSTR Text;

    ASSERT(Name[0] && wcslen(Name) < ARRAYSIZE(Profile->Name));
    Error = ParseProfile(Profile->Xml, Name, &Renamed, &Reason);
    if (Error != ERROR_SUCCESS)
        return Error;
    ASSERT(wcscmp(Renamed->Name, Name) == 0);
    wcscpy(Profile->Name, Name);
    Text = Profile->Xml;
    Profile->Xml = Renamed->Xml;
    Renamed->Xml = Text;
    Text = Profile->ProtectedXml;
    Profile->ProtectedXml = Renamed->ProtectedXml;
    Renamed->ProtectedXml = Text;
    WlanSvcFreeProfile(Renamed);
    return ERROR_SUCCESS;
}

DWORD
WlanSvcRenameProfile(PWLANSVC_INTERFACE Iface, LPCWSTR OldName, LPCWSTR NewName)
{
    PWLANSVC_PROFILE Profile = WlanSvcFindProfile(Iface, OldName);
    PWLANSVC_PROFILE Other = WlanSvcFindProfile(Iface, NewName);
    WCHAR Names[2 * WLAN_MAX_NAME_LENGTH + 1] = { 0 };
    DWORD Error;
    BOOL Active;

    if (Profile == NULL)
        return ERROR_NOT_FOUND;
    if (NewName[0] == L'\0' || wcslen(NewName) >= ARRAYSIZE(Profile->Name))
        return ERROR_INVALID_PARAMETER;
    if (Other != NULL && Other != Profile)
        return ERROR_ALREADY_EXISTS;

    /* The notification carries the old name, the new one and an empty one */
    wcscpy(Names, OldName);
    wcscpy(Names + wcslen(OldName) + 1, NewName);
    Active = WlanSvcConnectionProfile(Iface) == Profile;
    Error = ReplaceName(Profile, NewName);
    if (Error != ERROR_SUCCESS)
        return Error;
    if (Active)
        wcscpy(Iface->ConnectedProfile, NewName);
    WlanSvcStoreProfile(Iface, Profile);
    WlanSvcIndicateAcmData(Iface, wlan_notification_acm_profile_name_change, Names,
                           (DWORD)((wcslen(OldName) + wcslen(NewName) + 3) * sizeof(WCHAR)));
    return ERROR_SUCCESS;
}

DWORD
WlanSvcSetCustomData(PWLANSVC_INTERFACE Iface, LPCWSTR Name, const BYTE *Data, DWORD Size)
{
    PWLANSVC_PROFILE Profile = WlanSvcFindProfile(Iface, Name);
    WCHAR Path[MAX_PATH];
    PBYTE Copy = NULL;

    if (Profile == NULL)
        return ERROR_NOT_FOUND;
    if (Size)
    {
        Copy = HeapAlloc(GetProcessHeap(), 0, Size);
        if (Copy == NULL)
            return ERROR_NOT_ENOUGH_MEMORY;
        memcpy(Copy, Data, Size);
    }
    if (Profile->CustomData)
        HeapFree(GetProcessHeap(), 0, Profile->CustomData);
    Profile->CustomData = Copy;
    Profile->CustomDataSize = Size;
    Profile->CustomDataCleared = Size == 0;
    if (WlanSvcProfilePath(Iface, Profile->FileName, L".usr", TRUE, Path))
    {
        if (Size)
            WlanSvcWriteFile(Path, Copy, Size);
        else
            DeleteFileW(Path);
    }
    return ERROR_SUCCESS;
}

DWORD
WlanSvcGetCustomData(PWLANSVC_INTERFACE Iface, LPCWSTR Name, LPBYTE *Data, PDWORD Size)
{
    PWLANSVC_PROFILE Profile = WlanSvcFindProfile(Iface, Name);

    if (Profile == NULL)
        return ERROR_NOT_FOUND;
    if (Profile->CustomData == NULL && !Profile->CustomDataCleared)
        return ERROR_FILE_NOT_FOUND;
    if (Profile->CustomData == NULL)
    {
        *Data = NULL;
        *Size = 0;
        return ERROR_SUCCESS;
    }
    *Data = midl_user_allocate(Profile->CustomDataSize);
    if (*Data == NULL)
        return ERROR_NOT_ENOUGH_MEMORY;
    memcpy(*Data, Profile->CustomData, Profile->CustomDataSize);
    *Size = Profile->CustomDataSize;
    return ERROR_SUCCESS;
}

PWLANSVC_PROFILE
WlanSvcConnectionProfile(PWLANSVC_INTERFACE Iface)
{
    if (Iface->ConnectedProfile[0] == L'\0')
        return NULL;
    if (Iface->TemporaryProfile)
        return Iface->TemporaryProfile;
    return WlanSvcFindProfile(Iface, Iface->ConnectedProfile);
}

DWORD
WlanSvcSaveTemporaryProfile(PWLANSVC_INTERFACE Iface, LPCWSTR Name, DWORD Flags, BOOL Overwrite)
{
    PWLANSVC_PROFILE Profile = Iface->TemporaryProfile;
    DWORD Error;

    if (Profile == NULL || !Iface->Connected)
        return ERROR_INVALID_STATE;
    if (Name[0] == L'\0' || wcslen(Name) >= ARRAYSIZE(Profile->Name))
        return ERROR_INVALID_PARAMETER;
    if (wcscmp(Name, Profile->Name) != 0)
    {
        Error = ReplaceName(Profile, Name);
        if (Error != ERROR_SUCCESS)
            return Error;
    }
    Error = WlanSvcStoreParsedProfile(Iface, Profile, Flags, Overwrite);
    if (Error != ERROR_SUCCESS)
        return Error;
    Iface->TemporaryProfile = NULL;
    Iface->ConnectedMode = wlan_connection_mode_profile;
    wcscpy(Iface->ConnectedProfile, Profile->Name);
    return ERROR_SUCCESS;
}
