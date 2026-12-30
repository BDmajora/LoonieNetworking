/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Which wireless profiles are accepted and how they come back
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#include <winreg.h>
#include <winuser.h>
#include <wlanapi.h>
#include <setupapi.h>

#include "vwifi.h"

#define NAMESPACE L"http://www.microsoft.com/networking/WLAN/profile/v1"
#define SSID(Text) L"<SSIDConfig><SSID>" Text L"</SSID></SSIDConfig>"
#define ANY_SSID SSID(L"<name>Px</name>")
#define MODE L"<connectionType>ESS</connectionType><connectionMode>manual</connectionMode>"
#define SECURITY(Auth, Cipher, OneX, Key) \
    L"<MSM><security><authEncryption><authentication>" Auth L"</authentication><encryption>" Cipher \
    L"</encryption><useOneX>" OneX L"</useOneX></authEncryption>" Key L"</security></MSM>"
#define KEY(Type, Protected, Material) \
    L"<sharedKey><keyType>" Type L"</keyType><protected>" Protected L"</protected><keyMaterial>" Material \
    L"</keyMaterial></sharedKey>"
#define PSK(Material) SECURITY(L"WPA2PSK", L"AES", L"false", KEY(L"passPhrase", L"false", Material))
#define OPEN SECURITY(L"open", L"none", L"false", L"")
#define PROFILE_AS(Name, Body) L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"" NAMESPACE L"\">" Name Body L"</WLANProfile>"
#define PROFILE(Body) PROFILE_AS(L"<name>Px</name>", Body)
#define TEN L"0123456789"
#define HEX64 L"0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef"

static const struct
{
    LPCSTR Case;
    LPCWSTR Xml;
    DWORD Error;
    WLAN_REASON_CODE Reason;
} Profiles[] =
{
    { "open", PROFILE(ANY_SSID MODE OPEN), ERROR_SUCCESS, 0 },
    { "no name", PROFILE_AS(L"", ANY_SSID MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "empty name", PROFILE_AS(L"<name></name>", ANY_SSID MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "empty network name", PROFILE(SSID(L"<name></name>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "odd hex", PROFILE(SSID(L"<hex>414</hex>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "bad hex", PROFILE(SSID(L"<hex>4G</hex>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "33 bytes of hex", PROFILE(SSID(L"<hex>" HEX64 L"41</hex>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "33 characters", PROFILE(SSID(L"<name>" TEN TEN TEN L"012</name>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "32 characters", PROFILE(SSID(L"<name>" TEN TEN TEN L"01</name>") MODE OPEN), ERROR_SUCCESS, 0 },
    { "nothing in SSID", PROFILE(SSID(L"") MODE OPEN), ERROR_NOT_FOUND, 0x80013 },
    { "unknown element", PROFILE(SSID(L"<name>Px</name><junk/>") MODE OPEN), ERROR_BAD_PROFILE, 0x80001 },
    { "element of another namespace", PROFILE(SSID(L"<name>Px</name><j:junk xmlns:j=\"urn:x\"/>") MODE OPEN), ERROR_SUCCESS, 0 },
    { "comment", PROFILE(SSID(L"<!-- x --><name>Px</name>") MODE OPEN), ERROR_SUCCESS, 0 },
    { "capital mode", PROFILE(ANY_SSID L"<connectionType>ESS</connectionType><connectionMode>Manual</connectionMode>" OPEN),
      ERROR_BAD_PROFILE, 0x80001 },
    { "unknown authentication", PROFILE(ANY_SSID MODE SECURITY(L"WPA9", L"AES", L"false", L"")), ERROR_BAD_PROFILE, 0x80001 },
    { "not XML", L"hello", ERROR_BAD_PROFILE, 0x80001 },
    { "cut short", L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"" NAMESPACE L"\"><name>Px</name>", ERROR_BAD_PROFILE, 0x80001 },
    { "no namespace", L"<?xml version=\"1.0\"?><WLANProfile><name>Px</name>" ANY_SSID MODE OPEN L"</WLANProfile>",
      ERROR_BAD_PROFILE, 0x80002 },
    { "open with AES", PROFILE(ANY_SSID MODE SECURITY(L"open", L"AES", L"false", L"")), ERROR_BAD_PROFILE, 0 },
    { "WPA2PSK without encryption", PROFILE(ANY_SSID MODE SECURITY(L"WPA2PSK", L"none", L"false", L"")), ERROR_BAD_PROFILE, 0x40009 },
    { "WPA2PSK without key", PROFILE(ANY_SSID MODE SECURITY(L"WPA2PSK", L"AES", L"false", L"")), ERROR_SUCCESS, 0 },
    { "WPA2 without 802.1X", PROFILE(ANY_SSID MODE SECURITY(L"WPA2", L"AES", L"false", L"")), ERROR_BAD_PROFILE, 0x4000A },
    { "pair the card lacks", PROFILE(ANY_SSID MODE SECURITY(L"WPAPSK", L"TKIP", L"false", KEY(L"passPhrase", L"false", L"12345678"))),
      ERROR_NO_MATCH, 0x4001F },
    { "8 characters", PROFILE(ANY_SSID MODE PSK(L"12345678")), ERROR_SUCCESS, 0 },
    { "7 characters", PROFILE(ANY_SSID MODE PSK(L"1234567")), ERROR_BAD_PROFILE, 0x40004 },
    { "7 characters and a space", PROFILE(ANY_SSID MODE PSK(L" 1234567")), ERROR_BAD_PROFILE, 0x40004 },
    { "space as character data", PROFILE(ANY_SSID MODE PSK(L"<![CDATA[ 1234567]]>")), ERROR_SUCCESS, 0 },
    { "tab in the key", PROFILE(ANY_SSID MODE PSK(L"1234&#9;5678")), ERROR_SUCCESS, 0 },
    { "network key", PROFILE(ANY_SSID MODE SECURITY(L"WPA2PSK", L"AES", L"false", KEY(L"networkKey", L"false", HEX64))), ERROR_SUCCESS, 0 },
    { "network key with a letter", PROFILE(ANY_SSID MODE SECURITY(L"WPA2PSK", L"AES", L"false", KEY(L"networkKey", L"false",
      L"z123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef"))), ERROR_BAD_PROFILE, 0x40017 },
    { "protected key that is no hex", PROFILE(ANY_SSID MODE SECURITY(L"WPA2PSK", L"AES", L"false", KEY(L"passPhrase", L"true", L"Z1"))),
      ERROR_BAD_PROFILE, 0x40017 },
};

static LPWSTR
Stored(HANDLE Client, const GUID *Interface, LPCWSTR Xml, LPCWSTR Name, DWORD Flags)
{
    WLAN_REASON_CODE Reason = 0;
    LPWSTR Read = NULL;
    DWORD Error;

    if (Xml)
    {
        Error = WlanSetProfile(Client, Interface, 0, Xml, NULL, TRUE, NULL, &Reason);
        ok(Error == ERROR_SUCCESS, "storing %ls: %lu, reason 0x%lx\n", Name, Error, Reason);
    }
    Error = WlanGetProfile(Client, Interface, Name, NULL, &Read, &Flags, NULL);
    ok(Error == ERROR_SUCCESS, "reading %ls: %lu\n", Name, Error);
    return Error == ERROR_SUCCESS ? Read : NULL;
}

static VOID
CheckText(LPWSTR Read, LPCWSTR Expected, LPCSTR Case)
{
    ok(Read && wcscmp(Read, Expected) == 0, "%s: %ls\n", Case, Read ? Read : L"nothing");
    if (Read)
        WlanFreeMemory(Read);
}

static VOID
TestText(HANDLE Client, const GUID *Interface)
{
    static const WCHAR Pretty[] =
        L"<?xml version=\"1.0\"?>\r\n"
        L"<WLANProfile xmlns=\"" NAMESPACE L"\">\r\n"
        L"\t<name>Px</name>\r\n"
        L"\t<SSIDConfig>\r\n"
        L"\t\t<SSID>\r\n"
        L"\t\t\t<hex>5078</hex>\r\n"
        L"\t\t\t<name>Px</name>\r\n"
        L"\t\t</SSID>\r\n"
        L"\t</SSIDConfig>\r\n"
        L"\t<connectionType>ESS</connectionType>\r\n"
        L"\t<connectionMode>manual</connectionMode>\r\n"
        L"\t<MSM>\r\n"
        L"\t\t<security>\r\n"
        L"\t\t\t<authEncryption>\r\n"
        L"\t\t\t\t<authentication>WPA2PSK</authentication>\r\n"
        L"\t\t\t\t<encryption>AES</encryption>\r\n"
        L"\t\t\t\t<useOneX>false</useOneX>\r\n"
        L"\t\t\t</authEncryption>\r\n"
        L"\t\t\t<sharedKey>\r\n"
        L"\t\t\t\t<keyType>passPhrase</keyType>\r\n"
        L"\t\t\t\t<protected>false</protected>\r\n"
        L"\t\t\t\t<keyMaterial>12345678</keyMaterial>\r\n"
        L"\t\t\t</sharedKey>\r\n"
        L"\t\t</security>\r\n"
        L"\t</MSM>\r\n"
        L"</WLANProfile>\r\n";
    LPWSTR Read;

    CheckText(Stored(Client, Interface, PROFILE(SSID(L"<hex>5078</hex><name>Px</name>") MODE OPEN), L"Px", 0),
              PROFILE(SSID(L"<hex>5078</hex><name>Px</name>") MODE OPEN), "a complete open profile");
    CheckText(Stored(Client, Interface, PROFILE(ANY_SSID MODE OPEN), L"Px", 0),
              L"<?xml version=\"1.0\"?>\r\n<WLANProfile xmlns=\"" NAMESPACE L"\"><name>Px</name>"
              L"<SSIDConfig>\r\n\t\t<SSID>\r\n\t\t\t<hex>5078</hex>\r\n\t\t\t<name>Px</name>\r\n\t\t</SSID>\r\n\t</SSIDConfig>\r\n\t"
              MODE OPEN L"</WLANProfile>\r\n", "an open profile without the hexadecimal name");
    CheckText(Stored(Client, Interface, PROFILE(ANY_SSID MODE PSK(L"12345678")), L"Px", WLAN_PROFILE_GET_PLAINTEXT_KEY),
              Pretty, "a profile with a key");

    Read = Stored(Client, Interface, NULL, L"Px", 0);
    if (Read)
    {
        ok(wcsstr(Read, L"<protected>true</protected>") != NULL, "the key is not protected\n");
        ok(wcsstr(Read, L"12345678</keyMaterial>") == NULL, "the key shows\n");
        ok_long(WlanDeleteProfile(Client, Interface, L"Px", NULL), ERROR_SUCCESS);
        CheckText(Stored(Client, Interface, Read, L"Px", WLAN_PROFILE_GET_PLAINTEXT_KEY), Pretty, "a protected key that comes back");
        WlanFreeMemory(Read);
    }
}

START_TEST(WlanProfileXml)
{
    SP_DEVINFO_DATA Device;
    HDEVINFO Devices = INVALID_HANDLE_VALUE;
    DWORD Version, Index, Error;
    WLAN_REASON_CODE Reason;
    HANDLE Client;
    GUID Interface;

    if (WlanOpenHandle(WLAN_API_VERSION_2_0, NULL, &Version, &Client) != ERROR_SUCCESS)
    {
        skip("WlanSvc is not running\n");
        return;
    }
    if (InstallVwifi(&Devices, &Device))
    {
        if (WaitInterface(Client, Devices, &Device, &Interface))
        {
            for (Index = 0; Index < ARRAYSIZE(Profiles); Index++)
            {
                Reason = 0xDEAD;
                Error = WlanSetProfile(Client, &Interface, 0, Profiles[Index].Xml, NULL, TRUE, NULL, &Reason);
                ok(Error == Profiles[Index].Error, "%s: %lu\n", Profiles[Index].Case, Error);
                ok(Reason == Profiles[Index].Reason, "%s: reason 0x%lx\n", Profiles[Index].Case, Reason);
                if (Error == ERROR_SUCCESS)
                    ok_long(WlanDeleteProfile(Client, &Interface, L"Px", NULL), ERROR_SUCCESS);
            }
            TestText(Client, &Interface);
            WlanDeleteProfile(Client, &Interface, L"Px", NULL);
        }
        else
        {
            ok(FALSE, "No wireless interface appeared for the vwifi adapter\n");
        }
        RemoveVwifi(Devices, &Device);
    }
    WlanCloseHandle(Client, NULL);
}
