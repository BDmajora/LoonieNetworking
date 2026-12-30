/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Print what the Wi-Fi interface reports
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
#include <windows.h>
#include <stdio.h>
#include <wlanapi.h>
static HANDLE C; static GUID G; static DWORD T0;
static CRITICAL_SECTION L;
#define P(...) do { EnterCriticalSection(&L); printf(__VA_ARGS__); fflush(stdout); LeaveCriticalSection(&L); } while (0)
static WCHAR X[8192];
static LPCWSTR Prof(LPCWSTR name, LPCWSTR ssid, LPCWSTR mode, LPCWSTR auth, LPCWSTR enc, LPCWSTR key, LPCWSTR extra)
{
    WCHAR K[700] = L"", N[600] = L"", M[100] = L"";
    if (key) swprintf(K, 700, L"<sharedKey><keyType>%ls</keyType><protected>false</protected><keyMaterial>%ls</keyMaterial></sharedKey>", wcslen(key) == 64 ? L"networkKey" : L"passPhrase", key);
    if (name) swprintf(N, 600, L"<name>%ls</name>", name);
    if (mode) swprintf(M, 100, L"<connectionMode>%ls</connectionMode>", mode);
    swprintf(X, 8192, L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\">%ls<SSIDConfig><SSID>%ls</SSID></SSIDConfig><connectionType>ESS</connectionType>%ls<MSM><security><authEncryption><authentication>%ls</authentication><encryption>%ls</encryption><useOneX>false</useOneX>%ls</authEncryption>%ls</security></MSM></WLANProfile>", N, ssid, M, auth, enc, extra ? extra : L"", K);
    return X;
}
static DWORD Set(LPCWSTR tag, LPCWSTR xml, BOOL over)
{
    DWORD r = 0xdead, e = WlanSetProfile(C, &G, 0, xml, NULL, over, NULL, &r);
    WCHAR s[512] = L""; if (r && r != 0xdead) WlanReasonCodeToString(r, 512, s, NULL);
    P("SET %ls: %lu reason 0x%lx %ls\n", tag, e, r, s); return e;
}
static void Get(LPCWSTR name, DWORD fl)
{
    LPWSTR x = NULL; DWORD f = fl, a = 0xdead, e = WlanGetProfile(C, &G, name, NULL, &x, &f, &a);
    P("GET '%ls' in %lu: %lu flags 0x%lx access 0x%lx\n", name, fl, e, f, a);
    if (x) { P("<<%ls>>\n", x); WlanFreeMemory(x); }
}
static void List(void)
{
    PWLAN_PROFILE_INFO_LIST l = NULL; DWORD i, e = WlanGetProfileList(C, &G, NULL, &l);
    P("LIST %lu:", e); for (i = 0; l && i < l->dwNumberOfItems; i++) P(" [%ls/%lx]", l->ProfileInfo[i].strProfileName, l->ProfileInfo[i].dwFlags); P("\n"); if (l) WlanFreeMemory(l);
}
static void Clear(void)
{
    PWLAN_PROFILE_INFO_LIST l = NULL; DWORD i; WlanGetProfileList(C, &G, NULL, &l);
    for (i = 0; l && i < l->dwNumberOfItems; i++) WlanDeleteProfile(C, &G, l->ProfileInfo[i].strProfileName, NULL); if (l) WlanFreeMemory(l);
}
static VOID WINAPI Cb(PWLAN_NOTIFICATION_DATA D, PVOID x)
{
    DWORD t = GetTickCount() - T0;
    if (D->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM && D->pData && D->dwDataSize >= sizeof(WLAN_CONNECTION_NOTIFICATION_DATA)) {
        PWLAN_CONNECTION_NOTIFICATION_DATA c = D->pData;
        P("  %6lu ACM %2lu mode %d prof '%ls' ssid %.*s sec %d reason 0x%lx flags 0x%lx size %lu\n", t, D->NotificationCode, c->wlanConnectionMode, c->strProfileName, (int)c->dot11Ssid.uSSIDLength, c->dot11Ssid.ucSSID, c->bSecurityEnabled, c->wlanReasonCode, c->dwFlags, D->dwDataSize);
    } else if (D->NotificationSource == WLAN_NOTIFICATION_SOURCE_MSM && D->pData && D->dwDataSize >= sizeof(WLAN_MSM_NOTIFICATION_DATA)) {
        PWLAN_MSM_NOTIFICATION_DATA m = D->pData;
        P("  %6lu MSM %2lu mode %d prof '%ls' ssid %.*s mac %02x:%02x sec %d peer %d last %d reason 0x%lx\n", t, D->NotificationCode, m->wlanConnectionMode, m->strProfileName, (int)m->dot11Ssid.uSSIDLength, m->dot11Ssid.ucSSID, m->dot11MacAddr[4], m->dot11MacAddr[5], m->bSecurityEnabled, m->bFirstPeer, m->bLastPeer, m->wlanReasonCode);
    } else P("  %6lu SRC 0x%lx code %lu size %lu data %lx\n", t, D->NotificationSource, D->NotificationCode, D->dwDataSize, D->pData && D->dwDataSize >= 4 ? *(DWORD *)D->pData : 0);
}
static void State(LPCSTR tag)
{
    PWLAN_CONNECTION_ATTRIBUTES a = NULL; DWORD s = 0, e; PWLAN_INTERFACE_STATE st = NULL;
    e = WlanQueryInterface(C, &G, wlan_intf_opcode_interface_state, NULL, &s, (PVOID *)&st, NULL);
    P("STATE %s @%lu: %lu -> %d\n", tag, GetTickCount() - T0, e, st ? (int)*st : -1);
    e = WlanQueryInterface(C, &G, wlan_intf_opcode_current_connection, NULL, &s, (PVOID *)&a, NULL);
    P("  conn %lu size %lu", e, s);
    if (a) { WLAN_ASSOCIATION_ATTRIBUTES *q = &a->wlanAssociationAttributes; P(" state %d mode %d prof '%ls' ssid %.*s bss %d mac %02x phy %d idx %lu q %lu rx %lu tx %lu sec %d onex %d auth %d ciph %d", a->isState, a->wlanConnectionMode, a->strProfileName, (int)q->dot11Ssid.uSSIDLength, q->dot11Ssid.ucSSID, q->dot11BssType, q->dot11Bssid[5], q->dot11PhyType, q->uDot11PhyIndex, q->wlanSignalQuality, q->ulRxRate, q->ulTxRate, a->wlanSecurityAttributes.bSecurityEnabled, a->wlanSecurityAttributes.bOneXEnabled, a->wlanSecurityAttributes.dot11AuthAlgorithm, a->wlanSecurityAttributes.dot11CipherAlgorithm); WlanFreeMemory(a); }
    P("\n");
}
static void Conn(LPCWSTR name, DWORD ms, BOOL disc)
{
    WLAN_CONNECTION_PARAMETERS p = {0}; DWORD e;
    p.wlanConnectionMode = wlan_connection_mode_profile; p.strProfile = name; p.dot11BssType = dot11_BSS_type_infrastructure;
    P("CONNECT '%ls'\n", name); T0 = GetTickCount(); e = WlanConnect(C, &G, &p, NULL); P("  -> %lu\n", e);
    Sleep(ms); State("after");
    if (disc) { T0 = GetTickCount(); P("DISCONNECT\n"); e = WlanDisconnect(C, &G, NULL); P("  -> %lu\n", e); Sleep(2500); State("disc"); }
}
static void Nets(DWORD fl)
{
    PWLAN_AVAILABLE_NETWORK_LIST l = NULL; PWLAN_BSS_LIST b = NULL; DWORD i, j, e = WlanGetAvailableNetworkList(C, &G, fl, NULL, &l);
    P("NETS flags %lu: %lu\n", fl, e);
    for (i = 0; l && i < l->dwNumberOfItems; i++) { WLAN_AVAILABLE_NETWORK *n = &l->Network[i]; P("  '%ls' %.*s bss %d n %lu conn %d reason 0x%lx phys %lu %d more %d q %lu sec %d a %d c %d fl %lx res %lx\n", n->strProfileName, (int)n->dot11Ssid.uSSIDLength, n->dot11Ssid.ucSSID, n->dot11BssType, n->uNumberOfBssids, n->bNetworkConnectable, n->wlanNotConnectableReason, n->uNumberOfPhyTypes, n->dot11PhyTypes[0], n->bMorePhyTypes, n->wlanSignalQuality, n->bSecurityEnabled, n->dot11DefaultAuthAlgorithm, n->dot11DefaultCipherAlgorithm, n->dwFlags, n->dwReserved); }
    if (l) WlanFreeMemory(l);
    e = WlanGetNetworkBssList(C, &G, NULL, dot11_BSS_type_any, FALSE, NULL, &b); P("BSS %lu total %lu\n", e, b ? b->dwTotalSize : 0);
    for (i = 0; b && i < b->dwNumberOfItems; i++) { WLAN_BSS_ENTRY *n = &b->wlanBssEntries[i]; P("  %.*s id %lu mac %02x type %d phy %d rssi %ld lq %lu reg %d bp %u ts %llu hts %llu cap %x f %lu rates %lu ieo %lu ies %lu:", (int)n->dot11Ssid.uSSIDLength, n->dot11Ssid.ucSSID, n->uPhyId, n->dot11Bssid[5], n->dot11BssType, n->dot11BssPhyType, n->lRssi, n->uLinkQuality, n->bInRegDomain, n->usBeaconPeriod, n->ullTimestamp, n->ullHostTimestamp, n->usCapabilityInformation, n->ulChCenterFrequency, n->wlanRateSet.uRateSetLength, n->ulIeOffset, n->ulIeSize); for (j = 0; j < n->ulIeSize && j < 60; j++) P(" %02x", ((BYTE *)n + n->ulIeOffset)[j]); P("\n"); }
    if (b) WlanFreeMemory(b);
}
int main(int argc, char **argv)
{
    DWORD v, e, i, sz; PWLAN_INTERFACE_INFO_LIST l; LPCWSTR Nm[8]; BYTE cd[3] = {1,2,3}; PBYTE rd = NULL; WCHAR Big[400];
    InitializeCriticalSection(&L); T0 = GetTickCount();
    e = WlanOpenHandle(2, NULL, &v, &C); P("open %lu %lu\n", e, v); if (e) return 1;
    for (i = 0; i < 40; i++) { l = NULL; WlanEnumInterfaces(C, NULL, &l); if (l && l->dwNumberOfItems) break; Sleep(500); }
    if (!l || !l->dwNumberOfItems) { P("no interface\n"); return 1; }
    G = l->InterfaceInfo[0].InterfaceGuid; P("iface state %d '%ls'\n", l->InterfaceInfo[0].isState, l->InterfaceInfo[0].strInterfaceDescription);
    WlanRegisterNotification(C, WLAN_NOTIFICATION_SOURCE_ALL, FALSE, Cb, NULL, NULL, &v);
    Clear();
    if (argc > 1 && !strcmp(argv[1], "auto")) goto autoc;
    if (argc > 1 && !strcmp(argv[1], "psk")) {
        P("scan %lu\n", WlanScan(C, &G, NULL, NULL, NULL)); Sleep(5000);
        Set(L"psk", Prof(L"ReactOS-PSK", L"<name>ReactOS-PSK</name>", L"manual", L"WPA2PSK", L"AES", L"<![CDATA[    cccccccc    ]]>", NULL), TRUE); Conn(L"ReactOS-PSK", 9000, TRUE); return 0; }
    if (argc > 1 && !strcmp(argv[1], "conn")) {
        Set(L"open", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Set(L"second", Prof(L"Second", L"<name>ReactOS-Open</name>", L"manual", L"open", L"none", NULL, NULL), TRUE);
        Set(L"mismatch", Prof(L"Mis", L"<name>ReactOS-Open</name>", L"manual", L"WPA2PSK", L"AES", L"12345678", NULL), TRUE);
        { WLAN_CONNECTION_PARAMETERS p = {0}; p.strProfile = L"ReactOS-Open"; p.dot11BssType = 1; P("connect %lu\n", WlanConnect(C, &G, &p, NULL)); } Sleep(4000); Nets(0);
        { WLAN_CONNECTION_PARAMETERS p = {0}; p.strProfile = L"ReactOS-Open"; p.dot11BssType = 1; P("connect again %lu\n", WlanConnect(C, &G, &p, NULL)); } Sleep(4000); State("again");
        Clear(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "misc")) {
        LPWSTR x = NULL, q; DWORD f = 0; WCHAR b2[6000]; BYTE one = 7; DWORD cb;
        Set(L"A", Prof(L"A", L"<name>A</name>", L"manual", L"WPA2PSK", L"AES", L"12345678", NULL), TRUE); Set(L"B", Prof(L"B", L"<name>B</name>", L"manual", L"open", L"none", NULL, NULL), TRUE);
        WlanGetProfile(C, &G, L"A", NULL, &x, &f, NULL); wcscpy(b2, x); q = wcsstr(b2, L"<name>A"); q[6] = L'P'; Set(L"protected blob back", b2, TRUE); Get(L"P", 4);
        q = wcsstr(b2, L"<keyMaterial>") + 20; q[0] = q[0] == L'1' ? L'2' : L'1'; q[200] = L'3'; q[201] = L'4'; Set(L"protected damaged", b2, TRUE); q[0] = L'Z'; Set(L"protected not hex", b2, TRUE); wcscpy(wcsstr(b2, L"<keyMaterial>") + 13, L"</keyMaterial></sharedKey></security></MSM></WLANProfile>"); Set(L"protected empty", b2, TRUE);
        Set(L"pass64", Prof(L"K-64", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"zz23456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcde", NULL), TRUE);
        Set(L"pass ctl", Prof(L"K-C", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"1234&#9;5678", NULL), TRUE);
        Set(L"pass uni", Prof(L"K-U", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"1234\x4e2d\x6587 5678", NULL), TRUE);
        Set(L"ssid uni", Prof(L"S-U", L"<name>\x4e2d\x6587</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"S-U", 0);
        Set(L"extra elem", Prof(L"X1", L"<name>K1</name><junk/>", L"manual", L"open", L"none", NULL, NULL), TRUE); Set(L"foreign elem", Prof(L"X2", L"<name>K1</name><j:junk xmlns:j=\"urn:x\"/>", L"manual", L"open", L"none", NULL, NULL), TRUE);
        Set(L"comment", Prof(L"X3", L"<!-- hi --><name>K1</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"X3", 0);
        Set(L"hex lower open", Prof(L"X4", L"<hex>4b31</hex><name>zz</name>", L"manual", L"WPA2PSK", L"AES", L"12345678", NULL), TRUE); Get(L"X4", 4);
        List(); { LPCWSTR t[8]; DWORD n = 0, k; PWLAN_PROFILE_INFO_LIST l2 = NULL; WlanGetProfileList(C, &G, NULL, &l2); for (k = 0; k < l2->dwNumberOfItems && n < 7; k++) t[n++] = l2->ProfileInfo[k].strProfileName; t[n] = L"Unknown"; P("setlist all %lu + unknown %lu\n", n, WlanSetProfileList(C, &G, n + 1, t, NULL)); List(); }
        cb = 77; rd = (PBYTE)1; e = WlanGetProfileCustomUserData(C, &G, L"B", NULL, &cb, &rd); P("custom none %lu size %lu p %p\n", e, cb, rd); P("set %lu\n", WlanSetProfileCustomUserData(C, &G, L"B", 1, &one, NULL)); P("set empty %lu\n", WlanSetProfileCustomUserData(C, &G, L"B", 0, NULL, NULL)); cb = 77; rd = (PBYTE)1; e = WlanGetProfileCustomUserData(C, &G, L"B", NULL, &cb, &rd); P("custom emptied %lu size %lu p %p\n", e, cb, rd);
        P("rename empty %lu\n", WlanRenameProfile(C, &G, L"B", L"", NULL)); P("rename spaces %lu\n", WlanRenameProfile(C, &G, L"B", L" B2 ", NULL)); List();
        P("== temp\n"); Clear(); Sleep(500); { WLAN_CONNECTION_PARAMETERS p = {0}; DWORD m;
          for (m = 1; m < 6; m++) { static DOT11_SSID ss = { 12, "ReactOS-Open" }; WCHAR bad[40] = L"junk"; memset(&p, 0, sizeof(p)); p.wlanConnectionMode = m; p.dot11BssType = 1; if (m == 1) p.strProfile = Prof(L"Temp", L"<name>ReactOS-Open</name>", L"manual", L"open", L"none", NULL, NULL); else if (m < 4) p.pDot11Ssid = &ss; T0 = GetTickCount(); e = WlanConnect(C, &G, &p, NULL); P("connect mode %lu -> %lu\n", m, e); Sleep(5000); State("mode"); List(); if (m == 1) { P("save temp %lu\n", WlanSaveTemporaryProfile(C, &G, L"Temp", NULL, 0, FALSE, NULL)); Get(L"Temp", 0); } WlanDisconnect(C, &G, NULL); Sleep(2000);
            if (m == 1) { p.strProfile = bad; P("connect bad temp %lu\n", WlanConnect(C, &G, &p, NULL)); p.strProfile = NULL; P("connect null temp %lu\n", WlanConnect(C, &G, &p, NULL)); } } }
        Clear(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "auto3")) {
        T0 = GetTickCount(); Set(L"open auto", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"auto", L"open", L"none", NULL, NULL), TRUE); Sleep(6000); State("connected");
        P("DISCONNECT @%lu\n", GetTickCount() - T0); WlanDisconnect(C, &G, NULL); for (i = 0; i < 9; i++) { Sleep(10000); State("single auto profile after user disconnect"); }
        Set(L"overwrite", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"auto", L"open", L"none", NULL, NULL), TRUE); Sleep(6000); State("after overwrite");
        Set(L"psk auto wrong", Prof(L"ReactOS-PSK", L"<name>ReactOS-PSK</name>", L"auto", L"WPA2PSK", L"AES", L"wrongwrong", NULL), TRUE); Sleep(2000); P("DISCONNECT\n"); WlanDisconnect(C, &G, NULL); for (i = 0; i < 9; i++) { Sleep(10000); State("wrong key on top"); }
        Clear(); return 0; }
    if (argc > 1 && !strcmp(argv[1], "auto2")) {
        T0 = GetTickCount(); State("start");
        Set(L"open auto", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
        for (i = 0; i < 4; i++) { Sleep(8000); State("one auto profile"); }
        Set(L"roam auto", Prof(L"ReactOS-Rejoin", L"<name>ReactOS-Rejoin</name>", L"auto", L"open", L"none", NULL, NULL), TRUE); List(); Sleep(10000); State("better profile added while connected");
        P("scan %lu @%lu\n", WlanScan(C, &G, NULL, NULL, NULL), GetTickCount() - T0); Sleep(6000); State("after scan");
        P("DISCONNECT @%lu\n", GetTickCount() - T0); WlanDisconnect(C, &G, NULL); for (i = 0; i < 5; i++) { Sleep(8000); State("after user disconnect"); }
        P("AUTOCONF off/on\n"); { BOOL b = FALSE; P("%lu ", WlanSetInterface(C, &G, wlan_intf_opcode_autoconf_enabled, 4, &b, NULL)); Sleep(1500); b = TRUE; P("%lu\n", WlanSetInterface(C, &G, wlan_intf_opcode_autoconf_enabled, 4, &b, NULL)); } Sleep(10000); State("after autoconf cycle");
        Conn(L"ReactOS-Open", 4000, FALSE); P("delete connected %lu\n", WlanDeleteProfile(C, &G, L"ReactOS-Open", NULL)); for (i = 0; i < 4; i++) { Sleep(6000); State("after delete"); }
        Clear(); Sleep(3000); State("cleared"); T0 = GetTickCount();
        Set(L"weak lost", Prof(L"ReactOS-Lost", L"<name>ReactOS-Lost</name>", L"auto", L"open", L"none", NULL, NULL), TRUE); for (i = 0; i < 6; i++) { Sleep(8000); State("auto profile that keeps losing"); }
        Clear(); return 0; }
    P("== xml\n");
    Set(L"open", Prof(L"P-Open", L"<name>ReactOS-Open</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P-Open", 0); Get(L"p-open", 0);
    Set(L"nomode", Prof(L"P-NoMode", L"<name>N1</name>", NULL, L"open", L"none", NULL, NULL), TRUE); Get(L"P-NoMode", 0);
    Set(L"noname", Prof(NULL, L"<name>N2</name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
    Set(L"emptyname", Prof(L"", L"<name>N2</name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
    Set(L"nossid", Prof(L"P-NoSsid", L"", L"auto", L"open", L"none", NULL, NULL), TRUE);
    Set(L"emptyssid", Prof(L"P-NoSsid", L"<name></name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
    Set(L"hexname", Prof(L"P-Hex", L"<hex>52656163744F532D4F70656E</hex><name>other</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P-Hex", 0);
    Set(L"hexonly", Prof(L"P-HexO", L"<hex>52ff63</hex>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P-HexO", 0);
    Set(L"hexodd", Prof(L"P-HexB", L"<hex>526</hex>", L"manual", L"open", L"none", NULL, NULL), TRUE);
    Set(L"hexbad", Prof(L"P-HexB", L"<hex>5G</hex>", L"manual", L"open", L"none", NULL, NULL), TRUE);
    Set(L"hex33", Prof(L"P-HexB", L"<hex>000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f20</hex>", L"manual", L"open", L"none", NULL, NULL), TRUE);
    Set(L"ssid33", Prof(L"P-33", L"<name>123456789012345678901234567890123</name>", L"manual", L"open", L"none", NULL, NULL), TRUE);
    Set(L"ssid utf8", Prof(L"P-Utf", L"<name>caf\x00e9 \x20ac</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P-Utf", 0);
    Set(L"ssid space", Prof(L"P-Sp", L"<name> a  b </name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P-Sp", 0);
    Set(L"name space", Prof(L" P Sp2 ", L"<name>ab</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); List();
    Set(L"entities", Prof(L"P &amp; &lt;E&gt; &quot;q&apos;", L"<name>x&amp;y&lt;</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Get(L"P & <E> \"q'", 0);
    for (i = 0; i < 256; i++) Big[i] = L'n'; Big[256] = 0; Set(L"name256", Prof(Big, L"<name>N2</name>", L"manual", L"open", L"none", NULL, NULL), TRUE);
    Big[255] = 0; Set(L"name255", Prof(Big, L"<name>N2</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); WlanDeleteProfile(C, &G, Big, NULL);
    Set(L"badmode", Prof(L"P-Bad", L"<name>N2</name>", L"Manual", L"open", L"none", NULL, NULL), TRUE);
    Set(L"badauth", Prof(L"P-Bad", L"<name>N2</name>", L"manual", L"nonsense", L"none", NULL, NULL), TRUE);
    Set(L"badenc", Prof(L"P-Bad", L"<name>N2</name>", L"manual", L"open", L"AES", NULL, NULL), TRUE);
    Set(L"notxml", L"hello", TRUE); Set(L"empty", L"", TRUE); Set(L"truncated", L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>x</name>", TRUE);
    Set(L"nons", L"<?xml version=\"1.0\"?><WLANProfile><name>x</name></WLANProfile>", TRUE);
    P("== security\n");
    Set(L"wpa2psk", Prof(L"K-W2", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"pass&amp;word", NULL), TRUE); Get(L"K-W2", 0); Get(L"K-W2", 4);
    Set(L"wpa2psk spaces", Prof(L"K-Sp", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"    cccccccc    ", NULL), TRUE); Get(L"K-Sp", 4);
    Set(L"wpa2psk inner", Prof(L"K-In", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"cc   ccccc", NULL), TRUE); Get(L"K-In", 4);
    Set(L"wpa2psk cdata", Prof(L"K-Cd", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"<![CDATA[    cccccccc    ]]>", NULL), TRUE); Get(L"K-Cd", 4);
    Set(L"wpa2psk ent", Prof(L"K-Es", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"&#32;&#32;cccccccc&#32;", NULL), TRUE); Get(L"K-Es", 4);
    Set(L"wpa2psk 8 spaces", Prof(L"K-S8", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"    cccc", NULL), TRUE);
    Set(L"wpa2psk nokey", Prof(L"K-No", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", NULL, NULL), TRUE);
    Set(L"wpa2psk short", Prof(L"K-No", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"1234567", NULL), TRUE);
    Set(L"wpa2psk nonascii", Prof(L"K-No", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"caf\x00e9 1234", NULL), TRUE);
    Set(L"wpa2psk hex", Prof(L"K-Hx", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"0123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef", NULL), TRUE); Get(L"K-Hx", 4);
    Set(L"wpa2psk hexbad", Prof(L"K-No", L"<name>K1</name>", L"manual", L"WPA2PSK", L"AES", L"g123456789abcdef0123456789ABCDEF0123456789abcdef0123456789abcdef", NULL), TRUE);
    Set(L"wpa2psk none", Prof(L"K-No", L"<name>K1</name>", L"manual", L"WPA2PSK", L"none", L"12345678", NULL), TRUE);
    Set(L"wpa2psk tkip", Prof(L"K-T2", L"<name>K1</name>", L"manual", L"WPA2PSK", L"TKIP", L"12345678", NULL), TRUE);
    Set(L"wpapsk tkip", Prof(L"K-T1", L"<name>K1</name>", L"manual", L"WPAPSK", L"TKIP", L"12345678", NULL), TRUE); Get(L"K-T1", 4);
    Set(L"wpapsk aes", Prof(L"K-A1", L"<name>K1</name>", L"manual", L"WPAPSK", L"AES", L"12345678", NULL), TRUE);
    Set(L"open wep", Prof(L"K-Wep", L"<name>K1</name>", L"manual", L"open", L"WEP", L"12345", NULL), TRUE);
    Set(L"shared wep", Prof(L"K-Shw", L"<name>K1</name>", L"manual", L"shared", L"WEP", L"12345", NULL), TRUE);
    Set(L"sae", Prof(L"K-Sae", L"<name>K1</name>", L"manual", L"WPA3SAE", L"AES", L"12345678", NULL), TRUE); Get(L"K-Sae", 4);
    Set(L"sae transition", Prof(L"K-Tr", L"<name>K1</name>", L"manual", L"WPA3SAE", L"AES", L"12345678", L"<transitionMode xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v4\">true</transitionMode>"), TRUE); Get(L"K-Tr", 4);
    Set(L"sae gcmp", Prof(L"K-Gc", L"<name>K1</name>", L"manual", L"WPA3SAE", L"GCMP256", L"12345678", NULL), TRUE);
    Set(L"owe", Prof(L"K-Owe", L"<name>K1</name>", L"manual", L"OWE", L"AES", NULL, NULL), TRUE); Get(L"K-Owe", 4);
    Set(L"wpa2 ent noonex", Prof(L"K-Ent", L"<name>K1</name>", L"manual", L"WPA2", L"AES", NULL, NULL), TRUE);
    P("== order\n"); Clear();
    Set(L"A", Prof(L"A", L"<name>A</name>", L"manual", L"open", L"none", NULL, NULL), FALSE); Set(L"B", Prof(L"B", L"<name>B</name>", L"manual", L"open", L"none", NULL, NULL), FALSE); Set(L"C", Prof(L"C", L"<name>C</name>", L"manual", L"open", L"none", NULL, NULL), FALSE); Set(L"a", Prof(L"a", L"<name>a</name>", L"manual", L"open", L"none", NULL, NULL), FALSE); List();
    P("rename C->c %lu\n", WlanRenameProfile(C, &G, L"C", L"c", NULL)); List(); P("rename b->D %lu\n", WlanRenameProfile(C, &G, L"b", L"D", NULL)); P("delete b %lu\n", WlanDeleteProfile(C, &G, L"b", NULL)); P("rename B->A %lu\n", WlanRenameProfile(C, &G, L"B", L"A", NULL)); List();
    P("pos unknown 0 %lu\n", WlanSetProfilePosition(C, &G, L"Z", 0, NULL)); P("pos unknown 99 %lu\n", WlanSetProfilePosition(C, &G, L"Z", 99, NULL)); P("pos A 4 %lu\n", WlanSetProfilePosition(C, &G, L"A", 4, NULL)); List(); P("pos A 99 %lu\n", WlanSetProfilePosition(C, &G, L"A", 99, NULL)); List(); P("pos A 0 %lu\n", WlanSetProfilePosition(C, &G, L"A", 0, NULL)); List();
#define SL(n, ...) do { LPCWSTR t[] = { __VA_ARGS__ }; memcpy(Nm, t, sizeof(t)); __try1(EXCEPTION_EXECUTE_HANDLER) P("setlist %d %s -> %lu\n", n, #__VA_ARGS__, WlanSetProfileList(C, &G, n, Nm, NULL)); __except1 List(); } while (0)
#undef __try1
#undef __except1
#define __try1(x)
#define __except1
    SL(1, L"c"); SL(2, L"B", L"c"); SL(4, L"B", L"c", L"a", L"A"); SL(4, L"A", L"c", L"B", L"B"); SL(3, L"c", L"B", L"c"); SL(4, L"A", L"c", L"B", L"Z"); SL(5, L"A", L"c", L"B", L"a", L"a"); SL(2, L"Z", L"Z");
    P("custom set %lu\n", WlanSetProfileCustomUserData(C, &G, L"A", 3, cd, NULL)); Set(L"A over", Prof(L"A", L"<name>A</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); sz = 9; P("custom after overwrite %lu", WlanGetProfileCustomUserData(C, &G, L"A", NULL, &sz, &rd)); P(" size %lu\n", sz);
    P("rename %lu\n", WlanRenameProfile(C, &G, L"A", L"A2", NULL)); sz = 9; P("custom after rename %lu", WlanGetProfileCustomUserData(C, &G, L"A2", NULL, &sz, &rd)); P(" size %lu\n", sz);
    P("custom clear %lu", WlanSetProfileCustomUserData(C, &G, L"A2", 0, NULL, NULL)); sz = 9; rd = (PBYTE)1; P(" get %lu size %lu p %p\n", WlanGetProfileCustomUserData(C, &G, L"A2", NULL, &sz, &rd), sz, rd);
    P("delete %lu\n", WlanDeleteProfile(C, &G, L"A2", NULL)); Set(L"A2 new", Prof(L"A2", L"<name>A</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); sz = 9; P("custom after delete+add %lu\n", WlanGetProfileCustomUserData(C, &G, L"A2", NULL, &sz, &rd)); Get(L"c", 0);
    P("== networks\n"); Clear(); Sleep(500);
    Set(L"open", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"manual", L"open", L"none", NULL, NULL), TRUE); Set(L"open2", Prof(L"Second", L"<name>ReactOS-Open</name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
    T0 = GetTickCount(); P("scan %lu\n", WlanScan(C, &G, NULL, NULL, NULL)); Sleep(6000); Nets(0); Nets(3); WlanDeleteProfile(C, &G, L"Second", NULL);
    P("== connect\n"); T0 = GetTickCount(); WlanDisconnect(C, &G, NULL); Sleep(1500);
    Conn(L"ReactOS-Open", 3000, TRUE);
    Conn(L"No Such", 1500, FALSE);
    { static LPCWSTR n[] = { L"ReactOS-Roam", L"ReactOS-Lost", L"ReactOS-Kick", L"ReactOS-Drop", L"ReactOS-Rejoin", L"ReactOS-Nowhere" }; WCHAR s[100];
      for (i = 0; i < 6; i++) { swprintf(s, 100, L"<name>%ls</name>", n[i]); Set(n[i], Prof(n[i], s, L"manual", L"open", L"none", NULL, NULL), TRUE); Conn(n[i], 12000, TRUE); } }
    Set(L"psk", Prof(L"ReactOS-PSK", L"<name>ReactOS-PSK</name>", L"manual", L"WPA2PSK", L"AES", L"<![CDATA[    cccccccc    ]]>", NULL), TRUE); Conn(L"ReactOS-PSK", 12000, TRUE);
    Set(L"wpa2", Prof(L"ReactOS-WPA2", L"<name>ReactOS-WPA2</name>", L"manual", L"WPA2PSK", L"AES", L"testing123", NULL), TRUE); Conn(L"ReactOS-WPA2", 12000, TRUE);
    Set(L"wrong type", Prof(L"Mismatch", L"<name>ReactOS-Open</name>", L"manual", L"WPA2PSK", L"AES", L"testing123", NULL), TRUE); Conn(L"Mismatch", 6000, TRUE);
    Clear(); return 0;
autoc:
    P("== auto\n"); T0 = GetTickCount(); State("start");
    Set(L"auto", Prof(L"ReactOS-Roam", L"<name>ReactOS-Roam</name>", L"auto", L"open", L"none", NULL, NULL), TRUE);
    for (i = 0; i < 6; i++) { Sleep(10000); State("wait roam"); }
    Set(L"auto open", Prof(L"ReactOS-Open", L"<name>ReactOS-Open</name>", L"auto", L"open", L"none", NULL, NULL), TRUE); Sleep(5000); State("open added"); List();
    P("DISCONNECT\n"); WlanDisconnect(C, &G, NULL); for (i = 0; i < 4; i++) { Sleep(10000); State("after user disconnect"); }
    Conn(L"ReactOS-Open", 4000, FALSE); P("delete connected %lu\n", WlanDeleteProfile(C, &G, L"ReactOS-Open", NULL)); for (i = 0; i < 6; i++) { Sleep(5000); State("after delete"); }
    Clear(); return 0;
}
