/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Sleep with a Wi-Fi connection
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
#include <winsock2.h>
#include <windows.h>
#include <stdio.h>
#include <setupapi.h>
#include <newdev.h>
#include <wlanapi.h>
/* wslp.exe <host> <port> <rounds>: a virtual Wi-Fi card with an automatic profile, asleep and awake; the log goes to port+1 */
static const GUID NetClass = {0x4d36e972, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
static CRITICAL_SECTION Lock; static char Log[60000]; static DWORD T0; static HANDLE Joined, C; static GUID G;
static void L(const char *f, ...) { va_list a; char b[400]; int n; EnterCriticalSection(&Lock); n = sprintf(b, "SLP %7lu ", GetTickCount() - T0); va_start(a, f); n += _vsnprintf(b + n, 380 - n, f, a); va_end(a); strcpy(b + n, "\n"); printf("%s", b); fflush(stdout); strcat(Log, b); OutputDebugStringA(b); LeaveCriticalSection(&Lock); }
static SOCKET Conn(const char *h, int p) { struct sockaddr_in a = {0}; SOCKET s = socket(AF_INET, SOCK_STREAM, 0); a.sin_family = AF_INET; a.sin_port = htons(p); a.sin_addr.s_addr = inet_addr(h); if (connect(s, (void *)&a, sizeof a)) { closesocket(s); return INVALID_SOCKET; } return s; }
static VOID WINAPI Cb(PWLAN_NOTIFICATION_DATA D, PVOID x)
{
    if (D->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM && D->pData && D->dwDataSize >= sizeof(WLAN_CONNECTION_NOTIFICATION_DATA)) {
        PWLAN_CONNECTION_NOTIFICATION_DATA c = D->pData; L("acm %lu mode %d '%ls' reason 0x%lx", D->NotificationCode, c->wlanConnectionMode, c->strProfileName, c->wlanReasonCode);
        if (D->NotificationCode == wlan_notification_acm_connection_complete && !c->wlanReasonCode) SetEvent(Joined);
    } else if (D->NotificationSource == WLAN_NOTIFICATION_SOURCE_ACM) L("acm %lu", D->NotificationCode);
}
static int State(void) { WLAN_INTERFACE_STATE *st = NULL; DWORD s, e = WlanQueryInterface(C, &G, wlan_intf_opcode_interface_state, NULL, &s, (PVOID *)&st, NULL); int r = st ? (int)*st : -1; L("state %d error %lu", r, e); if (st) WlanFreeMemory(st); return r; }
typedef BOOLEAN(WINAPI *SSS)(BOOLEAN, BOOLEAN, BOOLEAN);
int main(int c, char **v)
{
    WSADATA w; SOCKET s; WCHAR Ids[] = L"ROOT\\VWIFI\0", Inf[MAX_PATH]; BOOL Reboot; SP_DEVINFO_DATA D = { sizeof(D) }; HDEVINFO H; DWORD ver, i, r = 0; PWLAN_INTERFACE_INFO_LIST l = NULL;
    HANDLE t; TOKEN_PRIVILEGES p = {1}; SSS f; int k, rounds = c > 3 ? atoi(v[3]) : 1;
    InitializeCriticalSection(&Lock); T0 = GetTickCount(); WSAStartup(0x202, &w); Joined = CreateEventW(NULL, FALSE, FALSE, NULL);
    H = SetupDiCreateDeviceInfoList(&NetClass, NULL); SetupDiCreateDeviceInfoW(H, L"Net", &NetClass, L"vwifi", NULL, DICD_GENERATE_ID, &D);
    SetupDiSetDeviceRegistryPropertyW(H, &D, SPDRP_HARDWAREID, (BYTE *)Ids, sizeof(Ids)); SetupDiCallClassInstaller(DIF_REGISTERDEVICE, H, &D);
    GetSystemWindowsDirectoryW(Inf, MAX_PATH); wcscat(Inf, L"\\inf\\netvwifi.inf"); L("install %d", UpdateDriverForPlugAndPlayDevicesW(NULL, Ids, Inf, 1, &Reboot));
    L("open %lu", WlanOpenHandle(2, NULL, &ver, &C)); WlanRegisterNotification(C, WLAN_NOTIFICATION_SOURCE_ACM, FALSE, Cb, NULL, NULL, &ver);
    for (i = 0; i < 40; i++) { WlanEnumInterfaces(C, NULL, &l); if (l && l->dwNumberOfItems) break; Sleep(500); }
    if (l && l->dwNumberOfItems) {
        G = l->InterfaceInfo[0].InterfaceGuid;
        i = WlanSetProfile(C, &G, 0, L"<?xml version=\"1.0\"?><WLANProfile xmlns=\"http://www.microsoft.com/networking/WLAN/profile/v1\"><name>ReactOS-Open</name><SSIDConfig><SSID><name>ReactOS-Open</name></SSID></SSIDConfig><connectionType>ESS</connectionType><connectionMode>auto</connectionMode><MSM><security><authEncryption><authentication>open</authentication><encryption>none</encryption><useOneX>false</useOneX></authEncryption></security></MSM></WLANProfile>", NULL, TRUE, NULL, &r);
        L("profile %lu reason %lu", i, r); L("joined wait %lu", WaitForSingleObject(Joined, 20000)); State();
        OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES, &t); LookupPrivilegeValueA(0, "SeShutdownPrivilege", &p.Privileges[0].Luid); p.Privileges[0].Attributes = 2; AdjustTokenPrivileges(t, 0, &p, 0, 0, 0);
        f = (SSS)GetProcAddress(LoadLibraryA("powrprof.dll"), "SetSuspendState");
        for (k = 0; k < rounds; k++) { ResetEvent(Joined); L("suspend"); L("back %d", f(FALSE, FALSE, FALSE)); State(); L("rejoined wait %lu", WaitForSingleObject(Joined, 20000)); State(); }
    } else L("no interface");
    for (k = 0; k < (c > 4 ? 0 : 20) && (s = Conn(v[1], atoi(v[2]) + 1)) == INVALID_SOCKET; k++) Sleep(500);
    L("end"); send(s, Log, strlen(Log), 0); shutdown(s, SD_SEND); Sleep(500); return 0;
}
