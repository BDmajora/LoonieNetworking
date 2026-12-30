/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Install the virtual Wi-Fi card on Windows 11
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
#include <windows.h>
#include <stdio.h>
#include <setupapi.h>
#include <newdev.h>
static const GUID NetClass = {0x4d36e972, 0xe325, 0x11ce, {0xbf, 0xc1, 0x08, 0x00, 0x2b, 0xe1, 0x03, 0x18}};
int main(void)
{
    WCHAR Ids[] = L"ROOT\\VWIFI\0"; BOOL Reboot = FALSE; SP_DEVINFO_DATA D = { sizeof(D) };
    HDEVINFO H = SetupDiCreateDeviceInfoList(&NetClass, NULL);
    printf("create %d\n", SetupDiCreateDeviceInfoW(H, L"Net", &NetClass, L"vwifi", NULL, DICD_GENERATE_ID, &D));
    printf("ids %d\n", SetupDiSetDeviceRegistryPropertyW(H, &D, SPDRP_HARDWAREID, (BYTE *)Ids, sizeof(Ids)));
    printf("register %d\n", SetupDiCallClassInstaller(DIF_REGISTERDEVICE, H, &D));
    printf("update %d", UpdateDriverForPlugAndPlayDevicesW(NULL, Ids, L"C:\\Windows\\inf\\netvwifi.inf", 1 | 4, &Reboot));
    printf(" error %lu reboot %d\n", GetLastError(), Reboot);
    return 0;
}
