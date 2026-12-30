/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Check IPv4 DHCP lease renewal by adapter name
 * COPYRIGHT:   Copyright 2026 xor2003 <1642627+xor2003@users.noreply.github.com>
 */

#include <apitest.h>
#include <windows.h>
#include <iphlpapi.h>

typedef DWORD (WINAPI *PCHANGE_ADDRESS)(PIP_ADAPTER_INDEX_MAP);

static void TestNames(const char *Name, PCHANGE_ADDRESS Change)
{
    IP_ADAPTER_INDEX_MAP map = {0};
    DWORD status;

    status = Change(NULL);
    ok(status == ERROR_INVALID_PARAMETER, "%s: Null adapter returned %lu\n", Name, status);
    status = Change(&map);
    ok(status == ERROR_INVALID_PARAMETER, "%s: Empty adapter name returned %lu\n", Name, status);

    lstrcpyW(map.Name, L"invalid");
    status = Change(&map);
    ok(status == ERROR_INVALID_PARAMETER, "%s: Short adapter name returned %lu\n", Name, status);
    lstrcpyW(map.Name, L"{99999999-9999-9999-9999-999999999999}");
    status = Change(&map);
    ok(status == ERROR_INVALID_NAME, "%s: Bare GUID returned %lu\n", Name, status);

    /* Bounded name: valid prefix and GUID filling the buffer with no
     * terminator in bounds. Windows 11 returns ERROR_INVALID_PARAMETER. */
    {
        SIZE_T cap = ARRAYSIZE(map.Name);
        SIZE_T n;
        const WCHAR *filled = L"\\Device\\Tcpip_{12345678-1234-1234-1234-1234567890AB}";
        SIZE_T filled_len = lstrlenW(filled);

        for (n = 0; n < cap; n++)
            map.Name[n] = (n < filled_len) ? filled[n] : L'9';
        status = Change(&map);
        ok(status == ERROR_INVALID_PARAMETER,
           "%s: Unterminated full-buffer name returned %lu\n", Name, status);
        memset(&map, 0, sizeof(map));
    }

    /* Well-formed but non-existent adapter: valid prefix plus a GUID that
     * no interface carries. Windows 11 returns ERROR_INVALID_PARAMETER and
     * never reaches the service. */
    lstrcpyW(map.Name, L"\\Device\\Tcpip_{12345678-1234-1234-1234-1234567890AB}");
    status = Change(&map);
    ok(status == ERROR_INVALID_PARAMETER,
       "%s: Non-existent adapter name returned %lu\n", Name, status);
    memset(&map, 0, sizeof(map));
}

START_TEST(IpRenewAddress)
{
    IP_ADAPTER_INDEX_MAP map = {0};
    DWORD length, status;

    TestNames("renew", IpRenewAddress);
    TestNames("release", IpReleaseAddress);

    length = GetEnvironmentVariableW(L"LIBERNT_TEST_DHCP_ADAPTER", map.Name, ARRAYSIZE(map.Name));
    if (!length)
    {
        skip("Set LIBERNT_TEST_DHCP_ADAPTER to a DHCP test interface device name for live renewal\n");
        return;
    }
    ok(length < ARRAYSIZE(map.Name), "Test adapter name is too long (%lu)\n", length);
    if (length >= ARRAYSIZE(map.Name))
        return;

    map.Index = MAXDWORD;
    status = IpRenewAddress(&map);
    ok(status == NO_ERROR, "Renewal by name with an invalid index returned %lu\n", status);
    status = IpReleaseAddress(&map);
    ok(status == NO_ERROR, "Release returned %lu\n", status);
    status = IpReleaseAddress(&map);
    ok(status == ERROR_ADDRESS_NOT_ASSOCIATED, "Second release returned %lu\n", status);
    status = IpRenewAddress(&map);
    ok(status == NO_ERROR, "Renewal after a release returned %lu\n", status);
    map.Name[1] = L'X';
    status = IpRenewAddress(&map);
    ok(status == NO_ERROR, "Renewal with a changed prefix returned %lu\n", status);
}
