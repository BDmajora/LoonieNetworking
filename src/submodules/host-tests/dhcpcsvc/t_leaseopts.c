/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What the options of a DHCP lease mean, damaged ones included (RFC 2131, 2132, 3397, 3442)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <arpa/inet.h>
#include <string.h>
#include <hostcheck.h>
#include "leaseopts.h"

unsigned int HostChecks, HostCheckFailures;

static void TestTimes(void)
{
    static const struct { uint32_t In[3], Out[3]; } Cases[] =
    {
        { { 0, 0, 0 }, { 3600, 1800, 3150 } },
        { { 5, 0, 0 }, { 5, 2, 4 } },
        { { 3600, 100, 200 }, { 3600, 100, 200 } },
        { { 3600, 3000, 100 }, { 3600, 1800, 3150 } },
        { { 3600, 100, 4000 }, { 3600, 1800, 3150 } },
        { { 0xFFFFFFFF, 0, 0 }, { 0xFFFFFFFF, 0xFFFFFFFF, 0xFFFFFFFF } },
    };
    unsigned int Index;

    for (Index = 0; Index < sizeof(Cases) / sizeof(Cases[0]); Index++)
    {
        DHCP_LEASE_TIMES Times = { Cases[Index].In[0], Cases[Index].In[1], Cases[Index].In[2] };

        dhcp_lease_times(&Times);
        HOST_CHECK_MSG(Times.Lease == Cases[Index].Out[0] && Times.Renewal == Cases[Index].Out[1] &&
                       Times.Rebind == Cases[Index].Out[2], "case %u: %u %u %u", Index, Times.Lease, Times.Renewal, Times.Rebind);
    }
}

static void TestMask(void)
{
    HOST_CHECK(dhcp_class_mask(inet_addr("10.1.2.3")) == inet_addr("255.0.0.0"));
    HOST_CHECK(dhcp_class_mask(inet_addr("127.255.0.1")) == inet_addr("255.0.0.0"));
    HOST_CHECK(dhcp_class_mask(inet_addr("128.0.0.1")) == inet_addr("255.255.0.0"));
    HOST_CHECK(dhcp_class_mask(inet_addr("191.255.0.1")) == inet_addr("255.255.0.0"));
    HOST_CHECK(dhcp_class_mask(inet_addr("192.168.0.1")) == inet_addr("255.255.255.0"));
}

static void TestRoutes(void)
{
    static const unsigned char Good[] = { 0, 10, 0, 0, 1, 9, 10, 255, 10, 0, 0, 2, 32, 1, 2, 3, 4, 0, 0, 0, 0 };
    static const unsigned char Long[] = { 33, 1, 2, 3, 4, 5, 10, 0, 0, 1 };
    static const unsigned char Hosts[] = { 10, 99, 1, 1, 10, 0, 0, 9 };
    DHCP_ROUTE Routes[DHCP_MAX_ROUTES];
    int Length;

    HOST_CHECK(dhcp_classless_routes(Good, sizeof(Good), Routes, DHCP_MAX_ROUTES) == 3);
    HOST_CHECK(!Routes[0].Destination && !Routes[0].Mask && Routes[0].Gateway == inet_addr("10.0.0.1"));
    HOST_CHECK(Routes[1].Destination == inet_addr("10.128.0.0") && Routes[1].Mask == inet_addr("255.128.0.0"));
    HOST_CHECK(Routes[2].Destination == inet_addr("1.2.3.4") && Routes[2].Mask == 0xFFFFFFFF && !Routes[2].Gateway);
    HOST_CHECK(dhcp_classless_routes(Good, sizeof(Good), Routes, 2) == 2);
    HOST_CHECK(dhcp_classless_routes(Good, 0, Routes, DHCP_MAX_ROUTES) == 0);
    HOST_CHECK(dhcp_classless_routes(Long, sizeof(Long), Routes, DHCP_MAX_ROUTES) == 0);
    for (Length = 1; Length < (int)sizeof(Good); Length++)
        HOST_CHECK(dhcp_classless_routes(Good, Length, Routes, DHCP_MAX_ROUTES) ==
                   (Length == 5 ? 1 : Length == 12 ? 2 : 0));

    HOST_CHECK(dhcp_host_routes(Hosts, sizeof(Hosts), Routes, DHCP_MAX_ROUTES) == 1);
    HOST_CHECK(Routes[0].Destination == inet_addr("10.99.1.1") && Routes[0].Mask == 0xFFFFFFFF &&
               Routes[0].Gateway == inet_addr("10.0.0.9"));
    HOST_CHECK(dhcp_host_routes(Hosts, 7, Routes, DHCP_MAX_ROUTES) == 0);
    HOST_CHECK(dhcp_host_routes(Hosts, sizeof(Hosts), Routes, 0) == 0);
}

static void TestSearchList(void)
{
    static const unsigned char Good[] = "\3one\4test\0\3two\xC0\4";
    static const unsigned char Loop[] = "\3one\xC0\0";
    static const unsigned char Self[] = "\xC0\0";
    static const unsigned char Outside[] = "\3one\xC0\x40";
    static const unsigned char Separator[] = "\3a,b\0";
    static const unsigned char Root[] = "\0";
    char List[DHCP_MAX_SEARCH_LIST];
    int Length;

    HOST_CHECK(dhcp_search_list(Good, sizeof(Good) - 1, List, sizeof(List)) && !strcmp(List, "one.test,two.test"));
    for (Length = 0; Length < (int)sizeof(Good) - 1; Length++)
        if (dhcp_search_list(Good, Length, List, sizeof(List)))
            HOST_CHECK_MSG(!strcmp(List, "one.test"), "%d bytes: %s", Length, List);
    HOST_CHECK(!dhcp_search_list(Loop, sizeof(Loop) - 1, List, sizeof(List)));
    HOST_CHECK(!dhcp_search_list(Self, sizeof(Self) - 1, List, sizeof(List)));
    HOST_CHECK(!dhcp_search_list(Outside, sizeof(Outside) - 1, List, sizeof(List)));
    HOST_CHECK(!dhcp_search_list(Separator, sizeof(Separator) - 1, List, sizeof(List)));
    HOST_CHECK(!dhcp_search_list(Root, sizeof(Root) - 1, List, sizeof(List)));
    for (Length = 1; Length <= 18; Length++)
    {
        memset(List, 'x', sizeof(List));
        if (dhcp_search_list(Good, sizeof(Good) - 1, List, Length))
            HOST_CHECK(strlen(List) < (size_t)Length);
        HOST_CHECK(List[Length] == 'x');
    }
}

static void TestAutoconfig(void)
{
    unsigned char Hardware[6] = { 0x52, 0x54, 0, 9, 0, 2 };
    unsigned int Index, Same = 0;
    uint32_t Last = 0;

    HOST_CHECK(dhcp_autoconfig_address(Hardware, 6, 0) == dhcp_autoconfig_address(Hardware, 6, 0));
    for (Index = 0; Index < 70000; Index++)
    {
        uint32_t Address = ntohl(dhcp_autoconfig_address(Hardware, 6, Index));

        if (Address < DHCP_AUTOCONFIG_FIRST || Address > DHCP_AUTOCONFIG_LAST)
            HOST_CHECK_MSG(0, "%08x", Address);
        Same += Address == Last;
        Last = Address;
    }
    HOST_CHECK(Same < 10);
    Index = dhcp_autoconfig_address(Hardware, 6, 0);
    Hardware[5]++;
    HOST_CHECK(dhcp_autoconfig_address(Hardware, 6, 0) != Index);
}

int main(void)
{
    TestTimes();
    TestMask();
    TestRoutes();
    TestSearchList();
    TestAutoconfig();
    return HOST_CHECK_DONE();
}
