#define STANDALONE
#include <apitest.h>

extern void func_FirewallLegacy(void);
extern void func_FirewallRules(void);

const struct test winetest_testlist[] =
{
    { "FirewallLegacy", func_FirewallLegacy },
    { "FirewallRules", func_FirewallRules },
    { 0, 0 }
};
