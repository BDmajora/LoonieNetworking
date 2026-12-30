#define STANDALONE
#include <apitest.h>

extern void func_AddressName(void);
extern void func_DnsQuery(void);
extern void func_DnsQueryTwoAdapters(void);
extern void func_Cache(void);
extern void func_HostsFile(void);
extern void func_Message(void);
extern void func_QueryEx(void);
extern void func_ResolverCore(void);
extern void func_ReverseLoopback(void);

const struct test winetest_testlist[] =
{
    { "AddressName", func_AddressName },
    { "DnsQuery", func_DnsQuery },
    { "DnsQueryTwoAdapters", func_DnsQueryTwoAdapters },
    { "Cache", func_Cache },
    { "HostsFile", func_HostsFile },
    { "Message", func_Message },
    { "QueryEx", func_QueryEx },
    { "ResolverCore", func_ResolverCore },
    { "ReverseLoopback", func_ReverseLoopback },
    { 0, 0 }
};
