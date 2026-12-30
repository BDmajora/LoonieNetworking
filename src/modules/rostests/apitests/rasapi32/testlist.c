#define STANDALONE
#include <apitest.h>

extern void func_Phonebook(void);
extern void func_TunnelAdapter(void);

const struct test winetest_testlist[] =
{
    { "Phonebook", func_Phonebook },
    { "TunnelAdapter", func_TunnelAdapter },
    { 0, 0 }
};
