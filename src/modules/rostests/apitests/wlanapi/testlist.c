
#define STANDALONE
#include <apitest.h>

extern void func_wlanapi(void);
extern void func_WlanAdapterIdentity(void);
extern void func_WlanConnectionRecovery(void);
extern void func_WlanReconnectAfterLostRoam(void);
extern void func_WlanReconnectAfterPeerKick(void);
extern void func_WlanReconnectAfterIncompleteRoam(void);
extern void func_WlanStalledHandshake(void);
extern void func_WlanConnectionEvents(void);
extern void func_WlanProfileXml(void);
extern void func_WlanIfTableChurn(void);
extern void func_WlanAutoSwitch(void);
extern void func_WlanIhvControl(void);
extern void func_WlanProfileKeyMaterial(void);
extern void func_WlanProfilePosition(void);
extern void func_WlanProfileStore(void);
extern void func_WlanReasonStrings(void);
extern void func_WlanScanDetachRace(void);
extern void func_WlanScanUtility(void);
extern void func_WlanServiceSettings(void);

const struct test winetest_testlist[] =
{
    { "wlanapi", func_wlanapi },
    { "WlanAdapterIdentity", func_WlanAdapterIdentity },
    { "WlanConnectionRecovery", func_WlanConnectionRecovery },
    { "WlanReconnectAfterLostRoam", func_WlanReconnectAfterLostRoam },
    { "WlanReconnectAfterPeerKick", func_WlanReconnectAfterPeerKick },
    { "WlanReconnectAfterIncompleteRoam", func_WlanReconnectAfterIncompleteRoam },
    { "WlanStalledHandshake", func_WlanStalledHandshake },
    { "WlanConnectionEvents", func_WlanConnectionEvents },
    { "WlanProfileXml", func_WlanProfileXml },
    { "WlanIfTableChurn", func_WlanIfTableChurn },
    { "WlanAutoSwitch", func_WlanAutoSwitch },
    { "WlanIhvControl", func_WlanIhvControl },
    { "WlanProfileKeyMaterial", func_WlanProfileKeyMaterial },
    { "WlanProfilePosition", func_WlanProfilePosition },
    { "WlanProfileStore", func_WlanProfileStore },
    { "WlanReasonStrings", func_WlanReasonStrings },
    { "WlanScanDetachRace", func_WlanScanDetachRace },
    { "WlanScanUtility", func_WlanScanUtility },
    { "WlanServiceSettings", func_WlanServiceSettings },
    { 0, 0 }
};
