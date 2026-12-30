/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Setup programs open the firewall for their program with the interfaces of Windows XP
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define COBJMACROS
#include <apitest.h>
#include <stdio.h>
#include <initguid.h>
#include <ole2.h>
#include <netfw.h>

#define NOT_FOUND HRESULT_FROM_WIN32(ERROR_FILE_NOT_FOUND)
#define DENIED HRESULT_FROM_WIN32(ERROR_ACCESS_DENIED)

static const WCHAR RulesKey[] =
    L"SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules";
static WCHAR Program[MAX_PATH];
static BOOL MayWrite;

static HRESULT
WithString(HRESULT (STDMETHODCALLTYPE *Put)(void *, BSTR), void *Object, PCWSTR Text)
{
    BSTR String = SysAllocString(Text);
    HRESULT hr = Put(Object, String);

    SysFreeString(String);
    return hr;
}
#define PutString(Object, Method, Text) WithString((void *)(Object)->lpVtbl->Method, Object, Text)

static void
CheckString_(ULONG Line, HRESULT (STDMETHODCALLTYPE *Get)(void *, BSTR *), void *Object, PCWSTR Expected)
{
    BSTR Value = NULL;
    HRESULT hr = Get(Object, &Value);

    ok_(__FILE__, Line)(hr == S_OK && (Expected ? Value && !lstrcmpiW(Value, Expected) : !Value),
                        "0x%lx %s, expected %s\n", hr, wine_dbgstr_w(Value), wine_dbgstr_w(Expected));
    SysFreeString(Value);
}
#define CheckString(Object, Method, Expected) CheckString_(__LINE__, (void *)(Object)->lpVtbl->Method, Object, Expected)

static void
CheckApp_(ULONG Line, INetFwAuthorizedApplication *App, PCWSTR Name, PCWSTR Image, NET_FW_SCOPE Scope,
          PCWSTR Addresses, VARIANT_BOOL Enabled)
{
    NET_FW_IP_VERSION Version = 99;
    NET_FW_SCOPE GotScope = 99;
    VARIANT_BOOL GotEnabled = 99;

    CheckString_(Line, (void *)App->lpVtbl->get_Name, App, Name);
    CheckString_(Line, (void *)App->lpVtbl->get_ProcessImageFileName, App, Image);
    CheckString_(Line, (void *)App->lpVtbl->get_RemoteAddresses, App, Addresses);
    INetFwAuthorizedApplication_get_IpVersion(App, &Version);
    INetFwAuthorizedApplication_get_Scope(App, &GotScope);
    INetFwAuthorizedApplication_get_Enabled(App, &GotEnabled);
    ok_(__FILE__, Line)(Version == NET_FW_IP_VERSION_ANY, "Version %d\n", Version);
    ok_(__FILE__, Line)(GotScope == Scope, "Scope %d\n", GotScope);
    ok_(__FILE__, Line)(GotEnabled == Enabled, "Enabled %d\n", GotEnabled);
}
#define CheckApp(App, Name, Image, Scope, Addresses, Enabled) \
    CheckApp_(__LINE__, App, Name, Image, Scope, Addresses, Enabled)

static INetFwAuthorizedApplication *
NewApp(void)
{
    INetFwAuthorizedApplication *App = NULL;

    ok_hr(CoCreateInstance(&CLSID_NetFwAuthorizedApplication, NULL, CLSCTX_INPROC_SERVER,
                           &IID_INetFwAuthorizedApplication, (void **)&App), S_OK);
    return App;
}

static void
TestApp(void)
{
    INetFwAuthorizedApplication *App = NewApp();

    if (!App)
        return;
    CheckApp(App, NULL, NULL, NET_FW_SCOPE_ALL, L"*", VARIANT_TRUE);
    ok_hr(PutString(App, put_ProcessImageFileName, L"C:\\nosuch.exe"), NOT_FOUND);
    CheckString(App, get_ProcessImageFileName, NULL);
    ok_hr(PutString(App, put_ProcessImageFileName, Program), S_OK);
    ok_hr(PutString(App, put_Name, L"A|B"), S_OK);
    ok_hr(PutString(App, put_Name, L""), E_INVALIDARG);
    ok_hr(PutString(App, put_Name, L"Good"), S_OK);
    ok_hr(INetFwAuthorizedApplication_put_Scope(App, NET_FW_SCOPE_CUSTOM), E_INVALIDARG);
    ok_hr(INetFwAuthorizedApplication_put_Scope(App, NET_FW_SCOPE_LOCAL_SUBNET), S_OK);
    ok_hr(INetFwAuthorizedApplication_put_IpVersion(App, NET_FW_IP_VERSION_V4), E_NOTIMPL);
    CheckApp(App, L"Good", Program, NET_FW_SCOPE_LOCAL_SUBNET, L"LocalSubnet", VARIANT_TRUE);
    ok_hr(PutString(App, put_RemoteAddresses, L"10.0.0.1,LocalSubnet"), S_OK);
    CheckApp(App, L"Good", Program, NET_FW_SCOPE_CUSTOM, L"LocalSubnet,10.0.0.1/255.255.255.255", VARIANT_TRUE);
    ok_hr(PutString(App, put_RemoteAddresses, L"nonsense"), E_INVALIDARG);
    ok_hr(PutString(App, put_RemoteAddresses, L"*"), S_OK);
    ok_hr(INetFwAuthorizedApplication_put_Enabled(App, VARIANT_FALSE), S_OK);
    CheckApp(App, L"Good", Program, NET_FW_SCOPE_ALL, L"*", VARIANT_FALSE);
    INetFwAuthorizedApplication_Release(App);
}

static void
TestPort(void)
{
    INetFwOpenPort *Port = NULL;
    NET_FW_IP_PROTOCOL Protocol = 99;
    VARIANT_BOOL Flag = 99;
    LONG Number = 99;

    ok_hr(CoCreateInstance(&CLSID_NetFwOpenPort, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwOpenPort, (void **)&Port), S_OK);
    if (!Port)
        return;
    CheckString(Port, get_Name, NULL);
    CheckString(Port, get_RemoteAddresses, L"*");
    ok_hr(INetFwOpenPort_get_Protocol(Port, &Protocol), S_OK);
    ok_hr(INetFwOpenPort_get_Port(Port, &Number), S_OK);
    ok_hr(INetFwOpenPort_get_BuiltIn(Port, &Flag), S_OK);
    ok(Protocol == NET_FW_IP_PROTOCOL_TCP && Number == 0 && Flag == VARIANT_FALSE, "%d %ld %d\n", Protocol, Number, Flag);
    ok_hr(INetFwOpenPort_put_Port(Port, 0), S_OK);
    ok_hr(INetFwOpenPort_put_Port(Port, 65536), E_INVALIDARG);
    ok_hr(INetFwOpenPort_put_Port(Port, -1), E_INVALIDARG);
    ok_hr(INetFwOpenPort_put_Port(Port, 5555), S_OK);
    ok_hr(INetFwOpenPort_put_Protocol(Port, 256), E_INVALIDARG);
    ok_hr(INetFwOpenPort_put_Protocol(Port, 1), E_INVALIDARG);
    ok_hr(INetFwOpenPort_put_Protocol(Port, NET_FW_IP_PROTOCOL_UDP), S_OK);
    ok_hr(PutString(Port, put_Name, L"Port"), S_OK);
    ok_hr(INetFwOpenPort_get_Port(Port, &Number), S_OK);
    ok_hr(INetFwOpenPort_get_Protocol(Port, &Protocol), S_OK);
    ok(Protocol == NET_FW_IP_PROTOCOL_UDP && Number == 5555, "%d %ld\n", Protocol, Number);
    CheckString(Port, get_Name, L"Port");
    INetFwOpenPort_Release(Port);
}

static void
TestManager(INetFwMgr *Manager, INetFwPolicy *Policy)
{
    static const HRESULT Results[] = { E_INVALIDARG, S_OK, S_OK, S_OK, E_INVALIDARG };
    NET_FW_PROFILE_TYPE Current = 99, Type;
    VARIANT Allowed, Restricted;
    INetFwProfile *Profile;
    LONG Index;

    ok_hr(INetFwMgr_get_CurrentProfileType(Manager, &Current), S_OK);
    ok(Current == NET_FW_PROFILE_STANDARD || Current == NET_FW_PROFILE_DOMAIN, "Current profile %d\n", Current);
    for (Index = -1; Index < 4; Index++)
    {
        Profile = NULL;
        ok_hr(INetFwPolicy_GetProfileByType(Policy, Index, &Profile), Results[Index + 1]);
        if (!Profile)
            continue;
        Type = 99;
        ok_hr(INetFwProfile_get_Type(Profile, &Type), S_OK);
        ok(Type == (Index == NET_FW_PROFILE_CURRENT ? Current : Index), "Type %d of %ld\n", Type, Index);
        INetFwProfile_Release(Profile);
    }
    VariantInit(&Allowed);
    VariantInit(&Restricted);
    ok_hr(INetFwMgr_IsPortAllowed(Manager, NULL, NET_FW_IP_VERSION_V4, 4444, NULL, NET_FW_IP_PROTOCOL_TCP, &Allowed,
                                  &Restricted), S_OK);
    ok(V_VT(&Allowed) == VT_BOOL && V_BOOL(&Allowed) == VARIANT_TRUE, "%d %d\n", V_VT(&Allowed), V_BOOL(&Allowed));
    ok(V_VT(&Restricted) == VT_BOOL && !V_BOOL(&Restricted), "%d %d\n", V_VT(&Restricted), V_BOOL(&Restricted));
    ok_hr(INetFwMgr_IsIcmpTypeAllowed(Manager, NET_FW_IP_VERSION_V4, NULL, 3, &Allowed, &Restricted), S_OK);
    ok(V_VT(&Allowed) == VT_BOOL && !V_BOOL(&Allowed), "%d %d\n", V_VT(&Allowed), V_BOOL(&Allowed));
}

static void
CheckServicePorts(INetFwService *Service, NET_FW_SERVICE_TYPE Type)
{
    static const struct { NET_FW_SERVICE_TYPE Type; NET_FW_IP_PROTOCOL Protocol; LONG Port; PCWSTR Name; } Expected[] =
    {
        { NET_FW_SERVICE_FILE_AND_PRINT, NET_FW_IP_PROTOCOL_TCP, 139, L"File and Printer Sharing (NB-Session-In)" },
        { NET_FW_SERVICE_FILE_AND_PRINT, NET_FW_IP_PROTOCOL_TCP, 445, L"File and Printer Sharing (SMB-In)" },
        { NET_FW_SERVICE_FILE_AND_PRINT, NET_FW_IP_PROTOCOL_UDP, 137, L"File and Printer Sharing (NB-Name-In)" },
        { NET_FW_SERVICE_FILE_AND_PRINT, NET_FW_IP_PROTOCOL_UDP, 138, L"File and Printer Sharing (NB-Datagram-In)" },
        { NET_FW_SERVICE_UPNP, NET_FW_IP_PROTOCOL_TCP, 2869, L"Network Discovery (UPnP-In)" },
        { NET_FW_SERVICE_UPNP, NET_FW_IP_PROTOCOL_UDP, 1900, L"Network Discovery (SSDP-In)" },
        { NET_FW_SERVICE_REMOTE_DESKTOP, NET_FW_IP_PROTOCOL_TCP, 3389, L"Remote Desktop - User Mode (TCP-In)" },
        { NET_FW_SERVICE_REMOTE_DESKTOP, NET_FW_IP_PROTOCOL_UDP, 3389, L"Remote Desktop - User Mode (UDP-In)" },
    };
    INetFwOpenPorts *Ports = NULL;
    LONG Count = 99, Total = 0;
    INetFwOpenPort *Port;
    ULONG Index;

    ok_hr(INetFwService_get_GloballyOpenPorts(Service, &Ports), S_OK);
    if (!Ports)
        return;
    for (Index = 0; Index < RTL_NUMBER_OF(Expected); Index++)
    {
        if (Expected[Index].Type != Type)
            continue;
        Total++;
        Port = NULL;
        ok_hr(INetFwOpenPorts_Item(Ports, Expected[Index].Port, Expected[Index].Protocol, &Port), S_OK);
        if (Port)
        {
            VARIANT_BOOL BuiltIn = 99;

            CheckString(Port, get_RemoteAddresses, Type == NET_FW_SERVICE_REMOTE_DESKTOP ? L"*" : L"LocalSubnet");
            INetFwOpenPort_get_BuiltIn(Port, &BuiltIn);
            ok(BuiltIn == VARIANT_TRUE, "Built in %d\n", BuiltIn);
            CheckString(Port, get_Name, Expected[Index].Name);
            INetFwOpenPort_Release(Port);
        }
    }
    ok_hr(INetFwOpenPorts_get_Count(Ports, &Count), S_OK);
    ok(Count == Total, "Service %d has %ld ports\n", Type, Count);
    INetFwOpenPorts_Release(Ports);
}

static void
TestSettings(INetFwProfile *Profile)
{
    static const PCWSTR Names[] = { L"File and Printer Sharing", L"Network Discovery", L"Remote Desktop" };
    INetFwRemoteAdminSettings *Admin = NULL;
    INetFwIcmpSettings *Icmp = NULL;
    INetFwServices *Services = NULL;
    INetFwService *Service;
    VARIANT_BOOL Flag = 99;
    NET_FW_SERVICE_TYPE Type;
    LONG Count = 99, Index;

    ok_hr(INetFwProfile_get_FirewallEnabled(Profile, &Flag), S_OK);
    ok(Flag == VARIANT_TRUE, "The firewall is off: %d\n", Flag);
    ok_hr(INetFwProfile_get_ExceptionsNotAllowed(Profile, &Flag), S_OK);
    ok(Flag == VARIANT_FALSE, "Exceptions are not allowed: %d\n", Flag);
    ok_hr(INetFwProfile_get_NotificationsDisabled(Profile, &Flag), S_OK);
    ok(Flag == VARIANT_FALSE, "Notifications are disabled: %d\n", Flag);
    ok_hr(INetFwProfile_put_FirewallEnabled(Profile, VARIANT_TRUE), MayWrite ? S_OK : DENIED);
    ok_hr(INetFwProfile_get_RemoteAdminSettings(Profile, &Admin), S_OK);
    if (Admin)
    {
        ok_hr(INetFwRemoteAdminSettings_get_Enabled(Admin, &Flag), S_OK);
        ok(Flag == VARIANT_FALSE, "Remote administration is on\n");
        INetFwRemoteAdminSettings_Release(Admin);
    }
    ok_hr(INetFwProfile_get_IcmpSettings(Profile, &Icmp), S_OK);
    if (Icmp)
    {
        ok_hr(INetFwIcmpSettings_get_AllowInboundEchoRequest(Icmp, &Flag), S_OK);
        ok(Flag == VARIANT_FALSE, "Echo requests are allowed\n");
        ok_hr(INetFwIcmpSettings_put_AllowInboundEchoRequest(Icmp, VARIANT_FALSE), S_OK);
        INetFwIcmpSettings_Release(Icmp);
    }
    ok_hr(INetFwProfile_get_Services(Profile, &Services), S_OK);
    if (!Services)
        return;
    ok_hr(INetFwServices_get_Count(Services, &Count), S_OK);
    ok(Count == 3, "%ld services\n", Count);
    for (Index = 0; Index < 4; Index++)
    {
        Service = NULL;
        ok_hr(INetFwServices_Item(Services, Index, &Service), Index < 3 ? S_OK : NOT_FOUND);
        if (!Service)
            continue;
        CheckString(Service, get_Name, Names[Index]);
        CheckString(Service, get_RemoteAddresses, Index == NET_FW_SERVICE_REMOTE_DESKTOP ? L"*" : L"LocalSubnet");
        Type = 99;
        ok_hr(INetFwService_get_Type(Service, &Type), S_OK);
        ok(Type == Index, "Type %d\n", Type);
        CheckServicePorts(Service, Index);
        INetFwService_Release(Service);
    }
    INetFwServices_Release(Services);
}

static ULONG
CountStoredRules(PCWSTR Text)
{
    static WCHAR Name[16384], Data[4096];
    DWORD Index, NameLength, Size;
    ULONG Found = 0;
    HKEY Key;

    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, RulesKey, 0, KEY_QUERY_VALUE, &Key))
        return 0;
    for (Index = 0; ; Index++)
    {
        NameLength = RTL_NUMBER_OF(Name);
        Size = sizeof(Data);
        ZeroMemory(Data, sizeof(Data));
        if (RegEnumValueW(Key, Index, Name, &NameLength, NULL, NULL, (BYTE *)Data, &Size) == ERROR_NO_MORE_ITEMS)
            break;
        Found += wcsstr(Data, Text) != NULL;
    }
    RegCloseKey(Key);
    return Found;
}

static void
SetStoredRule(PCWSTR Name, PCWSTR Format)
{
    WCHAR Text[1024];

    if (!Format)
    {
        RegDeleteKeyValueW(HKEY_LOCAL_MACHINE, RulesKey, Name);
        return;
    }
    _snwprintf(Text, RTL_NUMBER_OF(Text), Format, Program);
    ok(!RegSetKeyValueW(HKEY_LOCAL_MACHINE, RulesKey, Name, REG_SZ, Text, (lstrlenW(Text) + 1) * sizeof(WCHAR)),
       "Cannot write a rule\n");
}

static ULONG
CountEnumerated(INetFwAuthorizedApplications *Apps)
{
    INetFwAuthorizedApplication *App;
    IUnknown *Unknown = NULL;
    IEnumVARIANT *Enum = NULL;
    ULONG Fetched, Found = 0;
    VARIANT Item;
    BSTR Image;

    ok_hr(INetFwAuthorizedApplications_get__NewEnum(Apps, &Unknown), S_OK);
    if (!Unknown)
        return 0;
    ok_hr(IUnknown_QueryInterface(Unknown, &IID_IEnumVARIANT, (void **)&Enum), S_OK);
    IUnknown_Release(Unknown);
    while (Enum && IEnumVARIANT_Next(Enum, 1, &Item, &Fetched) == S_OK)
    {
        ok(V_VT(&Item) == VT_DISPATCH, "Type %d\n", V_VT(&Item));
        ok_hr(IDispatch_QueryInterface(V_DISPATCH(&Item), &IID_INetFwAuthorizedApplication, (void **)&App), S_OK);
        INetFwAuthorizedApplication_get_ProcessImageFileName(App, &Image);
        Found += Image && !lstrcmpiW(Image, Program);
        SysFreeString(Image);
        INetFwAuthorizedApplication_Release(App);
        VariantClear(&Item);
    }
    if (Enum)
        IEnumVARIANT_Release(Enum);
    return Found;
}

static void
TestApps(INetFwProfile *Profile)
{
    INetFwAuthorizedApplications *Apps = NULL;
    INetFwAuthorizedApplication *App, *Item = NULL;
    BSTR Path = SysAllocString(Program), Missing = SysAllocString(L"C:\\no\\such.exe"), Empty = SysAllocString(L"");
    WCHAR Tcp[MAX_PATH + 64], Udp[MAX_PATH + 64];
    LONG Before = 99, After = 99;

    ok_hr(INetFwProfile_get_AuthorizedApplications(Profile, &Apps), S_OK);
    if (!Apps)
        return;
    ok_hr(INetFwAuthorizedApplications_Item(Apps, Missing, &Item), NOT_FOUND);
    ok_hr(INetFwAuthorizedApplications_Item(Apps, Empty, &Item), E_INVALIDARG);
    ok_hr(INetFwAuthorizedApplications_Item(Apps, NULL, &Item), E_INVALIDARG);
    ok_hr(INetFwAuthorizedApplications_Remove(Apps, Missing), MayWrite ? S_OK : DENIED);

    App = NewApp();
    ok_hr(PutString(App, put_Name, L"NoPath"), S_OK);
    ok_hr(INetFwAuthorizedApplications_Add(Apps, App), E_UNEXPECTED);
    INetFwAuthorizedApplication_Release(App);
    App = NewApp();
    ok_hr(PutString(App, put_ProcessImageFileName, Program), S_OK);
    ok_hr(INetFwAuthorizedApplications_Add(Apps, App), E_POINTER);
    ok_hr(PutString(App, put_Name, L"LegacyTest"), S_OK);

    if (!MayWrite)
    {
        ok_hr(INetFwAuthorizedApplications_Add(Apps, App), E_UNEXPECTED);
        ok_hr(INetFwAuthorizedApplications_Item(Apps, Path, &Item), NOT_FOUND);
        ok(!CountStoredRules(L"LegacyTest"), "A rule was added without the right to do it\n");
        ok_hr(INetFwAuthorizedApplications_Remove(Apps, Path), DENIED);
        skip("Not an administrator\n");
        goto Done;
    }

    /* The rules the firewall made when the program first listened */
    _snwprintf(Tcp, RTL_NUMBER_OF(Tcp), L"TCP Query User{1F5AD532-A667-475C-BB92-D0E80F934B74}%s", Program);
    _snwprintf(Udp, RTL_NUMBER_OF(Udp), L"UDP Query User{C72FEEFC-192D-4814-921F-9B6198E13597}%s", Program);
    INetFwAuthorizedApplications_Remove(Apps, Path);
    ok_hr(INetFwAuthorizedApplications_get_Count(Apps, &Before), S_OK);
    SetStoredRule(Tcp, L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=6|App=%s|Name=blocked|Desc=blocked|");
    SetStoredRule(Udp, L"v2.10|Action=Block|Active=TRUE|Dir=In|Protocol=17|App=%s|Name=blocked|Desc=blocked|");
    ok_hr(INetFwAuthorizedApplications_Item(Apps, Path, &Item), S_OK);
    if (Item)
    {
        CheckApp(Item, L"blocked", Program, NET_FW_SCOPE_ALL, L"*", VARIANT_FALSE);
        INetFwAuthorizedApplication_Release(Item);
        Item = NULL;
    }
    ok(CountEnumerated(Apps) == 1, "The program is not listed once\n");

    ok_hr(INetFwAuthorizedApplications_Add(Apps, App), S_OK);
    ok_hr(INetFwAuthorizedApplications_get_Count(Apps, &After), S_OK);
    ok(After == Before + 1, "%ld programs, then %ld\n", Before, After);
    ok(CountStoredRules(L"Name=LegacyTest|") == 2, "%lu rules were added\n", CountStoredRules(L"Name=LegacyTest|"));
    ok(!CountStoredRules(L"Name=blocked|"), "The program is still blocked\n");
    ok_hr(INetFwAuthorizedApplications_Item(Apps, Path, &Item), S_OK);
    if (Item)
    {
        CheckApp(Item, L"LegacyTest", Program, NET_FW_SCOPE_ALL, L"*", VARIANT_TRUE);
        ok_hr(INetFwAuthorizedApplication_put_Scope(Item, NET_FW_SCOPE_LOCAL_SUBNET), S_OK);
        ok_hr(INetFwAuthorizedApplication_put_Enabled(Item, VARIANT_FALSE), S_OK);
        INetFwAuthorizedApplication_Release(Item);
        Item = NULL;
        ok(CountStoredRules(L"|RA4=LocalSubnet|RA6=LocalSubnet|") >= 2, "The scope was not stored\n");
        ok_hr(INetFwAuthorizedApplications_Item(Apps, Path, &Item), S_OK);
        CheckApp(Item, L"LegacyTest", Program, NET_FW_SCOPE_LOCAL_SUBNET, L"LocalSubnet", VARIANT_FALSE);
        INetFwAuthorizedApplication_Release(Item);
    }
    ok_hr(INetFwAuthorizedApplications_Remove(Apps, Path), S_OK);
    ok_hr(INetFwAuthorizedApplications_Item(Apps, Path, &Item), NOT_FOUND);
    ok(!CountStoredRules(L"Name=LegacyTest|"), "The rules are still there\n");
    SetStoredRule(Tcp, NULL);
    SetStoredRule(Udp, NULL);

Done:
    INetFwAuthorizedApplication_Release(App);
    INetFwAuthorizedApplications_Release(Apps);
    SysFreeString(Path);
    SysFreeString(Missing);
    SysFreeString(Empty);
}

static void
TestPorts(INetFwProfile *Profile)
{
    INetFwOpenPorts *Ports = NULL;
    INetFwOpenPort *Port = NULL, *Item = NULL;

    ok_hr(INetFwProfile_get_GloballyOpenPorts(Profile, &Ports), S_OK);
    if (!Ports)
        return;
    ok_hr(INetFwOpenPorts_Item(Ports, 12345, NET_FW_IP_PROTOCOL_TCP, &Item), NOT_FOUND);
    ok_hr(INetFwOpenPorts_Item(Ports, 0, NET_FW_IP_PROTOCOL_TCP, &Item), NOT_FOUND);
    ok_hr(INetFwOpenPorts_Item(Ports, 70000, NET_FW_IP_PROTOCOL_TCP, &Item), E_INVALIDARG);
    ok_hr(INetFwOpenPorts_Item(Ports, 80, 256, &Item), E_INVALIDARG);
    ok_hr(INetFwOpenPorts_Remove(Ports, 12345, NET_FW_IP_PROTOCOL_TCP), MayWrite ? S_OK : DENIED);
    CoCreateInstance(&CLSID_NetFwOpenPort, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwOpenPort, (void **)&Port);
    if (Port)
    {
        INetFwOpenPort_put_Port(Port, 12345);
        INetFwOpenPort_put_Protocol(Port, NET_FW_IP_PROTOCOL_UDP);
        PutString(Port, put_Name, L"LegacyPort");
        ok_hr(INetFwOpenPorts_Add(Ports, Port), S_OK);
        ok_hr(INetFwOpenPorts_Item(Ports, 12345, NET_FW_IP_PROTOCOL_UDP, &Item), MayWrite ? S_OK : NOT_FOUND);
        if (Item)
        {
            CheckString(Item, get_Name, L"LegacyPort");
            INetFwOpenPort_Release(Item);
        }
        ok(CountStoredRules(L"Protocol=17|") >= !!MayWrite, "No rule was added\n");
        ok_hr(INetFwOpenPorts_Remove(Ports, 12345, NET_FW_IP_PROTOCOL_UDP), MayWrite ? S_OK : DENIED);
        ok_hr(INetFwOpenPorts_Item(Ports, 12345, NET_FW_IP_PROTOCOL_UDP, &Item), NOT_FOUND);
        INetFwOpenPort_Release(Port);
    }
    INetFwOpenPorts_Release(Ports);
}

static void
TestPolicy2(void)
{
    INetFwServiceRestriction *Restriction = NULL;
    BSTR Service = SysAllocString(L"dnscache"), Missing = SysAllocString(L"nosuch"), Image = SysAllocString(L"C:\\a.exe");
    NET_FW_MODIFY_STATE State = 99;
    NET_FW_ACTION Action = 99;
    INetFwPolicy2 *Policy = NULL;
    VARIANT_BOOL Flag = 99;
    VARIANT Interfaces;

    ok_hr(CoCreateInstance(&CLSID_NetFwPolicy2, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwPolicy2, (void **)&Policy), S_OK);
    if (!Policy)
        return;
    VariantInit(&Interfaces);
    ok_hr(INetFwPolicy2_get_ExcludedInterfaces(Policy, NET_FW_PROFILE2_PUBLIC, &Interfaces), S_OK);
    ok(V_VT(&Interfaces) == VT_EMPTY, "Type %d\n", V_VT(&Interfaces));
    ok_hr(INetFwPolicy2_get_LocalPolicyModifyState(Policy, &State), S_OK);
    ok(State == NET_FW_MODIFY_STATE_OK, "State %d\n", State);
    ok_hr(INetFwPolicy2_get_DefaultInboundAction(Policy, NET_FW_PROFILE2_PUBLIC, &Action), S_OK);
    ok(Action == NET_FW_ACTION_BLOCK, "Default inbound action %d\n", Action);
    ok_hr(INetFwPolicy2_get_DefaultOutboundAction(Policy, NET_FW_PROFILE2_PUBLIC, &Action), S_OK);
    ok(Action == NET_FW_ACTION_ALLOW, "Default outbound action %d\n", Action);
    ok_hr(INetFwPolicy2_get_ServiceRestriction(Policy, &Restriction), S_OK);
    if (Restriction)
    {
        ok_hr(INetFwServiceRestriction_ServiceRestricted(Restriction, Service, Image, &Flag), S_OK);
        ok(Flag == VARIANT_FALSE, "Restricted %d\n", Flag);
        ok_hr(INetFwServiceRestriction_ServiceRestricted(Restriction, Missing, Image, &Flag),
              HRESULT_FROM_WIN32(ERROR_SERVICE_DOES_NOT_EXIST));
        INetFwServiceRestriction_Release(Restriction);
    }
    INetFwPolicy2_Release(Policy);
    SysFreeString(Service);
    SysFreeString(Missing);
    SysFreeString(Image);
}

START_TEST(FirewallLegacy)
{
    INetFwPolicy *Policy = NULL;
    INetFwProfile *Profile = NULL;
    INetFwMgr *Manager = NULL;
    HKEY Key;

    GetModuleFileNameW(NULL, Program, RTL_NUMBER_OF(Program));
    MayWrite = !RegOpenKeyExW(HKEY_LOCAL_MACHINE, RulesKey, 0, KEY_SET_VALUE, &Key);
    if (MayWrite)
        RegCloseKey(Key);
    CoInitialize(NULL);
    TestApp();
    TestPort();
    ok_hr(CoCreateInstance(&CLSID_NetFwMgr, NULL, CLSCTX_INPROC_SERVER, &IID_INetFwMgr, (void **)&Manager), S_OK);
    if (Manager)
        ok_hr(INetFwMgr_get_LocalPolicy(Manager, &Policy), S_OK);
    if (Policy)
    {
        TestManager(Manager, Policy);
        ok_hr(INetFwPolicy_get_CurrentProfile(Policy, &Profile), S_OK);
        if (Profile)
        {
            TestSettings(Profile);
            TestApps(Profile);
            TestPorts(Profile);
            INetFwProfile_Release(Profile);
        }
        INetFwPolicy_Release(Policy);
    }
    if (Manager)
        INetFwMgr_Release(Manager);
    TestPolicy2();
    CoUninitialize();
}
