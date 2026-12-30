/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Tests for the network connectivity hints
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <apitest.h>

#define WIN32_NO_STATUS
#define COBJMACROS
#include <winsock2.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <initguid.h>
#include <netlistmgr.h>

static DWORD (WINAPI *pGetHint)(NL_NETWORK_CONNECTIVITY_HINT *);
static DWORD (WINAPI *pGetHintForInterface)(NET_IFINDEX, NL_NETWORK_CONNECTIVITY_HINT *);
static DWORD (WINAPI *pNotify)(PNETWORK_CONNECTIVITY_HINT_CHANGE_CALLBACK, PVOID, BOOLEAN, PHANDLE);

typedef struct _CALLBACK_STATE
{
    HANDLE Event;
    LONG Calls;
    DWORD ThreadId;
    NL_NETWORK_CONNECTIVITY_HINT Hint;
} CALLBACK_STATE;

static void WINAPI Callback(PVOID Context, NL_NETWORK_CONNECTIVITY_HINT Hint)
{
    CALLBACK_STATE *State = Context;

    State->ThreadId = GetCurrentThreadId();
    State->Hint = Hint;
    InterlockedIncrement(&State->Calls);
    SetEvent(State->Event);
}

static void CheckLimits(NL_NETWORK_CONNECTIVITY_HINT *Hint)
{
    ok(Hint->ApproachingDataLimit == FALSE, "ApproachingDataLimit %x\n", Hint->ApproachingDataLimit);
    ok(Hint->OverDataLimit == FALSE, "OverDataLimit %x\n", Hint->OverDataLimit);
    ok(Hint->Roaming == FALSE, "Roaming %x\n", Hint->Roaming);
}

static BOOL CheckInterface(NET_IFINDEX Index, NL_NETWORK_CONNECTIVITY_HINT *Hint)
{
    DWORD Error;

    memset(Hint, 0xCC, sizeof(*Hint));
    Error = pGetHintForInterface(Index, Hint);
    CheckLimits(Hint);
    if (Error == ERROR_SUCCESS)
    {
        ok(Hint->ConnectivityLevel > NetworkConnectivityLevelHintNone, "Level %d\n", Hint->ConnectivityLevel);
        ok(Hint->ConnectivityCost != NetworkConnectivityCostHintUnknown, "Cost %d\n", Hint->ConnectivityCost);
        return TRUE;
    }
    ok_long(Error, ERROR_FILE_NOT_FOUND);
    ok_int(Hint->ConnectivityLevel, NetworkConnectivityLevelHintUnknown);
    ok_int(Hint->ConnectivityCost, NetworkConnectivityCostHintUnknown);
    return FALSE;
}

static void TestInterfaces(NL_NETWORK_CONNECTIVITY_HINT *Aggregate)
{
    NL_NETWORK_CONNECTIVITY_HINT Hint;
    PMIB_IF_TABLE2 Table;
    BOOL Connected, Any = FALSE, Same = FALSE;
    ULONG i;

    ok_long(GetIfTable2(&Table), ERROR_SUCCESS);
    for (i = 0; i < Table->NumEntries; i++)
    {
        winetest_push_context("%lu", Table->Table[i].InterfaceIndex);
        Connected = CheckInterface(Table->Table[i].InterfaceIndex, &Hint);
        if (Table->Table[i].Type == IF_TYPE_SOFTWARE_LOOPBACK || Table->Table[i].OperStatus != IfOperStatusUp)
            ok(!Connected, "Interface is connected\n");
        if (Connected)
        {
            Any = TRUE;
            Same = Same || !memcmp(&Hint, Aggregate, FIELD_OFFSET(NL_NETWORK_CONNECTIVITY_HINT, Roaming) + 1);
        }
        winetest_pop_context();
    }
    FreeMibTable(Table);
    ok(Any == (Aggregate->ConnectivityLevel != NetworkConnectivityLevelHintNone), "Connected %d, level %d\n",
       Any, Aggregate->ConnectivityLevel);
    ok(Same == Any, "No interface has the hint of the machine\n");
    ok(!CheckInterface(0, &Hint), "Interface 0 is connected\n");
    ok(!CheckInterface(0x7FFFFFF, &Hint), "Missing interface is connected\n");
}

static void TestListManager(NL_NETWORK_CONNECTIVITY_HINT *Aggregate)
{
    INetworkListManager *Manager;
    NLM_CONNECTIVITY Connectivity = NLM_CONNECTIVITY_DISCONNECTED;
    HRESULT Status;

    CoInitializeEx(NULL, COINIT_MULTITHREADED);
    Status = CoCreateInstance(&CLSID_NetworkListManager, NULL, CLSCTX_ALL, &IID_INetworkListManager, (PVOID *)&Manager);
    ok_hex(Status, S_OK);
    if (Status == S_OK)
    {
        ok_hex(INetworkListManager_GetConnectivity(Manager, &Connectivity), S_OK);
        if (Connectivity & (NLM_CONNECTIVITY_IPV4_INTERNET | NLM_CONNECTIVITY_IPV6_INTERNET))
            ok_int(Aggregate->ConnectivityLevel, NetworkConnectivityLevelHintInternetAccess);
        else
            ok(Aggregate->ConnectivityLevel != NetworkConnectivityLevelHintInternetAccess, "Internet access\n");
        if (Connectivity == NLM_CONNECTIVITY_DISCONNECTED)
            ok_int(Aggregate->ConnectivityLevel, NetworkConnectivityLevelHintNone);
        INetworkListManager_Release(Manager);
    }
    CoUninitialize();
}

static void TestNotification(NL_NETWORK_CONNECTIVITY_HINT *Aggregate)
{
    CALLBACK_STATE State;
    HANDLE Handle;

    ZeroMemory(&State, sizeof(State));
    State.Event = CreateEventW(NULL, FALSE, FALSE, NULL);

    Handle = (HANDLE)(ULONG_PTR)0x1234;
    ok_long(pNotify(Callback, &State, FALSE, &Handle), ERROR_SUCCESS);
    ok(Handle != NULL && Handle != (HANDLE)(ULONG_PTR)0x1234, "Handle %p\n", Handle);
    ok_long(CancelMibChangeNotify2(Handle), ERROR_SUCCESS);
    ok_long(State.Calls, 0);

    ok_long(pNotify(Callback, &State, TRUE, &Handle), ERROR_SUCCESS);
    WaitForSingleObject(State.Event, INFINITE);
    ok_long(CancelMibChangeNotify2(Handle), ERROR_SUCCESS);
    ok_long(State.Calls, 1);
    ok(State.ThreadId != GetCurrentThreadId(), "Callback ran on the calling thread\n");
    ok_int(State.Hint.ConnectivityLevel, Aggregate->ConnectivityLevel);
    ok_int(State.Hint.ConnectivityCost, Aggregate->ConnectivityCost);
    CheckLimits(&State.Hint);

    Handle = NULL;
    ok_long(pNotify(NULL, NULL, FALSE, &Handle), ERROR_SUCCESS);
    ok(Handle != NULL, "No handle\n");
    ok_long(CancelMibChangeNotify2(Handle), ERROR_SUCCESS);
    CloseHandle(State.Event);
}

START_TEST(NetworkConnectivityHint)
{
    HMODULE Module = GetModuleHandleW(L"iphlpapi.dll");
    NL_NETWORK_CONNECTIVITY_HINT Hint;

    pGetHint = (PVOID)GetProcAddress(Module, "GetNetworkConnectivityHint");
    pGetHintForInterface = (PVOID)GetProcAddress(Module, "GetNetworkConnectivityHintForInterface");
    pNotify = (PVOID)GetProcAddress(Module, "NotifyNetworkConnectivityHintChange");
    ok(pGetHint != NULL, "GetNetworkConnectivityHint is not exported\n");
    ok(pGetHintForInterface != NULL, "GetNetworkConnectivityHintForInterface is not exported\n");
    ok(pNotify != NULL, "NotifyNetworkConnectivityHintChange is not exported\n");
    if (!pGetHint || !pGetHintForInterface || !pNotify)
        return;

    memset(&Hint, 0xCC, sizeof(Hint));
    ok_long(pGetHint(&Hint), ERROR_SUCCESS);
    trace("level %d, cost %d\n", Hint.ConnectivityLevel, Hint.ConnectivityCost);
    CheckLimits(&Hint);
    ok(Hint.ConnectivityLevel >= NetworkConnectivityLevelHintNone, "Level %d\n", Hint.ConnectivityLevel);
    ok((Hint.ConnectivityLevel == NetworkConnectivityLevelHintNone) == (Hint.ConnectivityCost == NetworkConnectivityCostHintUnknown),
       "Level %d, cost %d\n", Hint.ConnectivityLevel, Hint.ConnectivityCost);

    TestInterfaces(&Hint);
    TestListManager(&Hint);
    TestNotification(&Hint);
}
