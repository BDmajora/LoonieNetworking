/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Reaching the service
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasapi32.h"

#define NDEBUG
#include <debug.h>

#define START_TIME 30000

HINSTANCE Instance;

void __RPC_FAR * __RPC_USER
MIDL_user_allocate(SIZE_T Size)
{
    return HeapAlloc(GetProcessHeap(), 0, Size);
}

void __RPC_USER
MIDL_user_free(void __RPC_FAR *Pointer)
{
    HeapFree(GetProcessHeap(), 0, Pointer);
}

static
DWORD
FindService(
    _In_ BOOL Start,
    _Out_ BOOL *Runs)
{
    SC_HANDLE Manager, Service;
    ULONGLONG Deadline = GetTickCount64() + START_TIME;
    SERVICE_STATUS Status;
    DWORD Error = NO_ERROR;

    *Runs = FALSE;
    Manager = OpenSCManagerW(NULL, NULL, SC_MANAGER_CONNECT);
    if (!Manager)
        return GetLastError();
    Service = OpenServiceW(Manager, L"RasMan", SERVICE_QUERY_STATUS | (Start ? SERVICE_START : 0));
    if (!Service)
    {
        Error = GetLastError();
        CloseServiceHandle(Manager);
        return Error;
    }
    for (;;)
    {
        if (!QueryServiceStatus(Service, &Status))
        {
            Error = GetLastError();
            break;
        }
        if (Status.dwCurrentState == SERVICE_RUNNING)
        {
            *Runs = TRUE;
            break;
        }
        if (!Start)
            break;
        if (GetTickCount64() > Deadline)
        {
            Error = ERROR_SERVICE_REQUEST_TIMEOUT;
            break;
        }
        if (Status.dwCurrentState == SERVICE_STOPPED && !StartServiceW(Service, 0, NULL) &&
            GetLastError() != ERROR_SERVICE_ALREADY_RUNNING)
        {
            Error = GetLastError();
            break;
        }
        Sleep(20);
    }
    CloseServiceHandle(Service);
    CloseServiceHandle(Manager);
    return Error;
}

/* While the service does not run there are no connections, and asking for them is no reason to start it */
BOOL
ClientServiceRuns(VOID)
{
    BOOL Runs;

    return FindService(FALSE, &Runs) == NO_ERROR && Runs;
}

DWORD
ClientBind(
    handle_t *Binding)
{
    RPC_WSTR Text;
    DWORD Error;
    BOOL Runs;

    Error = FindService(TRUE, &Runs);
    if (Error != NO_ERROR)
    {
        DPRINT1("The service could not be started: %lu\n", Error);
        return ERROR_RASMAN_CANNOT_INITIALIZE;
    }
    Error = RpcStringBindingComposeW(NULL, RASRPC_PROTSEQ, NULL, RASRPC_ENDPOINT, NULL, &Text);
    if (Error == RPC_S_OK)
    {
        Error = RpcBindingFromStringBindingW(Text, Binding);
        RpcStringFreeW(&Text);
    }
    return Error;
}

BOOL
WINAPI
DllMain(
    HINSTANCE Module,
    DWORD Reason,
    PVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
    {
        Instance = Module;
        DisableThreadLibraryCalls(Module);
    }
    return TRUE;
}
