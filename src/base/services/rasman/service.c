/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The service and the calls of rasapi32.dll
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

static SERVICE_STATUS_HANDLE StatusHandle;
static SERVICE_STATUS ServiceStatus = {SERVICE_WIN32_SHARE_PROCESS};
static HANDLE StopEvent;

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

typedef struct
{
    PTOKEN_USER User;
    LUID LogonId;
    BOOL Administrator;
} CALLER;

static
DWORD
GetCaller(
    _In_ handle_t Binding,
    _Out_ CALLER *Caller)
{
    SID_IDENTIFIER_AUTHORITY Authority = {SECURITY_NT_AUTHORITY};
    TOKEN_STATISTICS Statistics;
    PSID Administrators;
    DWORD Error, Size = 0;
    HANDLE Token;

    RtlZeroMemory(Caller, sizeof(*Caller));
    Error = RpcImpersonateClient(Binding);
    if (Error != RPC_S_OK)
        return Error;
    if (!OpenThreadToken(GetCurrentThread(), TOKEN_QUERY, TRUE, &Token))
    {
        Error = GetLastError();
        RpcRevertToSelfEx(Binding);
        return Error;
    }
    if (AllocateAndInitializeSid(&Authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS, 0, 0, 0, 0, 0, 0, &Administrators))
    {
        CheckTokenMembership(Token, Administrators, &Caller->Administrator);
        FreeSid(Administrators);
    }
    RpcRevertToSelfEx(Binding);

    GetTokenInformation(Token, TokenUser, NULL, 0, &Size);
    Caller->User = malloc(Size);
    if (!Caller->User)
        Error = ERROR_NOT_ENOUGH_MEMORY;
    else if (!GetTokenInformation(Token, TokenUser, Caller->User, Size, &Size) ||
             !GetTokenInformation(Token, TokenStatistics, &Statistics, sizeof(Statistics), &Size))
        Error = GetLastError();
    else
        Caller->LogonId = Statistics.AuthenticationId;
    CloseHandle(Token);
    if (Error != NO_ERROR)
        free(Caller->User);
    return Error;
}

#define END(Array) ((Array)[ARRAYSIZE(Array) - 1] = 0)

DWORD
RasRpcDial(
    handle_t Binding,
    RASRPC_DIAL *Dial,
    ULONG *Id,
    ULONG *Index)
{
    CALLER Caller;
    DWORD Error;

    *Id = 0;
    *Index = 0;
    END(Dial->Entry);
    END(Dial->Phonebook);
    END(Dial->Server);
    END(Dial->DeviceName);
    END(Dial->User);
    END(Dial->Password);
    END(Dial->Domain);
    END(Dial->PreSharedKey);
    END(Dial->DnsSuffix);
    Error = GetCaller(Binding, &Caller);
    if (Error != NO_ERROR)
        return Error;
    SecretFill(Caller.User->User.Sid, Dial);
    Error = ConnectionDial(Dial, Caller.User->User.Sid, Caller.LogonId, Id, Index);
    SecureZeroMemory(Dial, sizeof(*Dial));
    free(Caller.User);
    return Error;
}

#define AS_CALLER(Call)                         \
    CALLER Caller;                              \
    DWORD Error = GetCaller(Binding, &Caller);  \
    if (Error != NO_ERROR)                      \
        return Error;                           \
    Error = Call;                               \
    free(Caller.User);                          \
    return Error

DWORD
RasRpcEvent(
    handle_t Binding,
    ULONG Id,
    ULONG Index,
    RASRPC_EVENT *Event)
{
    AS_CALLER(ConnectionEvent(Id, Index, Caller.User->User.Sid, Caller.Administrator, Event));
}

DWORD
RasRpcHangUp(
    handle_t Binding,
    ULONG Id)
{
    AS_CALLER(ConnectionHangUp(Id, Caller.User->User.Sid, Caller.Administrator));
}

DWORD
RasRpcEnumerate(
    handle_t Binding,
    ULONG *Count,
    RASRPC_CONNECTION **List)
{
    AS_CALLER(ConnectionEnumerate(Caller.User->User.Sid, Caller.Administrator, Count, List));
}

DWORD
RasRpcStatus(
    handle_t Binding,
    ULONG Id,
    RASRPC_STATUS *Status)
{
    AS_CALLER(ConnectionStatus(Id, Caller.User->User.Sid, Caller.Administrator, Status));
}

DWORD
RasRpcClearStatistics(
    handle_t Binding,
    ULONG Id)
{
    AS_CALLER(ConnectionClearStatistics(Id, Caller.User->User.Sid, Caller.Administrator));
}

DWORD
RasRpcChanges(
    handle_t Binding,
    ULONG Id,
    ULONG *Connected,
    ULONG *Disconnected)
{
    AS_CALLER(ConnectionChanges(Id, Caller.User->User.Sid, Caller.Administrator, Connected, Disconnected));
}

DWORD
RasRpcSetCredentials(
    handle_t Binding,
    GUID *Entry,
    RASRPC_CREDENTIALS *Credentials,
    BOOL Clear)
{
    END(Credentials->User);
    END(Credentials->Password);
    END(Credentials->Domain);
    AS_CALLER(SecretSet(Caller.User->User.Sid, Caller.Administrator, Entry, Credentials, Clear));
}

DWORD
RasRpcGetCredentials(
    handle_t Binding,
    GUID *Entry,
    RASRPC_CREDENTIALS *Credentials)
{
    AS_CALLER(SecretGet(Caller.User->User.Sid, Entry, Credentials));
}

static
VOID
ReportStatus(
    _In_ DWORD State,
    _In_ DWORD Error)
{
    ServiceStatus.dwCurrentState = State;
    ServiceStatus.dwControlsAccepted = State == SERVICE_RUNNING ? SERVICE_ACCEPT_STOP | SERVICE_ACCEPT_SHUTDOWN : 0;
    ServiceStatus.dwWin32ExitCode = Error;
    ServiceStatus.dwWaitHint = State == SERVICE_RUNNING || State == SERVICE_STOPPED ? 0 : 30000;
    SetServiceStatus(StatusHandle, &ServiceStatus);
}

static
DWORD
WINAPI
ControlHandler(
    DWORD Control,
    DWORD EventType,
    PVOID EventData,
    PVOID Context)
{
    switch (Control)
    {
        case SERVICE_CONTROL_STOP:
        case SERVICE_CONTROL_SHUTDOWN:
            ReportStatus(SERVICE_STOP_PENDING, NO_ERROR);
            SetEvent(StopEvent);
            return NO_ERROR;
        case SERVICE_CONTROL_INTERROGATE:
            return NO_ERROR;
    }
    return ERROR_CALL_NOT_IMPLEMENTED;
}

VOID
WINAPI
ServiceMain(
    DWORD Count,
    PWSTR *Arguments)
{
    WSADATA Winsock;
    DWORD Error;

    StatusHandle = RegisterServiceCtrlHandlerExW(L"RasMan", ControlHandler, NULL);
    if (!StatusHandle)
        return;
    ReportStatus(SERVICE_START_PENDING, NO_ERROR);

    StopEvent = CreateEventW(NULL, TRUE, FALSE, NULL);
    ConnectionInitialize();
    Error = WSAStartup(MAKEWORD(2, 2), &Winsock);
    TunnelRemoveStale();

    if (Error == NO_ERROR)
        Error = RpcServerUseProtseqEpW(RASRPC_PROTSEQ, RPC_C_PROTSEQ_MAX_REQS_DEFAULT, RASRPC_ENDPOINT, NULL);
    if (Error == NO_ERROR || Error == RPC_S_DUPLICATE_ENDPOINT)
        Error = RpcServerRegisterIfEx(rasman_v1_0_s_ifspec, NULL, NULL, RPC_IF_AUTOLISTEN, RPC_C_LISTEN_MAX_CALLS_DEFAULT, NULL);
    if (Error != NO_ERROR)
    {
        DPRINT1("The service could not start: %lu\n", Error);
        ReportStatus(SERVICE_STOPPED, Error);
        return;
    }

    ReportStatus(SERVICE_RUNNING, NO_ERROR);
    WaitForSingleObject(StopEvent, INFINITE);
    ConnectionShutdown();
    RpcServerUnregisterIf(rasman_v1_0_s_ifspec, NULL, TRUE);
    CloseHandle(StopEvent);
    WSACleanup();
    ReportStatus(SERVICE_STOPPED, NO_ERROR);
}

BOOL
WINAPI
DllMain(
    HINSTANCE Instance,
    DWORD Reason,
    PVOID Reserved)
{
    if (Reason == DLL_PROCESS_ATTACH)
        DisableThreadLibraryCalls(Instance);
    return TRUE;
}
