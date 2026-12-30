/*
 * PROJECT:     LiberNT Windows Firewall service
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Ask the user about programs that wait for connections and have no firewall rule
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <windows.h>
#include <winioctl.h>
#include <winver.h>
#include <objbase.h>
#include <commctrl.h>
#include <shlwapi.h>
#include <strsafe.h>
#include <fwpmu.h>
#include <libernt/drivers/wfp/wfpioctl.h>

#include "mpssvc.h"

#define MPS_RULE_COUNT 2

typedef struct _MPS_QUESTION
{
    HANDLE Process;
    HANDLE StopEvent;
    WCHAR Names[MPS_RULE_COUNT][MPS_MAX_APP_PATH + 64];
    WCHAR Path[MPS_MAX_APP_PATH];
    WCHAR Title[128];
} MPS_QUESTION;

HANDLE
MpsWatchListeners(
    _In_ HANDLE Event)
{
    WFP_IOCTL_LISTENER_WATCH Watch = { (ULONG_PTR)Event };
    WFP_IOCTL_OPEN Open = { FWPM_SESSION_FLAG_DYNAMIC, 0 };
    HANDLE Device;
    DWORD Size;

    Device = CreateFileW(WFP_ENGINE_WIN32_NAME, GENERIC_READ | GENERIC_WRITE, 0, NULL, OPEN_EXISTING, 0, NULL);
    if (Device == INVALID_HANDLE_VALUE)
        return NULL;
    if (!DeviceIoControl(Device, IOCTL_WFP_OPEN, &Open, sizeof(Open), NULL, 0, &Size, NULL) ||
        !DeviceIoControl(Device, IOCTL_WFP_LISTENER_WATCH, &Watch, sizeof(Watch), NULL, 0, &Size, NULL))
    {
        CloseHandle(Device);
        return NULL;
    }
    return Device;
}

/* Like Windows, a program is called by its description, or else by its file name */
static VOID
MpsGetTitle(
    _In_ PCWSTR Path,
    _Out_writes_(Length) PWSTR Title,
    _In_ DWORD Length)
{
    struct { WORD Language, CodePage; } *Translation;
    WCHAR Block[64], *Text;
    DWORD Size, Handle;
    UINT Bytes;
    PVOID Info;

    StringCchCopyW(Title, Length, PathFindFileNameW(Path));
    PathRemoveExtensionW(Title);

    Size = GetFileVersionInfoSizeW(Path, &Handle);
    Info = Size != 0 ? HeapAlloc(GetProcessHeap(), 0, Size) : NULL;
    if (Info == NULL)
        return;
    if (GetFileVersionInfoW(Path, 0, Size, Info) &&
        VerQueryValueW(Info, L"\\VarFileInfo\\Translation", (PVOID *)&Translation, &Bytes) &&
        Bytes >= sizeof(*Translation))
    {
        StringCchPrintfW(Block, ARRAYSIZE(Block), L"\\StringFileInfo\\%04x%04x\\FileDescription",
                         Translation->Language, Translation->CodePage);
        if (VerQueryValueW(Info, Block, (PVOID *)&Text, &Bytes) && Bytes > 1)
            StringCchCopyW(Title, Length, Text);
    }
    HeapFree(GetProcessHeap(), 0, Info);
    for (Text = Title; *Text != UNICODE_NULL; Text++)
    {
        if (*Text == L'|')
            *Text = L' ';
    }
}

static BOOL
MpsWriteRules(
    _In_ const MPS_QUESTION *Question,
    _In_ BOOL Allow,
    _In_ UINT32 Profiles)
{
    static const UINT32 Protocols[MPS_RULE_COUNT] = { 6, 17 };
    WCHAR Text[2 * MPS_MAX_APP_PATH];
    UINT32 Index;

    for (Index = 0; Index < MPS_RULE_COUNT; Index++)
    {
        if (FAILED(StringCchPrintfW(Text, ARRAYSIZE(Text),
                                    L"v2.10|Action=%s|Active=TRUE|Dir=In|Protocol=%u|%s%s%sApp=%s|Name=%s|Desc=%s|",
                                    Allow ? L"Allow" : L"Block", Protocols[Index],
                                    Profiles & MPS_PROFILE_DOMAIN ? L"Profile=Domain|" : L"",
                                    Profiles & MPS_PROFILE_PRIVATE ? L"Profile=Private|" : L"",
                                    Profiles & MPS_PROFILE_PUBLIC ? L"Profile=Public|" : L"",
                                    Question->Path, Question->Title, Question->Title)) ||
            RegSetKeyValueW(HKEY_LOCAL_MACHINE, MPS_RULES_KEY, Question->Names[Index], REG_SZ, Text,
                            (DWORD)(wcslen(Text) + 1) * sizeof(WCHAR)) != ERROR_SUCCESS)
            return FALSE;
    }
    return TRUE;
}

static DWORD WINAPI
MpsWaitForAnswer(
    _In_ PVOID Context)
{
    MPS_QUESTION *Question = Context;
    HANDLE Handles[] = { Question->Process, Question->StopEvent };
    DWORD Answer;

    if (WaitForMultipleObjects(ARRAYSIZE(Handles), Handles, FALSE, INFINITE) == WAIT_OBJECT_0 &&
        GetExitCodeProcess(Question->Process, &Answer) && Answer == MPS_PROMPT_ALLOWED)
        MpsWriteRules(Question, TRUE, MPS_PROFILE_PRIVATE | MPS_PROFILE_PUBLIC);
    CloseHandle(Question->Process);
    HeapFree(GetProcessHeap(), 0, Question);
    return 0;
}

/* The answer comes from a process of the user, so only one who may change the firewall is asked.
   TODO: ask others for the password of an administrator */
static BOOL
MpsIsAdministrator(
    _In_ HANDLE Token)
{
    SID_IDENTIFIER_AUTHORITY Authority = SECURITY_NT_AUTHORITY;
    PSID Administrators;
    HANDLE Impersonation;
    BOOL Member = FALSE;

    if (!AllocateAndInitializeSid(&Authority, 2, SECURITY_BUILTIN_DOMAIN_RID, DOMAIN_ALIAS_RID_ADMINS,
                                  0, 0, 0, 0, 0, 0, &Administrators))
        return FALSE;
    if (DuplicateTokenEx(Token, TOKEN_QUERY | TOKEN_IMPERSONATE, NULL, SecurityIdentification, TokenImpersonation,
                         &Impersonation))
    {
        if (!CheckTokenMembership(Impersonation, Administrators, &Member))
            Member = FALSE;
        CloseHandle(Impersonation);
    }
    FreeSid(Administrators);
    return Member;
}

/* Services run in session 0, the desktop of the live system belongs to the same account as they do */
static BOOL
MpsIsServiceSession(
    _In_ HANDLE Token)
{
    DWORD Session, Size;

    return !GetTokenInformation(Token, TokenSessionId, &Session, sizeof(Session), &Size) || Session == 0;
}

static HANDLE
MpsStartPrompt(
    _In_ HANDLE Token,
    _In_ PCWSTR Path)
{
    STARTUPINFOW Startup = { sizeof(Startup) };
    WCHAR Image[MAX_PATH], Command[MPS_MAX_APP_PATH + MAX_PATH + 32];
    PROCESS_INFORMATION Process;
    HANDLE Primary;
    BOOL Started;

    if (!GetModuleFileNameW(NULL, Image, ARRAYSIZE(Image)) ||
        FAILED(StringCchPrintfW(Command, ARRAYSIZE(Command), L"\"%s\" " MPS_PROMPT_ARGUMENT L" \"%s\"", Image, Path)) ||
        !DuplicateTokenEx(Token, MAXIMUM_ALLOWED, NULL, SecurityIdentification, TokenPrimary, &Primary))
        return NULL;
    Startup.lpDesktop = L"winsta0\\default";
    Started = CreateProcessAsUserW(Primary, Image, Command, NULL, NULL, FALSE, CREATE_NO_WINDOW, NULL, NULL, &Startup,
                                   &Process);
    CloseHandle(Primary);
    if (!Started)
        return NULL;
    CloseHandle(Process.hThread);
    return Process.hProcess;
}

static VOID
MpsHandleListener(
    _In_ const WFP_IOCTL_LISTENER *Listener,
    _In_ const MPS_POLICY *Policy,
    _In_ HANDLE StopEvent)
{
    static const PCWSTR Protocols[MPS_RULE_COUNT] = { L"TCP", L"UDP" };
    MPS_QUESTION *Question;
    HANDLE Process, Token = NULL, Thread;
    WCHAR Guid[40];
    UINT32 Index;
    BOOL Known;
    GUID Id;
    HKEY Key;

    if (!Policy->Settings.Enabled || !Policy->Settings.Notify || !Policy->Settings.DefaultInboundBlock ||
        Policy->Settings.BlockAllInbound)
        return;
    if (RegOpenKeyExW(HKEY_LOCAL_MACHINE, MPS_RULES_KEY, 0, KEY_QUERY_VALUE, &Key) != ERROR_SUCCESS)
        return;
    Known = MpsKeyNamesApplication(Key, Policy->Profiles, Listener->Path);
    RegCloseKey(Key);
    if (Known)
        return;

    Process = OpenProcess(PROCESS_QUERY_INFORMATION, FALSE, (DWORD)Listener->ProcessId);
    if (Process == NULL)
        return;
    if (!OpenProcessToken(Process, TOKEN_QUERY | TOKEN_DUPLICATE, &Token))
        Token = NULL;
    CloseHandle(Process);
    if (Token == NULL)
        return;

    Question = NULL;
    if (!MpsIsServiceSession(Token))
        Question = HeapAlloc(GetProcessHeap(), HEAP_ZERO_MEMORY, sizeof(*Question));
    if (Question != NULL && MpsGetDosPath(Listener->Path, Question->Path, ARRAYSIZE(Question->Path)))
    {
        MpsGetTitle(Question->Path, Question->Title, ARRAYSIZE(Question->Title));
        for (Index = 0; Index < MPS_RULE_COUNT; Index++)
        {
            CoCreateGuid(&Id);
            StringFromGUID2(&Id, Guid, ARRAYSIZE(Guid));
            StringCchPrintfW(Question->Names[Index], ARRAYSIZE(Question->Names[Index]), L"%s Query User%s%s",
                             Protocols[Index], Guid, Question->Path);
        }
        if (MpsWriteRules(Question, FALSE, Policy->Profiles) && MpsIsAdministrator(Token))
        {
            Question->StopEvent = StopEvent;
            Question->Process = MpsStartPrompt(Token, Question->Path);
            Thread = Question->Process != NULL ? CreateThread(NULL, 0, MpsWaitForAnswer, Question, 0, NULL) : NULL;
            if (Thread != NULL)
            {
                CloseHandle(Thread);
                Question = NULL;
            }
            else if (Question->Process != NULL)
            {
                CloseHandle(Question->Process);
            }
        }
    }
    HeapFree(GetProcessHeap(), 0, Question);
    CloseHandle(Token);
}

VOID
MpsHandleListeners(
    _In_ HANDLE Device,
    _In_ const MPS_POLICY *Policy,
    _In_ HANDLE StopEvent)
{
    const DWORD Capacity = FIELD_OFFSET(WFP_IOCTL_LISTENER, Path) + MAXWORD + 1;
    WFP_IOCTL_LISTENER *Listener;
    DWORD Size;

    Listener = HeapAlloc(GetProcessHeap(), 0, Capacity);
    if (Listener == NULL)
        return;
    for (;;)
    {
        if (DeviceIoControl(Device, IOCTL_WFP_LISTENER_NEXT, NULL, 0, Listener, Capacity, &Size, NULL))
        {
            if (Listener->PathSize >= sizeof(WCHAR) &&
                Listener->Path[Listener->PathSize / sizeof(WCHAR) - 1] == UNICODE_NULL)
                MpsHandleListener(Listener, Policy, StopEvent);
        }
        else
        {
            break;
        }
    }
    HeapFree(GetProcessHeap(), 0, Listener);
}

int
MpsPrompt(
    _In_ PCWSTR Path)
{
    static const TASKDIALOG_BUTTON Buttons[] =
    {
        { MPS_PROMPT_ALLOWED, L"&Allow" },
        { IDCANCEL, L"&Keep blocked" },
    };
    TASKDIALOGCONFIG Config = { sizeof(Config) };
    WCHAR Text[MPS_MAX_APP_PATH + 512], Title[128];
    int Button = IDCANCEL;

    MpsGetTitle(Path, Title, ARRAYSIZE(Title));
    StringCchPrintfW(Text, ARRAYSIZE(Text),
                     L"%s\n%s\n\nThe firewall blocks connections from other computers to this app. "
                     L"Hosting a game or sharing files needs them, joining one does not.", Title, Path);
    Config.dwFlags = TDF_ALLOW_DIALOG_CANCELLATION | TDF_SIZE_TO_CONTENT;
    Config.pszWindowTitle = L"Firewall";
    Config.pszMainIcon = TD_SHIELD_ICON;
    Config.pszMainInstruction = L"Allow private and public networks to reach this app?";
    Config.pszContent = Text;
    Config.cButtons = ARRAYSIZE(Buttons);
    Config.pButtons = Buttons;
    Config.nDefaultButton = IDCANCEL;
    if (FAILED(TaskDialogIndirect(&Config, &Button, NULL, NULL)))
        return IDCANCEL;
    return Button;
}
