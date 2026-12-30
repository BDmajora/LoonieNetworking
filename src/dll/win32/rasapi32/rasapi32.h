/*
 * PROJECT:     LiberNT Remote Access API
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Private declarations
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#define WIN32_NO_STATUS
#include <stdio.h>
#include <stdlib.h>
#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <winreg.h>
#include <winsvc.h>
#include <winuser.h>
#include <objbase.h>
#include <shlobj.h>
#include <ws2tcpip.h>
#include <ras.h>
#include <raserror.h>
#include <ndk/rtlfuncs.h>
#include <rasman_c.h>

/* A handle is the number the service gave the connection, moved away from what programs use for "none" */
#define HANDLE_BASE 0x00010000
#define ID_TO_HANDLE(Id) ((HRASCONN)(ULONG_PTR)(HANDLE_BASE + (Id)))
#define HANDLE_TO_ID(Handle) ((ULONG_PTR)(Handle) > HANDLE_BASE && (ULONG_PTR)(Handle) < 0x7FFFFFFF ? (ULONG)((ULONG_PTR)(Handle) - HANDLE_BASE) : 0)

/* phonebook.c */
typedef struct _LINE
{
    LIST_ENTRY ListEntry;
    PWSTR Value;                /* after the "=" of a line that has one */
    WCHAR Text[ANYSIZE_ARRAY];
} LINE, *PLINE;

typedef struct _ENTRY
{
    LIST_ENTRY ListEntry;
    WCHAR Name[RAS_MaxEntryName + 1];
    LIST_ENTRY Lines;
} ENTRY, *PENTRY;

typedef struct _PHONEBOOK
{
    WCHAR Path[MAX_PATH];
    BOOL AllUsers;
    LIST_ENTRY Entries;
} PHONEBOOK, *PPHONEBOOK;

VOID PhonebookLock(VOID);
VOID PhonebookUnlock(VOID);
DWORD PhonebookPath(BOOL AllUsers, PWSTR Path);
DWORD PhonebookOpen(PCWSTR Path, BOOL AllUsers, PPHONEBOOK *Phonebook);
DWORD PhonebookSave(PPHONEBOOK Phonebook);
VOID PhonebookClose(PPHONEBOOK Phonebook);
PENTRY PhonebookFind(PPHONEBOOK Phonebook, PCWSTR Name);
PENTRY PhonebookAdd(PPHONEBOOK Phonebook, PCWSTR Name);
VOID PhonebookRemove(PENTRY Entry);
/* Finds an entry in the given phonebook, or in those of the user and of all users */
DWORD PhonebookLocate(PCWSTR Path, PCWSTR Name, PPHONEBOOK *Phonebook, PENTRY *Entry);
PCWSTR EntryText(PENTRY Entry, PCWSTR Key);
ULONG EntryNumber(PENTRY Entry, PCWSTR Key, ULONG Default);
GUID EntryGuid(PENTRY Entry);
BOOL EntrySetText(PENTRY Entry, PCWSTR Key, PCWSTR Value);
BOOL EntrySetNumber(PENTRY Entry, PCWSTR Key, ULONG Value);

/* entries.c */
DWORD EntryToDial(PPHONEBOOK Phonebook, PENTRY Entry, RASRPC_DIAL *Dial);
BOOL IsAdministrator(VOID);

/* client.c */
extern HINSTANCE Instance;
BOOL ClientServiceRuns(VOID);
DWORD ClientBind(handle_t *Binding);


/* Runs an RPC call and gives its result or what went wrong with the call itself */
#define CLIENT_CALL(Error, Call)                        \
    do                                                  \
    {                                                   \
        handle_t Binding;                               \
        (Error) = ClientBind(&Binding);                 \
        if ((Error) == NO_ERROR)                        \
        {                                               \
            RpcTryExcept                                \
            {                                           \
                (Error) = Call;                         \
            }                                           \
            RpcExcept(RpcExceptionFilter(RpcExceptionCode())) \
            {                                           \
                (Error) = RpcExceptionCode();           \
            }                                           \
            RpcEndExcept;                               \
            RpcBindingFree(&Binding);                   \
        }                                               \
    } while (0)
