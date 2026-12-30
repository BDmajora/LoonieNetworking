/*
 * PROJECT:     LiberNT host-native tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     A change of the network at any moment of a registration is reported or known when the registration returns
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include "../hostwdk/include/hostcheck.h"

#define TRUE 1
#define FALSE 0
#define WINAPI
#define AF_UNSPEC 0
#define AF_INET 2
#define AF_INET6 23
#define ERROR_SUCCESS 0
#define ERROR_INVALID_PARAMETER 87
#define ERROR_NOT_ENOUGH_MEMORY 8
#define HEAP_ZERO_MEMORY 0
#define GetProcessHeap() 0
#define HeapAlloc(Heap, Flags, Size) calloc(1, Size)
#define InterlockedIncrement(Value) (++*(Value))
#define SetLastError(Error) ((void)0)
#define GetLastError() 1
#define InitializeCriticalSection(Section) (*(Section) = 0)
#define EnterCriticalSection(Section) (++*(Section))
#define LeaveCriticalSection(Section) (--*(Section))
#define AcquireSRWLockExclusive(Lock) (++*(Lock))
#define ReleaseSRWLockExclusive(Lock) (--*(Lock))
#define CreateEventW(Attributes, Manual, State, Name) ((HANDLE)1)
#define CreateThread(Attributes, Stack, Start, Parameter, Flags, Id) ((HANDLE)1)

typedef void *HANDLE, **PHANDLE, *PVOID;
typedef uint32_t DWORD;
typedef int BOOL, LONG, CRITICAL_SECTION;
typedef unsigned char BOOLEAN;
typedef unsigned short ADDRESS_FAMILY;
typedef struct { HANDLE hEvent; } OVERLAPPED;
typedef enum { MibInitialNotification = 3 } MIB_NOTIFICATION_TYPE;
enum network_change_kind { NETWORK_CHANGE_INTERFACE };
union network_change_callback { PVOID interface_callback; };
struct network_change_notification
{
    struct network_change_notification *next;
    union network_change_callback callback;
    PVOID context;
    ADDRESS_FAMILY family;
    enum network_change_kind kind;
    CRITICAL_SECTION lock, callback_lock;
    OVERLAPPED ipv4_overlapped, ipv6_overlapped;
    HANDLE stop_event, thread;
    DWORD thread_id;
    LONG references;
    int Armed, Fired, Known;
};

unsigned int HostChecks, HostCheckFailures;

static int network_change_notification_list_lock;
static struct network_change_notification *network_change_notifications;
static int Moment, Due, Network;
static struct network_change_notification *Current;

static void Reached(void)
{
    if (Moment++ != Due)
        return;
    Network++;
    if (Current && Current->Armed)
        Current->Fired = TRUE;
}

static DWORD network_change_notification_worker(PVOID Parameter) { (void)Parameter; return 0; }
static void network_change_notification_release(struct network_change_notification *notification) { notification->references--; }
static void call_network_change_notification(struct network_change_notification *notification, void *Row, MIB_NOTIFICATION_TYPE Type) { (void)notification; (void)Row; (void)Type; }
static void cancel_network_changes_locked(struct network_change_notification *notification) { notification->Armed = FALSE; }

static void capture_network_snapshot(struct network_change_notification *notification, ADDRESS_FAMILY Family)
{
    (void)Family;
    Current = notification;
    Reached();
    notification->Known = Network;
    Reached();
}

static DWORD request_network_change_locked(struct network_change_notification *notification, ADDRESS_FAMILY Family)
{
    (void)Family;
    Current = notification;
    HOST_CHECK(notification->lock == 1);
    Reached();
    notification->Armed = TRUE;
    Reached();
    return ERROR_SUCCESS;
}

#include "change-notification-code.h"

int main(void)
{
    union network_change_callback Callback = {NULL};
    HANDLE Handle;

    for (Due = 0; Due < 4; Due++)
    {
        Moment = Network = 0;
        Current = NULL;
        HOST_CHECK(register_network_change(NETWORK_CHANGE_INTERFACE, Callback, AF_INET, NULL, FALSE, &Handle) == ERROR_SUCCESS);
        HOST_CHECK(Moment == 4 && Handle == Current);
        HOST_CHECK(Current->Known == Network || Current->Fired);
        free(Handle);
        network_change_notifications = NULL;
    }
    return HOST_CHECK_DONE();
}
