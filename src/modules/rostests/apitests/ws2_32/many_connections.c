/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test for waiting on many TCP connections with every Winsock method
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define FD_SETSIZE 4096
#include "ws2_32.h"
#include <mswsock.h>

#define MANY 1000
#define BATCH 100

typedef struct _REQUEST
{
    OVERLAPPED Overlapped;
    WSABUF Buffer;
    CHAR Data[2 * (sizeof(struct sockaddr_in) + 16)];
    ULONG Hits;
} REQUEST;

static SOCKET Listener, Client[MANY], Server[MANY];
static struct sockaddr_in Address;
static REQUEST Request[MANY];
static LARGE_INTEGER Frequency;
static LPFN_ACCEPTEX pAcceptEx;
static LPFN_CONNECTEX pConnectEx;

static double Now(void)
{
    LARGE_INTEGER Count;

    QueryPerformanceCounter(&Count);
    return Count.QuadPart * 1000.0 / Frequency.QuadPart;
}

static BOOL Accept(HANDLE Port)
{
    ULONG i, j, Bytes, Failures = 0;
    ULONG_PTR Key;
    OVERLAPPED *Done;
    double Start = Now(), Elapsed;

    for (i = 0; i < MANY; i += BATCH)
    {
        for (j = i; j < i + BATCH; j++)
        {
            struct sockaddr_in Any = { AF_INET };
            HANDLE Result;

            Server[j] = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            Client[j] = WSASocketW(AF_INET, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED);
            if (Server[j] == INVALID_SOCKET || Client[j] == INVALID_SOCKET ||
                bind(Client[j], (struct sockaddr *)&Any, sizeof(Any)))
            {
                ok(FALSE, "socket %lu: error %d\n", j, WSAGetLastError());
                return FALSE;
            }
            Result = CreateIoCompletionPort((HANDLE)Client[j], Port, 0x10000 + j, 0);
            Failures += Result != Port;
            memset(&Request[j], 0, sizeof(Request[j]));
            if (!pAcceptEx(Listener, Server[j], Request[j].Data, 0, sizeof(struct sockaddr_in) + 16,
                           sizeof(struct sockaddr_in) + 16, &Bytes, &Request[j].Overlapped) &&
                WSAGetLastError() != ERROR_IO_PENDING)
            {
                Failures++;
            }
        }
        for (j = i; j < i + BATCH; j++)
        {
            static OVERLAPPED Connect[MANY];

            memset(&Connect[j], 0, sizeof(Connect[j]));
            if (!pConnectEx(Client[j], (struct sockaddr *)&Address, sizeof(Address), NULL, 0, &Bytes, &Connect[j]) &&
                WSAGetLastError() != ERROR_IO_PENDING)
            {
                Failures++;
            }
        }
        for (j = 0; j < 2 * BATCH; j++)
        {
            if (!GetQueuedCompletionStatus(Port, &Bytes, &Key, &Done, 10000))
            {
                ok(FALSE, "connection %lu: %lu of %u completions, error %lu\n", i, j, 2 * BATCH, GetLastError());
                return FALSE;
            }
        }
    }
    Elapsed = Now() - Start;
    for (i = 0; i < MANY; i++)
    {
        Failures += setsockopt(Server[i], SOL_SOCKET, SO_UPDATE_ACCEPT_CONTEXT, (char *)&Listener, sizeof(Listener)) != 0;
        Failures += setsockopt(Client[i], SOL_SOCKET, SO_UPDATE_CONNECT_CONTEXT, NULL, 0) != 0;
    }
    ok_int(Failures, 0);

    /* Connections may be handed to the accept requests in any order */
    for (i = 0; i < MANY; i++)
    {
        struct sockaddr_in Peer, Name;
        int Length = sizeof(Peer);
        SOCKET Swap;

        Failures += getsockname(Client[i], (struct sockaddr *)&Name, &Length) != 0;
        for (j = i; j < MANY; j++)
        {
            Length = sizeof(Peer);
            if (!getpeername(Server[j], (struct sockaddr *)&Peer, &Length) && Peer.sin_port == Name.sin_port)
                break;
        }
        if (j == MANY)
        {
            Length = sizeof(Peer);
            memset(&Peer, 0, sizeof(Peer));
            Failures = getpeername(Server[i], (struct sockaddr *)&Peer, &Length);
            trace("getpeername %ld, error %d, port %u\n", (long)Failures, WSAGetLastError(), ntohs(Peer.sin_port));
            ok(FALSE, "connection %lu on port %u has no server side\n", i, ntohs(Name.sin_port));
            return FALSE;
        }
        Swap = Server[i];
        Server[i] = Server[j];
        Server[j] = Swap;
    }
    ok_int(Failures, 0);
    trace("%u connections with AcceptEx and ConnectEx: %.1f ms\n", MANY, Elapsed);
    return Failures == 0;
}

static void TestSelect(void)
{
    static fd_set Read, Write, Except;
    static const struct timeval NoWait = { 0, 0 };
    ULONG i;
    double Start;

    Read.fd_count = Write.fd_count = Except.fd_count = MANY;
    for (i = 0; i < MANY; i++)
        Read.fd_array[i] = Write.fd_array[i] = Except.fd_array[i] = Client[i];
    Start = Now();
    ok_int(select(0, &Read, &Write, &Except, &NoWait), MANY);
    trace("select on %u: %.3f ms\n", MANY, Now() - Start);
    ok_int(Read.fd_count, 0);
    ok_int(Write.fd_count, MANY);
    ok_int(Except.fd_count, 0);

    ok_int(send(Server[777], "x", 1, 0), 1);
    Read.fd_count = MANY;
    for (i = 0; i < MANY; i++)
        Read.fd_array[i] = Client[i];
    Start = Now();
    ok_int(select(0, &Read, NULL, NULL, NULL), 1);
    trace("select waiting for one: %.3f ms\n", Now() - Start);
    ok(Read.fd_array[0] == Client[777], "wrong socket\n");
}

static void TestPoll(void)
{
    static WSAPOLLFD Poll[MANY];
    ULONG i;
    double Start;
    CHAR Byte;

    for (i = 0; i < MANY; i++)
    {
        Poll[i].fd = Client[i];
        Poll[i].events = POLLRDNORM;
    }
    Start = Now();
    ok_int(WSAPoll(Poll, MANY, -1), 1);
    trace("WSAPoll on %u: %.3f ms\n", MANY, Now() - Start);
    ok_int(Poll[777].revents, POLLRDNORM);
    ok_int(recv(Client[777], &Byte, 1, 0), 1);
    ok_int(WSAPoll(Poll, MANY, 0), 0);
}

static void TestEvents(void)
{
    WSAEVENT Event = WSACreateEvent();
    WSANETWORKEVENTS Network;
    ULONG i, Failures = 0, Reads = 0, Writes = 0;
    double Start = Now();

    for (i = 0; i < MANY; i++)
        Failures += WSAEventSelect(Client[i], Event, FD_READ | FD_WRITE | FD_CLOSE) != 0;
    ok_int(Failures, 0);
    for (i = 0; i < MANY; i++)
    {
        Failures += WSAEnumNetworkEvents(Client[i], NULL, &Network) != 0;
        Writes += Network.lNetworkEvents == FD_WRITE;
    }
    ok_int(Failures, 0);
    ok_int(Writes, MANY);
    WSAResetEvent(Event);
    for (i = 0; i < MANY; i += 100)
        ok_int(send(Server[i], "y", 1, 0), 1);
    for (i = 0; i < MANY; i += 100)
    {
        fd_set Read;
        CHAR Byte;

        Read.fd_count = 1;
        Read.fd_array[0] = Client[i];
        ok_int(select(0, &Read, NULL, NULL, NULL), 1);
        ok_int(WSAEnumNetworkEvents(Client[i], NULL, &Network), 0);
        Reads += Network.lNetworkEvents == FD_READ;
        ok_int(recv(Client[i], &Byte, 1, 0), 1);
    }
    ok_int(Reads, MANY / 100);
    ok_int(WSAWaitForMultipleEvents(1, &Event, FALSE, 0, FALSE), WSA_WAIT_EVENT_0);
    for (i = 0; i < MANY; i++)
        Failures += WSAEventSelect(Client[i], NULL, 0) != 0;
    ok_int(Failures, 0);
    trace("events on %u: %.1f ms\n", MANY, Now() - Start);
    WSACloseEvent(Event);
}

static void TestPort(HANDLE Port)
{
    ULONG i, Bytes, Flags, Failures = 0;
    ULONG_PTR Key;
    OVERLAPPED *Done;
    double Start = Now();

    for (i = 0; i < MANY; i++)
    {
        memset(&Request[i], 0, sizeof(Request[i]));
        Request[i].Buffer.buf = Request[i].Data;
        Request[i].Buffer.len = sizeof(Request[i].Data);
        Flags = 0;
        if (WSARecv(Client[i], &Request[i].Buffer, 1, NULL, &Flags, &Request[i].Overlapped, NULL) &&
            WSAGetLastError() != WSA_IO_PENDING)
        {
            Failures++;
        }
    }
    ok_int(Failures, 0);
    for (i = 0; i < MANY; i++)
        Failures += send(Server[i], (char *)&i, sizeof(i), 0) != sizeof(i);
    ok_int(Failures, 0);
    for (i = 0; i < MANY; i++)
    {
        if (!GetQueuedCompletionStatus(Port, &Bytes, &Key, &Done, 10000))
        {
            ok(FALSE, "%lu of %u completions, error %lu\n", i, MANY, GetLastError());
            return;
        }
        Key -= 0x10000;
        if (Key >= MANY || Done != &Request[Key].Overlapped || Bytes != sizeof(ULONG) ||
            *(ULONG *)Request[Key].Data != Key || Request[Key].Hits++)
        {
            Failures++;
        }
    }
    ok_int(Failures, 0);
    trace("completion port on %u: %.1f ms\n", MANY, Now() - Start);
}

static void TestClose(void)
{
    static fd_set Read;
    static WSAPOLLFD Poll[MANY];
    ULONG i;
    double Start = Now();
    int Hangup = 0;
    CHAR Byte;

    for (i = 0; i < MANY; i++)
        closesocket(Server[i]);
    for (i = 0; i < MANY; i++)
    {
        Read.fd_count = 1;
        Read.fd_array[0] = Client[i];
        select(0, &Read, NULL, NULL, NULL);
        Hangup += recv(Client[i], &Byte, 1, 0) == 0;
    }
    ok_int(Hangup, MANY);
    Read.fd_count = MANY;
    for (i = 0; i < MANY; i++)
    {
        Read.fd_array[i] = Poll[i].fd = Client[i];
        Poll[i].events = POLLRDNORM;
    }
    ok_int(select(0, &Read, NULL, NULL, NULL), MANY);
    ok_int(WSAPoll(Poll, MANY, 0), MANY);
    ok_int(Poll[MANY - 1].revents, POLLHUP);
    for (i = 0; i < MANY; i++)
        closesocket(Client[i]);
    trace("closing %u: %.1f ms\n", MANY, Now() - Start);
}

START_TEST(many_connections)
{
    static const GUID AcceptId = WSAID_ACCEPTEX, ConnectId = WSAID_CONNECTEX;
    WSADATA Data;
    HANDLE Port;
    ULONG Bytes;
    int Length = sizeof(Address);

    QueryPerformanceFrequency(&Frequency);
    ok_int(WSAStartup(MAKEWORD(2, 2), &Data), 0);
    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    Listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    ok_int(bind(Listener, (struct sockaddr *)&Address, sizeof(Address)), 0);
    ok_int(getsockname(Listener, (struct sockaddr *)&Address, &Length), 0);
    ok_int(listen(Listener, SOMAXCONN), 0);
    ok_int(WSAIoctl(Listener, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&AcceptId, sizeof(AcceptId),
                    &pAcceptEx, sizeof(pAcceptEx), &Bytes, NULL, NULL), 0);
    ok_int(WSAIoctl(Listener, SIO_GET_EXTENSION_FUNCTION_POINTER, (void *)&ConnectId, sizeof(ConnectId),
                    &pConnectEx, sizeof(pConnectEx), &Bytes, NULL, NULL), 0);

    Port = CreateIoCompletionPort((HANDLE)Listener, NULL, 1, 1);
    ok(Port != NULL, "error %lu\n", GetLastError());
    if (!Accept(Port))
        return;
    TestSelect();
    TestPoll();
    TestEvents();
    TestPort(Port);
    TestClose();
    CloseHandle(Port);
    closesocket(Listener);
    WSACleanup();
}
