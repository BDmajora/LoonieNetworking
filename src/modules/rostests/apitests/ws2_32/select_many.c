/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test for select and WSAPoll with more sockets than the default FD_SETSIZE
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#define FD_SETSIZE 1024
#include "ws2_32.h"

#define MANY 200

static SOCKET Sockets[MANY];
static struct sockaddr_in Addresses[MANY];
static const struct timeval NoWait = { 0, 0 };

static void Fill(fd_set *Set, ULONG First, ULONG Count)
{
    ULONG i;

    Set->fd_count = Count;
    for (i = 0; i < Count; i++)
        Set->fd_array[i] = Sockets[First + i];
}

static BOOL Holds(const fd_set *Set, ULONG First, ULONG Count)
{
    ULONG i;

    if (Set->fd_count != Count)
        return FALSE;
    for (i = 0; i < Count; i++)
    {
        if (Set->fd_array[i] != Sockets[First + i])
            return FALSE;
    }
    return TRUE;
}

static int Select(fd_set *Read, fd_set *Write, fd_set *Except, int *Error)
{
    int Result;

    WSASetLastError(0xdead);
    Result = select(0, Read, Write, Except, &NoWait);
    *Error = WSAGetLastError();
    return Result;
}

static void TestSelect(void)
{
    static fd_set Read, Write, Except;
    int Error, Count;

    for (Count = 63; Count <= 66; Count++)
    {
        Fill(&Write, 0, Count);
        ok_int(Select(NULL, &Write, NULL, &Error), Count);
        ok(Holds(&Write, 0, Count), "%d: %u sockets\n", Count, Write.fd_count);
    }

    Fill(&Write, 0, MANY);
    ok_int(Select(NULL, &Write, NULL, &Error), MANY);
    ok(Holds(&Write, 0, MANY), "%u sockets\n", Write.fd_count);

    Fill(&Read, 0, MANY);
    ok_int(Select(&Read, NULL, NULL, &Error), 2);
    ok_int(Read.fd_count, 2);
    ok(Read.fd_array[0] == Sockets[3] && Read.fd_array[1] == Sockets[150], "wrong sockets\n");

    Fill(&Read, 0, 60);
    Fill(&Write, 60, 60);
    Fill(&Except, 120, 60);
    ok_int(Select(&Read, &Write, &Except, &Error), 61);
    ok_int(Read.fd_count, 1);
    ok(Holds(&Write, 60, 60), "%u sockets\n", Write.fd_count);
    ok_int(Except.fd_count, 0);

    Fill(&Read, 0, MANY);
    Fill(&Write, 0, MANY);
    Fill(&Except, 0, MANY);
    ok_int(Select(&Read, &Write, &Except, &Error), MANY + 2);
    ok_int(Read.fd_count, 2);
    ok(Holds(&Write, 0, MANY), "%u sockets\n", Write.fd_count);
    ok_int(Except.fd_count, 0);

    Fill(&Except, 0, MANY);
    ok_int(Select(NULL, NULL, &Except, &Error), 0);
    ok_int(Except.fd_count, 0);

    Fill(&Read, 0, MANY);
    Read.fd_array[MANY - 1] = (SOCKET)0x7ffffff0;
    ok_int(Select(&Read, NULL, NULL, &Error), SOCKET_ERROR);
    ok_int(Error, WSAENOTSOCK);

    Fill(&Write, 0, MANY);
    Write.fd_array[1] = Write.fd_array[0];
    Count = Select(NULL, &Write, NULL, &Error);
    ok_int(Count, MANY - 1);
    ok_int(Write.fd_count, MANY - 1);
    ok(Write.fd_array[0] == Sockets[0] && Write.fd_array[1] == Sockets[2], "wrong sockets\n");

    Fill(&Write, 0, 100);
    Count = Select(&Write, &Write, NULL, &Error);
    ok_int(Count, 100);
    ok(Holds(&Write, 0, 100), "%u sockets\n", Write.fd_count);
}

static void TestPoll(void)
{
    static WSAPOLLFD Poll[MANY];
    ULONG i;
    int Ready = 0;

    for (i = 0; i < MANY; i++)
    {
        Poll[i].fd = Sockets[i];
        Poll[i].events = POLLRDNORM;
    }
    ok_int(WSAPoll(Poll, MANY, 0), 2);
    for (i = 0; i < MANY; i++)
        Ready += Poll[i].revents == POLLRDNORM && (i == 3 || i == 150);
    ok_int(Ready, 2);
    for (i = 0; i < MANY; i++)
        Poll[i].events = POLLWRNORM;
    ok_int(WSAPoll(Poll, MANY, 0), MANY);
}

START_TEST(select_many)
{
    WSADATA Data;
    ULONG i;
    int Length;

    ok_int(WSAStartup(MAKEWORD(2, 2), &Data), 0);
    for (i = 0; i < MANY; i++)
    {
        Sockets[i] = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
        Addresses[i].sin_family = AF_INET;
        Addresses[i].sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        Length = sizeof(Addresses[i]);
        if (Sockets[i] == INVALID_SOCKET ||
            bind(Sockets[i], (struct sockaddr *)&Addresses[i], sizeof(Addresses[i])) ||
            getsockname(Sockets[i], (struct sockaddr *)&Addresses[i], &Length))
        {
            ok(FALSE, "socket %lu: error %d\n", i, WSAGetLastError());
            return;
        }
    }

    for (i = 3; i < MANY; i += 147)
    {
        fd_set Read;

        ok_int(sendto(Sockets[0], "x", 1, 0, (struct sockaddr *)&Addresses[i], sizeof(Addresses[i])), 1);
        Fill(&Read, i, 1);
        ok_int(select(0, &Read, NULL, NULL, NULL), 1);
    }

    TestSelect();
    TestPoll();

    for (i = 0; i < MANY; i++)
        closesocket(Sockets[i]);
    WSACleanup();
}
