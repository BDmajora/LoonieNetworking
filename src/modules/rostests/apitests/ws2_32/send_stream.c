/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     What a stream send takes, refuses and leaves behind
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "ws2_32.h"

static UCHAR Expected(SIZE_T Offset)
{
    return (UCHAR)(Offset * 7 + (Offset >> 8));
}

static void Fill(PUCHAR Buffer, SIZE_T Offset, SIZE_T Length)
{
    SIZE_T i;

    for (i = 0; i < Length; i++)
        Buffer[i] = Expected(Offset + i);
}

static BOOL MakePair(SOCKET *Client, SOCKET *Server)
{
    struct sockaddr_in Address = {0};
    int Length = sizeof(Address);
    SOCKET Listener = socket(AF_INET, SOCK_STREAM, 0);

    Address.sin_family = AF_INET;
    Address.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    *Client = socket(AF_INET, SOCK_STREAM, 0);
    *Server = INVALID_SOCKET;
    if (bind(Listener, (struct sockaddr *)&Address, sizeof(Address)) == 0 && listen(Listener, 1) == 0 &&
        getsockname(Listener, (struct sockaddr *)&Address, &Length) == 0 &&
        connect(*Client, (struct sockaddr *)&Address, sizeof(Address)) == 0)
    {
        *Server = accept(Listener, NULL, NULL);
    }
    closesocket(Listener);
    return *Server != INVALID_SOCKET;
}

static SIZE_T Verify(SOCKET Server, SIZE_T Offset, SIZE_T Length)
{
    static UCHAR Buffer[65536];
    SIZE_T Done = 0, Wrong = 0;
    int Got, i;

    while (Done < Length)
    {
        Got = recv(Server, (char *)Buffer, (int)min(sizeof(Buffer), Length - Done), 0);
        if (Got <= 0)
            break;
        for (i = 0; i < Got; i++)
            Wrong += Buffer[i] != Expected(Offset + Done + i);
        Done += Got;
    }
    ok(Done == Length, "received %lu of %lu bytes\n", (ULONG)Done, (ULONG)Length);
    ok(Wrong == 0, "%lu bytes are wrong\n", (ULONG)Wrong);
    return Done;
}

START_TEST(send_stream)
{
    static UCHAR Data[200000];
    static const ULONG Sizes[] = {1, 2, 1459, 1460, 1461, 4096, 65535, 65536, 65537, 100000};
    static const ULONG Large[] = {200000, 1000000, 8000000, 64000000};
    WSADATA wsad;
    WSABUF Buffers[12];
    SYSTEM_INFO Info;
    SOCKET Client, Server;
    SIZE_T Offset = 0, Start, Total;
    PUCHAR Pages;
    DWORD Sent, Old;
    ULONG One = 1, Zero = 0, i, j;
    fd_set Set;
    struct timeval Now = {0, 0};
    int Ret, Error;

    ok(WSAStartup(MAKEWORD(2, 2), &wsad) == 0, "WSAStartup failed\n");
    GetSystemInfo(&Info);
    if (!MakePair(&Client, &Server))
    {
        skip("no connection\n");
        return;
    }

    for (i = 0; i < ARRAYSIZE(Sizes); i++)
    {
        Fill(Data, Offset, Sizes[i]);
        ioctlsocket(Client, FIONBIO, &One);
        Ret = send(Client, (char *)Data, Sizes[i], 0);
        ok(Ret == (int)Sizes[i], "%lu: sent %d, error %d\n", Sizes[i], Ret, WSAGetLastError());
        ioctlsocket(Client, FIONBIO, &Zero);
        memset(Data, 0xEE, Sizes[i]);
        if (Ret > 0)
            Offset += Verify(Server, Offset, Ret);
    }

    for (j = 1; j <= ARRAYSIZE(Buffers); j++)
    {
        for (i = 0, Total = 0; i < j; i++)
        {
            Buffers[i].len = i % 3 == 1 ? 0 : 100 * i + 1;
            Buffers[i].buf = (char *)Data + Total;
            Total += Buffers[i].len;
        }
        Fill(Data, Offset, Total);
        Sent = 0xdeadbeef;
        Ret = WSASend(Client, Buffers, j, &Sent, 0, NULL, NULL);
        ok(Ret == 0, "%lu buffers: error %d\n", j, WSAGetLastError());
        ok(Sent == Total, "%lu buffers: sent %lu of %lu\n", j, Sent, (ULONG)Total);
        Offset += Verify(Server, Offset, Total);
    }

    /* A buffer that turns unreadable half way sends nothing, and what follows it arrives in order */
    Pages = VirtualAlloc(NULL, 2 * Info.dwPageSize, MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
    memset(Pages, 0xEE, 2 * Info.dwPageSize);
    ok(VirtualProtect(Pages + Info.dwPageSize, Info.dwPageSize, PAGE_NOACCESS, &Old), "VirtualProtect failed\n");
    Ret = send(Client, (char *)Pages + Info.dwPageSize - 100, 200, 0);
    Error = WSAGetLastError();
    ok(Ret == SOCKET_ERROR && Error == WSAEFAULT, "half a buffer: %d, error %d\n", Ret, Error);
    Buffers[0].buf = (char *)Pages;
    Buffers[0].len = 50;
    Buffers[1].buf = (char *)Pages + Info.dwPageSize;
    Buffers[1].len = 50;
    Ret = WSASend(Client, Buffers, 2, &Sent, 0, NULL, NULL);
    Error = WSAGetLastError();
    ok(Ret == SOCKET_ERROR && Error == WSAEFAULT, "second buffer: %d, error %d\n", Ret, Error);
    VirtualFree(Pages, 0, MEM_RELEASE);
    Fill(Data, Offset, 500);
    Ret = send(Client, (char *)Data, 500, 0);
    ok(Ret == 500, "after a bad buffer: %d\n", Ret);
    Offset += Verify(Server, Offset, 500);

    /* Nobody reads: the sender is told to wait, not writable, and everything it was told is sent arrives */
    ioctlsocket(Client, FIONBIO, &One);
    Start = Offset;
    for (i = 0; Offset - Start < 64000000 && i < 100000; )
    {
        Fill(Data, Offset, 1000);
        Ret = send(Client, (char *)Data, 1000, 0);
        if (Ret > 0)
        {
            Offset += Ret;
            continue;
        }
        Error = WSAGetLastError();
        if (Ret != SOCKET_ERROR || Error != WSAEWOULDBLOCK)
            break;
        FD_ZERO(&Set);
        FD_SET(Client, &Set);
        if (select(0, NULL, &Set, NULL, &Now) == 0)
            break;
        i++;
    }
    ok(Offset - Start < 64000000, "a reader that reads nothing was sent %lu bytes\n", (ULONG)(Offset - Start));
    ok(i < 100000, "writable %lu times without taking anything\n", i);
    ok(Ret == SOCKET_ERROR && Error == WSAEWOULDBLOCK, "full: %d, error %d\n", Ret, Error);
    Verify(Server, Start, Offset - Start);
    FD_ZERO(&Set);
    FD_SET(Client, &Set);
    Ret = select(0, NULL, &Set, NULL, NULL);
    ok(Ret == 1, "drained but not writable: %d\n", Ret);

    /* A send is taken whole as long as there is any room, however long it is */
    for (i = 0; i < ARRAYSIZE(Large); i++)
    {
        Pages = VirtualAlloc(NULL, Large[i], MEM_RESERVE | MEM_COMMIT, PAGE_READWRITE);
        Fill(Pages, Offset, Large[i]);
        Ret = send(Client, (char *)Pages, Large[i], 0);
        ok(Ret == (int)Large[i], "%lu: sent %d, error %d\n", Large[i], Ret, WSAGetLastError());
        VirtualFree(Pages, 0, MEM_RELEASE);
        Fill(Data, Offset + Large[i], 1000);
        j = send(Client, (char *)Data, 1000, 0);
        trace("%lu: the next send returns %d, error %d\n", Large[i], (int)j, WSAGetLastError());
        if (Ret > 0)
            Offset += Verify(Server, Offset, Ret + ((int)j > 0 ? j : 0));
        FD_ZERO(&Set);
        FD_SET(Client, &Set);
        ok(select(0, NULL, &Set, NULL, NULL) == 1, "%lu: not writable\n", Large[i]);
    }

    Ret = send(Client, (char *)Data, 0, 0);
    ok(Ret == 0, "empty send: %d\n", Ret);
    Fill(Data, Offset, 300);
    ok(send(Client, (char *)Data, 300, 0) == 300, "last send: error %d\n", WSAGetLastError());
    ok(shutdown(Client, SD_SEND) == 0, "shutdown: error %d\n", WSAGetLastError());
    Ret = send(Client, (char *)Data, 1, 0);
    Error = WSAGetLastError();
    ok(Ret == SOCKET_ERROR && Error == WSAESHUTDOWN, "after shutdown: %d, error %d\n", Ret, Error);
    Verify(Server, Offset, 300);
    Ret = recv(Server, (char *)Data, 1, 0);
    ok(Ret == 0, "end of stream: %d\n", Ret);

    closesocket(Server);
    closesocket(Client);
    WSACleanup();
}
