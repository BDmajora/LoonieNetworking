/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test for a new connection that reuses the ports of one just closed by the server
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "ws2_32.h"

static UCHAR Used[65536];
static char Data[16];

static SOCKET Reconnect(SOCKET Listener, struct sockaddr_in *Server, struct sockaddr_in *Client, ULONG Round)
{
    SOCKET Out = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP), In;
    int Length = sizeof(*Client);

    ok(bind(Out, (struct sockaddr *)Client, sizeof(*Client)) == 0, "round %lu: bind error %d\n", Round, WSAGetLastError());
    ok(getsockname(Out, (struct sockaddr *)Client, &Length) == 0, "round %lu: error %d\n", Round, WSAGetLastError());
    if (connect(Out, (struct sockaddr *)Server, sizeof(*Server)) != 0)
    {
        ok(FALSE, "round %lu: connect error %d\n", Round, WSAGetLastError());
        closesocket(Out);
        return INVALID_SOCKET;
    }
    ok(TRUE, "\n");
    In = accept(Listener, NULL, NULL);
    ok(In != INVALID_SOCKET, "round %lu: accept error %d\n", Round, WSAGetLastError());
    closesocket(In);
    ok_int(recv(Out, Data, sizeof(Data), 0), 0);
    closesocket(Out);
    return Out;
}

/* The server keeps the port pair for a while, so a port chosen by the system must be another one each time */
static void TestChosenPorts(SOCKET Listener, struct sockaddr_in *Server)
{
    ULONG Round, Repeated = 0;

    for (Round = 0; Round < 2000; Round++)
    {
        struct sockaddr_in Client = { AF_INET };

        Client.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        if (Reconnect(Listener, Server, &Client, Round) == INVALID_SOCKET)
            break;
        Repeated += Used[ntohs(Client.sin_port)]++ != 0;
    }
    ok_int(Round, 2000);
    ok_int(Repeated, 0);
}

static void Test(void)
{
    struct sockaddr_in Server = { AF_INET }, Client = { AF_INET };
    SOCKET Listener = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    int Length = sizeof(Server);
    ULONG Round;

    Server.sin_addr.s_addr = Client.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ok_int(bind(Listener, (struct sockaddr *)&Server, sizeof(Server)), 0);
    ok_int(getsockname(Listener, (struct sockaddr *)&Server, &Length), 0);
    ok_int(listen(Listener, 5), 0);
    for (Round = 0; Round < 5; Round++)
    {
        if (Reconnect(Listener, &Server, &Client, Round) == INVALID_SOCKET)
            break;
    }
    TestChosenPorts(Listener, &Server);
    closesocket(Listener);
}

START_TEST(reconnect_same_port)
{
    WSADATA Winsock;

    ok_int(WSAStartup(MAKEWORD(2, 2), &Winsock), 0);
    Test();
    WSACleanup();
}
