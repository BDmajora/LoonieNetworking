/*
 * PROJECT:     LiberNT API tests
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Test that a datagram receiver keeps reading while more arrives than it can take
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "ws2_32.h"

#define DATAGRAM_SIZE 1200
#define SENDER_COUNT 3
#define WINDOW_COUNT 4
#define FLOOD_FACTOR 16
#define FAILURE_TIMEOUT_MS 2000

typedef struct _FLOOD_CONTEXT
{
    struct sockaddr_in To;
    volatile LONG Stop;
    volatile LONG Sent;
    LONG Limit;
} FLOOD_CONTEXT, *PFLOOD_CONTEXT;

static
SOCKET
OpenReceiver(
    _Out_ struct sockaddr_in *Address,
    _In_ int Window)
{
    int Length = sizeof(*Address);
    SOCKET Socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);

    ZeroMemory(Address, sizeof(*Address));
    Address->sin_family = AF_INET;
    Address->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    ok(Socket != INVALID_SOCKET, "socket failed with %d\n", WSAGetLastError());
    ok(bind(Socket, (const struct sockaddr *)Address, sizeof(*Address)) == 0, "bind failed with %d\n", WSAGetLastError());
    ok(getsockname(Socket, (struct sockaddr *)Address, &Length) == 0, "getsockname failed with %d\n", WSAGetLastError());
    ok(setsockopt(Socket, SOL_SOCKET, SO_RCVBUF, (const char *)&Window, sizeof(Window)) == 0,
       "SO_RCVBUF failed with %d\n", WSAGetLastError());
    return Socket;
}

static
DWORD
WINAPI
FloodThread(
    _In_ LPVOID Parameter)
{
    PFLOOD_CONTEXT Context = Parameter;
    SOCKET Socket = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    CHAR Data[DATAGRAM_SIZE] = { 0 };

    while (!ReadAcquire(&Context->Stop) && InterlockedIncrement(&Context->Sent) <= Context->Limit)
        sendto(Socket, Data, sizeof(Data), 0, (const struct sockaddr *)&Context->To, sizeof(Context->To));
    closesocket(Socket);
    return 0;
}

/* The senders stop once they have sent many times what the reader asks for, so a starved reader comes up short */
static
void
TestReadDuringFlood(
    _In_ int Window)
{
    FLOOD_CONTEXT Context = { 0 };
    HANDLE Threads[SENDER_COUNT];
    CHAR Data[DATAGRAM_SIZE];
    DWORD Timeout = FAILURE_TIMEOUT_MS;
    LONG Sent;
    SOCKET Receiver = OpenReceiver(&Context.To, Window);
    int Wanted = Window / DATAGRAM_SIZE * WINDOW_COUNT, Received = 0, Index;

    Context.Limit = Wanted * FLOOD_FACTOR;
    ok(setsockopt(Receiver, SOL_SOCKET, SO_RCVTIMEO, (const char *)&Timeout, sizeof(Timeout)) == 0,
       "SO_RCVTIMEO failed with %d\n", WSAGetLastError());
    for (Index = 0; Index < SENDER_COUNT; Index++)
    {
        Threads[Index] = CreateThread(NULL, 0, FloodThread, &Context, 0, NULL);
        ok(Threads[Index] != NULL, "CreateThread failed with %lu\n", GetLastError());
    }
    while (Received < Wanted && recv(Receiver, Data, sizeof(Data), 0) == sizeof(Data))
        Received++;
    Sent = ReadAcquire(&Context.Sent);
    InterlockedExchange(&Context.Stop, 1);
    WaitForMultipleObjects(SENDER_COUNT, Threads, TRUE, INFINITE);
    for (Index = 0; Index < SENDER_COUNT; Index++)
        CloseHandle(Threads[Index]);

    ok(Received == Wanted, "window %d: read %d of %d datagrams while %ld were sent\n", Window, Received, Wanted, Sent);
    trace("window %d: %d datagrams read while %ld were sent\n", Window, Received, Sent);
    closesocket(Receiver);
}

/* What a socket keeps while nobody reads is one receive buffer, however many layers hold it */
static
void
TestKeptDatagrams(
    _In_ int Window,
    _In_ int Size)
{
    struct sockaddr_in To, FenceTo;
    CHAR Data[1500] = { 0 };
    SOCKET Receiver = OpenReceiver(&To, Window), Fence = OpenReceiver(&FenceTo, 65536);
    SOCKET Sender = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
    int Expected = (Window + Size - 1) / Size, Count = Expected * 3, Received = 0, Index;
    u_long Mode = 1;

    for (Index = 0; Index < Count; Index++)
        sendto(Sender, Data, Size, 0, (const struct sockaddr *)&To, sizeof(To));
    sendto(Sender, Data, 1, 0, (const struct sockaddr *)&FenceTo, sizeof(FenceTo));
    ok(recv(Fence, Data, sizeof(Data), 0) == 1, "fence recv failed with %d\n", WSAGetLastError());

    ok(ioctlsocket(Receiver, FIONBIO, &Mode) == 0, "FIONBIO failed with %d\n", WSAGetLastError());
    while (recv(Receiver, Data, sizeof(Data), 0) == Size)
        Received++;
    ok(WSAGetLastError() == WSAEWOULDBLOCK, "the last recv failed with %d\n", WSAGetLastError());
    ok(Received == Expected, "window %d: kept %d datagrams of %d bytes, expected %d\n", Window, Received, Size, Expected);

    closesocket(Sender);
    closesocket(Fence);
    closesocket(Receiver);
}

START_TEST(udp_flood)
{
    WSADATA WsaData;

    ok(WSAStartup(MAKEWORD(2, 2), &WsaData) == 0, "WSAStartup failed\n");
    TestKeptDatagrams(65536, 1000);
    TestKeptDatagrams(65536, 1200);
    TestKeptDatagrams(20000, 100);
    TestKeptDatagrams(300000, 1400);
    TestReadDuringFlood(65536);
    TestReadDuringFlood(1 << 20);
    WSACleanup();
}
