/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Finding and reaching the server
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define MAX_ADDRESSES 8

/* The host part of "vpn.example.org", "vpn.example.org:8443", "10.0.0.1:8443" and "[fd00::1]:8443" */
static
BOOL
SplitServer(
    _In_ PCWSTR Server,
    _Out_writes_(257) PWSTR Host,
    _Inout_ USHORT *Port)
{
    PWSTR Colon, End;
    ULONG Value;

    while (*Server == ' ')
        Server++;
    if (*Server == '[')
    {
        wcscpy(Host, Server + 1);
        End = wcschr(Host, ']');
        if (!End)
            return FALSE;
        *End++ = 0;
        Colon = *End == ':' ? End : NULL;
    }
    else
    {
        wcscpy(Host, Server);
        Colon = wcschr(Host, ':');
        /* Two colons make an IPv6 address */
        if (Colon && wcschr(Colon + 1, ':'))
            Colon = NULL;
    }
    if (Colon)
    {
        *Colon = 0;
        Value = wcstoul(Colon + 1, &End, 10);
        if (!Value || Value > 65535 || *End)
            return FALSE;
        *Port = (USHORT)Value;
    }
    for (End = Host + wcslen(Host); End > Host && End[-1] == ' '; End--)
        End[-1] = 0;
    return Host[0] != 0;
}

DWORD
SocketResolve(
    PCONNECTION Connection,
    USHORT Port,
    SOCKADDR_INET *Addresses,
    ULONG *Count,
    PWSTR Host)
{
    ADDRINFOW Hints = {0}, *List, *Entry;
    INT Error;

    *Count = 0;
    if (!SplitServer(Connection->Dial.Server, Host, &Port))
        return ERROR_BAD_PHONE_NUMBER;
    Hints.ai_socktype = SOCK_STREAM;
    Hints.ai_flags = AI_ADDRCONFIG;
    Error = GetAddrInfoW(Host, NULL, &Hints, &List);
    if (Error)
        return HRESULT_FROM_WIN32(Error);
    for (Entry = List; Entry && *Count < MAX_ADDRESSES; Entry = Entry->ai_next)
    {
        if (Entry->ai_addrlen > sizeof(*Addresses) || (Entry->ai_family != AF_INET && Entry->ai_family != AF_INET6))
            continue;
        RtlZeroMemory(&Addresses[*Count], sizeof(*Addresses));
        RtlCopyMemory(&Addresses[*Count], Entry->ai_addr, Entry->ai_addrlen);
        Addresses[*Count].Ipv4.sin_port = htons(Port);
        ++*Count;
    }
    FreeAddrInfoW(List);
    return *Count ? NO_ERROR : HRESULT_FROM_WIN32(WSAHOST_NOT_FOUND);
}

VOID
SocketRemember(
    PCONNECTION Connection,
    SOCKET Socket,
    const SOCKADDR_INET *Server)
{
    INT Length = sizeof(Connection->Status.Local);

    Connection->Server = *Server;
    C_ASSERT(sizeof(*Server) == sizeof(Connection->Status.Remote));
    RtlCopyMemory(Connection->Status.Remote, Server, sizeof(*Server));
    getsockname(Socket, (struct sockaddr *)Connection->Status.Local, &Length);
}

DWORD
SocketConnect(
    PCONNECTION Connection,
    USHORT Port,
    SOCKET *Socket,
    WSAEVENT *Event)
{
    SOCKADDR_INET Addresses[MAX_ADDRESSES];
    WCHAR Host[257];
    WSANETWORKEVENTS Events;
    HANDLE Handles[2];
    ULONG Count, i;
    DWORD Error, Wait;
    BOOL On = TRUE;
    INT Size = 1024 * 1024;
    SOCKET s;

    Error = SocketResolve(Connection, Port, Addresses, &Count, Host);
    if (Error != NO_ERROR)
        return Error;
    *Event = WSACreateEvent();
    if (*Event == WSA_INVALID_EVENT)
        return ERROR_NOT_ENOUGH_MEMORY;

    for (i = 0; i < Count; i++)
    {
        s = WSASocketW(Addresses[i].si_family, SOCK_STREAM, IPPROTO_TCP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if (s == INVALID_SOCKET)
        {
            Error = HRESULT_FROM_WIN32(WSAGetLastError());
            continue;
        }
        setsockopt(s, IPPROTO_TCP, TCP_NODELAY, (const char *)&On, sizeof(On));
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&Size, sizeof(Size));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&Size, sizeof(Size));
        WSAEventSelect(s, *Event, FD_CONNECT | FD_READ | FD_WRITE | FD_CLOSE);
        if (connect(s, (const struct sockaddr *)&Addresses[i], sizeof(Addresses[i])) == SOCKET_ERROR && WSAGetLastError() != WSAEWOULDBLOCK)
        {
            Error = HRESULT_FROM_WIN32(WSAGetLastError());
            closesocket(s);
            continue;
        }

        Handles[0] = Connection->Stop;
        Handles[1] = *Event;
        for (;;)
        {
            Wait = WaitForMultipleObjects(2, Handles, FALSE, INFINITE);
            if (Wait == WAIT_OBJECT_0)
            {
                Error = ERROR_USER_DISCONNECTION;
                break;
            }
            if (WSAEnumNetworkEvents(s, *Event, &Events) == SOCKET_ERROR)
            {
                Error = HRESULT_FROM_WIN32(WSAGetLastError());
                break;
            }
            if (Events.lNetworkEvents & FD_CONNECT)
            {
                Error = Events.iErrorCode[FD_CONNECT_BIT] ? HRESULT_FROM_WIN32(Events.iErrorCode[FD_CONNECT_BIT]) : NO_ERROR;
                break;
            }
        }
        if (Error == NO_ERROR)
        {
            /* What came with FD_CONNECT is not signaled again */
            WSASetEvent(*Event);
            *Socket = s;
            SocketRemember(Connection, s, &Addresses[i]);
            return NO_ERROR;
        }
        closesocket(s);
        if (Error == ERROR_USER_DISCONNECTION)
            break;
    }
    WSACloseEvent(*Event);
    *Event = NULL;
    ASSERT(Error != NO_ERROR);
    return Error;
}

/* Both ports of IKE */
DWORD
SocketOpenIke(
    const SOCKADDR_INET Server[2],
    WSAEVENT Event,
    SOCKET Sockets[2])
{
    SOCKADDR_INET Local;
    INT Size = 4 * 1024 * 1024;
    ULONG i;
    SOCKET s;

    for (i = 0; i < 2; i++)
    {
        if (Sockets[i] != INVALID_SOCKET)
            closesocket(Sockets[i]);
        s = Sockets[i] = WSASocketW(Server[i].si_family, SOCK_DGRAM, IPPROTO_UDP, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
        if (s == INVALID_SOCKET)
            return HRESULT_FROM_WIN32(WSAGetLastError());
        RtlZeroMemory(&Local, sizeof(Local));
        Local.si_family = Server[i].si_family;
        Local.Ipv4.sin_port = Server[i].Ipv4.sin_port;
        /* Another program may own the well-known port; a server answers to any */
        if (bind(s, (const struct sockaddr *)&Local, sizeof(Local)) == SOCKET_ERROR)
        {
            Local.Ipv4.sin_port = 0;
            if (bind(s, (const struct sockaddr *)&Local, sizeof(Local)) == SOCKET_ERROR)
                return HRESULT_FROM_WIN32(WSAGetLastError());
        }
        setsockopt(s, SOL_SOCKET, SO_RCVBUF, (const char *)&Size, sizeof(Size));
        setsockopt(s, SOL_SOCKET, SO_SNDBUF, (const char *)&Size, sizeof(Size));
        if (WSAEventSelect(s, Event, FD_READ | FD_WRITE) == SOCKET_ERROR)
            return HRESULT_FROM_WIN32(WSAGetLastError());
    }
    return NO_ERROR;
}

/* The address packets to the server leave from */
DWORD
SocketLocalAddress(
    const SOCKADDR_INET *Server,
    SOCKADDR_INET *Local)
{
    INT Length = sizeof(*Local);
    DWORD Error = NO_ERROR;
    SOCKET s = socket(Server->si_family, SOCK_DGRAM, IPPROTO_UDP);

    RtlZeroMemory(Local, sizeof(*Local));
    if (s == INVALID_SOCKET || connect(s, (const struct sockaddr *)Server, sizeof(*Server)) == SOCKET_ERROR ||
        getsockname(s, (struct sockaddr *)Local, &Length) == SOCKET_ERROR)
        Error = HRESULT_FROM_WIN32(WSAGetLastError());
    if (s != INVALID_SOCKET)
        closesocket(s);
    return Error;
}
