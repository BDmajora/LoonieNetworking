/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     PPTP (RFC 2637)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

#define PPTP_PORT               1723
#define PPTP_COOKIE             0x1A2B3C4D
#define PPTP_VERSION            0x0100

#define MSG_START               1
#define MSG_START_REPLY         2
#define MSG_STOP                3
#define MSG_STOP_REPLY          4
#define MSG_ECHO                5
#define MSG_ECHO_REPLY          6
#define MSG_CALL                7
#define MSG_CALL_REPLY          8
#define MSG_CLEAR               12
#define MSG_DISCONNECT          13
#define MSG_LINK                15

#define HEADER_SIZE             12      /* length, kind, cookie, message, reserved */
#define START_SIZE              156
#define CALL_SIZE               168
#define CONTROL_SIZE            256

#define PROTOCOL_GRE            47
#define GRE_KEY                 0x20
#define GRE_SEQUENCE            0x10
#define GRE_ACKNOWLEDGE         0x80
#define GRE_VERSION             1
#define GRE_PPP                 0x880B
#define GRE_HEADER              16      /* with both numbers */
#define GRE_WINDOW              64

#define RECEIVE_BATCH           64
#define ANSWER_TIME             30000
#define NEGOTIATION_TIME        60000
#define ECHO_TIME               60000
#define CLOSE_TIME              1000
#define LINK_SPEED              1000000000ull

typedef enum _PPTP_STATE
{
    PptpStarting,
    PptpCalling,
    PptpCalled,
    PptpClearing,
    PptpStopping
} PPTP_STATE;

typedef struct _PPTP
{
    PCONNECTION Connection;
    SOCKET Control;
    SOCKET Data;
    WSAEVENT Event;
    PPTP_STATE State;
    BOOL Done;
    DWORD Error;
    USHORT Call;
    USHORT PeerCall;
    ULONG Sequence;             /* of the next packet */
    ULONG Expected;
    BOOL Acknowledge;           /* something came that no packet has confirmed */
    BOOL EchoPending;
    ULONGLONG Deadline;
    ULONG Used;
    UCHAR Message[CONTROL_SIZE];
    PUCHAR Buffer;              /* a packet on its way out, behind room for the headers */
    PUCHAR Datagram;
} PPTP, *PPPTP;

static
VOID
Fail(
    _Inout_ PPPTP Pptp,
    _In_ DWORD Error)
{
    ASSERT(Error != NO_ERROR);
    if (!Pptp->Error)
        Pptp->Error = Error;
    Pptp->Done = TRUE;
}

static
USHORT
Get16(
    _In_reads_(2) const UCHAR *Data)
{
    return Data[0] << 8 | Data[1];
}

static
ULONG
Get32(
    _In_reads_(4) const UCHAR *Data)
{
    return (ULONG)Get16(Data) << 16 | Get16(Data + 2);
}

static
VOID
Put16(
    _Out_writes_(2) PUCHAR Data,
    _In_ ULONG Value)
{
    Data[0] = (UCHAR)(Value >> 8);
    Data[1] = (UCHAR)Value;
}

static
VOID
Put32(
    _Out_writes_(4) PUCHAR Data,
    _In_ ULONG Value)
{
    Put16(Data, Value >> 16);
    Put16(Data + 2, Value);
}

static
VOID
SendControl(
    _Inout_ PPPTP Pptp,
    _Inout_updates_(Length) PUCHAR Message,
    _In_ USHORT Type,
    _In_ ULONG Length)
{
    Put16(Message, Length);
    Put16(Message + 2, 1);
    Put32(Message + 4, PPTP_COOKIE);
    Put16(Message + 8, Type);
    /* The few bytes of these messages always fit unless the server stopped to read */
    if (send(Pptp->Control, (const char *)Message, Length, 0) != (INT)Length)
        Fail(Pptp, ERROR_DISCONNECTION);
}

static
VOID
AskStart(
    _Inout_ PPPTP Pptp)
{
    UCHAR Message[START_SIZE] = {0};
    CHAR Name[MAX_COMPUTERNAME_LENGTH + 1] = "LiberNT";
    DWORD Size = sizeof(Name);

    GetComputerNameA(Name, &Size);
    Put16(Message + 12, PPTP_VERSION);
    Put32(Message + 16, 1);
    Put32(Message + 20, 1);
    RtlCopyMemory(Message + 28, Name, strlen(Name));
    strcpy((PCHAR)Message + 92, "LiberNT");
    SendControl(Pptp, Message, MSG_START, sizeof(Message));
}

static
VOID
AskCall(
    _Inout_ PPPTP Pptp)
{
    UCHAR Message[CALL_SIZE] = {0};

    Put16(Message + 12, Pptp->Call);
    Put32(Message + 16, 300);
    Put32(Message + 20, 100000000);
    Put32(Message + 24, 2);
    Put32(Message + 28, 3);
    Put16(Message + 32, GRE_WINDOW);
    SendControl(Pptp, Message, MSG_CALL, sizeof(Message));
}

static
VOID
AcceptCall(
    _Inout_ PPPTP Pptp)
{
    PCONNECTION Connection = Pptp->Connection;
    UCHAR Message[24] = {0};

    /* No character of a link of packets has to be escaped, but that is for the PPP of both ends to say */
    Put16(Message + 12, Pptp->PeerCall);
    Put32(Message + 16, 0xFFFFFFFF);
    Put32(Message + 20, 0xFFFFFFFF);
    SendControl(Pptp, Message, MSG_LINK, sizeof(Message));

    Pptp->State = PptpCalled;
    Pptp->Deadline = GetTickCount64() + NEGOTIATION_TIME;
    Connection->Linked = TRUE;
    ConnectionReport(Connection, RASCS_DeviceConnected, 0);
    ConnectionReport(Connection, RASCS_AllDevicesConnected, 0);
    ConnectionReport(Connection, RASCS_Authenticate, 0);
    PppStart(&Connection->Ppp, GetTickCount64());
}

static
VOID
Stop(
    _Inout_ PPPTP Pptp)
{
    UCHAR Message[16] = {0};

    Message[12] = 1;
    Pptp->State = PptpStopping;
    SendControl(Pptp, Message, MSG_STOP, sizeof(Message));
}

/* Ends the call and then the connection to the server, which confirms both */
static
VOID
Close(
    _Inout_ PPPTP Pptp,
    _In_ DWORD Error)
{
    UCHAR Message[16] = {0};

    if (Pptp->State >= PptpClearing || Pptp->Done)
        return;
    if (!Pptp->Error)
        Pptp->Error = Error;
    Pptp->Deadline = GetTickCount64() + CLOSE_TIME;
    if (Pptp->State == PptpCalled)
    {
        Pptp->State = PptpClearing;
        Put16(Message + 12, Pptp->Call);
        SendControl(Pptp, Message, MSG_CLEAR, sizeof(Message));
    }
    else
    {
        Stop(Pptp);
    }
}

/* Frame has GRE_HEADER bytes before it that are free to use */
static
VOID
SendData(
    _Inout_ PPPTP Pptp,
    _Inout_ PUCHAR Frame,
    _In_ ULONG Length)
{
    PUCHAR Header = Frame - (Pptp->Acknowledge ? GRE_HEADER : GRE_HEADER - 4);
    ULONG Offset = 8;

    if (Length)
    {
        Put32(Header + Offset, Pptp->Sequence++);
        Offset += 4;
    }
    else
    {
        ASSERT(Pptp->Acknowledge);
        Header += 4;
    }
    if (Pptp->Acknowledge)
    {
        Put32(Header + Offset, Pptp->Expected - 1);
        Offset += 4;
    }
    Header[0] = GRE_KEY | (Length ? GRE_SEQUENCE : 0);
    Header[1] = (Pptp->Acknowledge ? GRE_ACKNOWLEDGE : 0) | GRE_VERSION;
    Put16(Header + 2, GRE_PPP);
    Put16(Header + 4, Length);
    Put16(Header + 6, Pptp->PeerCall);
    Pptp->Acknowledge = FALSE;
    send(Pptp->Data, (const char *)Header, Offset + Length, 0);
}

/* A silent link means that something on the way does not let GRE through */
static
DWORD
LinkError(
    _In_ const PPTP *Pptp,
    _In_ DWORD Error)
{
    return (Error == ERROR_PPP_TIMEOUT || Error == ERROR_PPP_NO_RESPONSE) && !Pptp->Expected ? ERROR_VPN_GRE_BLOCKED : Error;
}

static
VOID
SendFrame(
    PVOID Context,
    const UCHAR *Frame,
    ULONG Length)
{
    PPPTP Pptp = Context;

    ASSERT(Length && Length <= RASVPN_MAX_PACKET);
    RtlCopyMemory(Pptp->Buffer + GRE_HEADER, Frame, Length);
    SendData(Pptp, Pptp->Buffer + GRE_HEADER, Length);
}

static
VOID
Notify(
    PVOID Context,
    PPP_EVENT Event)
{
    PPPTP Pptp = Context;
    PCONNECTION Connection = Pptp->Connection;
    DWORD Error;

    switch (Event)
    {
        case PppAuthenticating:
            break;

        case PppAuthenticated:
            ConnectionReport(Connection, RASCS_AuthNotify, 0);
            ConnectionReport(Connection, RASCS_AuthProject, 0);
            break;

        case PppNetworkUp:
            Error = ConnectionPppUp(Connection, LINK_SPEED);
            Pptp->Deadline = GetTickCount64() + ECHO_TIME;
            if (Error != NO_ERROR)
                Close(Pptp, Error);
            break;

        case PppClosed:
            Close(Pptp, LinkError(Pptp, Connection->Ppp.Error));
            break;
    }
}

static
VOID
HandleControl(
    _Inout_ PPPTP Pptp,
    _In_ ULONG Length)
{
    PUCHAR Message = Pptp->Message;
    UCHAR Answer[20] = {0};

    switch (Get16(Message + 8))
    {
        case MSG_START_REPLY:
            if (Pptp->State != PptpStarting || Length < START_SIZE)
                break;
            if (Message[14] != 1)
            {
                DPRINT1("The server refuses a connection: %u, %u\n", Message[14], Message[15]);
                Fail(Pptp, ERROR_VPN_DISCONNECT);
                break;
            }
            Pptp->State = PptpCalling;
            AskCall(Pptp);
            break;

        case MSG_CALL_REPLY:
            if (Pptp->State != PptpCalling || Length < 32 || Get16(Message + 14) != Pptp->Call)
                break;
            if (Message[16] != 1)
            {
                DPRINT1("The server refuses the call: %u, %u\n", Message[16], Message[17]);
                Close(Pptp, ERROR_VPN_DISCONNECT);
                break;
            }
            Pptp->PeerCall = Get16(Message + 12);
            AcceptCall(Pptp);
            break;

        case MSG_ECHO:
            if (Length < 16)
                break;
            RtlCopyMemory(Answer + 12, Message + 12, 4);
            Answer[16] = 1;
            SendControl(Pptp, Answer, MSG_ECHO_REPLY, 20);
            break;

        case MSG_ECHO_REPLY:
            Pptp->EchoPending = FALSE;
            break;

        case MSG_DISCONNECT:
            if (Pptp->State == PptpClearing)
            {
                Stop(Pptp);
            }
            else if (Pptp->State <= PptpCalled)
            {
                DPRINT1("The server ends the call\n");
                if (!Pptp->Error)
                    Pptp->Error = Pptp->State == PptpCalled ? ERROR_DISCONNECTION : ERROR_VPN_DISCONNECT;
                Pptp->Deadline = GetTickCount64() + CLOSE_TIME;
                Stop(Pptp);
            }
            break;

        case MSG_STOP:
            Answer[12] = 1;
            SendControl(Pptp, Answer, MSG_STOP_REPLY, 16);
            Fail(Pptp, Pptp->State >= PptpCalled ? ERROR_DISCONNECTION : ERROR_VPN_DISCONNECT);
            break;

        case MSG_STOP_REPLY:
            if (Pptp->State == PptpStopping)
                Pptp->Done = TRUE;
            break;
    }
}

/* TRUE when there may be more */
static
BOOL
ReadControl(
    _Inout_ PPPTP Pptp)
{
    ULONG Length = HEADER_SIZE;
    INT Got;

    if (Pptp->Used >= HEADER_SIZE)
        Length = Get16(Pptp->Message);
    ASSERT(Pptp->Used < Length && Length <= sizeof(Pptp->Message));
    Got = recv(Pptp->Control, (char *)Pptp->Message + Pptp->Used, Length - Pptp->Used, 0);
    if (Got == SOCKET_ERROR && WSAGetLastError() == WSAEWOULDBLOCK)
        return FALSE;
    if (Got <= 0)
    {
        Fail(Pptp, ERROR_DISCONNECTION);
        return FALSE;
    }
    Pptp->Used += Got;
    if (Pptp->Used < Length)
        return TRUE;
    if (Pptp->Used == HEADER_SIZE)
    {
        Length = Get16(Pptp->Message);
        if (Length <= HEADER_SIZE || Length > sizeof(Pptp->Message) || Get16(Pptp->Message + 2) != 1 || Get32(Pptp->Message + 4) != PPTP_COOKIE)
        {
            Fail(Pptp, ERROR_DISCONNECTION);
            return FALSE;
        }
        return TRUE;
    }
    Pptp->Used = 0;
    HandleControl(Pptp, Length);
    return !Pptp->Done;
}

/* TRUE when there may be more */
static
BOOL
ReadData(
    _Inout_ PPPTP Pptp)
{
    PCONNECTION Connection = Pptp->Connection;
    PUCHAR Data = Pptp->Datagram, Packet;
    ULONG Length, Offset = 8, Size, Sequence, PacketLength;
    INT Got = recv(Pptp->Data, (char *)Data, 65535, 0);

    if (Got == SOCKET_ERROR)
        return WSAGetLastError() == WSAECONNRESET || WSAGetLastError() == WSAENETRESET || WSAGetLastError() == WSAEMSGSIZE;
    Length = Got;
    if (Connection->Server.si_family == AF_INET)
    {
        /* The header of IP comes along */
        if (Length < 20 || Length < (Data[0] & 0xFu) * 4)
            return TRUE;
        Length -= (Data[0] & 0xF) * 4;
        Data += (Data[0] & 0xF) * 4;
    }
    if (Length < 8 || (Data[0] & ~GRE_SEQUENCE) != GRE_KEY || (Data[1] & 0x7F) != GRE_VERSION || Get16(Data + 2) != GRE_PPP ||
        Get16(Data + 6) != Pptp->Call || !(Data[0] & GRE_SEQUENCE) || Pptp->State != PptpCalled)
        return TRUE;
    Size = Get16(Data + 4);
    if (Data[1] & GRE_ACKNOWLEDGE)
        Offset += 4;
    Offset += 4;
    if (!Size || Offset + Size > Length)
        return TRUE;
    Sequence = Get32(Data + 8);
    /* What was overtaken cannot be decrypted anymore, and PPP needs its packets in order */
    if ((LONG)(Sequence - Pptp->Expected) < 0)
        return TRUE;
    Pptp->Expected = Sequence + 1;
    Pptp->Acknowledge = TRUE;
    Packet = PppReceive(&Connection->Ppp, Data + Offset, Size, &PacketLength, GetTickCount64());
    if (Packet && Connection->Tunnel.WriteBuffer && TunnelQueueWrite(&Connection->Tunnel, Packet, PacketLength) != NO_ERROR)
        Close(Pptp, ERROR_HARDWARE_FAILURE);
    return TRUE;
}

static
VOID
SendTunnelPackets(
    _Inout_ PPPTP Pptp,
    _In_ ULONG Length)
{
    PUCHAR Buffer = Pptp->Connection->Tunnel.ReadBuffer, Room = Pptp->Buffer + GRE_HEADER + PPP_HEADROOM, Frame;
    ULONG Offset = 0, FrameLength;
    RASVPN_PACKET Header;

    if (Pptp->State != PptpCalled)
        return;
    while (Offset + sizeof(Header) < Length)
    {
        RtlCopyMemory(&Header, Buffer + Offset, sizeof(Header));
        ASSERT(Header.Length != 0 && Offset + sizeof(Header) + Header.Length <= Length);
        ASSERT(Header.Length <= RASVPN_MAX_PACKET);
        RtlCopyMemory(Room, Buffer + Offset + sizeof(Header), Header.Length);
        Frame = PppWrap(&Pptp->Connection->Ppp, Room, Header.Length, &FrameLength);
        if (Frame)
            SendData(Pptp, Frame, FrameLength);
        Offset += RASVPN_PACKET_SPACE(Header.Length);
    }
}

/* Does what is due. The time of the next */
static
ULONGLONG
Housekeeping(
    _Inout_ PPPTP Pptp,
    _In_ ULONGLONG Now)
{
    PPPP Ppp = &Pptp->Connection->Ppp;
    UCHAR Message[16] = {0};
    ULONGLONG Due = Pptp->State == PptpCalled ? PppDeadline(Ppp) : 0;

    if (Due && Now >= Due)
    {
        PppTimer(Ppp, Now);
        Due = PppDeadline(Ppp);
    }
    if (Now >= Pptp->Deadline && !Pptp->Done)
    {
        if (Pptp->State >= PptpClearing)
        {
            Pptp->Done = TRUE;
        }
        else if (Pptp->State != PptpCalled)
        {
            Fail(Pptp, ERROR_VPN_DISCONNECT);
        }
        else if (!Ppp->Up || Pptp->EchoPending)
        {
            Close(Pptp, Ppp->Up ? ERROR_DISCONNECTION : LinkError(Pptp, ERROR_PPP_TIMEOUT));
        }
        else
        {
            CryptoRandom(Message + 12, 4);
            Pptp->EchoPending = TRUE;
            Pptp->Deadline = Now + ECHO_TIME;
            SendControl(Pptp, Message, MSG_ECHO, sizeof(Message));
        }
    }
    return Due ? min(Due, Pptp->Deadline) : Pptp->Deadline;
}

static
VOID
Pump(
    _Inout_ PPPTP Pptp)
{
    PCONNECTION Connection = Pptp->Connection;
    PTUNNEL Tunnel = &Connection->Tunnel;
    ULONGLONG Now, Deadline;
    BOOL Stopped = FALSE, More;
    HANDLE Handles[3];
    ULONG Batch, Length, Count;
    DWORD Wait;

    while (!Pptp->Done)
    {
        /* First, so that what arrives while the sockets are read wakes the wait below */
        WSAResetEvent(Pptp->Event);
        while (!Pptp->Done && ReadControl(Pptp));
        for (Batch = 0, More = TRUE; Batch < RECEIVE_BATCH && More && !Pptp->Done; Batch++)
            More = ReadData(Pptp);
        if (Pptp->Acknowledge && Pptp->State == PptpCalled)
            SendData(Pptp, Pptp->Buffer + GRE_HEADER, 0);
        if (Tunnel->WriteBuffer && TunnelFlushWrite(Tunnel) != NO_ERROR)
            Close(Pptp, ERROR_HARDWARE_FAILURE);
        Now = GetTickCount64();
        Deadline = Housekeeping(Pptp, Now);
        if (Pptp->Done)
            break;
        if (Tunnel->LinkUp && !Tunnel->Reading && Pptp->State == PptpCalled && TunnelStartRead(Tunnel) != NO_ERROR)
        {
            Close(Pptp, ERROR_HARDWARE_FAILURE);
            continue;
        }

        Handles[0] = Pptp->Event;
        Count = 1;
        if (!Stopped)
            Handles[Count++] = Connection->Stop;
        if (Tunnel->Reading)
            Handles[Count++] = Tunnel->ReadOverlapped.hEvent;
        Wait = WaitForMultipleObjects(Count, Handles, FALSE, More || Deadline <= Now ? 0 : (DWORD)min(Deadline - Now, 60000));
        if (Wait == WAIT_OBJECT_0 || Wait >= WAIT_OBJECT_0 + Count)
            continue;
        if (Handles[Wait - WAIT_OBJECT_0] == Connection->Stop)
        {
            Stopped = TRUE;
            if (Pptp->State == PptpCalled)
                PppStop(&Connection->Ppp, ERROR_USER_DISCONNECTION, Now);
            else
                Close(Pptp, ERROR_USER_DISCONNECTION);
        }
        else if (TunnelFinishRead(Tunnel, &Length) != NO_ERROR)
        {
            Close(Pptp, ERROR_HARDWARE_FAILURE);
        }
        else
        {
            SendTunnelPackets(Pptp, Length);
        }
    }
}

static
DWORD
OpenData(
    _Inout_ PPPTP Pptp)
{
    SOCKADDR_INET Server = Pptp->Connection->Server;
    INT Size = 4 * 1024 * 1024;

    /* Connected, so that only the server is heard */
    Server.Ipv4.sin_port = 0;
    Pptp->Data = WSASocketW(Server.si_family, SOCK_RAW, PROTOCOL_GRE, NULL, 0, WSA_FLAG_OVERLAPPED | WSA_FLAG_NO_HANDLE_INHERIT);
    if (Pptp->Data == INVALID_SOCKET || connect(Pptp->Data, (const struct sockaddr *)&Server, sizeof(Server)) == SOCKET_ERROR)
        return HRESULT_FROM_WIN32(WSAGetLastError());
    setsockopt(Pptp->Data, SOL_SOCKET, SO_RCVBUF, (const char *)&Size, sizeof(Size));
    setsockopt(Pptp->Data, SOL_SOCKET, SO_SNDBUF, (const char *)&Size, sizeof(Size));
    if (WSAEventSelect(Pptp->Data, Pptp->Event, FD_READ) == SOCKET_ERROR)
        return HRESULT_FROM_WIN32(WSAGetLastError());
    return NO_ERROR;
}

DWORD
PptpRun(
    PCONNECTION Connection)
{
    PPPTP Pptp = calloc(1, sizeof(*Pptp));
    DWORD Error = ERROR_NOT_ENOUGH_MEMORY;

    if (!Pptp)
        return Error;
    Pptp->Connection = Connection;
    Pptp->Control = Pptp->Data = INVALID_SOCKET;
    Pptp->Buffer = malloc(GRE_HEADER + PPP_HEADROOM + RASVPN_MAX_PACKET);
    Pptp->Datagram = malloc(65536);
    do
        CryptoRandom(&Pptp->Call, sizeof(Pptp->Call));
    while (!Pptp->Call);
    if (Pptp->Buffer && Pptp->Datagram)
        Error = SocketConnect(Connection, PPTP_PORT, &Pptp->Control, &Pptp->Event);
    if (Error == NO_ERROR)
        Error = OpenData(Pptp);
    if (Error == NO_ERROR)
    {
        ConnectionPreparePpp(Connection);
        Connection->Ppp.Context = Pptp;
        Connection->Ppp.Send = SendFrame;
        Connection->Ppp.Notify = Notify;
        Connection->Ppp.Mru = 1400;
        Connection->Ppp.WantMppe = Connection->Dial.Encryption != ET_None;
        Connection->Ppp.RequireMppe = Connection->Dial.Encryption == ET_Require || Connection->Dial.Encryption == ET_RequireMax;
        Pptp->Deadline = GetTickCount64() + ANSWER_TIME;
        AskStart(Pptp);
        Pump(Pptp);
        Error = Pptp->Error;
        ASSERT(Error != NO_ERROR);
    }
    if (Pptp->Control != INVALID_SOCKET)
        closesocket(Pptp->Control);
    if (Pptp->Data != INVALID_SOCKET)
        closesocket(Pptp->Data);
    if (Pptp->Event)
        WSACloseEvent(Pptp->Event);
    free(Pptp->Buffer);
    free(Pptp->Datagram);
    free(Pptp);
    return Error;
}
