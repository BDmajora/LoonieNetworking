/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     L2TP over IPsec (RFC 2661 and 3193)
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

#define L2TP_CONTROL            0x8000
#define L2TP_LENGTH             0x4000
#define L2TP_SEQUENCE           0x0800
#define L2TP_OFFSET             0x0200
#define L2TP_VERSION            2

#define MSG_SCCRQ               1
#define MSG_SCCRP               2
#define MSG_SCCCN               3
#define MSG_STOPCCN             4
#define MSG_HELLO               6
#define MSG_ICRQ                10
#define MSG_ICRP                11
#define MSG_ICCN                12
#define MSG_CDN                 14

#define AVP_MESSAGE             0
#define AVP_RESULT              1
#define AVP_VERSION             2
#define AVP_FRAMING             3
#define AVP_BEARER              4
#define AVP_HOST_NAME           7
#define AVP_VENDOR              8
#define AVP_TUNNEL              9
#define AVP_WINDOW              10
#define AVP_CHALLENGE           11
#define AVP_SESSION             14
#define AVP_SERIAL              15
#define AVP_FRAMING_TYPE        19
#define AVP_CONNECT_SPEED       24

#define AVP_MANDATORY           0x8000
#define AVP_HIDDEN              0x4000

#define DATA_HEADER             8
#define CONTROL_SIZE            512
#define QUEUE_LENGTH            8
#define RECEIVE_BATCH           64

#define NEGOTIATION_TIME        60000
#define HELLO_TIME              60000
#define CLOSE_TIME              1000
#define MAX_TRIES               6

#define LINK_SPEED              1000000000ull

typedef enum _L2TP_STATE
{
    L2tpSecuring,               /* IPsec is not there yet */
    L2tpTunnelAsked,
    L2tpCallAsked,
    L2tpCalled,
    L2tpClosing
} L2TP_STATE;

typedef struct _CONTROL_MESSAGE
{
    USHORT Number;
    ULONG Length;
    UCHAR Data[CONTROL_SIZE];
} CONTROL_MESSAGE, *PCONTROL_MESSAGE;

typedef struct _L2TP
{
    PCONNECTION Connection;
    PIKEV1 Ike;
    L2TP_STATE State;
    BOOL Done;
    DWORD Error;
    USHORT Tunnel;
    USHORT Session;
    USHORT PeerTunnel;
    USHORT PeerSession;
    USHORT Sent;                /* the number of the next message */
    USHORT Received;            /* the number that is expected */
    CONTROL_MESSAGE Queue[QUEUE_LENGTH];
    ULONG QueueCount;           /* messages the server has not confirmed */
    ULONG Tries;
    ULONGLONG RetryAt;
    ULONGLONG Deadline;
    ULONGLONG HeardAt;
    PUCHAR Buffer;              /* a packet on its way out, behind room for all headers */
} L2TP, *PL2TP;

static
VOID
Fail(
    _Inout_ PL2TP L2tp,
    _In_ DWORD Error)
{
    ASSERT(Error != NO_ERROR);
    if (!L2tp->Done && !L2tp->Error)
        L2tp->Error = Error;
    L2tp->Done = TRUE;
}

static
USHORT
Get16(
    _In_reads_(2) const UCHAR *Data)
{
    return Data[0] << 8 | Data[1];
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
SendRaw(
    _In_ PL2TP L2tp,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    PUCHAR Payload = L2tp->Buffer + IKEV1_HEADROOM;

    RtlCopyMemory(Payload, Data, Length);
    Ikev1Send(L2tp->Ike, Payload, Length);
}

/* What was received so far goes along with every message */
static
VOID
SendQueued(
    _In_ PL2TP L2tp,
    _Inout_ PCONTROL_MESSAGE Message)
{
    Put16(Message->Data + 4, L2tp->PeerTunnel);
    Put16(Message->Data + 10, L2tp->Received);
    SendRaw(L2tp, Message->Data, Message->Length);
}

static
VOID
Acknowledge(
    _In_ PL2TP L2tp)
{
    UCHAR Data[12] = {(L2TP_CONTROL | L2TP_LENGTH | L2TP_SEQUENCE) >> 8, L2TP_VERSION, 0, 12};

    Put16(Data + 4, L2tp->PeerTunnel);
    Put16(Data + 8, L2tp->Sent);
    Put16(Data + 10, L2tp->Received);
    SendRaw(L2tp, Data, sizeof(Data));
}

static
PCONTROL_MESSAGE
Begin(
    _Inout_ PL2TP L2tp,
    _In_ USHORT Type)
{
    PCONTROL_MESSAGE Message;
    UCHAR Number[2];

    if (L2tp->QueueCount == QUEUE_LENGTH)
    {
        Fail(L2tp, ERROR_DISCONNECTION);
        return NULL;
    }
    Message = &L2tp->Queue[L2tp->QueueCount];
    RtlZeroMemory(Message, sizeof(*Message));
    Message->Number = L2tp->Sent;
    Message->Length = 12;
    Put16(Message->Data, L2TP_CONTROL | L2TP_LENGTH | L2TP_SEQUENCE | L2TP_VERSION);
    Put16(Message->Data + 8, L2tp->Sent);
    Put16(Number, Type);
    Put16(Message->Data + 12, AVP_MANDATORY | 8);
    Put16(Message->Data + 16, AVP_MESSAGE);
    RtlCopyMemory(Message->Data + 18, Number, 2);
    Message->Length = 20;
    return Message;
}

static
VOID
Add(
    _Inout_ PCONTROL_MESSAGE Message,
    _In_ USHORT Type,
    _In_ BOOL Mandatory,
    _In_reads_bytes_(Length) const VOID *Value,
    _In_ ULONG Length)
{
    PUCHAR Data = Message->Data + Message->Length;

    ASSERT(Message->Length + 6 + Length <= sizeof(Message->Data));
    Put16(Data, (Mandatory ? AVP_MANDATORY : 0) | (6 + Length));
    Put16(Data + 4, Type);
    RtlCopyMemory(Data + 6, Value, Length);
    Message->Length += 6 + Length;
}

static
VOID
AddNumber(
    _Inout_ PCONTROL_MESSAGE Message,
    _In_ USHORT Type,
    _In_ ULONG Value,
    _In_ ULONG Bytes)
{
    UCHAR Data[4];

    ASSERT(Bytes == 2 || Bytes == 4);
    Put16(Data, Value >> 16);
    Put16(Data + 2, Value);
    Add(Message, Type, TRUE, Data + 4 - Bytes, Bytes);
}

static
VOID
Queue(
    _Inout_ PL2TP L2tp,
    _Inout_ PCONTROL_MESSAGE Message,
    _In_ USHORT Session)
{
    ASSERT(Message == &L2tp->Queue[L2tp->QueueCount]);
    Put16(Message->Data + 2, Message->Length);
    Put16(Message->Data + 6, Session);
    if (!L2tp->QueueCount++)
    {
        L2tp->Tries = 0;
        L2tp->RetryAt = GetTickCount64() + 1000;
    }
    L2tp->Sent++;
    SendQueued(L2tp, Message);
}

static
VOID
AskTunnel(
    _Inout_ PL2TP L2tp)
{
    static const CHAR Vendor[] = "LiberNT";
    CHAR Name[MAX_COMPUTERNAME_LENGTH + 1] = "LiberNT";
    DWORD Size = sizeof(Name);
    PCONTROL_MESSAGE Message = Begin(L2tp, MSG_SCCRQ);

    if (!Message)
        return;
    GetComputerNameA(Name, &Size);
    AddNumber(Message, AVP_VERSION, 0x0100, 2);
    AddNumber(Message, AVP_FRAMING, 1, 4);
    AddNumber(Message, AVP_BEARER, 0, 4);
    Add(Message, AVP_HOST_NAME, TRUE, Name, (ULONG)strlen(Name));
    Add(Message, AVP_VENDOR, FALSE, Vendor, sizeof(Vendor) - 1);
    AddNumber(Message, AVP_TUNNEL, L2tp->Tunnel, 2);
    AddNumber(Message, AVP_WINDOW, QUEUE_LENGTH, 2);
    Queue(L2tp, Message, 0);
}

static
VOID
AskCall(
    _Inout_ PL2TP L2tp)
{
    PCONTROL_MESSAGE Message = Begin(L2tp, MSG_SCCCN);

    if (Message)
        Queue(L2tp, Message, 0);
    Message = Begin(L2tp, MSG_ICRQ);
    if (!Message)
        return;
    AddNumber(Message, AVP_SESSION, L2tp->Session, 2);
    AddNumber(Message, AVP_SERIAL, 0, 4);
    Queue(L2tp, Message, 0);
}

static
VOID
AcceptCall(
    _Inout_ PL2TP L2tp)
{
    PCONNECTION Connection = L2tp->Connection;
    PCONTROL_MESSAGE Message = Begin(L2tp, MSG_ICCN);

    if (!Message)
        return;
    AddNumber(Message, AVP_CONNECT_SPEED, (ULONG)LINK_SPEED, 4);
    AddNumber(Message, AVP_FRAMING_TYPE, 1, 4);
    Queue(L2tp, Message, L2tp->PeerSession);

    L2tp->State = L2tpCalled;
    Connection->Linked = TRUE;
    ConnectionReport(Connection, RASCS_DeviceConnected, 0);
    ConnectionReport(Connection, RASCS_AllDevicesConnected, 0);
    ConnectionReport(Connection, RASCS_Authenticate, 0);
    PppStart(&Connection->Ppp, GetTickCount64());
}

/* Ends the call and the tunnel; the server confirms both */
static
VOID
Close(
    _Inout_ PL2TP L2tp,
    _In_ DWORD Error)
{
    static const UCHAR EndCall[] = {0, 3, 0, 0}, EndTunnel[] = {0, 6, 0, 0};
    PCONTROL_MESSAGE Message;

    if (L2tp->State == L2tpClosing || L2tp->Done)
        return;
    if (!L2tp->Error)
        L2tp->Error = Error;
    if (!L2tp->PeerTunnel)
    {
        L2tp->Done = TRUE;
        return;
    }
    if (L2tp->PeerSession)
    {
        Message = Begin(L2tp, MSG_CDN);
        if (!Message)
            return;
        Add(Message, AVP_RESULT, TRUE, EndCall, sizeof(EndCall));
        AddNumber(Message, AVP_SESSION, L2tp->Session, 2);
        Queue(L2tp, Message, L2tp->PeerSession);
    }
    Message = Begin(L2tp, MSG_STOPCCN);
    if (!Message)
        return;
    AddNumber(Message, AVP_TUNNEL, L2tp->Tunnel, 2);
    Add(Message, AVP_RESULT, TRUE, EndTunnel, sizeof(EndTunnel));
    Queue(L2tp, Message, 0);
    L2tp->State = L2tpClosing;
    L2tp->Deadline = GetTickCount64() + CLOSE_TIME;
}

static
VOID
SendFrame(
    PVOID Context,
    const UCHAR *Frame,
    ULONG Length)
{
    PL2TP L2tp = Context;
    PUCHAR Header = L2tp->Buffer + IKEV1_HEADROOM;

    ASSERT(Length <= RASVPN_MAX_PACKET);
    RtlCopyMemory(Header + DATA_HEADER, Frame, Length);
    Put16(Header, L2TP_LENGTH | L2TP_VERSION);
    Put16(Header + 2, Length + DATA_HEADER);
    Put16(Header + 4, L2tp->PeerTunnel);
    Put16(Header + 6, L2tp->PeerSession);
    Ikev1Send(L2tp->Ike, Header, Length + DATA_HEADER);
}

static
VOID
Notify(
    PVOID Context,
    PPP_EVENT Event)
{
    static const ULONG Ciphers[] = {0, 0, RASLCPO_3_DES, RASLCPO_AES_128, RASLCPO_AES_192, RASLCPO_AES_256};
    PL2TP L2tp = Context;
    PCONNECTION Connection = L2tp->Connection;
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
            Connection->Status.Encryption = Ikev1Encryption(L2tp->Ike);
            /* The options of the link include what IPsec does for it, in this order: 3DES, then AES with 128, 192 and 256 bits */
            Connection->Status.PeerLcpOptions = Ciphers[Connection->Status.Encryption];
            Error = ConnectionPppUp(Connection, LINK_SPEED);
            if (Error != NO_ERROR)
                Close(L2tp, Error);
            break;

        case PppClosed:
            Close(L2tp, Connection->Ppp.Error);
            break;
    }
}

typedef struct _AVPS
{
    USHORT Message;
    USHORT Tunnel;
    USHORT Session;
    USHORT Result;
    USHORT ResultError;
    BOOL Challenge;
} AVPS, *PAVPS;

static
BOOL
ReadAvps(
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _Out_ PAVPS Avps)
{
    ULONG Flags, Size, Type;
    const UCHAR *Value;

    RtlZeroMemory(Avps, sizeof(*Avps));
    while (Length)
    {
        if (Length < 6)
            return FALSE;
        Flags = Get16(Data);
        Size = Flags & 0x3FF;
        if (Size < 6 || Size > Length)
            return FALSE;
        Value = Data + 6;
        Type = Get16(Data + 4);
        Data += Size;
        Length -= Size;
        Size -= 6;
        if (Get16(Value - 4) || Flags & AVP_HIDDEN)
        {
            /* A server may insist on what this side does not know, but then it has to do without this client */
            if (Flags & AVP_MANDATORY)
                return FALSE;
            continue;
        }
        if (Type == AVP_MESSAGE && Size == 2)
            Avps->Message = Get16(Value);
        else if (Type == AVP_TUNNEL && Size == 2)
            Avps->Tunnel = Get16(Value);
        else if (Type == AVP_SESSION && Size == 2)
            Avps->Session = Get16(Value);
        else if (Type == AVP_CHALLENGE)
            Avps->Challenge = TRUE;
        else if (Type == AVP_RESULT && Size >= 2)
        {
            Avps->Result = Get16(Value);
            Avps->ResultError = Size >= 4 ? Get16(Value + 2) : 0;
        }
    }
    return TRUE;
}

static
VOID
HandleControl(
    _Inout_ PL2TP L2tp,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    USHORT Number, Confirmed;
    ULONG Count;
    AVPS Avps;

    if (Length < 12 || (Get16(Data) & (L2TP_LENGTH | L2TP_SEQUENCE)) != (L2TP_LENGTH | L2TP_SEQUENCE) ||
        Get16(Data + 2) < 12 || Get16(Data + 2) > Length || Get16(Data + 4) != L2tp->Tunnel)
        return;
    Length = Get16(Data + 2);
    Number = Get16(Data + 8);
    Confirmed = Get16(Data + 10);

    Count = (USHORT)(Confirmed - (USHORT)(L2tp->Sent - L2tp->QueueCount));
    if (Count && Count <= L2tp->QueueCount)
    {
        L2tp->QueueCount -= Count;
        RtlMoveMemory(L2tp->Queue, L2tp->Queue + Count, L2tp->QueueCount * sizeof(L2tp->Queue[0]));
        L2tp->Tries = 0;
        L2tp->RetryAt = GetTickCount64() + 1000;
    }
    if (L2tp->State == L2tpClosing && !L2tp->QueueCount)
        L2tp->Done = TRUE;
    if (Length == 12)
        return;
    if (Number != L2tp->Received)
    {
        /* One that came before was not confirmed in time; one that is too early comes again */
        if ((SHORT)(Number - L2tp->Received) < 0)
            Acknowledge(L2tp);
        return;
    }
    L2tp->Received++;
    if (!ReadAvps(Data + 12, Length - 12, &Avps))
    {
        DPRINT1("A control message that cannot be read\n");
        Acknowledge(L2tp);
        Close(L2tp, ERROR_DISCONNECTION);
        return;
    }

    switch (Avps.Message)
    {
        case MSG_SCCRP:
            if (L2tp->State != L2tpTunnelAsked)
                break;
            L2tp->PeerTunnel = Avps.Tunnel;
            /* TODO: the secret of a tunnel, for servers that ask for one besides IPsec */
            if (!Avps.Tunnel || Avps.Challenge)
            {
                Close(L2tp, ERROR_DISCONNECTION);
                return;
            }
            L2tp->State = L2tpCallAsked;
            AskCall(L2tp);
            return;

        case MSG_ICRP:
            if (L2tp->State != L2tpCallAsked)
                break;
            L2tp->PeerSession = Avps.Session;
            if (!Avps.Session)
            {
                Close(L2tp, ERROR_DISCONNECTION);
                return;
            }
            AcceptCall(L2tp);
            return;

        case MSG_STOPCCN:
            DPRINT1("The server ends the tunnel: %u, %u\n", Avps.Result, Avps.ResultError);
            if (!L2tp->PeerTunnel)
                L2tp->PeerTunnel = Avps.Tunnel;
            Acknowledge(L2tp);
            Fail(L2tp, L2tp->State == L2tpCalled ? ERROR_DISCONNECTION : ERROR_FROM_DEVICE);
            return;

        case MSG_CDN:
            DPRINT1("The server ends the call: %u, %u\n", Avps.Result, Avps.ResultError);
            Acknowledge(L2tp);
            L2tp->PeerSession = 0;
            Close(L2tp, L2tp->State == L2tpCalled ? ERROR_DISCONNECTION : ERROR_FROM_DEVICE);
            return;
    }
    Acknowledge(L2tp);
}

static
VOID
HandlePacket(
    _Inout_ PL2TP L2tp,
    _Inout_updates_(Length) PUCHAR Data,
    _In_ ULONG Length)
{
    PCONNECTION Connection = L2tp->Connection;
    ULONG Flags, Offset = 2, PacketLength;
    PUCHAR Packet;

    if (Length < 6 || (Data[1] & 0xF) != L2TP_VERSION || L2tp->State == L2tpSecuring)
        return;
    L2tp->HeardAt = GetTickCount64();
    Flags = Get16(Data);
    if (Flags & L2TP_CONTROL)
    {
        HandleControl(L2tp, Data, Length);
        return;
    }

    if (Flags & L2TP_LENGTH)
    {
        if (Get16(Data + 2) > Length)
            return;
        Length = Get16(Data + 2);
        Offset = 4;
    }
    if (Length < Offset + 4 || Get16(Data + Offset) != L2tp->Tunnel || Get16(Data + Offset + 2) != L2tp->Session)
        return;
    Offset += 4;
    if (Flags & L2TP_SEQUENCE)
        Offset += 4;
    if (Flags & L2TP_OFFSET)
    {
        if (Length < Offset + 2)
            return;
        Offset += 2 + Get16(Data + Offset);
    }
    if (Offset >= Length || L2tp->State != L2tpCalled)
        return;
    Packet = PppReceive(&Connection->Ppp, Data + Offset, Length - Offset, &PacketLength, L2tp->HeardAt);
    if (Packet && Connection->Tunnel.WriteBuffer && TunnelQueueWrite(&Connection->Tunnel, Packet, PacketLength) != NO_ERROR)
        Close(L2tp, ERROR_HARDWARE_FAILURE);
}

static
VOID
SendTunnelPackets(
    _Inout_ PL2TP L2tp,
    _In_ ULONG Length)
{
    PPPP Ppp = &L2tp->Connection->Ppp;
    PUCHAR Buffer = L2tp->Connection->Tunnel.ReadBuffer, Room = L2tp->Buffer + IKEV1_HEADROOM + DATA_HEADER + PPP_HEADROOM, Frame;
    ULONG Offset = 0, FrameLength;
    RASVPN_PACKET Header;

    if (L2tp->State != L2tpCalled)
        return;
    while (Offset + sizeof(Header) < Length)
    {
        RtlCopyMemory(&Header, Buffer + Offset, sizeof(Header));
        ASSERT(Header.Length != 0 && Offset + sizeof(Header) + Header.Length <= Length);
        ASSERT(Header.Length <= RASVPN_MAX_PACKET);
        RtlCopyMemory(Room, Buffer + Offset + sizeof(Header), Header.Length);
        Frame = PppWrap(Ppp, Room, Header.Length, &FrameLength);
        if (Frame)
        {
            Frame -= DATA_HEADER;
            Put16(Frame, L2TP_LENGTH | L2TP_VERSION);
            Put16(Frame + 2, FrameLength + DATA_HEADER);
            Put16(Frame + 4, L2tp->PeerTunnel);
            Put16(Frame + 6, L2tp->PeerSession);
            Ikev1Send(L2tp->Ike, Frame, FrameLength + DATA_HEADER);
        }
        Offset += RASVPN_PACKET_SPACE(Header.Length);
    }
}

/* Does what is due. The time of the next */
static
ULONGLONG
Housekeeping(
    _Inout_ PL2TP L2tp,
    _In_ ULONGLONG Now)
{
    PPPP Ppp = &L2tp->Connection->Ppp;
    PCONTROL_MESSAGE Message;
    ULONGLONG Next = Ikev1Timer(L2tp->Ike, Now), Due;
    ULONG i;

    if (Ikev1Error(L2tp->Ike))
    {
        /* Whatever IPsec failed at is one error, but for a certificate that is missing here */
        if (L2tp->State != L2tpSecuring)
            Fail(L2tp, ERROR_DISCONNECTION);
        else
            Fail(L2tp, Ikev1Error(L2tp->Ike) == ERROR_OAKLEY_NO_CERT ? ERROR_OAKLEY_NO_CERT : ERROR_OAKLEY_GENERAL_PROCESSING);
        return Now;
    }
    if (L2tp->State == L2tpSecuring && Ikev1Ready(L2tp->Ike))
    {
        L2tp->State = L2tpTunnelAsked;
        L2tp->HeardAt = Now;
        L2tp->Deadline = Now + NEGOTIATION_TIME;
        AskTunnel(L2tp);
    }
    if (L2tp->QueueCount && Now >= L2tp->RetryAt)
    {
        if (++L2tp->Tries >= MAX_TRIES)
        {
            Fail(L2tp, ERROR_DISCONNECTION);
            return Now;
        }
        L2tp->RetryAt = Now + (1000ull << min(L2tp->Tries, 3));
        for (i = 0; i < L2tp->QueueCount; i++)
            SendQueued(L2tp, &L2tp->Queue[i]);
    }
    if (L2tp->State == L2tpCalled && Ppp->Up)
    {
        if (!L2tp->QueueCount && Now - L2tp->HeardAt >= HELLO_TIME && Now > L2tp->HeardAt)
        {
            Message = Begin(L2tp, MSG_HELLO);
            if (Message)
                Queue(L2tp, Message, 0);
        }
        if (!L2tp->QueueCount)
            Next = min(Next, L2tp->HeardAt + HELLO_TIME);
    }
    else if (L2tp->State != L2tpSecuring)
    {
        if (Now >= L2tp->Deadline)
        {
            if (L2tp->State == L2tpClosing)
                L2tp->Done = TRUE;
            else
                Fail(L2tp, L2tp->State == L2tpCalled ? ERROR_PPP_TIMEOUT : ERROR_DISCONNECTION);
            return Now;
        }
        Next = min(Next, L2tp->Deadline);
    }
    if (L2tp->QueueCount)
        Next = min(Next, L2tp->RetryAt);
    Due = L2tp->State == L2tpCalled ? PppDeadline(Ppp) : 0;
    if (Due && Now >= Due)
    {
        PppTimer(Ppp, Now);
        Due = PppDeadline(Ppp);
    }
    return Due ? min(Next, Due) : Next;
}

static
VOID
Pump(
    _Inout_ PL2TP L2tp,
    _In_ WSAEVENT Event)
{
    PCONNECTION Connection = L2tp->Connection;
    PTUNNEL Tunnel = &Connection->Tunnel;
    ULONGLONG Now, Deadline;
    BOOL Stopped = FALSE, Empty;
    HANDLE Handles[3];
    ULONG Batch, Length, Count;
    PUCHAR Data;
    DWORD Wait;

    while (!L2tp->Done)
    {
        /* First, so that what arrives while the sockets are read wakes the wait below */
        WSAResetEvent(Event);
        for (Batch = 0, Empty = FALSE; Batch < RECEIVE_BATCH && !Empty && !L2tp->Done; Batch++)
        {
            if (Ikev1Receive(L2tp->Ike, &Data, &Length, &Empty))
                HandlePacket(L2tp, Data, Length);
        }
        if (Tunnel->WriteBuffer && TunnelFlushWrite(Tunnel) != NO_ERROR)
            Close(L2tp, ERROR_HARDWARE_FAILURE);
        Now = GetTickCount64();
        Deadline = Housekeeping(L2tp, Now);
        if (L2tp->Done)
            break;
        if (Tunnel->LinkUp && !Tunnel->Reading && L2tp->State == L2tpCalled && TunnelStartRead(Tunnel) != NO_ERROR)
        {
            Close(L2tp, ERROR_HARDWARE_FAILURE);
            continue;
        }

        Handles[0] = Event;
        Count = 1;
        if (!Stopped)
            Handles[Count++] = Connection->Stop;
        if (Tunnel->Reading)
            Handles[Count++] = Tunnel->ReadOverlapped.hEvent;
        Wait = WaitForMultipleObjects(Count, Handles, FALSE, !Empty || Deadline <= Now ? 0 : (DWORD)min(Deadline - Now, 60000));
        if (Wait == WAIT_OBJECT_0 || Wait >= WAIT_OBJECT_0 + Count)
            continue;
        if (Handles[Wait - WAIT_OBJECT_0] == Connection->Stop)
        {
            Stopped = TRUE;
            if (L2tp->State == L2tpCalled)
                PppStop(&Connection->Ppp, ERROR_USER_DISCONNECTION, Now);
            else
                Close(L2tp, ERROR_USER_DISCONNECTION);
        }
        else if (TunnelFinishRead(Tunnel, &Length) != NO_ERROR)
        {
            Close(L2tp, ERROR_HARDWARE_FAILURE);
        }
        else
        {
            SendTunnelPackets(L2tp, Length);
        }
    }
}

DWORD
L2tpRun(
    PCONNECTION Connection)
{
    SOCKADDR_INET Addresses[8];
    WCHAR Host[257];
    WSAEVENT Event = WSACreateEvent();
    ULONG Count = 0;
    PL2TP L2tp = calloc(1, sizeof(*L2tp));
    DWORD Error = ERROR_NOT_ENOUGH_MEMORY;

    if (L2tp)
        L2tp->Buffer = malloc(IKEV1_HEADROOM + DATA_HEADER + PPP_HEADROOM + RASVPN_MAX_PACKET + ESP_TAILROOM);
    if (L2tp && L2tp->Buffer && Event != WSA_INVALID_EVENT)
        Error = SocketResolve(Connection, 500, Addresses, &Count, Host);
    if (Error == NO_ERROR)
    {
        L2tp->Connection = Connection;
        do
            CryptoRandom(&L2tp->Tunnel, sizeof(L2tp->Tunnel));
        while (!L2tp->Tunnel);
        do
            CryptoRandom(&L2tp->Session, sizeof(L2tp->Session));
        while (!L2tp->Session);
        /* FIXME: only the first address of a server is tried, as its silence takes a minute to notice */
        Error = Ikev1Open(Connection, &Addresses[0], Host, Event, &L2tp->Ike);
    }
    if (Error == NO_ERROR)
    {
        ConnectionPreparePpp(Connection);
        Connection->Ppp.Context = L2tp;
        Connection->Ppp.Send = SendFrame;
        Connection->Ppp.Notify = Notify;
        Connection->Ppp.Mru = 1400;
        L2tp->HeardAt = GetTickCount64();
        L2tp->Deadline = L2tp->HeardAt + NEGOTIATION_TIME;
        Pump(L2tp, Event);
        Error = L2tp->Error;
        ASSERT(Error != NO_ERROR);
        Ikev1Close(L2tp->Ike);
    }
    if (Event != WSA_INVALID_EVENT)
        WSACloseEvent(Event);
    if (L2tp)
        free(L2tp->Buffer);
    free(L2tp);
    return Error;
}
