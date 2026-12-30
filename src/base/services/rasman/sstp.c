/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Secure Socket Tunneling Protocol, after the published MS-SSTP
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define NDEBUG
#include <debug.h>

#define SSTP_VERSION            0x10
#define SSTP_CONTROL            0x01
#define SSTP_MAX_PACKET         4095

#define MSG_CONNECT_REQUEST     1
#define MSG_CONNECT_ACK         2
#define MSG_CONNECT_NAK         3
#define MSG_CONNECTED           4
#define MSG_ABORT               5
#define MSG_DISCONNECT          6
#define MSG_DISCONNECT_ACK      7
#define MSG_ECHO_REQUEST        8
#define MSG_ECHO_RESPONSE       9

#define ATTR_PROTOCOL           1
#define ATTR_BINDING            3
#define ATTR_BINDING_REQUEST    4

#define HASH_SHA256             2

#define NEGOTIATION_TIME        60000
#define HELLO_TIME              60000
#define CLOSE_TIME              5000

/* TODO: proxies; WinHTTP would find them */

typedef struct _SSTP
{
    PCONNECTION Connection;
    TLS Tls;
    PUCHAR Out;                 /* packets for the next record */
    ULONG OutUsed;
    ULONG OutRoom;
    PUCHAR Stream;              /* a packet that has not arrived whole */
    ULONG StreamUsed;
    UCHAR Nonce[32];
    BOOL Accepted;
    BOOL Connected;
    BOOL Disconnecting;
    BOOL EchoPending;
    BOOL Done;
    ULONGLONG Deadline;
    DWORD Error;
} SSTP, *PSSTP;

static
VOID
Fail(
    _Inout_ PSSTP Sstp,
    _In_ DWORD Error)
{
    if (!Sstp->Done)
        Sstp->Error = Error;
    Sstp->Done = TRUE;
}

/* Sends the gathered packets; while a record waits for the socket the next ones gather behind it */
static
VOID
Flush(
    _Inout_ PSSTP Sstp)
{
    DWORD Error;
    ULONG Part;
    PUCHAR Output;
    ULONG Room;

    while (Sstp->OutUsed && !TlsSending(&Sstp->Tls) && !Sstp->Done)
    {
        Output = TlsOutput(&Sstp->Tls, &Room);
        Part = min(Room, Sstp->OutUsed);
        RtlCopyMemory(Output, Sstp->Out, Part);
        RtlMoveMemory(Sstp->Out, Sstp->Out + Part, Sstp->OutUsed - Part);
        Sstp->OutUsed -= Part;
        Error = TlsSend(&Sstp->Tls, Part);
        if (Error != NO_ERROR)
            Fail(Sstp, Error);
    }
}

static
BOOL
Append(
    _Inout_ PSSTP Sstp,
    _In_ UCHAR Control,
    _In_reads_bytes_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    PUCHAR Header;

    ASSERT(Length + 4 <= SSTP_MAX_PACKET);
    if (Sstp->OutRoom - Sstp->OutUsed < Length + 4)
        Flush(Sstp);
    if (Sstp->OutRoom - Sstp->OutUsed < Length + 4)
        return FALSE;
    Header = Sstp->Out + Sstp->OutUsed;
    Header[0] = SSTP_VERSION;
    Header[1] = Control;
    Header[2] = (UCHAR)((Length + 4) >> 8);
    Header[3] = (UCHAR)(Length + 4);
    RtlCopyMemory(Header + 4, Data, Length);
    Sstp->OutUsed += Length + 4;
    return TRUE;
}

static
VOID
SendControl(
    _Inout_ PSSTP Sstp,
    _In_ UCHAR Message,
    _In_ UCHAR Attribute,
    _In_reads_bytes_opt_(Length) const VOID *Value,
    _In_ ULONG Length)
{
    UCHAR Data[256];
    ULONG Size = 4;

    ASSERT(Length + 8 <= sizeof(Data));
    RtlZeroMemory(Data, sizeof(Data));
    Data[1] = Message;
    if (Value)
    {
        Data[3] = 1;
        Data[5] = Attribute;
        Data[7] = (UCHAR)(Length + 4);
        RtlCopyMemory(Data + 8, Value, Length);
        Size = 8 + Length;
    }
    Append(Sstp, SSTP_CONTROL, Data, Size);
}

/* Ties the logon inside to the TLS connection outside, so that nobody sits between the two */
static
DWORD
SendConnected(
    _Inout_ PSSTP Sstp)
{
    static const CHAR Seed[] = "SSTP inner method derived CMK";
    static const UCHAR Tail[] = {32, 0, 1};
    UCHAR Message[112] = {0}, HigherKey[32] = {0}, Key[32];
    const CRYPTO_PART KeyParts[] = {{Seed, sizeof(Seed) - 1}, {Tail, sizeof(Tail)}};
    const CRYPTO_PART MacPart = {Message, sizeof(Message)};
    PPPP Ppp = &Sstp->Connection->Ppp;
    DWORD Error;

    if (Ppp->SendMppe.Ready)
    {
        RtlCopyMemory(HigherKey, Ppp->SendMasterKey, 16);
        RtlCopyMemory(HigherKey + 16, Ppp->ReceiveMasterKey, 16);
    }
    Error = CryptoHmac(BCRYPT_SHA256_ALGORITHM, HigherKey, sizeof(HigherKey), KeyParts, ARRAYSIZE(KeyParts), Key, sizeof(Key));
    SecureZeroMemory(HigherKey, sizeof(HigherKey));
    if (Error != NO_ERROR)
        return Error;

    Message[0] = SSTP_VERSION;
    Message[1] = SSTP_CONTROL;
    Message[3] = sizeof(Message);
    Message[5] = MSG_CONNECTED;
    Message[7] = 1;
    Message[9] = ATTR_BINDING;
    Message[11] = 104;
    Message[15] = HASH_SHA256;
    RtlCopyMemory(Message + 16, Sstp->Nonce, 32);
    RtlCopyMemory(Message + 48, Sstp->Tls.ServerHash, 32);
    Error = CryptoHmac(BCRYPT_SHA256_ALGORITHM, Key, sizeof(Key), &MacPart, 1, Message + 80, 32);
    SecureZeroMemory(Key, sizeof(Key));
    if (Error != NO_ERROR)
        return Error;
    Append(Sstp, SSTP_CONTROL, Message + 4, sizeof(Message) - 4);
    Sstp->Connected = TRUE;
    return NO_ERROR;
}

static
VOID
SendFrame(
    PVOID Context,
    const UCHAR *Frame,
    ULONG Length)
{
    PSSTP Sstp = Context;

    Append(Sstp, 0, Frame, Length);
}

static
VOID
Notify(
    PVOID Context,
    PPP_EVENT Event)
{
    PSSTP Sstp = Context;
    PCONNECTION Connection = Sstp->Connection;
    DWORD Error = NO_ERROR;

    switch (Event)
    {
        case PppAuthenticating:
            break;

        case PppAuthenticated:
            Error = SendConnected(Sstp);
            if (Error == NO_ERROR)
            {
                ConnectionReport(Connection, RASCS_AuthNotify, 0);
                ConnectionReport(Connection, RASCS_AuthProject, 0);
            }
            break;

        case PppNetworkUp:
            Flush(Sstp);
            Error = ConnectionPppUp(Connection, 1000000000);
            Sstp->Deadline = GetTickCount64() + HELLO_TIME;
            break;

        case PppClosed:
            if (!Sstp->Disconnecting)
            {
                Sstp->Disconnecting = TRUE;
                Sstp->Error = Connection->Ppp.Error;
                Sstp->Deadline = GetTickCount64() + CLOSE_TIME;
                SendControl(Sstp, MSG_DISCONNECT, 0, NULL, 0);
            }
            break;
    }
    if (Error != NO_ERROR)
        Fail(Sstp, Error);
}

static
VOID
ReceiveControl(
    _Inout_ PSSTP Sstp,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    PCONNECTION Connection = Sstp->Connection;
    const UCHAR *Attribute;
    ULONG Size, Left;

    if (Length < 4)
    {
        Fail(Sstp, ERROR_PPP_INVALID_PACKET);
        return;
    }

    switch (Data[0] << 8 | Data[1])
    {
        case MSG_CONNECT_ACK:
            if (Sstp->Accepted)
                return;
            for (Attribute = Data + 4, Left = Length - 4; Left >= 4; Attribute += Size, Left -= Size)
            {
                Size = (Attribute[2] & 0xF) << 8 | Attribute[3];
                if (Size < 4 || Size > Left)
                    break;
                /* SHA-1 alone is not enough for Windows 11 either */
                if (Attribute[1] == ATTR_BINDING_REQUEST && Size == 40 && Attribute[7] & HASH_SHA256)
                {
                    RtlCopyMemory(Sstp->Nonce, Attribute + 8, sizeof(Sstp->Nonce));
                    Sstp->Accepted = TRUE;
                }
            }
            if (!Sstp->Accepted)
            {
                SendControl(Sstp, MSG_ABORT, 0, NULL, 0);
                Flush(Sstp);
                Fail(Sstp, ERROR_USER_DISCONNECTION);
                return;
            }
            Connection->Linked = TRUE;
            ConnectionReport(Connection, RASCS_DeviceConnected, 0);
            ConnectionReport(Connection, RASCS_AllDevicesConnected, 0);
            ConnectionReport(Connection, RASCS_Authenticate, 0);
            PppStart(&Connection->Ppp, GetTickCount64());
            return;

        case MSG_CONNECT_NAK:
            Fail(Sstp, ERROR_USER_DISCONNECTION);
            return;

        case MSG_ECHO_REQUEST:
            SendControl(Sstp, MSG_ECHO_RESPONSE, 0, NULL, 0);
            return;

        case MSG_ECHO_RESPONSE:
            return;

        case MSG_DISCONNECT:
            SendControl(Sstp, MSG_DISCONNECT_ACK, 0, NULL, 0);
            Flush(Sstp);
            Fail(Sstp, Sstp->Disconnecting ? Sstp->Error : ERROR_DISCONNECTION);
            return;

        case MSG_DISCONNECT_ACK:
            if (Sstp->Disconnecting)
                Fail(Sstp, Sstp->Error);
            return;

        case MSG_ABORT:
            Fail(Sstp, Sstp->Disconnecting ? Sstp->Error : ERROR_DISCONNECTION);
            return;
    }
}

static
VOID
ReceiveStream(
    _Inout_ PSSTP Sstp,
    _In_reads_(Length) PUCHAR Data,
    _In_ ULONG Length)
{
    PCONNECTION Connection = Sstp->Connection;
    ULONG Size, Part, PacketLength;
    PUCHAR Packet, Whole;
    DWORD Error;

    while (Length && !Sstp->Done)
    {
        if (Sstp->StreamUsed < 4 && (Sstp->StreamUsed || Length < 4))
        {
            Part = min(4 - Sstp->StreamUsed, Length);
            RtlCopyMemory(Sstp->Stream + Sstp->StreamUsed, Data, Part);
            Sstp->StreamUsed += Part;
            Data += Part;
            Length -= Part;
            if (Sstp->StreamUsed < 4)
                return;
        }

        Whole = Sstp->StreamUsed ? Sstp->Stream : Data;
        Size = (Whole[2] & 0xF) << 8 | Whole[3];
        if (Whole[0] != SSTP_VERSION || Size < 4)
        {
            Fail(Sstp, ERROR_PPP_INVALID_PACKET);
            return;
        }
        if (Sstp->StreamUsed || Length < Size)
        {
            Part = min(Size - Sstp->StreamUsed, Length);
            RtlCopyMemory(Sstp->Stream + Sstp->StreamUsed, Data, Part);
            Sstp->StreamUsed += Part;
            Data += Part;
            Length -= Part;
            if (Sstp->StreamUsed < Size)
                return;
            Whole = Sstp->Stream;
            Sstp->StreamUsed = 0;
        }
        else
        {
            Data += Size;
            Length -= Size;
        }

        if (Whole[1] & SSTP_CONTROL)
        {
            ReceiveControl(Sstp, Whole + 4, Size - 4);
        }
        else if (Sstp->Accepted)
        {
            Packet = PppReceive(&Connection->Ppp, Whole + 4, Size - 4, &PacketLength, GetTickCount64());
            if (Packet)
            {
                Error = TunnelQueueWrite(&Connection->Tunnel, Packet, PacketLength);
                if (Error != NO_ERROR)
                    Fail(Sstp, Error);
            }
        }
    }
}

static
DWORD
RequestDuplex(
    _Inout_ PSSTP Sstp,
    _In_ PCWSTR Host)
{
    CHAR Request[1024], Response[4096], Guid[64];
    const GUID *Id = &Sstp->Connection->CorrelationId;
    ULONG Length, Used = 0, Room, Status = 0;
    ULONGLONG Deadline = GetTickCount64() + NEGOTIATION_TIME;
    WSANETWORKEVENTS Events;
    HANDLE Handles[2];
    PUCHAR Data;
    PCHAR End;
    DWORD Error;

    sprintf(Guid, "{%08lX-%04X-%04X-%02X%02X-%02X%02X%02X%02X%02X%02X}", Id->Data1, Id->Data2, Id->Data3, Id->Data4[0], Id->Data4[1],
            Id->Data4[2], Id->Data4[3], Id->Data4[4], Id->Data4[5], Id->Data4[6], Id->Data4[7]);
    Length = _snprintf(Request, sizeof(Request),
                       "SSTP_DUPLEX_POST /sra_{BA195980-CD49-458b-9E23-C84EE0ADCD75}/ HTTP/1.1\r\n"
                       "SSTPCORRELATIONID: %s\r\n"
                       "Content-Length: 18446744073709551615\r\n"
                       "Host: %ls\r\n\r\n", Guid, Host);
    Data = TlsOutput(&Sstp->Tls, &Room);
    ASSERT(Length < sizeof(Request) && Length <= Room);
    RtlCopyMemory(Data, Request, Length);
    Error = TlsSend(&Sstp->Tls, Length);

    Handles[0] = Sstp->Connection->Stop;
    Handles[1] = Sstp->Tls.Event;
    while (Error == NO_ERROR)
    {
        Error = TlsContinueSend(&Sstp->Tls);
        if (Error == NO_ERROR)
            Error = TlsReceive(&Sstp->Tls, &Data, &Length);
        if (Error != NO_ERROR)
            break;
        if (Length)
        {
            if (Length > sizeof(Response) - 1 - Used)
                return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
            RtlCopyMemory(Response + Used, Data, Length);
            Used += Length;
            Response[Used] = 0;
            TlsConsumed(&Sstp->Tls);
            End = strstr(Response, "\r\n\r\n");
            if (!End)
                continue;
            if (sscanf(Response, "HTTP/1.%*c %lu", &Status) != 1 || Status != 200)
                return Status == 407 ? E_ACCESSDENIED : HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
            /* The first packets of the server may follow at once */
            End += 4;
            ReceiveStream(Sstp, (PUCHAR)End, Used - (ULONG)(End - Response));
            return Sstp->Done ? Sstp->Error : NO_ERROR;
        }
        Room = (ULONG)max((LONGLONG)(Deadline - GetTickCount64()), 0);
        switch (WaitForMultipleObjects(2, Handles, FALSE, Room))
        {
            case WAIT_OBJECT_0:
                return ERROR_USER_DISCONNECTION;
            case WAIT_OBJECT_0 + 1:
                WSAEnumNetworkEvents(Sstp->Tls.Socket, Sstp->Tls.Event, &Events);
                break;
            default:
                return HRESULT_FROM_WIN32(WSAETIMEDOUT);
        }
    }
    return Error;
}

static
VOID
SendTunnelPackets(
    _Inout_ PSSTP Sstp,
    _In_ ULONG Length)
{
    PCONNECTION Connection = Sstp->Connection;
    PUCHAR Buffer = Connection->Tunnel.ReadBuffer, Frame;
    ULONG Offset = 0, FrameLength;
    RASVPN_PACKET Header;

    while (Offset + sizeof(Header) < Length)
    {
        RtlCopyMemory(&Header, Buffer + Offset, sizeof(Header));
        ASSERT(Header.Length != 0 && Offset + sizeof(Header) + Header.Length <= Length);
        if (Header.Length + PPP_HEADROOM + 4 <= SSTP_MAX_PACKET)
        {
            /* The headers go over the length of this packet and the end of the one before, which is sent already */
            Frame = PppWrap(&Connection->Ppp, Buffer + Offset + sizeof(Header), Header.Length, &FrameLength);
            if (Frame)
                Append(Sstp, 0, Frame, FrameLength);
        }
        Offset += RASVPN_PACKET_SPACE(Header.Length);
    }
}

static
VOID
Pump(
    _Inout_ PSSTP Sstp)
{
    PCONNECTION Connection = Sstp->Connection;
    PTUNNEL Tunnel = &Connection->Tunnel;
    WSANETWORKEVENTS Events;
    HANDLE Handles[3];
    ULONGLONG Now, Deadline;
    BOOL Stopped = FALSE;
    PUCHAR Data;
    ULONG Length, Count;
    DWORD Error, Wait;

    while (!Sstp->Done)
    {
        Error = TlsContinueSend(&Sstp->Tls);
        if (Error == NO_ERROR)
        {
            Flush(Sstp);
            Error = TlsReceive(&Sstp->Tls, &Data, &Length);
        }
        if (Error == NO_ERROR && Length)
        {
            Now = GetTickCount64();
            if (Connection->Ppp.Up)
            {
                Sstp->Deadline = Now + HELLO_TIME;
                Sstp->EchoPending = FALSE;
            }
            ReceiveStream(Sstp, Data, Length);
            TlsConsumed(&Sstp->Tls);
            Error = TunnelFlushWrite(Tunnel);
            if (Error == NO_ERROR)
                continue;
        }
        if (Error != NO_ERROR)
        {
            /* Losing the server is the end of the call, whatever took it away */
            Fail(Sstp, Sstp->Disconnecting ? Sstp->Error : Sstp->Accepted ? ERROR_DISCONNECTION : Error);
            break;
        }
        Flush(Sstp);

        if (Tunnel->LinkUp && !Tunnel->Reading && !TlsSending(&Sstp->Tls) && !Sstp->Disconnecting)
        {
            Error = TunnelStartRead(Tunnel);
            if (Error != NO_ERROR)
            {
                Fail(Sstp, ERROR_HARDWARE_FAILURE);
                break;
            }
        }

        Now = GetTickCount64();
        Deadline = PppDeadline(&Connection->Ppp);
        if (!Deadline || Deadline > Sstp->Deadline)
            Deadline = Sstp->Deadline;

        /* While the socket is full the packets of the system wait where they are */
        Handles[0] = Sstp->Tls.Event;
        Count = 1;
        if (!Stopped)
            Handles[Count++] = Connection->Stop;
        if (Tunnel->Reading && !TlsSending(&Sstp->Tls))
            Handles[Count++] = Tunnel->ReadOverlapped.hEvent;
        Wait = WaitForMultipleObjects(Count, Handles, FALSE, Deadline > Now ? (DWORD)(Deadline - Now) : 0);

        if (Wait == WAIT_OBJECT_0)
        {
            WSAEnumNetworkEvents(Sstp->Tls.Socket, Sstp->Tls.Event, &Events);
        }
        else if (Wait < WAIT_OBJECT_0 + Count && Handles[Wait - WAIT_OBJECT_0] == Connection->Stop)
        {
            Stopped = TRUE;
            if (!Sstp->Accepted)
                Fail(Sstp, ERROR_USER_DISCONNECTION);
            else
                PppStop(&Connection->Ppp, ERROR_USER_DISCONNECTION, GetTickCount64());
        }
        else if (Wait < WAIT_OBJECT_0 + Count)
        {
            Error = TunnelFinishRead(Tunnel, &Length);
            if (Error != NO_ERROR)
                Fail(Sstp, ERROR_HARDWARE_FAILURE);
            else
                SendTunnelPackets(Sstp, Length);
        }
        else
        {
            Now = GetTickCount64();
            if (PppDeadline(&Connection->Ppp) && Now >= PppDeadline(&Connection->Ppp))
                PppTimer(&Connection->Ppp, Now);
            if (Now >= Sstp->Deadline && !Sstp->Done)
            {
                if (Sstp->Disconnecting)
                {
                    Fail(Sstp, Sstp->Error);
                }
                else if (!Connection->Ppp.Up || Sstp->EchoPending)
                {
                    SendControl(Sstp, MSG_ABORT, 0, NULL, 0);
                    Flush(Sstp);
                    Fail(Sstp, Connection->Ppp.Up ? ERROR_DISCONNECTION : ERROR_PPP_TIMEOUT);
                }
                else
                {
                    Sstp->EchoPending = TRUE;
                    Sstp->Deadline = Now + HELLO_TIME;
                    SendControl(Sstp, MSG_ECHO_REQUEST, 0, NULL, 0);
                }
            }
        }
    }
}

static
BOOL
WantRevocationCheck(VOID)
{
    DWORD Off = 0, Size = sizeof(Off);

    RegGetValueW(HKEY_LOCAL_MACHINE, L"SYSTEM\\CurrentControlSet\\Services\\SstpSvc\\Parameters", L"NoCertRevocationCheck",
                 RRF_RT_REG_DWORD, NULL, &Off, &Size);
    return !Off;
}

DWORD
SstpRun(
    PCONNECTION Connection)
{
    static const USHORT Ppp = 0x0100;
    WCHAR Host[257], *Colon;
    WSAEVENT Event = NULL;
    SOCKET Socket = INVALID_SOCKET;
    PSSTP Sstp;
    DWORD Error;

    Sstp = calloc(1, sizeof(*Sstp));
    if (!Sstp)
        return ERROR_NOT_ENOUGH_MEMORY;
    Sstp->Connection = Connection;
    Sstp->OutRoom = TUNNEL_READ_SIZE + 64 * 1024;
    Sstp->Out = malloc(Sstp->OutRoom);
    Sstp->Stream = malloc(SSTP_MAX_PACKET + 1);
    Error = Sstp->Out && Sstp->Stream ? SocketConnect(Connection, 443, &Socket, &Event) : ERROR_NOT_ENOUGH_MEMORY;
    if (Error == NO_ERROR)
    {
        wcscpy(Host, Connection->Dial.Server);
        Colon = Host[0] == '[' ? wcschr(Host, ']') : wcschr(Host, ':');
        if (Colon && (Host[0] == '[' || !wcschr(Colon + 1, ':')))
            *Colon = 0;
        Error = TlsOpen(&Sstp->Tls, Socket, Event, Connection->Stop, Host[0] == '[' ? Host + 1 : Host, WantRevocationCheck());
    }
    if (Error == NO_ERROR)
    {
        Sstp->Deadline = GetTickCount64() + NEGOTIATION_TIME;
        ConnectionPreparePpp(Connection);
        /* The certificate proved the server already */
        Connection->Ppp.RequireAuth = FALSE;
        Connection->Ppp.Context = Sstp;
        Connection->Ppp.Send = SendFrame;
        Connection->Ppp.Notify = Notify;
        Connection->Ppp.Mru = SSTP_MAX_PACKET - 4;
        Error = RequestDuplex(Sstp, Connection->Dial.Server);
    }
    if (Error == NO_ERROR)
    {
        SendControl(Sstp, MSG_CONNECT_REQUEST, ATTR_PROTOCOL, &Ppp, sizeof(Ppp));
        Pump(Sstp);
        Error = Sstp->Error;
        ASSERT(Error != NO_ERROR);
    }

    TlsClose(&Sstp->Tls);
    if (Socket != INVALID_SOCKET)
        closesocket(Socket);
    if (Event)
        WSACloseEvent(Event);
    free(Sstp->Out);
    free(Sstp->Stream);
    free(Sstp);
    return Error;
}
