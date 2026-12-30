/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Client side of PPP: LCP (RFC 1661), PAP, CHAP, EAP, IPCP (RFC 1332, RFC 1877), IPV6CP (RFC 5072) and CCP
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define CONF_REQ    1
#define CONF_ACK    2
#define CONF_NAK    3
#define CONF_REJ    4
#define TERM_REQ    5
#define TERM_ACK    6
#define CODE_REJ    7
#define PROTO_REJ   8
#define ECHO_REQ    9
#define ECHO_REP    10

#define LCP_MRU     1
#define LCP_ACCM    2
#define LCP_AUTH    3
#define LCP_MAGIC   5
#define LCP_PFC     7
#define LCP_ACFC    8

#define IPCP_ADDRESS    3
#define IPCP_DNS1       129
#define IPCP_WINS1      130
#define IPCP_DNS2       131
#define IPCP_WINS2      132

#define IPV6CP_ID       1
#define CCP_MPPE        18
#define MPPE_128        0x40
#define MPPE_STATELESS  0x01

/* RFC 1661 4.6 */
#define RESTART_TIME    3000
#define MAX_CONFIGURE   10
#define MAX_TERMINATE   2
#define MAX_FAILURE     5
#define AUTH_TIME       30000

typedef struct
{
    UCHAR Data[PPP_MAX_FRAME];
    ULONG Length;
} OPTIONS;

static
VOID
AddOption(
    _Inout_ OPTIONS *Options,
    _In_ UCHAR Type,
    _In_reads_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    ASSERT(Options->Length + 2 + Length <= sizeof(Options->Data));
    Options->Data[Options->Length] = Type;
    Options->Data[Options->Length + 1] = (UCHAR)(Length + 2);
    if (Length)
        RtlCopyMemory(Options->Data + Options->Length + 2, Data, Length);
    Options->Length += Length + 2;
}

static
VOID
SendPacket(
    _In_ PPPP Ppp,
    _In_ USHORT Protocol,
    _In_ UCHAR Code,
    _In_ UCHAR Id,
    _In_reads_(Length) const VOID *Data,
    _In_ ULONG Length)
{
    UCHAR Frame[PPP_MAX_FRAME];

    Length = min(Length, sizeof(Frame) - 8);
    Frame[0] = 0xFF;
    Frame[1] = 0x03;
    Frame[2] = (UCHAR)(Protocol >> 8);
    Frame[3] = (UCHAR)Protocol;
    Frame[4] = Code;
    Frame[5] = Id;
    Frame[6] = (UCHAR)((Length + 4) >> 8);
    Frame[7] = (UCHAR)(Length + 4);
    if (Length)
        RtlCopyMemory(Frame + 8, Data, Length);
    Ppp->Send(Ppp->Context, Frame, Length + 8);
}

static
VOID
Close(
    _Inout_ PPPP Ppp,
    _In_ ULONG Error)
{
    if (Ppp->Closed)
        return;
    ASSERT(Error != NO_ERROR);
    Ppp->Closed = TRUE;
    Ppp->Up = FALSE;
    Ppp->Error = Error;
    Ppp->AuthDeadline = 0;
    Ppp->Lcp.State = Ppp->Ccp.State = Ppp->Ipcp.State = Ppp->Ipv6cp.State = CpClosed;
    Ppp->Lcp.Deadline = Ppp->Ccp.Deadline = Ppp->Ipcp.Deadline = Ppp->Ipv6cp.Deadline = 0;
    Ppp->SendMppe.Ready = Ppp->ReceiveMppe.Ready = FALSE;
    Ppp->Notify(Ppp->Context, PppClosed);
}

/* Ends the link from this side: the peer is told, and its answer awaited */
static
VOID
Terminate(
    _Inout_ PPPP Ppp,
    _In_ ULONG Error)
{
    if (Ppp->Closed || Ppp->Lcp.State == CpStopping)
        return;
    Ppp->Error = Error;
    Ppp->Up = FALSE;
    Ppp->AuthDeadline = 0;
    Ppp->Ccp.State = Ppp->Ipcp.State = Ppp->Ipv6cp.State = CpClosed;
    Ppp->Ccp.Deadline = Ppp->Ipcp.Deadline = Ppp->Ipv6cp.Deadline = 0;
    if (Ppp->Lcp.State == CpClosed)
    {
        Close(Ppp, Error);
        return;
    }
    Ppp->Lcp.State = CpStopping;
    Ppp->Lcp.Tries = 1;
    Ppp->Lcp.Id = ++Ppp->Id;
    Ppp->Lcp.Deadline = Ppp->Now + RESTART_TIME;
    SendPacket(Ppp, PPP_LCP, TERM_REQ, Ppp->Lcp.Id, NULL, 0);
}

static
ULONG *
IpcpValue(
    _In_ PPPP Ppp,
    _In_ UCHAR Type)
{
    switch (Type)
    {
        case IPCP_ADDRESS: return &Ppp->Address;
        case IPCP_DNS1: return &Ppp->Dns[0];
        case IPCP_DNS2: return &Ppp->Dns[1];
        case IPCP_WINS1: return &Ppp->Wins[0];
        case IPCP_WINS2: return &Ppp->Wins[1];
    }
    return NULL;
}

/* Bit of an option in PPP_CP.Wanted */
#define WANT(Type) (1u << ((Type) & 0x80 ? 16 + ((Type) & 7) : (Type) & 31))

static
VOID
SendRequest(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp)
{
    static const UCHAR IpcpTypes[] = {IPCP_ADDRESS, IPCP_DNS1, IPCP_WINS1, IPCP_DNS2, IPCP_WINS2};
    static const UCHAR Mppe[4] = {MPPE_STATELESS, 0, 0, MPPE_128};
    OPTIONS Options;
    UCHAR Short[2];
    ULONG i;

    Options.Length = 0;
    switch (Cp->Protocol)
    {
        case PPP_LCP:
            Short[0] = (UCHAR)(Ppp->Mru >> 8);
            Short[1] = (UCHAR)Ppp->Mru;
            if (Cp->Wanted & WANT(LCP_MRU))
                AddOption(&Options, LCP_MRU, Short, 2);
            if (Cp->Wanted & WANT(LCP_MAGIC))
                AddOption(&Options, LCP_MAGIC, &Ppp->Magic, 4);
            if (Cp->Wanted & WANT(LCP_PFC))
                AddOption(&Options, LCP_PFC, NULL, 0);
            if (Cp->Wanted & WANT(LCP_ACFC))
                AddOption(&Options, LCP_ACFC, NULL, 0);
            break;

        case PPP_IPCP:
            for (i = 0; i < ARRAYSIZE(IpcpTypes); i++)
            {
                if (Cp->Wanted & WANT(IpcpTypes[i]))
                    AddOption(&Options, IpcpTypes[i], IpcpValue(Ppp, IpcpTypes[i]), 4);
            }
            break;

        case PPP_IPV6CP:
            if (Cp->Wanted & WANT(IPV6CP_ID))
                AddOption(&Options, IPV6CP_ID, Ppp->InterfaceId, 8);
            break;

        case PPP_CCP:
            if (Cp->Wanted & WANT(CCP_MPPE))
                AddOption(&Options, CCP_MPPE, Mppe, 4);
            break;
    }

    Cp->Id = ++Ppp->Id;
    Cp->Deadline = Ppp->Now + RESTART_TIME;
    SendPacket(Ppp, Cp->Protocol, CONF_REQ, Cp->Id, Options.Data, Options.Length);
}

static
VOID
OpenCp(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp,
    _In_ ULONG Wanted)
{
    ASSERT(Cp->State == CpClosed);
    Cp->Wanted = Wanted;
    Cp->Tries = 1;
    Cp->Naks = 0;
    Cp->State = CpReqSent;
    SendRequest(Ppp, Cp);
}

static
BOOLEAN
CpSettled(
    _In_ const PPP_CP *Cp)
{
    return Cp->State == CpOpened || Cp->State == CpRefused || Cp->State == CpClosed;
}

static
VOID
CheckUp(
    _Inout_ PPPP Ppp)
{
    if (Ppp->Up || !Ppp->Authenticated || Ppp->Closed || Ppp->Lcp.State != CpOpened ||
        !CpSettled(&Ppp->Ipcp) || !CpSettled(&Ppp->Ipv6cp) || !CpSettled(&Ppp->Ccp))
        return;

    if (Ppp->RequireMppe && Ppp->Ccp.State != CpOpened)
    {
        Terminate(Ppp, ERROR_NO_REMOTE_ENCRYPTION);
        return;
    }
    if (Ppp->Ipcp.State != CpOpened && Ppp->Ipv6cp.State != CpOpened)
    {
        Terminate(Ppp, Ppp->WantIpv4 || Ppp->WantIpv6 ? ERROR_PPP_CP_REJECTED : ERROR_PPP_NO_PROTOCOLS_CONFIGURED);
        return;
    }
    if (Ppp->Ipcp.State == CpOpened && !Ppp->Address)
    {
        Terminate(Ppp, ERROR_PPP_NO_ADDRESS_ASSIGNED);
        return;
    }

    Ppp->Up = TRUE;
    Ppp->Notify(Ppp->Context, PppNetworkUp);
}

static
VOID
StartNetwork(
    _Inout_ PPPP Ppp)
{
    ASSERT(!Ppp->Authenticated);
    Ppp->Authenticated = TRUE;
    Ppp->AuthDeadline = 0;
    Ppp->Notify(Ppp->Context, PppAuthenticated);
    if (Ppp->Closed)
        return;

    /* MPPE takes its keys from MS-CHAPv2, there is nothing to encrypt with after the others */
    if (Ppp->WantMppe && Ppp->SendMppe.Ready)
        OpenCp(Ppp, &Ppp->Ccp, WANT(CCP_MPPE));
    if (Ppp->WantIpv4)
        OpenCp(Ppp, &Ppp->Ipcp, WANT(IPCP_ADDRESS) | WANT(IPCP_DNS1) | WANT(IPCP_WINS1) | WANT(IPCP_DNS2) | WANT(IPCP_WINS2));
    if (Ppp->WantIpv6)
        OpenCp(Ppp, &Ppp->Ipv6cp, WANT(IPV6CP_ID));
    CheckUp(Ppp);
}

static
VOID
SendPap(
    _Inout_ PPPP Ppp)
{
    CHAR Name[2 * PPP_MAX_USER + 2], Password[PPP_MAX_USER * 3 + 1];
    UCHAR Data[512];
    ULONG NameLength, PasswordLength;

    NameLength = min(PppFullName(&Ppp->Credentials, Name), 255);
    WideCharToMultiByte(CP_UTF8, 0, Ppp->Credentials.Password, -1, Password, sizeof(Password), NULL, NULL);
    PasswordLength = min((ULONG)strlen(Password), 255);
    Data[0] = (UCHAR)NameLength;
    RtlCopyMemory(Data + 1, Name, NameLength);
    Data[1 + NameLength] = (UCHAR)PasswordLength;
    RtlCopyMemory(Data + 2 + NameLength, Password, PasswordLength);
    SendPacket(Ppp, PPP_PAP, 1, ++Ppp->Id, Data, 2 + NameLength + PasswordLength);
    SecureZeroMemory(Password, sizeof(Password));
    SecureZeroMemory(Data, sizeof(Data));
}

static
VOID
LayerUp(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp)
{
    Cp->Deadline = 0;
    if (Cp != &Ppp->Lcp)
    {
        CheckUp(Ppp);
        return;
    }

    Ppp->Notify(Ppp->Context, PppAuthenticating);
    if (Ppp->Closed)
        return;
    if (!Ppp->Auth)
    {
        if (Ppp->RequireAuth)
        {
            PppStop(Ppp, ERROR_DISCONNECTION, Ppp->Now);
            return;
        }
        StartNetwork(Ppp);
        return;
    }
    Ppp->AuthDeadline = Ppp->Now + AUTH_TIME;
    Ppp->Authenticating = TRUE;
    if (Ppp->Auth == PPP_PAP)
        SendPap(Ppp);
}

static
VOID
LayerDown(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp)
{
    Ppp->Up = FALSE;
    if (Cp == &Ppp->Lcp)
    {
        Ppp->Authenticated = FALSE;
        Ppp->Authenticating = FALSE;
        Ppp->AuthDeadline = 0;
        Ppp->Ccp.State = Ppp->Ipcp.State = Ppp->Ipv6cp.State = CpClosed;
        Ppp->Ccp.Deadline = Ppp->Ipcp.Deadline = Ppp->Ipv6cp.Deadline = 0;
    }
}

/* What the peer wants for itself: sorts its options into the ones to refuse and the ones to correct */
static
VOID
JudgeOption(
    _Inout_ PPPP Ppp,
    _In_ PPPP_CP Cp,
    _In_ UCHAR Type,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _Inout_ OPTIONS *Rejects,
    _Inout_ OPTIONS *Naks,
    _In_ BOOLEAN Apply)
{
    static const UCHAR MsChap2[3] = {0xC2, 0x23, 0x81}, Md5[3] = {0xC2, 0x23, 0x05}, Eap[2] = {0xC2, 0x27}, Pap[2] = {0xC0, 0x23};
    static const UCHAR Mppe[4] = {MPPE_STATELESS, 0, 0, MPPE_128};
    USHORT Protocol;
    UCHAR Id[8];

    switch (Cp->Protocol << 8 | Type)
    {
        case PPP_LCP << 8 | LCP_MRU:
            if (Length != 2)
                break;
            if (Apply)
                Ppp->PeerMru = Data[0] << 8 | Data[1];
            return;

        case PPP_LCP << 8 | LCP_ACCM:
            if (Length != 4)
                break;
            return;

        case PPP_LCP << 8 | LCP_MAGIC:
            if (Length != 4)
                break;
            if (Apply)
                RtlCopyMemory(&Ppp->PeerMagic, Data, 4);
            else if (!memcmp(Data, &Ppp->Magic, 4))
            {
                Ppp->Random(Id, 4);
                AddOption(Naks, Type, Id, 4);
            }
            return;

        case PPP_LCP << 8 | LCP_PFC:
        case PPP_LCP << 8 | LCP_ACFC:
            if (Length != 0)
                break;
            return;

        case PPP_LCP << 8 | LCP_AUTH:
            if (Length < 2)
                break;
            Protocol = Data[0] << 8 | Data[1];
            if ((Protocol == PPP_CHAP && Length == 3 &&
                 ((Data[2] == 0x81 && Ppp->Allow & PPP_ALLOW_MSCHAP2) || (Data[2] == 0x05 && Ppp->Allow & PPP_ALLOW_CHAP))) ||
                (Protocol == PPP_EAP && Length == 2 && Ppp->Allow & PPP_ALLOW_EAP) ||
                (Protocol == PPP_PAP && Length == 2 && Ppp->Allow & PPP_ALLOW_PAP))
            {
                if (Apply)
                {
                    Ppp->Auth = Protocol;
                    Ppp->AuthAlgorithm = Length == 3 ? Data[2] : 0;
                }
            }
            else if (Ppp->Allow & PPP_ALLOW_EAP)
                AddOption(Naks, Type, Eap, sizeof(Eap));
            else if (Ppp->Allow & PPP_ALLOW_MSCHAP2)
                AddOption(Naks, Type, MsChap2, sizeof(MsChap2));
            else if (Ppp->Allow & PPP_ALLOW_CHAP)
                AddOption(Naks, Type, Md5, sizeof(Md5));
            else if (Ppp->Allow & PPP_ALLOW_PAP)
                AddOption(Naks, Type, Pap, sizeof(Pap));
            else
                break;
            return;

        case PPP_IPCP << 8 | IPCP_ADDRESS:
            if (Length != 4)
                break;
            if (Apply)
                RtlCopyMemory(&Ppp->PeerAddress, Data, 4);
            return;

        case PPP_IPV6CP << 8 | IPV6CP_ID:
            if (Length != 8)
                break;
            RtlZeroMemory(Id, sizeof(Id));
            if (Apply)
                RtlCopyMemory(Ppp->PeerInterfaceId, Data, 8);
            else if (!memcmp(Data, Id, 8) || !memcmp(Data, Ppp->InterfaceId, 8))
            {
                Ppp->Random(Id, sizeof(Id));
                Id[0] &= ~2;
                AddOption(Naks, Type, Id, 8);
            }
            return;

        case PPP_CCP << 8 | CCP_MPPE:
            if (Length != 4)
                break;
            if (!Apply && memcmp(Data, Mppe, 4))
                AddOption(Naks, Type, Mppe, 4);
            return;
    }

    if (!Apply)
        AddOption(Rejects, Type, Data, Length);
}

static
BOOLEAN
WalkOptions(
    _Inout_ PPPP Ppp,
    _In_ PPPP_CP Cp,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length,
    _Inout_ OPTIONS *Rejects,
    _Inout_ OPTIONS *Naks,
    _In_ BOOLEAN Apply)
{
    while (Length)
    {
        if (Length < 2 || Data[1] < 2 || Data[1] > Length)
            return FALSE;
        JudgeOption(Ppp, Cp, Data[0], Data + 2, Data[1] - 2, Rejects, Naks, Apply);
        Length -= Data[1];
        Data += Data[1];
    }
    return TRUE;
}

static
VOID
ReceiveRequest(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp,
    _In_ UCHAR Id,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    OPTIONS Rejects, Naks;
    BOOLEAN Good;

    if (Cp->State == CpClosed || Cp->State == CpStopping)
    {
        SendPacket(Ppp, Cp->Protocol, TERM_ACK, Id, NULL, 0);
        return;
    }
    if (Cp->State == CpRefused)
        return;

    Rejects.Length = Naks.Length = 0;
    if (!WalkOptions(Ppp, Cp, Data, Length, &Rejects, &Naks, FALSE))
        return;

    if (Cp->State == CpOpened)
    {
        LayerDown(Ppp, Cp);
        Cp->Tries = 1;
        Cp->State = CpReqSent;
        SendRequest(Ppp, Cp);
    }

    Good = !Rejects.Length && !Naks.Length;
    if (Good)
    {
        if (Cp == &Ppp->Lcp)
        {
            Ppp->Auth = 0;
            Ppp->PeerMru = 1500;
        }
        WalkOptions(Ppp, Cp, Data, Length, &Rejects, &Naks, TRUE);
        SendPacket(Ppp, Cp->Protocol, CONF_ACK, Id, Data, Length);
    }
    else if (Rejects.Length)
    {
        SendPacket(Ppp, Cp->Protocol, CONF_REJ, Id, Rejects.Data, Rejects.Length);
    }
    else if (++Cp->Naks > MAX_FAILURE)
    {
        /* A peer that does not give way over how to log on can only be left */
        Terminate(Ppp, Cp == &Ppp->Lcp ? ERROR_PEER_REFUSED_AUTH : ERROR_PPP_NOT_CONVERGING);
        return;
    }
    else
    {
        SendPacket(Ppp, Cp->Protocol, CONF_NAK, Id, Naks.Data, Naks.Length);
    }

    if (Cp->State == CpAckRcvd && Good)
    {
        Cp->State = CpOpened;
        LayerUp(Ppp, Cp);
    }
    else if (Cp->State == CpReqSent && Good)
        Cp->State = CpAckSent;
    else if (Cp->State == CpAckSent && !Good)
        Cp->State = CpReqSent;
}

static
VOID
Refuse(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp)
{
    if (Cp == &Ppp->Lcp)
    {
        Terminate(Ppp, ERROR_PPP_NOT_CONVERGING);
        return;
    }
    if (Cp->State == CpClosed || Cp->State == CpRefused)
        return;
    Cp->State = CpRefused;
    Cp->Deadline = 0;
    if (Ppp->Up)
    {
        Terminate(Ppp, ERROR_PPP_NCP_TERMINATED);
        return;
    }
    CheckUp(Ppp);
}

/* The peer corrects (Nak) or does not know (Rej) options of our own request */
static
VOID
ReceiveCorrection(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp,
    _In_ BOOLEAN Reject,
    _In_reads_(Length) const UCHAR *Data,
    _In_ ULONG Length)
{
    ULONG *Value;

    while (Length)
    {
        if (Length < 2 || Data[1] < 2 || Data[1] > Length)
            return;
        if (Reject)
        {
            if (Cp->Protocol == PPP_IPCP ? IpcpValue(Ppp, Data[0]) != NULL : Data[0] < 32)
                Cp->Wanted &= ~WANT(Data[0]);
        }
        else if (Cp->Protocol == PPP_LCP && Data[0] == LCP_MRU && Data[1] == 4)
        {
            Ppp->Mru = max(576, min(PPP_MAX_FRAME, Data[2] << 8 | Data[3]));
        }
        else if (Cp->Protocol == PPP_LCP && Data[0] == LCP_MAGIC)
        {
            Ppp->Random(&Ppp->Magic, 4);
        }
        else if (Cp->Protocol == PPP_IPCP && Data[1] == 6 && (Value = IpcpValue(Ppp, Data[0])) != NULL)
        {
            RtlCopyMemory(Value, Data + 2, 4);
            Cp->Wanted |= WANT(Data[0]);
        }
        else if (Cp->Protocol == PPP_IPV6CP && Data[0] == IPV6CP_ID && Data[1] == 10)
        {
            RtlCopyMemory(Ppp->InterfaceId, Data + 2, 8);
        }
        else if (Cp->Protocol == PPP_CCP)
        {
            /* The peer offers something other than 128-bit stateless MPPE */
            Cp->Wanted = 0;
        }
        Length -= Data[1];
        Data += Data[1];
    }

    if (Cp->Protocol == PPP_CCP && !Cp->Wanted)
    {
        Refuse(Ppp, Cp);
        return;
    }
    if (Cp->State == CpAckRcvd)
        Cp->State = CpReqSent;
    if (++Cp->Tries > 2 * MAX_CONFIGURE)
        Refuse(Ppp, Cp);
    else
        SendRequest(Ppp, Cp);
}

static
PPPP_CP
FindCp(
    _In_ PPPP Ppp,
    _In_ USHORT Protocol)
{
    switch (Protocol)
    {
        case PPP_LCP: return &Ppp->Lcp;
        case PPP_CCP: return &Ppp->Ccp;
        case PPP_IPCP: return &Ppp->Ipcp;
        case PPP_IPV6CP: return &Ppp->Ipv6cp;
    }
    return NULL;
}

static
VOID
ReceiveControl(
    _Inout_ PPPP Ppp,
    _Inout_ PPPP_CP Cp,
    _In_reads_(Length) const UCHAR *Packet,
    _In_ ULONG Length)
{
    const UCHAR *Data = Packet + 4;
    UCHAR Code = Packet[0], Id = Packet[1], Echo[PPP_MAX_FRAME];
    PPPP_CP Other;

    Length -= 4;
    if (Cp != &Ppp->Lcp && !Ppp->Authenticated)
        return;

    switch (Code)
    {
        case CONF_REQ:
            ReceiveRequest(Ppp, Cp, Id, Data, Length);
            return;

        case CONF_ACK:
        case CONF_NAK:
        case CONF_REJ:
            if (Id != Cp->Id || (Cp->State != CpReqSent && Cp->State != CpAckSent && Cp->State != CpAckRcvd))
                return;
            if (Code != CONF_ACK)
            {
                ReceiveCorrection(Ppp, Cp, Code == CONF_REJ, Data, Length);
            }
            else if (Cp->State == CpAckSent)
            {
                Cp->State = CpOpened;
                LayerUp(Ppp, Cp);
            }
            else if (Cp->State == CpReqSent)
            {
                Cp->State = CpAckRcvd;
                Cp->Tries = 1;
                Cp->Deadline = Ppp->Now + RESTART_TIME;
            }
            return;

        case TERM_REQ:
            SendPacket(Ppp, Cp->Protocol, TERM_ACK, Id, NULL, 0);
            if (Cp == &Ppp->Lcp)
                Close(Ppp, Ppp->Lcp.State == CpStopping || Ppp->Error ? Ppp->Error : ERROR_DISCONNECTION);
            else
                Refuse(Ppp, Cp);
            return;

        case TERM_ACK:
            if (Cp == &Ppp->Lcp && Cp->State == CpStopping)
                Close(Ppp, Ppp->Error);
            return;

        case CODE_REJ:
            return;
    }

    if (Cp != &Ppp->Lcp)
    {
        SendPacket(Ppp, Cp->Protocol, CODE_REJ, ++Ppp->Id, Packet, Length + 4);
        return;
    }

    switch (Code)
    {
        case PROTO_REJ:
            if (Length < 2)
                return;
            Other = FindCp(Ppp, Data[0] << 8 | Data[1]);
            if (Other == &Ppp->Lcp)
                Terminate(Ppp, ERROR_PPP_CP_REJECTED);
            else if (Other)
                Refuse(Ppp, Other);
            return;

        case ECHO_REQ:
            if (Cp->State != CpOpened || Length < 4)
                return;
            RtlCopyMemory(Echo, Data, Length);
            RtlCopyMemory(Echo, &Ppp->Magic, 4);
            SendPacket(Ppp, PPP_LCP, ECHO_REP, Id, Echo, Length);
            return;

        case ECHO_REP:
        case 11:    /* discard */
        case 12:    /* identification */
        case 13:    /* time remaining */
            return;
    }
    SendPacket(Ppp, PPP_LCP, CODE_REJ, ++Ppp->Id, Packet, Length + 4);
}

static
VOID
SaveReply(
    _Inout_ PPPP Ppp,
    _In_reads_(Length) const UCHAR *Message,
    _In_ ULONG Length)
{
    ULONG i;

    for (i = 0; i + 3 <= Length; i++)
    {
        if (Message[i] == ' ' && Message[i + 1] == 'M' && Message[i + 2] == '=')
        {
            Message += i + 3;
            Length = min(Length - i - 3, sizeof(Ppp->Reply) - 1);
            RtlCopyMemory(Ppp->Reply, Message, Length);
            Ppp->Reply[Length] = 0;
            return;
        }
    }
}

static
VOID
AcceptKeys(
    _Inout_ PPPP Ppp)
{
    MppeInitialize(&Ppp->SendMppe, Ppp->SendMasterKey);
    MppeInitialize(&Ppp->ReceiveMppe, Ppp->ReceiveMasterKey);
}

static
VOID
ReceiveChap(
    _Inout_ PPPP Ppp,
    _In_reads_(Length) const UCHAR *Packet,
    _In_ ULONG Length)
{
    CHAR Name[2 * PPP_MAX_USER + 2];
    UCHAR Response[50 + sizeof(Name)];
    const UCHAR *Data = Packet + 4;
    ULONG NameLength, Error;
    BOOLEAN Retry;

    Length -= 4;
    switch (Packet[0])
    {
        case 1:
            NameLength = PppFullName(&Ppp->Credentials, Name);
            if (Ppp->AuthAlgorithm == 0x05)
            {
                if (Length < 2 || !Data[0] || Data[0] >= Length)
                    return;
                Response[0] = 16;
                ChapMd5Response(Packet[1], &Ppp->Credentials, Data + 1, Data[0], Response + 1);
                RtlCopyMemory(Response + 17, Name, NameLength);
                SendPacket(Ppp, PPP_CHAP, 2, Packet[1], Response, 17 + NameLength);
                return;
            }
            if (Length < 17 || Data[0] != 16)
                return;
            RtlCopyMemory(Ppp->Eap.ServerChallenge, Data + 1, 16);
            Ppp->Random(Ppp->Eap.PeerChallenge, 16);
            MsChapNtResponse(Ppp->Eap.ServerChallenge, Ppp->Eap.PeerChallenge, &Ppp->Credentials, Ppp->Eap.NtResponse);
            Ppp->Eap.Challenged = TRUE;
            Response[0] = 49;
            RtlCopyMemory(Response + 1, Ppp->Eap.PeerChallenge, 16);
            RtlZeroMemory(Response + 17, 8);
            RtlCopyMemory(Response + 25, Ppp->Eap.NtResponse, 24);
            Response[49] = 0;
            RtlCopyMemory(Response + 50, Name, NameLength);
            SendPacket(Ppp, PPP_CHAP, 2, Packet[1], Response, 50 + NameLength);
            return;

        case 3:
            if (Ppp->Authenticated)
                return;
            if (Ppp->AuthAlgorithm == 0x81)
            {
                if (!Ppp->Eap.Challenged ||
                    !MsChapCheckSuccess(Ppp->Eap.ServerChallenge, Ppp->Eap.PeerChallenge, &Ppp->Credentials, Ppp->Eap.NtResponse, Data, Length))
                {
                    Terminate(Ppp, ERROR_UNABLE_TO_AUTHENTICATE_SERVER);
                    return;
                }
                SaveReply(Ppp, Data, Length);
                MsChapMasterKeys(&Ppp->Credentials, Ppp->Eap.NtResponse, Ppp->SendMasterKey, Ppp->ReceiveMasterKey);
                AcceptKeys(Ppp);
            }
            StartNetwork(Ppp);
            return;

        case 4:
            Error = Ppp->AuthAlgorithm == 0x81 ? MsChapErrorCode(Data, Length, &Retry) : ERROR_AUTHENTICATION_FAILURE;
            Terminate(Ppp, Error);
            return;
    }
}

static
VOID
ReceiveEap(
    _Inout_ PPPP Ppp,
    _In_reads_(Length) const UCHAR *Packet,
    _In_ ULONG Length)
{
    UCHAR Reply[1024];
    ULONG Size;

    switch (Packet[0])
    {
        case 1:
            Size = EapReceive(&Ppp->Eap, Packet, Length, Reply, sizeof(Reply), Ppp->Random);
            if (Size)
                SendPacket(Ppp, PPP_EAP, Reply[0], Reply[1], Reply + 4, Size - 4);
            if (Ppp->Eap.Error == ERROR_UNABLE_TO_AUTHENTICATE_SERVER)
                Terminate(Ppp, Ppp->Eap.Error);
            return;

        case 3:
            if (Ppp->Authenticated)
                return;
            /* A success nobody proved is one anybody can send */
            if (!Ppp->Eap.Verified)
            {
                Terminate(Ppp, ERROR_UNABLE_TO_AUTHENTICATE_SERVER);
                return;
            }
            RtlCopyMemory(Ppp->SendMasterKey, Ppp->Eap.Msk, 16);
            RtlCopyMemory(Ppp->ReceiveMasterKey, Ppp->Eap.Msk + 16, 16);
            AcceptKeys(Ppp);
            StartNetwork(Ppp);
            return;

        case 4:
            Terminate(Ppp, Ppp->Eap.Error ? Ppp->Eap.Error : ERROR_AUTHENTICATION_FAILURE);
            return;
    }
}

VOID
PppInitialize(
    PPPP Ppp)
{
    RtlZeroMemory(Ppp, sizeof(*Ppp));
    Ppp->Lcp.Protocol = PPP_LCP;
    Ppp->Ccp.Protocol = PPP_CCP;
    Ppp->Ipcp.Protocol = PPP_IPCP;
    Ppp->Ipv6cp.Protocol = PPP_IPV6CP;
    Ppp->PeerMru = 1500;
    Ppp->Mru = 1400;
}

VOID
PppStart(
    PPPP Ppp,
    ULONGLONG Now)
{
    ASSERT(Ppp->Send != NULL);
    ASSERT(Ppp->Notify != NULL);
    ASSERT(Ppp->Random != NULL);
    Ppp->Now = Now;
    Ppp->Random(&Ppp->Magic, sizeof(Ppp->Magic));
    Ppp->Random(Ppp->InterfaceId, sizeof(Ppp->InterfaceId));
    Ppp->InterfaceId[0] &= ~2;
    EapInitialize(&Ppp->Eap, &Ppp->Credentials);
    OpenCp(Ppp, &Ppp->Lcp, WANT(LCP_MRU) | WANT(LCP_MAGIC) | WANT(LCP_PFC) | WANT(LCP_ACFC));
}

VOID
PppStop(
    PPPP Ppp,
    ULONG Error,
    ULONGLONG Now)
{
    Ppp->Now = Now;
    Terminate(Ppp, Error);
}

ULONGLONG
PppDeadline(
    const PPP *Ppp)
{
    const ULONGLONG Deadlines[] = {Ppp->Lcp.Deadline, Ppp->Ccp.Deadline, Ppp->Ipcp.Deadline, Ppp->Ipv6cp.Deadline, Ppp->AuthDeadline};
    ULONGLONG First = 0;
    ULONG i;

    for (i = 0; i < ARRAYSIZE(Deadlines); i++)
    {
        if (Deadlines[i] && (!First || Deadlines[i] < First))
            First = Deadlines[i];
    }
    return First;
}

VOID
PppTimer(
    PPPP Ppp,
    ULONGLONG Now)
{
    PPPP_CP Cps[] = {&Ppp->Lcp, &Ppp->Ccp, &Ppp->Ipcp, &Ppp->Ipv6cp}, Cp;
    ULONG i;

    ASSERT(Now >= Ppp->Now);
    Ppp->Now = Now;
    if (Ppp->AuthDeadline && Now >= Ppp->AuthDeadline)
    {
        Terminate(Ppp, ERROR_PPP_TIMEOUT);
        return;
    }

    for (i = 0; i < ARRAYSIZE(Cps); i++)
    {
        Cp = Cps[i];
        if (!Cp->Deadline || Now < Cp->Deadline)
            continue;
        if (Cp->State == CpStopping)
        {
            if (++Cp->Tries > MAX_TERMINATE)
            {
                Close(Ppp, Ppp->Error);
                return;
            }
            Cp->Deadline = Now + RESTART_TIME;
            SendPacket(Ppp, PPP_LCP, TERM_REQ, Cp->Id, NULL, 0);
        }
        else if (++Cp->Tries > MAX_CONFIGURE)
        {
            if (Cp == &Ppp->Lcp)
            {
                Close(Ppp, ERROR_PPP_NO_RESPONSE);
                return;
            }
            Refuse(Ppp, Cp);
        }
        else
        {
            if (Cp->State == CpAckRcvd)
                Cp->State = CpReqSent;
            SendRequest(Ppp, Cp);
        }
    }
}

PUCHAR
PppReceive(
    PPPP Ppp,
    PUCHAR Frame,
    ULONG Length,
    ULONG *PacketLength,
    ULONGLONG Now)
{
    BOOLEAN Decrypted = FALSE;
    USHORT Protocol;
    UCHAR Short[2];
    PPPP_CP Cp;
    ULONG Size;

    Ppp->Now = Now;
    *PacketLength = 0;
    if (Ppp->Closed)
        return NULL;
    if (Length >= 2 && Frame[0] == 0xFF && Frame[1] == 0x03)
    {
        Frame += 2;
        Length -= 2;
    }

    for (;;)
    {
        if (Length >= 1 && Frame[0] & 1)
        {
            Protocol = *Frame++;
            Length--;
        }
        else
        {
            if (Length < 2)
                return NULL;
            Protocol = Frame[0] << 8 | Frame[1];
            Frame += 2;
            Length -= 2;
        }

        if (Protocol != PPP_COMPRESSED)
            break;
        if (Decrypted || Ppp->Ccp.State != CpOpened || Length < 2 ||
            !MppeDecrypt(&Ppp->ReceiveMppe, Frame[0] << 8 | Frame[1], Frame + 2, Length - 2))
            return NULL;
        Decrypted = TRUE;
        Frame += 2;
        Length -= 2;
    }

    if (Protocol == PPP_IP || Protocol == PPP_IPV6)
    {
        /* Once encryption is agreed on, a packet in the clear did not come from the server */
        if (!Ppp->Up || !Length || (Ppp->Ccp.State == CpOpened && !Decrypted) ||
            (Protocol == PPP_IP ? &Ppp->Ipcp : &Ppp->Ipv6cp)->State != CpOpened ||
            Frame[0] >> 4 != (Protocol == PPP_IP ? 4 : 6))
            return NULL;
        *PacketLength = Length;
        return Frame;
    }

    if (Length < 4 || Length > PPP_MAX_FRAME - 16)
        return NULL;
    Size = Frame[2] << 8 | Frame[3];
    if (Size < 4 || Size > Length)
        return NULL;

    Cp = FindCp(Ppp, Protocol);
    if (Cp)
    {
        if ((Cp == &Ppp->Ccp && !Ppp->WantMppe) || (Cp == &Ppp->Ipcp && !Ppp->WantIpv4) || (Cp == &Ppp->Ipv6cp && !Ppp->WantIpv6))
            Cp = NULL;
        else
            ReceiveControl(Ppp, Cp, Frame, Size);
    }
    else if (Protocol == PPP_CHAP || Protocol == PPP_EAP || Protocol == PPP_PAP)
    {
        /* Only the way agreed on, and only once the link is there */
        if (Ppp->Lcp.State != CpOpened || Protocol != Ppp->Auth)
            return NULL;
        if (Protocol == PPP_CHAP)
            ReceiveChap(Ppp, Frame, Size);
        else if (Protocol == PPP_EAP)
            ReceiveEap(Ppp, Frame, Size);
        else if (Frame[0] == 2 && !Ppp->Authenticated)
            StartNetwork(Ppp);
        else if (Frame[0] == 3)
            Terminate(Ppp, ERROR_AUTHENTICATION_FAILURE);
        return NULL;
    }

    if (!Cp && Ppp->Lcp.State == CpOpened)
    {
        UCHAR Reject[PPP_MAX_FRAME];

        Short[0] = (UCHAR)(Protocol >> 8);
        Short[1] = (UCHAR)Protocol;
        RtlCopyMemory(Reject, Short, 2);
        RtlCopyMemory(Reject + 2, Frame, Length);
        SendPacket(Ppp, PPP_LCP, PROTO_REJ, ++Ppp->Id, Reject, Length + 2);
    }
    return NULL;
}

PUCHAR
PppWrap(
    PPPP Ppp,
    PUCHAR Packet,
    ULONG Length,
    ULONG *FrameLength)
{
    PUCHAR Start = Packet, Header;
    BOOLEAN Six;

    if (!Ppp->Up || !Length)
        return NULL;
    Six = Packet[0] >> 4 == 6;
    if ((Six ? &Ppp->Ipv6cp : &Ppp->Ipcp)->State != CpOpened)
        return NULL;

    *--Start = Six ? PPP_IPV6 : PPP_IP;
    *--Start = 0;
    if (Ppp->Ccp.State == CpOpened)
    {
        Header = Start - 2;
        MppeEncrypt(&Ppp->SendMppe, Header, Start, Length + 2);
        Start = Header;
        *--Start = PPP_COMPRESSED;
        *--Start = 0;
    }
    *--Start = 0x03;
    *--Start = 0xFF;
    ASSERT(Packet - Start <= PPP_HEADROOM);
    *FrameLength = (ULONG)(Packet - Start) + Length;
    return Start;
}
