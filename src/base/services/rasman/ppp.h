/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Client side of PPP, EAP and MPPE
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

/* Named by the text Windows 11 has for the number: no authentication protocol in common */
#ifndef ERROR_PEER_REFUSED_AUTH
#define ERROR_PEER_REFUSED_AUTH 919
#endif

#define PPP_LCP         0xC021
#define PPP_PAP         0xC023
#define PPP_CHAP        0xC223
#define PPP_EAP         0xC227
#define PPP_CCP         0x80FD
#define PPP_IPCP        0x8021
#define PPP_IPV6CP      0x8057
#define PPP_COMPRESSED  0x00FD
#define PPP_IP          0x0021
#define PPP_IPV6        0x0057

#define PPP_ALLOW_PAP       0x01
#define PPP_ALLOW_CHAP      0x02
#define PPP_ALLOW_MSCHAP2   0x04
#define PPP_ALLOW_EAP       0x08

#define PPP_HEADROOM        8       /* FF 03, 00 FD, MPPE count, protocol */
#define PPP_MAX_FRAME       2048
#define PPP_MAX_USER        256

typedef enum _PPP_EVENT
{
    PppAuthenticating,      /* the link is up */
    PppAuthenticated,       /* the server accepted the user, its keys are known */
    PppNetworkUp,           /* packets can flow */
    PppClosed               /* final, with the error in Ppp->Error */
} PPP_EVENT;

typedef enum _PPP_CP_STATE
{
    CpClosed,
    CpReqSent,
    CpAckRcvd,
    CpAckSent,
    CpOpened,
    CpStopping,
    CpRefused
} PPP_CP_STATE;

typedef struct _PPP_CP
{
    USHORT Protocol;
    PPP_CP_STATE State;
    UCHAR Id;
    UCHAR Tries;
    UCHAR Naks;
    ULONG Wanted;           /* bit per option still asked for */
    ULONGLONG Deadline;     /* zero when no answer is awaited */
} PPP_CP, *PPPP_CP;

typedef struct _PPP_MPPE
{
    UCHAR Start[16];
    UCHAR Key[16];
    USHORT Count;
    BOOLEAN Ready;
} PPP_MPPE, *PPPP_MPPE;

typedef struct _PPP_CREDENTIALS
{
    CHAR User[PPP_MAX_USER + 1];
    CHAR Domain[PPP_MAX_USER + 1];
    WCHAR Password[PPP_MAX_USER + 1];
} PPP_CREDENTIALS, *PPPP_CREDENTIALS;

typedef struct _EAP_CLIENT
{
    const PPP_CREDENTIALS *Credentials;
    BOOLEAN Challenged;
    BOOLEAN Verified;       /* the server proved that it knows the password */
    UCHAR PeerChallenge[16];
    UCHAR ServerChallenge[16];
    UCHAR NtResponse[24];
    UCHAR Msk[64];
    ULONG Error;
} EAP_CLIENT, *PEAP_CLIENT;

typedef struct _PPP
{
    PVOID Context;
    VOID (*Send)(PVOID Context, const UCHAR *Frame, ULONG Length);
    VOID (*Notify)(PVOID Context, PPP_EVENT Event);
    VOID (*Random)(PVOID Buffer, ULONG Length);

    /* Set by the caller before PppStart */
    ULONG Allow;
    USHORT Mru;
    BOOLEAN WantIpv4;
    BOOLEAN WantIpv6;
    BOOLEAN WantMppe;
    BOOLEAN RequireMppe;
    BOOLEAN RequireAuth;    /* nothing else proves who the server is */
    PPP_CREDENTIALS Credentials;

    PPP_CP Lcp;
    PPP_CP Ccp;
    PPP_CP Ipcp;
    PPP_CP Ipv6cp;
    ULONGLONG Now;
    ULONGLONG AuthDeadline;
    ULONG Error;
    BOOLEAN Authenticating;
    BOOLEAN Authenticated;
    BOOLEAN Up;
    BOOLEAN Closed;
    UCHAR Id;

    ULONG Magic;
    USHORT PeerMru;
    ULONG PeerMagic;
    USHORT Auth;            /* PPP_PAP, PPP_CHAP or PPP_EAP, zero for none */
    UCHAR AuthAlgorithm;
    EAP_CLIENT Eap;
    CHAR Reply[128];

    ULONG Address;          /* network byte order, like the rest */
    ULONG PeerAddress;
    ULONG Dns[2];
    ULONG Wins[2];
    UCHAR InterfaceId[8];
    UCHAR PeerInterfaceId[8];

    PPP_MPPE SendMppe;
    PPP_MPPE ReceiveMppe;
    UCHAR SendMasterKey[16];
    UCHAR ReceiveMasterKey[16];
} PPP, *PPPP;

/* The caller serializes everything; Now counts milliseconds and never goes back */
VOID PppInitialize(PPPP Ppp);
VOID PppStart(PPPP Ppp, ULONGLONG Now);
VOID PppStop(PPPP Ppp, ULONG Error, ULONGLONG Now);
VOID PppTimer(PPPP Ppp, ULONGLONG Now);
ULONGLONG PppDeadline(const PPP *Ppp);

/* Handles one frame. When it holds an IP packet, returns its place in the frame, which may have been decrypted in place */
PUCHAR PppReceive(PPPP Ppp, PUCHAR Frame, ULONG Length, ULONG *PacketLength, ULONGLONG Now);

/* Puts the frame for an IP packet around it: PPP_HEADROOM bytes before Packet are the function's to use */
PUCHAR PppWrap(PPPP Ppp, PUCHAR Packet, ULONG Length, ULONG *FrameLength);

/* EAP peer for identity and EAP-MSCHAPv2; returns the length of the reply, zero for none */
VOID EapInitialize(PEAP_CLIENT Eap, const PPP_CREDENTIALS *Credentials);
ULONG EapReceive(PEAP_CLIENT Eap, const UCHAR *Packet, ULONG Length, PUCHAR Reply, ULONG ReplySize, VOID (*Random)(PVOID, ULONG));

ULONG PppFullName(const PPP_CREDENTIALS *Credentials, PCHAR Name);

/* mschap.c */
VOID MsChapNtResponse(const UCHAR AuthChallenge[16], const UCHAR PeerChallenge[16], const PPP_CREDENTIALS *Credentials, UCHAR Response[24]);
BOOLEAN MsChapCheckSuccess(const UCHAR AuthChallenge[16], const UCHAR PeerChallenge[16], const PPP_CREDENTIALS *Credentials,
                           const UCHAR Response[24], const UCHAR *Message, ULONG Length);
VOID MsChapMasterKeys(const PPP_CREDENTIALS *Credentials, const UCHAR Response[24], UCHAR SendKey[16], UCHAR ReceiveKey[16]);
ULONG MsChapErrorCode(const UCHAR *Message, ULONG Length, BOOLEAN *Retry);
VOID ChapMd5Response(UCHAR Id, const PPP_CREDENTIALS *Credentials, const UCHAR *Challenge, ULONG Length, UCHAR Response[16]);
VOID MppeInitialize(PPPP_MPPE Mppe, const UCHAR StartKey[16]);
VOID MppeEncrypt(PPPP_MPPE Mppe, PUCHAR Header, PUCHAR Data, ULONG Length);
BOOLEAN MppeDecrypt(PPPP_MPPE Mppe, USHORT Header, PUCHAR Data, ULONG Length);
