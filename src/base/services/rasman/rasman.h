/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Private declarations
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#pragma once

#define WIN32_NO_STATUS
#include <stdio.h>
#include <stdlib.h>
#include <ctype.h>
#include <winsock2.h>
#include <windef.h>
#include <winbase.h>
#include <winnls.h>
#include <winreg.h>
#include <winsvc.h>
#include <ndk/rtlfuncs.h>
#include <ws2tcpip.h>
#include <mswsock.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <ras.h>
#include <raserror.h>
#include <bcrypt.h>
#include <wincrypt.h>
#include <ncrypt.h>
#define SECURITY_WIN32
#include <security.h>
#define SCHANNEL_USE_BLACKLISTS
#include <schannel.h>
#include <setupapi.h>
#include <rasman_s.h>
#include <libernt/rasvpn.h>

#include "ppp.h"

#define RASMAN_MAX_EVENTS   64
#define TUNNEL_READ_SIZE    (128 * 1024)
#define TUNNEL_WRITE_SIZE   (128 * 1024)
#define TUNNEL_MAX_ROUTES   8
#define TUNNEL_MAX_PHYSICAL 16

typedef struct _TUNNEL
{
    HDEVINFO Devices;
    SP_DEVINFO_DATA Device;
    BOOL Installed;
    HANDLE File;
    GUID Guid;
    NET_LUID Luid;
    OVERLAPPED ReadOverlapped;
    OVERLAPPED WriteOverlapped;
    BOOL Reading;
    BOOL LinkUp;
    PUCHAR ReadBuffer;          /* PPP_HEADROOM + 64 bytes lie before it */
    PUCHAR WriteBuffer;
    ULONG WriteUsed;
    MIB_IPFORWARD_ROW2 Routes[TUNNEL_MAX_ROUTES];
    ULONG RouteCount;
    BOOL ServerRoute;           /* the first of them keeps the way to the server outside */
    BOOL DefaultRoute;
    MIB_IPINTERFACE_ROW Physical[TUNNEL_MAX_PHYSICAL];
    ULONG PhysicalCount;
} TUNNEL, *PTUNNEL;

typedef struct _TUNNEL_CONFIG
{
    ULONG Mtu;
    ULONG64 Speed;
    BOOL Ipv4;
    BOOL Ipv6;
    ULONG Address;
    ULONG Peer;
    ULONG Dns[2];
    IN6_ADDR LinkLocal;
    IN6_ADDR Address6;          /* unspecified when routers give it */
    IN6_ADDR Dns6[2];
} TUNNEL_CONFIG, *PTUNNEL_CONFIG;

typedef struct _CONNECTION
{
    LIST_ENTRY ListEntry;
    LONG References;
    ULONG Id;
    HANDLE Thread;
    HANDLE Stop;
    BOOL Linked;                /* the server was reached: a failure waits for the owner to hang up */
    BOOL Ended;
    ULONGLONG RemovedAt;
    PSID Owner;
    LUID LogonId;
    GUID CorrelationId;
    RASRPC_DIAL Dial;

    /* Under ConnectionLock */
    ULONG Dials;                /* each has to be hung up */
    RASRPC_EVENT Events[RASMAN_MAX_EVENTS];
    ULONG EventCount;
    ULONGLONG ConnectedAt;
    MIB_IF_ROW2 Baseline;
    RASRPC_STATUS Status;

    /* The connection's thread only */
    TUNNEL Tunnel;
    PPP Ppp;
    SOCKADDR_INET Server;
} CONNECTION, *PCONNECTION;

/* connection.c */
BOOL ConnectionInitialize(VOID);
VOID ConnectionShutdown(VOID);
DWORD ConnectionDial(const RASRPC_DIAL *Dial, PSID Owner, LUID LogonId, ULONG *Id, ULONG *Index);
DWORD ConnectionEvent(ULONG Id, ULONG Index, PSID Caller, BOOL Administrator, RASRPC_EVENT *Event);
DWORD ConnectionHangUp(ULONG Id, PSID Caller, BOOL Administrator);
DWORD ConnectionEnumerate(PSID Caller, BOOL Administrator, ULONG *Count, RASRPC_CONNECTION **List);
DWORD ConnectionStatus(ULONG Id, PSID Caller, BOOL Administrator, RASRPC_STATUS *Status);
DWORD ConnectionClearStatistics(ULONG Id, PSID Caller, BOOL Administrator);
DWORD ConnectionChanges(ULONG Id, PSID Caller, BOOL Administrator, ULONG *Connected, ULONG *Disconnected);
VOID ConnectionReport(PCONNECTION Connection, ULONG State, ULONG Error);
BOOL ConnectionStopping(PCONNECTION Connection);
DWORD ConnectionProject(PCONNECTION Connection, const TUNNEL_CONFIG *Config);
VOID ConnectionPreparePpp(PCONNECTION Connection);
VOID ConnectionMoved(PCONNECTION Connection, const SOCKADDR_INET *Local);
DWORD ConnectionPppUp(PCONNECTION Connection, ULONG64 Speed);

/* tunnel.c */
VOID TunnelRemoveStale(VOID);
DWORD TunnelCreate(PTUNNEL Tunnel, PCWSTR Name);
DWORD TunnelFollow(PTUNNEL Tunnel, const SOCKADDR_INET *Server, SOCKADDR_INET *Local);
DWORD TunnelConfigure(PTUNNEL Tunnel, const RASRPC_DIAL *Dial, const TUNNEL_CONFIG *Config, const SOCKADDR_INET *Server);
VOID TunnelDestroy(PTUNNEL Tunnel);
DWORD TunnelStartRead(PTUNNEL Tunnel);
DWORD TunnelFinishRead(PTUNNEL Tunnel, ULONG *Length);
DWORD TunnelQueueWrite(PTUNNEL Tunnel, const UCHAR *Packet, ULONG Length);
DWORD TunnelFlushWrite(PTUNNEL Tunnel);

/* socket.c */
DWORD SocketResolve(PCONNECTION Connection, USHORT Port, SOCKADDR_INET *Addresses, ULONG *Count, PWSTR Host);
DWORD SocketConnect(PCONNECTION Connection, USHORT Port, SOCKET *Socket, WSAEVENT *Event);
DWORD SocketOpenIke(const SOCKADDR_INET Server[2], WSAEVENT Event, SOCKET Sockets[2]);
DWORD SocketLocalAddress(const SOCKADDR_INET *Server, SOCKADDR_INET *Local);
VOID SocketRemember(PCONNECTION Connection, SOCKET Socket, const SOCKADDR_INET *Server);

/* tls.c */
DWORD CertificateCheck(PCCERT_CONTEXT Certificate, PCWSTR Host, BOOL CheckRevocation);
typedef struct _TLS
{
    SOCKET Socket;
    WSAEVENT Event;
    HANDLE Stop;
    CredHandle Credentials;
    CtxtHandle Context;
    BOOL HaveCredentials;
    BOOL HaveContext;
    SecPkgContext_StreamSizes Sizes;
    PUCHAR In;
    ULONG InUsed;
    ULONG InSize;
    ULONG InExtra;
    PUCHAR Out;
    ULONG OutUsed;
    ULONG OutSent;
    ULONG OutSize;
    UCHAR ServerHash[32];
} TLS, *PTLS;

DWORD TlsOpen(PTLS Tls, SOCKET Socket, WSAEVENT Event, HANDLE Stop, PCWSTR Host, BOOL CheckRevocation);
VOID TlsClose(PTLS Tls);
/* Decrypts what has arrived. Data stays valid until TlsConsumed; zero bytes with NO_ERROR when nothing is complete yet */
DWORD TlsReceive(PTLS Tls, PUCHAR *Data, ULONG *Length);
VOID TlsConsumed(PTLS Tls);
/* Room for plaintext of the next record */
PUCHAR TlsOutput(PTLS Tls, ULONG *Room);
DWORD TlsSend(PTLS Tls, ULONG Length);
DWORD TlsContinueSend(PTLS Tls);
#define TlsSending(Tls) ((Tls)->OutSent < (Tls)->OutUsed)

/* The protocols: each runs a connection from its first packet to its last and returns why it ended */
DWORD SstpRun(PCONNECTION Connection);
DWORD Ikev2Run(PCONNECTION Connection);
DWORD L2tpRun(PCONNECTION Connection);
DWORD PptpRun(PCONNECTION Connection);

/* crypto.c */
VOID CryptoRandom(PVOID Buffer, ULONG Length);
typedef struct _CRYPTO_PART { const VOID *Data; ULONG Length; } CRYPTO_PART;
DWORD CryptoHmac(PCWSTR Hash, const VOID *Key, ULONG KeyLength, const CRYPTO_PART *Parts, ULONG Count, PUCHAR Digest, ULONG DigestLength);

DWORD CryptoHash(PCWSTR Name, const CRYPTO_PART *Parts, ULONG Count, PUCHAR Digest, ULONG Length);

#include "ipsec.h"

/* machine.c. Known tells whether the server trusts what an issuer signs; without it any will do */
#define MACHINE_MAX_SIGNATURE 1024
PCCERT_CONTEXT MachineCertificate(BOOL (*Known)(PVOID Context, PCCERT_CONTEXT Issuer), PVOID Context);
DWORD MachineSign(PCCERT_CONTEXT Certificate, PCWSTR Hash, PUCHAR Digest, ULONG DigestLength, UCHAR Signature[MACHINE_MAX_SIGNATURE], ULONG *Length);

/* ikev1.c. Error is set once and for all; Timer returns when it wants to be called again */
#define IKEV1_HEADROOM          (ESP_HEADROOM + 8)
typedef struct _IKEV1 *PIKEV1;
DWORD Ikev1Open(PCONNECTION Connection, const SOCKADDR_INET *Server, PCWSTR Host, WSAEVENT Event, PIKEV1 *Ike);
VOID Ikev1Close(PIKEV1 Ike);
ULONGLONG Ikev1Timer(PIKEV1 Ike, ULONGLONG Now);
/* One datagram. TRUE when it brought something for L2TP, which stays valid until the next call */
BOOL Ikev1Receive(PIKEV1 Ike, PUCHAR *Payload, ULONG *Length, PBOOL Empty);
/* Payload has IKEV1_HEADROOM bytes before it and ESP_TAILROOM behind it */
VOID Ikev1Send(PIKEV1 Ike, PUCHAR Payload, ULONG Length);
BOOL Ikev1Ready(PIKEV1 Ike);
DWORD Ikev1Error(PIKEV1 Ike);
ULONG Ikev1Encryption(PIKEV1 Ike);

/* secret.c */
DWORD SecretSet(PSID Caller, BOOL Administrator, const GUID *Entry, const RASRPC_CREDENTIALS *Credentials, BOOL Clear);
DWORD SecretGet(PSID Caller, const GUID *Entry, RASRPC_CREDENTIALS *Credentials);
VOID SecretFill(PSID Caller, RASRPC_DIAL *Dial);
