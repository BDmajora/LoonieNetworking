/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     TLS over a socket that does not block
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

#define TLS_IN_SIZE     (256 * 1024)
#define HANDSHAKE_TIME  60000

static
DWORD
WaitSocket(
    _In_ PTLS Tls,
    _In_ ULONGLONG Deadline)
{
    HANDLE Handles[2] = {Tls->Stop, Tls->Event};
    WSANETWORKEVENTS Events;
    ULONGLONG Now = GetTickCount64();

    switch (WaitForMultipleObjects(2, Handles, FALSE, Now < Deadline ? (DWORD)(Deadline - Now) : 0))
    {
        case WAIT_OBJECT_0:
            return ERROR_USER_DISCONNECTION;
        case WAIT_OBJECT_0 + 1:
            WSAEnumNetworkEvents(Tls->Socket, Tls->Event, &Events);
            return NO_ERROR;
    }
    return HRESULT_FROM_WIN32(WSAETIMEDOUT);
}

static
DWORD
SendAll(
    _In_ PTLS Tls,
    _In_reads_bytes_(Length) const CHAR *Data,
    _In_ ULONG Length,
    _In_ ULONGLONG Deadline)
{
    DWORD Error;
    INT Count;

    while (Length)
    {
        Count = send(Tls->Socket, Data, Length, 0);
        if (Count == SOCKET_ERROR)
        {
            if (WSAGetLastError() != WSAEWOULDBLOCK)
                return HRESULT_FROM_WIN32(WSAGetLastError());
            Error = WaitSocket(Tls, Deadline);
            if (Error != NO_ERROR)
                return Error;
            continue;
        }
        Data += Count;
        Length -= Count;
    }
    return NO_ERROR;
}

/* Appends what the socket has to In; NO_ERROR also when it has nothing */
static
DWORD
Fill(
    _Inout_ PTLS Tls,
    _Out_ BOOL *Got)
{
    INT Count;

    *Got = FALSE;
    if (Tls->InUsed == Tls->InSize)
        return ERROR_BUFFER_INVALID;
    Count = recv(Tls->Socket, (CHAR *)Tls->In + Tls->InUsed, Tls->InSize - Tls->InUsed, 0);
    if (Count == SOCKET_ERROR)
        return WSAGetLastError() == WSAEWOULDBLOCK ? NO_ERROR : HRESULT_FROM_WIN32(WSAGetLastError());
    if (!Count)
        return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
    Tls->InUsed += Count;
    *Got = TRUE;
    return NO_ERROR;
}

static
VOID
KeepExtra(
    _Inout_ PTLS Tls,
    _In_ ULONG Extra)
{
    ASSERT(Extra <= Tls->InUsed);
    RtlMoveMemory(Tls->In, Tls->In + Tls->InUsed - Extra, Extra);
    Tls->InUsed = Extra;
}

DWORD
CertificateCheck(
    PCCERT_CONTEXT Certificate,
    PCWSTR Host,
    BOOL CheckRevocation)
{
    static CHAR ServerAuth[] = szOID_PKIX_KP_SERVER_AUTH;
    PSTR Usages[] = {ServerAuth};
    CERT_CHAIN_PARA Parameters = {sizeof(Parameters)};
    CERT_CHAIN_POLICY_PARA Policy = {sizeof(Policy)};
    CERT_CHAIN_POLICY_STATUS Result = {sizeof(Result)};
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA Extra = {{sizeof(Extra)}};
    PCCERT_CHAIN_CONTEXT Chain;
    DWORD Error = NO_ERROR;

    Parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_OR;
    Parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    Parameters.RequestedUsage.Usage.rgpszUsageIdentifier = Usages;
    if (!CertGetCertificateChain(HCCE_LOCAL_MACHINE, Certificate, NULL, Certificate->hCertStore, &Parameters,
                                 CheckRevocation ? CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT : 0, NULL, &Chain))
        Error = GetLastError();
    if (Error == NO_ERROR)
    {
        Extra.dwAuthType = AUTHTYPE_SERVER;
        Extra.pwszServerName = (PWSTR)Host;
        Policy.pvExtraPolicyPara = &Extra;
        if (!CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, Chain, &Policy, &Result))
            Error = GetLastError();
        else
            Error = Result.dwError;

        /* A certificate that names no list to look at was accepted by Windows 11 */
        if (Error == CRYPT_E_NO_REVOCATION_CHECK ||
            (Error == CRYPT_E_REVOCATION_OFFLINE &&
             !CertFindExtension(szOID_CRL_DIST_POINTS, Certificate->pCertInfo->cExtension, Certificate->pCertInfo->rgExtension) &&
             !CertFindExtension(szOID_AUTHORITY_INFO_ACCESS, Certificate->pCertInfo->cExtension, Certificate->pCertInfo->rgExtension)))
        {
            Policy.dwFlags = CERT_CHAIN_POLICY_IGNORE_ALL_REV_UNKNOWN_FLAGS;
            Error = CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL, Chain, &Policy, &Result) ? Result.dwError : GetLastError();
        }
        CertFreeCertificateChain(Chain);
    }
    return Error;
}

static
DWORD
CheckCertificate(
    _In_ PTLS Tls,
    _In_ PCWSTR Host,
    _In_ BOOL CheckRevocation)
{
    PCCERT_CONTEXT Certificate = NULL;
    SECURITY_STATUS Status;
    DWORD Error, Size = sizeof(Tls->ServerHash);

    Status = QueryContextAttributesW(&Tls->Context, SECPKG_ATTR_REMOTE_CERT_CONTEXT, &Certificate);
    if (Status != SEC_E_OK || !Certificate)
        return ERROR_VALIDATING_SERVER_CERT;
    if (CryptHashCertificate2(BCRYPT_SHA256_ALGORITHM, 0, NULL, Certificate->pbCertEncoded, Certificate->cbCertEncoded, Tls->ServerHash, &Size))
        Error = CertificateCheck(Certificate, Host, CheckRevocation);
    else
        Error = GetLastError();
    CertFreeCertificateContext(Certificate);
    return Error;
}

static
DWORD
Handshake(
    _Inout_ PTLS Tls,
    _In_ PCWSTR Host,
    _In_ ULONGLONG Deadline)
{
    const ULONG Flags = ISC_REQ_SEQUENCE_DETECT | ISC_REQ_REPLAY_DETECT | ISC_REQ_CONFIDENTIALITY | ISC_REQ_ALLOCATE_MEMORY |
                        ISC_REQ_STREAM | ISC_REQ_MANUAL_CRED_VALIDATION | ISC_REQ_EXTENDED_ERROR;
    SecBuffer In[2], Out[1];
    SecBufferDesc InDesc = {SECBUFFER_VERSION, 2, In}, OutDesc = {SECBUFFER_VERSION, 1, Out};
    SECURITY_STATUS Status;
    ULONG Attributes;
    DWORD Error;
    BOOL Got;

    for (;;)
    {
        In[0].BufferType = SECBUFFER_TOKEN;
        In[0].cbBuffer = Tls->InUsed;
        In[0].pvBuffer = Tls->In;
        In[1].BufferType = SECBUFFER_EMPTY;
        In[1].cbBuffer = 0;
        In[1].pvBuffer = NULL;
        Out[0].BufferType = SECBUFFER_TOKEN;
        Out[0].cbBuffer = 0;
        Out[0].pvBuffer = NULL;
        Status = InitializeSecurityContextW(&Tls->Credentials, Tls->HaveContext ? &Tls->Context : NULL, (PWSTR)Host, Flags, 0, 0,
                                            Tls->HaveContext ? &InDesc : NULL, 0, Tls->HaveContext ? NULL : &Tls->Context,
                                            &OutDesc, &Attributes, NULL);
        if (Status == SEC_E_OK || Status == SEC_I_CONTINUE_NEEDED)
            Tls->HaveContext = TRUE;
        Error = NO_ERROR;
        if (Out[0].pvBuffer)
        {
            if (Out[0].cbBuffer)
                Error = SendAll(Tls, Out[0].pvBuffer, Out[0].cbBuffer, Deadline);
            FreeContextBuffer(Out[0].pvBuffer);
        }
        if (FAILED(Status) && Status != SEC_E_INCOMPLETE_MESSAGE)
            return Status;
        if (Error != NO_ERROR)
            return Error;

        if (Status != SEC_E_INCOMPLETE_MESSAGE)
            KeepExtra(Tls, In[1].BufferType == SECBUFFER_EXTRA ? In[1].cbBuffer : 0);
        if (Status == SEC_E_OK)
            return NO_ERROR;
        if (Status == SEC_I_CONTINUE_NEEDED && Tls->InUsed)
            continue;

        for (;;)
        {
            Error = Fill(Tls, &Got);
            if (Error != NO_ERROR || Got)
                break;
            Error = WaitSocket(Tls, Deadline);
            if (Error != NO_ERROR)
                break;
        }
        if (Error != NO_ERROR)
            return Error;
    }
}

DWORD
TlsOpen(
    PTLS Tls,
    SOCKET Socket,
    WSAEVENT Event,
    HANDLE Stop,
    PCWSTR Host,
    BOOL CheckRevocation)
{
    SCH_CREDENTIALS Request = {SCH_CREDENTIALS_VERSION};
    SECURITY_STATUS Status;
    DWORD Error;

    RtlZeroMemory(Tls, sizeof(*Tls));
    Tls->Socket = Socket;
    Tls->Event = Event;
    Tls->Stop = Stop;
    Tls->InSize = TLS_IN_SIZE;
    Tls->In = malloc(TLS_IN_SIZE);
    if (!Tls->In)
        return ERROR_NOT_ENOUGH_MEMORY;

    Request.dwFlags = SCH_CRED_NO_DEFAULT_CREDS | SCH_CRED_MANUAL_CRED_VALIDATION | SCH_USE_STRONG_CRYPTO;
    Status = AcquireCredentialsHandleW(NULL, (PWSTR)UNISP_NAME_W, SECPKG_CRED_OUTBOUND, NULL, &Request, NULL, NULL, &Tls->Credentials, NULL);
    if (Status != SEC_E_OK)
        return Status;
    Tls->HaveCredentials = TRUE;

    Error = Handshake(Tls, Host, GetTickCount64() + HANDSHAKE_TIME);
    if (Error != NO_ERROR)
        return Error;
    Error = CheckCertificate(Tls, Host, CheckRevocation);
    if (Error != NO_ERROR)
        return Error;

    Status = QueryContextAttributesW(&Tls->Context, SECPKG_ATTR_STREAM_SIZES, &Tls->Sizes);
    if (Status != SEC_E_OK)
        return Status;
    Tls->OutSize = Tls->Sizes.cbHeader + Tls->Sizes.cbMaximumMessage + Tls->Sizes.cbTrailer;
    Tls->Out = malloc(Tls->OutSize);
    return Tls->Out ? NO_ERROR : ERROR_NOT_ENOUGH_MEMORY;
}

VOID
TlsClose(
    PTLS Tls)
{
    if (Tls->HaveContext)
        DeleteSecurityContext(&Tls->Context);
    if (Tls->HaveCredentials)
        FreeCredentialsHandle(&Tls->Credentials);
    free(Tls->In);
    free(Tls->Out);
    RtlZeroMemory(Tls, sizeof(*Tls));
}

DWORD
TlsReceive(
    PTLS Tls,
    PUCHAR *Data,
    ULONG *Length)
{
    SecBuffer Buffers[4];
    SecBufferDesc Desc = {SECBUFFER_VERSION, 4, Buffers};
    SECURITY_STATUS Status;
    ULONG Extra, i;
    DWORD Error;
    BOOL Got;

    *Length = 0;
    for (;;)
    {
        if (Tls->InUsed)
        {
            Buffers[0].BufferType = SECBUFFER_DATA;
            Buffers[0].cbBuffer = Tls->InUsed;
            Buffers[0].pvBuffer = Tls->In;
            for (i = 1; i < 4; i++)
            {
                Buffers[i].BufferType = SECBUFFER_EMPTY;
                Buffers[i].cbBuffer = 0;
                Buffers[i].pvBuffer = NULL;
            }
            Status = DecryptMessage(&Tls->Context, &Desc, 0, NULL);
            if (Status == SEC_I_CONTEXT_EXPIRED)
                return HRESULT_FROM_WIN32(ERROR_CONNECTION_ABORTED);
            if (Status == SEC_I_RENEGOTIATE)
            {
                /* After TLS 1.3 this is a session ticket or a key update, which the context handles */
                Extra = 0;
                for (i = 0; i < 4; i++)
                {
                    if (Buffers[i].BufferType == SECBUFFER_EXTRA)
                        Extra = Buffers[i].cbBuffer;
                }
                KeepExtra(Tls, Extra);
                Error = Handshake(Tls, L"", GetTickCount64() + HANDSHAKE_TIME);
                if (Error != NO_ERROR)
                    return Error;
                continue;
            }
            if (Status == SEC_E_OK)
            {
                Extra = 0;
                *Data = NULL;
                for (i = 0; i < 4; i++)
                {
                    if (Buffers[i].BufferType == SECBUFFER_DATA)
                    {
                        *Data = Buffers[i].pvBuffer;
                        *Length = Buffers[i].cbBuffer;
                    }
                    else if (Buffers[i].BufferType == SECBUFFER_EXTRA)
                    {
                        Extra = Buffers[i].cbBuffer;
                    }
                }
                Tls->InExtra = Extra;
                if (*Length)
                    return NO_ERROR;
                TlsConsumed(Tls);
                continue;
            }
            if (Status != SEC_E_INCOMPLETE_MESSAGE)
                return Status;
        }

        Error = Fill(Tls, &Got);
        if (Error != NO_ERROR || !Got)
            return Error;
    }
}

VOID
TlsConsumed(
    PTLS Tls)
{
    KeepExtra(Tls, Tls->InExtra);
    Tls->InExtra = 0;
}

PUCHAR
TlsOutput(
    PTLS Tls,
    ULONG *Room)
{
    ASSERT(!TlsSending(Tls));
    *Room = Tls->Sizes.cbMaximumMessage;
    return Tls->Out + Tls->Sizes.cbHeader;
}

DWORD
TlsContinueSend(
    PTLS Tls)
{
    INT Count;

    while (TlsSending(Tls))
    {
        Count = send(Tls->Socket, (const CHAR *)Tls->Out + Tls->OutSent, Tls->OutUsed - Tls->OutSent, 0);
        if (Count == SOCKET_ERROR)
            return WSAGetLastError() == WSAEWOULDBLOCK ? NO_ERROR : HRESULT_FROM_WIN32(WSAGetLastError());
        Tls->OutSent += Count;
    }
    return NO_ERROR;
}

DWORD
TlsSend(
    PTLS Tls,
    ULONG Length)
{
    SecBuffer Buffers[4];
    SecBufferDesc Desc = {SECBUFFER_VERSION, 4, Buffers};
    SECURITY_STATUS Status;

    ASSERT(!TlsSending(Tls));
    ASSERT(Length <= Tls->Sizes.cbMaximumMessage);
    Buffers[0].BufferType = SECBUFFER_STREAM_HEADER;
    Buffers[0].cbBuffer = Tls->Sizes.cbHeader;
    Buffers[0].pvBuffer = Tls->Out;
    Buffers[1].BufferType = SECBUFFER_DATA;
    Buffers[1].cbBuffer = Length;
    Buffers[1].pvBuffer = Tls->Out + Tls->Sizes.cbHeader;
    Buffers[2].BufferType = SECBUFFER_STREAM_TRAILER;
    Buffers[2].cbBuffer = Tls->Sizes.cbTrailer;
    Buffers[2].pvBuffer = Tls->Out + Tls->Sizes.cbHeader + Length;
    Buffers[3].BufferType = SECBUFFER_EMPTY;
    Buffers[3].cbBuffer = 0;
    Buffers[3].pvBuffer = NULL;
    Status = EncryptMessage(&Tls->Context, 0, &Desc, 0);
    if (Status != SEC_E_OK)
        return Status;
    Tls->OutSent = 0;
    Tls->OutUsed = Buffers[0].cbBuffer + Buffers[1].cbBuffer + Buffers[2].cbBuffer;
    ASSERT(Tls->OutUsed <= Tls->OutSize);
    return TlsContinueSend(Tls);
}
