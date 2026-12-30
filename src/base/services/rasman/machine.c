/*
 * PROJECT:     LiberNT Remote Access Connection Manager
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     The certificate of this machine, for servers that want one
 * COPYRIGHT:   Copyright 2026 LiberNT
 */

#include "rasman.h"

PCCERT_CONTEXT
MachineCertificate(
    BOOL (*Known)(PVOID Context, PCCERT_CONTEXT Issuer),
    PVOID Context)
{
    static CHAR ClientAuth[] = szOID_PKIX_KP_CLIENT_AUTH;
    HCERTSTORE Store = CertOpenStore(CERT_STORE_PROV_SYSTEM_W, 0, 0, CERT_SYSTEM_STORE_LOCAL_MACHINE | CERT_STORE_READONLY_FLAG, L"My");
    PCCERT_CONTEXT Certificate = NULL, Best = NULL;
    PSTR Usages[] = {ClientAuth};
    CERT_CHAIN_PARA Parameters = {sizeof(Parameters)};
    PCCERT_CHAIN_CONTEXT Chain;
    PCERT_SIMPLE_CHAIN Simple;
    BOOL Found;
    DWORD Size, i, j;

    if (!Store)
        return NULL;
    Parameters.RequestedUsage.dwType = USAGE_MATCH_TYPE_AND;
    Parameters.RequestedUsage.Usage.cUsageIdentifier = 1;
    Parameters.RequestedUsage.Usage.rgpszUsageIdentifier = Usages;
    while (!Best && (Certificate = CertEnumCertificatesInStore(Store, Certificate)))
    {
        Size = 0;
        if (!CertGetCertificateContextProperty(Certificate, CERT_KEY_PROV_INFO_PROP_ID, NULL, &Size) ||
            !CertGetCertificateChain(HCCE_LOCAL_MACHINE, Certificate, NULL, NULL, &Parameters, 0, NULL, &Chain))
            continue;
        Found = !Known;
        for (i = 0; !Found && i < Chain->cChain; i++)
        {
            Simple = Chain->rgpChain[i];
            for (j = 1; !Found && j < Simple->cElement; j++)
                Found = Known(Context, Simple->rgpElement[j]->pCertContext);
        }
        if (Found && !(Chain->TrustStatus.dwErrorStatus & (CERT_TRUST_IS_NOT_TIME_VALID | CERT_TRUST_IS_NOT_VALID_FOR_USAGE)))
            Best = CertDuplicateCertificateContext(Certificate);
        CertFreeCertificateChain(Chain);
    }
    if (Certificate)
        CertFreeCertificateContext(Certificate);
    CertCloseStore(Store, 0);
    return Best;
}

/* An RSA signature with the padding of PKCS #1. Without the name of the hash it is the kind of IKEv1 */
DWORD
MachineSign(
    PCCERT_CONTEXT Certificate,
    PCWSTR Hash,
    PUCHAR Digest,
    ULONG DigestLength,
    UCHAR Signature[MACHINE_MAX_SIGNATURE],
    ULONG *Length)
{
    BCRYPT_PKCS1_PADDING_INFO Padding = {Hash};
    HCRYPTPROV_OR_NCRYPT_KEY_HANDLE Key;
    DWORD Spec, Size = MACHINE_MAX_SIGNATURE, i;
    ALG_ID Algorithm = DigestLength == 20 ? CALG_SHA1 : DigestLength == 32 ? CALG_SHA_256 : DigestLength == 48 ? CALG_SHA_384 : CALG_SHA_512;
    HCRYPTHASH Context;
    BOOL Free, Good = FALSE;
    UCHAR Swap;

    /* TODO: certificates with an ECDSA key */
    if (!CryptAcquireCertificatePrivateKey(Certificate, CRYPT_ACQUIRE_ALLOW_NCRYPT_KEY_FLAG | CRYPT_ACQUIRE_SILENT_FLAG, NULL, &Key, &Spec, &Free))
        return ERROR_IPSEC_IKE_NO_CERT;
    if (Spec == CERT_NCRYPT_KEY_SPEC)
    {
        Good = NCryptSignHash(Key, &Padding, Digest, DigestLength, Signature, Size, &Size, BCRYPT_PAD_PKCS1 | NCRYPT_SILENT_FLAG) == ERROR_SUCCESS;
        if (Free)
            NCryptFreeObject(Key);
    }
    else
    {
        if (CryptCreateHash(Key, Algorithm, 0, 0, &Context))
        {
            Good = CryptSetHashParam(Context, HP_HASHVAL, Digest, 0) &&
                   CryptSignHashW(Context, Spec, NULL, Hash ? 0 : CRYPT_NOHASHOID, Signature, &Size);
            CryptDestroyHash(Context);
        }
        for (i = 0; Good && i < Size / 2; i++)
        {
            Swap = Signature[i];
            Signature[i] = Signature[Size - 1 - i];
            Signature[Size - 1 - i] = Swap;
        }
        if (Free)
            CryptReleaseContext(Key, 0);
    }
    *Length = Size;
    return Good ? NO_ERROR : ERROR_IPSEC_IKE_AUTH_FAIL;
}
