/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     TLS clients from a script
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Schannel, certificate chain and WinHTTP results for the servers of tlslab.py, one line per server
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#define SECURITY_WIN32
#define SCHANNEL_USE_BLACKLISTS
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <winternl.h>
#include <sspi.h>
#include <schannel.h>
#include <wincrypt.h>
#include <winhttp.h>
#include <stdio.h>
#ifndef SECPKG_ATTR_CIPHER_INFO
#define SECPKG_ATTR_CIPHER_INFO 0x64
#endif
typedef struct { DWORD v, proto, suite, base; WCHAR name[64], cipher[64]; DWORD clen, blen; WCHAR hash[64]; DWORD hlen; WCHAR ex[64]; DWORD emin, emax; WCHAR cert[64]; DWORD ktype; } CI;
static HCERTCHAINENGINE Engine; static int NewCred; static HCERTSTORE Client; static PCCERT_CONTEXT ClientCert; static char Buf[200000];
static BYTE *file(const char *n, DWORD *z){static BYTE b[65536];FILE *f=fopen(n,"rb");*z=0;if(!f)return 0;*z=fread(b,1,sizeof b,f);fclose(f);return b;}
static void verify1(HCERTCHAINENGINE eng, PCCERT_CONTEXT cert, const WCHAR *host, DWORD flags)
{
    CERT_CHAIN_PARA p={sizeof p};PCCERT_CHAIN_CONTEXT ch;LPSTR u[]={szOID_PKIX_KP_SERVER_AUTH};p.RequestedUsage.Usage.cUsageIdentifier=1;p.RequestedUsage.Usage.rgpszUsageIdentifier=u;
    ULONGLONG t=GetTickCount64();if(!CertGetCertificateChain(eng,cert,0,cert->hCertStore,&p,flags,0,&ch)){printf(" chain-error %lx",GetLastError());return;}
    SSL_EXTRA_CERT_CHAIN_POLICY_PARA x={{sizeof x}};x.dwAuthType=AUTHTYPE_SERVER;x.pwszServerName=(WCHAR*)host;CERT_CHAIN_POLICY_PARA pp={sizeof pp};pp.pvExtraPolicyPara=&x;CERT_CHAIN_POLICY_STATUS st={sizeof st};
    CertVerifyCertificateChainPolicy(CERT_CHAIN_POLICY_SSL,ch,&pp,&st);
    printf(" %s[%lu] trust %lx/%lx policy %lx",eng?"own":"chain",ch->cChain?ch->rgpChain[0]->cElement:0,ch->TrustStatus.dwErrorStatus,ch->TrustStatus.dwInfoStatus&0xffff,st.dwError);if(GetTickCount64()-t>2000)printf(" slow");CertFreeCertificateChain(ch);
}
static void verify(PCCERT_CONTEXT cert, const WCHAR *host, DWORD flags){verify1(0,cert,host,flags);if(Engine)verify1(Engine,cert,host,flags);}
static void schannel(const char *host, int port, DWORD proto, DWORD cflags, DWORD isc, PCCERT_CONTEXT cc, const char *alpn, DWORD chainflags)
{
    SCHANNEL_CRED sc={SCHANNEL_CRED_VERSION};CredHandle cred;CtxtHandle ctx;TimeStamp ts;SECURITY_STATUS e;static WCHAR w[128];MultiByteToWideChar(CP_ACP,0,host,-1,w,128);
    sc.grbitEnabledProtocols=proto;sc.dwFlags=cflags|SCH_CRED_MANUAL_CRED_VALIDATION;if(cc){sc.cCreds=1;sc.paCred=&cc;}
    SCH_CREDENTIALS nc={SCH_CREDENTIALS_VERSION};TLS_PARAMETERS tp={0};if(NewCred){nc.dwFlags=sc.dwFlags;nc.cCreds=sc.cCreds;nc.paCred=sc.paCred;if(proto){tp.grbitDisabledProtocols=proto;nc.cTlsParameters=1;nc.pTlsParameters=&tp;}}e=AcquireCredentialsHandleW(0,UNISP_NAME_W,SECPKG_CRED_OUTBOUND,0,NewCred?(void*)&nc:(void*)&sc,0,0,&cred,&ts);if(e){printf(" cred %lx",e);return;}
    SOCKET s=socket(AF_INET,SOCK_STREAM,0);SOCKADDR_IN a={AF_INET};a.sin_port=htons(port);inet_pton(AF_INET,"10.9.0.1",&a.sin_addr);DWORD to=6000;setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&to,4);if(connect(s,(void*)&a,sizeof a)){printf(" connect %d",WSAGetLastError());return;}
    BYTE ab[64];SecBuffer in[3],out[2];SecBufferDesc di={SECBUFFER_VERSION,2,in},dd={SECBUFFER_VERSION,2,out};DWORD attr,have=0;int steps=0,first=1,n;isc|=ISC_REQ_ALLOCATE_MEMORY|ISC_REQ_CONFIDENTIALITY|ISC_REQ_STREAM|ISC_REQ_SEQUENCE_DETECT|ISC_REQ_REPLAY_DETECT;
    for(;;){
        in[0].BufferType=SECBUFFER_TOKEN;in[0].pvBuffer=Buf;in[0].cbBuffer=have;in[1].BufferType=SECBUFFER_EMPTY;in[1].pvBuffer=0;in[1].cbBuffer=0;di.cBuffers=2;
        out[0].BufferType=SECBUFFER_TOKEN;out[0].pvBuffer=0;out[0].cbBuffer=0;out[1].BufferType=SECBUFFER_ALERT;out[1].pvBuffer=0;out[1].cbBuffer=0;
        if(first&&alpn){int l=strlen(alpn);*(DWORD*)ab=0;*(DWORD*)(ab+4)=2;*(WORD*)(ab+8)=l;memcpy(ab+10,alpn,l);*(DWORD*)ab=6+l;in[0].BufferType=SECBUFFER_APPLICATION_PROTOCOLS;in[0].pvBuffer=ab;in[0].cbBuffer=10+l;di.cBuffers=1;}
        e=InitializeSecurityContextW(&cred,first?0:&ctx,w,isc,0,0,first&&!alpn?0:&di,0,first?&ctx:0,&dd,&attr,&ts);steps++;
        if(first&&FAILED(e)){printf(" isc %lx",e);closesocket(s);return;}
        first=0;for(n=0;n<2;n++)if(out[n].cbBuffer&&out[n].pvBuffer){send(s,out[n].pvBuffer,out[n].cbBuffer,0);FreeContextBuffer(out[n].pvBuffer);}
        if(e==SEC_E_INCOMPLETE_MESSAGE){}else if(have&&in[1].BufferType==SECBUFFER_EXTRA&&in[1].cbBuffer){memmove(Buf,Buf+have-in[1].cbBuffer,in[1].cbBuffer);have=in[1].cbBuffer;}else have=0;
        if(e==SEC_E_OK)break;if(e==SEC_I_INCOMPLETE_CREDENTIALS){printf(" wantscert");if(steps>12)break;continue;}if(e!=SEC_I_CONTINUE_NEEDED&&e!=SEC_E_INCOMPLETE_MESSAGE)break;
        if(e==SEC_I_CONTINUE_NEEDED&&have)continue;n=recv(s,Buf+have,sizeof Buf-have,0);if(n<=0){printf(" recv %d",n?WSAGetLastError():0);e=-1;break;}have+=n;}
    printf(" hs %lx",e);
    if(!e){CI ci={1};SecPkgContext_ConnectionInfo k={0};SecPkgContext_StreamSizes z={0};PCCERT_CONTEXT rc=0;struct{DWORD st,ext;BYTE n;BYTE id[255];}ap={0};DWORD r;
        QueryContextAttributesW(&ctx,SECPKG_ATTR_CONNECTION_INFO,&k);printf(" info %lx %x/%lu %x/%lu %x/%lu",k.dwProtocol,k.aiCipher,k.dwCipherStrength,k.aiHash,k.dwHashStrength,k.aiExch,k.dwExchStrength);
        r=QueryContextAttributesW(&ctx,SECPKG_ATTR_CIPHER_INFO,&ci);if(r)printf(" ci %lx",r);else printf(" %ls(%lx,%lx) %ls-%lu %ls %ls",ci.name,ci.proto,ci.suite,ci.cipher,ci.clen,ci.hash,ci.ex);
        r=QueryContextAttributesW(&ctx,35,&ap);if(!r)printf(" alpn %lu '%.*s'",ap.st,ap.n,ap.id);
        QueryContextAttributesW(&ctx,SECPKG_ATTR_STREAM_SIZES,&z);printf(" sizes %lu %lu %lu %lu %lu",z.cbHeader,z.cbTrailer,z.cbMaximumMessage,z.cBuffers,z.cbBlockSize);
        r=QueryContextAttributesW(&ctx,SECPKG_ATTR_REMOTE_CERT_CONTEXT,&rc);if(r)printf(" cert %lx",r);else{verify(rc,w,chainflags);CertFreeCertificateContext(rc);}
        SecPkgContext_SessionInfo si={0};if(!QueryContextAttributesW(&ctx,SECPKG_ATTR_SESSION_INFO,&si))printf(" sess %lx/%lu",si.dwFlags,si.cbSessionId);
        char *m=malloc(z.cbHeader+z.cbTrailer+100);SecBuffer b[4]={{z.cbHeader,SECBUFFER_STREAM_HEADER,m},{0,SECBUFFER_DATA,m+z.cbHeader},{z.cbTrailer,SECBUFFER_STREAM_TRAILER,0},{0,SECBUFFER_EMPTY,0}};SecBufferDesc bd={SECBUFFER_VERSION,4,b};
        b[1].cbBuffer=sprintf(m+z.cbHeader,"GET / HTTP/1.1\r\nHost: x\r\n\r\n");b[2].pvBuffer=m+z.cbHeader+b[1].cbBuffer;r=EncryptMessage(&ctx,0,&bd,0);if(r)printf(" enc %lx",r);send(s,m,b[0].cbBuffer+b[1].cbBuffer+b[2].cbBuffer,0);
        DWORD got=0;int ren=0;for(;;){if(have){b[0].BufferType=SECBUFFER_DATA;b[0].pvBuffer=Buf;b[0].cbBuffer=have;for(n=1;n<4;n++){b[n].BufferType=SECBUFFER_EMPTY;b[n].cbBuffer=0;b[n].pvBuffer=0;}r=DecryptMessage(&ctx,&bd,0,0);}else r=SEC_E_INCOMPLETE_MESSAGE;
            if(r==SEC_E_INCOMPLETE_MESSAGE){n=recv(s,Buf+have,sizeof Buf-have,0);if(n<=0){printf(" eof %d",n?WSAGetLastError():0);break;}have+=n;continue;}
            DWORD ex=0;for(n=1;n<4;n++){if(b[n].BufferType==SECBUFFER_DATA)got+=b[n].cbBuffer;if(b[n].BufferType==SECBUFFER_EXTRA){ex=b[n].cbBuffer;memmove(Buf,b[n].pvBuffer,ex);}}have=ex;
            if(r==SEC_I_RENEGOTIATE){ren++;SecBuffer ti[2]={{have,SECBUFFER_TOKEN,Buf},{0,SECBUFFER_EMPTY,0}},to2={0,SECBUFFER_TOKEN,0};SecBufferDesc t1={0,2,ti},t2={0,1,&to2};e=InitializeSecurityContextW(&cred,&ctx,w,isc,0,0,&t1,0,0,&t2,&attr,&ts);if(to2.cbBuffer)send(s,to2.pvBuffer,to2.cbBuffer,0);if(ti[1].BufferType==SECBUFFER_EXTRA&&ti[1].cbBuffer){memmove(Buf,Buf+have-ti[1].cbBuffer,ti[1].cbBuffer);have=ti[1].cbBuffer;}else have=0;if(FAILED(e)){printf(" ren %lx",e);break;}continue;}
            if(r){printf(" dec %lx",r);break;}}
        printf(" got %lu",got);if(ren)printf(" post-handshake %s",ren>1?"many":"1");
        DWORD sd=SCHANNEL_SHUTDOWN;SecBuffer sb={4,SECBUFFER_TOKEN,&sd};SecBufferDesc sdsc={0,1,&sb};r=ApplyControlToken(&ctx,&sdsc);SecBuffer so={0,SECBUFFER_TOKEN,0};SecBufferDesc sod={0,1,&so};r=InitializeSecurityContextW(&cred,&ctx,0,isc,0,0,0,0,0,&sod,&attr,&ts);printf(" bye %lx/%lu",r,so.cbBuffer);
    }
    DeleteSecurityContext(&ctx);FreeCredentialsHandle(&cred);closesocket(s);
}
static DWORD CbErr;static void CALLBACK cb(HINTERNET h,DWORD_PTR c,DWORD st,LPVOID i,DWORD l){if(st==WINHTTP_CALLBACK_STATUS_SECURE_FAILURE)CbErr=*(DWORD*)i;}
static void http(const char *host,int port,DWORD ignore,DWORD protos,int revoke)
{
    WCHAR w[128];MultiByteToWideChar(CP_ACP,0,host,-1,w,128);HINTERNET s=WinHttpOpen(L"lab",WINHTTP_ACCESS_TYPE_NO_PROXY,0,0,0),c,r;if(protos&&!WinHttpSetOption(s,WINHTTP_OPTION_SECURE_PROTOCOLS,&protos,4))printf(" protos %lu",GetLastError());WinHttpSetTimeouts(s,6000,6000,6000,6000);
    c=WinHttpConnect(s,w,port,0);r=WinHttpOpenRequest(c,L"GET",L"/",0,0,0,WINHTTP_FLAG_SECURE);CbErr=0;WinHttpSetStatusCallback(r,cb,WINHTTP_CALLBACK_FLAG_ALL_NOTIFICATIONS,0);if(ignore)WinHttpSetOption(r,WINHTTP_OPTION_SECURITY_FLAGS,&ignore,4);if(revoke){DWORD f=WINHTTP_ENABLE_SSL_REVOCATION;WinHttpSetOption(r,WINHTTP_OPTION_ENABLE_FEATURE,&f,4);}
    BOOL ok=WinHttpSendRequest(r,0,0,0,0,0,0)&&WinHttpReceiveResponse(r,0);printf(" http %lu cb %lx",ok?0:GetLastError(),CbErr);
    if(ok){DWORD st=0,z=4,n,t=0,f=0;WinHttpQueryHeaders(r,WINHTTP_QUERY_STATUS_CODE|WINHTTP_QUERY_FLAG_NUMBER,0,&st,&z,0);while(WinHttpReadData(r,Buf,sizeof Buf,&n)&&n)t+=n;z=4;WinHttpQueryOption(r,WINHTTP_OPTION_SECURITY_FLAGS,&f,&z);printf(" status %lu bytes %lu flags %lx",st,t,f);}
    WinHttpCloseHandle(r);WinHttpCloseHandle(c);WinHttpCloseHandle(s);
}
int main(int argc,char **argv)
{
    WSADATA wd;DWORD z;BYTE *b;char l[256];FILE *f=fopen(argv[1],"r");WSAStartup(0x202,&wd);setvbuf(stdout,0,_IONBF,0);
    HCERTSTORE root=CertOpenStore(CERT_STORE_PROV_SYSTEM_W,0,0,CERT_SYSTEM_STORE_LOCAL_MACHINE,L"Root");b=file("root.cer",&z);printf("root added %d\n",CertAddEncodedCertificateToStore(root,X509_ASN_ENCODING,b,z,CERT_STORE_ADD_REPLACE_EXISTING,0));
    {HCERTSTORE m=CertOpenStore(CERT_STORE_PROV_MEMORY,0,0,0,0);CertAddEncodedCertificateToStore(m,X509_ASN_ENCODING,b,z,CERT_STORE_ADD_ALWAYS,0);CERT_CHAIN_ENGINE_CONFIG cf={sizeof cf};cf.hExclusiveRoot=m;if(!CertCreateCertificateChainEngine(&cf,&Engine)){Engine=0;printf("engine %lx\n",GetLastError());}}CRYPT_DATA_BLOB pf;pf.pbData=file("client.pfx",&pf.cbData);Client=PFXImportCertStore(&pf,L"lab",0);printf("pfx %d\n",Client?0:(int)GetLastError());while(Client&&(ClientCert=CertEnumCertificatesInStore(Client,ClientCert))){DWORD q=0;if(CertGetCertificateContextProperty(ClientCert,CERT_KEY_PROV_INFO_PROP_ID,0,&q))break;}printf("client cert %d\n",!!ClientCert);
    {HOSTENT *h;char *p="C:\\Windows\\System32\\drivers\\etc\\hosts",win[260];GetSystemDirectoryA(win,200);strcat(win,"\\drivers\\etc\\hosts");(void)p;FILE *h2=fopen(win,"a");static const char *n[]={"good","goodec","expired","future","cnonly","clientonly","noeku","sha1","small","constrained","unknown","revoked","crlok","nocrl","aia","self","x.wild","a.b.wild","GOOD"};int i;if(h2){for(i=0;i<19;i++)fprintf(h2,"\r\n10.9.0.1 %s.lab.test",n[i]);fprintf(h2,"\r\n");fclose(h2);}h=0;(void)h;}
    while(f&&fgets(l,sizeof l,f)){char k[16],host[128];int port;unsigned x=0,y=0;if(sscanf(l,"%15s %127s %d %x %x",k,host,&port,&x,&y)<3)continue;printf("%s %s %d %x %x:",k,host,port,x,y);
        {int n=strlen(k);NewCred=n>1&&k[n-1]=='3';}if(*k=='s')schannel(host,port,x,y,0,0,strchr(k,'a')?"\2h2\10http/1.1":0,0);else if(*k=='c')schannel(host,port,x,y,k[1]=='m'?ISC_REQ_USE_SUPPLIED_CREDS:0,k[1]=='n'?0:ClientCert,0,0);
        else if(*k=='v')schannel(host,port,x,y,0,0,0,CERT_CHAIN_REVOCATION_CHECK_CHAIN_EXCLUDE_ROOT);else if(*k=='h')http(host,port,x,y,k[1]=='r');printf("\n");}
    return 0;
}
