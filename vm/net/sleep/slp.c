/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Sleep with an open connection
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
#include <winsock2.h>
#include <ws2tcpip.h>
#include <iphlpapi.h>
#include <windows.h>
#include <stdio.h>
/* slp.exe <host> <port>: one TCP connection across suspend, then a new one and a UDP query */
static DWORD T0;static char Log[60000];
static void L(const char *f,...){va_list a;char b[300];int n=sprintf(b,"SLP %7lu ",GetTickCount()-T0);va_start(a,f);n+=vsnprintf(b+n,280-n,f,a);strcpy(b+n,"\n");printf("%s",b);strcat(Log,b);fflush(stdout);va_end(a);}
static SOCKET Conn(const char *h,int p){struct sockaddr_in a={0};SOCKET s=socket(AF_INET,SOCK_STREAM,0);DWORD t=8000,b=GetTickCount();a.sin_family=AF_INET;a.sin_port=htons(p);a.sin_addr.s_addr=inet_addr(h);
 setsockopt(s,SOL_SOCKET,SO_RCVTIMEO,(char*)&t,4);if(connect(s,(void*)&a,sizeof a)){L("connect error %d after %lu",WSAGetLastError(),GetTickCount()-b);closesocket(s);return INVALID_SOCKET;}L("connected in %lu",GetTickCount()-b);return s;}
static int Echo(SOCKET s,const char*w){char b[64];DWORD t=GetTickCount();int r=send(s,w,(int)strlen(w),0);if(r<0){L("send %s error %d",w,WSAGetLastError());return 0;}
 r=recv(s,b,63,0);if(r<=0){L("recv %s: %d error %d after %lu",w,r,WSAGetLastError(),GetTickCount()-t);return 0;}b[r]=0;L("echo '%s' in %lu",b,GetTickCount()-t);return 1;}
static void Addr(void){static BYTE b[60000];ULONG n=sizeof b;PIP_ADAPTER_ADDRESSES a=(void*)b;if(GetAdaptersAddresses(AF_INET,0,0,a,&n)==0)for(;a;a=a->Next){char s[64]="none";if(a->FirstUnicastAddress)inet_ntop(AF_INET,&((struct sockaddr_in*)a->FirstUnicastAddress->Address.lpSockaddr)->sin_addr,s,64);L("adapter %ls oper %d %s",a->FriendlyName,a->OperStatus,s);}}
typedef BOOLEAN(WINAPI*SSS)(BOOLEAN,BOOLEAN,BOOLEAN);
static HANDLE Ev;
static void CALLBACK Ch(void*c,PMIB_IPINTERFACE_ROW r,MIB_NOTIFICATION_TYPE t){L("interface change %d index %lu connected %d",t,r?r->InterfaceIndex:0,r?r->Connected:-1);}
int main(int c,char**v){WSADATA w;SOCKET s,i;HANDLE t,h=0;TOKEN_PRIVILEGES p={1};LARGE_INTEGER a,b;SSS f;int k,rounds=c>3?atoi(v[3]):1;T0=GetTickCount();WSAStartup(0x202,&w);
 for(k=0;k<40;k++){if((s=Conn(v[1],atoi(v[2])))!=INVALID_SOCKET)break;Sleep(500);}
 Addr();Echo(s,"before");
 OpenProcessToken(GetCurrentProcess(),TOKEN_ADJUST_PRIVILEGES,&t);LookupPrivilegeValueA(0,"SeShutdownPrivilege",&p.Privileges[0].Luid);p.Privileges[0].Attributes=2;AdjustTokenPrivileges(t,0,&p,0,0,0);
 NotifyIpInterfaceChange(AF_INET,(PIPINTERFACE_CHANGE_CALLBACK)Ch,0,FALSE,&h);
 f=(SSS)GetProcAddress(LoadLibraryA("powrprof.dll"),"SetSuspendState");
 for(k=0;k<rounds;k++){ GetSystemTimeAsFileTime((FILETIME*)&a);L("suspend %d",k);{BOOLEAN r=f(FALSE,FALSE,FALSE);DWORD e=GetLastError();GetSystemTimeAsFileTime((FILETIME*)&b);L("back: %d error %lu, clock +%lld ms",r,e,(b.QuadPart-a.QuadPart)/10000);}
 Addr();Echo(s,"after");i=INVALID_SOCKET;{int q;for(q=0;q<20;q++){i=Conn(v[1],atoi(v[2]));if(i!=INVALID_SOCKET)break;Sleep(500);}}if(i!=INVALID_SOCKET){Echo(i,"new");closesocket(i);}
 Echo(s,"again");Addr();
 {struct addrinfo*r;int e=getaddrinfo("example.com","80",0,&r);L("getaddrinfo %d",e);} }
 s=Conn(v[1],atoi(v[2])+1);send(s,Log,strlen(Log),0);shutdown(s,SD_SEND);Sleep(500);return 0;}
