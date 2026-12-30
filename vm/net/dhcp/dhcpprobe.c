/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Print the addresses and leases of the guest over time
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/*
 * PROJECT:     LiberNT network lab
 * LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
 * PURPOSE:     Runs DHCP scenarios ("name seconds" per argument) on the lab adapter and prints what the machine makes of them
 * COPYRIGHT:   Copyright 2026 LiberNT
 */
#define _WIN32_WINNT 0x0A00
#include <winsock2.h>
#include <ws2tcpip.h>
#include <ws2ipdef.h>
#include <iphlpapi.h>
#include <netioapi.h>
#include <stdio.h>
static ULONG Index; static char Last[8192], Guid[64]; static ULONGLONG Start;
static const char *a4(const SOCKADDR *s){static char b[8][64];static int i;i=(i+1)&7;if(s->sa_family==AF_INET)inet_ntop(AF_INET,&((SOCKADDR_IN*)s)->sin_addr,b[i],64);else inet_ntop(AF_INET6,&((SOCKADDR_IN6*)s)->sin6_addr,b[i],64);return b[i];}
static void reg(char *o, HKEY k, const char *n){char v[512];DWORD t,s=sizeof v,i;if(RegQueryValueExA(k,n,0,&t,(BYTE*)v,&s)){return;}o+=strlen(o);if(t==REG_DWORD)sprintf(o," %s=%lu",n,*(DWORD*)v);else if(t==REG_MULTI_SZ||t==REG_SZ){for(i=0;i+1<s;i++)if(!v[i])v[i]='|';v[s?s-1:0]=0;sprintf(o," %s='%s'",n,v);}else sprintf(o," %s=<%lu bytes>",n,s);}
static void dump(char *o, int full)
{
    ULONG z=65536;IP_ADAPTER_ADDRESSES *l=malloc(z),*a;*o=0;
    if(GetAdaptersAddresses(AF_INET,GAA_FLAG_INCLUDE_GATEWAYS|GAA_FLAG_INCLUDE_WINS_INFO|GAA_FLAG_INCLUDE_ALL_INTERFACES,0,l,&z)){free(l);strcpy(o,"?");return;}
    for(a=l;a;a=a->Next)if(a->IfIndex==Index){
        IP_ADAPTER_UNICAST_ADDRESS *u;IP_ADAPTER_GATEWAY_ADDRESS *g;IP_ADAPTER_DNS_SERVER_ADDRESS *d;IP_ADAPTER_WINS_SERVER_ADDRESS *w;IP_ADAPTER_DNS_SUFFIX *x;
        strcpy(Guid,a->AdapterName);
        for(u=a->FirstUnicastAddress;u;u=u->Next){o+=sprintf(o," %s/%u dad%d org%d,%d",a4(u->Address.lpSockaddr),u->OnLinkPrefixLength,u->DadState,u->PrefixOrigin,u->SuffixOrigin);if(full)o+=sprintf(o," valid~%ld pref~%ld lease%lu",(long)((u->ValidLifetime+2)/5*5),(long)((u->PreferredLifetime+2)/5*5),u->LeaseLifetime);}
        for(g=a->FirstGatewayAddress;g;g=g->Next)o+=sprintf(o," gw %s",a4(g->Address.lpSockaddr));
        for(d=a->FirstDnsServerAddress;d;d=d->Next)o+=sprintf(o," dns %s",a4(d->Address.lpSockaddr));
        if(full){for(w=a->FirstWinsServerAddress;w;w=w->Next)o+=sprintf(o," wins %s",a4(w->Address.lpSockaddr));
        o+=sprintf(o," suffix '%ls' mtu %lu oper%d dhcp%d",a->DnsSuffix,a->Mtu,a->OperStatus,a->Dhcpv4Enabled);if(a->Dhcpv4Server.lpSockaddr)o+=sprintf(o," server %s",a4(a->Dhcpv4Server.lpSockaddr));
        for(x=a->FirstDnsSuffix;x;x=x->Next)o+=sprintf(o," search %ls",x->String);}}
    free(l);
    if(full){MIB_IPFORWARD_TABLE2 *t;ULONG i;HKEY k;char p[256];
        MIB_IPINTERFACE_ROW r;InitializeIpInterfaceEntry(&r);r.Family=AF_INET;r.InterfaceIndex=Index;if(!GetIpInterfaceEntry(&r))o+=sprintf(o," nlmtu %lu rd%d",r.NlMtu,r.RouterDiscoveryBehavior);
        if(!GetIpForwardTable2(AF_INET,&t)){for(i=0;i<t->NumEntries;i++)if(t->Table[i].InterfaceIndex==Index){MIB_IPFORWARD_ROW2 *q=&t->Table[i];o+=sprintf(o,"\n      route %s/%u via %s metric %lu proto %d origin %d valid %s",a4((SOCKADDR*)&q->DestinationPrefix.Prefix),q->DestinationPrefix.PrefixLength,a4((SOCKADDR*)&q->NextHop),q->Metric,q->Protocol,q->Origin,q->ValidLifetime==~0u?"inf":"fin");}FreeMibTable(t);}
        sprintf(p,"SYSTEM\\CurrentControlSet\\Services\\Tcpip\\Parameters\\Interfaces\\%s",Guid);o+=sprintf(o,"\n      reg");
        if(!RegOpenKeyExA(HKEY_LOCAL_MACHINE,p,0,KEY_READ,&k)){static const char *n[]={"DhcpIPAddress","DhcpSubnetMask","DhcpServer","Lease","DhcpDefaultGateway","DhcpNameServer","DhcpDomain","DhcpDomainSearchList","DhcpSubnetMaskOpt","AddressType","IsServerNapAware","DhcpConnForceBroadcastFlag","DhcpInterfaceOptions"};DWORD v[4]={0},s=4,c;for(c=0;c<13;c++)reg(o,k,n[c]);o+=strlen(o);
            RegQueryValueExA(k,"LeaseObtainedTime",0,0,(BYTE*)&v[0],&s);s=4;RegQueryValueExA(k,"T1",0,0,(BYTE*)&v[1],&s);s=4;RegQueryValueExA(k,"T2",0,0,(BYTE*)&v[2],&s);s=4;RegQueryValueExA(k,"LeaseTerminatesTime",0,0,(BYTE*)&v[3],&s);o+=sprintf(o," T1+%lu T2+%lu end+%lu",v[1]-v[0],v[2]-v[0],v[3]-v[0]);RegCloseKey(k);}
        sprintf(p,"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters\\Interfaces\\Tcpip_%s",Guid);
        if(!RegOpenKeyExA(HKEY_LOCAL_MACHINE,p,0,KEY_READ,&k)){reg(o,k,"DhcpNameServerList");RegCloseKey(k);}
        if(!RegOpenKeyExA(HKEY_LOCAL_MACHINE,"SYSTEM\\CurrentControlSet\\Services\\NetBT\\Parameters",0,KEY_READ,&k)){reg(o,k,"DhcpNodeType");reg(o,k,"DhcpScopeID");RegCloseKey(k);}}
}
static void watch(ULONGLONG until){static char n[8192];do{dump(n,0);if(strcmp(n,Last)){printf("  %6llu%s\n",GetTickCount64()-Start,*n?n:" -");strcpy(Last,n);}Sleep(40);}while(GetTickCount64()<until);}
static DWORD WINAPI Go(void *p)
{
    IP_INTERFACE_INFO *i;ULONG z=0;DWORD e=ERROR_NOT_FOUND;LONG k;GetInterfaceInfo(0,&z);i=malloc(z);if(!GetInterfaceInfo(i,&z))for(k=0;k<i->NumAdapters;k++)if(i->Adapter[k].Index==Index){ULONGLONG t=GetTickCount64();e=p?IpReleaseAddress(&i->Adapter[k]):IpRenewAddress(&i->Adapter[k]);printf("  %6llu %s returned %lu after %llu ms\n",GetTickCount64()-Start,p?"release":"renew",e,GetTickCount64()-t);}
    free(i);return e;
}
static void tell(const char *n){SOCKET s=socket(AF_INET,SOCK_DGRAM,0);BOOL on=1;DWORD x=htonl(Index);SOCKADDR_IN a={AF_INET};a.sin_port=htons(9999);a.sin_addr.s_addr=INADDR_BROADCAST;setsockopt(s,SOL_SOCKET,SO_BROADCAST,(char*)&on,sizeof on);setsockopt(s,IPPROTO_IP,IP_UNICAST_IF,(char*)&x,4);if(sendto(s,n,(int)strlen(n),0,(void*)&a,sizeof a)<0)printf("tell: %d\n",WSAGetLastError());closesocket(s);}
int main(int c, char **v)
{
    static char f[8192];WSADATA w;IP_ADAPTER_ADDRESSES *l,*a;ULONG z=65536;int i;static const BYTE m[6]={0x52,0x54,0,9,0,2};WSAStartup(0x202,&w);setvbuf(stdout,0,_IONBF,0);
    l=malloc(z);if(!GetAdaptersAddresses(AF_INET,GAA_FLAG_INCLUDE_ALL_INTERFACES,0,l,&z))for(a=l;a;a=a->Next)if(a->PhysicalAddressLength==6&&!memcmp(a->PhysicalAddress,m,6)&&!Index)Index=a->IfIndex;
    if(!Index){printf("no lab adapter\n");return 1;}
    for(i=1;i+1<c;i+=2){int secs=atoi(v[i+1]);HANDLE t;const char *n=v[i];int keep=*n=='=';if(keep)n++;
        printf("== %s\n",n);Start=GetTickCount64();tell(n);Sleep(200);if(!keep)Go((void*)1);Last[0]=1;Start=GetTickCount64();t=CreateThread(0,0,Go,0,0,0);watch(Start+secs*1000);if(WaitForSingleObject(t,0))printf("  renew still running\n");dump(f,1);printf("   %s\n",f);WaitForSingleObject(t,90000);}
    tell("normal");Go((void*)1);Go(0);return 0;
}
