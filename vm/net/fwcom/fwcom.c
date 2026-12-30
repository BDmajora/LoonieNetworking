/*
 * PROJECT:     LoonieNetworking
 * LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
 * PURPOSE:     Print what the firewall COM objects report
 * COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
 */
/* fwcom: what the INetFwMgr family answers, without and with rights */
#define COBJMACROS
#define INITGUID
#include <winsock2.h>
#include <windows.h>
#include <netfw.h>
#include <stdio.h>
static BSTR B(const WCHAR*s){return SysAllocString(s);}
#define T(e) printf("  %-46s %08lx",#e,(unsigned long)(hr=(e)))
#define N printf("\n")
static HRESULT hr;
static void str(BSTR s){printf(" \"%ls\"",s?s:L"(null)");}
static void app(INetFwAuthorizedApplication*a){BSTR s;NET_FW_IP_VERSION v;NET_FW_SCOPE c;VARIANT_BOOL b;
 s=0;T(INetFwAuthorizedApplication_get_Name(a,&s));str(s);N;
 s=0;T(INetFwAuthorizedApplication_get_ProcessImageFileName(a,&s));str(s);N;
 v=99;T(INetFwAuthorizedApplication_get_IpVersion(a,&v));printf(" %d",v);N;
 c=99;T(INetFwAuthorizedApplication_get_Scope(a,&c));printf(" %d",c);N;
 s=0;T(INetFwAuthorizedApplication_get_RemoteAddresses(a,&s));str(s);N;
 b=99;T(INetFwAuthorizedApplication_get_Enabled(a,&b));printf(" %d",b);N;}
static void port(INetFwOpenPort*a){BSTR s;NET_FW_IP_VERSION v;NET_FW_SCOPE c;VARIANT_BOOL b;NET_FW_IP_PROTOCOL p;LONG l;
 s=0;T(INetFwOpenPort_get_Name(a,&s));str(s);N;
 v=99;T(INetFwOpenPort_get_IpVersion(a,&v));printf(" %d",v);N;
 p=99;T(INetFwOpenPort_get_Protocol(a,&p));printf(" %d",p);N;
 l=99;T(INetFwOpenPort_get_Port(a,&l));printf(" %ld",l);N;
 c=99;T(INetFwOpenPort_get_Scope(a,&c));printf(" %d",c);N;
 s=0;T(INetFwOpenPort_get_RemoteAddresses(a,&s));str(s);N;
 b=99;T(INetFwOpenPort_get_Enabled(a,&b));printf(" %d",b);N;
 b=99;T(INetFwOpenPort_get_BuiltIn(a,&b));printf(" %d",b);N;}
static void profile(INetFwProfile*p){NET_FW_PROFILE_TYPE t=99;VARIANT_BOOL b;INetFwRemoteAdminSettings*r=0;INetFwIcmpSettings*i=0;INetFwServices*s=0;INetFwOpenPorts*o=0;INetFwAuthorizedApplications*a=0;LONG n;
 T(INetFwProfile_get_Type(p,&t));printf(" %d",t);N;
 b=99;T(INetFwProfile_get_FirewallEnabled(p,&b));printf(" %d",b);N;
 b=99;T(INetFwProfile_get_ExceptionsNotAllowed(p,&b));printf(" %d",b);N;
 b=99;T(INetFwProfile_get_NotificationsDisabled(p,&b));printf(" %d",b);N;
 b=99;T(INetFwProfile_get_UnicastResponsesToMulticastBroadcastDisabled(p,&b));printf(" %d",b);N;
 T(INetFwProfile_put_FirewallEnabled(p,VARIANT_TRUE));N;
 T(INetFwProfile_get_RemoteAdminSettings(p,&r));N;
 if(r){NET_FW_IP_VERSION v=99;NET_FW_SCOPE c=99;BSTR x=0;b=99;
  T(INetFwRemoteAdminSettings_get_Enabled(r,&b));printf(" %d",b);N;T(INetFwRemoteAdminSettings_get_IpVersion(r,&v));printf(" %d",v);N;
  T(INetFwRemoteAdminSettings_get_Scope(r,&c));printf(" %d",c);N;T(INetFwRemoteAdminSettings_get_RemoteAddresses(r,&x));str(x);N;}
 T(INetFwProfile_get_IcmpSettings(p,&i));N;
 if(i){
#define I(f) b=99;T(INetFwIcmpSettings_get_##f(i,&b));printf(" %d",b);N;
 I(AllowOutboundDestinationUnreachable)I(AllowRedirect)I(AllowInboundEchoRequest)I(AllowOutboundTimeExceeded)I(AllowOutboundParameterProblem)I(AllowOutboundSourceQuench)I(AllowInboundRouterRequest)I(AllowInboundTimestampRequest)I(AllowInboundMaskRequest)I(AllowOutboundPacketTooBig)
  T(INetFwIcmpSettings_put_AllowInboundEchoRequest(i,VARIANT_TRUE));N;}
 T(INetFwProfile_get_Services(p,&s));N;
 if(s){n=99;T(INetFwServices_get_Count(s,&n));printf(" %ld",n);N;for(int k=0;k<4;k++){INetFwService*v=0;BSTR x=0;NET_FW_SERVICE_TYPE y=99;NET_FW_SCOPE c=99;VARIANT_BOOL q=99;NET_FW_IP_VERSION iv=99;
  printf(" service %d\n",k);T(INetFwServices_Item(s,k,&v));N;if(!v)continue;T(INetFwService_get_Name(v,&x));str(x);N;T(INetFwService_get_Type(v,&y));printf(" %d",y);N;
  T(INetFwService_get_Customized(v,&q));printf(" %d",q);N;q=99;T(INetFwService_get_Enabled(v,&q));printf(" %d",q);N;T(INetFwService_get_IpVersion(v,&iv));printf(" %d",iv);N;
  T(INetFwService_get_Scope(v,&c));printf(" %d",c);N;x=0;T(INetFwService_get_RemoteAddresses(v,&x));str(x);N;INetFwOpenPorts*g=0;T(INetFwService_get_GloballyOpenPorts(v,&g));N;if(g){n=99;T(INetFwOpenPorts_get_Count(g,&n));printf(" %ld",n);N;}}}
 T(INetFwProfile_get_GloballyOpenPorts(p,&o));N;
 if(o){INetFwOpenPort*q=0;IUnknown*u=0;n=99;T(INetFwOpenPorts_get_Count(o,&n));printf(" %ld",n);N;T(INetFwOpenPorts_Item(o,12345,NET_FW_IP_PROTOCOL_TCP,&q));printf(" %d",!!q);N;
  T(INetFwOpenPorts_Item(o,0,NET_FW_IP_PROTOCOL_TCP,&q));N;T(INetFwOpenPorts_Item(o,70000,NET_FW_IP_PROTOCOL_TCP,&q));N;T(INetFwOpenPorts_Item(o,80,256,&q));N;
  T(INetFwOpenPorts_Remove(o,12345,NET_FW_IP_PROTOCOL_TCP));N;T(INetFwOpenPorts_get__NewEnum(o,&u));N;}
 T(INetFwProfile_get_AuthorizedApplications(p,&a));N;
 if(a){INetFwAuthorizedApplication*q=0;IUnknown*u=0;IEnumVARIANT*e=0;n=99;T(INetFwAuthorizedApplications_get_Count(a,&n));printf(" %ld",n);N;
  T(INetFwAuthorizedApplications_Item(a,B(L"C:\\no\\such.exe"),&q));printf(" %d",!!q);N;q=0;
  T(INetFwAuthorizedApplications_Item(a,B(L"C:\\P\\FWCOM.exe"),&q));printf(" %d",!!q);N;if(q)app(q);
  T(INetFwAuthorizedApplications_Item(a,B(L""),&q));N;T(INetFwAuthorizedApplications_Item(a,0,&q));N;
  T(INetFwAuthorizedApplications_Remove(a,B(L"C:\\no\\such.exe")));N;
  T(INetFwAuthorizedApplications_get__NewEnum(a,&u));N;
  if(u&&SUCCEEDED(IUnknown_QueryInterface(u,&IID_IEnumVARIANT,(void**)&e))){VARIANT v;ULONG g;VariantInit(&v);int k=0;while(IEnumVARIANT_Next(e,1,&v,&g)==S_OK&&k++<6){INetFwAuthorizedApplication*w=0;BSTR x=0,y=0;VARIANT_BOOL z=9;printf("   vt %d",V_VT(&v));if(SUCCEEDED(IDispatch_QueryInterface(V_DISPATCH(&v),&IID_INetFwAuthorizedApplication,(void**)&w))){INetFwAuthorizedApplication_get_Name(w,&x);INetFwAuthorizedApplication_get_ProcessImageFileName(w,&y);INetFwAuthorizedApplication_get_Enabled(w,&z);str(x);str(y);printf(" %d",z);}N;VariantClear(&v);}}}}
static void add(INetFwProfile*p,const WCHAR*name,const WCHAR*path,int enabled){INetFwAuthorizedApplications*a=0;INetFwAuthorizedApplication*n=0,*q=0;
 printf(" add app \"%ls\" \"%ls\" %d\n",name?name:L"-",path?path:L"-",enabled);
 INetFwProfile_get_AuthorizedApplications(p,&a);T(CoCreateInstance(&CLSID_NetFwAuthorizedApplication,0,CLSCTX_INPROC_SERVER,&IID_INetFwAuthorizedApplication,(void**)&n));N;
 if(path){T(INetFwAuthorizedApplication_put_ProcessImageFileName(n,B(path)));N;}if(name){T(INetFwAuthorizedApplication_put_Name(n,B(name)));N;}
 if(enabled>=0){T(INetFwAuthorizedApplication_put_Enabled(n,enabled?VARIANT_TRUE:VARIANT_FALSE));N;}
 T(INetFwAuthorizedApplications_Add(a,n));N;if(FAILED(hr))return;app(n);
 T(INetFwAuthorizedApplications_Item(a,B(path),&q));N;if(q){app(q);T(INetFwAuthorizedApplication_put_Scope(q,NET_FW_SCOPE_LOCAL_SUBNET));N;app(q);T(INetFwAuthorizedApplication_put_RemoteAddresses(q,B(L"10.0.0.0/8,LocalSubnet")));N;app(q);T(INetFwAuthorizedApplication_put_Enabled(q,VARIANT_FALSE));N;app(q);}
 system("reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules | findstr /i fwcom");fflush(stdout);
 T(INetFwAuthorizedApplications_Remove(a,B(path)));N;T(INetFwAuthorizedApplications_Item(a,B(path),&q));N;}
int main(void){INetFwMgr*m=0;INetFwPolicy*l=0;INetFwProfile*p=0;NET_FW_PROFILE_TYPE t=99;VARIANT a,r;INetFwAuthorizedApplication*n=0;INetFwOpenPort*o=0;
 WSADATA w;WSAStartup(0x202,&w);setvbuf(stdout,0,_IONBF,0);CoInitialize(0);
 T(CoCreateInstance(&CLSID_NetFwMgr,0,CLSCTX_INPROC_SERVER,&IID_INetFwMgr,(void**)&m));N;
 T(INetFwMgr_get_CurrentProfileType(m,&t));printf(" %d",t);N;T(INetFwMgr_get_LocalPolicy(m,&l));N;
 for(int k=-1;k<4;k++){p=0;printf(" type %d\n",k);T(INetFwPolicy_GetProfileByType(l,k,&p));N;if(p){t=99;T(INetFwProfile_get_Type(p,&t));printf(" %d",t);N;}}
 VariantInit(&a);VariantInit(&r);
#define P(i,v,n,l,q) VariantClear(&a);VariantClear(&r);T(INetFwMgr_IsPortAllowed(m,i,v,n,l,q,&a,&r));printf(" vt %d %d vt %d %d",V_VT(&a),V_BOOL(&a),V_VT(&r),V_BOOL(&r));N;
 P(0,NET_FW_IP_VERSION_V4,5353,0,NET_FW_IP_PROTOCOL_UDP) P(0,NET_FW_IP_VERSION_ANY,5353,0,NET_FW_IP_PROTOCOL_UDP) P(0,NET_FW_IP_VERSION_V4,4444,0,NET_FW_IP_PROTOCOL_TCP)
 P(B(L"C:\\P\\fwcom.exe"),NET_FW_IP_VERSION_V4,4444,0,NET_FW_IP_PROTOCOL_TCP) P(B(L"C:\\P\\fwcom.exe"),NET_FW_IP_VERSION_V4,4444,B(L"10.0.0.1"),NET_FW_IP_PROTOCOL_TCP) P(0,NET_FW_IP_VERSION_V4,0,0,NET_FW_IP_PROTOCOL_TCP)
#define C(v,y) VariantClear(&a);VariantClear(&r);T(INetFwMgr_IsIcmpTypeAllowed(m,v,0,y,&a,&r));printf(" vt %d %d vt %d %d",V_VT(&a),V_BOOL(&a),V_VT(&r),V_BOOL(&r));N;
 C(NET_FW_IP_VERSION_V4,8) C(NET_FW_IP_VERSION_V4,3) C(NET_FW_IP_VERSION_V6,128)
 printf(" fresh objects\n");CoCreateInstance(&CLSID_NetFwAuthorizedApplication,0,CLSCTX_INPROC_SERVER,&IID_INetFwAuthorizedApplication,(void**)&n);app(n);
 T(INetFwAuthorizedApplication_put_ProcessImageFileName(n,B(L"C:\\p\\sub\\..\\fwcom.exe")));N;T(INetFwAuthorizedApplication_put_Name(n,B(L"A|B")));N;T(INetFwAuthorizedApplication_put_Name(n,B(L"")));N;T(INetFwAuthorizedApplication_put_Name(n,B(L"Good")));N;
 T(INetFwAuthorizedApplication_put_Scope(n,NET_FW_SCOPE_CUSTOM));N;T(INetFwAuthorizedApplication_put_Scope(n,NET_FW_SCOPE_LOCAL_SUBNET));N;T(INetFwAuthorizedApplication_put_IpVersion(n,NET_FW_IP_VERSION_V4));N;app(n);
 T(INetFwAuthorizedApplication_put_RemoteAddresses(n,B(L"10.0.0.1,LocalSubnet")));N;app(n);T(INetFwAuthorizedApplication_put_RemoteAddresses(n,B(L"nonsense")));N;T(INetFwAuthorizedApplication_put_RemoteAddresses(n,B(L"*")));N;app(n);T(INetFwAuthorizedApplication_put_Enabled(n,VARIANT_FALSE));N;app(n);
 CoCreateInstance(&CLSID_NetFwOpenPort,0,CLSCTX_INPROC_SERVER,&IID_INetFwOpenPort,(void**)&o);port(o);
 T(INetFwOpenPort_put_Port(o,0));N;T(INetFwOpenPort_put_Port(o,65536));N;T(INetFwOpenPort_put_Port(o,-1));N;T(INetFwOpenPort_put_Port(o,5555));N;T(INetFwOpenPort_put_Protocol(o,256));N;T(INetFwOpenPort_put_Protocol(o,1));N;T(INetFwOpenPort_put_Protocol(o,NET_FW_IP_PROTOCOL_UDP));N;T(INetFwOpenPort_put_Name(o,B(L"Port")));N;T(INetFwOpenPort_put_Scope(o,NET_FW_SCOPE_LOCAL_SUBNET));N;T(INetFwOpenPort_put_Enabled(o,VARIANT_FALSE));N;port(o);
 T(INetFwPolicy_get_CurrentProfile(l,&p));N;
 {SOCKET s=socket(AF_INET,SOCK_STREAM,0);struct sockaddr_in si={AF_INET,htons(4444)};bind(s,(void*)&si,sizeof si);listen(s,1);Sleep(5000);}
 profile(p);
 add(p,L"Good",L"C:\\p\\fwcom.exe",-1);add(p,0,L"C:\\p\\fwcom.exe",1);add(p,L"NoPath",0,1);add(p,L"Missing",L"C:\\p\\missing-fwcom.exe",0);
 {INetFwOpenPorts*q=0;INetFwOpenPort*g=0;INetFwProfile_get_GloballyOpenPorts(p,&q);T(INetFwOpenPorts_Add(q,o));N;if(SUCCEEDED(hr)){LONG k=0;T(INetFwOpenPorts_Item(q,5555,NET_FW_IP_PROTOCOL_UDP,&g));N;if(g)port(g);T(INetFwOpenPorts_get_Count(q,&k));printf(" %ld",k);N;system("reg query HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy\\FirewallRules | findstr 5555");T(INetFwOpenPorts_Remove(q,5555,NET_FW_IP_PROTOCOL_UDP));N;}}
 {INetFwPolicy2*q=0;VARIANT v;INetFwServiceRestriction*x=0;VARIANT_BOOL b=99;NET_FW_MODIFY_STATE ms=99;CoCreateInstance(&CLSID_NetFwPolicy2,0,CLSCTX_INPROC_SERVER,&IID_INetFwPolicy2,(void**)&q);VariantInit(&v);
  T(INetFwPolicy2_get_ExcludedInterfaces(q,NET_FW_PROFILE2_PUBLIC,&v));printf(" vt %d",V_VT(&v));N;T(INetFwPolicy2_put_ExcludedInterfaces(q,NET_FW_PROFILE2_PUBLIC,v));N;T(INetFwPolicy2_get_LocalPolicyModifyState(q,&ms));printf(" %d",ms);N;
  T(INetFwPolicy2_get_ServiceRestriction(q,&x));N;if(x){T(INetFwServiceRestriction_ServiceRestricted(x,B(L"dnscache"),B(L"%SystemRoot%\\system32\\svchost.exe"),&b));printf(" %d",b);N;b=99;T(INetFwServiceRestriction_ServiceRestricted(x,B(L"nosuch"),B(L"C:\\a.exe"),&b));printf(" %d",b);N;T(INetFwServiceRestriction_RestrictService(x,B(L"nosuch"),B(L"C:\\a.exe"),VARIANT_FALSE,VARIANT_FALSE));N;}}
 printf("== end\n");return 0;}
