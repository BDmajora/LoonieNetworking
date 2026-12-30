#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     PPTP server
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import struct,socket,threading,time,os
from ppp import Ppp
N={1:'SCCRQ',2:'SCCRP',3:'StopCCRQ',4:'StopCCRP',5:'ECHO',6:'ECHOR',7:'OCRQ',8:'OCRP',12:'CCRQ',13:'CDN',15:'SLI'}
class Pptp:
    calls={}; next=700
    def __init__(s,c,a,srv): s.c,s.a,s.srv=c,a,srv; s.t0=time.time(); s.o=dict(srv.raw()); s.q=s.o.get('quirks','').split(','); s.ppp=None; s.seq=0; s.exp=0; s.n=0; Pptp.next+=1; s.id=Pptp.next; s.lost=0
    def log(s,x): s.srv.log('%7.3f pptp %s'%(time.time()-s.t0,x))
    def send(s,t,b): b=struct.pack('>HHIHH',len(b)+12,1,0x1a2b3c4d,t,0)+b; s.log('S>C %s %s'%(N.get(t,t),b[12:].hex()[:80])); s.c.sendall(b)
    def rd(s,n):
        b=b''
        while len(b)<n:
            x=s.c.recv(n-len(b))
            if not x: raise EOFError
            b+=x
        return b
    def run(s):
        try:
            while True:
                h=s.rd(12); l,k,m,t,_=struct.unpack('>HHIHH',h); b=s.rd(l-12); s.log('C>S %s %s'%(N.get(t,t),b.hex() if t not in (1,7) else b[:16].hex()+' ... '+repr(bytes(x for x in b[16:] if x)))); s.on(t,b)
                if t==4 or t==3: break
        except EOFError: s.log('closed by the client')
        finally: s.end()
    def on(s,t,b):
        if t==1:
            if 'norep' in s.q: return
            s.send(2,struct.pack('>HBBIIHH',0x100,2 if 'refuse' in s.q else 1,4 if 'refuse' in s.q else 0,1,1,1,1)+b'lab'.ljust(64,b'\0')+b'lab'.ljust(64,b'\0'))
        if t==7:
            s.peer=struct.unpack('>H',b[:2])[0]
            if 'nocall' in s.q: return s.send(8,struct.pack('>HHBBHIHHI',0,s.peer,2,0,0,0,0,0,0))
            Pptp.calls[s.id]=s; s.send(8,struct.pack('>HHBBHIHHI',s.id,s.peer,1,0,0,100000000,64,0,0)); o=s.o; kw={k:o[k] for k in ('auth','addr') if k in o}
            if kw.get('auth')=='none': kw['auth']=None
            if 'nogre' in s.q: return
            s.ppp=Ppp(s.data,None,s.log,fail=int(o.get('fail','0')),ipv6=o.get('ipv6','1')=='1',mppe=o.get('mppe','1')=='1',quirks=tuple(s.q),**kw); s.srv.attach(s.ppp,True); s.ppp.start(); s.again()
            if 'echo' in s.q: threading.Timer(2,lambda:s.send(5,b'\1\2\3\4')).start()
            if 'cdn' in s.q: threading.Timer(2,lambda:s.send(13,struct.pack('>HBBHH',s.id,3,0,0,0)+bytes(128))).start()
            if 'stop' in s.q: threading.Timer(2,lambda:s.send(3,b'\1\0\0\0')).start()
        if t==5: s.send(6,b[:4]+b'\1\0\0\0')
        if t==12: s.send(13,struct.pack('>HBBHH',s.id,4,0,0,0)+bytes(128)); s.drop()
        if t==3: s.send(4,b'\1\0\0\0')
    def again(s):
        def f():
            if s.ppp and 0xc021 not in s.ppp.up:
                with s.ppp.lock: s.ppp.request(0xc021,s.ppp.mine[0xc021])
                s.again()
        threading.Timer(0.3,f).start()
    def data(s,f):
        f=b'\xff\x03'+f if f[:1]!=b'\xff' else f; p=struct.pack('>BBHHHII',0x30,0x81,0x880b,len(f),s.peer,s.seq,(s.exp-1)&0xffffffff)+f; s.seq+=1
        if 'loss' in s.q and s.seq>40 and s.seq%50==0: return   # one packet of 50 never arrives
        s.srv.gre.sendto(p,(s.a[0],0))
    def gre(s,b):
        f,v,p,l,c=struct.unpack('>BBHHH',b[:8]); i=8; q=None
        if f&0x10: q=struct.unpack('>I',b[i:i+4])[0]; i+=4
        if v&0x80: i+=4
        if s.n<1: s.log('first GRE flags %02x%02x seq %s ack %s len %d'%(f,v,q,bool(v&0x80),l))
        s.n+=1
        if q is None: return
        if (q-s.exp)&0x80000000: s.lost+=1; return
        s.exp=q+1&0xffffffff
        if s.ppp: s.ppp.input(b[i:i+l])
    def drop(s):
        if s.ppp: s.srv.attach(s.ppp,False); s.ppp=None
        Pptp.calls.pop(s.id,None)
    def end(s): s.log('end, %d GRE packets, %d late'%(s.n,s.lost)); s.drop()
class Server:
    def __init__(s,gre,log,attach,raw): s.gre,s.log,s.attach,s.raw=gre,log,attach,raw; threading.Thread(target=s.pump,daemon=True).start()
    def pump(s):
        while True:
            b,a=s.gre.recvfrom(65536); b=b[(b[0]&15)*4:]
            if len(b)<8: continue
            c=Pptp.calls.get(struct.unpack('>H',b[6:8])[0])
            try: c and c.gre(b)
            except Exception as e: s.log('GRE: %r'%e)
    def serve(s,c,a): s.log('--- PPTP from %s'%(a,)); c.setsockopt(socket.IPPROTO_TCP,socket.TCP_NODELAY,1); Pptp(c,a,s).run()
def dhcp(u,log):
    while True:
        b,a=u.recvfrom(2000)
        if len(b)<241 or b[0]!=1: continue
        i=240; t=0
        while i<len(b) and b[i]!=255:
            if b[i]==0: i+=1; continue
            if b[i]==53: t=b[i+2]
            i+=2+b[i+1]
        if t not in (1,3): continue
        r=b'\2'+b[1:12]+bytes(4)+socket.inet_aton('10.55.0.15')+socket.inet_aton('10.55.0.1')+bytes(4)+b[28:44]+bytes(192)+b'\x63\x82\x53\x63'+bytes((53,1,2 if t==1 else 5,54,4))+socket.inet_aton('10.55.0.1')+b'\1\4\xff\xff\xff\0\x33\4\0\1\x51\x80\xff'; log('dhcp %d'%t); u.sendto(r.ljust(300,b'\0'),('255.255.255.255',68))
