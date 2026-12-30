#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     IKEv1, IPsec and L2TP server
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import os,struct,hashlib,hmac,threading,time,socket,traceback
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
from cryptography.hazmat.primitives.asymmetric import padding,utils
from cryptography import x509
from iked import dh2,MODP,Crypt,INT
from ppp import Ppp
HS={1:hashlib.md5,2:hashlib.sha1,4:hashlib.sha256,5:hashlib.sha384,6:hashlib.sha512}
PN={1:'SA',4:'KE',5:'ID',6:'CERT',7:'CR',8:'HASH',9:'SIG',10:'N',11:'NOTIFY',12:'DEL',13:'VID',20:'NAT-D',21:'NAT-OA',130:'NAT-D*',131:'NAT-OA*'}
def pls(t,b):
    r=[]
    while t: n,_,l=struct.unpack('>BBH',b[:4]); assert 4<=l<=len(b),'payload length'; r.append((t,b[4:l])); t=n; b=b[l:]
    return r
def bld(ps): return b''.join(struct.pack('>BBH',ps[i+1][0] if i+1<len(ps) else 0,0,len(b)+4)+b for i,(t,b) in enumerate(ps))
def attrs(b):
    o=[]
    while len(b)>=4:
        t,v=struct.unpack('>HH',b[:4])
        if t&0x8000: o.append((t&0x7fff,v)); b=b[4:]
        else: o.append((t,int.from_bytes(b[4:4+v],'big'))); b=b[4+v:]
    return o
def sa(b):   # [(number, protocol, spi, [(number, id, attributes, raw)])]
    r=[]; b=b[8:]
    while b:
        l=struct.unpack('>H',b[2:4])[0]; p=b[4:l]; b=b[l:]; n,pr,sl,c=p[:4]; spi=p[4:4+sl]; q=p[4+sl:]; ts=[]
        while q: m=struct.unpack('>H',q[2:4])[0]; ts.append((q[4],q[5],attrs(q[8:m]),q[4:m])); q=q[m:]
        r.append((n,pr,spi,ts))
    return r
def mksa(n,pr,spi,raw): t=struct.pack('>BBH',0,0,len(raw)+4)+raw; p=bytes((n,pr,len(spi),1))+spi+t; return struct.pack('>II',1,1)+struct.pack('>BBH',0,0,len(p)+4)+p
class Esp1:
    def __init__(s,ike,enc,bits,auth,km,spi_in,spi_out,mode):
        kl={3:24,12:bits//8}[enc]; ig={1:0,2:2,5:12}[auth]; al=INT[ig][1]; s.ike=ike; s.spi_in,s.spi_out=spi_in,spi_out; a,b=km(spi_in,kl+al),km(spi_out,kl+al); s.cin,s.cout=Crypt(enc,bits,ig,a[:kl],a[kl:]),Crypt(enc,bits,ig,b[:kl],b[kl:]); s.seq=0; s.seen=0; s.mode=mode
class Ike1:
    def __init__(s,srv,ci,addr): s.srv,s.ci,s.cr,s.addr=srv,ci,os.urandom(8),addr; s.t0=time.time(); s.o=dict(srv.raw()); s.step=0; s.kids=[]; s.q={}; s.dead=False; s.seen={}; s.tun=None; s.quirks=s.o.get('quirks','').split(',')
    def log(s,x): s.srv.log('%7.3f v1 %s'%(time.time()-s.t0,x))
    def h(s,*d): return s.H(b''.join(d)).digest()
    def prf(s,k,*d): return hmac.new(k,b''.join(d),s.H).digest()
    def crypt(s,iv,b,enc): c=Cipher(s.alg(s.key),modes.CBC(iv)); c=c.encryptor() if enc else c.decryptor(); return c.update(b)
    def head(s,first,ex,fl,mid,l): return s.ci+s.cr+struct.pack('>BBBBII',first,0x10,ex,fl,mid,28+l)
    def show(s,d,ex,mid,ps):
        def one(t,b):
            if t==1: return 'SA{'+' | '.join('#%d proto %d spi %s: %s'%(n,pr,spi.hex(),' ; '.join('t%d id %d %s'%(tn,ti,' '.join('%d=%d'%a for a in at)) for tn,ti,at,_ in ts)) for n,pr,spi,ts in sa(b))+'}'
            if t in (4,): return 'KE(%d)'%len(b)
            if t==5: return 'ID(%d proto %d port %d %s)'%(b[0],b[1],struct.unpack('>H',b[2:4])[0],b[4:].hex())
            if t in (6,): return 'CERT(%d,%d)'%(b[0],len(b))
            return '%s(%s)'%(PN.get(t,t),b.hex()[:120])
        s.log('%s ex %d mid %08x %s'%(d,ex,mid,' '.join(one(t,b) for t,b in ps)))
    def send(s,ex,mid,ps,iv=None):
        b=bld(ps); s.show('S>C',ex,mid,ps); fl=0
        if iv is not None:
            b+=b'\0'*(-len(b)%s.bs); b=s.crypt(iv,b,True); fl=1
        pkt=s.head(ps[0][0],ex,fl,mid,len(b))+b; s.srv.tx(pkt,s.addr); return pkt,b[-16:] if iv is not None else None
    def input(s,raw,addr):
        first,ver,ex,fl,mid,l=struct.unpack('>BBBBII',raw[16:28]); s.addr=addr; dig=hashlib.sha1(raw).digest()
        if dig in s.seen: s.log('retransmission ex %d'%ex); s.seen[dig] and s.srv.tx(s.seen[dig],addr); return
        b=raw[28:l]; iv=None
        if s.step==10: s.cr=raw[8:16]
        if fl&1:
            if ex==2: iv=s.iv
            else: iv=s.q[mid]['iv'] if mid in s.q else s.h(s.iv,struct.pack('>I',mid))[:s.bs]
            nx=b[-s.bs:]; b=s.crypt(iv,b,False); iv=nx
        ps=pls(first,b); s.show('C>S',ex,mid,ps); s.seen[dig]=None; r=getattr(s,{2:'main',32:'quick',5:'info'}.get(ex,'other'))(ps,mid,iv,b); s.seen[dig]=r
    def other(s,ps,mid,iv,b): s.log('unhandled exchange')
    def algs(s,a,sai):
        s.a=a; s.sai=sai; s.H=HS[a[2]]; s.grp=a[4]; s.bs=8 if a[1]==5 else 16; s.alg=TripleDES if a[1]==5 else algorithms.AES; s.kl=24 if a[1]==5 else a.get(14,128)//8
    def keys(s):
        s.sk=s.prf(s.o.get('psk','labsecret').encode(),s.ni,s.nr); c=s.ci+s.cr; s.d=s.prf(s.sk,s.gxy,c,b'\0'); s.sa=s.prf(s.sk,s.d,s.gxy,c,b'\1'); e=s.prf(s.sk,s.sa,s.gxy,c,b'\2')
        if len(e)<s.kl:
            k=x=s.prf(e,b'\0')
            while len(k)<s.kl: x=s.prf(e,x); k+=x
            e=k
        s.key=e[:s.kl]; s.iv=s.h(s.gi,s.gr)[:s.bs]
    def renew(s):   # the server begins a new phase 1
        n=Ike1(s.srv,os.urandom(8),s.addr); n.cr=bytes(8); n.old=s; n.step=10; s.srv.v1[n.ci]=n; raw=b'\1\1\0\0'+b''.join(struct.pack('>HH',0x8000|t,v) for t,v in ((1,7),(14,256),(2,4),(4,19),(3,1),(11,1),(12,3600)))
        n.sai=mksa(1,1,b'',raw); n.log('the server renews phase 1'); n.send(2,0,[(1,n.sai),(13,bytes.fromhex('4a131c81070358455c5728f20e95452f'))])
    def main2(s,g,iv):
        if s.step==10:
            a=dict(sa(g[1])[0][3][0][2]); s.algs(a,s.sai); s.gi,s.f=dh2(s.grp); s.ni=os.urandom(20); s.step=11; return s.send(2,0,[(4,s.gi),(10,s.ni),(20,s.h(b'x')),(20,s.h(b'y'))])[0]
        if s.step==11:
            s.gr,s.nr=g[4],g[10]; s.gxy=s.f(s.gr); s.keys(); idi=b'\1\0\0\0'+socket.inet_aton('10.0.2.2'); s.step=12; pkt,_=s.send(2,0,[(5,idi),(8,s.prf(s.sk,s.gi,s.gr,s.ci,s.cr,s.sai,idi))],s.iv); s.iv=pkt[-s.bs:]; return pkt
        if s.step==12:
            if s.prf(s.sk,s.gr,s.gi,s.cr,s.ci,s.sai,g[5])!=g[8]: s.log('HASH_R wrong'); return
            s.iv=iv; s.step=3; s.log('phase 1 done, by the server'); s.kids=s.old.kids; s.tun=s.old.tun; s.old.tun=None
            if s.tun: s.tun.ike=s
            for k in s.kids: k.ike=s
    def requick(s,group=0):   # the server begins a phase 2
        mid=int.from_bytes(os.urandom(4),'big')|1; m=struct.pack('>I',mid); k=s.q[mid]={'ni':os.urandom(20),'spi_in':os.urandom(4),'ini':1,'gx':b''}; at=[(4,4),(6,256),(5,5),(1,1),(2,3600)]+([(3,group)] if group else [])
        r=[(1,mksa(1,3,k['spi_in'],b'\1\x0c\0\0'+b''.join(struct.pack('>HH',0x8000|t,v) for t,v in at))),(10,k['ni'])]
        if group: pub,k['f']=dh2(group); r.append((4,pub))
        r+=[(5,b'\1\x11\6\xa5'+socket.inet_aton('10.0.2.2')),(5,b'\1\x11\6\xa5'+socket.inet_aton('10.0.2.15'))]
        s.log('the server renews phase 2'); pkt,_=s.send(32,mid,[(8,s.prf(s.sa,m,bld(r)))]+r,s.h(s.iv,m)[:s.bs]); k['iv']=pkt[-s.bs:]
    def requick2(s,k,m,mid,g,rest,iv):
        if s.prf(s.sa,m,k['ni'],rest)!=g[8]: s.log('HASH(2) wrong'); return
        n_,pr,spi,ts=sa(g[1])[0]; k.update(nr=g[10],spi_out=spi,a=dict(ts[0][2]),ti=ts[0][1])
        if 'f' in k: k['gx']=k['f'](g[4])
        old=list(s.kids); s.kids=[]
        s.install(k,True); s.log('phase 2 done, by the server'); s.send(32,mid,[(8,s.prf(s.sa,b'\0',m,k['ni'],k['nr']))],iv)
        threading.Timer(1,lambda:[s.sealed([(12,struct.pack('>IBBH',1,3,4,1)+e.spi_in)]) for e in old]).start()
    def main(s,ps,mid,iv,b):
        g={t:x for t,x in reversed(ps)}
        if s.step>=10: return s.main2(g,iv)
        if s.step==0:
            if 'silent' in s.quirks: return
            pick=None; want=s.o.get('auth1',{'psk':'1','cert':'3'}[s.o.get('ike1','psk')])
            for n,pr,spi,ts in sa(g[1]):
                for tn,ti,at,rw in ts:
                    a=dict(at)
                    if a.get(3)==int(want) and a.get(1) in (5,7) and a.get(2) in HS and a.get(4) in (2,14,19,20) and all(str(a.get(k))==s.o[v] for k,v in ((1,'enc'),(2,'hash'),(4,'dh')) if v in s.o): pick=pick or (n,a,rw)
            if not pick or 'noprop' in s.quirks: s.log('no proposal'); s.dead=True; return s.send(5,1,[(11,struct.pack('>IBBH',1,1,0,14))])[0]
            n,a,rw=pick; s.a=a; s.sai=g[1]; s.H=HS[a[2]]; s.grp=a[4]; s.bs=8 if a[1]==5 else 16; s.alg=TripleDES if a[1]==5 else algorithms.AES; s.kl=24 if a[1]==5 else a.get(14,128)//8; s.step=1
            r=[(1,mksa(n,1,b'',rw))]
            if s.o.get('natt','1')!='0': r.append((13,bytes.fromhex('4a131c81070358455c5728f20e95452f')))
            return s.send(2,0,r)[0]
        if s.step==1:
            pub,f=dh2(s.grp); s.gi,s.gr,s.ni,s.nr=g[4],pub,g[10],os.urandom(20); s.gxy=f(s.gi); s.step=2; nat=lambda ip,p:s.h(s.ci,s.cr,socket.inet_aton(ip),struct.pack('>H',p))
            s.sk=s.prf(s.o.get('psk','labsecret').encode(),s.ni,s.nr) if s.a[3]==1 else s.prf(s.ni+s.nr,s.gxy); c=s.ci+s.cr; s.d=s.prf(s.sk,s.gxy,c,b'\0'); s.sa=s.prf(s.sk,s.d,s.gxy,c,b'\1'); e=s.prf(s.sk,s.sa,s.gxy,c,b'\2')
            if len(e)<s.kl:
                k=x=s.prf(e,b'\0')
                while len(k)<s.kl: x=s.prf(e,x); k+=x
                e=k
            s.key=e[:s.kl]; s.iv=s.h(s.gi,s.gr)[:s.bs]; r=[(4,pub),(10,s.nr)]
            if s.a[3]==3: r.append((7,b'\4'+x509.Name([]).public_bytes() if s.o.get('cr')=='empty' else b'\4'+s.srv.ca.subject.public_bytes()))
            if any(t==20 for t,_ in ps): r+=[(20,nat('9.9.9.9',1)),(20,nat('10.0.2.2',500) if s.o.get('srvnat')!='1' else nat('8.8.8.8',500))]
            return s.send(2,0,r)[0]
        if s.step==2:
            s.idi=g[5]; hi=s.prf(s.sk,s.gi,s.gr,s.ci,s.cr,s.sai,s.idi); ok=False
            if s.a[3]==1: ok=hmac.compare_digest(hi,g.get(8,b''))
            else:
                try:
                    c=x509.load_der_x509_certificate(g[6][1:]); m=int.from_bytes(g[9],'big'); nmb=c.public_key().public_numbers(); em=pow(m,nmb.e,nmb.n).to_bytes(c.public_key().key_size//8,'big'); ok=em[:2]==b'\0\1' and em.endswith(b'\xff\0'+hi); c.verify_directly_issued_by(s.srv.ca); s.log('client certificate %s id %d %s'%(c.subject.rfc4514_string(),s.idi[0],s.idi[4:].hex()))
                except Exception as e: s.log('client signature: %r'%e)
            if not ok: s.log('client not authenticated'); s.dead=True; return
            idr=b'\1\0\0\0'+socket.inet_aton('10.0.2.2') if s.a[3]==1 else b'\x09\0\0\0'+s.srv.cert.subject.public_bytes(); hr=s.prf(s.sk,s.gr,s.gi,s.cr,s.ci,s.sai,idr)
            if 'badauth' in s.quirks: hr=bytes(len(hr))
            if s.a[3]==1: r=[(5,idr),(8,hr)]
            else:
                k=s.srv.key; n=k.private_numbers(); N=n.public_numbers.n; L=k.key_size//8; em=b'\0\1'+b'\xff'*(L-3-len(hr))+b'\0'+hr; r=[(5,idr),(6,b'\4'+s.srv.der),(9,pow(int.from_bytes(em,'big'),n.d,N).to_bytes(L,'big'))]
            s.step=3; pkt,_=s.send(2,0,r,iv); s.iv=pkt[-s.bs:]; s.log('phase 1 done'); return pkt
    def quick(s,ps,mid,iv,b):
        m=struct.pack('>I',mid); g={t:x for t,x in reversed(ps)}; rest=b[4+len(ps[0][1]):]; n=sum(4+len(x) for _,x in ps[1:]); rest=rest[:n]
        if s.q.get(mid,{}).get('ini'): return s.requick2(s.q[mid],m,mid,g,rest,iv)
        if mid not in s.q:
            if s.prf(s.sa,m,rest)!=g[8]: s.log('HASH(1) wrong'); return
            pick=None
            for n_,pr,spi,ts in sa(g[1]):
                for tn,ti,at,rw in ts:
                    a=dict(at)
                    if pr==3 and ti in (3,12) and a.get(5) in (1,2,5) and (('aes' in s.o.get('esp','aes')) == (ti==12)): pick=pick or (n_,spi,ti,a,rw)
            if not pick or 'noqm' in s.quirks: s.log('no phase 2 proposal'); return s.send(5,0x1234,[(8,b'')]) and None
            n_,spi,ti,a,rw=pick; k=s.q[mid]={'ni':g[10],'nr':os.urandom(20),'spi_out':spi,'spi_in':os.urandom(4),'a':a,'ti':ti}; k['gx']=b''; r=[(1,mksa(n_,3,k['spi_in'],rw)),(10,k['nr'])]
            if 4 in g: pub,f=dh2(a[3]); k['gx']=f(g[4]); r.append((4,pub))
            r+=[(5,g[5])]+[(5,[x for t,x in ps if t==5][1])] if 5 in g else []
            if a.get(4) in (3,4): r+=[(21,b'\1\0\0\0'+socket.inet_aton('10.0.2.15')),(21,b'\1\0\0\0'+socket.inet_aton('10.0.2.2'))]
            hs=s.prf(s.sa,m,k['ni'],bld(r)); 
            pkt,_=s.send(32,mid,[(8,hs)]+r,iv); k['iv']=pkt[-s.bs:]; s.install(k); return pkt
        k=s.q[mid]
        if s.prf(s.sa,b'\0',m,k['ni'],k['nr'])!=g[8]: s.log('HASH(3) wrong')
        else: s.log('phase 2 done')
        k['iv']=iv
    def install(s,k,ini=False):
        def km(spi,n):
            o=x=b''
            while len(o)<n: x=s.prf(s.d,x,k['gx'],b'\3',spi,k['ni'],k['nr']); o+=x
            return o[:n]
        e=Esp1(s,k['ti'],k['a'].get(6,0) or 128*(k['ti']==12),k['a'][5],km,k['spi_in'],k['spi_out'],k['a'].get(4)); s.kids.append(e); s.srv.spis[e.spi_in]=e; e.v1=True; s.log('ESP id %d attributes %s in %s out %s'%(k['ti'],k['a'],e.spi_in.hex(),e.spi_out.hex()))
    def info(s,ps,mid,iv,b):
        for t,x in ps:
            if t==12:
                pr,sl,n=struct.unpack('>BBH',x[4:8])
                if pr==1: s.log('IKE SA deleted'); s.dead=True
                else: s.log('ESP SA deleted'); s.kids=[k for k in s.kids if k.spi_out not in x[8:]]
            if t==11 and struct.unpack('>H',x[6:8])[0]==36136: s.log('DPD'); s.note(36137,x[8:])
        if s.dead: s.end()
    def sealed(s,ps):
        mid=int.from_bytes(os.urandom(4),'big')|1; m=struct.pack('>I',mid); s.send(5,mid,[(8,s.prf(s.sa,m,bld(ps)))]+ps,s.h(s.iv,m)[:s.bs])
    def note(s,t,d): s.sealed([(11,struct.pack('>IBBH',1,1,16,t)+s.ci+s.cr+d)])
    def gone(s): s.sealed([(12,struct.pack('>IBBH',1,1,16,1)+s.ci+s.cr)]); s.log('the server deletes phase 1')
    def end(s):
        if s.tun: s.tun.close()
    # ESP carries UDP between the ports 1701
    def esp(s,nh,p,k):
        if nh!=17: s.log('ESP next header %d'%nh); return
        sp,dp,l,c=struct.unpack('>HHHH',p[:8])
        if not k.seen: s.log('first ESP packet udp %d > %d checksum %04x mode %s'%(sp,dp,c,k.mode))
        k.seen+=1
        if not s.tun: s.tun=L2tp(s)
        s.tun.port=sp; s.tun.input(p[8:l])
    def out(s,d):
        if not s.kids: return
        k=s.kids[-1]; k.seq+=1; h=k.spi_out+struct.pack('>I',k.seq); p=struct.pack('>HHHH',1701,s.tun.port,len(d)+8,0)+d; s.srv.natt.sendto(h+k.cout.seal(h,b'\x11'+p,True),s.addr[1])
MSG={1:'SCCRQ',2:'SCCRP',3:'SCCCN',4:'StopCCN',6:'HELLO',7:'OCRQ',10:'ICRQ',11:'ICRP',12:'ICCN',14:'CDN',15:'WEN',16:'SLI'}
def avp(t,v,m=1): return struct.pack('>HHH',m<<15|6+len(v),0,t)+v
class L2tp:
    def __init__(s,ike): s.ike=ike; s.log=ike.log; s.o=ike.o; s.tid=s.sid=0; s.mt,s.ms=7001,7002; s.ns=s.nr=0; s.ppp=None; s.port=1701; s.q=ike.quirks; s.nd=0
    def ctl(s,avps,sid=0,msg=None):
        b=(avp(0,struct.pack('>H',msg)) if msg else b'')+b''.join(avps); s.log('L2TP S>C %s'%(MSG.get(msg,msg) if msg else 'ZLB')); s.ike.out(struct.pack('>HHHHHH',0xc802,12+len(b),s.tid,sid,s.ns,s.nr)+b)
        if msg: s.ns=s.ns+1&0xffff
    def input(s,b):
        f=struct.unpack('>H',b[:2])[0]; i=2
        if f&0x4000: i+=2
        t,sid=struct.unpack('>HH',b[i:i+4]); i+=4
        if f&0x0800: ns,nr=struct.unpack('>HH',b[i:i+4]); i+=4
        if f&0x0200: i+=2+struct.unpack('>H',b[i:i+2])[0]
        if not f&0x8000:
            if not s.nd: s.log('L2TP data flags %04x to %d/%d %s'%(f,t,sid,b[i:i+8].hex()))
            s.nd+=1
            if s.ppp: s.ppp.input(b[i:])
            return
        b=b[i:]
        if not b: s.log('L2TP C>S ZLB ns %d nr %d'%(ns,nr)); return
        if ns!=s.nr: s.log('L2TP repeated ns %d'%ns); s.ctl([]); return
        s.nr=s.nr+1&0xffff; a=[]
        while b: l,v,ty=struct.unpack('>HHH',b[:6]); a.append((ty,b[6:l&1023],l>>14,v)); b=b[l&1023:]
        d={t:v for t,v,_,_ in a}; m=struct.unpack('>H',d[0])[0]; s.log('L2TP C>S %s to %d/%d ns %d nr %d flags %04x %s'%(MSG.get(m,m),t,sid,ns,nr,f,' '.join('%d%s:%s'%(x,'' if fl&2 else 'o',v.hex()) for x,v,fl,_ in a[1:])))
        if m==1: s.tid=struct.unpack('>H',d[9])[0]; s.ctl([avp(2,b'\1\0'),avp(3,bytes(4)),avp(7,b'lablns'),avp(9,struct.pack('>H',s.mt)),avp(10,struct.pack('>H',8))],msg=2) if 'nosccrp' not in s.q else s.ctl([avp(1,struct.pack('>HH',2,4)),avp(9,struct.pack('>H',s.mt))],msg=4)
        elif m==10:
            s.sid=struct.unpack('>H',d[14])[0]
            if 'nocall' in s.q: s.ctl([avp(1,struct.pack('>HH',4,0)),avp(14,struct.pack('>H',s.ms))],s.sid,14)
            else: s.ctl([avp(14,struct.pack('>H',s.ms))],s.sid,11)
        elif m==12:
            s.ctl([]); o=s.o; kw={k:o[k] for k in ('auth','addr') if k in o}
            if kw.get('auth')=='none': kw['auth']=None
            s.ppp=Ppp(lambda f:s.ike.out(struct.pack('>HHH',2,s.tid,s.sid)+b'\xff\x03'+f),None,s.log,fail=int(o.get('fail','0')),ipv6=o.get('ipv6','1')=='1',mppe=o.get('mppe')=='1',quirks=tuple(s.q),**kw); s.ike.srv.attach(s.ppp,True); s.ppp.start(); s.again()
            for w,f in (('requick',lambda:s.ike.requick()),('pfs',lambda:s.ike.requick(19)),('remain',lambda:s.ike.renew()),('dpd',lambda:s.ike.note(36136,b'\0\0\0\7')),('delike',lambda:s.ike.gone()),('delesp',lambda:s.ike.sealed([(12,struct.pack('>IBBH',1,3,4,1)+s.ike.kids[-1].spi_in)]))):
                if w in s.q: threading.Timer(2,f).start()
            if 'hello' in s.q: threading.Timer(2,lambda:s.ctl([],msg=6)).start()
            if 'cdn' in s.q: threading.Timer(2,lambda:s.ctl([avp(1,struct.pack('>HH',3,0)),avp(14,struct.pack('>H',s.ms))],s.sid,14)).start()
            if 'stop' in s.q: threading.Timer(2,lambda:s.ctl([avp(1,struct.pack('>HH',6,0)),avp(9,struct.pack('>H',s.mt))],msg=4)).start()
        else: s.ctl([])
        if m in (4,14): s.close()
    def again(s):   # the first packet can come before the client listens
        def f():
            if s.ppp and 0xc021 not in s.ppp.up:
                with s.ppp.lock: s.ppp.request(0xc021,s.ppp.mine[0xc021])
                s.again()
        threading.Timer(0.3,f).start()
    def close(s):
        if s.ppp: s.ike.srv.attach(s.ppp,False); s.ppp=None
