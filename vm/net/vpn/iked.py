#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     IKEv2 server
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# options: ikeauth=eap|cert, dh=<group> asks for that group, enc=/integ=/prf= numbers to insist on, frag=0, quirks: noprop, badauth, nots, nocp, silent, rekey, rekeyike, dpd, delete
import os, struct, hmac, hashlib, socket, select, threading, time, traceback
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES
import ppp
PL={33:'SA',34:'KE',35:'IDi',36:'IDr',37:'CERT',38:'CERTREQ',39:'AUTH',40:'Ni',41:'N',42:'D',43:'V',44:'TSi',45:'TSr',46:'SK',47:'CP',48:'EAP',53:'SKF'}
EX={34:'SA_INIT',35:'AUTH',36:'CREATE_CHILD',37:'INFORMATIONAL'}
P2=int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE65381FFFFFFFFFFFFFFFF',16)
P14=int('FFFFFFFFFFFFFFFFC90FDAA22168C234C4C6628B80DC1CD129024E088A67CC74020BBEA63B139B22514A08798E3404DDEF9519B3CD3A431B302B0A6DF25F14374FE1356D6D51C245E485B576625E7EC6F44C42E9A637ED6B0BFF5CB6F406B7EDEE386BFB5A899FA5AE9F24117C4B1FE649286651ECE45B3DC2007CB8A163BF0598DA48361C55D39A69163FA8FD24CF5F83655D23DCA3AD961C62F356208552BB9ED529077096966D670C354E4ABC9804F1746C08CA18217C32905E462E36CE3BE39E772C180E86039B2783A2EC07A28FB5C55DF06F4C52C9DE2BCBF6955817183995497CEA956AE515D2261898FA051015728E5A8AACAA68FFFFFFFFFFFFFFFF',16)
MODP={2:(P2,128),14:(P14,256)}; CURVE={19:ec.SECP256R1,20:ec.SECP384R1}
HASH={2:('sha1',20),5:('sha256',32),6:('sha384',48),7:('sha512',64)}; INT={2:('sha1',20,12),12:('sha256',32,16),13:('sha384',48,24),14:('sha512',64,32)}
def dh(g,peer):
    if g in MODP:
        p,n=MODP[g]; x=int.from_bytes(os.urandom(n),'big')%p; return pow(2,x,p).to_bytes(n,'big'),pow(int.from_bytes(peer,'big'),x,p).to_bytes(n,'big')
    k=ec.generate_private_key(CURVE[g]()); n=len(peer)//2; q=ec.EllipticCurvePublicNumbers(int.from_bytes(peer[:n],'big'),int.from_bytes(peer[n:],'big'),CURVE[g]()).public_key(); pn=k.public_key().public_numbers()
    return pn.x.to_bytes(n,'big')+pn.y.to_bytes(n,'big'),k.exchange(ec.ECDH(),q)
def dh2(g):
    if g in MODP: p,n=MODP[g]; x=int.from_bytes(os.urandom(n),'big')%p; return pow(2,x,p).to_bytes(n,'big'),lambda q:pow(int.from_bytes(q,'big'),x,p).to_bytes(n,'big')
    k=ec.generate_private_key(CURVE[g]()); n=(k.key_size+7)//8; pn=k.public_key().public_numbers()
    return pn.x.to_bytes(n,'big')+pn.y.to_bytes(n,'big'),lambda q:k.exchange(ec.ECDH(),ec.EllipticCurvePublicNumbers(int.from_bytes(q[:n],'big'),int.from_bytes(q[n:],'big'),CURVE[g]()).public_key())
def payloads(t,b):
    r=[]
    while t:
        n,c,l=struct.unpack('>BBH',b[:4]); r.append((t,b[4:l],n)); 
        if t in (46,53): break
        t=n; b=b[l:]
    return r
def build(ps):
    b=b''
    for i,(t,d) in enumerate(ps): b+=struct.pack('>BBH',ps[i+1][0] if i+1<len(ps) else 0,0,len(d)+4)+d
    return (ps[0][0] if ps else 0),b
def parse_sa(b):
    r=[]
    while b:
        last,_,l,num,proto,ss,nt=struct.unpack('>BBHBBBB',b[:8]); spi=b[8:8+ss]; q=b[8+ss:l]; ts=[]
        for _ in range(nt):
            _,_,tl,ty,_,i=struct.unpack('>BBHBBH',q[:8]); a=q[8:tl]; bits=struct.unpack('>H',a[2:4])[0] if len(a)>=4 and a[:2]==b'\x80\x0e' else 0; ts.append((ty,i,bits)); q=q[tl:]
        r.append((num,proto,spi,ts)); b=b[l:]
    return r
def make_sa(num,proto,spi,ts):
    b=b''
    for i,(ty,v,bits) in enumerate(ts): a=struct.pack('>HH',0x800e,bits) if bits else b''; b+=struct.pack('>BBHBBH',3 if i+1<len(ts) else 0,0,8+len(a),ty,0,v)+a
    return struct.pack('>BBHBBBB',0,0,8+len(spi)+len(b),num,proto,len(spi),len(ts))+spi+b
def show_sa(b): return ' | '.join('#%d proto %d spi %s: %s'%(n,p,s.hex() if len(s)<5 else len(s),' '.join('%d:%d%s'%(t,i,'/%d'%k if k else '') for t,i,k in ts)) for n,p,s,ts in parse_sa(b))
class Crypt:   # one direction of one SA
    def __init__(s,enc,bits,integ,ek,ak): s.enc,s.integ,s.ek,s.ak=enc,integ,ek,ak
    def seal(s,aad,plain,esp=False):
        if s.enc==20:
            iv=os.urandom(8); pad=s.pad(plain,4,esp); return iv+AESGCM(s.ek[:-4]).encrypt(s.ek[-4:]+iv,pad,aad)
        bs=16 if s.enc==12 else 8; iv=os.urandom(bs); a=algorithms.AES(s.ek) if s.enc==12 else TripleDES(s.ek); e=Cipher(a,modes.CBC(iv)).encryptor(); c=iv+e.update(s.pad(plain,bs,esp))+e.finalize()
        return c+hmac.new(s.ak,aad+c,INT[s.integ][0]).digest()[:INT[s.integ][2]]
    def pad(s,p,bs,esp):
        if esp: nh,p=p[0],p[1:]; n=-(len(p)+2)%bs; return p+bytes(range(1,n+1))+bytes((n,nh))
        n=-(len(p)+1)%bs; return p+b'\0'*n+bytes((n,))
    def open(s,aad,b,esp=False):
        if s.enc==20: p=AESGCM(s.ek[:-4]).decrypt(s.ek[-4:]+b[:8],b[8:],aad)
        else:
            t=INT[s.integ][2]; c,m=b[:-t],b[-t:]
            if hmac.new(s.ak,aad+c,INT[s.integ][0]).digest()[:t]!=m: raise ValueError('integrity')
            bs=16 if s.enc==12 else 8; a=algorithms.AES(s.ek) if s.enc==12 else TripleDES(s.ek); d=Cipher(a,modes.CBC(c[:bs])).decryptor(); p=d.update(c[bs:])
        if esp: return p[-1],p[:-2-p[-2]]
        return p[:-1-p[-1]]
    icv=property(lambda s:16 if s.enc==20 else INT[s.integ][2])
def keylen(enc,bits): return {12:bits//8,20:bits//8+4,3:24}[enc]
class Child:
    def __init__(s,ike,spi_out,ts,km_i,km_r):
        s.ike=ike; s.spi_out=spi_out; s.spi_in=os.urandom(4); s.t={t:(i,b) for t,i,b in ts}; s.seq=0; s.seen=0; enc,bits=s.t[1]; integ=s.t.get(3,(0,0))[0]; kl=keylen(enc,bits); al=INT[integ][1] if integ else 0
        s.need=2*(kl+al); s.mk=lambda km:(Crypt(enc,bits,integ,km[:kl],km[kl:kl+al]),Crypt(enc,bits,integ,km[kl+al:2*kl+al],km[2*kl+al:]))
class Ike:
    def __init__(s,srv,spi_i,addr): s.srv=srv; s.spi_i=spi_i; s.spi_r=os.urandom(8); s.addr=addr; s.last=-1; s.lastout=None; s.kids=[]; s.mid=0; s.frags={}; s.up=False; s.o={}; s.esp_out=None; s.replies={}; s.frag=False; s.t0=time.time(); s.dead=False
    def log(s,x): s.srv.log('%7.3f %s'%(time.time()-s.t0,x))
    def prf(s,k,*d): return hmac.new(k,b''.join(d),HASH[s.pid][0]).digest()
    def plus(s,k,seed,n):
        o=t=b''; i=1
        while len(o)<n: t=s.prf(k,t,seed,bytes((i,))); o+=t; i+=1
        return o[:n]
    def keys(s,skeyseed):
        n=HASH[s.pid][1]; al=INT[s.iid][1] if s.iid else 0; kl=keylen(s.eid,s.ebits); km=s.plus(skeyseed,s.ni+s.nr+s.spi_i+s.spi_r,3*n+2*al+2*kl); s.skd=km[:n]; km=km[n:]; ai,ar,km=km[:al],km[al:2*al],km[2*al:]; ei,er,km=km[:kl],km[kl:2*kl],km[2*kl:]; s.pi,s.pr=km[:n],km[n:]; s.cin=Crypt(s.eid,s.ebits,s.iid,ei,ai); s.cout=Crypt(s.eid,s.ebits,s.iid,er,ar)
    def head(s,first,ex,fl,mid,l): return s.spi_i+s.spi_r+struct.pack('>BBBBII',first,0x20,ex,fl|s.me,mid,l)
    def seal(s,ex,fl,mid,ps):
        first,b=build(ps); ov=s.ovh(len(b)); out=[]
        if s.frag and len(b)>1100:
            parts=[b[i:i+1000] for i in range(0,len(b),1000)]
            for i,x in enumerate(parts):
                l=28+8+s.ovh(len(x)); h=s.head(53,ex,fl,mid,l)+struct.pack('>BBHHH',first if i==0 else 0,0,l-28,i+1,len(parts)); out.append(h+s.cout.seal(h,x))
            return out
        l=28+4+ov; h=s.head(46,ex,fl,mid,l)+struct.pack('>BBH',first,0,l-28); return [h+s.cout.seal(h,b)]
    def ovh(s,n): bs={20:4,12:16,3:8}[s.eid]; iv=8 if s.eid in(20,3) else 16; return iv+n+(-(n+1)%bs)+1+s.cout.icv
    def send(s,pkts):
        for p in pkts: s.srv.tx(p,s.addr)
    def show(s,d,ex,mid,ps):
        def one(t,b):
            n=PL.get(t,str(t))
            if t==33: return 'SA{%s}'%show_sa(b)
            if t==34: return 'KE(%d,%d)'%(struct.unpack('>H',b[:2])[0],len(b)-4)
            if t==41: l=b[1]; return 'N(%d%s)'%(struct.unpack('>H',b[2:4])[0],':'+b[4+l:].hex()[:48] if len(b)>4+l else '')
            if t in(35,36): return '%s(%d,%s)'%(n,b[0],b[4:].hex()[:120])
            if t==39: return 'AUTH(%d,%d)'%(b[0],len(b)-4)
            if t in(44,45): return '%s(%s)'%(n,b.hex())
            if t in(37,): return 'CERT(%d,%d)'%(b[0],len(b))
            if t==38: return 'CERTREQ(%d,%d)'%(b[0],(len(b)-1)//20)
            return '%s(%s)'%(n,b.hex()[:160])
        s.log('%s %s %d %s'%(d,EX.get(ex,ex),mid,' '.join(one(t,b) for t,b,*_ in ps)))
    def pick(s,b,proto):
        for num,p,spi,ts in parse_sa(b):
            if p!=proto: continue
            r=[]
            for ty in sorted({t for t,_,_ in ts}):
                want=s.o.get({1:'enc',2:'prf',3:'integ',4:'dh'}.get(ty,'x')); c=[(t,i,k) for t,i,k in ts if t==ty and (i in {1:(12,20,3),2:HASH,3:INT,4:(2,14,19,20),5:(0,)}[ty]) and (want is None or proto==3 and ty!=1 or str(i)==want)]
                if not c: break
                if ty==1 and proto==3 and s.o.get('espgcm')=='1': c=sorted(c,key=lambda x:x[1]!=20)
                r.append(c[0])
            else: return num,spi,r
        return None
    def notify(s,t,d=b''): return (41,struct.pack('>BBH',0,0,t)+d)
    def init(s,raw,ps):
        s.o=dict(s.srv.raw()); q=s.o.get('quirks','').split(','); s.q=q; g={t:b for t,b,_ in reversed(ps)}; s.show('C>S',34,0,ps)
        if 'silent' in q: return
        pk=s.pick(g[33],1)
        if not pk or 'noprop' in q: s.log('no proposal'); s.srv.tx(s.plain([s.notify(14)]),s.addr); s.dead=True; return
        num,_,ts=pk; t={a:(i,k) for a,i,k in ts}; grp=t[4][0]; kg=struct.unpack('>H',g[34][:2])[0]
        if kg!=grp: s.log('asks for group %d instead of %d'%(grp,kg)); s.srv.tx(s.plain([s.notify(17,struct.pack('>H',grp))]),s.addr); s.dead=True; return
        s.eid,s.ebits=t[1]; s.pid=t[2][0]; s.iid=t.get(3,(0,0))[0]; pub,sec=dh(grp,g[34][4:]); s.ni=g[40]; s.nr=os.urandom(32); s.keys(s.prf(s.ni+s.nr,sec)); s.raw_i=raw
        sa=os.urandom(4); nat=lambda ip,port:hashlib.sha1(s.spi_i+s.spi_r+socket.inet_aton(ip)+struct.pack('>H',port)).digest()
        r=[(33,make_sa(num,1,b'',ts)),(34,struct.pack('>HH',grp,0)+pub),(40,s.nr),s.notify(16388,nat('9.9.9.9',1)),s.notify(16389,nat('8.8.8.8',1))]; s.frag=s.o.get('frag','1')=='1' and any(x[0]==41 and x[1][2:4]==struct.pack('>H',16430) for x in ps)
        if s.frag: r.append(s.notify(16430))
        if s.o.get('ikeauth')=='cert': r.append((38,b'\4'+s.srv.cahash)); r.append(s.notify(16431,b'\0\2')) if s.o.get('sig')=='14' else None
        s.show('S>C',34,0,r); s.raw_r=s.plain(r); s.srv.tx(s.raw_r,s.addr); s.lastout=[s.raw_r]; s.last=0
    def plain(s,ps): f,b=build(ps); return s.head(f,34,0x20,0,28+len(b))+b
    def input(s,raw,addr):
        first,ver,ex,fl,mid,l=struct.unpack('>BBBBII',raw[16:28]); s.addr=addr
        if ex==34:
            if s.last==0: s.send(s.lastout); s.log('retransmitted init')
            else: s.init(raw,payloads(first,raw[28:]))
            return
        if mid==s.last and not fl&0x20: s.log('retransmission of %d'%mid); s.send(s.lastout or []); return
        t,b,n=payloads(first,raw[28:])[0]
        if t==53:
            i,c=struct.unpack('>HH',b[:4]); x=s.cin.open(raw[:36],raw[36:]); f=s.frags.setdefault((mid,fl&0x20),{}); f[i]=(n,x)
            if len(f)<c: return
            n=f[1][0]; x=b''.join(f[k][1] for k in range(1,c+1)); s.frags.pop((mid,fl&0x20)); s.log('(%d fragments)'%c)
        elif t==46: x=s.cin.open(raw[:32],raw[32:])
        else: s.log('clear payload in exchange %d'%ex); return
        ps=payloads(n,x); s.show('C>S',ex,mid,ps)
        if fl&0x20: return s.answer(ex,mid,ps)
        s.last=mid; r=getattr(s,{35:'auth',36:'child',37:'info'}[ex])(ps)
        if r is None: return
        s.show('S>C',ex,mid,r); s.lastout=s.seal(ex,0x20,mid,r); s.send(s.lastout)
        if s.after: f,s.after=s.after,None; f()
    after=None; me=0
    def octets(s): return s.raw_r+s.ni+s.prf(s.pr,s.idr)
    def psk(s,key,who):
        d=s.raw_i+s.nr+s.prf(s.pi,s.idi) if who=='i' else s.octets(); return s.prf(s.prf(key,b'Key Pad for IKEv2'),d)
    def sign(s):
        k=s.o.get('sig','1'); K,der=(s.srv.eckey,s.srv.ecder) if k.startswith('ec') else (s.srv.key,s.srv.der); o=s.octets(); H=bytes.fromhex
        if k=='1': return b'\1\0\0\0'+K.sign(o,padding.PKCS1v15(),hashes.SHA1()),der
        if k=='14': a=H('300d06092a864886f70d01010b0500'); g=K.sign(o,padding.PKCS1v15(),hashes.SHA256())
        if k=='pss': a=H('304106092a864886f70d01010a3034a00f300d06096086480165030402010500a11c301a06092a864886f70d010108300d06096086480165030402010500a203020120'); g=K.sign(o,padding.PSS(padding.MGF1(hashes.SHA256()),32),hashes.SHA256())
        if k=='ec14': a=H('300a06082a8648ce3d040302'); g=K.sign(o,ec.ECDSA(hashes.SHA256()))
        if k=='ec9':
            from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature; x,y=decode_dss_signature(K.sign(o,ec.ECDSA(hashes.SHA256()))); return b'\x09\0\0\0'+x.to_bytes(32,'big')+y.to_bytes(32,'big'),der
        return b'\x0e\0\0\0'+bytes((len(a),))+a+g,der
    def auth(s,ps):
        g={t:b for t,b,_ in reversed(ps)}; nts=[struct.unpack('>H',b[2:4])[0] for t,b,_ in ps if t==41]
        if 35 in g and not hasattr(s,'idi'):
            s.idi=g[35]; s.req=g; s.idr=b'\x02\0\0\0'+b'vpn.lab.test' if s.o.get('id')!='der' else b'\x09\0\0\0'+s.srv.cert.subject.public_bytes(); sig,der=s.sign()
            if 'badauth' in s.q: sig=sig[:-8]+bytes(8)
            r=[(36,s.idr),(37,b'\4'+der),(39,sig)]
            if 39 in g:
                ok=False
                try: c=x509.load_der_x509_certificate(g[37][1:]); sg=g[39]; m14=sg[0]==14; c.public_key().verify(sg[5+sg[4]:] if m14 else sg[4:],s.raw_i+s.nr+s.prf(s.pi,s.idi),padding.PKCS1v15(),hashes.SHA256() if m14 else hashes.SHA1()); c.verify_directly_issued_by(s.srv.ca); ok=True; s.log('client certificate %s'%c.subject.rfc4514_string())
                except Exception as e: s.log('client AUTH: %r'%e)
                return r+s.finish(g) if ok else [s.notify(24)]
            s.eapid=1; return r+[(48,struct.pack('>BBHB',1,1,5,1))]
        if 48 in g:
            e=g[48]; s.eapid=e[1]+1
            if e[0]==2 and e[4]==1: s.log('EAP identity %r'%e[5:]); s.chal=os.urandom(16); return [s.ms(1,1,b'\x10'+s.chal+b'LAB')]
            if e[4]==3: s.log('EAP nak %s'%e[5:].hex()); return [(48,struct.pack('>BBH',4,e[1],4))]
            if e[4]==26 and e[5]==2:
                v=e[9]; r=e[10:10+v]; name=e[10+v:].decode('latin1'); u=name.split('\\')[-1]; pw={'vpnuser':'vpnpass'}.get(u); fail=int(s.o.get('fail','0')); s.log('EAP user %r'%name)
                if pw is None or fail or ppp.nt_response(s.chal,r[:16],u,pw)!=r[24:48]: s.bad=True; return [s.ms(4,1,('E=%d R=0 C=%s V=3 M=No'%(fail or 691,os.urandom(16).hex().upper())).encode())]
                a,b=ppp.master_keys(pw,r[24:48]); s.msk=a+b+bytes(32); return [s.ms(3,1,ppp.auth_response(pw,r[24:48],r[:16],s.chal,u).encode()+b' M=Welcome')]
            if e[4]==26 and e[5]==3: return [(48,struct.pack('>BBH',3,e[1],4))]
            if e[4]==26 and e[5]==4: s.dead=True; return [(48,struct.pack('>BBH',4,e[1],4))]
        if 39 in g:
            ok=g[39][4:]==s.psk(s.msk,'i'); s.log('AUTH of the key %s'%ok)
            if not ok: return [s.notify(24)]
            return [(39,b'\2\0\0\0'+s.psk(s.msk,'r'))]+s.finish(s.req)
        return [s.notify(7)]
    def ms(s,op,mid,b):
        mid=s.msid=s.eapid if op==1 else s.msid; return (48,struct.pack('>BBHBBBH',1,s.eapid,len(b)+9,26,op,mid,len(b)+4)+b)
    def finish(s,g):
        r=[]
        if 47 in g and 'nocp' not in s.q:
            a=lambda t,b:struct.pack('>HH',t,len(b))+b; o=s.o; c=a(1,socket.inet_aton(o.get('addr','10.77.0.2')))
            if o.get('mask'): c+=a(2,socket.inet_aton(o['mask']))
            for d in o.get('dns','10.77.0.1').split(','): c+=a(3,socket.inet_aton(d)) if d else b''
            if o.get('ipv6','1')=='1': c+=a(8,socket.inet_pton(socket.AF_INET6,'fd77::2')+b'\x40')+a(10,socket.inet_pton(socket.AF_INET6,'fd77::1'))
            r.append((47,b'\2\0\0\0'+c))
        pk=s.pick(g[33],3)
        if not pk or 'nots' in s.q: return r+[s.notify(38 if pk else 14)]
        num,spi,ts=pk; k=Child(s,spi,ts,0,0); km=s.plus(s.skd,s.ni+s.nr,k.need); s.use(k,km,True); s.up=True; s.srv.attach(s,True); s.after=s.later; r+=[(33,make_sa(num,3,k.spi_in,ts))]
        t4=b'\x07\0\0\x10\0\0\xff\xff'; a4=socket.inet_aton(s.o.get('addr','10.77.0.2')); v6=s.o.get('ipv6','1')=='1'; n6=socket.inet_pton(socket.AF_INET6,'fd77::2')
        r.append((44,struct.pack('>BBH',2 if v6 else 1,0,0)+t4+a4+a4+(b'\x08\0\0\x28\0\0\xff\xff'+n6+n6 if v6 else b''))); r.append((45,struct.pack('>BBH',2 if v6 else 1,0,0)+t4+bytes(4)+b'\xff'*4+(b'\x08\0\0\x28\0\0\xff\xff'+bytes(16)+b'\xff'*16 if v6 else b'')))
        if s.o.get('mobike','1')=='1': r.append(s.notify(16396))
        return r
    def later(s):
        def run():
            time.sleep(1)
            if 'rekey' in s.q: s.start_rekey()
            if 'rekeyike' in s.q: s.start_ike()
            if 'dpd' in s.q: s.ask(37,[])
            if 'delete' in s.q: s.ask(37,[(42,struct.pack('>BBH',1,0,0))])
            if 'delchild' in s.q: s.ask(37,[(42,struct.pack('>BBH',3,4,1)+s.kids[0].spi_in)])
        if set(s.q)&{'rekey','rekeyike','dpd','delete','delchild'}: threading.Thread(target=run,daemon=True).start()
    def ask(s,ex,ps): s.show('S>C',ex,s.mid,ps); s.replies[s.mid]=ps; s.send(s.seal(ex,0,s.mid,ps)); s.mid+=1
    def start_ike(s):
        ts=[(1,s.eid,s.ebits),(2,s.pid,0)]+([(3,s.iid,0)] if s.iid else [])+[(4,int(s.o.get('dh','14')),0)]; pub,f=dh2(ts[-1][1]); s.pike=(os.urandom(8),os.urandom(32),f); s.ask(36,[(33,make_sa(1,1,s.pike[0],ts)),(40,s.pike[1]),(34,struct.pack('>HH',ts[-1][1],0)+pub)])
    def start_rekey(s):
        old=s.kids[-1]; ts=[(t,i,b) for t,(i,b) in sorted(old.t.items()) if t!=4]; ke=[]; s.pf=None
        if 'pfs' in s.q: pub,s.pf=dh2(14); ts.insert(-1,(4,14,0)); ke=[(34,struct.pack('>HH',14,0)+pub)]
        k=Child(s,None,ts,0,0); s.pend=(k,os.urandom(32),ts); v6=s.o.get('ipv6','1')=='1'
        s.ask(36,[(41,struct.pack('>BBH',3,4,16393)+old.spi_in),(33,make_sa(1,3,k.spi_in,ts)),(40,s.pend[1])]+ke+[(44,b'\1\0\0\0\x07\0\0\x10\0\0\xff\xff'+bytes(4)+b'\xff'*4),(45,b'\1\0\0\0\x07\0\0\x10\0\0\xff\xff'+bytes(4)+b'\xff'*4)])
    def answer(s,ex,mid,ps):
        g={t:b for t,b,_ in reversed(ps)}
        if ex==36 and 33 in g and getattr(s,'pike',None):
            spi,ni,f=s.pike; s.pike=None; n=Ike(s.srv,spi,s.addr); n.spi_r=parse_sa(g[33])[0][2]; n.me=8; n.o,n.q=s.o,[]; n.eid,n.ebits,n.pid,n.iid=s.eid,s.ebits,s.pid,s.iid; n.ni=ni; n.nr=g[40]; n.keys(s.prf(s.skd,f(g[34][4:]),n.ni,n.nr)); n.cin,n.cout=n.cout,n.cin; n.kids=s.kids; n.frag=s.frag; n.up=True; s.srv.ikes[spi]=n
            for k in s.kids: k.ike=n
            s.srv.attach(s,False); s.srv.attach(n,True); s.up=False; n.log('IKE SA rekeyed by the server'); s.ask(37,[(42,b'\1\0\0\0')]); n.ask(37,[]); return
        if ex==36 and 33 in g and getattr(s,'pend',None):
            k,n,ts=s.pend; s.pend=None; k.spi_out=parse_sa(g[33])[0][2]; old=s.kids[-1]; s.use(k,s.plus(s.skd,(s.pf(g[34][4:]) if s.pf else b'')+n+g[40],k.need),False); s.log('rekeyed'); s.ask(37,[(42,struct.pack('>BBH',3,4,1)+old.spi_in)])
    def use(s,k,km,client_first):
        a,b=k.mk(km); k.cin,k.cout=(a,b) if client_first else (b,a); s.kids.append(k); s.srv.spis[k.spi_in]=k; s.log('ESP %s in %s out %s'%(k.t,k.spi_in.hex(),k.spi_out.hex()))
    def child(s,ps):
        g={t:b for t,b,_ in reversed(ps)}; sa=parse_sa(g[33])[0]
        if sa[1]==1:   # new IKE SA
            num,spi,ts=s.pick(g[33],1); t={a:(i,k) for a,i,k in ts}; pub,sec=dh(t[4][0],g[34][4:]); n=Ike(s.srv,spi,s.addr); n.o,n.q=s.o,[]; n.eid,n.ebits=t[1]; n.pid=t[2][0]; n.iid=t.get(3,(0,0))[0]; n.ni=g[40]; n.nr=os.urandom(32); n.keys(s.prf(s.skd,sec,n.ni,n.nr)); n.kids=s.kids; n.frag=s.frag; n.up=True; n.last=-1; s.srv.ikes[n.spi_i]=n
            for k in s.kids: k.ike=n
            s.srv.attach(s,False); s.srv.attach(n,True); s.log('IKE SA rekeyed by the client'); return [(33,make_sa(num,1,n.spi_r,ts)),(40,n.nr),(34,struct.pack('>HH',t[4][0],0)+pub)]
        pk=s.pick(g[33],3); num,spi,ts=pk; nr=os.urandom(32); sec=b''; r=[]
        if 34 in g: pub,sec=dh(struct.unpack('>H',g[34][:2])[0],g[34][4:]); r=[(34,g[34][:4]+pub)]
        k=Child(s,spi,ts,0,0); s.use(k,s.plus(s.skd,sec+g[40]+nr,k.need),True); s.log('child rekeyed by the client'); return [(33,make_sa(num,3,k.spi_in,ts)),(40,nr)]+r+[(44,g[44]),(45,g[45])]
    def info(s,ps):
        r=[]
        for t,b,_ in ps:
            if t==42 and b[0]==1: s.close(); 
            if t==42 and b[0]==3:
                for i in range(4,len(b),4):
                    for k in list(s.kids):
                        if k.spi_out==b[i:i+4]: s.kids.remove(k); s.srv.spis.pop(k.spi_in,None); r.append((42,struct.pack('>BBH',3,4,1)+k.spi_in))
            if t==41 and struct.unpack('>H',b[2:4])[0]==16400: s.log('MOBIKE: now at %s'%(s.addr,)); r+=[s.notify(16388,os.urandom(20)),s.notify(16389,os.urandom(20))]
            if t==41 and struct.unpack('>H',b[2:4])[0]==16401: r.append((41,b))
        return r
    def close(s):
        if not s.dead: s.dead=True; s.log('IKE SA deleted'); s.up and s.srv.attach(s,False)
    def outgoing(s,ip):
        if not s.kids: return
        k=s.kids[-1]; k.seq+=1; h=k.spi_out+struct.pack('>I',k.seq); s.srv.natt.sendto(h+k.cout.seal(h,bytes((4 if ip[0]>>4==4 else 41,))+ip,True),s.addr[1])
class Server:
    def __init__(s,ike,natt,log,attach,options,H,crt):
        s.ike,s.natt,s.log,s.attach,s.ikes,s.spis=ike,natt,log,attach,{},{}; s.v1={}; s.cert=x509.load_pem_x509_certificate(open(f'{H}/{crt}.crt','rb').read()); s.der=s.cert.public_bytes(serialization.Encoding.DER); s.key=serialization.load_pem_private_key(open(f'{H}/{crt}.key','rb').read(),None); s.ecder=x509.load_pem_x509_certificate(open(f'{H}/ec.crt','rb').read()).public_bytes(serialization.Encoding.DER); s.eckey=serialization.load_pem_private_key(open(f'{H}/ec.key','rb').read(),None); ca=s.ca=x509.load_pem_x509_certificate(open(f'{H}/ca.crt','rb').read()); s.cahash=hashlib.sha1(ca.public_key().public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)).digest(); s.raw=options
    def tx(s,p,a): sock,addr=a; sock.sendto((b'\0\0\0\0' if sock is s.natt else b'')+p,addr)
    def run(s):
        while True:
            for sock in select.select([s.ike,s.natt],[],[])[0]:
                b,a=sock.recvfrom(65536)
                try: s.packet(sock,b,a)
                except Exception: s.log(traceback.format_exc())
    def packet(s,sock,b,a):
        if sock is s.natt:
            if b==b'\xff': return
            if b[:4]!=b'\0\0\0\0':
                k=s.spis.get(b[:4])
                if not k: s.log('ESP for unknown SPI %s'%b[:4].hex()); return
                nh,ip=k.cin.open(b[:8],b[8:],True); 
                if getattr(k,'v1',False): k.ike.addr=(sock,a); return k.ike.esp(nh,ip,k)
                if not k.seen: k.ike.log('first ESP packet, next header %d'%nh)
                k.seen+=1; k.ike.addr=(sock,a)
                if ip: k.ike.deliver(ip)
                return
            b=b[4:]
        if b[17]>>4==1:
            import ikev1d; i=s.v1.get(b[:8])
            if not i or i.dead and b[8:16]==bytes(8): s.log('--- IKEv1 from %s port %d'%(a,sock.getsockname()[1])); i=s.v1[b[:8]]=ikev1d.Ike1(s,b[:8],(sock,a))
            return i.input(b,(sock,a))
        i=s.ikes.get(b[:8])
        if not i or i.dead and b[18]==34 and b[8:16]==bytes(8): s.log('--- IKE from %s port %d'%(a,sock.getsockname()[1])); i=s.ikes[b[:8]]=Ike(s,b[:8],(sock,a))
        i.input(b,(sock,a))
def start(ike,natt,log,attach,options,H,crt): threading.Thread(target=Server(ike,natt,log,attach,options,H,crt).run,daemon=True).start()
