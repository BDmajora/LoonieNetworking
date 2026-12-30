#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     PPP server shared by all tunnels
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import os, struct, hashlib, hmac, time
from cryptography.hazmat.decrepit.ciphers.algorithms import TripleDES, ARC4
from cryptography.hazmat.primitives.ciphers import Cipher, modes
def md4(data):
    M=0xffffffff; rol=lambda x,n:((x<<n)|(x>>(32-n)))&M; n=len(data)*8
    data+=b'\x80'; data+=b'\0'*((56-len(data))%64)+struct.pack('<Q',n); s=[0x67452301,0xefcdab89,0x98badcfe,0x10325476]
    for o in range(0,len(data),64):
        X=struct.unpack('<16I',data[o:o+64]); a,b,c,d=s
        for f,k,order,sh in ((lambda x,y,z:(x&y)|(~x&z),0,range(16),(3,7,11,19)),(lambda x,y,z:(x&y)|(x&z)|(y&z),0x5a827999,(0,4,8,12,1,5,9,13,2,6,10,14,3,7,11,15),(3,5,9,13)),(lambda x,y,z:x^y^z,0x6ed9eba1,(0,8,4,12,2,10,6,14,1,9,5,13,3,11,7,15),(3,9,11,15))):
            for i,x in enumerate(order): a,b,c,d=d,rol((a+f(b,c,d)+X[x]+k)&M,sh[i%4]),b,c
        s=[(p+q)&M for p,q in zip(s,(a,b,c,d))]
    return struct.pack('<4I',*s)
def des(key7,data):
    v=int.from_bytes(key7,'big'); k=bytes((((v>>(49-7*i))&0x7f)<<1) for i in range(8)); return Cipher(TripleDES(k*3),modes.ECB()).encryptor().update(data)
sha1=lambda *a:hashlib.sha1(b''.join(a)).digest()
def nt_response(auth,peer,user,password):
    c=sha1(peer,auth,user.encode())[:8]; h=md4(password.encode('utf-16le'))+b'\0'*5; return b''.join(des(h[i:i+7],c) for i in (0,7,14))
def auth_response(password,ntr,peer,auth,user):
    hh=md4(md4(password.encode('utf-16le'))); d=sha1(hh,ntr,b'Magic server to client signing constant')
    return 'S='+sha1(d,sha1(peer,auth,user.encode())[:8],b'Pad to make it do more than one iteration').hex().upper()
def master_keys(password,ntr):
    mk=sha1(md4(md4(password.encode('utf-16le'))),ntr,b'This is the MPPE Master Key')[:16]
    s=b'On the client side, this is the send key; on the server side, it is the receive key.'; r=b'On the client side, this is the receive key; on the server side, it is the send key.'
    return tuple(sha1(mk,b'\0'*40,x,b'\xf2'*40)[:16] for x in (s,r))   # client send, client receive
class Mppe:
    def __init__(self,start): self.start=start; self.key=self.change(start,True); self.count=0; self.rc=self.new()
    def new(self): return Cipher(ARC4(self.key),None).encryptor()
    def change(self,key,first=False):
        k=sha1(self.start,b'\0'*40,key,b'\xf2'*40)[:16]
        return k if first else Cipher(ARC4(k),None).encryptor().update(k)
    def seal(self,data):
        self.key=self.change(self.key); e=Cipher(ARC4(self.key),None).encryptor(); o=struct.pack('>H',0x9000|self.count&0xfff)+e.update(data); self.count+=1; return o
    def open(self,data):
        n=struct.unpack('>H',data[:2])[0]&0xfff
        while True:   # stateless: the key changes before every packet, the first one too (RFC 3078, 7.3)
            now=self.count&0xfff; self.count+=1; self.key=self.change(self.key)
            if now==n: break
        return Cipher(ARC4(self.key),None).encryptor().update(data[2:])
P={0xc021:'LCP',0xc023:'PAP',0xc223:'CHAP',0x80fd:'CCP',0x8021:'IPCP',0x8057:'IPV6CP',0xc227:'EAP',0xc029:'CBCP'}; C={1:'conf-req',2:'conf-ack',3:'conf-nak',4:'conf-rej',5:'term-req',6:'term-ack',7:'code-rej',8:'proto-rej',9:'echo-req',10:'echo-rep',11:'discard',12:'ident',13:'time'}
def opts(b):
    o=[]
    while len(b)>=2 and b[1]>=2: o.append((b[0],b[2:b[1]])); b=b[b[1]:]
    return o
pack=lambda o:b''.join(bytes((t,len(v)+2))+v for t,v in o)
class Ppp:
    """send(frame) sends one PPP packet (protocol and data); deliver(ip packet) gets what the client sent"""
    def __init__(self,send,deliver,log,addr='10.77.0.2',local='10.77.0.1',dns=('10.77.0.1',),users={'vpnuser':'vpnpass'},auth='mschapv2',mppe=False,fail=0,ident=None,ipv6=True,quirks=()):
        self.__dict__.update(send_raw=send,deliver=deliver,log=log,addr=addr,local=local,dns=dns,users=users,auth=auth,mppe=mppe,fail=fail,ipv6=ipv6,quirks=quirks)
        self.id=0; self.up=set(); self.acked=set(); self.mine={}; self.magic=os.urandom(4); self.keys=None; self.authed=False; self.closed=False; self.challenge=os.urandom(16); self.t0=time.time(); self.tx=self.rx=None; self.on_auth=None; self.tries=0; self.lock=__import__('threading').RLock()
    def show(self,d,proto,b):
        c=b[0]; s=C.get(c,str(c)) if proto not in (0xc223,0xc023,0xc227) else 'code %d'%c
        body=' '.join('%d:%s'%(t,v.hex()) for t,v in opts(b[4:])) if c in (1,2,3,4) and proto not in (0xc223,0xc023,0xc227) else b[4:].hex()
        self.log('%7.3f %s %-6s %s id %d %s'%(time.time()-self.t0,d,P.get(proto,hex(proto)),s,b[1],body))
    def send(self,proto,code,ident,data=b''):
        b=struct.pack('>BBH',code,ident,len(data)+4)+data; self.show('S>C',proto,b); self.send_raw(struct.pack('>H',proto)+b)
    def request(self,proto,o): self.id=(self.id+1)&255; self.mine[proto]=o; self.send(proto,1,self.id,pack(o))
    def start(self):
        o=[(1,struct.pack('>H',1400))]
        if self.auth: o.append((3,{'mschapv2':b'\xc2\x23\x81','pap':b'\xc0\x23','eap':b'\xc2\x27','chap':b'\xc2\x23\x05'}[self.auth]))
        self.request(0xc021,o+[(5,self.magic)])
    def network(self):
        self.authed=True
        if self.on_auth: self.on_auth(self)
        self.request(0x80fd,[(18,struct.pack('>I',0x01000040))] if self.mppe else [])
        if 'noip' not in self.quirks: self.request(0x8021,[(3,bytes(map(int,self.local.split('.'))))])
        if self.ipv6: self.request(0x8057,[(1,b'\0\0\0\0\0\0\0\1')])
    def outgoing(self,ip):
        with self.lock:
            p=0x57 if ip[0]>>4==6 else 0x21; f=struct.pack('>H',p)+ip
            if (0x8057 if p==0x57 else 0x8021) not in self.up: return
            if self.mppe:
                if not self.tx: return
                f=b'\0\xfd'+self.tx.seal(f)
            self.send_raw(f)
    def input(self,f):
        with self.lock: self.input2(f)
    def input2(self,f):
        if f[:2]==b'\xff\x03': f=f[2:]
        if f[0]&1: f=b'\0'+f
        proto,b=struct.unpack('>H',f[:2])[0],f[2:]
        if proto==0xfd and self.rx: return self.input2(self.rx.open(b))
        if proto in (0x21,0x57): return self.deliver(b)
        if proto not in P or len(b)<4: self.log('C>S unknown proto %04x %s'%(proto,b[:40].hex())); self.id+=1; return self.send(0xc021,8,self.id&255,struct.pack('>H',proto)+b)
        self.show('C>S',proto,b); code,ident=b[0],b[1]; data=b[4:struct.unpack('>H',b[2:4])[0]]
        if proto==0xc223: return self.chap(code,ident,data)
        if proto==0xc023 and code==1:
            u=data[1:1+data[0]].decode(); p=data[2+data[0]:].decode(); ok=self.users.get(u)==p; self.send(proto,2 if ok else 3,ident,b'\0')
            return self.network() if ok and not self.authed else None
        if proto in (0xc227,0xc029): return
        if code==1:
            o=opts(data); rej=[]; nak=[]
            if proto==0xc021: rej=[x for x in o if x[0] not in (1,2,3,5,7,8)]
            elif proto==0x80fd:
                if self.mppe:
                    rej=[x for x in o if x[0]!=18]; nak=[(18,struct.pack('>I',0x01000040)) for t,v in o if t==18 and v!=struct.pack('>I',0x01000040)]
                else: self.id+=1; return self.send(0xc021,8,self.id&255,struct.pack('>H',proto)+b)
            elif proto==0x8021:
                want={3:self.addr,129:self.dns[0] if self.dns else None,131:self.dns[1] if len(self.dns)>1 else None}
                for t,v in o:
                    if not want.get(t): rej.append((t,v))
                    elif v!=bytes(map(int,want[t].split('.'))): nak.append((t,bytes(map(int,want[t].split('.')))))
            elif proto==0x8057:
                if not self.ipv6: self.id+=1; return self.send(0xc021,8,self.id&255,struct.pack('>H',proto)+b)
                rej=[x for x in o if x[0]!=1]
            if rej: return self.send(proto,4,ident,pack(rej))
            if nak: return self.send(proto,3,ident,pack(nak))
            self.send(proto,2,ident,data); self.acked.add(proto); return self.check(proto)
        if code==2: self.up.add(proto); return self.check(proto)
        if code==4: self.request(proto,[x for x in self.mine.get(proto,[]) if x[0] not in [t for t,_ in opts(data)]]); return
        if code==3:
            n=dict(opts(data)); self.tries+=1
            if self.tries<8: self.request(proto,[(t,n.get(t,v)) for t,v in self.mine.get(proto,[])])
            return
        if code==5: self.send(proto,6,ident); self.up.discard(proto); self.closed=self.closed or proto==0xc021; return
        if code==9: return self.send(proto,10,ident,self.magic+data[4:])
    def check(self,proto):
        if proto not in self.up or proto not in self.acked: return
        if proto==0xc021 and not self.authed:
            if self.auth=='mschapv2': self.id+=1; self.send(0xc223,1,self.id&255,b'\x10'+self.challenge+b'LAB')
            elif not self.auth: self.network()
        if proto==0x80fd and self.mppe and self.keys and not self.tx:
            self.rx=Mppe(self.keys[0]); self.tx=Mppe(self.keys[1])
    def chap(self,code,ident,data):
        if code!=2 or self.authed: return
        v=data[1:1+data[0]]; name=data[1+data[0]:].decode(); short=name.split('\\')[-1]; pw=self.users.get(short); peer,ntr=v[:16],v[24:48]
        self.log('        user %r flags %02x'%(name,v[48]))
        if pw is not None and not self.fail and nt_response(self.challenge,peer,short,pw)==ntr:
            self.keys=master_keys(pw,ntr); self.send(0xc223,3,ident,(auth_response(pw,ntr,peer,self.challenge,short)+' M=Welcome').encode()); return self.network()
        self.challenge2=os.urandom(16); self.send(0xc223,4,ident,('E=%d R=%d C=%s V=3 M=No'%(self.fail or 691,'retry' in self.quirks,self.challenge2.hex().upper())).encode())
if __name__=='__main__':
    assert md4(b'abc').hex()=='a448017aaf21d8525fc10ae87aa6729d'
    a=bytes.fromhex('5B5D7C7D7B3F2F3E3C2C602132262628'); p=bytes.fromhex('21402324255E262A28295F2B3A337C7E'); r=nt_response(a,p,'User','clientPass')
    assert r.hex().upper()=='82309ECD8D708B5EA08FAA3981CD83544233114A3D85D6DF' and auth_response('clientPass',r,p,a,'User')=='S=407A5589115FD0D6209F510FE9C04566932CDA56'
    s,c=master_keys('clientPass',r); assert c.hex().upper()=='8B7CDC149B993A1BA118CB153F56DCCB' and Mppe(c).key.hex().upper()=='405CB2247A7956E6E211007AE27B22D4'; print('ppp self-test ok')
