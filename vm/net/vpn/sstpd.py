#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     SSTP server
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import struct, os, hashlib, hmac, threading, time
from ppp import Ppp
def attr(i,v): return struct.pack('>BBH',0,i,len(v)+4)+v
def ctl(t,*a): b=struct.pack('>HH',t,len(a))+b''.join(a); return struct.pack('>BBH',0x10,1,len(b)+4)+b
N={1:'connect-request',2:'connect-ack',3:'connect-nak',4:'connected',5:'abort',6:'disconnect',7:'disconnect-ack',8:'echo-request',9:'echo-response'}
class Sstp:
    def __init__(self,sock,certs,log,attach,**ppp): self.s=sock; self.certs=certs; self.log=log; self.attach=attach; self.opt=ppp; self.wl=threading.Lock(); self.nonce=os.urandom(32); self.hlak=b'\0'*32; self.quirks=ppp.get('quirks',())
    def write(self,b):
        with self.wl: self.s.sendall(b)
    def read(self,n):
        b=b''
        while len(b)<n:
            x=self.s.recv(n-len(b))
            if not x: raise EOFError
            b+=x
        return b
    def run(self):
        h=b''
        while b'\r\n\r\n' not in h: h+=self.read(1)
        self.log('HTTP request:\n'+h.decode('latin1').strip()); r=self.opt.get('http')
        if r: self.write(('HTTP/1.1 %s\r\nContent-Length: 0\r\nServer: Microsoft-HTTPAPI/2.0\r\n\r\n'%r).encode()); return
        self.write(b'HTTP/1.1 200 OK\r\nContent-Length: 18446744073709551615\r\nServer: Microsoft-HTTPAPI/2.0\r\nDate: '+time.strftime('%a, %d %b %Y %H:%M:%S GMT',time.gmtime()).encode()+b'\r\n\r\n')
        p=None; o={k:v for k,v in self.opt.items() if k!='http'}
        try:
            while True:
                v,c,l=struct.unpack('>BBH',self.read(4)); l&=0xfff; b=self.read(l-4)
                if not c:
                    if p: p.input(b)
                    continue
                t,n=struct.unpack('>HH',b[:4]); self.log('SSTP C>S %s %s'%(N.get(t,t),b[2:].hex()))
                if t==1:
                    if 'sstpnak' in self.quirks: self.write(ctl(3,attr(2,b'\0\0\0\1\0\0\0\4\0\1'))); continue
                    self.write(ctl(2,attr(4,b'\0\0\0'+(b'\2' if 'sha256' in self.quirks or 'sha1' not in self.quirks else b'\1')+self.nonce)))
                    p=Ppp(lambda f:self.write(struct.pack('>BBH',0x10,0,len(f)+6)+b'\xff\x03'+f),None,self.log,**o); self.p=p; self.attach(p); p.start()
                elif t==4: self.bind(b)
                elif t==6: self.write(ctl(7)); return
                elif t==5: self.write(ctl(5)); return
                elif t==8: self.write(ctl(9))
        finally:
            if p: self.attach(p,False)
    def bind(self,b):
        a=b[8:]; kind=a[3]; nonce=a[4:36]; ch=a[36:68]; mac=a[68:100]; k=self.p.keys; hl=(k[0]+k[1]) if k else b'\0'*32
        H=hashlib.sha256 if kind==2 else hashlib.sha1; size=H().digest_size
        cmk=hmac.new(hl,b'SSTP inner method derived CMK'+struct.pack('<H',size)+b'\1',H).digest()[:size]
        msg=struct.pack('>BBH',0x10,1,len(b)+4)+b[:4+4+4+32+32]+b'\0'*(len(b)-76); good=hmac.new(cmk,msg,H).digest()
        self.log('SSTP binding hash %d nonce %s cert %s mac %s'%(kind,nonce==self.nonce,ch[:size]==H(self.certs).digest(),mac[:size]==good))
