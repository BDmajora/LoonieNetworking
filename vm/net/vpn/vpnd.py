#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Start all VPN servers and take options while they run
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# vpnd.py <log> [key=value ...]   10.0.2.2:8443 SSTP seen from the VM
import os, sys, socket, ssl, struct, threading, subprocess, fcntl, time, select, traceback
H=os.path.dirname(os.path.abspath(__file__)); sys.path.insert(0,H); T0=time.time()
opt=dict(a.split('=',1) for a in sys.argv[2:]); out=open(sys.argv[1],'w',buffering=1); ll=threading.Lock()
def log(s):
    with ll: out.write('%8.3f %s\n'%(time.time()-T0,s))
def sh(c): return subprocess.run(c,shell=True,check=True,capture_output=True,text=True).stdout
crt=opt.get('cert','lab')
if not os.path.exists(H+'/ca.crt'):
    sh(f'cd {H} && openssl req -x509 -newkey rsa:2048 -nodes -keyout ca.key -out ca.crt -days 3000 -subj "/CN=LiberNT VPN Lab Root" -addext basicConstraints=critical,CA:true -addext keyUsage=critical,keyCertSign,cRLSign')
for name,cn,eku in (('lab','vpn.lab.test','serverAuth,1.3.6.1.5.5.8.2.2'),('other','other.lab.test','serverAuth')):
    if not os.path.exists(f'{H}/{name}.crt'):
        san=f'DNS:{cn}'+(',IP:10.0.2.2' if name=='lab' else '')
        sh(f'cd {H} && openssl req -newkey rsa:2048 -nodes -keyout {name}.key -out {name}.csr -subj "/CN={cn}" && printf "basicConstraints=CA:false\\nextendedKeyUsage={eku}\\nsubjectAltName={san}\\nkeyUsage=digitalSignature,keyEncipherment\\n" > {name}.ext && openssl x509 -req -in {name}.csr -CA ca.crt -CAkey ca.key -CAcreateserial -days 3000 -out {name}.crt -extfile {name}.ext')
def tcp(port):
    s=socket.socket(); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('0.0.0.0',port)); s.listen(20); return s
def udp(port,ip='0.0.0.0'):
    s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind((ip,port)); return s
tls=tcp(int(opt.get('sstp',8443))); done=tcp(8492)
extra={}
if 'ike' in opt: extra={'ike':udp(int(opt['ike'])),'natt':udp(int(opt['natt']))}
if 'pptp' in opt:
    g=socket.socket(socket.AF_INET,socket.SOCK_RAW,47); g.setsockopt(socket.SOL_SOCKET,socket.SO_RCVBUF,4<<20); d=udp(67); d.setsockopt(socket.SOL_SOCKET,socket.SO_BROADCAST,1); d.setsockopt(socket.SOL_SOCKET,25,b'tap0\0'); extra.update(gre=g,dhcp=d,tcp1723=tcp(1723),tls443=tcp(443))
uid,gid=os.getuid(),os.getgid(); os.unshare(os.CLONE_NEWUSER|os.CLONE_NEWNET)
open('/proc/self/setgroups','w').write('deny'); open('/proc/self/uid_map','w').write(f'0 {uid} 1'); open('/proc/self/gid_map','w').write(f'0 {gid} 1')
tun=os.open('/dev/net/tun',os.O_RDWR); fcntl.ioctl(tun,0x400454ca,struct.pack('16sH22x',b'tun0',0x1001))
sh('ip link set lo up; ip addr add 10.77.0.1/24 dev tun0; ip link set tun0 up mtu 1400; ip addr add 10.88.0.1/32 dev lo; sysctl -qw net.ipv6.conf.all.accept_dad=0 net.ipv6.conf.default.accept_dad=0; ip -6 addr add fd77::1/64 dev tun0 nodad; ip -6 addr add fe80::1/64 dev tun0 nodad 2>/dev/null || true')
peers={}; ptr=[None]
def deliver(ip):
    try: os.write(tun,ip)
    except OSError as e: log('tun write: %s %s'%(e,ip[:20].hex()))
    if ip[0]>>4==6 and ip[6]==58 and len(ip)>40 and ip[40]==133 and opt.get('ra','1')=='1':   # router solicitation
        ra(ip[8:24])
def ck(b):
    b+=b'\0'*(len(b)&1); s=sum(struct.unpack('>%dH'%(len(b)//2),b)); s=(s>>16)+(s&0xffff); s+=s>>16; return ~s&0xffff
def ra(dst):
    src=socket.inet_pton(socket.AF_INET6,'fe80::1'); d=socket.inet_pton(socket.AF_INET6,'ff02::1'); b=struct.pack('>BBHBBHII',134,0,0,64,0,1800,0,0)+struct.pack('>BBBBIII',3,4,64,0x40,86400,14400,0)+socket.inet_pton(socket.AF_INET6,'fd77::')
    c=ck(src+d+struct.pack('>II',len(b),58)+b); b=b[:2]+struct.pack('>H',c)+b[4:]; pkt=struct.pack('>IHBB',0x60000000,len(b),58,255)+src+d+b; [p.outgoing(pkt) for p in list(peers.values())]; log('router advertisement sent')
def attach(p,on=True):
    p.deliver=deliver
    if on: peers[id(p)]=p
    else: peers.pop(id(p),None); log('session ended')
def pump():
    while True:
        ip=os.read(tun,2000)
        for p in list(peers.values()):
            try: p.outgoing(ip)
            except Exception as e: log('peer send: %r'%e)
def serve(s,f):
    def loop():
        while True:
            c,a=s.accept()
            def one(c=c,a=a):
                try: f(c,a)
                except (EOFError,OSError,ssl.SSLError) as e: log('%s: %r'%(f.__name__,e))
                except Exception: log(traceback.format_exc())
                finally: c.close()
            threading.Thread(target=one,daemon=True).start()
    threading.Thread(target=loop,daemon=True).start()
def echo(c,a):
    log('inner echo from %s'%(a[0],))
    while (b:=c.recv(65536)): c.sendall(b)
def sink(c,a):
    n=0; t=time.time()
    while (b:=c.recv(1<<20)): n+=len(b)
    log('inner sink %d bytes %.1f Mbit/s'%(n,n*8e-6/(time.time()-t)))
def source(c,a):
    n=int(opt.get('bulk',20))<<20; t=time.time(); b=b'x'*65536
    for _ in range(n>>16): c.sendall(b)
    c.shutdown(1); c.recv(1); log('inner source %d bytes %.1f Mbit/s'%(n,n*8e-6/(time.time()-t)))
def http(c,a): c.recv(4096); c.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: 6\r\nConnection: close\r\n\r\ninside'); log('inner http from %s'%(a[0],))
def dns():
    s=socket.socket(socket.AF_INET6,socket.SOCK_DGRAM); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); s.bind(('::',53))
    while True:
        q,a=s.recvfrom(2000); i=12; n=[]
        while q[i]: n.append(q[i+1:i+1+q[i]].decode('latin1')); i+=q[i]+1
        t=struct.unpack('>H',q[i+1:i+3])[0]; name='.'.join(n).lower(); ans=b''
        if t==1: ans=b'\xc0\x0c\0\1\0\1\0\0\0\x05\0\4'+socket.inet_aton('10.88.0.1' if name.startswith('far') else '10.77.0.1')
        if t==28: ans=b'\xc0\x0c\0\x1c\0\1\0\0\0\x05\0\x10'+socket.inet_pton(socket.AF_INET6,'fd77::1')
        log('inner dns %s type %d from %s'%(name,t,a[0])); s.sendto(q[:2]+b'\x81\x80\0\1'+struct.pack('>H',ans!=b'')+b'\0\0\0\0'+q[12:i+5]+ans,a)
threading.Thread(target=pump,daemon=True).start(); threading.Thread(target=dns,daemon=True).start()
def inner(p): s=socket.socket(socket.AF_INET6); s.setsockopt(socket.IPPROTO_IPV6,socket.IPV6_V6ONLY,0); s.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1); s.bind(('::',p)); s.listen(20); return s
for p,f in ((7,echo),(9,sink),(19,source),(80,http)): serve(inner(p),f)
from sstpd import Sstp
ctx=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.load_cert_chain(f'{H}/{crt}.crt',f'{H}/{crt}.key'); der=ssl.PEM_cert_to_DER_cert(open(f'{H}/{crt}.crt').read()); ctx.set_alpn_protocols(['http/1.1'])
def options():
    o=dict(opt); r={}
    if os.path.exists(sys.argv[1]+'.opt'): o.update(a.split('=',1) for a in open(sys.argv[1]+'.opt').read().split())
    for k in ('auth','addr','http'): r.update({k:o[k].replace('_',' ')} if k in o else {})
    if o.get('auth')=='none': r['auth']=None
    if 'fail' in o: r['fail']=int(o['fail'])
    if 'dns' in o: r['dns']=tuple(x for x in o['dns'].split(',') if x)
    r['ipv6']=o.get('ipv6','1')=='1'; r['mppe']=o.get('mppe')=='1'; r['quirks']=tuple(o.get('quirks','').split(',')); return r
def sstp(c,a):
    log('--- SSTP connection'); t=ctx.wrap_socket(c,server_side=True); log('TLS %s %s sni %s'%(t.version(),t.cipher()[0],'-'))
    try: Sstp(t,der,log,attach,**options()).run()
    finally:
        log('--- SSTP closed')
        try: t.unwrap()
        except Exception: pass
serve(tls,sstp)
if extra:
    import iked, pptpd
    def rawopts(): o=dict(opt); o.update(a.split('=',1) for a in open(sys.argv[1]+'.opt').read().split()) if os.path.exists(sys.argv[1]+'.opt') else None; return o
    iked.start(extra['ike'],extra['natt'],log,attach,rawopts,H,crt)
if 'gre' in extra:
    pp=pptpd.Server(extra['gre'],log,attach,rawopts); serve(extra['tcp1723'],pp.serve); serve(extra['tls443'],sstp); threading.Thread(target=pptpd.dhcp,args=(extra['dhcp'],log),daemon=True).start()
log('ready')
def fin(c,a):   # the client reports what it saw; "opt k=v ..." changes the server for the next session
    b=b''
    while (x:=c.recv(65536)):
        b+=x
        if b.startswith(b'opt ') and b.endswith(b'\n'): open(sys.argv[1]+'.opt','w').write(b[4:].decode()); log('options now: '+b[4:].decode().strip()); c.sendall(b'ok\n'); return
    open(sys.argv[1]+'.client','ab').write(b)
serve(done,fin)
while True: time.sleep(100)
