#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     TLS servers with chosen versions, certificates and faults
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     HTTPS servers that differ in one thing each, plus the revocation list server; prints what the client offered
# COPYRIGHT:   Copyright 2026 LiberNT
import os, socket, ssl, subprocess, sys, threading, time
D = os.path.dirname(os.path.realpath(__file__)); P = D + '/pki/'; LOG = open(sys.argv[1], 'w', buffering=1); T0 = time.time(); H = '10.9.0.1'
def log(*a): LOG.write('%8.3f ' % (time.time() - T0) + ' '.join(map(str, a)) + '\n')
BODY = b'hello from the lab\n'
def ctx(cert, lo=None, hi=None, ciphers=None, alpn=('h2', 'http/1.1'), client=0, groups=None, tickets=None, key=None):
    c = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); c.minimum_version = lo or ssl.TLSVersion.TLSv1_2; c.maximum_version = hi or ssl.TLSVersion.TLSv1_3
    if ciphers: c.set_ciphers(ciphers)
    c.load_cert_chain(P + cert + '.chain', P + (key or cert) + '.key')
    if alpn: c.set_alpn_protocols(list(alpn))
    if client: c.verify_mode = client; c.load_verify_locations(P + 'root.pem'); c.load_verify_locations(P + 'inter.pem')
    if tickets is not None: c.num_tickets = tickets
    if groups: c.set_ecdh_curve(groups)
    return c
V = ssl.TLSVersion
def serve(name, port, c, mode=''):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((H, port)); s.listen(20)
    def one(k):
        try:
            k.settimeout(20)
            if mode == 'alert': k.recv(4096); k.sendall(bytes.fromhex('15030300020228')); return
            if mode == 'garbage': k.recv(4096); k.sendall(b'HTTP/1.0 400 Bad\r\n\r\n'); return
            if mode == 'close': k.recv(4096); return
            if mode == 'stall': time.sleep(8); return
            t = c.wrap_socket(k, server_side=True); peer = t.getpeercert()
            log(name, t.version(), t.cipher()[0], 'alpn', t.selected_alpn_protocol(), 'reused', t.session_reused, 'client', peer and peer.get('subject'))
            r = b''
            while b'\r\n\r\n' not in r:
                b = t.recv(65536)
                if not b: return
                r += b
            body = BODY * (60000 if mode == 'big' else 1)
            t.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(body) + body)
            if mode != 'noclose': t.unwrap()
        except Exception as e: log(name, 'error', type(e).__name__, str(e)[:120])
        finally: k.close()
    def loop():
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
W = '@SECLEVEL=0:ALL'; L = [('good', dict()), ('tls13', dict(cert='good', lo=V.TLSv1_3)), ('tls12', dict(cert='good', hi=V.TLSv1_2)), ('tls11', dict(cert='good', lo=V.TLSv1_1, hi=V.TLSv1_1, ciphers=W)), ('tls10', dict(cert='good', lo=V.TLSv1, hi=V.TLSv1, ciphers=W)), ('goodec', {}), ('goodec12', dict(cert='goodec', hi=V.TLSv1_2)),
 ('expired', {}), ('future', {}), ('cnonly', {}), ('clientonly', {}), ('noeku', {}), ('sha1', dict(ciphers=W)), ('small', dict(ciphers=W)), ('constrained', {}), ('unknown', {}), ('revoked', {}), ('crlok', {}), ('nocrl', {}), ('aia', {}), ('self', {}),
 ('gcm256', dict(cert='good', hi=V.TLSv1_2, ciphers='ECDHE-RSA-AES256-GCM-SHA384')), ('gcm128', dict(cert='good', hi=V.TLSv1_2, ciphers='ECDHE-RSA-AES128-GCM-SHA256')), ('chacha', dict(cert='good', hi=V.TLSv1_2, ciphers='ECDHE-RSA-CHACHA20-POLY1305')), ('cbc384', dict(cert='good', hi=V.TLSv1_2, ciphers='ECDHE-RSA-AES256-SHA384')), ('cbcsha', dict(cert='good', hi=V.TLSv1_2, ciphers='ECDHE-RSA-AES128-SHA')), ('rsakx', dict(cert='good', hi=V.TLSv1_2, ciphers='AES128-GCM-SHA256')), ('dhe', dict(cert='good', hi=V.TLSv1_2, ciphers='DHE-RSA-AES256-GCM-SHA384')), ('ccm', dict(cert='goodec', hi=V.TLSv1_2, ciphers='ECDHE-ECDSA-AES128-CCM')),
 ('x25519', dict(cert='good', groups='X25519')), ('p256', dict(cert='good', groups='prime256v1')), ('p384', dict(cert='good', groups='secp384r1')), ('p521', dict(cert='good', groups='secp521r1')), ('noalpn', dict(cert='good', alpn=())), ('h2only', dict(cert='good', alpn=('h2',))), ('otheralpn', dict(cert='good', alpn=('spdy/9',))),
 ('reqclient', dict(cert='good', client=ssl.CERT_OPTIONAL)), ('reqclient12', dict(cert='good', client=ssl.CERT_OPTIONAL, hi=V.TLSv1_2)), ('needclient', dict(cert='good', client=ssl.CERT_REQUIRED)), ('notickets', dict(cert='good', tickets=0)), ('manytickets', dict(cert='good', tickets=8)), ('big', dict(cert='good')), ('big12', dict(cert='good', hi=V.TLSv1_2)), ('noclose', dict(cert='good')), ('alert', dict(cert='good')), ('garbage', dict(cert='good')), ('close', dict(cert='good')), ('stall', dict(cert='good'))]
def http(port, files):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((H, port)); s.listen(20)
    def one(k):
        r = k.recv(4096).split(b' ')[1].decode(); log('http', port, r); f = files.get(r)
        k.sendall(b'HTTP/1.1 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n' % len(f) + f if f else b'HTTP/1.1 404 No\r\nContent-Length: 0\r\nConnection: close\r\n\r\n'); k.close()
    def loop():
        while True: threading.Thread(target=one, args=(s.accept()[0],), daemon=True).start()
    threading.Thread(target=loop, daemon=True).start()
port = 8440
for n, k in L:
    k = dict(k); cert = k.pop('cert', n)
    try: serve(n, port, ctx(cert, **k), n.rstrip('12') if n.startswith('big') else n)
    except Exception as e: log('SETUP', n, repr(e)); print('setup', n, repr(e))
    port += 1
http(8080, {'/lab.crl': open(P + 'lab.crl', 'rb').read(), '/inter.cer': open(P + 'inter.cer', 'rb').read()}); http(8081, {})
if len(sys.argv) > 2: print(' '.join('%s:%d' % (n, 8440 + i) for i, (n, _) in enumerate(L)))
def hello(p):
    import struct
    u=lambda b:struct.unpack('>H',b)[0]; b=p[5:]; o=4; v=u(b[o:]); o+=34; o+=1+b[o]; n=u(b[o:]); cs=b[o+2:o+2+n].hex(' ',2); o+=2+n; o+=1+b[o]; e=[]
    if o+2<=len(b):
        end=o+2+u(b[o:]); o+=2
        while o+4<=min(end,len(b)):
            t,l=u(b[o:]),u(b[o+2:]); d=b[o+4:o+4+l]; o+=4+l
            if t==51:
                q=2; g=[]
                while q+4<=len(d): g.append('%x/%d'%(u(d[q:]),u(d[q+2:]))); q+=4+u(d[q+2:])
                d=','.join(g)
            elif t in (0,16,10,13,43,11,50,45,5,35,23,17,65281,41,49,22,27,28): d=d[:80].hex()
            else: d='%d bytes'%l
            e.append('%d=%s'%(t,d))
    return 'rec %04x ver %04x suites %s ext %s'%(u(p[1:]),v,cs,' '.join(e))
def sniff():
    s=socket.socket(socket.AF_PACKET,socket.SOCK_RAW,socket.htons(3)); s.bind(('v1',0))
    while True:
        try:
            p=s.recv(70000)
            if p[12:14]!=b'\x08\x00' or p[23]!=6: continue
            t=14+(p[14]&15)*4; port=p[t+2]*256+p[t+3]; d=p[t+(p[t+12]>>4)*4:14+p[16]*256+p[17]]
            if 8440<=port<8600 and len(d)>5 and d[0]==22 and d[5]==1: log('HELLO',port,hello(d))
        except Exception as x: log('sniff',repr(x))
threading.Thread(target=sniff,daemon=True).start()
threading.Event().wait()
