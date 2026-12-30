#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     DNS servers with chosen faults
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     Two DNS servers (10.9.0.12, 10.9.0.13) whose answer depends on the name; logs every query
# COPYRIGHT:   Copyright 2026 LiberNT
import socket, struct, sys, threading, time
LOG = open(sys.argv[1], 'w', buffering=1); T0 = time.time(); LOCK = threading.Lock(); SEEN = {}
A, NS, CNAME, SOA, PTR, MX, TXT, AAAA, SRV, OPT = 1, 2, 5, 6, 12, 15, 16, 28, 33, 41

def name(s): return b''.join(bytes([len(l)]) + l.encode('latin1') for l in s.split('.') if l) + b'\0'
def rr(n, t, ttl, d): return name(n) + struct.pack('>HHIH', t, 1, ttl, len(d)) + d
def soa(z, ttl, minimum): return rr(z, SOA, ttl, name('ns.' + z) + name('admin.' + z) + struct.pack('>5I', 1, 3600, 600, 86400, minimum))
def ip(n): return bytes([10, 9, 1, n])
def ip6(n): return bytes.fromhex('fd09') + bytes(13) + bytes([n])

def answer(srv, tcp, q, raw, send):
    idq, flags, qd = struct.unpack('>HHH', raw[:6]); i = 12; labels = []
    while raw[i]: labels.append(raw[i + 1:i + 1 + raw[i]].decode('latin1')); i += raw[i] + 1
    t = struct.unpack('>H', raw[i + 1:i + 3])[0]; qend = i + 5; ar = struct.unpack('>H', raw[10:12])[0]
    size = 0; do = 0
    if ar: size = struct.unpack('>H', raw[qend + 3:qend + 5])[0]; do = raw[qend + 7] >> 7
    n = '.'.join(labels); k = labels[0].lower().split('-')[0] if labels else ''
    with LOCK:
        c = SEEN[(n.lower(), t)] = SEEN.get((n.lower(), t), 0) + 1
        LOG.write('%9.3f %s %s id=%04x port=%d %s type=%d flags=%04x edns=%d do=%d n=%d\n' % (time.time() - T0, srv[-1], 'tcp' if tcp else 'udp', idq, q[1], n, t, flags, size, do, c))
    def reply(code=0, an=(), ns=(), ex=(), tc=0, rid=None, qraw=None, aa=0, ra=1):
        send(struct.pack('>HHHHHH', idq if rid is None else rid, 0x8000 | (flags & 0x100) | (aa << 10) | (tc << 9) | (ra << 7) | code, 1, len(an), len(ns), len(ex)) + (qraw or raw[12:qend]) + b''.join(an) + b''.join(ns) + b''.join(ex))
    def good(ttl=60, last=1, **kw):
        if t == A: return reply(an=[rr(n, A, ttl, ip(last))], **kw)
        if t == AAAA: return reply(an=[rr(n, AAAA, ttl, ip6(last))], **kw)
        if t == TXT: return reply(an=[rr(n, TXT, ttl, b'\5hello')], **kw)
        if t == MX: return reply(an=[rr(n, MX, ttl, b'\0\5' + name('mail.lab.test'))], ex=[rr('mail.lab.test', A, ttl, ip(9))], **kw)
        if t == SRV: return reply(an=[rr(n, SRV, ttl, struct.pack('>HHH', 1, 2, 80) + name('srv.lab.test'))], **kw)
        return reply(ns=[soa('lab.test', ttl, 30)], **kw)
    if k == 'ok': good()
    elif k == 'short': good(3)
    elif k == 'mixed': reply(an=[rr(n, A, 60, ip(1)), rr(n, A, 2, ip(2))])
    elif k == 'zero': good(0)
    elif k == 'long': good(1000000)
    elif k == 'only4': good() if t == A else reply(ns=[soa('lab.test', 60, 30)])
    elif k == 'only6': good() if t == AAAA else reply(ns=[soa('lab.test', 60, 30)])
    elif k == 'nx': reply(3, ns=[soa('lab.test', 60, 30)])
    elif k == 'nx3': reply(3, ns=[soa('lab.test', 60, 3)])
    elif k == 'nxbare': reply(3)
    elif k == 'nodata': reply(ns=[soa('lab.test', 60, 30)])
    elif k == 'nodatabare': reply()
    elif k == 'servfail': reply(2)
    elif k == 'servfail1': reply(2) if srv[-1] == '2' else good()
    elif k == 'refused': reply(5)
    elif k == 'refused1': reply(5) if srv[-1] == '2' else good()
    elif k == 'notimp': reply(4)
    elif k == 'formerr': reply(1) if size else good()
    elif k == 'drop': pass
    elif k == 'drop1': good() if srv[-1] == '3' else None
    elif k == 'dropfirst': good() if c > 1 else None
    elif k == 'slow': time.sleep(1.5); good()
    elif k == 'slow5': time.sleep(5); good()
    elif k == 'wrongid': reply(an=[rr(n, A, 60, ip(66))], rid=idq ^ 1); time.sleep(0.1); good()
    elif k == 'wrongname': reply(an=[rr('evil.lab.test', A, 60, ip(66))], qraw=name('evil.lab.test') + raw[qend - 4:qend]); time.sleep(0.1); good()
    elif k == 'garbage': send(raw[:2] + b'\x81\x80\0\1\0\1\0\0\0\0\xc0\x0c'); time.sleep(0.1); good()
    elif k == 'tc': good() if tcp else reply(tc=1)
    elif k == 'big': reply(an=[rr(n, A, 60, bytes([10, 9, 2, x])) for x in range(200)]) if tcp else reply(an=[rr(n, A, 60, bytes([10, 9, 2, x])) for x in range(10)], tc=1)
    elif k == 'tcdead': None if tcp else reply(an=[rr(n, A, 60, ip(1))], tc=1)
    elif k == 'alias': reply(an=[rr(n, CNAME, 60, name('ok-target.lab.test')), rr('ok-target.lab.test', t, 60, ip(5) if t == A else ip6(5))])
    elif k == 'bare': reply(an=[rr(n, CNAME, 60, name('ok-chased.lab.test'))])
    elif k == 'chain': reply(an=[rr(n, CNAME, 60, name('c1.lab.test')), rr('c1.lab.test', CNAME, 5, name('c2.lab.test')), rr('c2.lab.test', t, 60, ip(6) if t == A else ip6(6))])
    elif k == 'loop': reply(an=[rr(n, CNAME, 60, name(n))])
    elif k == 'many': reply(an=[rr(n, A, 60, ip(x)) for x in (3, 1, 2)])
    elif k == 'stray': reply(an=[rr(n, A, 60, ip(1)), rr('other.lab.test', A, 60, ip(2))])
    elif k == 'txt2': reply(an=[rr(n, TXT, 60, b'\2ab\3cde')])
    elif k == 'txt3': reply(an=[rr(n, TXT, 60, b'\2ab\3cde\0')])
    elif k == 'extra': reply(an=[rr(n, t, 60, ip(1) if t == A else ip6(1))], ns=[rr('lab.test', NS, 60, name('ns.lab.test'))], ex=[rr('ns.lab.test', A, 60, ip(7)), rr('ns.lab.test', AAAA, 60, ip6(7))])
    elif k == 'https': reply(an=[rr(n, t, 60, struct.pack('>H', 1) + b'\0' + struct.pack('>HH', 1, 6) + b'\2h2\2h3' + struct.pack('>HH', 3, 2) + struct.pack('>H', 8443) + struct.pack('>HH', 4, 8) + ip(1) + ip(2) + struct.pack('>HH', 5, 5) + b'ECHxy' + struct.pack('>HH', 6, 16) + ip6(1))])
    elif k == 'https2': reply(an=[rr(n, t, 60, struct.pack('>H', 0) + name('ok-1.lab.test'))])
    elif k == 'types':
        H = struct.pack
        d = {13: b'\3cpu\2os', 14: name('a.lab.test') + name('b.lab.test'), 17: name('a.lab.test') + name('b.lab.test'), 18: b'\0\1' + name('afs.lab.test'), 19: b'\3123', 20: b'\0043210', 21: b'\0\2' + name('rt.lab.test'), 10: b'\7\6\5',
             24: H('>HBBIIIH', 1, 5, 3, 60, 100, 50, 7) + name('sig.lab.test') + b'SIGN', 25: H('>HBB', 256, 3, 5) + b'KEYKEY', 29: bytes(range(16)), 30: name('nxt.lab.test') + b'\x40\1', 34: b'\0ATMAADDR',
             35: H('>HH', 100, 10) + b'\1U\7E2U+sip\5!^.*$' + name('naptr.lab.test'), 39: name('dname.lab.test'), 43: H('>HBB', 4660, 8, 2) + bytes(range(32)), 46: H('>HBBIIIH', 1, 8, 3, 60, 200, 100, 4660) + name('rrsig.lab.test') + b'SIGNATURE',
             47: name('nsec.lab.test') + b'\0\2\x40\1', 48: H('>HBB', 257, 3, 8) + b'DNSKEYDATA', 50: b'\1\0\0\5\2sa\3abc\0\1\x40', 51: b'\1\0\0\5\2sa', 52: b'\3\1\1' + bytes(range(32)), 257: b'\0\5issueca.test', 11: ip(1) + b'\6\0\x40', 40: b'\1\2\3', 44: b'\1\1' + bytes(20), 99: b'\5v=spf'}
        reply(an=[rr(n, t, 60, d.get(t, b'\1\2'))])
    elif k == 'raw': reply(an=[rr(n, t, 60, b'\1\2\3\4\5\6\7')])
    else: reply(3, ns=[soa('test', 60, 30)])

def udp(srv):
    s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((srv, 53))
    while True:
        d, a = s.recvfrom(4096); threading.Thread(target=answer, args=(srv, 0, a, d, lambda r, a=a: s.sendto(r, a)), daemon=True).start()
def serve(srv, c, a):
    try:
        while True:
            h = c.recv(2, socket.MSG_WAITALL)
            if len(h) < 2: LOG.write('%9.3f %s tcp closed port=%d\n' % (time.time() - T0, srv[-1], a[1])); return
            d = c.recv(struct.unpack('>H', h)[0], socket.MSG_WAITALL); answer(srv, 1, a, d, lambda r: c.sendall(struct.pack('>H', len(r)) + r))
    except OSError: pass
def tcp(srv):
    s = socket.socket(); s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((srv, 53)); s.listen(50)
    while True: c, a = s.accept(); threading.Thread(target=serve, args=(srv, c, a), daemon=True).start()
for srv in ('10.9.0.12', '10.9.0.13'):
    for f in (udp, tcp): threading.Thread(target=f, args=(srv,), daemon=True).start()
threading.Event().wait()
