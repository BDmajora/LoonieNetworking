#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Peer that tries to reach the guest from outside
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     Peer for the firewall probe: the guest asks over TCP port 9000 what its address looks like from outside
# COPYRIGHT:   Copyright 2026 LiberNT
import errno, os, select, socket, struct, subprocess, sys, threading, time
LOG = open(sys.argv[1], 'w', buffering=1); T0 = time.time()
def sh(c): subprocess.run(c, shell=True, stderr=subprocess.DEVNULL)
for a in ('10.9.0.77/24', '10.77.0.5/32'): sh('ip addr add %s dev v1' % a)
sh('ip -6 addr add fd77::5/128 dev v1')
def fam(a): return socket.AF_INET6 if ':' in a else socket.AF_INET
def sock(kind, dst, src, sport=0):
    s = socket.socket(fam(dst), kind)
    if src or sport: s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); s.bind((src or ('::' if ':' in dst else ''), sport))
    return s
def addr(d, p): return socket.getaddrinfo(d, p, type=socket.SOCK_DGRAM)[0][4]
def word(e): return {errno.ECONNREFUSED: 'refused', errno.EHOSTUNREACH: 'unreachable', errno.EACCES: 'prohibited'}.get(e.errno, str(e))
def tcp(d, p, src=None, sport=0, keep=None):
    s = sock(socket.SOCK_STREAM, d, src, int(sport)); s.settimeout(2.5); t = time.time()
    try: s.connect(addr(d, int(p)))
    except TimeoutError: return 'silent'
    except OSError as e: return '%s %dms' % (word(e), (time.time() - t) * 1000 // 20 * 20)
    if keep is not None: keep.append(s)
    else: s.close()
    return 'open'
def udp(d, p, src=None, sport=0):
    s = sock(socket.SOCK_DGRAM, d, src, int(sport)); s.settimeout(1.5)
    try: s.connect(addr(d, int(p))); s.send(b'x'); return 'reply ' + s.recv(100).decode()
    except TimeoutError: return 'silent'
    except OSError as e: return word(e)
def csum(b):
    n = sum(struct.unpack('>%dH' % (len(b) // 2), b)); n = (n >> 16) + (n & 0xffff); n += n >> 16; return ~n & 0xffff
def ping(d, src=None, typ=None):
    v6 = ':' in d; s = socket.socket(fam(d), socket.SOCK_RAW, 58 if v6 else 1); s.settimeout(0.2)
    if src and src != '-': s.bind((src, 0))
    t = int(typ) if typ else (128 if v6 else 8); q = struct.pack('>BBHHH', t, 0, 0, 0x4242, 1) + b'12345678' + (b'' if t in (8, 128) else bytes(4))
    if not v6: q = q[:2] + struct.pack('>H', csum(q)) + q[4:]
    s.sendto(q, addr(d, 0)); end = time.time() + 1.5
    while time.time() < end:
        try: r, f = s.recvfrom(2000)
        except TimeoutError: continue
        if not v6: r = r[20:]
        if f[0].split('%')[0] == d.split('%')[0] and r[4:6] == b'\x42\x42' and r[0] != t: return 'reply type %d' % r[0]
    return 'silent'
def ra():
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 58); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex('v1'))
    m = struct.pack('>BBHBBHII', 134, 0, 0, 64, 0, 1800, 0, 0) + struct.pack('>BBBBIII', 3, 4, 64, 0xc0, 7200, 3600, 0) + socket.inet_pton(10, 'fd09::')
    while True:
        try: s.sendto(m, ('ff02::1', 0))
        except OSError: pass
        time.sleep(5)
threading.Thread(target=ra, daemon=True).start()
def back():
    ss = [sock(socket.SOCK_DGRAM, a, None, p) for a in ('0.0.0.0', '::1') for p in (6000,) if a == '0.0.0.0']
    s6 = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM); s6.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1); s6.setsockopt(socket.IPPROTO_IPV6, 78, 1); s6.bind(('fd09::1', 6000)); ss.append(s6)
    m = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); m.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); m.bind(('239.9.9.9', 6001))
    m.setsockopt(socket.IPPROTO_IP, socket.IP_ADD_MEMBERSHIP, socket.inet_aton('239.9.9.9') + socket.inet_aton('10.9.0.1')); ss.append(m)
    b = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); b.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); b.bind(('10.9.0.255', 6001)); ss.append(b)
    while True:
        for s in select.select(ss, [], [])[0]:
            q, f = s.recvfrom(200); LOG.write('%8.3f back %s from %s\n' % (time.time() - T0, q, f))
            try: delay, src, sport = q.decode().split()[:3]
            except ValueError: continue
            def answer(s=s, f=f, src=src, sport=int(sport)):
                o = s if s is ss[0] and src == '-' and not sport else (s if ':' in f[0] and not sport else sock(socket.SOCK_DGRAM, f[0], '10.9.0.1' if src == '-' and ':' not in f[0] else None if src == '-' else src, sport))
                o.sendto(b'back', f)
            threading.Timer(int(delay) / 1000, answer).start()
threading.Thread(target=back, daemon=True).start()
def accept(l):
    while True: c, _ = l.accept(); threading.Thread(target=lambda: (c.recv(10), c.close()), daemon=True).start()
for f, a in ((socket.AF_INET, '0.0.0.0'), (socket.AF_INET6, '::')):
    for p in (7000, 7001):
        l = socket.socket(f); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        if f == socket.AF_INET6: l.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_V6ONLY, 1)
        l.bind((a, p)); l.listen(50); threading.Thread(target=accept, args=(l,), daemon=True).start()
def serve(c):
    kept = []
    for line in c.makefile('r'):
        w = line.split(); w = [None if x == '-' else x for x in w]
        try:
            if w[0] == 'keep': r = tcp(w[1], w[2], None, 0, kept)
            elif w[0] == 'use':
                kept[-1].settimeout(1.5); kept[-1].send(b'x')
                try: r = 'reply %s' % kept[-1].recv(10).decode()
                except TimeoutError: r = 'silent'
                except OSError as e: r = word(e)
            else: r = {'tcp': tcp, 'udp': udp, 'ping': ping}[w[0]](*w[1:])
        except Exception as e: r = 'error %r' % e
        LOG.write('%8.3f %s -> %s\n' % (time.time() - T0, line.strip(), r)); c.sendall((r + '\n').encode())
l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(('0.0.0.0', 9000)); l.listen(5)
while True: c, _ = l.accept(); threading.Thread(target=serve, args=(c,), daemon=True).start()
