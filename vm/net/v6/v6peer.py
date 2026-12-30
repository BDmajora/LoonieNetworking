#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     IPv6 router with chosen advertisements
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     IPv6 router for the lab: sends the router advertisements the probe asks for over UDP and logs what the guest sends
# COPYRIGHT:   Copyright 2026 LiberNT
import socket, struct, subprocess, sys, threading, time
LOG = open(sys.argv[1], 'w', buffering=1); T0 = time.time()
def log(s): LOG.write('%8.3f %s\n' % (time.time() - T0, s))
n6 = lambda b: socket.inet_ntop(10, b); p6 = lambda s: socket.inet_pton(10, s)
sh = lambda c: subprocess.run(c, shell=True, stderr=subprocess.DEVNULL)
for a in ('fe80::a/64', 'fe80::b/64', '2001:db8:99::1/64', 'fd99::1/64'): sh('ip -6 addr add %s dev v1 nodad' % a)
sh('sysctl -qw net.ipv6.conf.all.forwarding=1')
MAC = open('/sys/class/net/v1/address').read().strip() if False else None
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(('v1', 0)); MAC = s.getsockname()[4]
def csum(src, dst, p):
    d = src + dst + struct.pack('>II', len(p), 58) + p; d += b'\0' * (len(d) & 1); t = sum(struct.unpack('>%dH' % (len(d) // 2), d))
    while t >> 16: t = (t & 0xffff) + (t >> 16)
    return ~t & 0xffff
def icmp(src, dst, p, hop=255):
    a, b = p6(src), p6(dst); p = p[:2] + struct.pack('>H', csum(a, b, p[:2] + b'\0\0' + p[4:])) + p[4:]
    m = b'\x33\x33' + b[12:] if b[0] == 255 else GUEST[0]
    s.send(m + MAC + b'\x86\xdd' + struct.pack('>IHBB', 0x60000000, len(p), 58, hop) + a + b + p)
GUEST = [b'\x33\x33\0\0\0\1']
PR = {'high': 1, 'med': 0, 'low': 3}
def ra(w):
    o = b''; k = {'src': 'fe80::a', 'life': '1800', 'hop': '64', 'pref': 'med', 'mo': '0', 'reach': '0', 'retr': '0', 'dst': 'ff02::1', 'iphop': '255'}
    for x in w:
        a, _, v = x.partition('='); f = v.split(',')
        if a == 'pfx': o += struct.pack('>BBBBIII', 3, 4, int(f[0].split('/')[1]), int(f[1], 16), int(f[2]), int(f[3]), 0) + p6(f[0].split('/')[0])
        elif a == 'dns': o += struct.pack('>BBHI', 25, 1 + 2 * (len(f) - 1), 0, int(f[0])) + b''.join(map(p6, f[1:]))
        elif a == 'dom':
            d = b''.join(bytes([len(q)]) + q.encode() for q in f[1].split('.')) + b'\0'; d += b'\0' * (-len(d) % 8); o += struct.pack('>BBHI', 31, 1 + len(d) // 8, 0, int(f[0])) + d
        elif a == 'route': q, l = f[0].split('/'); o += struct.pack('>BBBBI', 24, 3, int(l), PR[f[2]] << 3, int(f[1])) + p6(q)
        elif a == 'mtu': o += struct.pack('>BBHI', 5, 1, 0, int(v))
        elif a == 'lla': o += b'\1\1' + bytes.fromhex(v)
        else: k[a] = v
    icmp(k['src'], k['dst'], struct.pack('>BBHBBHII', 134, 0, 0, int(k['hop']), int(k['mo'], 16) | PR[k['pref']] << 3, int(k['life']), int(k['reach']), int(k['retr'])) + o, int(k['iphop']))
def sniff():
    r = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); r.bind(('v1', 0))
    while True:
        p = r.recv(2000)
        if p[6:9] != b'\x52\x54\x00' or p[12:14] != b'\x86\xdd': continue
        GUEST[0] = p[6:12]; src, dst, nh, q = n6(p[22:38]), n6(p[38:54]), p[20], p[54:]; hop = p[21]
        if nh == 0: nh = q[0]; q = q[8 + q[1] * 8:]
        if nh == 58:
            t = q[0]
            if t == 143: log('mld2 ' + ' '.join('%d:%s' % (q[8 + i * 20], n6(q[12 + i * 20:28 + i * 20])) for i in range(struct.unpack('>H', q[6:8])[0]) if 12 + i * 20 + 16 <= len(q)))
            elif t in (131, 132): log('mld1 %d %s' % (t, n6(q[8:24])))
            elif t == 133: log('rs %s > %s opts %s' % (src, dst, q[8:].hex()))
            elif t in (135, 136): log('%s %s > %s target %s flags %02x opts %s' % ('ns' if t == 135 else 'na', src, dst, n6(q[8:24]), q[4] >> 5, q[24:].hex()))
            else: log('icmp %d/%d %s > %s hop %d len %d' % (t, q[1], src, dst, hop, len(q)))
        elif nh == 17:
            a, b = struct.unpack('>HH', q[:4])
            if b == 547:
                o = q[12:]; c = []
                while len(o) >= 4: i, l = struct.unpack('>HH', o[:4]); c.append('%d%s' % (i, '=' + o[4:4 + l].hex() if i in (6, 8, 16) else '')); o = o[4 + l:]
                log('dhcp6 %d %s' % (q[8], ' '.join(c)))
            elif b not in (5353, 5355, 1900, 3702): log('udp %s > %s %d' % (src, dst, b))
        elif nh == 6: log('tcp %s > %s %d flags %02x' % (src, dst, struct.unpack('>H', q[2:4])[0], q[13]))
threading.Thread(target=sniff, daemon=True).start()
def tcp():
    l = socket.socket(socket.AF_INET6); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.setsockopt(41, 26, 0); l.bind(('::', 6100)); l.listen(5)
    while True: c, f = l.accept(); c.sendall(f[0].encode()); c.close()
threading.Thread(target=tcp, daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('0.0.0.0', 6101))
while True:
    q, f = u.recvfrom(1000); w = q.decode().split(); log('> ' + ' '.join(w))
    try:
        if w[0] == 'ra': ra(w[1:])
        elif w[0] == 'sh': sh(' '.join(w[1:]))
        elif w[0] == 'redir': icmp(w[1], w[2], struct.pack('>BBHI', 137, 0, 0, 0) + p6(w[3]) + p6(w[4]) + b'\4\1' + b'\0' * 6)
        u.sendto(b'ok', f)
    except Exception as e: log('error %r' % e); u.sendto(b'no', f)
