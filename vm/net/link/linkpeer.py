#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Peer for connections across a pulled cable
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     Peer for the cable probe: pulls and replugs the guest's cable when asked over UDP and logs its ARP and neighbor messages
# COPYRIGHT:   Copyright 2026 LiberNT
import json, socket, struct, sys, threading, time
LOG = open(sys.argv[1], 'w', buffering=1); T0 = time.time()
def log(s): LOG.write('%8.3f %s\n' % (time.time() - T0, s))
def link(up):
    s = socket.socket(socket.AF_UNIX); s.settimeout(3); s.connect('run/lab.qmp'); f = s.makefile('rw')
    f.readline()
    for c in ({'execute': 'qmp_capabilities'}, {'execute': 'set_link', 'arguments': {'name': 'labnic', 'up': up}}):
        f.write(json.dumps(c) + '\n'); f.flush(); f.readline()
    s.close(); log('link %s' % ('up' if up else 'down'))
def sniff():
    s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind(('v1', 0)); ip = lambda b: socket.inet_ntoa(b)
    while True:
        p = s.recv(2000); t = p[12:14]
        if p[6:9] != b'\x52\x54\x00': continue
        if t == b'\x08\x06': log('arp %s who-has %s from %s to %s' % ('req' if p[21] == 1 else 'rep', ip(p[38:42]), ip(p[28:32]), p[:6].hex()))
        elif t == b'\x86\xdd' and p[20] == 58 and p[54] in (133, 135, 136): log('nd %d %s > %s %s' % (p[54], socket.inet_ntop(10, p[22:38]), socket.inet_ntop(10, p[38:54]), socket.inet_ntop(10, p[62:78]) if p[54] != 133 else ''))
        elif t == b'\x08\x00' and p[23] == 17: 
            o = 14 + (p[14] & 15) * 4; sp, dp = struct.unpack('>HH', p[o:o + 4])
            if dp == 67: log('dhcp %s > %s' % (ip(p[26:30]), ip(p[30:34])))
        elif t == b'\x08\x00' and p[23] == 6:
            o = 14 + (p[14] & 15) * 4; sp, dp = struct.unpack('>HH', p[o:o + 4]); log('tcp %d > %d flags %02x len %d' % (sp, dp, p[o + 13], struct.unpack('>H', p[16:18])[0] - 20 - (p[o + 12] >> 4) * 4)) if dp == 6100 else None
        elif t == b'\x08\x00' and p[23] == 2: log('igmp %s' % p[34:46].hex())
threading.Thread(target=sniff, daemon=True).start()
def ra():
    s = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 58); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_HOPS, 255); s.setsockopt(socket.IPPROTO_IPV6, socket.IPV6_MULTICAST_IF, socket.if_nametoindex('v1'))
    m = struct.pack('>BBHBBHII', 134, 0, 0, 64, 0, 1800, 0, 0) + struct.pack('>BBBBIII', 3, 4, 64, 0xc0, 7200, 3600, 0) + socket.inet_pton(10, 'fd09::')
    while True:
        try: s.sendto(m, ('ff02::1', 0))
        except OSError: pass
        time.sleep(5)
threading.Thread(target=ra, daemon=True).start()
def echo():
    l = socket.socket(); l.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); l.bind(('0.0.0.0', 6100)); l.listen(5)
    def one(c):
        while True:
            try: b = c.recv(100)
            except OSError as e: log('echo %s' % e); return
            if not b: log('echo end'); return
            c.sendall(b)
    while True: c, _ = l.accept(); threading.Thread(target=one, args=(c,), daemon=True).start()
threading.Thread(target=echo, daemon=True).start()
u = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); u.bind(('0.0.0.0', 6101))
while True:
    q, f = u.recvfrom(100); w = q.decode().split(); log(' '.join(w)); u.sendto(b'ok', f)
    if w[0] == 'cut':
        threading.Timer(int(w[1]) / 1000, link, (False,)).start(); threading.Timer(int(w[2]) / 1000, link, (True,)).start()
