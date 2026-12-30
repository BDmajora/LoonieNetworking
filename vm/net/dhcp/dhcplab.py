#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     DHCP server that plays scenarios and logs what the client sends
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
# PROJECT:     LiberNT network lab
# LICENSE:     GPL-2.0-or-later (https://spdx.org/licenses/GPL-2.0-or-later)
# PURPOSE:     Scripted DHCP server on raw frames; the guest names the scenario with a datagram to port 9999; logs what the guest sends
# COPYRIGHT:   Copyright 2026 LiberNT
import heapq, json, os, socket, struct, sys, time
IF = sys.argv[2] if len(sys.argv) > 2 else 'v1'; LOG = open(sys.argv[1], 'w', buffering=1)
s = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3)); s.bind((IF, 0)); s.settimeout(0.02)
GUEST = bytes.fromhex('525400090002'); ME = s.getsockname()[4]; ME2 = bytes.fromhex('0202030405aa')
T0 = time.time(); scen = 'normal'; st = {}; queue = []; seq = 0
TYPES = {1: 'DISCOVER', 2: 'OFFER', 3: 'REQUEST', 4: 'DECLINE', 5: 'ACK', 6: 'NAK', 7: 'RELEASE', 8: 'INFORM'}
def log(*a): LOG.write('%8.3f %-9s ' % (time.time() - T0, scen) + ' '.join(map(str, a)) + '\n')
def ip(t): return socket.inet_aton(t if '.' in t else '10.9.0.' + t)
def csum(b):
    if len(b) & 1: b += b'\0'
    n = sum(struct.unpack('>%dH' % (len(b) // 2), b)); n = (n >> 16) + (n & 0xffff); n += n >> 16; return ~n & 0xffff
def later(delay, frame, what):
    global seq
    seq += 1; heapq.heappush(queue, (time.time() + delay, seq, frame, what))
def link(up):
    k = socket.socket(socket.AF_UNIX); k.connect(os.path.expandvars('$VM/net/run/lab.qmp')); f = k.makefile('rw')
    f.readline(); f.write(json.dumps({'execute': 'qmp_capabilities'}) + '\n' + json.dumps({'execute': 'set_link', 'arguments': {'name': 'labnic', 'up': up}}) + '\n'); f.flush(); f.readline(); f.readline(); k.close()
def cable(q):
    if st.get('cable'): return
    st['cable'] = 1; later(6, lambda: link(False), 'link down'); later(9, lambda: link(True), 'link up'); later(9, lambda: st.update(up=time.time()), '--- up')
def opt(c, v): return bytes([c, len(v)]) + v
STD = [(1, ip('255.255.255.0')), (3, ip('1')), (6, ip('1'))]
def pick(q, addr):
    if q['type'] == 1 and 'want' in q: st['a'] = q['want'].split('.')[-1]
    return st.get('a', addr)
def send(req, kind, addr='2', lease=3600, t1=None, t2=None, opts=None, delay=0, xid=None, chaddr=None, server='1', mac=ME, sid=True, mtype=True, sname=b'', file=b'', lost=False):
    o = b''
    if mtype: o += opt(53, bytes([kind]))
    if sid: o += opt(54, ip(server))
    if kind != 6:
        if lease is not None: o += opt(51, struct.pack('>I', lease))
        if t1 is not None: o += opt(58, struct.pack('>I', t1))
        if t2 is not None: o += opt(59, struct.pack('>I', t2))
        for c, v in STD if opts is None else opts: o += opt(c, v)
    flags = req['flags']; ya = b'\0\0\0\0' if kind == 6 else ip(addr); bc = flags & 0x8000 or kind == 6
    b = struct.pack('>BBBBIHH', 2, 1, 6, 0, req['xid'] if xid is None else xid, 0, flags) + (req['ci'] if kind == 5 else bytes(4)) + ya + bytes(8) + (chaddr or GUEST) + bytes(10) + sname.ljust(64, b'\0') + file.ljust(128, b'\0') + b'\x63\x82\x53\x63' + o + b'\xff'
    b = b.ljust(300, b'\0'); dst = b'\xff' * 4 if bc else (req['ci'] if any(req['ci']) else ya); u = struct.pack('>HHHH', 67, 68, 8 + len(b), 0) + b
    h = struct.pack('>BBHHHBBH4s4s', 0x45, 0, 20 + len(u), 1, 0, 64, 17, 0, ip(server), dst); h = h[:10] + struct.pack('>H', csum(h)) + h[12:]
    later(delay, (b'\xff' * 6 if bc else GUEST) + mac + b'\x08\0' + h + u, 'send %s %s%s' % (TYPES[kind], '' if kind == 6 else '10.9.0.' + addr if '.' not in addr else addr, '' if server == '1' else ' from ' + server))
def ttl(o): return
ROUTES = b'\x10\x0a\x42' + bytes(4) + b'\x10\x0a\x4d' + ip('1') + b'\x20\x0a\x58\x01\x02' + ip('4') + b'\0' + ip('5')
def search(*n): return b''.join(b''.join(bytes([len(l)]) + l.encode() for l in x.split('.')) + b'\0' for x in n)
FULL = [(1, ip('255.255.255.0')), (3, ip('1') + ip('6')), (6, ip('1') + ip('7') + ip('8')), (15, b'lab.test'), (26, struct.pack('>H', 1400)), (31, b'\0'), (33, ip('10.99.1.1') + ip('9')), (42, ip('1')), (44, ip('11') + ip('12')), (46, b'\x02'), (47, b'scope'), (119, search('one.test', 'two.test'))]
def count(k): st[k] = st.get(k, 0) + 1; return st[k]
def handle(q):
    t = q['type']; n = count(t); D, R = t == 1, t == 3
    def simple(addr, **k):
        a = pick(q, addr)
        if D: send(q, 2, a, **k)
        elif R: send(q, 5, a, **k)
    if scen == 'nak1':
        if D: send(q, 2, '50' if n == 1 else '51')
        elif R: send(q, 6) if n == 1 else send(q, 5, '51')
    elif scen == 'opts': simple('52', opts=FULL)
    elif scen == 'routes': simple('52', opts=STD + [(121, ROUTES)])
    elif scen == 'routes249': simple('52', opts=STD + [(249, ROUTES)])
    elif scen == 'conflict':
        a = '53' if st.get(4) else pick(q, '66')
        if not st.get(4): st['bad'] = '10.9.0.' + a
        if D: send(q, 2, a)
        elif R: send(q, 5, a)
    elif scen == 'renew':
        k = dict(lease=60, t1=8, t2=30); a = pick(q, '54')
        if D: send(q, 2, a if n == 1 else '55', **(k if n == 1 else {}))
        elif R:
            if n == 1: send(q, 5, a, **k)
            elif n == 2: send(q, 5, a, opts=[(1, ip('255.255.0.0')), (3, ip('6')), (6, ip('7')), (15, b'new.test')], **k)
            elif n == 3: send(q, 6)
            else: send(q, 5, '55')
    elif scen == 'expire':
        k = dict(lease=24, t1=6, t2=12); a = pick(q, '56')
        if D and n == 1: send(q, 2, a, **k)
        elif R and n == 1: send(q, 5, a, **k); st['bound'] = time.time()
        elif time.time() - st.get('bound', 1e12) > 50: simple('57')
    elif scen == 'rebind':
        k = dict(lease=40, t1=6, t2=12); a = pick(q, '58')
        if D: send(q, 2, a, **k)
        elif R and n == 1: send(q, 5, a, **k); st['bound'] = time.time()
        elif R and time.time() - st['bound'] > 11.5: send(q, 5, a, server='3', mac=ME2)
    elif scen == 'relink':
        simple('2')
        if R: cable(q)
    elif scen == 'relinklost':
        if not st.get('up') or time.time() - st['up'] > 25: simple('2')
        if R: cable(q)
    elif scen == 'relinknak':
        if st.get('up') and R and 'sid' not in q: send(q, 6)
        else: simple('2' if not st.get('up') else '57')
        if R: cable(q)
    elif scen == 'bad':
        if D: send(q, 2, '70', xid=q['xid'] ^ 1); send(q, 2, '71', chaddr=ME2, delay=.05); send(q, 2, '72', sid=False, delay=.1); send(q, 2, pick(q, '59'), delay=.4)
        elif R: send(q, 5, '70', xid=q['xid'] ^ 1); send(q, 6, xid=q['xid'] ^ 2, delay=.05); send(q, 5, pick(q, '59'), delay=.4)
    elif scen == 'nolease': simple('60', lease=None)
    elif scen == 'nomask': simple('61', opts=STD[1:])
    elif scen == 'nogate': simple('61', opts=STD[:1])
    elif scen == 'inf': simple('62', lease=0xffffffff)
    elif scen == 'tiny': simple('62', lease=5) if n == 1 else simple('62')
    elif scen == 'oddt': simple('62', lease=3600, t1=3000, t2=100)
    elif scen == 'two':
        if D: send(q, 2, '64', server='3', mac=ME2); send(q, 2, pick(q, '63'), delay=.05)
        elif R: send(q, 5, q.get('want', '10.9.0.63'), server='3' if q.get('sid') == '10.9.0.3' else '1')
    elif scen == 'late': simple('65', delay=1.5)
    elif scen == 'bootp':
        if n == 1 and D: send(q, 2, pick(q, '67'), mtype=False, sid=False, lease=None)
        elif n > 3 or R: simple('68')
    elif scen == 'overload':
        simple('69', opts=[(52, b'\x03')], file=opt(1, ip('255.255.255.0')) + opt(3, ip('1')) + b'\xff', sname=opt(6, ip('7')) + b'\xff')
    elif scen == 'lostack':
        if D: send(q, 2, pick(q, '73'))
        elif R and n > 2: send(q, 5, pick(q, '73'))
    elif scen == 'ackother':
        if D: send(q, 2, pick(q, '74'))
        elif R: send(q, 5, '75')
    else: simple('2')
def packet(p):
    global scen, st
    if p[6:12] != GUEST: return
    et = p[12:14]
    if et == b'\x08\x06':
        op, sha, spa, tpa = p[21], p[22:28], p[28:32], p[38:42]; a = socket.inet_ntoa(tpa)
        log('arp', {1: 'who-has', 2: 'is-at'}.get(op, op), a, 'from', socket.inet_ntoa(spa), 'to', p[:6].hex())
        if op == 1 and scen == 'conflict' and a == st.get('bad'):
            later(0, GUEST + ME2 + b'\x08\x06\0\1\x08\0\6\4\0\2' + ME2 + tpa + GUEST + spa, 'arp is-at ' + a)
        return
    if et != b'\x08\0' or p[23] != 17: return
    l = (p[14] & 15) * 4 + 14; sp, dp = struct.unpack('>HH', p[l:l + 4]); b = p[l + 8:]
    if dp == 9999: scen = b.rstrip(b'\0').decode(); st = {}; queue.clear(); log('---'); return
    if dp != 67 or len(b) < 240: return
    o = {}; i = 240; order = []
    while i < len(b) and b[i] != 255:
        if b[i] == 0: i += 1; continue
        o[b[i]] = b[i + 2:i + 2 + b[i + 1]]; order.append(b[i]); i += 2 + b[i + 1]
    xid, secs, flags = struct.unpack('>IHH', b[4:12]); q = dict(xid=xid, flags=flags, ci=b[12:16], type=o.get(53, b'\0')[0])
    if 50 in o: q['want'] = socket.inet_ntoa(o[50])
    if 54 in o: q['sid'] = socket.inet_ntoa(o[54])
    log(TYPES.get(q['type'], q['type']), 'xid=%08x secs=%d flags=%04x ci=%s len=%d %s>%s' % (xid, secs, flags, socket.inet_ntoa(b[12:16]), len(b), socket.inet_ntoa(p[26:30]), socket.inet_ntoa(p[30:34])), ' '.join('%d=%s' % (c, o[c].hex() if c not in (12, 60, 81) else o[c].hex() + repr(o[c])) for c in order))
    handle(q)
while True:
    try: packet(s.recv(4096))
    except socket.timeout: pass
    while queue and queue[0][0] <= time.time(): _, _, f, w = heapq.heappop(queue); f() if callable(f) else s.send(f); log('  ' + w)
