#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Echo server that notes when data arrives
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import socket,threading,sys
s=socket.socket();s.setsockopt(1,2,1);s.bind(('127.0.0.1',int(sys.argv[1])));s.listen(9)
def f(c):
    while (d:=c.recv(999)): c.sendall(d)
def g():
    l=socket.socket();l.setsockopt(1,2,1);l.bind(('127.0.0.1',int(sys.argv[1])+1));l.listen(9)
    while 1:
        c=l.accept()[0]
        while (d:=c.recv(9999)): open(sys.argv[2],'ab').write(d)
threading.Thread(target=g,daemon=True).start()
while 1: threading.Thread(target=f,args=(s.accept()[0],),daemon=True).start()
