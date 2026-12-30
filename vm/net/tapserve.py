#!/usr/bin/env python3
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Hand the tap device to QEMU over a socket
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
import fcntl, os, socket, struct, sys
TUNSETIFF, IFF_TAP, IFF_NO_PI, IFF_VNET_HDR = 0x400454ca, 2, 0x1000, 0x4000
s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM); s.bind(sys.argv[1]); s.listen(5)
while True:
    c, _ = s.accept()
    fd = os.open('/dev/net/tun', os.O_RDWR | os.O_NONBLOCK)
    try:
        fcntl.ioctl(fd, TUNSETIFF, struct.pack('16sH22x', sys.argv[2].encode(), IFF_TAP | IFF_NO_PI | (0 if os.environ.get('NOGSO') else IFF_VNET_HDR)))
        socket.send_fds(c, [b'x'], [fd])
    except OSError as e: print(e, flush=True)
    os.close(fd); c.close()
