#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Build the peer and the probes with the host compilers
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: net/build.sh        needs gcc and x86_64-w64-mingw32-gcc; the VPN probe takes ras.h from the LiberNT tree
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
cd "$VM/net" || exit 1
gcc -O2 -w -o netpeer netpeer.c -lpthread
H=$(mktemp -d); trap 'rm -rf "$H"' EXIT; cp "$LDX_TREE"/sdk/include/psdk/{ras,raserror}.h "$H/"
for f in netbench dhcp/dhcpprobe dns/dnsprobe fw/fwprobe fwcom/fwcom link/linkprobe probe/sendlimit sleep/slp sleep/wslp tls/tlsprobe v6/v6probe vpn/rp ../wifi/win11/vwinst ../wifi/win11/wprobe; do
    I=; [ $f != vpn/rp ] || I=-I$H
    U=; ! grep -q "wmain" $f.c || U=-municode
    x86_64-w64-mingw32-gcc -O1 -w -D_WIN32_WINNT=0xa00 $U $I -o $f.exe $f.c -lws2_32 -liphlpapi -ldnsapi -lole32 -loleaut32 -luuid -lwlanapi -lcrypt32 -lsecur32 -lrasapi32 -lsetupapi -lnewdev -lpowrprof -ladvapi32 -lwinhttp || echo "$f failed"
done
