#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run the VPN probe on LiberNT
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: rps.sh <run> <iso> <secs> <sections...>: the RAS probe on LiberNT
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
V="$VM"/net/vpn; r=$1 i=$2 s=$3; shift 3
{ echo 'md x:\w'; echo 'copy %R%\*.* x:\w'; echo 'cd /d x:\w'; echo 'echo 10.55.0.1 vpn.lab.test>> %SystemRoot%\System32\drivers\etc\hosts'; echo 'rp.exe root ca.crt > %R%\root.txt'; echo 'rp.exe pfx pc.pfx > %R%\pfx.txt'
python3 -c "import socket; s=socket.create_connection((\"127.0.0.1\",8492)); s.send(b\"opt x=1\\n\"); s.recv(10)"
for t in "$@"; do echo "rp.exe ${t//+/ } > %R%\\${t%%+*}.txt 2>&1"; done; [ -n "$EXTRA" ] && echo "call $EXTRA > %R%\\extra.txt 2>&1"; true; } > $V/ln.cmd
LDX_ISO=$(realpath $LN_IMAGES/$i.iso) IMG=64 XTRA="${NIC:--netdev user,id=dbg,net=10.9.9.0/24,restrict=on -device e1000e,netdev=dbg,addr=0x3 -netdev user,id=n0 -device e1000e,netdev=n0,addr=0x4}" timeout ${T:-110} "$VM/run-tests.sh" $r $V/ln.cmd $s $V/rp.exe $V/ca.crt $V/pc.pfx ${EXTRA:+$V/$EXTRA} | tail -3
d=$LDX_WORK/vm.$r; ls -la $d/fat/*.txt
tr -d '\r\000' < $d/state/serial.log | grep -a "Assertion\|BugCheck\|Fatal System\|rasman\|rasapi\|RasVpn\|err:" | tail -${N:-15}
