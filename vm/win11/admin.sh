#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run commands as administrator in a throwaway copy of Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: wadm.sh <run> <go.cmd body> <files>...: runs the body as administrator in a throwaway copy of the Windows 11 VM; *.txt it writes in C:\w\t come back to win.<run>
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
exec 9> $LDX_WORK/win.lock; flock 9
P=$LDX_WORK/wddmwin; [ -f $P/prep.ok ] || { echo "run scripts/prepare-admin.sh first"; exit 1; }
r=$1 b=$2; shift 2; R=$LDX_WORK/win.$r; mkdir -p $R; D=$(mktemp -d $LDX_WORK/wadm.XXXXXX); mkdir $D/pay
S= V=; trap 'kill $V $S 2>/dev/null; sleep 1; kill -9 $V 2>/dev/null; rm -rf "$D"' EXIT; trap 'exit 1' TERM INT
[ $# = 0 ] || cp "$@" $D/pay/
{ printf 'cd /d C:\\w\\t\r\n'; sed 's/\r*$/\r/' "$b"; printf '\r\nfor %%%%f in (*.txt) do curl -s -T %%%%f http://10.0.2.2:8471/%%%%f\r\nshutdown /s /t 0\r\n'; } > $D/pay/go.cmd
{ printf 'mkdir C:\\w\\t\r\ncd /d C:\\w\\t\r\n'; for f in $D/pay/*; do f=${f##*/}; printf 'curl -s -o %s http://10.0.2.2:8471/%s\r\n' $f $f; done; printf 'schtasks /run /tn wddm\r\n'; } > $D/run.cmd; mv $D/run.cmd $D/pay/
qemu-img create -q -f qcow2 -F qcow2 -b $P/prep.qcow2 $D/o.qcow2; cp $P/vars.fd $D/vars.fd
python3 -I "$VM"/win11/harness/server.py $D/pay $R 8471 > /dev/null 2>&1 9>&- & S=$!
timeout ${WINSECS:-400} qemu-system-x86_64 -machine q35,accel=kvm -cpu host -smp 4 -m 4096 -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.fd -drive if=pflash,format=raw,file=$D/vars.fd \
 -device ahci,id=ahci -drive id=disk,file=$D/o.qcow2,if=none,format=qcow2 -device ide-hd,drive=disk,bus=ahci.0 -netdev user,id=n0 -device e1000e,netdev=n0 $QEMUX -display none -vnc 127.0.0.1:49 -monitor unix:$D/mon,server,nowait -serial none > $D/q.log 2>&1 9>&- & V=$!
wait $V; ls -la $R | cut -c25-
