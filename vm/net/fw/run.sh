#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Firewall cases on LiberNT or Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: run.sh <run> <iso name|win> <script>: firewall results on LiberNT or Windows 11 -> fw/<run>.txt and fw/<run>.log (what the peer saw)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
r=$1 i=$2 s=$(realpath "$3") || exit 1; cd "$VM"/net; ./netlab.sh start; P=$(cat run/ns); N="nsenter --preserve-credentials -U -n -t $P"
$N python3 -I fw/fwpeer.py $PWD/fw/$r.log & D=$!; trap 'kill $D' EXIT
if [ $i = win ]; then
    T=$(mktemp -d); cp fw/fwprobe.exe $T/; cp "$s" $T/s.txt
    { printf '@echo off\r\nmkdir C:\\p\r\ncd /d C:\\p\r\n'; for f in fwprobe.exe s.txt; do printf 'curl -s -o %s http://10.0.2.2:8471/%s\r\n' $f $f; done; printf 'ping -n 15 127.0.0.1 >nul\r\nfwprobe.exe s.txt > out.txt 2>&1\r\ncurl -s -T out.txt http://10.0.2.2:8471/out.txt\r\nreg export HKLM\\SYSTEM\\CurrentControlSet\\Services\\SharedAccess\\Parameters\\FirewallPolicy fw.reg /y >nul\r\ncurl -s -T fw.reg http://10.0.2.2:8471/fw.reg\r\nshutdown /s /t 0\r\n'; } > $T/run.cmd
    (exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-900} "$VM/win11/run-win11.sh" $T $T.r > win.log 2>&1); tr -d '\r' < $T.r/out.txt > fw/$r.txt; [ -f $T.r/fw.reg ] && iconv -f utf-16 -t utf-8 $T.r/fw.reg | tr -d '\r' > fw/$r.reg; rm -rf $T $T.r
else
    g=$(mktemp); cp "$s" fw/s.txt; { echo 'mkdir %R%\out'; echo 'ping -n 4 127.0.0.1 > nul'; echo 'cd /d %R%'; echo 'copy fwprobe.exe C:\'; echo 'C:\fwprobe.exe s.txt > %R%\out\o.txt 2>&1'; } > $g
    (cd fw; NETLAB=1 PATH=$PWD/../bin:$PATH LDX_ISO=$LN_IMAGES/$i.iso IMG=32 "$VM/run-tests.sh" $r $g ${SECS:-900} fwprobe.exe s.txt); rm $g; tr -d '\r' < $LDX_WORK/vm.$r/fat/out/o.txt > fw/$r.txt
fi
