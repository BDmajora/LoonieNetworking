#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     DHCP scenarios on LiberNT or Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: run.sh <run> <iso name|win> "<scenario secs ...>": DHCP scenarios on LiberNT or Windows 11 -> dhcp/<run>.txt and dhcp/<run>.log (what the server saw)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
cd "$VM"/net; r=$1 i=$2 s=$3; L=$PWD/dhcp/$r.log
./netlab.sh stop > /dev/null 2>&1; NODHCP=1 ./netlab.sh start; P=$(cat run/ns); N="nsenter --preserve-credentials -U -n -t $P"
$N python3 -I dhcp/dhcplab.py $L & D=$!; trap 'kill $D; ./netlab.sh stop > /dev/null 2>&1' EXIT
if [ $i = win ]; then
    T=$(mktemp -d); cp dhcp/dhcpprobe.exe $T/
    printf '@echo off\r\nmkdir C:\\p\r\ncd /d C:\\p\r\ncurl -s -o dhcpprobe.exe http://10.0.2.2:8471/dhcpprobe.exe\r\nping -n 15 127.0.0.1 >nul\r\ndhcpprobe.exe %s > out.txt 2>&1\r\ncurl -s -T out.txt http://10.0.2.2:8471/out.txt\r\nshutdown /s /t 0\r\n' "$s" > $T/run.cmd
    (exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-300} "$VM/win11/run-win11.sh" $T $T.r > win.log 2>&1); tr -d '\r' < $T.r/out.txt > dhcp/$r.txt; rm -rf $T $T.r
else
    g=$(mktemp); { echo 'mkdir %R%\out'; echo 'ping -n 4 127.0.0.1 > nul'; echo 'copy %R%\dhcpprobe.exe C:\'; echo "C:\\dhcpprobe.exe $s > %R%\\out\\o.txt 2>&1"; } > $g
    NETLAB=1 PATH=$PWD/bin:$PATH LDX_ISO=$LN_IMAGES/$i.iso IMG=32 "$VM/run-tests.sh" $r $g ${SECS:-200} dhcp/dhcpprobe.exe; rm $g; tr -d '\r' < $LDX_WORK/vm.$r/fat/out/o.txt > dhcp/$r.txt
fi
