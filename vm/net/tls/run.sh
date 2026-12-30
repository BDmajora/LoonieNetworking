#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     TLS servers and clients on LiberNT or Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: run.sh <run> <iso name|win> <script>: TLS results on LiberNT or Windows 11 -> tls/<run>.txt and tls/<run>.log (what the servers saw)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
r=$1 i=$2 s=$(realpath "$3") || exit 1; cd "$VM"/net; ./netlab.sh start; P=$(cat run/ns); N="nsenter --preserve-credentials -U -n -t $P"
$N python3 -W ignore tls/tlslab.py $PWD/tls/$r.log & D=$!; trap 'kill $D' EXIT; F="tlsprobe.exe pki/root.cer pki/client.pfx"
if [ $i = win ]; then
    T=$(mktemp -d); (cd tls; cp $F $T/); cp "$s" $T/s.txt
    { printf '@echo off\r\nmkdir C:\\p\r\ncd /d C:\\p\r\n'; for f in tlsprobe.exe root.cer client.pfx s.txt; do printf 'curl -s -o %s http://10.0.2.2:8471/%s\r\n' $f $f; done; printf 'ping -n 15 127.0.0.1 >nul\r\ntlsprobe.exe s.txt > out.txt 2>&1\r\ncurl -s -T out.txt http://10.0.2.2:8471/out.txt\r\nshutdown /s /t 0\r\n'; } > $T/run.cmd
    (exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-300} "$VM/win11/run-win11.sh" $T $T.r > win.log 2>&1); tr -d '\r' < $T.r/out.txt > tls/$r.txt; rm -rf $T $T.r
else
    g=$(mktemp); cp "$s" tls/s.txt; { echo 'mkdir %R%\out'; echo 'ping -n 4 127.0.0.1 > nul'; echo 'cd /d %R%'; echo 'tlsprobe.exe s.txt > %R%\out\o.txt 2>&1'; } > $g
    (cd tls; NETLAB=1 PATH=$PWD/../bin:$PATH LDX_ISO=$LN_IMAGES/$i.iso IMG=32 "$VM/run-tests.sh" $r $g ${SECS:-200} $F s.txt); rm $g; tr -d '\r' < $LDX_WORK/vm.$r/fat/out/o.txt > tls/$r.txt
fi
