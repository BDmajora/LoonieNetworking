#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run a probe and its peer on LiberNT or Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: gen.sh <dir> <run> <iso name|win> <peer.py> <probe.exe> [args]: runs a probe on LiberNT or Windows 11 with its peer -> <dir>/<run>.txt and .log
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
cd "$VM"/net; d=$1 r=$2 i=$3 p=$4 e=$5; shift 5; a="$*"; ./netlab.sh start; P=$(cat run/ns); N="nsenter --preserve-credentials -U -n -t $P"
$N python3 -I $d/$p $PWD/$d/$r.log & D=$!; trap 'kill $D' EXIT
if [ $i = win ]; then
    T=$(mktemp -d); cp $d/$e ${X:+$d/$X} $T/
    printf "@echo off\r\nmkdir C:\\\\p\r\ncd /d C:\\\\p\r\ncurl -s -o %s http://10.0.2.2:8471/%s\r\n${X:+curl -s -o $X http://10.0.2.2:8471/$X\r\n}ping -n 15 127.0.0.1 >nul\r\n%s %s > out.txt 2>&1\r\ncurl -s -T out.txt http://10.0.2.2:8471/out.txt\r\nshutdown /s /t 0\r\n" $e $e $e "$a" > $T/run.cmd
    (exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-600} "$VM/win11/run-win11.sh" $T $T.r > win.log 2>&1); tr -d '\r' < $T.r/out.txt > $d/$r.txt; rm -rf $T $T.r
else
    g=$(mktemp); { echo 'mkdir %R%\out'; echo 'ping -n 4 127.0.0.1 > nul'; echo 'cd /d %R%'; echo "copy $e C:\\"; [ -z "$X" ] || echo "copy $X C:\\"; echo "cd /d C:\\"; echo "C:\\$e $a > %R%\\out\\o.txt 2>&1"; } > $g
    (cd $d; NETLAB=1 PATH=$PWD/../bin:$PATH LDX_ISO=$LN_IMAGES/$i.iso IMG=32 "$VM/run-tests.sh" $r $g ${SECS:-600} $e $X); rm $g; tr -d '\r' < $LDX_WORK/vm.$r/fat/out/o.txt > $d/$r.txt
fi
