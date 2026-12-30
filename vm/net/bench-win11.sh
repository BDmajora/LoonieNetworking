#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Measure speed, delay and loss on Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: win.sh <run>: netbench on Windows 11 -> net/<run>.txt
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
cd "$VM"/net; ./netlab.sh start; P=$(mktemp -d); cp netbench.exe $P/
printf '@echo off\r\nmkdir C:\\p\r\ncd /d C:\\p\r\ncurl -s -o netbench.exe http://10.0.2.2:8471/netbench.exe\r\nipconfig /all\r\nping -n 25 127.0.0.1 >nul\r\nnetbench.exe 10.9.0.1 %s > %s.txt 2>&1\r\ncurl -s -T %s.txt http://10.0.2.2:8471/%s.txt\r\nshutdown /s /t 0\r\n' "$(cat set.txt)" $1 $1 $1 > $P/run.cmd
(exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-300} "$VM/win11/run-win11.sh" $P $P.r > win.log 2>&1); cp $P.r/$1.txt . ; rm -rf $P $P.r; cat $1.txt
