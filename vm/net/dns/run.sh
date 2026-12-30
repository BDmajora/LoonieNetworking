#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Name lookups on LiberNT or Windows 11
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: run.sh <run> <iso name|win> <script>: the lookups of a script on LiberNT or Windows 11 -> dns/<run>.txt and dns/<run>.log (what the servers saw)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
r=$1 i=$2 s=$(realpath "$3") || exit 1; cd "$VM"/net; L=$PWD/dns/$r.log
LABDNS=1 ./netlab.sh start; P=$(cat run/ns); N="nsenter --preserve-credentials -U -n -t $P"
$N sh -c 'ip addr add 10.9.0.12/24 dev v1; ip addr add 10.9.0.13/24 dev v1' 2>/dev/null
$N python3 -I dns/dnslab.py $L & D=$!; trap 'kill $D' EXIT
if [ $i = win ]; then
    T=$(mktemp -d); cp dns/dnsprobe.exe $T/; sed 's/$/\r/' "$s" > $T/s.txt
    printf '@echo off\r\nmkdir C:\\p\r\ncd /d C:\\p\r\ncurl -s -o dnsprobe.exe http://10.0.2.2:8471/dnsprobe.exe\r\ncurl -s -o s.txt http://10.0.2.2:8471/s.txt\r\nping -n 15 127.0.0.1 >nul\r\npowershell -c "Get-NetIPAddress -IPAddress 10.0.2.15 | %%%% { Set-DnsClientServerAddress -InterfaceIndex $_.InterfaceIndex -ServerAddresses 10.9.0.12,10.9.0.13; Disable-NetAdapter -Name $_.InterfaceAlias -Confirm:$false }"\r\nping -n 4 127.0.0.1 >nul\r\nipconfig /all > out.txt\r\nipconfig /flushdns >nul\r\ndnsprobe.exe s.txt >> out.txt 2>&1\r\npowershell -c "Get-NetAdapter | Enable-NetAdapter"\r\nping -n 8 127.0.0.1 >nul\r\ncurl -s -T out.txt http://10.0.2.2:8471/out.txt\r\nshutdown /s /t 0\r\n' > $T/run.cmd
    (exec 9> $LDX_WORK/win.lock; flock 9; NETLAB=1 PATH=$PWD/bin:$PATH QT=${QT:-300} "$VM/win11/run-win11.sh" $T $T.r > win.log 2>&1); tr -d '\r' < $T.r/out.txt > dns/$r.txt; rm -rf $T $T.r
else
    g=$(mktemp); cp "$s" dns/s.txt; { echo 'mkdir %R%\out'; echo 'ping -n 4 127.0.0.1 > nul'; echo 'ipconfig /all > %R%\out\o.txt'; echo 'copy %R%\dnsprobe.exe C:\'; echo 'C:\dnsprobe.exe %R%\s.txt >> %R%\out\o.txt 2>&1'; } > $g
    NETLAB=1 PATH=$PWD/bin:$PATH LDX_ISO=$LN_IMAGES/$i.iso IMG=32 "$VM/run-tests.sh" $r $g ${SECS:-200} dns/dnsprobe.exe dns/s.txt; rm $g; tr -d '\r' < $LDX_WORK/vm.$r/fat/out/o.txt > dns/$r.txt
fi
