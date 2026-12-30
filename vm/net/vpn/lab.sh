#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Start and stop the VPN server in a network of its own
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: LAB=n picks one of several labs (3) | ns.sh start [k=v..]: the lab server in a network of its own, where it may use ports 500 and 4500 and raw sockets; tap0 (10.55.0.1) is a cable for PPTP | ns.sh run <command..>: runs a command (a VM) in there | ns.sh stop
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
V="$VM"/net/vpn; L=${LAB:-3}; N="nsenter --preserve-credentials -U -n -t $(cat $V/ns$L.pid 2>/dev/null)"
case $1 in
start) shift; unshare -Urn sleep infinity > /dev/null 2>&1 & echo $! > $V/ns$L.pid; sleep 0.5; N="nsenter --preserve-credentials -U -n -t $!"; $N ip link set lo up; $N ip tuntap add tap0 mode tap; $N ip addr add 10.55.0.1/24 dev tap0; $N ip link set tap0 up; cd $V; setsid $N python3 vpnd.py "$LDX_WORK/vpn$L.log" ike=500 natt=4500 pptp=1 "$@" > w$L.out 2>&1 & sleep 2; pgrep -f "vpnd.py .*/vpn$L.log" | tail -1 > $V/vpnd$L.pid; tail -2 "$LDX_WORK/vpn$L.log";;
run) shift; $N "$@";;
stop) kill $(cat $V/vpnd$L.pid) $(cat $V/ns$L.pid);;
esac
