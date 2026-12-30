#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     A private network with one peer behind a tap device, without root
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: netlab.sh start | stop: a network with one peer (10.9.0.1) behind a tap device, without root.
# QEMU gets the tap through the wrapper in bin/ (needs NETLAB=1)
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
D=$VM/net; R=$D/run; mkdir -p $R
case $1 in
start)
    [ -f $R/pid ] && kill -0 $(cat $R/pid) 2>/dev/null && exit 0
    rm -f $R/*; setsid unshare -rn "$D/netlab.sh" inner > $R/log 2>&1 &
    for i in $(seq 30); do sleep 0.2; [ -S $R/tap.sock ] && exit 0; done; cat $R/log; exit 1;;
inner)
    cd $R
    echo $$ > $R/pid
    unshare -n sleep infinity & P=$!; sleep 0.3
    ip link add br0 type bridge; ip link set br0 up; ip tuntap add t0 mode tap $([ -n "$NOGSO" ] || echo vnet_hdr); ip link add v0 type veth peer name v1; ip link set v1 netns $P
    ip link set t0 master br0; ip link set v0 master br0; ip link set t0 up txqueuelen 5000; ip link set v0 up
    nsenter -n -t $P sh -c "ip link set lo up; ip addr add 10.9.0.1/24 dev v1; ip link set v1 up; ip -6 addr add fd09::1/64 dev v1; sysctl -qw net.ipv4.tcp_rmem='4096 131072 33554432' net.ipv4.tcp_wmem='4096 262144 33554432'; exec $D/netpeer" & echo $! > $R/peer
    echo $P > $R/ns; trap "kill $P; kill \$(jobs -p)" EXIT
    N=$P; while true; do if [ -s ctl ]; then read d l r < ctl; rm ctl; tc qdisc del dev t0 root; tc qdisc del dev v0 root; g=65535
        if [ "$d$l" != 00 ]; then g=1; h=$(echo "$d/2" | bc -l); for i in t0 v0; do tc qdisc add dev $i root netem limit 20000 delay ${h}ms loss $l% ${r:+rate $r}; done; fi
        nsenter -n -t $N ip link set v1 gso_max_segs $g; touch ctl.done; fi 2>/dev/null; sleep 0.1; done &
    python3 "$D/tapserve.py" $R/tap.sock t0;;
stop) kill $(cat $R/pid) $(cat $R/ns); sleep 0.3; pkill -P $(cat $R/pid); true;;
esac
