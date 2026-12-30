#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Measure speed, delay and loss on LiberNT
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: lib.sh <run> <iso name>: netbench on LiberNT -> net/<run>.txt
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
cd "$VM"/net; ./netlab.sh start; g=$(mktemp)
{ echo 'mkdir %R%\out'; echo 'ipconfig /all > %R%\out\ip0.txt'; echo 'ping -n 6 10.9.0.1 > %R%\out\ping.txt'; echo 'copy %R%\netbench.exe C:\'
echo "C:\\netbench.exe 10.9.0.1 $(cat set.txt) > %R%\\out\\nb.txt 2>&1"; } > $g
NETLAB=1 PATH=$PWD/bin:$PATH LDX_ISO=$LN_IMAGES/$2.iso IMG=32 "$VM/run-tests.sh" $1 $g ${SECS:-200} netbench.exe; rm $g; d=$LDX_WORK/vm.$1/fat/out; cp $d/nb.txt $1.txt; cat $1.txt
