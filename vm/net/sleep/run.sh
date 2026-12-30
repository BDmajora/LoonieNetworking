#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Suspend LiberNT with an open connection and wake it
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: sl.sh <run> <iso> <rounds>: suspends LiberNT with an open connection; the host wakes it 4 s after QEMU reports the suspend
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
Q="$VM/qmp.py"; H="$VM"/net/sleep; D=$LDX_WORK/vm.$1
[ -z "${TWO:-}" ] || NIC="-netdev user,id=dbg,net=10.9.9.0/24,restrict=on -device e1000e,netdev=dbg,addr=0x3 -netdev user,id=n0 -device ${TWO},netdev=n0,addr=0x4"
python3 $H/echo.py 8490 $H/$1.log & E=$!; trap 'kill $E' EXIT
E1=${EXE:-slp.exe}
printf 'ping -n 6 127.0.0.1 > nul\nmd x:\\w\ncopy %%R%%\\%s x:\\w\ncd /d x:\\w\n%s 10.0.2.2 8490 %s\n' $E1 $E1 ${3:-1} > $H/go.cmd
VGA="${VGA:--vga none -device bochs-display}" LDX_ISO=$(realpath $LN_IMAGES/$2.iso) IMG=64 XTRA="${NIC:--netdev user,id=n0 -device e1000e,netdev=n0} -global ICH9-LPC.disable_s3=0" "$VM/run-tests.sh" $1 $H/go.cmd ${SECS:-70} $H/${EXE:-slp.exe} & R=$!
sleep 12; while kill -0 $R 2>/dev/null; do [ -s $H/$1.log ] && break; grep -aq "SLP .* end" $D/state/serial.log 2>/dev/null && break; sleep 1; if timeout 5 python3 "$Q" $D/state query-status 2>/dev/null | grep -q "'suspended'"; then echo "suspended $(date +%T)"; sleep 4; python3 "$Q" $D/state system_wakeup; sleep 2; fi; done
tr -d "\r\000" < $D/state/serial.log | grep -a "SLP .*end" >/dev/null; tr -d "\r\000" < $D/state/serial.log | grep -a "SLP \|link changed\|Assertion\|BugCheck\|Resumed\|0x20000009F" | cut -c1-170
kill $(cat $D/state/pid) 2>/dev/null; tr -d "\r" < $H/$1.log
