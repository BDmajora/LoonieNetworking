#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run test programs on a throwaway copy of Windows 11 as a normal user
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: wapi.sh <run> "<full exe path> <test>"...: API tests on Windows 11 (throwaway copy of the disk), results in win.<run>
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
exec 9> $LDX_WORK/win.lock; flock 9
r=$1; shift; D=$(mktemp -d); R=$LDX_WORK/win.$r; mkdir -p $R; trap 'rm -rf "$D"' EXIT
{ printf '@echo off\r\nmkdir C:\\p 2>nul\r\ncd /d C:\\p\r\n'
for c in "$@"; do p=${c%% *}; e=$(basename "$p"); t=${c#* }; o=${e%.exe}.$t; cp "$p" $D/
printf 'if not exist %s curl -s -o %s http://10.0.2.2:8471/%s\r\n%s %s > %s.txt 2>&1\r\ncurl -s -T %s.txt http://10.0.2.2:8471/%s.txt\r\n' $e $e $e $e $t $o $o $o; done
printf 'shutdown /s /t 0\r\n'; } > $D/run.cmd
export TMPDIR=$LDX_WORK/wintmp; mkdir -p $TMPDIR
setsid timeout ${WINSECS:-540} $LDX_WIN11/run-win11.sh $D $R > $D/wapi.log 2>&1 & J=$!; trap 'pkill -TERM -s $J 2>/dev/null; rm -rf "$D"' EXIT; trap 'exit 1' TERM INT; wait $J
cd $R; grep -HE "Test failed|tests executed" *.txt | cut -c1-230 | tail -${TAIL:-40}
