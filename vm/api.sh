#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run test programs on LiberNT with the standard display
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: api.sh <run> <iso without .iso> <secs> "<exe path> <test>"...: 32-bit test programs on LiberNT with the standard display
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/env.sh"

r=$1 i=$(realpath $LN_IMAGES/$2.iso) s=$3; shift 3
W=$(mktemp -d "$LDX_WORK/api.XXXXXX"); trap 'rm -rf "$W"' EXIT
F=(); for c in "$@"; do e=${c%% *}; [[ " ${F[*]} " == *" $e "* ]] || F+=("$e"); a=${c#* }; echo "$(basename $e) $a"; done > "$W/list.txt"
for c in "$@"; do e=${c%% *}; [[ " ${F[*]} " == *" $e "* ]] || F+=("$e"); done
sed "s/%LIMIT%/${LIMIT:-120}/" "$VM/guest/tests.cmd" > "$W/go.cmd"
[ -z "${PRECMD:-}" ] || { printf '%s\n' "$PRECMD" | cat - "$W/go.cmd" > "$W/go2"; mv "$W/go2" "$W/go.cmd"; }
LDX_ISO=$i IMG=${IMG:-128} "$VM/run-tests.sh" "$r" "$W/go.cmd" "$s" "${F[@]}" ${TRUN:-$LDX_TRUN32} "$W/list.txt" > /dev/null 2>&1
d=$LDX_WORK/vm.$r; echo "== $r"; for f in $d/fat/out/*.txt; do printf '%-40s %s\n' "$(basename "$f" .txt)" "$(tr -d '\r' < "$f" | grep -aE "tests executed|TRUN" | tr '\n' ' ' | cut -c1-150)"; done
