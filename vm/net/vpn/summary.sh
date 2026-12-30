#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Print one line for every dial of the VPN probe
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: one line per dial: option, ms of last event, states, results
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
tr -d '\r\000' < $1 | awk '/^server options: /{o=$0; sub(/server options: /,"",o)} /^DIAL/{n++; op[n]=o} /notify1/{st=$6; er=$8; s[n]=s[n] " " $7 ($9!="0"?"/"$9:""); m[n]=$1} /^  error|^ sync|after 4|hangup|bulk|projection/{x=$0; sub(/ text.*/,"",x); gsub(/ +/," ",x); r[n]=r[n] x ";"} END{for(i=1;i<=n;i++) print op[i] " | " m[i] " ms |" s[i] " | " r[i]}'
