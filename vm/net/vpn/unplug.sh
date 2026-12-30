#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Pull the network cable of a running machine
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: unplug.sh <vm state dir> <server log> <seconds>: pulls the cable of n0 when the probe says so, and plugs it in again
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../../env.sh"
n=$(stat -c %s $2); while ! tail -c +$n $2 | grep -aq "x=unplug"; do sleep 0.2; done
Q="$VM/qmp.py"; python3 "$Q" $1 "hmp:set_link n0 off"; sleep $3; python3 "$Q" $1 "hmp:set_link n0 on"
