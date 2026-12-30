#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Run the Wi-Fi tests on LiberNT
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: wl.sh <run> <iso> [tests...]: 64-bit Wi-Fi tests on LiberNT, then their failures
. "$(dirname "$(realpath "${BASH_SOURCE[0]}")")/../env.sh"
S=$LDX_WORK; r=$1 i=$2; shift 2
[ $# -gt 0 ] || set -- WlanConnectionEvents WlanProfileXml WlanProfileStore WlanProfilePosition WlanProfileKeyMaterial WlanIhvControl WlanConnectionRecovery WlanReconnectAfterLostRoam WlanReconnectAfterPeerKick WlanReconnectAfterIncompleteRoam WlanServiceSettings WlanAutoSwitch WlanAdapterIdentity WlanIfTableChurn WlanScanDetachRace WlanScanUtility WlanReasonStrings
A=(); for t in "$@"; do A+=("$S/x64/wlanapi64.exe $t"); done
LIMIT=${LIMIT:-90} timeout 1200 "$VM"/api.sh $r $i ${SECS:-700} "${A[@]}" | sed 's/(0 marked as todo, //;s/TRUN done//'
grep -aH "Test failed\|Assertion" $LDX_WORK/vm.$r/fat/out/*.txt | tr -d '\r' | sed 's/.*wlanapi64\.//' | cut -c1-260 | head -${N:-70}
