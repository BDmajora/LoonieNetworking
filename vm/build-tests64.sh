#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Build one of LiberNT's API test programs for 64 bits
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: build-tests64.sh <wlanapi|rasapi32|dnsapi|...> <output exe>
# The 64-bit build has the API tests switched off. This adds one of them to modules/CMakeLists.txt and takes it out again.
set -eu
. "$(dirname "${BASH_SOURCE[0]}")/env.sh"
N=${1:?usage: build-tests64.sh <test program> <output exe>} O=$(realpath -m "${2:?missing output exe}")
L=$LDX_TREE/modules/CMakeLists.txt; K=$(mktemp); cp -p "$L" "$K"
trap 'cp -p "$K" "$L"; rm -f "$K"' EXIT
printf '\ninclude_directories(rostests/apitests/include)\nadd_subdirectory(rostests/apitests/%s)\n' "$N" >> "$L"
CCACHE_DISABLE=1 ninja -C "$LDX_OUT64" "${N}_apitest"
cp "$LDX_OUT64/modules/rostests/apitests/$N/${N}_apitest.exe" "$O"
