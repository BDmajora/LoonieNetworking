#!/bin/bash
# PROJECT:     LoonieNetworking
# LICENSE:     GPL-3.0-or-later (https://spdx.org/licenses/GPL-3.0-or-later)
# PURPOSE:     Refresh src/ and patches/ from a LiberNT tree, uncommitted work included
# COPYRIGHT:   Copyright 2026 LoonieNetworking contributors
#
# Usage: scripts/sync-from-libernt.sh <LiberNT tree> [<commit the patch starts from>]
# Without the second argument the patch starts from the tree's last commit.
# Reads the LiberNT tree and never writes to it. src/ and patches/ are replaced.
set -euo pipefail
TREE=$(cd "${1:?usage: sync-from-libernt.sh <LiberNT tree> [<base>]}" && pwd -P)
HERE=$(cd "$(dirname "$0")/.." && pwd -P)
[ -f "$TREE/ntos/CMakeLists.txt" ] || { echo "$TREE is not a LiberNT tree" >&2; exit 1; }
mapfile -t WANT < <(grep -vE '^(#|!|$)' "$HERE/scripts/manifest.txt")
# Files outside src/ that the network work changes. Other work may have changed the shared ones too
HOOK=(base/applications/network/CMakeLists.txt base/applications/systemsettings base/services/CMakeLists.txt base/shell/explorer/trayflyouts.cpp
      base/shell/explorer/trayflyouts.h dll/3rdparty/mbedtls dll/win32/crypt32 dll/win32/mswsock dll/win32/ncrypt dll/win32/nsi dll/win32/secur32
      dll/win32/winhttp dll/win32/wininet dll/win32/ws2_32 dll/win32/wshtcpip drivers/base/kdnet drivers/network/dd/CMakeLists.txt
      drivers/network/netadaptercx image/data media/drivers/etc media/doc/WINESYNC.txt modules/rostests/apitests/CMakeLists.txt
      modules/rostests/apitests/crypt32 sdk/include/libernt/libs/mbedtls submodules/host-tests/CMakeLists.txt submodules/host-tests/hostwdk)
export GIT_OPTIONAL_LOCKS=0
cd "$TREE"
BASE=$(git rev-parse --verify "${2:-HEAD}^{commit}")
OUT=(); for s in "${WANT[@]}"; do OUT+=(":(exclude)$s"); done
if git diff --quiet "$BASE" -- "${HOOK[@]}" "${OUT[@]}"; then
    echo "the rest of the tree does not differ from the base: name the commit that the patch starts from" >&2; exit 1
fi
NEW=$(mktemp -d "$HERE/.src-new.XXXXXX")
trap 'rm -rf "$NEW"' EXIT
git ls-files -z -c -o --exclude-standard -- "${WANT[@]}" |
    while IFS= read -r -d '' f; do [ -f "$f" ] && printf '%s\0' "$f"; done |
    sort -zu | rsync -a --from0 --files-from=- ./ "$NEW/"
chmod 755 "$NEW"
rm -rf "$HERE/src"; mv "$NEW" "$HERE/src"; trap - EXIT
{ git diff --no-ext-diff --no-textconv "$BASE" -- "${HOOK[@]}" "${OUT[@]}"
  git ls-files -z -o --exclude-standard -- "${HOOK[@]}" "${OUT[@]}" | while IFS= read -r -d '' f; do git diff --no-ext-diff --no-textconv --no-index /dev/null "$f" || true; done
} > "$HERE/patches/rest-of-tree.patch"
echo "base $BASE" > "$HERE/patches/libernt-base.txt"
echo "src: $(find "$HERE/src" -type f | wc -l) files; $(cat "$HERE/patches/libernt-base.txt")"
