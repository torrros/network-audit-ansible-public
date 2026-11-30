#!/usr/bin/env bash
set -euo pipefail
umask 077

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

SOURCE="$HOME/.ansible/collections/ansible_collections/arubanetworks/aos_switch"
PARENT="$HOME/.ansible/patched-collections/ansible_collections/arubanetworks"
TARGET="$PARENT/aos_switch"

FILE="plugins/cliconf/arubaoss.py"

ORIGINAL="7d6d9e7fc807c565039c226a121992a7db9fe80c306a7d045276a7771da2cf1b"
PATCHED="fa21b9a3440076d103b1548c2dbd6cdc673a63c0403b3f3ceec3981cc9ac734d"

if [[ -e "$TARGET" ]]; then
    echo "$PATCHED  $TARGET/$FILE" | sha256sum -c -
    echo "Patched collection already installed."
    exit 0
fi

python3 - "$SOURCE/MANIFEST.json" <<'PY'
import json
import sys

with open(sys.argv[1]) as f:
    assert json.load(f)["collection_info"]["version"] == "1.7.0"
PY

echo "$ORIGINAL  $SOURCE/$FILE" | sha256sum -c -

mkdir -p "$PARENT"

TMP="$(mktemp -d "$PARENT/.aruba-patch.XXXXXX")"
trap 'rm -rf "$TMP"' EXIT

cp -aL "$SOURCE" "$TMP/aos_switch"

patch --batch --forward \
    -d "$TMP/aos_switch" \
    -p1 < "$HERE/arubaoss-cliconf.patch"

echo "$PATCHED  $TMP/aos_switch/$FILE" | sha256sum -c -

mv -T "$TMP/aos_switch" "$TARGET"

echo "Patched collection installed: $TARGET"
