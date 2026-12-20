#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
bundle="${1:?Expected the macOS bundle directory}"
mkdir -p "$bundle/dmg"
work=$(mktemp -d "$bundle/dmg/.image.XXXXXXXX")
trap 'rm -rf "$work"' EXIT
mkdir "$work/image"
ditto "$bundle/macos/QuickSave.app" "$work/image/QuickSave.app"
ln -s /Applications "$work/image/Applications"

# Leave room for filesystem metadata and allocation overhead. The automatic
# size estimate can exhaust the image even with free space on the runner.
size_kib=$(du -sk "$work/image" | cut -f1)
size_mib=$((size_kib / 1024 + 64))
df -h "$work"

# The hosted runner can briefly refuse to allocate a disk image. Retry only
# that failure, using a fresh output path so a partial image is never accepted.
for attempt in 1 2 3; do
  image="$work/QuickSave-$attempt.dmg"
  if LC_ALL=C hdiutil create -volname QuickSave -size "${size_mib}m" -srcfolder "$work/image" \
      -format UDZO "$image" 2>"$work/error"; then
    test -s "$image"
    hdiutil verify "$image"
    mv "$image" "$bundle/dmg/QuickSave.dmg"
    exit 0
  fi
  cat "$work/error" >&2
  if [[ $attempt == 3 ]] || ! grep -Fq 'create failed - Resource busy' "$work/error"; then
    exit 1
  fi
  sleep "$((attempt * 5))"
done
