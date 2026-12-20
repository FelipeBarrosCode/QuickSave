#!/bin/bash
# SPDX-License-Identifier: GPL-3.0-only
set -euo pipefail
: "${APPLE_TEAM_ID:?}" "${APPLE_CERTIFICATE:?}" "${APPLE_CERTIFICATE_PASSWORD:?}"
work=$(mktemp -d "$RUNNER_TEMP/sign.XXXXXXXX")
keychain="$work/sign.keychain-db"
original=()
security list-keychains -d user > "$work/search-list"
while IFS= read -r path; do
  [[ -n "$path" ]] && original+=("$path")
done < <(sed -E 's/^[[:space:]]*"([^"]*)"[[:space:]]*$/\1/' "$work/search-list")
[[ ${#original[@]} -gt 0 ]] || { echo 'Cannot preserve runner keychain search list'; exit 1; }
cleanup() {
  security list-keychains -d user -s "${original[@]}" || echo '::warning::Could not restore runner keychain search list'
  security delete-keychain "$keychain" 2>/dev/null || true
  rm -rf "$work"
}
trap cleanup EXIT
password=$(openssl rand -hex 32)
security create-keychain -p "$password" "$keychain"
security list-keychains -d user -s "$keychain" "${original[@]}"
security unlock-keychain -p "$password" "$keychain"
security set-keychain-settings -lut 14400 "$keychain"
printf '%s' "$APPLE_CERTIFICATE" | base64 -D > "$work/cert.p12"
security import "$work/cert.p12" -k "$keychain" -P "$APPLE_CERTIFICATE_PASSWORD" -T /usr/bin/codesign
rm "$work/cert.p12"
unset APPLE_CERTIFICATE APPLE_CERTIFICATE_PASSWORD
echo 'Configuring signing access on the temporary private key'
security set-key-partition-list -S apple-tool:,apple:,codesign: -t private -k "$password" "$keychain" >/dev/null
echo 'Checking Developer ID identity for the configured team'
identity=$(security find-identity -v -p codesigning "$keychain" | awk -v team="($APPLE_TEAM_ID)" '/Developer ID Application:/ && index($0,team) {print $2}')
[[ $identity =~ ^[0-9A-Fa-f]{40}$ ]] || { echo 'Expected one Developer ID Application identity for the team'; exit 1; }
sign() {
  echo "Signing $(basename "$1")"
  codesign --force --keychain "$keychain" --sign "$identity" --timestamp --options runtime "$1"
  codesign --verify --strict --verbose=2 "$1"
}
helper=apps/desktop/src-tauri/gen/release/rclone
if [[ $1 == helper ]]; then
  sign "$helper"
  exit 0
fi
: "${APPLE_ID:?}" "${APPLE_PASSWORD:?}"
notarize() {
  xcrun notarytool submit "$1" --apple-id "$APPLE_ID" --password "$APPLE_PASSWORD" --team-id "$APPLE_TEAM_ID" --wait --output-format json > "$work/result.json"
  python3 -c 'import json,sys; result=json.load(open(sys.argv[1])); print(result["id"],result["status"]); sys.exit(result["status"] != "Accepted")' "$work/result.json"
  xcrun stapler staple "$2"
  xcrun stapler validate "$2"
}
bundle="target/$TARGET/release/bundle"
app="$bundle/macos/QuickSave.app"
cmp "$helper" "$app/Contents/Resources/resources/rclone"
sign "$app"
codesign --verify --deep --strict "$app"
ditto -c -k --keepParent "$app" "$work/QuickSave.zip"
notarize "$work/QuickSave.zip" "$app"
spctl --assess --type execute --verbose "$app"
mkdir -p "$bundle/dmg" "$work/image"
ditto "$app" "$work/image/QuickSave.app"
ln -s /Applications "$work/image/Applications"
dmg="$bundle/dmg/QuickSave.dmg"
hdiutil create -volname QuickSave -srcfolder "$work/image" -format UDZO "$dmg"
sign "$dmg"
notarize "$dmg" "$dmg"
codesign --verify --strict "$dmg"
