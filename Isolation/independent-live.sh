#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
app="$HOME/Applications/CCStandaloneProbe.app"
exe="$app/Contents/MacOS/CCStandaloneProbe"
if [[ "${1:-}" == --build ]]; then
  [[ ! -e "$app" && ! -L "$app" ]] || exit 1
  mkdir -p "$app/Contents/MacOS"
  cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.claudeclash.standaloneprobe</string>
<key>CFBundleExecutable</key><string>CCStandaloneProbe</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
  swiftc -parse-as-library IndependentProbe.swift -o "$exe"
  codesign -s - -f "$app"
  shasum -a 256 "$exe"
  exit 0
fi
[[ "${1:-}" == --live ]] || exit 64
codesign --verify --deep --strict "$app"
failed=0
for launch in Terminal LaunchServices; do
  id=$(uuidgen)
  report="${TMPDIR%/}/cc-independent-$id"
  [[ ! -e "$report" ]] || exit 65
  if [[ "$launch" == Terminal ]]; then "$exe" "$id"; else open -g -n "$app" --args "$id"; fi
  for i in {1..90}; do
    if [[ -f "$report" ]]; then break; fi
    sleep .1
  done
  echo "$launch"
  cat "$report"
  echo
  # Absence of a response is inconclusive. Check the filter verdicts separately.
  if grep -Eq 'received=[1-9]' "$report"; then failed=1; fi
  rm "$report"
done
exit "$failed"
