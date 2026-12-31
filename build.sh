#!/bin/bash
set -eu
cd "$(dirname "$0")"
dest="${1:-build/ClaudeClash.app}"
temp=$(mktemp -d /tmp/ccbuild.XXXXXXXX)
trap 'rm -rf "$temp"' EXIT
[[ ! -e "$dest" && ! -L "$dest" ]] || { echo "Destination exists: $dest" >&2; exit 1; }
./runtime-pins.sh > "$temp/RuntimePins.swift"
app="$temp/ClaudeClash.app"
mkdir -p "$app/Contents/MacOS" "$app/Contents/Resources"
mkdir -p "$app/Contents/Helpers"
clang -Wall -Werror -O2 -mmacosx-version-min=14.0 Supervisor.c -o "$app/Contents/Helpers/ClaudeClashSupervisor"
codesign -f -s - "$app/Contents/Helpers/ClaudeClashSupervisor"
cp Info.plist "$app/Contents/"
cp AppIcon.icns "$app/Contents/Resources/"
swiftc -swift-version 5 -target arm64-apple-macosx14.0 -parse-as-library "$temp/RuntimePins.swift" Engine.swift Safety.swift Route.swift App.swift -o "$app/Contents/MacOS/ClaudeClash"
xattr -cr "$app"
codesign -s - --force "$app"
codesign --verify --deep --strict "$app"
mkdir -p "$(dirname "$dest")"
ditto --norsrc --noextattr "$app" "$dest"
codesign --verify --deep --strict "$dest"
echo "$dest"
