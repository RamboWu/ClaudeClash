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
clang -Wall -Werror -mmacosx-version-min=14.0 -c Network/Socket.c -o "$temp/socket.o"
swiftc -target arm64-apple-macosx14.0 -parse-as-library -import-objc-header Network/Socket.h Network/Guard.swift "$temp/socket.o" -o "$app/Contents/Helpers/ClaudeClashNetwork"
codesign -f -s - "$app/Contents/Helpers/ClaudeClashNetwork"
printf 'let networkDigest = "%s"\n' "$(shasum -a 256 < "$app/Contents/Helpers/ClaudeClashNetwork"|cut -d' ' -f1)" >> "$temp/RuntimePins.swift"
clang -Wall -Werror -O2 -mmacosx-version-min=14.0 Supervisor.c -o "$app/Contents/Helpers/ClaudeClashSupervisor"
codesign -f -s - "$app/Contents/Helpers/ClaudeClashSupervisor"
./Isolation/build.sh "$app/Contents/Helpers/ClaudeClashLockedRun"
codesign -f -s - "$app/Contents/Helpers/ClaudeClashLockedRun"
clang -Wall -Werror -O2 -mmacosx-version-min=14.0 Isolation/locked-fixture.c -o "$app/Contents/Helpers/ClaudeClashProbe"
codesign -f -s - "$app/Contents/Helpers/ClaudeClashProbe"
cp Info.plist "$app/Contents/"
cp AppIcon.icns "$app/Contents/Resources/"
/usr/bin/python3 Isolation/chrome-block.py "$app/Contents/Resources/Chrome-Quarantine.mobileconfig"
extra=()
if [[ "${CC_FIELD_BUILD:-0}" == 1 ]]; then
  extra=(-D FIELD_TEST -D LIVE_FIXTURE Isolation/Field/Field.swift Isolation/Live.swift)
fi
if [[ "${CC_SYSTEM_FILTER:-0}" == 1 ]]; then
  extra=(-D SYSTEM_FILTER Filter/HostBridge.swift)
fi
swiftc "${extra[@]+"${extra[@]}"}" -import-objc-header Network/Socket.h "$temp/socket.o" Network/Lease.swift -swift-version 5 -target arm64-apple-macosx14.0 -parse-as-library "$temp/RuntimePins.swift" Filter/Decision.swift Isolation/Dedicated.swift Isolation/OwnedSocket.swift Isolation/LaunchLock.swift Isolation/ManagedChannel.swift Isolation/LuLuGate.swift Isolation/Bootstrap.swift Engine.swift Safety.swift Route.swift App.swift -o "$app/Contents/MacOS/ClaudeClash"
xattr -cr "$app"
if [[ "${CC_SYSTEM_FILTER:-0}" == 1 ]]; then
  ./Filter/sign-bundle.sh "$app" "$temp"
else
  codesign -s - --force "$app"
fi
codesign --verify --deep --strict "$app"
mkdir -p "$(dirname "$dest")"
ditto --norsrc --noextattr "$app" "$dest"
codesign --verify --deep --strict "$dest"
echo "$dest"
