#!/bin/bash
set -eu
cd "$(dirname "$0")"
d=$(mktemp -d /tmp/ccfilter.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
bundle="$d/local.claudeclash.client.filter.systemextension"
mkdir -p "$bundle/Contents/MacOS"
cp Info.plist "$bundle/Contents/"
plutil -lint Info.plist Host.entitlements Provider.entitlements
swiftc -target arm64-apple-macosx14.0 -parse-as-library Decision.swift Identity.swift Provider.swift -o "$bundle/Contents/MacOS/ClaudeClashFilter"
swiftc -target arm64-apple-macosx14.0 -typecheck HostBridge.swift
swiftc -parse-as-library Decision.swift Tests.swift -o "$d/test"
"$d/test"
swiftc -parse-as-library Decision.swift Identity.swift IdentityTests.swift -o "$d/probe"
"$d/probe" allow
for path in "samples/Claude.app/Contents/MacOS/Fixture" "bin/claude" ".local/share/claude/versions/fixture"; do
  mkdir -p "$d/$(dirname "$path")"
  cp "$d/probe" "$d/$path"
  "$d/$path" target
done
cp "$d/probe" "$d/renamed-fixture"
codesign --force --sign - --identifier com.anthropic.claudefordesktop.helper "$d/renamed-fixture"
"$d/renamed-fixture" target
