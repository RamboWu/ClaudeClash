#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(mktemp -d /tmp/cc-typecheck.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
./runtime-pins.sh --policy-only > "$d/RuntimePins.swift"
echo 'let networkDigest = ""' >> "$d/RuntimePins.swift"
clang -Wall -Werror -fsyntax-only Network/Socket.c Supervisor.c
swiftc -parse-as-library -typecheck -import-objc-header Network/Socket.h Network/Guard.swift
sources=("$d/RuntimePins.swift" Filter/Decision.swift Network/Lease.swift Isolation/{Dedicated,OwnedSocket,LaunchLock,ManagedChannel,LuLuGate,Bootstrap}.swift Engine.swift Safety.swift Route.swift App.swift)
swiftc -swift-version 5 -parse-as-library -typecheck -import-objc-header Network/Socket.h "${sources[@]}"
swiftc -swift-version 5 -parse-as-library -typecheck -import-objc-header Network/Socket.h -D FIELD_TEST -D LIVE_FIXTURE "${sources[@]}" Isolation/Field/Field.swift Isolation/Live.swift
