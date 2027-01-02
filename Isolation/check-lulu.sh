#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
d=$(mktemp -d /tmp/cc-lulu-test.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
./runtime-pins.sh --policy-only > "$d/Pins.swift"
swiftc -parse-as-library "$d/Pins.swift" Filter/Decision.swift Isolation/{Dedicated,OwnedSocket,ManagedChannel,LuLuGate,LuLuTests}.swift Engine.swift Safety.swift Route.swift -o "$d/tests"
"$d/tests"
