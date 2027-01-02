#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")/.."
[[ "${1:-}" == --live && "${2:-}" =~ ^[0-9]+$ && "${3:-}" =~ ^(direct|stop|crash)$ ]] || exit 64
d=$(mktemp -d /tmp/cc-live.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
app="$HOME/Applications/ClaudeClash.app"
codesign --verify --deep --strict "$app"
h="$app/Contents/Helpers"
./runtime-pins.sh > "$d/Pins.swift"
swiftc -D LIVE_FIXTURE -parse-as-library "$d/Pins.swift" Filter/Decision.swift Isolation/{Dedicated,OwnedSocket,ManagedChannel,LuLuGate,Bootstrap,Live}.swift Engine.swift Safety.swift Route.swift -o "$d/live"
port=$(/usr/bin/python3 -c 'import socket;s=socket.socket();s.bind(("127.0.0.1",0));print(s.getsockname()[1])')
"$d/live" "$port" "$2" "$h/ClaudeClashSupervisor" "$d" "$h/ClaudeClashLockedRun" "$(/usr/bin/python3 -c 'import sys;print(sys.executable)')" "$3"
