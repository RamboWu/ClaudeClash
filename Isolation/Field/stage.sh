#!/bin/bash
set -euo pipefail
umask 077
cd "$(dirname "$0")/../.."
d="$1"
[[ -d "$d" && -n "${CC_PROBE_SHA256:-}" ]]
mkdir -p "$d/Isolation" "$d/core"
cp Isolation/{live-client.py,independent-live.sh,webrtc-live.py,canary.py,navigation-check.py} "$d/Isolation/"
cp DNS/local-test.py "$d/"
cp Isolation/Field/{run,capture,network}.py "$d/"
swiftc Isolation/Field/quit.swift -o "$d/quit"
CC_FIELD_BUILD=1 ./build.sh "$d/ClaudeClash.app"
