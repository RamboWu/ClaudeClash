#!/bin/bash
set -eu
cd "$(dirname "$0")"
dir=$(mktemp -d /tmp/cc-test.XXXXXXXX)
trap 'rm -rf "$dir"' EXIT
case "${1:-}" in
  --policy-only) set -- -D POLICY_ONLY; ./runtime-pins.sh --policy-only > "$dir/RuntimePins.swift" ;;
  "") set --; ./runtime-pins.sh > "$dir/RuntimePins.swift" ;;
  *) echo "Usage: $0 [--policy-only]" >&2; exit 2 ;;
esac
swiftc "$@" -parse-as-library "$dir/RuntimePins.swift" Engine.swift Safety.swift Route.swift OfflineTests.swift -o "$dir/unit"
"$dir/unit"
./Filter/build-offline.sh
/usr/bin/python3 SupervisorTests.py
