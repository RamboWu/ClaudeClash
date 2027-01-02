#!/bin/bash
set -eu
cd "$(dirname "$0")/.."
d=$(mktemp -d /tmp/cccheck.XXXXXXXX)
trap 'rm -rf "$d"' EXIT
./runtime-pins.sh --policy-only > "$d/Pins.swift"
swiftc -D LAUNCH_FIXTURE -parse-as-library Isolation/{LaunchLock,LaunchTests}.swift Engine.swift Filter/Decision.swift Safety.swift Route.swift Isolation/Dedicated.swift "$d/Pins.swift" -o "$d/test"
if [[ "${1:-}" == "--launch-services" ]]; then
  app="$d/LocalFixture.app"
  mkdir -p "$app/Contents/MacOS"
  cat > "$app/Contents/Info.plist" <<'PLIST'
<?xml version="1.0" encoding="UTF-8"?>
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>local.claudeclash.lockfixture</string>
<key>CFBundleExecutable</key><string>LocalFixture</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>LSUIElement</key><true/>
</dict></plist>
PLIST
  echo '#include <unistd.h>
#include <fcntl.h>
int main(int argc, char **argv) {if(argc!=2)return 1; int fd=open(argv[1],O_WRONLY|O_CREAT|O_EXCL,0600); if(fd<0)return 2; close(fd); return 0;}' | clang -x c - -o "$app/Contents/MacOS/LocalFixture"
  codesign -s - -f "$app"
  "$d/test" "$app"
else
  "$d/test"
fi
