#!/bin/bash
# Read-only structural preflight. Does not request activation or change preferences.
set -euo pipefail
app="${1:?Usage: check-bundle.sh /path/to/ClaudeClash.app}"
id=local.claudeclash.client
ext="$app/Contents/Library/SystemExtensions/$id.filter.systemextension"
fail() { echo "BLOCKED: $*" >&2; exit 1; }
[[ -d "$ext" ]] || fail "system extension is not embedded"
tmp=$(mktemp -d /tmp/cc-sign.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
readkey() { /usr/libexec/PlistBuddy -c "Print :$2" "$1" 2>/dev/null; }
team=""
check() {
  local bundle="$1" bid="$2" current profile="$tmp/profile" ent="$tmp/ent"
  [[ "$(readkey "$bundle/Contents/Info.plist" CFBundleIdentifier)" == "$bid" ]] || fail "bundle ID"
  codesign --verify --strict --deep "$bundle" || fail "invalid signature"
  codesign -d --entitlements - "$bundle" > "$ent" 2>/dev/null || fail "missing entitlements"
  current=$(readkey "$ent" com.apple.developer.team-identifier) || fail "missing team"
  [[ -n "$current" && ( -z "$team" || "$current" == "$team" ) ]] || fail "team mismatch"
  team="$current"
  security cms -D -i "$bundle/Contents/embedded.provisionprofile" > "$profile" 2>/dev/null || fail "missing or unreadable provisioning profile"
  [[ "$(readkey "$profile" TeamIdentifier:0)" == "$team" ]] || fail "profile team mismatch"
  /usr/bin/python3 - "$ent" "$profile" "$team.$bid" "$bid" <<'PY'
import datetime, plistlib, sys
def load(path):
    with open(path, 'rb') as f:
        return plistlib.load(f)
signed, profile = map(load, sys.argv[1:3])
if profile['ExpirationDate'] <= datetime.datetime.utcnow():
    sys.exit('BLOCKED: expired profile')
for item in [signed, profile['Entitlements']]:
    if item.get('com.apple.application-identifier') != sys.argv[3]:
        sys.exit('BLOCKED: application identifier mismatch')
    values = item.get('com.apple.developer.networking.networkextension', [])
    if not isinstance(values, list) or 'content-filter-provider-systemextension' not in values:
        sys.exit('BLOCKED: missing filter authorization')
    if not sys.argv[4].endswith('.filter') and item.get('com.apple.developer.system-extension.install') is not True:
        sys.exit('BLOCKED: missing installation authorization')
PY
}
check "$app" "$id"
check "$ext" "$id.filter"
[[ "$(readkey "$ext/Contents/Info.plist" NetworkExtension:NEMachServiceName)" == "$team.$id.filter" ]] || fail "unresolved Mach service"
echo "Bundle structure checked only. Activation and traffic isolation remain unverified."
