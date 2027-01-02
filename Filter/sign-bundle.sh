#!/bin/bash
# Called only for a fresh staging bundle by build.sh. No activation or downloads.
set -euo pipefail
app=$1
tmp=$2
[[ "$app" == "$tmp/ClaudeClash.app" && "$tmp" == /tmp/ccbuild.* ]] || exit 64
: "${CC_SIGN_ID:?Provide the local signing certificate SHA-1 identifier}"
: "${CC_HOST_PROFILE:?Missing host provisioning profile}"
: "${CC_FILTER_PROFILE:?Missing filter provisioning profile}"
[[ "$CC_SIGN_ID" =~ ^[[:xdigit:]]{40}$ ]] || exit 65
base=local.claudeclash.client
ext="$app/Contents/Library/SystemExtensions/$base.filter.systemextension"
mkdir -p "$ext/Contents/MacOS"
cp Filter/Info.plist "$ext/Contents/"
swiftc -target arm64-apple-macosx14.0 -parse-as-library Filter/{Decision,Identity,Provider}.swift \
  -o "$ext/Contents/MacOS/ClaudeClashFilter"
team=""
prepare() {
  local bundle=$1 role=$2 profile=$3 id=$4 current
  cp "$profile" "$bundle/Contents/embedded.provisionprofile"
  security cms -D -i "$bundle/Contents/embedded.provisionprofile" > "$tmp/$role.profile"
  current=$(/usr/libexec/PlistBuddy -c 'Print :TeamIdentifier:0' "$tmp/$role.profile")
  [[ "$current" =~ ^[A-Z0-9]{10}$ && ( -z "$team" || "$team" == "$current" ) ]] || exit 66
  team=$current
  /usr/bin/python3 - "$tmp/$role.profile" "Filter/$role.entitlements" "$team.$id" "$tmp/$role.plist" <<'PY'
import datetime, plistlib, sys
def plist(path):
    with open(path, 'rb') as f:
        return plistlib.load(f)
profile, ent = map(plist, sys.argv[1:3])
if profile['ExpirationDate'] <= datetime.datetime.utcnow():
    sys.exit('Expired profile')
allowed = profile['Entitlements']
for key in ['com.apple.application-identifier', 'com.apple.developer.team-identifier']:
    ent[key] = allowed[key]
if ent['com.apple.application-identifier'] != sys.argv[3]:
    sys.exit('Wrong bundle profile')
for key, val in ent.items():
    if not key.startswith('com.apple.developer.'):
        continue
    if isinstance(val, list):
        if not set(val).issubset(allowed.get(key, [])):
            sys.exit('Missing entitlement: ' + key)
    elif allowed.get(key) != val:
        sys.exit('Unauthorized entitlement: ' + key)
with open(sys.argv[4], 'wb') as out:
    plistlib.dump(ent, out)
PY
}
prepare "$app" Host "$CC_HOST_PROFILE" "$base"
prepare "$ext" Provider "$CC_FILTER_PROFILE" "$base.filter"
/usr/libexec/PlistBuddy -c "Set :NetworkExtension:NEMachServiceName $team.$base.filter" "$ext/Contents/Info.plist"
sign=(codesign -f -s "$CC_SIGN_ID" --timestamp=none --options runtime)
for item in "$app/Contents/Helpers/"*; do "${sign[@]}" "$item"; done
"${sign[@]}" --entitlements "$tmp/Provider.plist" "$ext"
"${sign[@]}" --entitlements "$tmp/Host.plist" "$app"
./Filter/check-bundle.sh "$app"
