#!/bin/bash
set -euo pipefail
cd "$(dirname "$0")"
tmp=$(mktemp -d /tmp/ccdns.XXXXXXXX)
trap 'rm -rf "$tmp"' EXIT
cp service.plist resolver.txt postinstall "$tmp/"
plutil -lint service.plist
clang -Wall -Werror -DUNIT guard.c -o "$tmp/check"
"$tmp/check"
clang -Wall -Werror -O2 guard.c -o "$tmp/guard"
codesign --force -s - "$tmp/guard"
if [[ ${1:-} == --check ]]; then exit 0; fi
[[ ${1:-} == --install ]] || exit 64
cd "$tmp"
shasum -a 256 guard service.plist resolver.txt postinstall > hashes
digest=$(shasum -a 256 hashes | cut -d' ' -f1)
# Copy into a root-owned directory and recheck every byte before installation.
command="set -eu
export PATH=/usr/bin:/bin:/usr/sbin:/sbin
stage=\$(mktemp -d /private/tmp/ccroot.XXXXXXXX)
trap 'rm -rf \"\$stage\"' EXIT
cd \"\$stage\"
for item in hashes guard postinstall service.plist resolver.txt; do cp '$tmp'/\"\$item\" .; done
echo '$digest  hashes' | shasum -a 256 -c -
shasum -a 256 -c hashes
/bin/sh ./postinstall '' '' /"
/usr/bin/osascript - "$command" <<'APPLESCRIPT'
on run argv
  do shell script (item 1 of argv) with prompt "ClaudeClash 安装四个目标域名的本机 DNS 拦截服务，仅处理指定域名及子域" with administrator privileges
end run
APPLESCRIPT
