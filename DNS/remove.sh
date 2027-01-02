#!/bin/sh
# Run as root from the local source tree. Refuse unfamiliar service definitions.
set -eu
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo 'Use sudo ./DNS/remove.sh' >&2; exit 1; }
service=local.domainshield.dns
plist=/Library/LaunchDaemons/$service.plist
bin=/Library/PrivilegedHelperTools/$service
[ ! -L /private/etc/resolver ] && [ ! -L "$plist" ] && [ ! -L "$bin" ] || exit 1
/usr/bin/cmp -s "$plist" service.plist || { echo 'Unexpected service definition' >&2; exit 1; }
for domain in claude.ai claude.com anthropic.com claudeusercontent.com; do
  f="/private/etc/resolver/$domain"
  if [ -L "$f" ] || { [ -e "$f" ] && ! /usr/bin/cmp -s "$f" resolver.txt; }; then
    echo "Modified resolver: $domain" >&2
    exit 1
  fi
done
for domain in claude.ai claude.com anthropic.com claudeusercontent.com; do
  f="/private/etc/resolver/$domain"
  if [ -f "$f" ]; then /bin/unlink "$f"; fi
done
if /bin/launchctl print "system/$service" >/dev/null 2>&1; then
  /bin/launchctl bootout "system/$service"
fi
/bin/unlink "$plist"
if [ -f "$bin" ]; then /bin/unlink "$bin"; fi
