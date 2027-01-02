#!/bin/bash
set -eu
# Only count queries with the test label "ccprobe" and test STUN; no packet files.
exec /usr/bin/osascript <<'APPLESCRIPT'
do shell script "set -eu
for dev in lo0 en1 utun7; do
 (
 /usr/bin/perl -e 'alarm 55; exec @ARGV or die' /usr/sbin/tcpdump -l -nn -p -q -i $dev '((udp dst port 53 or udp dst port 45873) and udp[20:4] = 0x07636370 and udp[24:4] = 0x726f6265) or (tcp dst port 53 and tcp[((tcp[12] & 0xf0) >> 2) + 14:4] = 0x07636370) or (udp dst port 19302 and dst host 74.125.250.129)' 2>/dev/null &
 p=$!
 trap 'kill -TERM $p 2>/dev/null || true' EXIT
 sleep 50
 kill -TERM $p 2>/dev/null || true
 wait $p || exit 1
 trap - EXIT
 ) | /usr/bin/awk -v dev=$dev '/19302/ {s++;next} {n++} END {print dev, n+0, s+0}' &
done
wait" with prompt "ClaudeClash 仅统计 50 秒测试 DNS 和 STUN 包，不保存抓包内容" with administrator privileges
APPLESCRIPT
