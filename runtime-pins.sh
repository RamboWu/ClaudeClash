#!/bin/bash
set -euo pipefail
root="$HOME/Library/Application Support/ClaudeClash/Engine"
pin() {
  local digest=""
  if [[ "${1}" != "--policy-only" ]]; then
    digest=$(shasum -a 256 < "$root/$2" | cut -d' ' -f1)
    [[ "$digest" =~ ^[0-9a-f]{64}$ ]] || exit 1
  fi
  printf 'let %s = "%s"\n' "$3" "$digest"
}
pin "${1:-}" mihomo coreDigest
pin "${1:-}" Country.mmdb dbDigest
probeDigest=""
if [[ "${1:-}" != "--policy-only" && -n "${CC_PROBE_SHA256:-}" ]]; then
  [[ "$CC_PROBE_SHA256" =~ ^[0-9a-f]{64}$ ]] || exit 1
  probeDigest="$CC_PROBE_SHA256"
fi
printf 'let probeDigest = "%s"\n' "$probeDigest"
