# Independent launch filtering

The normal build has no system extension. Its read-only process scan cannot
block a connection. The separate system-filter build checks both flow audit
tokens using the kernel's token-bound process path and code signing identity.
Recognized outbound targets are always dropped, even when the proxy is healthy.
Unknown IP-only traffic is allowed to avoid blocking unrelated processes.
This does not cover arbitrary interpreters, relays or unidentified helpers.

## Local checks

- `./Filter/build-offline.sh` compiles the provider, checks the host bridge,
  and invokes synthetic executables under temporary paths. “Would deny”
  is a decision test with real process identity, not enforcement.
- `/usr/bin/python3 Isolation/independent-loopback.py --local-only` runs only
  on numeric IPv4 and IPv6 loopback. It reports whether each independently
  launched fixture reached a local listener. Successful delivery demonstrates
  that the controlled launcher alone cannot enforce independent isolation.
- `./Filter/check-bundle.sh /path/to/ClaudeClash.app` checks the staged
  extension layout, signature and profiles. Passing is not proof of activation.

## Optional signed build

This path requires a matching local signing identity and two unexpired
macOS provisioning profiles for local.claudeclash.client and
local.claudeclash.client.filter. See the entitlement templates in this folder.
Set CC_SIGN_ID to the certificate identifier, CC_HOST_PROFILE and
CC_FILTER_PROFILE to the respective absolute profile paths and run
`CC_SYSTEM_FILTER=1 ./build.sh` with a fresh destination. The script signs
locally without a timestamp, downloads nothing and never submits a request.
It refuses missing inputs. Keep profiles and private keys out of Git.

The signed variant exposes a manual request in the protection view when
placed at /Applications/ClaudeClash.app. A system approval or reboot may be
needed. No signed activation or system filtering has been tested here.
Do not disable SIP, weaken code signing or assume administrator rights
can substitute for a provisioning profile.
