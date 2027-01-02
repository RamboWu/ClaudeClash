# Offline quarantine prototype

Run `/usr/bin/python3 Isolation/test.py` on macOS. No connections are attempted.
The test uses an undocumented policy query for diagnostics only. It checks
an unrelated control process, a live parent, parent termination and SIGKILL,
then fork and exec inheritance. It never switches a real proxy.

The built app includes Contents/Helpers/ClaudeClashLockedRun. Pass an absolute
path to a trusted, offline CLI executable. It uses deprecated sandbox-exec,
denies networking even with a healthy proxy, closes nonstandard descriptors
and allows no Mach service lookup. It may break normal application behavior.
It does not confine Finder launches, other running apps, browser tabs, or a
broker relaying data over standard I/O. It allows file reads. It is not a
general-purpose security boundary for untrusted code. No app is auto-launched.

Generate an optional Chrome navigation block with
`/usr/bin/python3 Isolation/chrome-block.py /tmp/Chrome-Quarantine.mobileconfig`.
Inspect existing URLBlocklist and URLAllowlist policies before installation.
Do not replace managed rules. This is a persistent navigation restriction,
including when a proxy is healthy. It cannot police DNS, arbitrary requests,
existing connections or traffic outside Chrome. Remove the ClaudeClash
Chrome profile in System Settings to undo. Do not remove the WebRTC profile.

## Pipe relay experiment

Run `/usr/bin/python3 Isolation/relay_test.py`. The test builds relay.c in a
temporary directory. No relay is started by the GUI or included in a release.
The trusted owner creates separate inherited pipes for control, client and
upstream, retaining exclusive control of the grant writer. It sends P once,
waits for READY on the diagnostic pipe before releasing either endpoint, and
renews with H. The default lease is 2 seconds (also used in offline tests). Direct mode
(D), EOF, expired leases, invalid frames or loss of either peer end this
one-shot relay. Never reuse its descriptors for a new session. Before enabling
direct mode a future owner must revoke, await termination and discard both
endpoints and their buffers. Bytes already written cannot be recalled.

The simulated upstream is a pipe, not a validated route. This protocol cannot
verify a proxy's mode, node identity or egress. It needs a trusted owner and
a dedicated upstream adapter. Existing applications that expect TCP do not
automatically speak this protocol. No localhost port is exempted or opened.

## Dedicated route and manual test boundary

The offline client preflight generates one configuration per eligible node and
checks it with Mihomo under network denial. Hostname-based node addresses use
a documentation IPv4 address for syntax checks only. A real session requires
a trusted endpoint mapping and core identity verification. The handshake uses
SOCKS5 username/password, domain address type, CONNECT and port 443. No
automatic retries or anonymous fallback. The application never starts these
sessions. Only the offline fixture negotiates via the relay.

The optional manual stage `/usr/bin/python3 Isolation/loopback.py --local-only`
opens real loopback sockets and starts the separately supplied local core.
Verify that executable before proceeding. This stage is excluded from CI,
builds, preflight and offline suites. It uses fake credentials and a local
HTTP peer in place of a real exit node. It uses a temporary Unix controller on the
test core only for mode diagnostics. The production candidate has no such
controller. The SOCKS listener also needs UDP bind permission on that same
loopback port. The sandbox does not grant UDP egress. Only the mock TCP
upstream can be dialed. The synthetic SOCKS destination is fixture.invalid.
The fixture manually bridges the pipes and socket. It does not control Clash
Verge or measure public egress, DNS or WebRTC.

### Local observations

Three consecutive runs on the development Mac passed controlled revocation
before switching the test core to direct mode, forced core termination, normal
termination, upstream loss and stopping a controller-free core. Old listener
ports refused reconnects after shutdown. An independent loopback connection
remained usable. The test owner observes EOF and signals the relay explicitly.

In all three diagnostic runs, switching the core via its controller **without**
revoking first left an existing tunnel usable. A synthetic byte reached the
same local mock peer after the mode change. This does not show direct egress.
Never rely on a mode change to close sockets. Keep the dedicated core free of
external controls, revoke first, close both endpoints, await shutdown and
only then allow a direct transition. The GUI does not run this integration.

### Owned connection experiment

Run `/usr/bin/python3 Isolation/owned-loopback.py --local-only` manually on macOS
with a verified local Mihomo executable and database. The test compiles a
separate Swift driver. It spawns a sandboxed core directly, pins its process
lifetime and checks the accepted IPv4 loopback socket's reversed address and
port pair before sending the SOCKS greeting. It holds that same socket.
An unrelated listening socket must receive zero bytes. After normal stop
or forced termination, rebinding the old port must not trigger reconnection.

The locked C fixture attempts direct TCP and UDP, then sends a fixed probe
over inherited pipes. The Swift driver forwards that probe over the verified
session and returns the mock peer's response. Only fixture.invalid and a
numeric loopback mock HTTP proxy are used. No actual node traffic is tested.

This is a test driver, not transparent interception. The application keeps
its normal rejection rules. The driver owns the core directly, whereas
the GUI delegates core creation to its supervisor. The same ownership check
would have to run inside that supervisor or in a separately owned broker
before real application traffic could be enabled. Passing does not confer
network restrictions on independently launched programs.

### Optional LuLu live fixture on macOS

These commands initiate real connections. Use a dedicated test environment
with the installed helpers, the local Verge profile and its proxy on 7897.
Build the fixture once with `./Isolation/independent-live.sh --build`.
Use LuLu passive mode with unmatched connections allowed and automatic
rule creation off. Block all addresses and ports for the fixture only.
Check the actual LuLu process key in its debug log. On the tested Mac,
the ad hoc signed app matched `~/Applications/CCStandaloneProbe.app`.
A rule for its inner executable alone did not match.

Run `./Isolation/independent-live.sh --live` for shell and LaunchServices.
Finder Open also writes a report in the user temporary directory named
`cc-independent-<UUID>`. Tests use HTTP on port 80 and a DNS query for
ccprobe.invalid on port 53 at 1.1.1.1 and 2606:4700:4700::1111, plus TCP
and UDP on 127.0.0.1:49327. Reserve this loopback port for a test echo
server. A response fails the script. A timeout alone is inconclusive.
Require six matching BLOCK verdicts per independent PID and verify the
echo server with a separate positive control.

Run `CC_TEST_INDEPENDENT=1 ./Isolation/live.sh --live 0 crash` to repeat
independent launches while an authenticated, single-node test tunnel is up.
Replace crash with direct or stop for the other transitions. Index 0 is
the first eligible node. The same probe relays encrypted output through
pipes under the locked runner. The Python fixture owns the TLS session.
These tests exercise the dedicated core and helpers, not GUI actions,
system resolver isolation, browser WebRTC or other executable identities.

For 0.3.2, set `CC_PROBE_SHA256` to the 64 lowercase hex digits printed by
the trusted local fixture build before building the app or running live.sh.
An unset pin disables guarded entry. Rebuild after updating the probe.
The Protection page checks the saved rule and extension status periodically.
Its self-test and `--guarded-loopback` additionally require a rejected
connection to a fresh loopback listener before starting the local channel.
`--lulu-check` runs the gate alone. `--controlled-loopback` remains a separate
offline diagnostic confined to local listeners. No real Claude app is launched.
The parser targets the LuLu 4.6.0 archive format. Unknown or conflicting
settings may prevent testing. Run ./Isolation/check-lulu.sh for synthetic tests.
