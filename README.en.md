# ClaudeClash

[Windows → Mac 开发交接 / Phase 1 handoff](docs/HANDOFF.md)

[简体中文](README.md) · macOS 14+ · Apple Silicon · [MIT](LICENSE)

A native macOS client for managing Mihomo nodes, editing routing rules and previewing domain and IP matches before starting a local proxy. No browser extension, VM or Docker required.

> [!WARNING]
> **Experimental 0.4.0 has no verified kill switch for Claude.** All three modes reject recognized Claude traffic reaching the proxy. Direct connections outside the proxy, including after exit, remain possible. Live tests cover a separate probe with its own LuLu rules. DNS and WebRTC leak prevention is not guaranteed.

![Overview with fictional nodes](docs/images/overview.png)

## Offline checks

Install Xcode Command Line Tools with Swift, Clang and Python 3. No account, subscription or proxy core is needed for this suite.

```sh
git clone https://github.com/RamboWu/ClaudeClash.git
cd ClaudeClash
./test-offline.sh --policy-only
```

The suite checks rule precedence, invalid configurations, filter decisions and supervisor cleanup using fictional nodes and a local sleep process. It skips Mihomo and GeoIP integration.

## Build

Obtain and verify a trusted macOS arm64 Mihomo executable and compatible Country.mmdb. Importing profiles also requires system Ruby with YAML support. Place both assets in the directory below before continuing. The build records their SHA-256 hashes to detect subsequent changes. Rebuild after replacing either file.

```sh
engine="$HOME/Library/Application Support/ClaudeClash/Engine"
mkdir -p "$engine"
open "$engine"  # Place mihomo and Country.mmdb here before continuing
chmod 700 "$engine/mihomo"
./test-offline.sh
./build.sh
```

Full checks use sandbox-exec to deny network access during Mihomo configuration validation. The ad hoc signed, unnotarized output is `build/ClaudeClash.app`. Existing destinations are refused. Pass a fresh path such as `./build.sh /tmp/ClaudeClash.app` to change the destination.

## Behavior

- Import trusted Clash Verge profiles, YAML, JSON or HTTPS subscriptions. Profiles are encrypted locally with a key stored in the login Keychain. Fetching subscriptions uses the network.
- Choose rule, global or direct mode. With no rules supplied, Chinese IPs route directly and other traffic follows the default group. Imported rules retain their order after protected rules. Previews cannot verify actual egress.
- Configure individual clients to use `127.0.0.1:17896`. Optional system proxy and IPv4 TUN modes are experimental. HTTPS forwarding failed field tests. Startup may trigger network probes and is refused when Clash Verge is detected running.
- Matches include claude.ai, claude.com, anthropic.com, claudeusercontent.com, their subdomains and selected Claude processes. Dedicated routing is tested offline only. Chrome WebRTC policy is read-only. The supervisor handles process cleanup. The system extension prototype in `Filter/` is neither installed nor activated.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

Independent community project unaffiliated with Anthropic, Clash Verge or Mihomo. Original code is available under the [MIT License](LICENSE).

### Offline extension preflight

Run `./Filter/check-bundle.sh /path/to/ClaudeClash.app` to inspect embedding, signatures, teams, profiles and entitlements. The standard build is expected to return BLOCKED. Passing cannot establish approval, activation or traffic isolation. IP-only flows from shared browsers without a recognized target process are allowed to avoid blocking unrelated applications.

### Dedicated channel experiment

See [isolation notes](Isolation/README.md) for the sandbox, pipe and SOCKS5 tests.
Run `build/ClaudeClash.app/Contents/MacOS/ClaudeClash --preflight` with an existing
Clash Verge profile to validate configuration syntax using documentation IPs
for hostname-based nodes. The dedicated channel is not active in the GUI.
The manual loopback stage opens sockets and is excluded from offline checks.

### Switching modes and optional controls

A live mode change stops the managed core and saves the new mode only after
child reaping and lock release. Restart manually. This interrupts other clients
using that proxy. Known process detection only warns about independent launches.

The optional Chrome profile blocks target navigations even with a healthy proxy.
Review existing URL policies before installation. Remove it in System Settings.
The optional DNS service on 127.0.0.1 port 45873 applies to all users of the
system resolver for the four suffixes. It cannot cover caches, custom DNS, raw
IPs or existing connections. Service failure may allow bypass.
Use `./DNS/install.sh --check` for offline checks, `./DNS/install.sh --install`
for privileged installation and `sudo ./DNS/remove.sh` to remove matching files.

See [independent launch filtering](Filter/README.md) for the audit-token tests,
loopback comparison and optional provisioned build.

### 0.3.1 local controls

The Protection page and `--controlled-loopback` run a packaged, supervised
Mihomo loopback check with an isolated probe. The client checks the accepted
socket and supervised child identity before SOCKS authentication. This covers
the bundled probe only. The IPv6 indicator checks active interfaces for
2000::/3 addresses without checking egress or altering network settings.

The optional launch lock removes execute bits on one explicitly selected,
user-owned native executable. It stores the original mode in an extended
attribute. Restore it before upgrading, copying, moving, clearing extended
attributes or uninstalling. The lock persists even with the proxy running.
It cannot cover existing processes, scripts, other copies or replacements.

### Independent startup in 0.3.3

Provision encrypted TLS bootstrap addresses with `--prepare-bootstrap` when encrypted DNS is reachable. Reprovision after address changes. The diagnostic uses a temporary authenticated proxy for fresh DNS. The regular proxy uses the provisioned addresses. Chrome target navigation remains blocked. See [field testing and recovery](Isolation/Field/README.md).
