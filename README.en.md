# ClaudeClash

[简体中文](README.md) · macOS 14+ · Apple Silicon · [MIT](LICENSE)

A native macOS client for managing Mihomo nodes, editing routing rules and previewing domain and IP matches before starting a local proxy. No browser extension, VM or Docker required.

> [!WARNING]
> **Experimental 0.2.0 has no system-wide kill switch.** All three modes reject recognized Claude traffic reaching the proxy. Direct connections outside the proxy, including after exit, remain possible. Live network behavior is unverified. DNS and WebRTC leak prevention is not guaranteed.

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
- Configure individual clients to use `127.0.0.1:17896`. No system proxy or TUN changes are made. Startup may trigger network probes and is refused when Clash Verge is detected running.
- Matches include claude.ai, claude.com, anthropic.com, claudeusercontent.com, their subdomains and selected Claude processes. Dedicated routing is tested offline only. Chrome WebRTC policy is read-only. The supervisor handles process cleanup. The system extension prototype in `Filter/` is neither installed nor activated.

[Contributing](CONTRIBUTING.md) · [Security](SECURITY.md) · [Third-party notices](THIRD_PARTY_NOTICES.md)

Independent community project unaffiliated with Anthropic, Clash Verge or Mihomo. Original code is available under the [MIT License](LICENSE).
