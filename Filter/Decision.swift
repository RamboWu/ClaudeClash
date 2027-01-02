import Foundation

// Conservative first stage: no outbound Claude app connections. This cannot identify
// arbitrary IP-only traffic from a shared browser or recover the origin of a STUN flow.
enum OutboundDecision {
  static let domains = ["claude.ai", "claude.com", "anthropic.com", "claudeusercontent.com"]
  static func matches(_ host: String) -> Bool {
    let s = host.lowercased().trimmingCharacters(in: CharacterSet(charactersIn: "."))
    return domains.contains { s == $0 || s.hasSuffix("." + $0) }
  }
  // Delay process lookups until both hostname sources have been checked.
  static func deny(outbound: Bool, urlHost: String?, socketHost: String?,
                   app: @autoclosure () -> Bool, process: @autoclosure () -> Bool) -> Bool {
    guard outbound else { return false }
    return urlHost.map(matches) == true || socketHost.map(matches) == true || app() || process()
  }
  static func blocked(path: String, identifier: String) -> Bool {
    let id = identifier.lowercased()
    let p = path.lowercased()
    if id == "com.anthropic.claudefordesktop" || id.hasPrefix("com.anthropic.claudefordesktop.") {
      return true
    }
    if p.contains("/claude.app/contents/") || p.hasSuffix("/claude") { return true }
    return p.range(of: "/[.]local/share/claude/versions/[^/]+$", options: .regularExpression) != nil
  }
}
