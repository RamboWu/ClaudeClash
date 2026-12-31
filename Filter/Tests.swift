import Foundation

@main struct Cases {
  static func main() {
    var count = 0
    for d in OutboundDecision.domains {
      for h in [d, d.uppercased() + ".", "a.b." + d] {
        precondition(OutboundDecision.matches(h))
        count += 1
      }
      for h in ["fake" + d, d + ".example.net", "not-" + d] {
        precondition(!OutboundDecision.matches(h))
        count += 1
      }
    }
    for p in [
      "/usr/local/bin/claude", "/Applications/Claude.app/Contents/MacOS/Claude",
      "/Applications/Claude.app/Contents/Frameworks/Claude Helper.app/Contents/MacOS/Claude Helper",
      "/Users/test/.local/share/claude/versions/2.0",
    ] {
      precondition(OutboundDecision.blocked(path: p, identifier: ""))
      count += 1
    }
    for p in [
      "/Applications/ClaudeClash.app/Contents/MacOS/ClaudeClash",
      "/Applications/CC Switch.app/Contents/MacOS/cc-switch", "/usr/local/bin/claude-other",
      "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome", "/usr/bin/curl",
    ] {
      precondition(!OutboundDecision.blocked(path: p, identifier: ""))
      count += 1
    }
    precondition(
      OutboundDecision.blocked(path: "", identifier: "com.anthropic.claudefordesktop.helper"))
    count += 1
    print("filter unit cases: \(count)")
  }
}
