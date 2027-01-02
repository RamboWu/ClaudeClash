import AppKit
let apps = NSRunningApplication.runningApplications(withBundleIdentifier:"io.github.clash-verge-rev.clash-verge-rev")
guard apps.count == 1, let app = apps.first, app.bundleURL?.path == "/Applications/Clash Verge.app",
      CommandLine.arguments.count == 2, String(app.processIdentifier) == CommandLine.arguments[1] else {exit(64)}
exit(app.terminate() ? 0 : 1)
