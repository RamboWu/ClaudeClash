import Foundation
import Darwin
import AppKit

@main enum Tests {
  static func main() async throws {
    let fm = FileManager.default
    let root = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at: root, withIntermediateDirectories: true)
    defer { try? fm.removeItem(at: root) }
    if CommandLine.arguments.count == 2 {
      let app = URL(fileURLWithPath: CommandLine.arguments[1])
      let config = NSWorkspace.OpenConfiguration()
      config.promptsUserIfNeeded = false
      config.activates = false
      config.createsNewApplicationInstance = true
      let marker = app.deletingLastPathComponent().appendingPathComponent("ran")
      config.arguments = [marker.path]
      try LaunchLock.apply(app, lock: true)
      var refused = false
      do { _ = try await NSWorkspace.shared.openApplication(at: app, configuration: config) }
      catch { refused = true; print("LaunchServices refused locked fixture", (error as NSError).code) }
      try await Task.sleep(nanoseconds: 500_000_000)
      precondition(!fm.fileExists(atPath: marker.path))
      try LaunchLock.apply(app, lock: false)
      precondition(refused)
      _ = try await NSWorkspace.shared.openApplication(at: app, configuration: config)
      try await Task.sleep(nanoseconds: 500_000_000)
      precondition(fm.fileExists(atPath: marker.path))
      print("LaunchServices restored PASS")
    }
    let test = root.appendingPathComponent("claude")
    let control = root.appendingPathComponent("unrelated")
    for dest in [test, control] {
      try fm.copyItem(at: URL(fileURLWithPath: "/usr/bin/true"), to: dest)
      precondition(chmod(dest.path, 0o751) == 0)
    }
    func launch(_ url: URL) -> Bool {
      let proc = Process()
      proc.executableURL = url
      do { try proc.run(); proc.waitUntilExit(); return proc.terminationStatus == 0 }
      catch { return false }
    }
    precondition(launch(test))
    try LaunchLock.apply(test, lock: true)
    precondition(!launch(test) && launch(control))
    precondition((try? LaunchLock.apply(control, lock: true)) == nil)
    try LaunchLock.apply(test, lock: false)
    var st = stat()
    precondition(stat(test.path, &st) == 0 && st.st_mode & 0o777 == 0o751 && launch(test))
    try fm.removeItem(at: test)
    try fm.createSymbolicLink(at: test, withDestinationURL: control)
    precondition((try? LaunchLock.apply(test, lock: true)) == nil && launch(control))
    try fm.removeItem(at: test)
    try fm.linkItem(at: control, to: test)
    precondition((try? LaunchLock.apply(test, lock: true)) == nil && launch(control))
    print("launch lock: terminal, restore, non-target, symbolic and hard link PASS")
  }
}
