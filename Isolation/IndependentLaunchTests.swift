#if LAUNCH_FIXTURE
import AppKit
@main enum Check {
  static func main() async throws {
    let app = URL(fileURLWithPath: CommandLine.arguments[1])
    let file = try LaunchLock.resolve(app)
    for locked in [false,true,false] {
      if locked {try LaunchLock.apply(app,lock:true)}
      for gui in [false,true] {
        let key = UUID().uuidString
        let result = fm.temporaryDirectory.appendingPathComponent("cc-independent-"+key)
        var failed = false
        do {
          if gui {
            let c = NSWorkspace.OpenConfiguration()
            c.activates=false; c.promptsUserIfNeeded=false; c.createsNewApplicationInstance=true
            c.arguments=[key]
            _ = try await NSWorkspace.shared.openApplication(at:app,configuration:c)
          } else {
            let p = Process()
            p.executableURL=file; p.arguments=[key]
            try p.run(); p.waitUntilExit()
          }
        } catch {failed=true}
        for _ in 0..<(failed ? 5 : 80) {
          if fm.fileExists(atPath:result.path){break}
          try await Task.sleep(nanoseconds:100000000)
        }
        let data = try? String(contentsOf: result, encoding: .utf8)
        print(gui ? "LaunchServices":"Terminal", "locked",locked,"denied",failed,data ?? "no output")
        try? fm.removeItem(at:result)
        precondition(failed == locked && (data == nil) == locked)
      }
      if locked {try LaunchLock.apply(app,lock:false)}
    }
  }
}
#endif
