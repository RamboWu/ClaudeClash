import AppKit
import Foundation
// Only included in the separately staged field build. No writes to the user's profile.
@MainActor enum Field {
  static func run() throws {
    let model = StateModel()
    let source = try Profile(load())
    model.profile = source
    try require(webRTC() && chromeNavigationPolicy() && resolverFilesMatch(),"Chrome or DNS guard missing")
    print("local encrypted profile loaded, Chrome and resolver policies match, globalIPv6=\(globalIPv6Present().map(String.init) ?? "unknown")")
    fflush(stdout)
    if CommandLine.arguments.contains("--profile-only") {return}
    try require(model.p.rules.first == "GEOIP,CN,DIRECT","unexpected domestic rule")
    try LuLuGate.admit()
    if CommandLine.arguments.contains("--network-test") {
      let runtime = try Bootstrap.runtime(source)
      let lease = try NetworkLease(proxy:true,tun:true)
      print("network guard armed");fflush(stdout)
      fm.createFile(atPath:"armed",contents:nil)
      for _ in 0..<180 {
        if fm.fileExists(atPath:"go") {break}
        usleep(100000)
      }
      try require(fm.fileExists(atPath:"go"),"cutover cancelled")
      model.profile = runtime
      model.profile?.mode = "规则"
      model.start(prepared:lease)
      try require(model.running,model.message)
      print("network activated");fflush(stdout)
      for _ in 0..<450 {
        if !model.running || fm.fileExists(atPath:"stop") {break}
        RunLoop.current.run(until:Date().addingTimeInterval(0.1))
      }
      model.stop()
      model.task?.waitUntilExit()
      lease.releaseNetwork()
      return
    }
    let h = home.appendingPathComponent("Applications/ClaudeClash.app/Contents/Helpers")
    guard let index = source.picks.firstIndex(of:source.protected) else {throw Failure("无固定节点")}
    for event in ["direct","stop","crash"] {
      let r = try LoopServer()
      try r.fd.close()
      try Live.run(["field",String(r.port),String(index),h.appendingPathComponent("ClaudeClashSupervisor").path,
                    fm.currentDirectoryPath+"/core",h.appendingPathComponent("ClaudeClashLockedRun").path,
                    "/Library/Developer/CommandLineTools/usr/bin/python3",event],source:source)
      fflush(stdout)
    }
    model.profile?.mode = "规则"
    model.start()
    guard model.running, let proc = model.task else {throw Failure(model.message)}
    defer { if proc.isRunning {proc.terminate()}; proc.waitUntilExit() }
    let deadline = Date().addingTimeInterval(45)
    while Date() < deadline && proc.isRunning {
      if fm.fileExists(atPath:"switch-direct") {model.changeMode("直连");break}
      RunLoop.current.run(until:Date().addingTimeInterval(0.1))
    }
    while model.task != nil && Date() < deadline {
      RunLoop.current.run(until:Date().addingTimeInterval(0.05))
    }
    try require(!model.running && model.p.mode == "直连" && !model.transition.uncertain,
                "direct transition failed")
    try ensureCoreReleased()
    print("client changeMode direct confirmed, listener stopped")
  }
}
