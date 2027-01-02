#if LIVE_FIXTURE
import Foundation
import Darwin
#if !FIELD_TEST
@main
#endif
enum Live {
  static func main() {
    signal(SIGPIPE, SIG_IGN)
    do {try run(CommandLine.arguments, source: Profile(load()))}
    catch {print((error as? Failure)?.msg ?? "live test failed"); exit(1)}
  }
  static func run(_ a:[String], source:Profile) throws {
    guard a.count == 8, let port = Int(a[1]), let index = Int(a[2]) else {exit(64)}
    try checkAssets()
    try LuLuGate.admit()
    var profile = source
    guard profile.picks.indices.contains(index) else {exit(64)}
    profile.protected = profile.picks[index]
    profile.mode = "规则"
    try require(webRTC() && chromeNavigationPolicy() && resolverFilesMatch(),"浏览器或 DNS 防护失效")
    let ip = try Bootstrap.fresh(profile,supervisor:URL(fileURLWithPath:a[3]))
    print("fresh encrypted DNS via private TLS bootstrap")
    let session = try DedicatedSession(profile:profile,destination:"api.anthropic.com",endpoint:ip,port:port)
    try require(session.host == "www.cloudflare.com","destination")
    let core = Process(), config = Pipe()
    core.executableURL = URL(fileURLWithPath:a[3])
    core.arguments = [String(getpid()),binary.path,a[4]]
    core.environment = ["HOME":a[4],"GODEBUG":"netdns=go","PATH":"/usr/bin:/bin"]
    core.standardInput = config
    core.standardOutput = FileHandle.nullDevice
    core.standardError = FileHandle.nullDevice
    try core.run()
    defer { if core.isRunning {core.terminate()}; core.waitUntilExit() }
    try config.fileHandleForWriting.write(contentsOf:json(session.configuration))
    try config.fileHandleForWriting.close()
    let owner = try CoreOwner(supervisor:core)
    usleep(250000)
    try LuLuGate.check()
    let channel = try session.open(using:owner)
    defer {try? channel.close()}
    let child = Process(), down = Pipe(), up = Pipe(), status = Pipe()
    child.executableURL = URL(fileURLWithPath:a[5])
    child.arguments = [a[6],"-IS",fm.currentDirectoryPath + "/Isolation/live-client.py"]
    let relay = Process(), encrypted = Pipe()
    relay.executableURL = URL(fileURLWithPath:a[5])
    relay.arguments = [fm.homeDirectoryForCurrentUser.path + "/Applications/CCStandaloneProbe.app/Contents/MacOS/CCStandaloneProbe", "--pipe"]
    relay.standardInput = encrypted
    relay.standardOutput = up
    try relay.run()
    defer { if relay.isRunning {relay.terminate()}; relay.waitUntilExit() }
    child.standardInput = down; child.standardOutput = encrypted; child.standardError = status
    try child.run()
    defer { if child.isRunning {child.terminate()}; child.waitUntilExit() }
    let files = [up.fileHandleForReading, channel, status.fileHandleForReading]
    var polls = files.map {pollfd(fd:$0.fileDescriptor,events:Int16(POLLIN),revents:0)}
    var ok = false
    for _ in 0..<80 {
      try require(poll(&polls,3,12000)>0,"channel timeout")
      if polls[2].revents != 0 {
        let msg = String(decoding:files[2].availableData,as:UTF8.self)
        try require(msg.hasPrefix("TLS200"),"TLS fixture failed: "+String(msg.suffix(120)))
        print(msg.trimmingCharacters(in:.whitespacesAndNewlines)); ok = true; break
      }
      for i in 0...1 where polls[i].revents != 0 {
        let d = files[i].availableData
        try require(!d.isEmpty,"upstream closed")
        try (i==0 ? channel : down.fileHandleForWriting).write(contentsOf:d)
      }
    }
    try require(ok,"no confirmation")
    try LuLuGate.check()
    if ProcessInfo.processInfo.environment["CC_TEST_INDEPENDENT"] == "1" {
      let test = Process()
      test.executableURL = URL(fileURLWithPath:fm.currentDirectoryPath + "/Isolation/independent-live.sh")
      test.arguments = ["--live"]
      print("Testing independent launches while the dedicated core is active")
      fflush(stdout)
      try test.run()
      test.waitUntilExit()
      try require(test.terminationStatus == 0 && core.isRunning && child.isRunning && relay.isRunning,
                  "unexpected independent response or premature exit")
    }
    if a[7]=="crash" {
      var pid:[pid_t]=[0,0]
      try require(proc_listchildpids(core.processIdentifier,&pid,8)==1 && pid[0]>1,"child missing")
      try require(kill(pid[0],SIGKILL)==0,"child signal")
    } else {
      shutdown(channel.fileDescriptor, SHUT_RDWR)
      core.terminate()
    }
    core.waitUntilExit()
    let expected:Int32 = a[7]=="crash" ? 74 : 73
    try require(core.terminationStatus==expected,"unconfirmed stop")
    if a[7]=="direct" {
      var change=ModeTransition()
      try change.request("直连")
      let next=change.finish(explicitStop:true,exited:core.terminationReason == .exit,status:core.terminationStatus,released:!core.isRunning)
      try require(next=="直连","mode transition")
      profile.mode="直连"
      try require((try? DedicatedSession(profile:profile,destination:"api.anthropic.com",endpoint:ip,port:port))==nil,"direct admitted")
    }
    try require((try? session.open(using:owner))==nil,"retired owner")
    try down.fileHandleForWriting.close()
    child.waitUntilExit()
    relay.waitUntilExit()
    try require(relay.terminationStatus==0,"standalone relay failed")
    print("CCStandaloneProbe TLS relay closed, socket checks passed")
    let end = String(decoding:files[2].readDataToEndOfFile(),as:UTF8.self)
    try require(child.terminationStatus==0 && end.hasPrefix("after-stop"),"post-stop checks failed")
    print(a[7],end.trimmingCharacters(in:.whitespacesAndNewlines))
  }
}
#endif
