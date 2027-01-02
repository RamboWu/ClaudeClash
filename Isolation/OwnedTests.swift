#if LOOPBACK_TEST
import Darwin
import Foundation

@main struct OwnedTests {
  static func main() {
    do { try run() } catch { print(error.localizedDescription); exit(1) }
  }
  static func run() throws {
    signal(SIGPIPE, SIG_IGN)
    let args = CommandLine.arguments
    guard args.count == 6, let port = UInt16(args[1]), let upstream = UInt16(args[2]),
          let alternate = UInt16(args[3]) else { exit(64) }
    let work = args[4]
    try checkAssets()
    let fixture: Obj = ["name":"N", "server":"192.0.2.1", "port":443, "type":"trojan",
                        "password":"fixture", "tls":true]
    let session = try DedicatedSession(profile: Profile(["proxies":[fixture]]),
      destination:"api.anthropic.com", endpoint:"192.0.2.1", port:Int(port))
    var spec = session.configuration
    spec["proxies"] = [["type":"http","server":"127.0.0.1","port":Int(upstream),"name":"CC-Pinned"] as Obj]
    try require(session.host == "fixture.invalid", "Unexpected target")
    let sandbox = """
    (version 1)(allow default)(deny network*)
    (allow network-bind network-inbound (local tcp "localhost:\(port)"))
    (allow network-bind (local udp "localhost:\(port)"))
    (allow network-outbound (remote tcp "localhost:\(upstream)"))
    """
    let core = Process()
    core.executableURL = URL(fileURLWithPath:"/usr/bin/sandbox-exec")
    core.arguments = ["-p",sandbox,binary.path,"-d",work,"-f","/dev/stdin"]
    core.environment = ["HOME":work,"GODEBUG":"netdns=go","PATH":"/usr/bin:/bin"]
    let pipe = Pipe()
    core.standardInput = pipe
    core.standardOutput = FileHandle.nullDevice
    core.standardError = FileHandle.nullDevice
    try core.run()
    defer {
      if core.isRunning { core.terminate() }
      core.waitUntilExit()
    }
    let owner = try CoreOwner(child: core)
    try pipe.fileHandleForWriting.write(contentsOf: json(spec))
    try pipe.fileHandleForWriting.close()
    // A wrong listener is never allowed to see even a greeting.
    if let wrong = try? owner.verifiedLoopback(port: alternate) {
      try wrong.close()
      throw Failure("foreign listener admitted")
    }
    let channel = try session.open(using: owner)
    defer { try? channel.close() }
    let fixtureProcess = Process()
    let toFixture = Pipe(), fromFixture = Pipe()
    fixtureProcess.executableURL = URL(fileURLWithPath:work + "/locked")
    fixtureProcess.arguments = [work + "/fixture", String(port), String(upstream)]
    fixtureProcess.standardInput = toFixture
    fixtureProcess.standardOutput = fromFixture
    fixtureProcess.standardError = FileHandle.nullDevice
    try fixtureProcess.run()
    defer {
      try? toFixture.fileHandleForWriting.close()
      if fixtureProcess.isRunning { fixtureProcess.terminate() }
      fixtureProcess.waitUntilExit()
    }
    let payload = fromFixture.fileHandleForReading.readData(ofLength: 5)
    try require(payload == Data("probe".utf8), "sandbox denied or direct connection possible")
    try channel.write(contentsOf: payload)
    let answer = try channel.read(upToCount: 1)
    try require(answer == Data([33]), "no tunneled response")
    try toFixture.fileHandleForWriting.write(contentsOf: answer!)
    let ack = fromFixture.fileHandleForReading.readData(ofLength: 3)
    try require(ack == Data("ack".utf8), "no acknowledgement from locked child")
    var transition = ModeTransition()
    if args[5] == "crash" {
      try require(kill(core.processIdentifier, SIGKILL) == 0, "crash setup failed")
    } else {
      try transition.request("直连")
      core.terminate()
    }
    core.waitUntilExit()
    if args[5] == "crash" {
      try require(core.terminationReason == .uncaughtSignal, "unexpected termination")
    }
    let tail = try channel.read(upToCount: 1)
    try require(tail?.isEmpty != false, "session survived core exit")
    print("STOPPED")
    fflush(stdout)
    guard readLine() == "rebound" else { throw Failure("missing barrier") }
    try toFixture.fileHandleForWriting.close()
    fixtureProcess.waitUntilExit()
    try require(fixtureProcess.terminationStatus == 0, "locked child bypass after core stop")
    try require((try? session.open(using: owner)) == nil, "retired owner accepted")
    print("owned SOCKS channel + retirement PASS")
  }
}
#endif
