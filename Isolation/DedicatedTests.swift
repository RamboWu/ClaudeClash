import Foundation

func testDedicated(_ profile: Profile) throws {
  func make(_ host: String = "api.anthropic.com", _ ip: String = "192.0.2.1",
            _ port: Int = 18001, _ p: Profile? = nil) throws -> DedicatedSession {
    try DedicatedSession(profile: p ?? profile, destination: host, endpoint: ip, port: port)
  }
  let session = try make()
  let other = try make()
  precondition(other.token != session.token)
  let config = session.configuration
  let nodes = config["proxies"] as! [Obj]
  precondition(nodes.count == 1 && nodes[0]["server"] as? String == "192.0.2.1")
  precondition(nodes[0]["sni"] as? String == "a.invalid")
  precondition(config["authentication"] as? [String] == ["cc:" + session.token])
  precondition(config["proxy-groups"] == nil && config["external-controller"] == nil)
  let rules = config["rules"] as! [String]
  precondition(rules.last == "MATCH,REJECT" && !rules.contains { $0.contains("DIRECT") })
  for host in ["evilclaude.ai", "claude.ai.evil.invalid", "127.0.0.1", "api.anthropic.com:443",
               "x..claude.ai", ".claude.ai", "x\n.claude.ai", "a\u{0}.claude.ai", "claude.ai."] {
    precondition((try? make(host)) == nil)
  }
  for ip in ["::1", "localhost", "127.0.0.1", "10.0.0.1", "192.168.1.1", "192.0.2.1\u{0}x"] {
    precondition((try? make("claude.ai", ip)) == nil)
  }
  for mode in ["直连", "", "unknown"] {
    var invalid = profile
    invalid.mode = mode
    precondition((try? make("claude.ai", "192.0.2.1", 18001, invalid)) == nil)
  }
  let good: [UInt8] = [5,2,1,0,5,0,0,1,0,0,0,0,0,0]
  func exercise(_ bytes: [UInt8]) throws -> [[UInt8]] {
    var input = bytes[...]
    var sent = [[UInt8]]()
    try session.negotiate(read: { n in
      let b = input.prefix(n)
      input = input.dropFirst(b.count)
      return Array(b)
    }, send: { sent.append($0) })
    return sent
  }
  let sent = try exercise(good)
  precondition(sent.count == 3 && sent[0] == [5,1,2])
  precondition(sent[1] == [1,2,99,99,36] + Array(session.token.utf8))
  precondition(sent[2] == [5,1,0,3,17] + Array(session.host.utf8) + [1,187])
  for length in good.indices {
    precondition((try? exercise(Array(good.prefix(length)))) == nil)
  }
  for i in 0..<8 {
    var malformed = good
    malformed[i] = 255
    precondition((try? exercise(malformed)) == nil)
  }
  precondition((try? exercise([5,0])) == nil)
  #if !POLICY_ONLY
  _ = try runCore(config, check: true)
  #endif
  print("dedicated endpoint, SOCKS5 authentication and truncation PASS")
}

// This fixture is linked only to the offline unit executable.
func pipeFixture(_ profile: Profile) throws {
  let session = try DedicatedSession(profile: profile, destination: "api.anthropic.com",
                                     endpoint: "192.0.2.1", port: 18001)
  let input = FileHandle.standardInput
  let output = FileHandle.standardOutput
  try session.negotiate(read: { count in
    var data = Data()
    while data.count < count {
      guard let next = try input.read(upToCount: count - data.count), !next.isEmpty else { break }
      data.append(next)
    }
    return Array(data)
  }, send: { try output.write(contentsOf: Data($0)) })
  try output.write(contentsOf: Data("fixture".utf8))
  let next = try input.read(upToCount: 1)
  try require(next == nil || next!.isEmpty, "unexpected payload after revocation")
}
