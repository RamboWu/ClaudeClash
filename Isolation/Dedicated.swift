import Foundation
import Darwin

// Offline-only. No resolver, socket constructor or access to the general proxy.
struct DedicatedSession {
  let token: String
  let host: String
  let configuration: Obj

  private init(host: String, token: String, configuration: Obj) {
    self.host = host
    self.token = token
    self.configuration = configuration
  }

  static func diagnostic(port: UInt16, upstream: UInt16) throws -> DedicatedSession {
    let node: Obj = ["name":"mock", "server":"192.0.2.1", "port":443, "type":"trojan",
                     "password":"fixture", "tls":true]
    let base = try DedicatedSession(profile: Profile(["proxies":[node]]),
      destination:"api.anthropic.com", endpoint:"192.0.2.1", port:Int(port))
    var spec = base.configuration
    spec["proxies"] = [["type":"http","server":"127.0.0.1","port":Int(upstream),"name":"CC-Pinned"] as Obj]
    spec["rules"] = (spec["rules"] as! [String]).map {
      $0.replacingOccurrences(of: base.host, with: "fixture.invalid")
    }
    return DedicatedSession(host: "fixture.invalid", token: base.token, configuration: spec)
  }

  init(profile: Profile, destination: String, endpoint: String, port: Int) throws {
    token = UUID().uuidString
    let name = destination.lowercased()
    let labels = name.split(separator: ".", omittingEmptySubsequences: false)
    guard destination.utf8.allSatisfy({ $0 < 128 }), name.utf8.count <= 253,
      labels.allSatisfy({ part in
        (1...63).contains(part.count) && part.first != "-" && part.last != "-"
          && part.allSatisfy { $0.isLetter || $0.isNumber || $0 == "-" }
      }), OutboundDecision.matches(name),
      ["规则", "全局"].contains(profile.mode), (1024...65535).contains(port), port != 17896,
      let original = profile.nodes.first(where: { named($0) == profile.protected }),
      pinned(original), let server = original["server"] as? String,
      let ip = addressBytes(endpoint), ip.count == 4,
      ip.map({ String($0) }).joined(separator: ".") == endpoint,
      !["0.0.0.0/8","10.0.0.0/8","100.64.0.0/10","127.0.0.0/8","169.254.0.0/16",
        "172.16.0.0/12","192.168.0.0/16","198.18.0.0/15","224.0.0.0/3"].contains(where: {
          inCIDR(ip, $0)
        }) else { throw Failure("专用通道拒绝目标、端口、模式或节点") }
    if addressBytes(server) != nil {
      try require(server == endpoint, "固定节点地址不符")
    }
    let allowed: Set<String> = [
      "type", "port", "tls", "network", "client-fingerprint", "alpn", "uuid", "password",
      "flow", "reality-opts", "ws-opts", "sni", "servername"
    ]
    var node = original.filter { allowed.contains($0.key) }
    let tlsKey = kind(original) == "vless" ? "servername" : "sni"
    if node[tlsKey] == nil { node[tlsKey] = server }
    try require(!(node[tlsKey] as? String ?? "").isEmpty, "缺少 TLS 主机名")
    try require(["tcp","ws"].contains(node["network"] as? String ?? "tcp"), "不支持该传输方式")
    node["server"] = endpoint
    node["name"] = "CC-Pinned"
    node["udp"] = false
    #if LOOPBACK_TEST
    let destinationName = "fixture.invalid"
    #elseif LIVE_FIXTURE
    let destinationName = "www.cloudflare.com"
    #else
    let destinationName = name
    #endif
    host = destinationName
    configuration = [
      "mode": "rule", "socks-port": port, "allow-lan": false, "bind-address": "127.0.0.1",
      "authentication": ["cc:" + token], "skip-auth-prefixes": [String](),
      "ipv6": false, "geo-auto-update": false, "log-level": "silent",
      "dns": ["enable": false], "proxies": [node],
      "rules": ["NETWORK,UDP,REJECT", "IP-CIDR6,::/0,REJECT,no-resolve",
                "AND,((DOMAIN," + destinationName + "),(DST-PORT,443)),CC-Pinned", "MATCH,REJECT"]
    ]
  }

  // Call only on a pipe to a separately authenticated, owned core. SOCKS username/password
  // authenticates the client, not the server. Never trust a listener just by port number.
  func negotiate(read: (Int) throws -> [UInt8], send: ([UInt8]) throws -> Void) throws {
    func take(_ length: Int) throws -> [UInt8] {
      let bytes = try read(length)
      try require(bytes.count == length, "代理回应截断")
      return bytes
    }
    try send([5, 1, 2])
    let method = try take(2)
    try require(method == [5, 2], "拒绝匿名或未知认证方式")
    let secret = Array(token.utf8)
    try send([1, 2, 99, 99, UInt8(secret.count)] + secret)
    let auth = try take(2)
    try require(auth == [1, 0], "代理认证失败")
    let domain = Array(host.utf8)
    try send([5, 1, 0, 3, UInt8(domain.count)] + domain + [1, 187])
    let reply = try take(4)
    try require(Array(reply.prefix(3)) == [5, 0, 0], "专用连接失败")
    switch reply[3] {
    case 1: _ = try take(6)
    case 4: _ = try take(18)
    case 3:
      let size = Int(try take(1)[0])
      try require(size > 0, "地址为空")
      _ = try take(size + 2)
    default: throw Failure("代理地址格式错误")
    }
  }
}
