import Foundation

@main struct Tests {
  static func main() throws {
    for mode in modes {
      for status: Int32 in [0, 1, 69, 71, 72, 73, 74] {
        for mask in 0..<8 {
          var state = ModeTransition()
          try state.request(mode)
          precondition((try? state.request(mode)) == nil)
          let result = state.finish(explicitStop: mask & 1 != 0, exited: mask & 2 != 0,
                                    status: status, released: mask & 4 != 0)
          precondition(result == ((mask == 7 && status == 73) ? mode : nil))
          precondition(state.pending == nil)
        }
      }
    }
    let nodes: [Obj] = [
      [
        "name": "N1", "type": "trojan", "server": "a.invalid", "port": 443, "password": "dummy",
        "tls": true,
      ],
      [
        "name": "N2", "type": "trojan", "server": "b.invalid", "port": 443, "password": "dummy",
        "tls": true,
      ],
    ]
    var cfg = try Profile(["proxies": nodes], from: "test")
    precondition(cfg.picks.count == 2)
    let tunnel=try tunnelSpec(cfg.config(),nic:"en1",resolvers:["192.0.2.1","127.0.0.1","::1"])
    let upstream=tunnel["dns"] as! Obj
    precondition(upstream["nameserver"] as? [String] == ["udp://192.0.2.1:53#en1"])
    precondition(upstream["nameserver-policy"] as? [String:[String]] == (cfg.config()["dns"] as! Obj)["nameserver-policy"] as? [String:[String]])
    precondition((try? tunnelSpec(cfg.config(),nic:"utun8",resolvers:["192.0.2.1"])) == nil)
    precondition((try? tunnelSpec(cfg.config(),nic:"en1",resolvers:["127.0.0.1"])) == nil)
    precondition((try? tunnelSpec(cfg.config(candidate:true),nic:"en1",resolvers:["192.0.2.1"])) == nil)
    #if !POLICY_ONLY
    _ = try runCore(tunnel,check:true)
    #endif
    if CommandLine.arguments.contains("--pipe-fixture") {
      do { try pipeFixture(cfg) } catch { exit(77) }
      return
    }
    print("mode transitions: 168 PASS")
    try testDedicated(cfg)
    #if POLICY_ONLY
    print("Skipping Mihomo and GeoIP checks")
    #else
    let count = try audit(cfg)
    precondition(count == 7)
    #endif
    let initial = cfg.config()
    var rejectedCount = 0
    func reject(_ c: Obj) {
      precondition((try? enforceLocalOnly(c)) == nil)
      rejectedCount += 1
    }
    for (k, value) in [
      ("mode", "direct" as Any), ("mode", "global"), ("bind-address", "0.0.0.0"),
      ("mixed-port", 7897), ("allow-lan", true), ("find-process-mode", "off"),
      ("geo-auto-update", true), ("listeners", [Obj]()), ("tun", ["enable": true]),
      ("external-controller", "127.0.0.1:9090"),
    ] {
      var c = initial
      c[k] = value
      reject(c)
    }
    for i in 0..<(matchers.count * 3) {
      var c = initial
      var r = c["rules"] as! [String]
      r[i] = "MATCH,DIRECT"
      c["rules"] = r
      reject(c)
    }
    for host in domains {
      var c = initial
      var d = c["dns"] as! Obj
      var rules = d["nameserver-policy"] as! [String: [String]]
      rules["+." + host] = ["system"]
      d["nameserver-policy"] = rules
      c["dns"] = d
      reject(c)
    }
    let candidate = cfg.config(candidate: true)
    reject(candidate)
    try validateDNS(candidate, dedicated: true)
    for domain in domains {
      var c = candidate
      var dns = c["dns"] as! Obj
      var policy = dns["nameserver-policy"] as! [String: [String]]
      let key = "+." + domain
      let original = policy[key]!
      for invalid in [original + ["system"], ["https://example.invalid/#CC-Protected&x"],
                      ["https://1.1.1.1/dns-query#CC-Protected&disable-ipv6=false"]] {
        policy[key] = invalid
        dns["nameserver-policy"] = policy
        c["dns"] = dns
        precondition((try? validateDNS(c, dedicated: true)) == nil)
      }
    }
    print("dedicated DNS mutations rejected:", domains.count * 3)
    for (key, value) in [
      ("fallback", ["system"] as Any), ("listen", "0.0.0.0:53"),
      ("nameserver", ["unknown.invalid"]), ("enhanced-mode", "redir-host"),
      ("proxy-server-nameserver", ["system"]), ("enable", false),
    ] {
      var c = initial
      var d = c["dns"] as! Obj
      d[key] = value
      c["dns"] = d
      reject(c)
    }
    for (key, value) in [("ipv6", false as Any), ("log-level", "debug"),
                         ("profile", ["store-selected": true])] {
      var c = initial
      c[key] = value
      reject(c)
    }
    precondition(rejectedCount == 45)
    let rtc = domains.flatMap { host in
      ["http", "https"].map { ["url": $0 + "://[*.]" + host, "handling": "disable_non_proxied_udp"] }
    }
    precondition(validRTCPolicy(rtc))
    for i in rtc.indices {
      var altered = rtc
      altered[i]["handling"] = "default"
      precondition(!validRTCPolicy(altered))
      altered.remove(at: i)
      precondition(!validRTCPolicy(altered))
      altered.append(altered[0])
      precondition(!validRTCPolicy(altered))
    }
    print("invalid profiles refused:", rejectedCount)
    let rr = "DOMAIN-SUFFIX,claude.ai,DIRECT"
    cfg.rules.insert(rr, at: 0)
    cfg.selected = "N2"
    cfg.protected = "N2"
    for m in modes {
      cfg.mode = m
      for d in domains {
        for input in [d + ":443", "api." + d.uppercased() + ".:443/path", "https://" + d] {
          precondition(cfg.inspect(input).hasPrefix("REJECT"), input)
        }
      }
      let c = cfg.config()
      let rules = c["rules"] as! [String]
      precondition(rules[2] == "DOMAIN-SUFFIX,claude.ai,REJECT")
      precondition(!rules.prefix(21).contains(where: { $0.hasSuffix(",DIRECT") }))
      precondition((c["proxy-groups"] as! [Obj]).first!["proxies"] as? [String] == ["N2", "N1"])
      if m == "规则" { precondition(rules[21] == rr) }
    }
    cfg.mode = "规则"
    #if !POLICY_ONLY
    precondition(cfg.inspect("223.5.5.5").hasPrefix("DIRECT"))
    precondition(cfg.inspect("2400:3200::1").hasPrefix("DIRECT"))
    #endif
    precondition(cfg.inspect("https://api.anthropic.com/v1/").hasPrefix("REJECT"))
    precondition(!cfg.inspect("notanthropic.com").hasPrefix("REJECT"))
    precondition(inCIDR(addressBytes("192.168.0.9")!, "192.168.0.0/24"))
    precondition(!inCIDR(addressBytes("192.168.1.9")!, "192.168.0.0/24"))
    var bad = nodes[0]
    bad["skip-cert-verify"] = true
    precondition(!pinned(bad))
    precondition((try? Profile(["proxies": [bad, bad]])) == nil)
    precondition((try? validateRule("MATCH,DIRECT,REJECT", ["DIRECT", "REJECT"])) == nil)
    let noNode = try Profile(["proxies": [bad]])
    precondition(noNode.picks.isEmpty)
    precondition((noNode.config(candidate: true)["rules"] as! [String])[2].hasSuffix("REJECT"))
    print(
      "PASS: modes, protected precedence, target fallback, missing node, duplicate and invalid input, node changes"
    )
  }
}
