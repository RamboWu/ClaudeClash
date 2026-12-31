import Foundation

@main struct Tests {
  static func main() throws {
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
    reject(cfg.config(candidate: true))
    precondition(rejectedCount == 36)
    print("invalid profiles refused:", rejectedCount)
    let rr = "DOMAIN-SUFFIX,claude.ai,DIRECT"
    cfg.rules.insert(rr, at: 0)
    cfg.selected = "N2"
    cfg.protected = "N2"
    for m in modes {
      cfg.mode = m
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
