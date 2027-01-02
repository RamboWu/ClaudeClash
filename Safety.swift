import CryptoKit
import Foundation
import Security

let helper = Bundle.main.bundleURL.appendingPathComponent("Contents/Helpers/ClaudeClashSupervisor")
struct Readiness {
  let coreOK: Bool
  let dbOK: Bool
  let supervisorOK: Bool
  let chromeOK: Bool
  var localReady: Bool { coreOK && dbOK && supervisorOK }
  var blockers: [String] {
    var r = [String]()
    if !coreOK { r.append("内核校验不通过") }
    if !dbOK { r.append("国内 IP 数据库校验不通过") }
    if !supervisorOK { r.append("退出守护未通过签名检查") }
    if !chromeOK { r.append("Chrome WebRTC 策略未匹配") }
    r.append("尚未验证真实 Claude 的系统级拦截")
    return r
  }
  static func scan() -> Readiness {
    Readiness(
      coreOK: integrity(binary, coreDigest),
      dbOK: integrity(engine.appendingPathComponent("Country.mmdb"), dbDigest),
      supervisorOK: verifyBundle(), chromeOK: webRTC())
  }
}
func integrity(_ file: URL, _ expected: String) -> Bool {
  guard let v = try? file.resourceValues(forKeys: [.isRegularFileKey, .isSymbolicLinkKey]),
    v.isRegularFile == true, v.isSymbolicLink != true,
    let data = try? Data(contentsOf: file, options: .mappedIfSafe)
  else { return false }
  return SHA256.hash(data: data).map { String(format: "%02x", $0) }.joined() == expected
}
func verifyBundle() -> Bool {
  guard fm.isExecutableFile(atPath: helper.path) else { return false }
  var code: SecStaticCode?
  guard SecStaticCodeCreateWithPath(Bundle.main.bundleURL as CFURL, [], &code) == errSecSuccess,
    let code
  else { return false }
  let flags = SecCSFlags(rawValue: kSecCSCheckNestedCode | kSecCSStrictValidate)
  return SecStaticCodeCheckValidity(code, flags, nil) == errSecSuccess
}
func checkAssets() throws {
  try require(integrity(binary, coreDigest), "内核缺失或与本机导入版本不一致，已停止")
  try require(
    integrity(engine.appendingPathComponent("Country.mmdb"), dbDigest), "GeoIP 数据库与导入版本不一致，已停止")
}
// Never trust a partial prefix or an imported listener. Reconstruct every required
// rule and compare the DNS policy exactly, independently of the candidate builder.
func enforceLocalOnly(_ c: Obj) throws {
  let permitted: Set<String> = [
    "mode", "mixed-port", "bind-address", "allow-lan", "log-level", "ipv6", "find-process-mode",
    "geo-auto-update", "proxies", "proxy-groups", "rules", "dns", "profile",
  ]
  guard Set(c.keys) == permitted, c["mode"] as? String == "rule",
    c["bind-address"] as? String == "127.0.0.1",
    c["mixed-port"] as? Int == 17896, c["allow-lan"] as? Bool == false,
    c["find-process-mode"] as? String == "strict",
    c["geo-auto-update"] as? Bool == false, let groups = c["proxy-groups"] as? [Obj],
    !groups.contains(where: { named($0) == secureGroup }), let rules = c["rules"] as? [String],
    rules.count > matchers.count * 3,
    c["ipv6"] as? Bool == true, c["log-level"] as? String == "silent",
    c["profile"] as? [String: Bool] == ["store-selected": false]
  else {
    throw Failure("监听地址、DNS 或模式不满足隔离要求，拒绝启动")
  }
  try validateDNS(c, dedicated: false)
  for (ix, m) in matchers.enumerated() {
    let a = ix * 3
    let expected = [
      "AND,((NETWORK,UDP),(" + m + ")),REJECT",
      "AND,((" + m + "),(IP-CIDR6,::/0,no-resolve)),REJECT", m + ",REJECT",
    ]
    try require(Array(rules[a..<(a + 3)]) == expected, "保护规则顺序或动作发生变化，拒绝启动")
  }
}

func validateDNS(_ c: Obj, dedicated: Bool) throws {
  let target = dedicated ? secureGroup : "REJECT"
  let expected = Dictionary(uniqueKeysWithValues: domains.map {
    ("+." + $0, ["https://1.1.1.1/dns-query#" + target + "&disable-ipv6=true"])
  })
  guard let dns = c["dns"] as? Obj,
    Set(dns.keys) == ["enable", "enhanced-mode", "nameserver", "nameserver-policy", "proxy-server-nameserver"],
    dns["enable"] as? Bool == true, dns["enhanced-mode"] as? String == "fake-ip",
    dns["proxy-server-nameserver"] as? [String] == ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
    dns["nameserver"] as? [String] == ["system"],
    dns["nameserver-policy"] as? [String: [String]] == expected
  else { throw Failure("目标 DNS 策略未锁定") }
}

func chromeNavigationPolicy() -> Bool {
  let key = "URLBlocklist" as CFString
  guard CFPreferencesAppValueIsForced(key, chrome),
    let blocked = CFPreferencesCopyAppValue(key, chrome) as? [String],
    Set(domains).isSubset(of: Set(blocked)) else { return false }
  if let allowed = CFPreferencesCopyAppValue("URLAllowlist" as CFString, chrome) {
    return (allowed as? [String])?.isEmpty == true
  }
  return true
}

// Read-only diagnostic. Never terminate unrelated apps or imply pre-launch enforcement.
func independentTargetRunning() -> Bool {
  var pids = [Int32](repeating: 0, count: 8192)
  let count = proc_listallpids(&pids, Int32(pids.count * MemoryLayout<Int32>.size))
  guard count > 0 else { return false }
  var path = [CChar](repeating: 0, count: 4096)
  for pid in pids.prefix(Int(count)) where pid > 0 {
    guard proc_pidpath(pid, &path, 4096) > 0 else { continue }
    let value = String(cString: path)
    guard value.localizedCaseInsensitiveContains("claude") else { continue }
    if OutboundDecision.blocked(path: value, identifier: "") { return true }
  }
  return false
}

func resolverFilesMatch() -> Bool {
  let expected = "# local.domainshield.dns v1\nnameserver 127.0.0.1\nport 45873\n"
  return domains.allSatisfy {
    (try? String(contentsOfFile: "/private/etc/resolver/" + $0, encoding: .utf8)) == expected
  }
}
