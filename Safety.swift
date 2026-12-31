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
    r.append("系统过滤器尚未激活")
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
    rules.count > matchers.count * 3, let dns = c["dns"] as? Obj, dns["enable"] as? Bool == true,
    let policy = dns["nameserver-policy"] as? [String: [String]], policy.count == domains.count
  else {
    throw Failure("监听地址、DNS 或模式不满足隔离要求，拒绝启动")
  }
  for d in domains {
    try require(
      policy["+." + d] == ["https://1.1.1.1/dns-query#REJECT&disable-ipv6=true"], "目标 DNS 策略未锁定")
  }
  for (ix, m) in matchers.enumerated() {
    let a = ix * 3
    let expected = [
      "AND,((NETWORK,UDP),(" + m + ")),REJECT",
      "AND,((" + m + "),(IP-CIDR6,::/0,no-resolve)),REJECT", m + ",REJECT",
    ]
    try require(Array(rules[a..<(a + 3)]) == expected, "保护规则顺序或动作发生变化，拒绝启动")
  }
}
