import CryptoKit
import Darwin
import Foundation
import LocalAuthentication
import Security
import SystemConfiguration

typealias Obj = [String: Any]
let fm = FileManager.default
let home = fm.homeDirectoryForCurrentUser
let base = home.appendingPathComponent("Library/Application Support/ClaudeClash")
let engine = base.appendingPathComponent("Engine")
let binary = engine.appendingPathComponent("mihomo")
let store = base.appendingPathComponent("profile.enc")
let verge = home.appendingPathComponent(
  "Library/Application Support/io.github.clash-verge-rev.clash-verge-rev")
let domains = OutboundDecision.domains
let secureGroup = "CC-Protected"
let policyKey = "WebRtcIPHandlingUrl" as CFString
let chrome = "com.google.Chrome" as CFString
func webRTC() -> Bool {
  guard CFPreferencesAppValueIsForced(policyKey, chrome),
    let v = CFPreferencesCopyAppValue(policyKey, chrome) as? [[String: String]]
  else { return false }
  return validRTCPolicy(v)
}
func validRTCPolicy(_ entries: [[String: String]]) -> Bool {
  let expected = Set(domains.flatMap { d in ["https", "http"].map { $0 + "://[*.]" + d } })
  return entries.count == expected.count
    && entries.allSatisfy { $0["handling"] == "disable_non_proxied_udp" }
    && Set(entries.compactMap { $0["url"] }) == expected
}
struct Failure: LocalizedError {
  let msg: String
  init(_ text: String) { msg = text }
  var errorDescription: String? { msg }
}
func require(_ flag: Bool, _ text: String) throws { if !flag { throw Failure(text) } }
func json(_ o: Any) throws -> Data {
  try JSONSerialization.data(withJSONObject: o, options: [.sortedKeys, .withoutEscapingSlashes])
}
func object(_ d: Data) throws -> Obj {
  guard let o = try JSONSerialization.jsonObject(with: d) as? Obj else { throw Failure("配置不是对象") }
  return o
}
func privateDir(_ u: URL) throws {
  try fm.createDirectory(
    at: u, withIntermediateDirectories: true, attributes: [.posixPermissions: 0o700])
  try fm.setAttributes([.posixPermissions: 0o700], ofItemAtPath: u.path)
}
func secret(_ create: Bool) throws -> SymmetricKey {
  var q: Obj = [
    kSecClass as String: kSecClassGenericPassword,
    kSecAttrService as String: "local.claudeclash.vault.v1",
    kSecAttrAccount as String: "profile-key", kSecAttrSynchronizable as String: false,
  ]
  q[kSecReturnData as String] = true
  var value: CFTypeRef?
  if CommandLine.arguments.contains("--verify") {
    let ctx = LAContext()
    ctx.interactionNotAllowed = true
    q[kSecUseAuthenticationContext as String] = ctx
  }
  let status = SecItemCopyMatching(q as CFDictionary, &value)
  if status == errSecSuccess, let bytes = value as? Data, bytes.count == 32 {
    return SymmetricKey(data: bytes)
  }
  try require(status == errSecItemNotFound && create, "无法读取钥匙串密钥，原配置已保留")
  q.removeValue(forKey: kSecReturnData as String)
  let key = SymmetricKey(size: .bits256)
  q[kSecValueData as String] = key.withUnsafeBytes { Data($0) }
  q[kSecAttrLabel as String] = "ClaudeClash 本机配置密钥"
  try require(SecItemAdd(q as CFDictionary, nil) == errSecSuccess, "无法创建钥匙串密钥")
  return key
}
func save(_ doc: Obj) throws {
  try privateDir(base)
  let key = try secret(!fm.fileExists(atPath: store.path))
  let bytes = try AES.GCM.seal(json(doc), using: key).combined!
  try bytes.write(to: store, options: .atomic)
  try fm.setAttributes([.posixPermissions: 0o600], ofItemAtPath: store.path)
}
func load() throws -> Obj {
  let box = try AES.GCM.SealedBox(combined: Data(contentsOf: store))
  return try object(AES.GCM.open(box, using: secret(false)))
}
func yaml(_ bytes: Data) throws -> Obj {
  try require(bytes.count <= 4_194_304, "配置超过 4 MB")
  if let o = try? object(bytes) { return o }
  let job = Process()
  let input = Pipe()
  let output = Pipe()
  job.executableURL = URL(fileURLWithPath: "/usr/bin/ruby")
  job.arguments = [
    "--disable-gems", "-ryaml", "-rjson", "-e",
    "o=YAML.safe_load(STDIN.read);raise unless o.is_a?(Hash);STDOUT.write(JSON.generate(o))",
  ]
  job.environment = ["PATH": "/usr/bin:/bin", "LANG": "en_US.UTF-8"]
  job.standardInput = input
  job.standardOutput = output
  job.standardError = FileHandle.nullDevice
  try job.run()
  DispatchQueue.global().async {
    try? input.fileHandleForWriting.write(contentsOf: bytes)
    try? input.fileHandleForWriting.close()
  }
  let result = output.fileHandleForReading.readDataToEndOfFile()
  job.waitUntilExit()
  try require(job.terminationStatus == 0, "YAML 解析失败，请使用独立节点配置，不使用标签或别名")
  return try object(result)
}
func readVerge() throws -> Obj {
  let index = try yaml(Data(contentsOf: verge.appendingPathComponent("profiles.yaml")))
  guard let current = index["current"] as? String, let items = index["items"] as? [Obj],
    let item = items.first(where: { $0["uid"] as? String == current }),
    let file = item["file"] as? String, !file.contains("/"), file.hasSuffix(".yaml")
  else { throw Failure("未找到当前 Clash Verge 配置") }
  return try yaml(Data(contentsOf: verge.appendingPathComponent("profiles/" + file)))
}
func named(_ o: Obj) -> String { o["name"] as? String ?? "" }
func kind(_ o: Obj) -> String { o["type"] as? String ?? "" }
func pinned(_ p: Obj) -> Bool {
  ["vless", "trojan"].contains(kind(p)) && p["tls"] as? Bool == true && p["skip-cert-verify"] == nil
    && p["dialer-proxy"] == nil
}
let modes = ["规则", "全局", "直连"]
let matchers =
  domains.map { "DOMAIN-SUFFIX," + $0 } + [
    "PROCESS-PATH-REGEX,(?i)/Claude[.]app/Contents/.*", "PROCESS-NAME-REGEX,(?i)^claude$",
    "PROCESS-PATH-REGEX,/[.]local/share/claude/versions/[^/]+$",
  ]
let types = ["DOMAIN-SUFFIX", "DOMAIN", "IP-CIDR", "IP-CIDR6", "PROCESS-NAME", "GEOIP", "MATCH"]
func validateRule(_ r: String, _ targets: [String]) throws {
  let a = r.components(separatedBy: ",")
  try require(
    !r.contains("\n") && types.contains(a[0]) && (a[0] == "MATCH" ? a.count == 2 : a.count == 3)
      && !a.contains("") && targets.contains(a.last!), "规则格式或策略名称无效")
}
struct Profile {
  var nodes: [Obj], groups: [Obj], rules: [String], selected: String, protected: String,
    mode: String, source: String
  var names: [String] { nodes.map(named) }
  var options: [String] {
    guard let g = groups.first, kind(g) == "select", let a = g["proxies"] as? [String] else {
      return names
    }
    return a
  }
  var picks: [String] { nodes.filter(pinned).map(named) }
  var targets: [String] { ["DIRECT", "REJECT"] + groups.map(named) + names }
  init(_ o: Obj, from: String? = nil) throws {
    let ns = o["proxies"] as? [Obj] ?? []
    try require(!ns.isEmpty && ns.count <= 500, "需要 1 至 500 个独立节点")
    for n in ns {
      let address = n["server"] as? String ?? ""
      try require(
        !address.isEmpty && !address.hasPrefix("-")
          && address.rangeOfCharacter(from: .whitespacesAndNewlines) == nil, "节点地址不合法")
      try require(
        ["vless", "trojan", "ss", "vmess", "hysteria2", "socks5", "http"].contains(kind(n))
          && n["server"] is String && (1...65535).contains(n["port"] as? Int ?? 0), "节点类型或端口不支持")
      try require(
        [
          "dialer-proxy", "plugin", "interface-name", "routing-mark", "client-key", "client-cert",
          "certificate", "smux-opts",
        ].allSatisfy { n[$0] == nil }, "不导入外部插件、证书路径或链式代理")
    }
    nodes = ns
    let list = ns.map(named)
    var gs = o["proxy-groups"] as? [Obj] ?? []
    if gs.isEmpty && o["rules"] == nil {
      gs = [["name": "默认节点", "type": "select", "proxies": list]]
    }
    let ids = list + gs.map(named)
    try require(
      Set(ids).count == ids.count
        && ids.allSatisfy {
          !$0.isEmpty && !$0.contains(",") && !$0.contains("\n")
            && ![
              "GLOBAL", "DIRECT", "REJECT", "PASS", "COMPATIBLE", "REJECT-DROP",
              secureGroup.uppercased(),
            ].contains($0.uppercased())
        }, "节点或组重名，或名称不合法")
    groups = try gs.map { g in
      guard ["select", "url-test", "fallback"].contains(kind(g)),
        let options = g["proxies"] as? [String], !options.isEmpty,
        options.allSatisfy({ (ids + ["DIRECT", "REJECT"]).contains($0) })
      else { throw Failure("仅支持独立选择、测速和故障转移组") }
      var item: Obj = ["name": named(g), "type": kind(g), "proxies": options]
      if kind(g) != "select" {
        item["url"] = "https://www.gstatic.com/generate_204"
        item["interval"] = max(300, g["interval"] as? Int ?? 600)
        item["lazy"] = true
      }
      return item
    }
    let dest = gs.first.map(named) ?? list[0]
    rules = o["rules"] as? [String] ?? ["GEOIP,CN,DIRECT", "MATCH," + dest]
    if !rules.contains(where: { $0.hasPrefix("MATCH,") }) { rules.append("MATCH," + dest) }
    try require(
      rules.last!.hasPrefix("MATCH,")
        && !rules.dropLast().contains(where: { $0.hasPrefix("MATCH,") }), "MATCH 必须仅出现一次且在末尾")
    let saved = from == nil ? o : [:]
    mode = saved["ccMode"] as? String ?? "规则"
    source = from ?? saved["ccSource"] as? String ?? "本机"
    selected =
      saved["ccSelected"] as? String
      ?? (gs.first.map {
        kind($0) == "select" ? (($0["proxies"] as? [String])?.first ?? list[0]) : list[0]
      } ?? list[0])
    protected = saved["ccProtected"] as? String ?? ns.first(where: pinned).map(named) ?? ""
    for r in rules { try validateRule(r, targets) }
    try require(
      modes.contains(mode) && (ids + ["DIRECT", "REJECT"]).contains(selected)
        && (protected.isEmpty || picks.contains(protected)), "节点选择已失效")
  }
  var data: Obj {
    [
      "proxies": nodes, "proxy-groups": groups, "rules": rules, "ccMode": mode,
      "ccSelected": selected, "ccProtected": protected, "ccSource": source,
    ]
  }
  // The candidate policy is used ONLY in offline validation. Live use remains quarantined.
  func config(candidate: Bool = false) -> Obj {
    let permitted = candidate && mode != "直连" && picks.contains(protected) && !protected.isEmpty
    var g = groups
    if !g.isEmpty && kind(g[0]) == "select", var xs = g[0]["proxies"] as? [String],
      xs.contains(selected)
    {
      xs.removeAll { $0 == selected }
      g[0]["proxies"] = [selected] + xs
    }
    if permitted { g.append(["name": secureGroup, "type": "select", "proxies": [protected]]) }
    var first = [String]()
    for m in matchers {
      first.append("AND,((NETWORK,UDP),(" + m + ")),REJECT")
      first.append("AND,((" + m + "),(IP-CIDR6,::/0,no-resolve)),REJECT")
      if permitted { first.append(m + "," + secureGroup) }
      first.append(m + ",REJECT")
    }
    let general: [String]
    switch mode {
    case "直连": general = ["MATCH,DIRECT"]
    case "全局":
      general = ["MATCH," + ((selected == "DIRECT" || selected == "REJECT") ? "REJECT" : selected)]
    default:
      general = rules
    }
    var dnsPolicy = Obj()
    for d in domains {
      dnsPolicy["+." + d] = [
        "https://1.1.1.1/dns-query#" + (permitted ? secureGroup : "REJECT") + "&disable-ipv6=true"
      ]
    }
    let dns: Obj = [
      "enable": true, "enhanced-mode": "fake-ip", "nameserver": ["system"],
      "proxy-server-nameserver": ["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query"],
      "nameserver-policy": dnsPolicy,
    ]
    return [
      "mode": "rule", "mixed-port": 17896, "bind-address": "127.0.0.1", "allow-lan": false,
      "log-level": "silent", "ipv6": true, "find-process-mode": "strict", "geo-auto-update": false,
      "proxies": nodes, "proxy-groups": g, "rules": first + general, "dns": dns,
      "profile": ["store-selected": false],
    ]
  }
}
func ensureCoreReleased() throws {
  let fd = open(engine.path, O_RDONLY | O_DIRECTORY | O_NOFOLLOW)
  guard fd >= 0 else { throw Failure("无法检查内核运行目录") }
  defer { close(fd) }
  try require(flock(fd, LOCK_EX | LOCK_NB) == 0, "旧内核仍持有运行锁，已禁止切换和重新启动")
}

struct ModeTransition {
  private(set) var pending: String?
  private(set) var uncertain = false
  mutating func request(_ mode: String) throws {
    try require(modes.contains(mode) && pending == nil && !uncertain, "切换未就绪")
    pending = mode
  }
  mutating func finish(explicitStop: Bool, exited: Bool, status: Int32, released: Bool) -> String? {
    defer { pending = nil }
    let confirmed = explicitStop && exited && status == 73 && released
    uncertain = !released || !exited || (explicitStop && !confirmed)
    return confirmed ? pending : nil
  }
}

func tunnelSpec(_ spec:Obj, nic:String, resolvers:[String]) throws -> Obj {
  try enforceLocalOnly(spec)
  try require(nic.range(of:"^en[0-9]+$",options:.regularExpression) != nil,"无效物理接口")
  let servers=resolvers.filter { value in
    guard let ip=addressBytes(value),ip.count==4 else {return false}
    return !["0.0.0.0/8","127.0.0.0/8","198.18.0.0/15","224.0.0.0/3"].contains {inCIDR(ip,$0)}
  }
  guard !servers.isEmpty,var dns=spec["dns"] as? Obj else {throw Failure("没有可用的物理 DNS")}
  var cfg=spec
  // Never feed intercepted resolver packets back into the system resolver.
  dns["nameserver"]=servers.map {"udp://"+$0+":53#"+nic}
  cfg["dns"]=dns
  cfg["interface-name"]=nic
  cfg["tun"]=["enable":true,"file-descriptor":70,"stack":"gvisor","auto-route":false,
              "auto-detect-interface":false,"mtu":1500,"dns-hijack":["any:53","tcp://any:53"]] as Obj
  return cfg
}

func runCore(_ spec: Obj, check: Bool, device: FileHandle? = nil, nic:String = "") throws -> Process {
  try require(
    fm.isExecutableFile(atPath: binary.path)
      && fm.fileExists(atPath: engine.appendingPathComponent("Country.mmdb").path),
    "缺少本机内核或 GeoIP 数据库")
  if !check {
    try checkAssets()
    try ensureCoreReleased()
    try require(verifyBundle(), "客户端或守护签名校验失败")
    try enforceLocalOnly(spec)
  }
  let p = Process()
  let input = Pipe()
  var effective = spec
  if device != nil {
    guard !check, let store=SCDynamicStoreCreate(nil,"ClaudeClash" as CFString,nil,nil),
          let dns=SCDynamicStoreCopyValue(store,"State:/Network/Global/DNS" as CFString) as? Obj,
          let servers=dns["ServerAddresses"] as? [String] else {throw Failure("读取网络 DNS 失败")}
    effective=try tunnelSpec(spec,nic:nic,resolvers:servers)
  }
  let data = try json(effective)
  p.executableURL = check ? URL(fileURLWithPath: "/usr/bin/sandbox-exec") : helper
  p.arguments =
    check
    ? [
      "-p", "(version 1)(allow default)(deny network*)", binary.path, "-t", "-d", engine.path, "-f",
      "/dev/stdin",
    ] : [String(getpid()), binary.path, engine.path]
  p.environment = ["PATH": "/usr/bin:/bin", "HOME": home.path]
  p.standardInput = input
  p.standardOutput = FileHandle.nullDevice
  p.standardError = device ?? FileHandle.nullDevice
  if device != nil {p.environment?["CC_TUN_FD"]="1"}
  try p.run()
  do {
    try input.fileHandleForWriting.write(contentsOf: data)
    try input.fileHandleForWriting.close()
  } catch {
    if p.isRunning { p.terminate() }
    throw Failure("内核读取配置失败")
  }
  if check {
    p.waitUntilExit()
    try require(p.terminationStatus == 0, "离线校验失败，请检查节点、代理组和规则")
  }
  return p
}
func audit(_ source: Profile) throws -> Int {
  try checkAssets()
  var cases = 0
  var p = source
  for mode in modes {
    p.mode = mode
    for candidate in [false, true] {
      let c = p.config(candidate: candidate)
      if !candidate { try enforceLocalOnly(c) }
      let r = c["rules"] as! [String]
      let active = candidate && mode != "直连" && !p.protected.isEmpty
      try require(c["mode"] as? String == "rule" && c["allow-lan"] as? Bool == false, "模式越权")
      for (i, m) in matchers.enumerated() {
        let j = i * (active ? 4 : 3)
        try require(
          r[j].hasPrefix("AND,((NETWORK,UDP)") && r[j + 1].contains("IP-CIDR6")
            && r[j + 2] == m + "," + (active ? secureGroup : "REJECT"), "保护规则排序异常")
      }
      if active {
        try require(
          (c["proxy-groups"] as! [Obj]).last?["proxies"] as? [String] == [p.protected], "专用线路回退风险")
      }
      if mode == "规则" {
        try require(
          Array(r.suffix(p.rules.count)) == p.rules, "用户规则被覆盖")
      }
      if mode == "直连" { try require(r.last == "MATCH,DIRECT", "直连规则失效") }
      try validateDNS(c, dedicated: active)
      _ = try runCore(c, check: true)
      cases += 1
    }
  }
  p.mode = "规则"
  p.protected = ""
  let rejected = p.config(candidate: true)
  try require((rejected["rules"] as! [String])[2].hasSuffix(",REJECT"), "缺少节点时未拒绝")
  _ = try runCore(rejected, check: true)
  return cases + 1
}
func command(_ arg: String) throws {
  if arg == "--preflight" {
    let status = Readiness.scan()
    print(
      "engine=\(status.coreOK) db=\(status.dbOK) supervisor=\(status.supervisorOK) chrome=\(status.chromeOK) systemFilter=inactive"
    )
    try require(status.localReady, "本地组件未通过完整性校验")
    print("chrome-navigation-policy=\(chromeNavigationPolicy()) resolverFiles=\(resolverFilesMatch()) independentTarget=\(independentTargetRunning()) independentLaunchGuard=false")
    let v = try Profile(readVerge(), from: "Clash Verge")
    var validated = 0
    var unresolved = 0
    for node in v.nodes.filter(pinned) {
      var candidate = v
      candidate.mode = "规则"
      candidate.protected = named(node)
      let server = node["server"] as! String
      let literal = addressBytes(server) != nil
      if !literal { unresolved += 1 }
      // Documentation-only stand-in. This config never reaches the runtime launch path.
      let session = try DedicatedSession(profile: candidate, destination: "api.anthropic.com",
        endpoint: literal ? server : "192.0.2.1", port: 18001)
      _ = try runCore(session.configuration, check: true)
      validated += 1
    }
    print("dedicated-format-only=\(validated) needs-address=\(unresolved) live=false")
    print(
      "reference-only offline=\(try audit(v)) nodes=\(v.nodes.count) groups=\(v.groups.count) rules=\(v.rules.count)"
    )
    return
  }
  if arg == "--migrate" {
    try require(!fm.fileExists(atPath: store.path), "已导入，拒绝覆盖")
    let p = try Profile(readVerge(), from: "Clash Verge")
    _ = try audit(p)
    try save(p.data)
  }
  let p = try Profile(load())
  let n = try audit(p)
  print(
    "nodes=\(p.nodes.count) groups=\(p.groups.count) rules=\(p.rules.count) eligible=\(p.picks.count) offline=\(n) chrome=\(webRTC())"
  )
  if arg == "--verify" {
    let v = try Profile(readVerge(), from: "Clash Verge")
    let match =
      try json(p.nodes) == json(v.nodes) && p.rules == v.rules && json(p.groups) == json(v.groups)
    print("source-equivalent=\(match) cn-first=\(p.rules.first=="GEOIP,CN,DIRECT")")
  }
}
