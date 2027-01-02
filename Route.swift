import Darwin
import Foundation

// Read-only preview for the local 24-bit GeoLite2 data. Unknown formats never imply DIRECT.
struct CountryReader {
  let bytes: Data
  let count: Int
  let start: Int
  static let current = try? CountryReader()
  init() throws {
    let b = try Data(
      contentsOf: engine.appendingPathComponent("Country.mmdb"), options: .mappedIfSafe)
    guard
      let i = b.range(of: Data([0xab, 0xcd, 0xef]) + Data("MaxMind.com".utf8), options: .backwards)
    else { throw Failure("元数据缺失") }
    let tail = Data(b[i.upperBound...])
    guard tail.range(of: Data("record_size".utf8) + Data([0xa1, 24])) != nil,
      tail.range(of: Data("ip_version".utf8) + Data([0xa1, 6])) != nil,
      let key = tail.range(of: Data("node_count".utf8)), key.upperBound + 5 <= tail.count
    else { throw Failure("数据库格式暂不支持") }
    let len = Int(tail[key.upperBound] & 31)
    guard (1...4).contains(len) else { throw Failure("元数据损坏") }
    count = tail[(key.upperBound + 1)...(key.upperBound + len)].reduce(0) { $0 * 256 + Int($1) }
    start = count * 6 + 16
    bytes = b
    try require(count > 0 && start < i.lowerBound, "数据不完整")
  }
  func decode(_ offset: inout Int, _ depth: Int = 0) throws -> Any {
    guard depth < 14, offset >= start, offset < bytes.count else { throw Failure("无效记录") }
    func pop(_ pos: inout Int, _ size: Int) throws -> Int {
      guard pos + size <= bytes.count else { throw Failure("记录截断") }
      defer { pos += size }
      return bytes[pos..<(pos + size)].reduce(0) { $0 * 256 + Int($1) }
    }
    let ctrl = try pop(&offset, 1)
    var type = ctrl >> 5
    var size = ctrl & 31
    if type == 1 {
      let n = ((ctrl >> 3) & 3) + 1
      let extra = [0, 0, 2048, 526336, 0][n]
      let head = n == 4 ? 0 : (ctrl & 7) << (n * 8)
      var dest = start + extra + head + (try pop(&offset, n))
      return try decode(&dest, depth + 1)
    }
    if type == 0 { type = 7 + (try pop(&offset, 1)) }
    if size >= 29 {
      let n = size - 28
      size = [0, 29, 285, 65821][n] + (try pop(&offset, n))
    }
    if type == 7 {
      guard size <= 128 else { throw Failure("异常记录") }
      var dict = Obj()
      for _ in 0..<size {
        guard let key = try decode(&offset, depth + 1) as? String else { throw Failure("无效键") }
        dict[key] = try decode(&offset, depth + 1)
      }
      return dict
    }
    if type == 14 { return size != 0 }
    guard [2, 3, 4, 5, 6, 8, 9, 10, 15].contains(type), offset + size <= bytes.count else {
      throw Failure("类型暂不支持")
    }
    defer { offset += size }
    if type == 2 { return String(decoding: bytes[offset..<(offset + size)], as: UTF8.self) }
    return 0
  }
  func country(_ ip: [UInt8]) -> String? {
    let full = ip.count == 4 ? [UInt8](repeating: 0, count: 12) + ip : ip
    guard full.count == 16 else { return nil }
    var node = 0
    for octet in full {
      for bit in (0...7).reversed() {
        if node >= count { break }
        let ix = node * 6 + Int((octet >> bit) & 1) * 3
        node = Int(bytes[ix]) * 65536 + Int(bytes[ix + 1]) * 256 + Int(bytes[ix + 2])
      }
    }
    guard node > count else { return nil }
    var offset = count * 6 + node - count
    guard let row = try? decode(&offset) as? Obj else { return nil }
    return (row["country"] as? Obj)?["iso_code"] as? String
  }
}
func addressBytes(_ s: String) -> [UInt8]? {
  var v4 = in_addr()
  var v6 = in6_addr()
  if inet_pton(AF_INET, s, &v4) == 1 { return withUnsafeBytes(of: v4) { Array($0) } }
  if inet_pton(AF_INET6, s, &v6) == 1 { return withUnsafeBytes(of: v6) { Array($0) } }
  return nil
}
func inCIDR(_ ip: [UInt8], _ prefix: String) -> Bool {
  let a = prefix.split(separator: "/")
  guard a.count == 2, let net = addressBytes(String(a[0])), ip.count == net.count,
    let bits = Int(a[1]), (0...ip.count * 8).contains(bits)
  else { return false }
  return (0..<bits).allSatisfy { i in ((ip[i / 8] ^ net[i / 8]) & (128 >> (i % 8))) == 0 }
}
extension Profile {
  func inspect(_ text: String) -> String {
    let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
    guard !value.isEmpty else { return "输入域名或 IP，仅在本机匹配，不发送 DNS 查询。" }
    let authority = value.contains("://") || value.hasPrefix("//") ? value : "//" + value
    let host = (URLComponents(string: authority)?.host ?? value).lowercased().trimmingCharacters(
      in: CharacterSet(charactersIn: ".[ ]"))
    if OutboundDecision.matches(host) {
      return "REJECT  ·  Claude 保护规则优先，当前版本拒绝放行"
    }
    if mode == "直连" { return "DIRECT  ·  普通流量直连" }
    if mode == "全局" { return (selected == "DIRECT" ? "REJECT" : selected) + "  ·  全局模式" }
    let ip = addressBytes(host)
    let code = ip.flatMap { CountryReader.current?.country($0) }
    for rule in rules {
      let a = rule.components(separatedBy: ",")
      let key = a[1].lowercased()
      var hit = false
      switch a[0] {
      case "DOMAIN": hit = host == key
      case "DOMAIN-SUFFIX": hit = host == key || host.hasSuffix("." + key)
      case "IP-CIDR", "IP-CIDR6":
        guard let ip else { return "需解析目标 IP 才能判断，离线预览不会查询 DNS。" }
        hit = inCIDR(ip, a[1])
      case "GEOIP":
        guard let code else {
          return ip == nil ? "域名未命中专用规则，需解析 IP 后才能判断归属。" : "本机数据库没有该 IP 的归属记录，无法判定。"
        }
        hit = code.lowercased() == key
      case "MATCH": hit = true
      default: break
      }
      if hit { return a.last! + "  ·  " + a.dropLast().joined(separator: "  ") }
    }
    return "未匹配"
  }
}
