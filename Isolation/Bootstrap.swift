import Foundation

// Only resolve the TLS proxy endpoint. No environment proxy, curlrc, redirects,
// machine DNS bootstrap or stale endpoint cache. Keep the hostname out of argv.
enum Bootstrap {
  static func resolve(_ host:String, via:(Int,String)? = nil) throws -> String {
    if let bytes = addressBytes(host), bytes.count == 4 {return host}
    let valid = host.utf8.count <= 253 && host.utf8.allSatisfy {$0 < 128}
      && host.split(separator:".",omittingEmptySubsequences:false).allSatisfy {
        (1...63).contains($0.count) && $0.first != "-" && $0.last != "-"
          && $0.allSatisfy {$0.isLetter || $0.isNumber || $0 == "-"}
      }
    try require(valid && !OutboundDecision.matches(host.lowercased()),"节点域名无效")
    for (server,ip,path) in [("cloudflare-dns.com","1.1.1.1","dns-query"),("dns.google","8.8.8.8","resolve")] {
      if via != nil && server != "dns.google" {continue}
      let p = Process(), input = Pipe(), output = Pipe()
      p.executableURL = URL(fileURLWithPath:"/usr/bin/curl")
      p.environment = ["PATH":"/usr/bin:/bin"]
      p.arguments = ["-q","-4","-fs","--max-time","5","--max-filesize","65536","--noproxy","*",
                     "--resolve",server+":443:"+ip,"-H","accept: application/dns-json","-K","-"]
      if let (port,_) = via {
        p.arguments = ["-q","-fs","--max-time","9","--max-filesize","65536","--noproxy","",
                       "--proxy","socks5h://127.0.0.1:"+String(port),"-K","-"]
      }
      p.standardInput = input
      p.standardOutput = output
      p.standardError = FileHandle.nullDevice
      try p.run()
      if let (_,token) = via {
        try input.fileHandleForWriting.write(contentsOf:Data("proxy-user = \"cc:\(token)\"\n".utf8))
      }
      input.fileHandleForWriting.write(Data("url = \"https://\(server)/\(path)?name=\(host)&type=A\"\n".utf8))
      try input.fileHandleForWriting.close()
      let data = output.fileHandleForReading.readDataToEndOfFile()
      p.waitUntilExit()
      guard p.terminationStatus == 0, let doc = try? object(data), doc["Status"] as? Int == 0,
            let q = (doc["Question"] as? [Obj])?.first, q["type"] as? Int == 1,
            (q["name"] as? String)?.lowercased().trimmingCharacters(in:CharacterSet(charactersIn:".")) == host.lowercased(),
            let answers = doc["Answer"] as? [Obj] else {continue}
      var name = host.lowercased()
      for _ in 0..<8 {
        let matching = answers.filter { ($0["name"] as? String)?.lowercased().trimmingCharacters(in:CharacterSet(charactersIn:".")) == name }
        if let value = matching.first(where:{$0["type"] as? Int == 1})?["data"] as? String,
           addressBytes(value)?.count == 4 {return value}
        guard let next = matching.first(where:{$0["type"] as? Int == 5})?["data"] as? String else {break}
        name = next.lowercased().trimmingCharacters(in:CharacterSet(charactersIn:"."))
      }
    }
    throw Failure("节点加密解析失败，已停止")
  }
}

import CryptoKit

extension Bootstrap {
  static let file = base.appendingPathComponent("bootstrap-v1.enc")
  static func prepare(_ profile:Profile) throws {
    var records = [String:String]()
    for node in profile.nodes where pinned(node) {
      guard let host = node["server"] as? String, records[host] == nil else {continue}
      let ip = try resolve(host)
      var selected = profile
      selected.mode = "规则"
      selected.protected = named(node)
      _ = try DedicatedSession(profile:selected,destination:"api.anthropic.com",endpoint:ip,port:18080)
      records[host] = ip
    }
    try require(!records.isEmpty,"没有可用的 TLS 启动节点")
    try write(records)
    print("encrypted bootstrap addresses provisioned",records.count)
  }
  static func write(_ records:[String:String]) throws {
    let bytes = try JSONEncoder().encode(records)
    let sealed = try AES.GCM.seal(bytes,using:secret(false),authenticating:Data("cc-bootstrap-v1".utf8))
    guard let data = sealed.combined else {throw Failure("无法封装启动地址")}
    try data.write(to:file,options:.atomic)
    try fm.setAttributes([.posixPermissions:0o600],ofItemAtPath:file.path)
  }
  static func records() throws -> [String:String] {
    let box = try AES.GCM.SealedBox(combined:Data(contentsOf:file))
    let data = try AES.GCM.open(box,using:secret(false),authenticating:Data("cc-bootstrap-v1".utf8))
    return try JSONDecoder().decode([String:String].self,from:data)
  }
  static func runtime(_ source:Profile) throws -> Profile {
    guard fm.fileExists(atPath:file.path), source.mode != "直连" else {return source}
    let table = try records()
    var result = source
    for (i,node) in source.nodes.enumerated() where pinned(node) {
      guard let host = node["server"] as? String, let ip = table[host] else {continue}
      var selected = source
      selected.protected = named(node)
      _ = try DedicatedSession(profile:selected,destination:"api.anthropic.com",endpoint:ip,port:18080)
      let key = kind(node) == "vless" ? "servername" : "sni"
      if node[key] == nil {result.nodes[i][key] = host}
      result.nodes[i]["server"] = ip
    }
    return result
  }

  static func fresh(_ profile:Profile, supervisor:URL) throws -> String {
    guard let node = profile.nodes.first(where:{named($0)==profile.protected}), pinned(node),
          let host = node["server"] as? String else {throw Failure("未选择固定 TLS 节点")}
    if addressBytes(host)?.count == 4 {return host}
    let table = try records()
    guard let seed = table[host] else {throw Failure("未配置节点启动地址")}
    let reservation = try LoopServer()
    let port = Int(reservation.port)
    let session = try DedicatedSession(profile:profile,destination:"api.anthropic.com",endpoint:seed,port:port)
    var spec = session.configuration
    spec["rules"] = ["AND,((NETWORK,TCP),(DOMAIN,dns.google),(DST-PORT,443)),CC-Pinned","MATCH,REJECT"]
    let dir = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
    try fm.createDirectory(at:dir,withIntermediateDirectories:false,attributes:[.posixPermissions:0o700])
    defer {try? fm.removeItem(at:dir)}
    try checkAssets()
    let core = Process(), input = Pipe()
    core.executableURL = supervisor
    core.arguments = [String(getpid()),binary.path,dir.path]
    core.standardInput = input
    core.standardOutput = FileHandle.nullDevice
    core.standardError = FileHandle.nullDevice
    core.environment = ["HOME":dir.path,"PATH":"/usr/bin:/bin"]
    try reservation.fd.close()
    try core.run()
    defer {if core.isRunning {core.terminate()};core.waitUntilExit()}
    try input.fileHandleForWriting.write(contentsOf:json(spec))
    try input.fileHandleForWriting.close()
    let owner = try CoreOwner(supervisor:core)
    usleep(350000)
    let check = try owner.verifiedLoopback(port:UInt16(port))
    try check.close()
    let ip = try resolve(host,via:(port,session.token))
    try require(core.isRunning,"启动通道异常退出")
    _ = try DedicatedSession(profile:profile,destination:"api.anthropic.com",endpoint:ip,port:port)
    return ip
  }
}
