import Foundation
import Darwin

// Local interface inventory only, never a verdict about remote reachability.
func globalIPv6Present() -> Bool? {
  var head: UnsafeMutablePointer<ifaddrs>?
  guard getifaddrs(&head) == 0 else { return nil }
  defer { freeifaddrs(head) }
  var cursor = head
  while let ptr = cursor {
    let item = ptr.pointee
    cursor = item.ifa_next
    guard item.ifa_flags & UInt32(IFF_UP) != 0, let address = item.ifa_addr,
      address.pointee.sa_family == AF_INET6 else { continue }
    let ip = address.withMemoryRebound(to: sockaddr_in6.self, capacity: 1) { $0.pointee.sin6_addr }
    if withUnsafeBytes(of: ip, { $0[0] & 0xe0 == 0x20 }) { return true }
  }
  return false
}

struct LoopServer {
  let fd: FileHandle
  let port: UInt16
  init() throws {
    let s = socket(AF_INET, SOCK_STREAM, 0)
    guard s >= 0 else { throw Failure("无法创建回环套接字") }
    fd = FileHandle(fileDescriptor: s, closeOnDealloc: true)
    var a = sockaddr_in()
    var n = socklen_t(MemoryLayout<sockaddr_in>.size)
    a.sin_len = UInt8(n)
    a.sin_family = sa_family_t(AF_INET)
    a.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    let ok = withUnsafeMutablePointer(to: &a) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        bind(s, $0, n) == 0 && getsockname(s, $0, &n) == 0 && listen(s, 1) == 0
      }
    }
    guard ok, fcntl(s, F_SETFD, FD_CLOEXEC) == 0 else { throw Failure("回环端口不可用") }
    port = UInt16(bigEndian: a.sin_port)
  }

  func respond() throws {
    try readable(fd)
    let s = accept(fd.fileDescriptor, nil, nil)
    guard s >= 0 else { throw Failure("回环上游未连接") }
    let file = FileHandle(fileDescriptor: s, closeOnDealloc: true)
    defer { try? file.close() }
    var header = Data()
    while header.count < 4096 && !header.suffix(4).elementsEqual([13,10,13,10]) {
      header.append(try exact(file, 1))
    }
    try require(header.starts(with: "CONNECT fixture.invalid:443 HTTP/1.".utf8), "回环目标异常")
    try file.write(contentsOf: Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
    try require(try exact(file, 5) == Data("probe".utf8), "回环报文异常")
    try file.write(contentsOf: Data([33]))
    try readable(file)
    let end = try file.read(upToCount: 1)
    try require(end?.isEmpty != false, "断开后仍有流量")
  }
}

private func readable(_ f: FileHandle) throws {
  var p = pollfd(fd: f.fileDescriptor, events: Int16(POLLIN), revents: 0)
  try require(poll(&p, 1, 5000) == 1, "等待本机通道超时")
}
private func exact(_ f: FileHandle, _ n: Int) throws -> Data {
  var data = Data()
  while data.count < n {
    try readable(f)
    guard let b = try f.read(upToCount:n-data.count), !b.isEmpty else { throw Failure("管道提前关闭") }
    data.append(b)
  }
  return data
}

final class ManagedChannel {
  private let supervisor = Process()
  private var stream: FileHandle?
  private let client = Process()
  private let input = Pipe(), output = Pipe()
  private let directory = fm.temporaryDirectory.appendingPathComponent(UUID().uuidString)
  private var started = false
  private var retired = false

  private func stop() throws {
    if retired { return }
    retired = true
    if let stream { shutdown(stream.fileDescriptor, SHUT_RDWR); try? stream.close() }
    stream = nil
    try? input.fileHandleForWriting.close()
    if started {
      if supervisor.isRunning { supervisor.terminate() }
      supervisor.waitUntilExit()
      try require(supervisor.terminationReason == .exit && supervisor.terminationStatus == 73,
                  "守护未确认专用内核回收")
    }
  }

  private func connect(_ session: DedicatedSession, port: UInt16, upstream: UInt16) throws {
    try require(!retired && !started && verifyBundle(), "签名或通道状态异常")
    try checkAssets()
    try fm.createDirectory(at: directory, withIntermediateDirectories: false,
                           attributes: [.posixPermissions: 0o700])
    let policy = """
    (version 1)(allow default)(deny network*)
    (allow network-bind network-inbound (local tcp "localhost:\(port)"))
    (allow network-bind (local udp "localhost:\(port)"))
    (allow network-outbound (remote tcp "localhost:\(upstream)"))
    """
    let config = Pipe()
    supervisor.executableURL = URL(fileURLWithPath: "/usr/bin/sandbox-exec")
    supervisor.arguments = ["-p", policy, helper.path, String(getpid()), binary.path, directory.path]
    supervisor.environment = ["HOME":directory.path, "GODEBUG":"netdns=go", "PATH":"/usr/bin:/bin"]
    supervisor.standardInput = config
    supervisor.standardOutput = FileHandle.nullDevice
    supervisor.standardError = FileHandle.nullDevice
    try supervisor.run()
    started = true
    try config.fileHandleForWriting.write(contentsOf: json(session.configuration))
    try config.fileHandleForWriting.close()
    let owner = try CoreOwner(supervisor: supervisor)
    for i in 0...50 {
      do { stream = try session.open(using: owner); break }
      catch let err as Failure where err.msg == "本地专用通道未连接" && i < 50 && supervisor.isRunning {
        usleep(20000)
      }
    }
    client.executableURL = helper.deletingLastPathComponent().appendingPathComponent("ClaudeClashLockedRun")
    let probe = helper.deletingLastPathComponent().appendingPathComponent("ClaudeClashProbe")
    client.arguments = [probe.path, String(port), String(upstream)]
    client.standardInput = input
    client.standardOutput = output
    client.standardError = FileHandle.nullDevice
    try client.run()
  }

  func runLocal() throws {
    defer {
      try? stop()
      if client.isRunning { client.terminate() }
      try? fm.removeItem(at: directory)
    }
    let upstream = try LoopServer(), reservation = try LoopServer()
    let port = reservation.port
    let session = try DedicatedSession.diagnostic(port: port, upstream: upstream.port)
    try reservation.fd.close()
    let response = DispatchGroup()
    let result = Pipe()
    response.enter()
    DispatchQueue.global().async {
      defer { response.leave() }
      do { try upstream.respond(); try result.fileHandleForWriting.write(contentsOf: Data([1])) }
      catch { try? result.fileHandleForWriting.write(contentsOf: Data([0])) }
    }
    try connect(session, port: port, upstream: upstream.port)
    guard let channel = stream else { throw Failure("未获得专用连接") }
    try channel.write(contentsOf: exact(output.fileHandleForReading, 5))
    try input.fileHandleForWriting.write(contentsOf: exact(channel, 1))
    try require(try exact(output.fileHandleForReading, 3) == Data("ack".utf8), "沙盒确认失败")
    try stop()
    client.waitUntilExit()
    try require(client.terminationStatus == 0 && response.wait(timeout: .now()+6) == .success,
                "受控探针未正常结束")
    try require(try exact(result.fileHandleForReading, 1) == Data([1]), "上游断开未确认")
  }
}
