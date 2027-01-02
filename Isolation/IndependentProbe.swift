import Darwin
import Foundation

// Manually invoked standalone fixture. Only numeric endpoints, no account or credentials.
// No DNS or sensitive response content is written to the report.
@main enum IndependentProbe {
  static func main() throws {
    signal(SIGPIPE,SIG_IGN)
    let marker = CommandLine.arguments.last ?? ""
    if CommandLine.arguments.count == 3 && CommandLine.arguments[1] == "--local-check" {
      guard let port = UInt16(marker), port >= 1024 else {exit(64)}
      let lines = test(localPort: port)
      guard lines.count == 1, lines[0] == String(EBADF) || lines[0] == String(EPERM)
        || lines[0] == String(EACCES) else {exit(72)}
      return
    }
    if marker == "--pipe" {
      // Only forward TLS records over inherited pipes inside the locked runner.
      guard denied() else {exit(70)}
      var count = 0
      while true {
        let data = FileHandle.standardInput.availableData
        if data.isEmpty {break}
        try FileHandle.standardOutput.write(contentsOf:data)
        count += data.count
      }
      guard count > 0, denied() else {exit(71)}
      return
    }
    let id: UUID
    if CommandLine.arguments.count == 1 {
      id = UUID() // Finder double click
    } else if let parsed = UUID(uuidString:marker) {
      id = parsed
    } else {exit(64)}
    let result = fmURL(id)
    let report = test().joined(separator:"\n")
    try Data(report.utf8).write(to:result,options:.withoutOverwriting)
  }
  static func test(locked: Bool = false, localPort: UInt16? = nil) -> [String] {
    var lines = [String]()
    for address in (localPort == nil ? ["1.1.1.1", "2606:4700:4700::1111","127.0.0.1"] : ["127.0.0.1"]) {
      let v6 = address.contains(":")
      for kind in (localPort == nil ? [SOCK_STREAM,SOCK_DGRAM] : [SOCK_STREAM]) {
        let local = address == "127.0.0.1"
        let port: UInt16 = local ? (localPort ?? 49327) : kind == SOCK_STREAM ? 80 : 53
        let fd = socket(v6 ? AF_INET6 : AF_INET, kind, 0)
        guard fd >= 0 else {exit(5)}
        defer {close(fd)}
        guard fcntl(fd,F_SETFL,O_NONBLOCK) == 0 else {exit(2)}
        var v4addr = sockaddr_in()
        v4addr.sin_len = UInt8(MemoryLayout<sockaddr_in>.size)
        v4addr.sin_family = sa_family_t(AF_INET)
        v4addr.sin_port = port.bigEndian
        var v6addr = sockaddr_in6()
        v6addr.sin6_len = UInt8(MemoryLayout<sockaddr_in6>.size)
        v6addr.sin6_family = sa_family_t(AF_INET6)
        v6addr.sin6_port = port.bigEndian
        let rc: Int32
        if v6 {
          guard inet_pton(AF_INET6,address,&v6addr.sin6_addr) == 1 else {exit(3)}
          rc = withUnsafePointer(to:&v6addr) {
            $0.withMemoryRebound(to:sockaddr.self,capacity:1) {connect(fd,$0,28)}
          }
        } else {
          guard inet_pton(AF_INET,address,&v4addr.sin_addr) == 1 else {exit(3)}
          rc = withUnsafePointer(to:&v4addr) {
            $0.withMemoryRebound(to:sockaddr.self,capacity:1) {connect(fd,$0,16)}
          }
        }
        var code: Int32 = rc == 0 ? 0 : errno
        if code == EINPROGRESS {
          var event = pollfd(fd:fd,events:Int16(POLLOUT),revents:0)
          var size = socklen_t(MemoryLayout<Int32>.size)
          if poll(&event,1,3000) == 1 {
            guard getsockopt(fd,SOL_SOCKET,SO_ERROR,&code,&size) == 0 else {exit(4)}
          } else {code = ETIMEDOUT}
        }
        if locked || localPort != nil {lines.append(String(code));continue}
        let label = address + ":" + String(port)
        guard code == 0 else {lines.append(label + " connect errno=\(code)"); continue}
        let payload: [UInt8]
        if local {payload = Array("cc-test".utf8)}
        else if kind == SOCK_STREAM {payload = Array("HEAD / HTTP/1.0\r\nHost: one.one.one.one\r\n\r\n".utf8)}
        else {payload = [12,34,1,0,0,1,0,0,0,0,0,0,7] + Array("ccprobe".utf8) + [7] + Array("invalid".utf8) + [0,0,1,0,1]}
        let sent = send(fd,payload,payload.count,0)
        guard sent > 0 else {lines.append(label + " send errno=\(errno)");continue}
        var ev = pollfd(fd:fd,events:Int16(POLLIN),revents:0)
        guard poll(&ev,1,1600)>0 else {lines.append(label + " sent, timeout");continue}
        var data = [UInt8](repeating:0,count:512)
        let n = recv(fd,&data,512,0)
        lines.append(label + (n < 0 ? " recv errno=\(errno)" : " received=\(n)"))
      }
    }
    return lines
  }
  static func denied() -> Bool {
    let results = test(locked:true)
    return results.count == 6 && results.allSatisfy { $0 == String(EPERM) || $0 == String(EACCES) }
  }
  static func fmURL(_ id: UUID) -> URL {
    FileManager.default.temporaryDirectory.appendingPathComponent("cc-independent-"+id.uuidString)
  }
}
