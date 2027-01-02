import Darwin
import Foundation

// An owner must retain the actual child handle. Never infer ownership from a
// listening port, a command name, or SOCKS username/password authentication.
struct CoreOwner {
  private let child: Process
  private let kernelPID: pid_t
  private let started: (UInt64, UInt64)

  private static func birth(_ pid: pid_t, parent: pid_t) -> (UInt64, UInt64)? {
    var info = proc_bsdinfo()
    let size = Int32(MemoryLayout<proc_bsdinfo>.stride)
    guard proc_pidinfo(pid, PROC_PIDTBSDINFO, 0, &info, size) == size,
          info.pbi_ppid == UInt32(parent) else { return nil }
    return (info.pbi_start_tvsec, info.pbi_start_tvusec)
  }

  init(child: Process) throws {
    guard child.isRunning, let started = Self.birth(child.processIdentifier, parent: getpid()) else {
      throw Failure("无法确认专用内核身份")
    }
    self.kernelPID = child.processIdentifier
    self.child = child
    self.started = started
  }

  init(supervisor: Process) throws {
    let parent = supervisor.processIdentifier
    for _ in 0..<150 {
      guard supervisor.isRunning else { break }
      var pids = [pid_t](repeating: 0, count: 4)
      if proc_listchildpids(parent, &pids, 16) == 1,
         let stamp = Self.birth(pids[0], parent: parent) {
        var path = [CChar](repeating: 0, count: 4096)
        if proc_pidpath(pids[0], &path, 4096) > 0,
           String(cString: path) == binary.resolvingSymlinksInPath().path {
          child = supervisor
          kernelPID = pids[0]
          started = stamp
          return
        }
      }
      usleep(10000)
    }
    throw Failure("未确认守护进程下的专用内核")
  }

  private var alive: Bool {
    guard child.isRunning, let current = Self.birth(kernelPID, parent: kernelPID == child.processIdentifier ? getpid() : child.processIdentifier) else { return false }
    return current == started
  }

  private func accepted(client: UInt16, server: UInt16) -> Bool {
    guard alive else { return false }
    let pid = kernelPID
    var list = [proc_fdinfo](repeating: proc_fdinfo(), count: 1024)
    let stride = MemoryLayout<proc_fdinfo>.stride
    let bytes = Int(proc_pidinfo(pid, PROC_PIDLISTFDS, 0, &list, Int32(stride * list.count)))
    guard bytes > 0 && bytes % stride == 0 else { return false }
    for entry in list.prefix(bytes / stride) where entry.proc_fdtype == PROX_FDTYPE_SOCKET {
      var socket = socket_fdinfo()
      let size = Int32(MemoryLayout<socket_fdinfo>.stride)
      guard proc_pidfdinfo(pid, entry.proc_fd, PROC_PIDFDSOCKETINFO, &socket, size) == size,
            socket.psi.soi_kind == SOCKINFO_TCP, socket.psi.soi_family == AF_INET else { continue }
      let tcp = socket.psi.soi_proto.pri_tcp
      let ip = tcp.tcpsi_ini
      if tcp.tcpsi_state == TSI_S_ESTABLISHED,
         ip.insi_lport == Int32(server.bigEndian), ip.insi_fport == Int32(client.bigEndian),
         ip.insi_laddr.ina_46.i46a_addr4.s_addr == INADDR_LOOPBACK.bigEndian,
         ip.insi_faddr.ina_46.i46a_addr4.s_addr == INADDR_LOOPBACK.bigEndian {
        return alive
      }
    }
    return false
  }

  func verifiedLoopback(port: UInt16) throws -> FileHandle {
    guard port != 17896 else {throw Failure("禁止接入通用代理")}
    return try ownedConnection(port)
  }

  func verifyGeneralListener() throws {
    try ownedConnection(17896).close()
  }

  private func ownedConnection(_ port: UInt16) throws -> FileHandle {
    guard alive, port >= 1024 else { throw Failure("专用内核不可用") }
    let fd = socket(AF_INET, SOCK_STREAM, 0)
    guard fd >= 0 else { throw Failure("无法创建本地通道") }
    let handle = FileHandle(fileDescriptor: fd, closeOnDealloc: true)
    var keep = false
    defer { if !keep { try? handle.close() } }
    var timeout = timeval(tv_sec: 2, tv_usec: 0)
    var one: Int32 = 1
    let size = socklen_t(MemoryLayout<timeval>.size)
    guard fcntl(fd, F_SETFD, FD_CLOEXEC) == 0,
          setsockopt(fd, SOL_SOCKET, SO_NOSIGPIPE, &one, 4) == 0,
          setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &timeout, size) == 0,
          setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &timeout, size) == 0 else {
      throw Failure("无法设置安全连接选项")
    }
    var addr = sockaddr_in()
    var length = socklen_t(MemoryLayout<sockaddr_in>.stride)
    addr.sin_len = UInt8(length)
    addr.sin_family = sa_family_t(AF_INET)
    addr.sin_addr.s_addr = INADDR_LOOPBACK.bigEndian
    addr.sin_port = port.bigEndian
    let connected = withUnsafeMutablePointer(to: &addr) {
      $0.withMemoryRebound(to: sockaddr.self, capacity: 1) {
        connect(fd, $0, length) == 0 && getsockname(fd, $0, &length) == 0
      }
    }
    guard connected else { throw Failure("本地专用通道未连接") }
    for _ in 0..<50 {
      if accepted(client: UInt16(bigEndian: addr.sin_port), server: port) {
        keep = true
        return handle
      }
      if !alive { break }
      usleep(5000)
    }
    throw Failure("接收端不属于当前内核，未发送认证信息")
  }
}

extension DedicatedSession {
  func open(using owner: CoreOwner) throws -> FileHandle {
    guard let port = configuration["socks-port"] as? Int, let number = UInt16(exactly: port) else {
      throw Failure("专用端口无效")
    }
    let connection = try owner.verifiedLoopback(port: number)
    do {
      try negotiate(read: { count in
        var bytes = Data()
        while bytes.count < count {
          guard let block = try connection.read(upToCount: count - bytes.count), !block.isEmpty
          else { throw Failure("专用通道已关闭") }
          bytes.append(block)
        }
        return Array(bytes)
      }, send: { try connection.write(contentsOf: Data($0)) })
      return connection
    } catch {
      try? connection.close()
      throw error
    }
  }
}
