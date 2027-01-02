import Foundation
import Darwin
import SystemConfiguration

final class NetworkLease {
  private var fd:Int32 = -1
  private var monitor:DispatchSourceRead?
  private let auth=Process()
  private(set) var device:FileHandle?
  let nic:String
  static func quoted(_ s:String)->String {"'" + s.replacingOccurrences(of:"'",with:"'\\''") + "'"}
  static func wait(_ s:Int32,_ timeout:Int32)->Bool {
    var ev=pollfd(fd:s,events:Int16(POLLIN),revents:0)
    return poll(&ev,1,timeout)==1 && ev.revents & Int16(POLLIN) != 0
  }
  init(proxy:Bool,tun:Bool) throws {
    guard let store=SCDynamicStoreCreate(nil,"ClaudeClash" as CFString,nil,nil),
          let d=SCDynamicStoreCopyValue(store,"State:/Network/Global/IPv4" as CFString) as? [String:Any],
          let nic=d["PrimaryInterface"] as? String,nic.range(of:"^en[0-9]+$",options:.regularExpression) != nil
    else {throw Failure("未找到可接管的物理网络")}
    self.nic=nic
    if tun {try require(globalIPv6Present()==false,"当前 TUN 仅支持无公网 IPv6 的网络")}
    let path="/private/tmp/cc-"+UUID().uuidString
    let listenFD=cc_link(path,1)
    try require(listenFD>=0,"无法建立网络守护通道")
    defer {close(listenFD);unlink(path)}
    let exe=helper.deletingLastPathComponent().appendingPathComponent("ClaudeClashNetwork")
    try require(verifyBundle() && integrity(exe,networkDigest),"网络守护签名异常")
    let mode=(proxy ? "p":"")+(tun ? "t":"")
    let cmd="""
    set -eu
    umask 077
    tmp=$(/usr/bin/mktemp -d /private/var/tmp/cclease.XXXXXXXX)
    trap '/bin/rm -f "$tmp/guard"; /bin/rmdir "$tmp"' EXIT
    /bin/cat \(Self.quoted(exe.path)) > "$tmp/guard"
    test "$(/usr/bin/shasum -a 256 < "$tmp/guard" | /usr/bin/cut -d' ' -f1)" = \(networkDigest)
    /bin/chmod 700 "$tmp/guard"
    "$tmp/guard" \(path) \(getuid()) \(getpid()) \(nic) \(mode)
    """
    let literal=cmd.replacingOccurrences(of:"\\",with:"\\\\").replacingOccurrences(of:"\"",with:"\\\"")
    auth.executableURL=URL(fileURLWithPath:"/usr/bin/osascript")
    auth.arguments=["-e","do shell script \""+literal+"\" with prompt \"ClaudeClash 临时接管所选网络模式，停止后恢复原设置\" with administrator privileges"]
    try auth.run()
    for _ in 0..<600 {
      if Self.wait(listenFD,200){break}
      if !auth.isRunning {break}
    }
    try require(Self.wait(listenFD,0),"管理员未授权或守护启动失败")
    fd=accept(listenFD,nil,nil)
    try require(fd>=0 && cc_peer(fd,0,0)==1 && fcntl(fd,F_SETFD,FD_CLOEXEC)==0 && Self.wait(fd,5000),"网络守护未就绪")
    if tun {
      let t=cc_pass(fd,-1)
      try require(t>=0,"无法取得虚拟网卡")
      device=FileHandle(fileDescriptor:t,closeOnDealloc:true)
    }else{
      var byte:UInt8=0
      try require(read(fd,&byte,1)==1 && byte==80,"代理守护未就绪")
    }
  }
  func activate(_ core:Process)throws {
    let owner=try CoreOwner(supervisor:core)
    var verified=false
    for _ in 0..<60 {
      if (try? owner.verifyGeneralListener()) != nil {verified=true;break}
      usleep(50000)
    }
    var b:UInt8=65
    try require(verified && core.isRunning,"无法确认 17896 的内核归属")
    try require(write(fd,&b,1)==1 && Self.wait(fd,6000) && read(fd,&b,1)==1 && b==89,
                "系统接管失败，已撤销。请确认其他代理已退出")
    let watch=DispatchSource.makeReadSource(fileDescriptor:fd,queue:.main)
    watch.setEventHandler { [weak core] in if let core,core.isRunning {core.terminate()} }
    watch.resume();monitor=watch
  }
  func releaseNetwork() {
    monitor?.cancel();monitor=nil
    try? device?.close();device=nil
    if fd>=0 {
      shutdown(fd,SHUT_WR)
      _=Self.wait(fd,4000)
      close(fd);fd = -1
    }
  }
  deinit {releaseNetwork()}
}
