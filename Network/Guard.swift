import Foundation
import SystemConfiguration
import Darwin

enum Fault: Error {case refused}
func check(_ ok:Bool) throws {if !ok {throw Fault.refused}}
func shell(_ path:String,_ args:[String]) throws {
  let p=Process();p.executableURL=URL(fileURLWithPath:path);p.arguments=args
  p.standardOutput=FileHandle.nullDevice
  try p.run();p.waitUntilExit();try check(p.terminationStatus==0)
}
func primary() throws -> (String,String) {
  guard let store=SCDynamicStoreCreate(nil,"ClaudeClash" as CFString,nil,nil),
        let d=SCDynamicStoreCopyValue(store,"State:/Network/Global/IPv4" as CFString) as? [String:Any],
        let service=d["PrimaryService"] as? String,let nic=d["PrimaryInterface"] as? String,
        nic.range(of:"^en[0-9]+$",options:.regularExpression) != nil else {throw Fault.refused}
  return (service,nic)
}
final class ProxyLease {
  var previous:NSDictionary?
  var assigned:NSDictionary?
  let service:String
  init(_ id:String){service=id}
  func change(_ restore:Bool)throws{
    guard let pref=SCPreferencesCreate(nil,"ClaudeClash" as CFString,nil) else {throw Fault.refused}
    try check(SCPreferencesLock(pref,true));defer {SCPreferencesUnlock(pref)}
    SCPreferencesSynchronize(pref)
    guard let svc=SCNetworkServiceCopy(pref,service as CFString),
          let net=SCNetworkServiceCopyProtocol(svc,kSCNetworkProtocolTypeProxies),
          let current=SCNetworkProtocolGetConfiguration(net) as NSDictionary? else {throw Fault.refused}
    var next=current as! [String:Any]
    if restore {
      guard let before=previous,let ours=assigned else {return}
      for k in ["HTTP","HTTPS","SOCKS"] {
        let keys=["Enable","Proxy","Port"].map{k+$0}
        if keys.allSatisfy({ (current[$0] as? NSObject) == (ours[$0] as? NSObject) }) {
          for key in keys {next[key]=before[key]}
        }
      }
    }else{
      for k in ["HTTP","HTTPS","SOCKS","ProxyAutoConfig","ProxyAutoDiscovery"] {
        try check((next[k+"Enable"] as? NSNumber)?.boolValue != true)
      }
      previous=current.copy() as? NSDictionary
      for k in ["HTTP","HTTPS","SOCKS"] {next[k+"Enable"]=1;next[k+"Proxy"]="127.0.0.1";next[k+"Port"]=17896}
      assigned=next as NSDictionary
    }
    try check(SCNetworkProtocolSetConfiguration(net,next as CFDictionary))
    try check(SCPreferencesCommitChanges(pref));try check(SCPreferencesApplyChanges(pref))
  }
}
@main enum Guard {
 static func run() throws {
  let a=CommandLine.arguments
  guard geteuid()==0,a.count==6,let uid=Int32(a[2]),uid>0,let owner=Int32(a[3]),owner>1 else {throw Fault.refused}
  let s=cc_link(a[1],0)
  try check(s>=0 && cc_peer(s,uid,owner)==1)
  defer {close(s)}
  let (id,nic)=try primary()
  try check(nic==a[4])
  let lease=ProxyLease(id)
  var label=[CChar](repeating:0,count:32)
  let tun=a[5].contains("t") ? cc_tun(&label) : -1
  defer {if tun>=0 {close(tun)}}
  let name=String(cString:label)
  if a[5].contains("t") {
    try check(tun>=0 && name.hasPrefix("utun"))
    try shell("/sbin/ifconfig",[name,"inet","198.18.0.1","198.18.0.2","netmask","255.255.255.252","mtu","1500","up"])
    try check(cc_pass(s,tun)==0)
  }else{try check(write(s,"P",1)==1)}
  var b:UInt8=0
  var event=pollfd(fd:s,events:Int16(POLLIN),revents:0)
  try check(poll(&event,1,30000)==1 && read(s,&b,1)==1 && b==65)
  let current=try primary();try check(current.0==id)
  defer {
    if lease.previous != nil {
      for _ in 0..<5 {do {try lease.change(true);break} catch {usleep(200000)}}
    }
  }
  if tun>=0 {
    for prefix in ["0.0.0.0/1","128.0.0.0/1"] {
      try shell("/sbin/route",["-n","add","-net",prefix,"-interface",name])
    }
  }
  if a[5].contains("p"){try lease.change(false)}
  try check(write(s,"Y",1)==1)
  while poll(&event,1,2000)==0 {
    guard kill(owner,0)==0, (try? primary().0)==id else {break}
  }
 }
 static func main(){signal(SIGPIPE,SIG_IGN);do {try run()}catch{exit(1)}}
}
