import Foundation
import Darwin

// Read only known fields. Never instantiate LuLu classes from the archive.
@objc(CCLuLuSavedRule) private final class SavedRule: NSObject, NSSecureCoding {
  static var supportsSecureCoding: Bool { true }
  let path: String?
  let permanentBlock: Bool
  required init?(coder c: NSCoder) {
    func text(_ k: String) -> String? { c.decodeObject(of: NSString.self, forKey:k) as String? }
    func number(_ k: String) -> NSNumber? { c.decodeObject(of:NSNumber.self, forKey:k) }
    path = text("path")
    permanentBlock = text("key") == path && text("endpointAddr") == "*" && text("endpointPort") == "*"
      && number("action") == 0 && number("isEndpointAddrRegex") == 0
      && (number("isDisabled") ?? 0) == 0 && number("pid") == nil
      && c.decodeObject(of:NSDate.self, forKey:"expiration") == nil && text("endpointHost") == nil
  }
  func encode(with coder: NSCoder) { preconditionFailure("read only") }
}

enum LuLuGate {
  static let bundle = fm.homeDirectoryForCurrentUser.appendingPathComponent("Applications/CCStandaloneProbe.app")
  static let exe = bundle.appendingPathComponent("Contents/MacOS/CCStandaloneProbe")
  static let root = URL(fileURLWithPath:"/Library/Objective-See/LuLu")
  static func validate(extensionList: String, preferences: Data, archive: Data, target: String) throws {
    let enabled = extensionList.split(separator:"\n").contains {
      let fields = $0.split(whereSeparator: { $0.isWhitespace })
      return fields.prefix(4).map(String.init) == ["*","*","VBG97UB4TA","com.objective-see.lulu.extension"]
        && $0.hasSuffix("[activated enabled]")
    }
    try require(enabled,"LuLu 扩展未确认启用")
    guard let p = try PropertyListSerialization.propertyList(from:preferences,format:nil) as? Obj,
      p["disabled"] as? Bool == false, p["allowLocalHost"] as? Bool == false,
      p["passiveMode"] as? Bool == true, p["blockMode"] as? Bool == false,
      p["passiveModeAction"] as? Int == 0, p["passiveModeRules"] as? Int == 0
    else {throw Failure("LuLu 静默配置或回环限制不匹配")}
    let decoder = try NSKeyedUnarchiver(forReadingFrom:archive)
    decoder.requiresSecureCoding = true
    decoder.decodingFailurePolicy = .setErrorAndReturn
    decoder.setClass(SavedRule.self,forClassName:"Rule")
    let types: [AnyClass] = [NSDictionary.self,NSArray.self,NSSet.self,NSString.self,NSNumber.self,NSDate.self,SavedRule.self]
    let table = decoder.decodeObject(of:types,forKey:NSKeyedArchiveRootObjectKey) as? [String:Obj]
    decoder.finishDecoding()
    guard decoder.error == nil, let table, let rules = table[target]?["rules"] as? [SavedRule],
      rules.count == 1, rules[0].path == target, rules[0].permanentBlock,
      !table.keys.contains(where: {$0.contains("*")})
    else {throw Failure("替身应用包缺少唯一的永久全端口阻止规则，或存在通配规则")}
  }

  static func check() throws {
    try require(!probeDigest.isEmpty && exe.resolvingSymlinksInPath().path == exe.path &&
                integrity(exe,probeDigest),"替身未固定或文件已变化")
    let proc = Process(), pipe = Pipe()
    proc.executableURL = URL(fileURLWithPath:"/usr/bin/systemextensionsctl")
    proc.arguments = ["list"]
    proc.standardOutput = pipe
    try proc.run()
    let output = pipe.fileHandleForReading.readDataToEndOfFile()
    proc.waitUntilExit()
    try require(proc.terminationStatus == 0,"无法检查 LuLu 扩展")
    try validate(extensionList:String(decoding:output,as:UTF8.self),
      preferences:Data(contentsOf:root.appendingPathComponent("preferences.plist")),
      archive:Data(contentsOf:root.appendingPathComponent("rules.plist")), target:bundle.path)
  }

  static func admit() throws {
    try check()
    let server = try LoopServer()
    defer {try? server.fd.close()}
    let child = Process()
    child.executableURL = exe
    child.arguments = ["--local-check",String(server.port)]
    child.environment = ["PATH":"/usr/bin:/bin"]
    try child.run()
    child.waitUntilExit()
    try require(child.terminationReason == .exit && child.terminationStatus == 0,
                "替身连接未被明确拒绝")
    try check()
  }
}
