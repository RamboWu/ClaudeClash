import Foundation

@objc(CCFixtureRule) final class FixtureRule: NSObject, NSSecureCoding {
  static var supportsSecureCoding: Bool {true}
  let fields: Obj
  init(_ fields: Obj) { self.fields = fields }
  required init?(coder:NSCoder) {return nil}
  func encode(with c:NSCoder) {
    for key in ["path","key","endpointAddr","endpointPort","isEndpointAddrRegex","action",
                "isDisabled","expiration","pid","endpointHost"] {c.encode(fields[key],forKey:key)}
  }
}

@main enum GateTests {
  static func main() throws {
    let target = "/Applications/Example.app"
    let active = "* * VBG97UB4TA com.objective-see.lulu.extension (4.6.0) LuLu [activated enabled]"
    let settings: Obj = ["disabled":false,"allowLocalHost":false,"passiveMode":true,
                         "blockMode":false,"passiveModeAction":0,"passiveModeRules":0]
    let fields: Obj = ["path":target,"key":target,"endpointAddr":"*","endpointPort":"*",
                       "action":0,"isEndpointAddrRegex":0]
    func test(_ label:String, _ expected:Bool = false, ext:String? = nil, prefs:Obj = [:],
              changes:Obj = [:], count:Int = 1, key:String? = nil) throws {
      let rule = FixtureRule(fields.merging(changes){_,new in new})
      let archiver = NSKeyedArchiver(requiringSecureCoding:true)
      archiver.setClassName("Rule",for:FixtureRule.self)
      archiver.encode([key ?? target:["rules":Array(repeating:rule,count:count)]],
                      forKey:NSKeyedArchiveRootObjectKey)
      archiver.finishEncoding()
      let data = try PropertyListSerialization.data(fromPropertyList:settings.merging(prefs){_,new in new},
                                                    format:.binary,options:0)
      let ok = (try? LuLuGate.validate(extensionList:ext ?? active, preferences:data,
                                       archive:archiver.encodedData,target:target)) != nil
      try require(ok == expected,"unexpected gate result: " + label)
      print("PASS",label)
    }
    try test("active",true)
    try test("waiting",ext:active.replacingOccurrences(of:"activated enabled",with:"activated waiting for user"))
    try test("wrong team",ext:active.replacingOccurrences(of:"VBG97UB4TA",with:"OTHER"))
    try test("disabled",prefs:["disabled":true])
    try test("bypass localhost",prefs:["allowLocalHost":true])
    try test("block others",prefs:["blockMode":true])
    try test("wrong target",key:target + "/Contents/MacOS/Example")
    try test("missing rule",count:0)
    try test("multiple rules",count:2)
    try test("allow",changes:["action":1])
    try test("partial",changes:["endpointPort":"443"])
    try test("disabled rule",changes:["isDisabled":true])
    try test("temporary",changes:["expiration":Date()])
    try test("pid",changes:["pid":123])
  }
}
