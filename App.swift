import AppKit
import Foundation
import ServiceManagement
import SwiftUI
import UniformTypeIdentifiers

final class NoRedirect: NSObject, URLSessionTaskDelegate {
  func urlSession(
    _ session: URLSession, task: URLSessionTask,
    willPerformHTTPRedirection response: HTTPURLResponse, newRequest request: URLRequest,
    completionHandler: @escaping (URLRequest?) -> Void
  ) { completionHandler(nil) }
}
let blue = Color(red: 0.15, green: 0.35, blue: 0.91)
let ink = Color(red: 0.10, green: 0.15, blue: 0.24)
let mute = Color(red: 0.34, green: 0.39, blue: 0.49)
let shade = Color(red: 0.959, green: 0.968, blue: 0.985)
let amber = Color(red: 0.65, green: 0.36, blue: 0.025)
let line = Color.black.opacity(0.075)
let pages = ["概览", "代理节点", "分流规则", "防护", "设置"]
let icons = [
  "rectangle.grid.2x2", "point.3.connected.trianglepath.dotted", "arrow.triangle.branch",
  "shield.lefthalf.filled", "gearshape",
]
enum Sheet: String, Identifiable {
  case node, rule, subscribe, start, replace, latency
  var id: String { rawValue }
}
func safeError(_ error: Error) -> String { (error as? Failure)?.msg ?? "操作失败，请检查本机权限、文件格式和钥匙串。" }
@MainActor final class StateModel: ObservableObject {
  @Published var profile: Profile?
  @Published var page = 0
  @Published var sheet: Sheet?
  @Published var message = ""
  @Published var last = "尚未校验"
  @Published var busy = false
  @Published var running = false
  @Published var chromeReady = webRTC()
  @Published var components: Readiness?
  @Published var latencies = [String: String]()
  @Published var autoStart = SMAppService.mainApp.status == .enabled
  var pending: Profile?
  @Published var useSystem = UserDefaults.standard.bool(forKey:"ccSystem") {didSet {UserDefaults.standard.set(useSystem,forKey:"ccSystem")}}
  @Published var useTun = UserDefaults.standard.bool(forKey:"ccTun") {didSet {UserDefaults.standard.set(useTun,forKey:"ccTun")}}
  var lease:NetworkLease?
  var task: Process?
  @Published var transition = ModeTransition()
  @Published var resolverReady = resolverFilesMatch()
  @Published var navigationReady = chromeNavigationPolicy()
  @Published var ipv6 = globalIPv6Present()
  @Published var gateStatus = "检查中"
  private var checkingGate = false
  func refreshGate() {
    guard !checkingGate else {return}
    checkingGate = true
    DispatchQueue.global(qos:.utility).async {
      let result: String
      do {try LuLuGate.check(); result = "替身规则匹配"}
      catch {result = "未就绪"}
      DispatchQueue.main.async { self.gateStatus = result; self.checkingGate = false }
    }
  }
  func checkBootstrap() {
    guard let source = profile, !busy, !running, !stopping, task == nil else {return}
    busy = true
    DispatchQueue.global(qos:.userInitiated).async {
      let result: String
      do {
        try require(verifyBundle() && webRTC() && chromeNavigationPolicy() && resolverFilesMatch(),
                    "请检查客户端签名、Chrome 策略和 DNS 配置")
        try require(source.mode != "直连","直连模式下禁止启动专用通道")
        try LuLuGate.admit()
        _ = try Bootstrap.fresh(source,supervisor:helper)
        try LuLuGate.check()
        result = "已通过指定节点完成加密解析，临时通道已关闭。未访问 Claude。"
      } catch {result = safeError(error)}
      DispatchQueue.main.async {self.busy = false; self.message = result}
    }
  }
  func runLocalCheck() {
    guard !busy && !running && !stopping && task == nil else { return }
    busy = true
    DispatchQueue.global().async {
      let result: String
      do {
        try LuLuGate.admit()
        try ManagedChannel().runLocal()
        try LuLuGate.check()
        result = "LuLu 已拒绝替身回环连接，沙盒与专用通道自检通过。仅测试替身，未访问外网。"
      } catch { result = safeError(error) }
      DispatchQueue.main.async { self.busy = false; self.message = result }
    }
  }
  func lockTarget(_ locking: Bool) {
    let panel = NSOpenPanel()
    panel.allowsMultipleSelection = false
    panel.prompt = locking ? "选择要锁定的文件" : "选择要恢复的文件"
    guard panel.runModal() == .OK, let url = panel.url else { return }
    do {
      let path = try LaunchLock.resolve(url)
      let alert = NSAlert()
      alert.messageText = locking ? "禁止此文件启动？" : "恢复原执行权限？"
      alert.informativeText = path.path + "\n仅作用于此文件。锁定期间即使代理开启也不能启动。已有进程、新副本和更新后的文件不受保护。"
      alert.addButton(withTitle:"取消")
      alert.addButton(withTitle:locking ? "锁定" : "恢复")
      guard alert.runModal() == .alertSecondButtonReturn else { return }
      try LaunchLock.apply(url, lock: locking)
      message = locking ? "已移除此文件的执行权限。" : "已恢复原始执行权限。"
    } catch { message = safeError(error) }
  }
  @Published var independentDetected = false
  private var monitoring: Timer?
  func refreshProtection() {
    ipv6 = globalIPv6Present()
    resolverReady = resolverFilesMatch()
    navigationReady = chromeNavigationPolicy()
    chromeReady = webRTC()
    independentDetected = independentTargetRunning()
    refreshGate()
  }
  func changeMode(_ mode: String) {
    guard !busy, !stopping, !transition.uncertain, mode != p.mode else { return }
    do {
      if task != nil {
        try transition.request(mode)
        stop()
      } else {
        try ensureCoreReleased()
        update { $0.mode = mode }
      }
    } catch { message = safeError(error) }
  }
  @Published var stopping = false
  var subscription: String = ""
  var edit: Int?
  var p: Profile { profile! }
  init() {
    #if FIELD_TEST
      if CommandLine.arguments.contains("--field-run") {return}
    #endif
    #if PREVIEW
      components = Readiness(coreOK: true, dbOK: true, supervisorOK: true, chromeOK: true)
      profile = try! Profile(
        [
          "proxies": (1...4).map {
            [
              "name": "线路 0" + String($0), "type": "vless", "tls": true, "port": 443,
              "server": "example.invalid",
            ] as Obj
          },
          "proxy-groups": [
            [
              "name": "节点选择", "type": "select",
              "proxies": ["自动选择", "线路 01", "线路 02", "线路 03", "线路 04"],
            ], ["name": "自动选择", "type": "url-test", "proxies": ["线路 01", "线路 02"]],
          ], "rules": ["GEOIP,CN,DIRECT", "MATCH,节点选择"],
        ], from: "Clash Verge")
      return
    #endif
    DispatchQueue.global(qos: .userInitiated).async {
      let result = Readiness.scan()
      DispatchQueue.main.async {
        self.components = result
        self.chromeReady = result.chromeOK
      }
    }
    refreshProtection()
    monitoring = Timer.scheduledTimer(withTimeInterval: 10, repeats: true) { [weak self] _ in
      Task { @MainActor in self?.refreshProtection() }
    }
    guard fm.fileExists(atPath: store.path) else { return }
    do {
      let d = try load()
      profile = try Profile(d)
      subscription = d["ccSubscription"] as? String ?? ""
    } catch { message = safeError(error) }
  }
  func commit(_ next: Profile, url: String? = nil) throws {
    try require(!running && !busy && !stopping && task == nil && !transition.uncertain,
                "请先确认旧内核已退出")
    try ensureCoreReleased()
    try checkAssets()
    let checked = try Profile(next.data)
    _ = try runCore(checked.config(), check: true)
    _ = try runCore(checked.config(candidate: true), check: true)
    var data = checked.data
    data["ccSubscription"] = url ?? subscription
    #if FIELD_TEST
      if CommandLine.arguments.contains("--field-run") {profile = checked; return}
    #endif
    try save(data)
    if let url {
      subscription = url
      latencies = [:]
    }
    profile = checked
    last = "配置已保存"
  }
  func update(_ change: (inout Profile) -> Void) {
    var next = p
    change(&next)
    do { try commit(next) } catch { message = safeError(error) }
  }
  func check() {
    busy = true
    let source = p
    DispatchQueue.global(qos: .userInitiated).async {
      do {
        let components = Readiness.scan()
        let count = try audit(source)
        DispatchQueue.main.async {
          self.busy = false
          self.chromeReady = components.chromeOK
          self.components = components
          self.last = "离线校验 \(count)/7 通过"
          self.message =
            "7 组配置通过离线检查。\n" + components.blockers.joined(separator: " · ")
            + "。\n未测试真实网络，Claude 仍被本地代理拒绝。"
        }
      } catch {
        DispatchQueue.main.async {
          self.busy = false
          self.components = nil
          self.last = "校验失败"
          self.message = safeError(error)
        }
      }
    }
  }
  func offer(_ data: Obj, _ name: String, url: String = "") throws {
    try checkAssets()
    let candidate = try Profile(data, from: name)
    _ = try runCore(candidate.config(), check: true)
    pending = candidate
    pendingLink = url
    sheet = .replace
  }
  var pendingLink = ""
  func importVerge() {
    do { try offer(readVerge(), "Clash Verge") } catch { message = safeError(error) }
  }
  func choose() {
    let panel = NSOpenPanel()
    panel.allowsMultipleSelection = false
    panel.canChooseDirectories = false
    guard panel.runModal() == .OK, let file = panel.url else { return }
    do { try offer(yaml(Data(contentsOf: file)), "本地文件") } catch { message = safeError(error) }
  }
  func download(_ link: String) {
    guard let url = URL(string: link), url.scheme == "https", url.host != nil, url.user == nil,
      url.password == nil
    else {
      message = "仅接受 HTTPS 订阅地址"
      return
    }
    busy = true
    Task {
      defer { busy = false }
      do {
        let s = URLSession(configuration: .ephemeral, delegate: NoRedirect(), delegateQueue: nil)
        defer { s.invalidateAndCancel() }
        let (bytes, res) = try await s.bytes(from: url)
        var d = Data()
        for try await byte in bytes {
          if d.count >= 4_194_304 { throw Failure("订阅内容过大") }
          d.append(byte)
        }
        try require(
          (res as? HTTPURLResponse)?.statusCode == 200 && res.url?.scheme == "https", "订阅下载失败")
        try offer(yaml(d), "HTTPS 订阅", url: link)
      } catch { message = "订阅读取失败，请检查地址或节点格式" }
    }
  }
  func start(prepared: NetworkLease? = nil) {
    do {
      try require(!running && !busy && !stopping && task == nil && !transition.uncertain,
                  "请先确认旧内核已退出")
      try ensureCoreReleased()
      try require(
        !NSWorkspace.shared.runningApplications.contains {
          $0.bundleURL?.lastPathComponent == "Clash Verge.app"
        }, "检测到 Clash Verge 正在运行。为避免双代理，本次未启动。")
      _ = try audit(p)
      try require(
        !NSWorkspace.shared.runningApplications.contains {
          $0.bundleIdentifier == "local.claudeclash.client"
            && $0.processIdentifier != ProcessInfo.processInfo.processIdentifier
        }, "已有其他客户端副本运行")
      components = Readiness.scan()
      let runtime=try Bootstrap.runtime(p)
      let lease = try prepared ?? (useSystem || useTun ? NetworkLease(proxy:useSystem,tun:useTun) : nil)
      let child = try runCore(runtime.config(), check:false,device:lease?.device,nic:lease?.nic ?? "")
      do {try lease?.activate(child)} catch {
        if child.isRunning {child.terminate()}
        child.waitUntilExit()
        lease?.releaseNetwork()
        throw error
      }
      self.lease=lease
      task = child
      running = true
      child.terminationHandler = { process in
        DispatchQueue.main.async {
          guard self.task === process else { return }
          self.lease?.releaseNetwork();self.lease=nil
          let requested = self.stopping
          let next = self.transition.finish(explicitStop: requested,
            exited: process.terminationReason == .exit, status: process.terminationStatus,
            released: (try? ensureCoreReleased()) != nil)
          self.task = nil
          self.running = false
          self.stopping = false
          if self.transition.uncertain {
            self.message = "未确认旧内核已正常回收。已取消切换，禁止启动。请检查残留进程后重新打开客户端。"
          } else if let next {
            do {
              var updated = self.p
              updated.mode = next
              try self.commit(updated)
              self.last = "旧内核已退出，已保存" + next + "模式。代理保持停止。"
            } catch { self.message = safeError(error) }
          } else if !requested {
            self.message = "内核已退出，当前没有网络接管。"
          }
        }
      }
    } catch { message = safeError(error) }
  }
  func stop() {
    guard let t = task, !stopping else { return }
    stopping = true
    // The termination handler owns the transition even if the child already exited.
    if t.isRunning { t.terminate() }
  }
  func measure() {
    busy = true
    let nodes = p.nodes
    DispatchQueue.global().async {
      var result = [String: String]()
      for n in nodes {
        let nc = Process()
        nc.executableURL = URL(fileURLWithPath: "/usr/bin/nc")
        nc.arguments = [
          "-z", "-G", "3", "-w", "3", "--", n["server"] as! String, String(n["port"] as! Int),
        ]
        nc.standardError = FileHandle.nullDevice
        nc.standardOutput = FileHandle.nullDevice
        let now = ProcessInfo.processInfo.systemUptime
        do {
          try nc.run()
          nc.waitUntilExit()
          result[named(n)] =
            nc.terminationStatus == 0
            ? "\(Int((ProcessInfo.processInfo.systemUptime-now)*1000)) ms" : "超时"
        } catch { result[named(n)] = "失败" }
      }
      let r = result
      DispatchQueue.main.async {
        self.latencies = r
        self.busy = false
      }
    }
  }
}
struct Card<Content: View>: View {
  let content: Content
  init(@ViewBuilder _ make: () -> Content) { content = make() }
  var body: some View {
    content.padding(19).frame(maxWidth: .infinity, alignment: .leading).background(
      .white, in: RoundedRectangle(cornerRadius: 15)
    ).overlay(RoundedRectangle(cornerRadius: 15).stroke(line))
  }
}
struct Status: View {
  var s: String
  var color: Color = blue
  init(_ s: String, _ c: Color = blue) {
    self.s = s
    color = c
  }
  var body: some View {
    Text(s).font(.system(size: 11, weight: .medium)).foregroundStyle(color).padding(.horizontal, 9)
      .padding(.vertical, 5).background(color.opacity(0.09), in: Capsule())
  }
}
struct Info: View {
  let icon: String, title: String, desc: String
  init(_ i: String, _ t: String, _ d: String) {
    icon = i
    title = t
    desc = d
  }
  var body: some View {
    HStack(spacing: 13) {
      Image(systemName: icon).font(.system(size: 16, weight: .medium)).foregroundStyle(blue).frame(
        width: 34, height: 34
      ).background(blue.opacity(0.075), in: RoundedRectangle(cornerRadius: 10))
      VStack(alignment: .leading, spacing: 4) {
        Text(title).font(.system(size: 14, weight: .semibold))
        Text(desc).font(.system(size: 12)).foregroundStyle(mute).fixedSize(
          horizontal: false, vertical: true)
      }
    }
  }
}
struct Mark: View {
  var body: some View {
    ZStack {
      RoundedRectangle(cornerRadius: 11).fill(
        LinearGradient(
          colors: [Color.cyan, blue], startPoint: .topLeading, endPoint: .bottomTrailing))
      Image(systemName: "waveform.path").foregroundStyle(.white).font(
        .system(size: 23, weight: .bold))
    }.frame(width: 39, height: 39)
  }
}
struct MapLine: View {
  var body: some View {
    Canvas { ctx, size in
      let w = size.width
      let h = size.height
      for i in 0..<22 {
        var path = Path()
        for j in 0...140 {
          let t = Double(j) / 140
          let z = Double(i) / 21
          let y = 0.51 + 0.31 * sin(t * 6.4 + z * 1.8) + (z - 0.5) * 0.34
          let xy = CGPoint(x: w * t, y: h * y)
          if j == 0 { path.move(to: xy) } else { path.addLine(to: xy) }
        }
        ctx.stroke(
          path,
          with: .linearGradient(
            Gradient(colors: [.clear, .cyan.opacity(0.68), .white.opacity(0.45)]),
            startPoint: .zero, endPoint: CGPoint(x: w, y: h)), lineWidth: 0.85)
      }
    }.accessibilityHidden(true)
  }
}
struct Root: View {
  #if SYSTEM_FILTER
  @StateObject private var filterBridge = HostBridge()
  @State private var askForFilter = false
  #endif
  @ObservedObject var m: StateModel
  @State var search = ""
  @State var routeQuery = ""
  var disabled: Bool { m.running || m.busy }
  var body: some View {
    HStack(spacing: 0) {
      VStack(alignment: .leading, spacing: 6) {
        HStack(spacing: 10) {
          Mark()
          Text("ClaudeClash").font(.system(size: 16, weight: .bold))
        }.padding(.bottom, 29).padding(.leading, 7)
        ForEach(pages.indices, id: \.self) { i in
          Button {
            m.page = i
          } label: {
            HStack(spacing: 12) {
              Image(systemName: icons[i]).frame(width: 20)
              Text(pages[i]).fontWeight(.medium)
              Spacer()
            }.padding(.horizontal, 13).frame(height: 40).foregroundStyle(m.page == i ? blue : mute)
              .background(
                m.page == i ? blue.opacity(0.095) : Color.clear,
                in: RoundedRectangle(cornerRadius: 10)
              ).contentShape(Rectangle())
          }.buttonStyle(.plain)
        }
        Spacer()
        Divider()
        HStack {
          Circle().fill(m.running ? .green : Color.gray).frame(width: 7, height: 7)
          Text(m.running ? "本地内核运行中" : "未接管网络")
          Spacer()
          Text("0.3.1").monospacedDigit()
        }.font(.caption).foregroundStyle(mute).padding(10)
      }.padding(.top, 24).padding(.horizontal, 14).padding(.bottom, 10).frame(width: 200)
        .background(Color.white)
      Divider()
      VStack(alignment: .leading, spacing: 21) {
        HStack {
          Text(pages[m.page]).font(.system(size: 25, weight: .bold))
          Spacer()
          if m.busy { ProgressView().controlSize(.small) }
          if m.profile != nil {
            Button {
              m.check()
            } label: {
              Label("离线校验", systemImage: "checkmark.shield")
            }.disabled(disabled)
          }
        }
        if m.profile == nil && m.page != 3 {
          Card {
            VStack(alignment: .leading, spacing: 16) {
              Info("square.and.arrow.down", "添加配置", "读取当前 Clash Verge，或选择本地 YAML / JSON 配置。")
              importButtons
            }
          }
          Spacer()
        } else {
          switch m.page {
          case 0: overview
          case 1: nodes
          case 2: rules
          case 3: protection
          default: settings
          }
        }
      }.padding(28).frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .background(shade)
    }.foregroundStyle(ink).tint(blue).environment(\.colorScheme, .light).preferredColorScheme(
      .light
    ).frame(minWidth: 895, minHeight: 645)
      .sheet(item: $m.sheet) { s in Editor(m: m, kind: s) }
      .alert(
        "ClaudeClash",
        isPresented: Binding(get: { !m.message.isEmpty }, set: { if !$0 { m.message = "" } })
      ) {
        Button("好") { m.message = "" }
      } message: {
        Text(m.message)
      }
  }
  var importButtons: some View {
    HStack {
      Button("从 Verge 导入") { m.importVerge() }
      Button("导入文件") { m.choose() }
      Button("HTTPS 订阅") { m.sheet = .subscribe }
    }.disabled(disabled)
  }
  var overview: some View {
    VStack(spacing: 16) {
      ZStack(alignment: .leading) {
        LinearGradient(
          colors: [
            Color(red: 0.065, green: 0.13, blue: 0.29), Color(red: 0.12, green: 0.31, blue: 0.74),
          ], startPoint: .leading, endPoint: .trailing)
        HStack {
          Spacer()
          MapLine().frame(width: 325)
        }.allowsHitTesting(false)
        VStack(alignment: .leading, spacing: 10) {
          Label(
            m.running ? "本地代理 · 127.0.0.1:17896" : "离线准备",
            systemImage: m.running ? "network" : "power"
          ).font(.system(size: 23, weight: .semibold))
          Text(m.running ? "本机代理已启动，接管范围见设置" : "当前网络保持原样，未启动代理服务").font(.system(size: 13)).opacity(
            0.88)
          HStack(spacing: 12) {
            Button {
              if m.running { m.stop() } else { m.sheet = .start }
            } label: {
              Text(m.stopping ? "正在停止…" : (m.running ? "停止本地代理" : "启动本地代理…")).font(
                .system(size: 13, weight: .semibold)
              )
              .foregroundStyle(ink).padding(.vertical, 7).padding(.horizontal, 14).background(
                Color.white, in: RoundedRectangle(cornerRadius: 8))
            }.buttonStyle(.plain).disabled(
              m.busy || m.stopping || m.transition.uncertain || (!m.running && m.components?.localReady != true))
            Text(m.last).font(.caption).opacity(0.9)
          }.padding(.top, 8)
        }.foregroundStyle(.white).padding(24)
      }.frame(height: 168).clipShape(RoundedRectangle(cornerRadius: 18))
      Card {
        HStack {
          Info(
            "arrow.triangle.branch", "路由模式",
            m.running ? "切换会先停止本地代理，确认退出后保存。需手动重启。" : m.p.mode == "规则"
              ? (m.p.rules.first == "GEOIP,CN,DIRECT" ? "国内 IP 直连，其余按规则分流" : "按普通规则从上到下匹配")
              : "仅改变普通流量，保留保护规则")
          Spacer()
          HStack(spacing: 3) {
            ForEach(modes, id: \.self) { v in
              Button {
                m.changeMode(v)
              } label: {
                Text(v).font(.system(size: 12, weight: .medium)).frame(width: 54, height: 26)
                  .foregroundStyle(m.p.mode == v ? Color.white : mute)
                  .background(
                    m.p.mode == v ? blue : Color.clear, in: RoundedRectangle(cornerRadius: 7))
              }.buttonStyle(.plain)
            }
          }.padding(3).background(shade, in: RoundedRectangle(cornerRadius: 9))
            .disabled(m.busy || m.stopping || m.transition.uncertain)
        }
      }
      HStack(spacing: 16) {
        Card {
          VStack(alignment: .leading, spacing: 12) {
            HStack {
              Text("默认线路").foregroundStyle(mute)
              Spacer()
              Status("\(m.p.nodes.count) 个节点")
            }
            Text(m.p.selected).font(.system(size: 17, weight: .semibold)).lineLimit(1)
            Button("管理节点  →") { m.page = 1 }.buttonStyle(.plain).foregroundStyle(blue)
          }
        }
        Card {
          VStack(alignment: .leading, spacing: 12) {
            HStack {
              Text("Claude 专用线路").foregroundStyle(mute)
              Spacer()
              Status("暂不放行", amber)
            }
            Text(m.p.protected.isEmpty ? "无合格节点" : m.p.protected).font(
              .system(size: 17, weight: .semibold)
            ).lineLimit(1)
            Button("检查防护  →") { m.page = 3 }.buttonStyle(.plain).foregroundStyle(blue)
          }
        }
      }
      Card {
        HStack {
          Info("exclamationmark.shield", m.independentDetected ? "发现可能绕过代理的独立进程" : "系统级断网保护尚未就绪", "仅能拒绝进入本地代理的目标流量，无法限制绕行或退出后的连接。")
          Spacer()
          Button("查看详情") { m.page = 3 }
        }
      }
      Spacer(minLength: 0)
    }
  }
  var nodes: some View {
    VStack(alignment: .leading, spacing: 15) {
      HStack {
        TextField("搜索节点", text: $search).textFieldStyle(.roundedBorder)
        Button("TCP 测速…") { m.sheet = .latency }.disabled(disabled)
        Button("添加节点") {
          m.edit = nil
          m.sheet = .node
        }.buttonStyle(.borderedProminent).disabled(disabled)
      }
      Card {
        VStack(alignment: .leading, spacing: 12) {
          HStack {
            Text("默认线路")
            Spacer()
            Picker(
              "",
              selection: Binding(get: { m.p.selected }, set: { v in m.update { $0.selected = v } })
            ) { ForEach(defaultNames, id: \.self) { Text($0) } }.labelsHidden().frame(width: 285)
          }
          HStack {
            Text("Claude 专用线路")
            Spacer()
            Picker(
              "",
              selection: Binding(
                get: { m.p.protected }, set: { v in m.update { $0.protected = v } })
            ) {
              Text("不选节点，拒绝连接").tag("")
              ForEach(m.p.picks, id: \.self) { Text($0) }
            }.labelsHidden().frame(width: 285)
          }
        }
      }.disabled(disabled)
      ScrollView {
        VStack(spacing: 9) {
          ForEach(
            m.p.nodes.filter {
              search.isEmpty || named($0).localizedCaseInsensitiveContains(search)
            }, id: \.selfName
          ) { n in
            HStack {
              Info(
                "server.rack", named(n),
                kind(n).uppercased() + "  ·  " + String(n["port"] as? Int ?? 0))
              Spacer()
              if m.p.protected == named(n) { Status("专用") }
              if m.p.selected == named(n) { Status("默认") }
              Text(m.latencies[named(n)] ?? "未测速").font(.caption).foregroundStyle(mute)
              Button {
                m.edit = m.p.names.firstIndex(of: named(n))
                m.sheet = .node
              } label: {
                Image(systemName: "square.and.pencil")
              }.buttonStyle(.borderless).disabled(disabled).help("编辑节点")
            }.padding(14).background(.white, in: RoundedRectangle(cornerRadius: 12))
          }
        }
      }
      Text("\(m.p.source)  ·  \(m.p.nodes.count) 个节点  ·  \(m.p.groups.count) 个策略组").foregroundStyle(
        mute
      ).font(.caption)
    }
  }
  var defaultNames: [String] { m.p.options }
  var rules: some View {
    VStack(alignment: .leading, spacing: 15) {
      Card {
        HStack {
          Info("lock", "保护规则始终排在最前", "4 组域名和 3 条进程匹配优先于以下规则。")
          Spacer()
          Button("新增规则") {
            m.edit = nil
            m.sheet = .rule
          }.disabled(disabled)
        }
      }
      Card {
        VStack(alignment: .leading, spacing: 10) {
          HStack {
            Text("离线预览").fontWeight(.semibold)
            TextField("域名或 IP 地址", text: $routeQuery).textFieldStyle(.roundedBorder)
            Button("国内示例") { routeQuery = "223.5.5.5" }
            Button("保护示例") { routeQuery = "api.anthropic.com" }
          }
          Text(m.p.inspect(routeQuery)).foregroundStyle(mute).font(.caption).textSelection(.enabled)
        }
      }
      Text("按顺序匹配，命中即停止").foregroundStyle(mute)
      ScrollView {
        VStack(spacing: 8) {
          ForEach(m.p.rules.indices, id: \.self) { i in
            let a = m.p.rules[i].components(separatedBy: ",")
            HStack(spacing: 10) {
              Text(String(format: "%02d", i + 1)).foregroundStyle(mute).monospacedDigit()
              Status(a.first!)
              Text(a.count == 3 ? a[1] : "其他流量").lineLimit(1)
              Spacer()
              Text(a.last!).fontWeight(.medium)
              Button {
                m.edit = i
                m.sheet = .rule
              } label: {
                Image(systemName: "pencil")
              }.help("编辑")
              if a.first != "MATCH" {
                Button {
                  m.update { $0.rules.swapAt(i, i - 1) }
                } label: {
                  Image(systemName: "chevron.up")
                }.disabled(i == 0)
                Button {
                  m.update { $0.rules.swapAt(i, i + 1) }
                } label: {
                  Image(systemName: "chevron.down")
                }.disabled(i >= m.p.rules.count - 2)
                Button {
                  m.update { $0.rules.remove(at: i) }
                } label: {
                  Image(systemName: "trash")
                }.help("删除规则")
              }
            }.buttonStyle(.borderless).padding(15).background(
              .white, in: RoundedRectangle(cornerRadius: 12)
            ).disabled(disabled)
          }
        }
      }
      Text("直连和全局模式只替换普通分流规则。切回规则模式后恢复。").font(.caption).foregroundStyle(mute)
    }
  }
  var protection: some View {
    ScrollView {
      VStack(alignment: .leading, spacing: 12) {
        HStack {
          #if SYSTEM_FILTER
          Text(filterBridge.status).font(.headline).foregroundStyle(amber)
          Button("申请系统过滤") { askForFilter = true }
            .disabled(filterBridge.stage != .idle)
            .alert("启用系统出站过滤？", isPresented: $askForFilter) {
              Button("取消", role: .cancel) {}
              Button("申请授权") { filterBridge.activateAfterConsent() }
            } message: {
              Text("将向 macOS 申请常驻过滤器。即使代理正常，也会持续拒绝识别到的目标进程和域名。")
            }
          #else
          Text("系统过滤未启用，Claude 流量仅在本地代理内被拒绝").font(.headline).foregroundStyle(amber)
          #endif
          Spacer()
        }
        HStack(spacing: 8) {
          Status(
            m.components == nil ? "组件待校验" : (m.components?.coreOK == true ? "内核一致" : "内核异常"),
            m.components?.coreOK == true ? blue : mute)
          Status(
            m.components == nil ? "GeoIP 待校验" : (m.components?.dbOK == true ? "GeoIP 一致" : "数据库异常"),
            m.components?.dbOK == true ? blue : mute)
          Status(
            m.components == nil
              ? "守护待校验" : (m.components?.supervisorOK == true ? "守护签名通过" : "守护签名异常"),
            m.components?.supervisorOK == true ? blue : mute)
        }

        Card {
          VStack(spacing: 12) {
            row(
              "arrow.triangle.branch", "专用代理", "候选线路只允许单个合格节点，不含直连回退。",
              (m.profile?.protected.isEmpty ?? true) ? "未选节点" : "候选配置")
            Divider()
            row("lock.shield", "系统 DNS", "仅检查四个目标域名的解析配置，无法覆盖自带 DNS。",
                m.resolverReady ? "文件匹配" : "未配置")
            Divider()
            HStack {
              Info("lock.shield", "节点加密解析", "通过固定 TLS 节点联网检查，失败时不使用系统 DNS。")
              Spacer()
              Button("测试解析") {m.checkBootstrap()}.disabled(disabled || m.profile == nil)
            }
            Divider()
            row("video", "WebRTC", "Chrome 目标站点限制非代理 UDP。未验证实际数据包。", m.chromeReady ? "策略已安装" : "未检测到")
            Divider()
            row("network", "IPv6", "只检查本机接口的全局单播地址，不代表实际泄漏。",
                m.ipv6 == nil ? "未知" : (m.ipv6 == true ? "存在潜在路径" : "未发现全局地址"))
            Divider()
            row(
              "dot.radiowaves.left.and.right", "QUIC / UDP", "已匹配的目标 UDP 一律拒绝，不阻断其他应用的 UDP。", "已配置")
            Divider()
            HStack {
              row("globe", "Chrome 导航", "始终锁定四个目标域名，不覆盖已建立的连接。",
                  m.navigationReady ? "策略匹配" : "未确认")
              if !m.navigationReady {
                Button("打开描述文件") {
                  if let url = Bundle.main.url(forResource: "Chrome-Quarantine", withExtension: "mobileconfig") {
                    NSWorkspace.shared.open(url)
                  }
                }
              }
            }
            Divider()
            row("shield", "LuLu 规则", "仅检查 CCStandaloneProbe。点下方自检验证回环拦截。", m.gateStatus)
            Divider()
            row("power", "Claude 独立启动", "仅检测已知路径。替身规则不覆盖真实应用。",
                m.independentDetected ? "发现未隔离进程" : "未验证防护")
            Divider()
            HStack {
              Text("单文件启动锁").font(.headline)
              Spacer()
              Button("锁定启动…") { m.lockTarget(true) }
              Button("恢复权限…") { m.lockTarget(false) }
            }.disabled(disabled)
            Text("仅限制选中的原生文件，不能覆盖复制、更新、脚本或运行中的进程。").font(.caption).foregroundStyle(mute)
            Divider()
            HStack {
              Info("lock.rectangle", "沙盒与专用通道", "先验证 LuLu 拦截，再测试本机专用通道。")
              Spacer()
              Button("本机自检") { m.runLocalCheck() }.disabled(disabled)
            }
          }
        }
        Text(domains.joined(separator: "   ·   ")).font(.caption).foregroundStyle(mute)
          .textSelection(.enabled)
      }
    }
  }
  func row(_ i: String, _ t: String, _ d: String, _ s: String) -> some View {
    HStack {
      Info(i, t, d)
      Spacer()
      Status(s, s == "已配置" || s == "策略已安装" ? blue : amber)
    }
  }
  var settings: some View {
    VStack(spacing: 14) {
      Card {
        VStack(alignment: .leading, spacing: 16) {
          Info("square.and.arrow.down", "导入配置", "支持当前 Verge 配置、本地 YAML / JSON 和 HTTPS 订阅。导入前会显示数量。")
          importButtons
        }
      }
      Card {
        VStack(alignment: .leading, spacing: 16) {
          Info("key", "本机加密存储", "节点和订阅地址以 AES-GCM 加密，密钥保存于本机钥匙串。")
          Divider()
          Info("cpu", "独立 Mihomo 内核", "本地代理 127.0.0.1:17896 · 停止后恢复原设置。")
          Toggle("接管当前网络的系统代理",isOn:$m.useSystem).disabled(disabled)
          Toggle("IPv4 TUN（实验性）",isOn:$m.useTun).disabled(disabled)
          Text("启动时申请管理员权限。请先退出其他代理，TUN 会改变整机 IPv4 路由。").font(.caption)
          Divider()
          Toggle(
            "登录时打开管理界面（不启动代理）",
            isOn: Binding(
              get: { m.autoStart },
              set: { v in
                do {
                  if v {
                    try SMAppService.mainApp.register()
                  } else {
                    try SMAppService.mainApp.unregister()
                  }
                  m.autoStart = SMAppService.mainApp.status == .enabled
                  if v && !m.autoStart { m.message = "请在系统设置的登录项中确认授权。" }
                } catch { m.message = "无法更改登录项，请检查应用位置和系统设置。" }
              }))
        }
      }
      Text("ClaudeClash 0.3.1  ·  仅供本机预览  ·  不会自动更新订阅或启动测速").foregroundStyle(mute).font(.caption)
      Spacer()
    }
  }
}
extension Dictionary where Key == String, Value == Any {
  var selfName: String { self["name"] as? String ?? "" }
}
struct Editor: View {
  @ObservedObject var m: StateModel
  let kind: Sheet
  @Environment(\.dismiss) var close
  @State private var text = ""
  @State private var type = "DOMAIN-SUFFIX"
  @State private var dest = "DIRECT"
  @State private var error = ""
  var body: some View {
    VStack(alignment: .leading, spacing: 18) {
      switch kind {
      case .rule:
        Text(m.edit == nil ? "新增规则" : "编辑规则").font(.title2.bold())
        Picker("匹配类型", selection: $type) {
          ForEach(type == "MATCH" ? ["MATCH"] : Array(types.dropLast()), id: \.self) { Text($0) }
        }.disabled(type == "MATCH")
        if type != "MATCH" {
          TextField("域名、IP 网段、进程名或国家代码", text: $text).textFieldStyle(.roundedBorder)
        }
        Picker("执行策略", selection: $dest) { ForEach(m.p.targets, id: \.self) { Text($0) } }
        Text("新规则排在保护规则后、普通规则前。").foregroundStyle(mute)
      case .node:
        Text(m.edit == nil ? "添加节点" : "编辑节点").font(.title2.bold())
        Text(m.edit == nil ? "粘贴单个节点的 YAML 或 JSON，不含 proxies 标题。" : "下方包含节点凭据，请勿分享或截屏。")
          .foregroundStyle(mute)
        TextEditor(text: $text).disableAutocorrection(true).privacySensitive().font(
          .system(.body, design: .monospaced)
        ).frame(height: 165).border(line)
      case .subscribe:
        Text("HTTPS 订阅").font(.title2.bold())
        SecureField("输入订阅地址", text: $text).textFieldStyle(.roundedBorder)
        Text("继续将联网获取配置，核对后才会替换。不会自动后台更新。").foregroundStyle(mute)
      case .replace:
        Text("确认导入配置").font(.title2.bold())
        if let n = m.pending {
          Text("\(n.nodes.count) 个节点、\(n.groups.count) 个策略组、\(n.rules.count) 条规则。")
        }
        Text("仅替换 ClaudeClash 中的配置和订阅。原客户端不变，原有自定义编辑将被覆盖。").foregroundStyle(mute)
      case .start:
        Text("启动本地代理？").font(.title2.bold())
        Text("启动后可能触发策略组联网。系统代理：\(m.useSystem ? "开启" : "关闭")，IPv4 TUN：\(m.useTun ? "开启" : "关闭")。原 Clash Verge 打开时禁止启动。")
        Text("系统级断网保护尚未完成，不要使用 Claude。").foregroundStyle(amber)
      case .latency:
        Text("开始真实 TCP 测速？").font(.title2.bold())
        Text("将直接连接各节点地址和端口，包含 DNS 查询。不代表代理出口可用。")
      }
      if !error.isEmpty { Text(error).foregroundStyle(.red) }
      HStack {
        Spacer()
        Button("取消") { close() }.keyboardShortcut(.cancelAction)
        Button(
          kind == .subscribe ? "联网获取" : kind == .start ? "启动代理" : kind == .latency ? "开始测速" : "确认"
        ) { apply() }.buttonStyle(.borderedProminent)
      }
    }.padding(26).frame(width: 465).preferredColorScheme(.light).onAppear {
      if kind == .rule, let i = m.edit {
        let a = m.p.rules[i].components(separatedBy: ",")
        type = a[0]
        dest = a.last!
        text = a.count == 3 ? a[1] : ""
      }
      if kind == .subscribe { text = m.subscription }
      if kind == .node, let i = m.edit,
        let d = try? JSONSerialization.data(
          withJSONObject: m.p.nodes[i],
          options: [.prettyPrinted, .sortedKeys, .withoutEscapingSlashes])
      {
        text = String(decoding: d, as: UTF8.self)
      }
    }
  }
  func apply() {
    do {
      switch kind {
      case .rule:
        var p = m.p
        let val = text.trimmingCharacters(in: .whitespacesAndNewlines)
        let r = type == "MATCH" ? "MATCH," + dest : [type, val, dest].joined(separator: ",")
        try validateRule(r, p.targets)
        if let i = m.edit { p.rules[i] = r } else { p.rules.insert(r, at: 0) }
        try m.commit(p)
      case .node:
        var p = m.p
        let node = try yaml(Data(text.utf8))
        if let i = m.edit {
          try require(named(node) == named(p.nodes[i]), "编辑时保留原名，以免破坏策略组引用")
          p.nodes[i] = node
          if p.protected == named(node) && !pinned(node) { p.protected = "" }
          try m.commit(p)
          close()
          return
        }
        p.nodes.append(node)
        if !p.groups.isEmpty && (p.groups[0]["type"] as? String) == "select" {
          var vals = p.groups[0]["proxies"] as? [String] ?? []
          vals.append(named(node))
          p.groups[0]["proxies"] = vals
        }
        try m.commit(p)
      case .replace:
        if let n = m.pending {
          try m.commit(n, url: m.pendingLink)
          m.pending = nil
          m.page = 1
        }
      case .subscribe:
        close()
        m.download(text)
        return
      case .start:
        close()
        m.start()
        return
      case .latency:
        close()
        m.measure()
        return
      }
      close()
    } catch { self.error = safeError(error) }
  }
}
@main struct Client: App {
  @StateObject private var model = StateModel()
  init() {
    signal(SIGPIPE, SIG_IGN)
    #if PREVIEW
      renderPreview()
      exit(0)
    #endif
    if CommandLine.arguments.dropFirst().first == "--prepare-bootstrap" {
      do {try Bootstrap.prepare(Profile(load())); exit(0)}
      catch {print(safeError(error));exit(1)}
    }
    #if FIELD_TEST
      if CommandLine.arguments.contains("--field-run") {
        do {try Field.run(); exit(0)} catch {print(safeError(error));exit(1)}
      }
    #endif
    if let arg = CommandLine.arguments.dropFirst().first, ["--lulu-check","--guarded-loopback"].contains(arg) {
      do {
        try LuLuGate.admit()
        if arg == "--guarded-loopback" {try ManagedChannel().runLocal(); try LuLuGate.check()}
        print("LuLu probe-only PASS",arg)
        exit(0)
      } catch {print(safeError(error));exit(1)}
    }
    if CommandLine.arguments.dropFirst().first == "--controlled-loopback" {
      do { try ManagedChannel().runLocal(); print("controlled loopback PASS"); exit(0) }
      catch { print(safeError(error)); exit(1) }
    }
    if CommandLine.arguments.dropFirst().first == "--preflight" { print("globalIPv6Address=\(globalIPv6Present().map(String.init) ?? "unknown") egress=untested") }
    if let arg = CommandLine.arguments.dropFirst().first,
      ["--migrate", "--verify", "--preflight"].contains(arg)
    {
      do {
        try command(arg)
        exit(0)
      } catch {
        print(safeError(error))
        exit(1)
      }
    }
    NSApplication.shared.appearance = NSAppearance(named: .aqua)
    NSApplication.shared.setActivationPolicy(.regular)
  }
  var body: some Scene {
    Window("ClaudeClash", id: "main") {
      Root(m: model).onReceive(
        NotificationCenter.default.publisher(for: NSApplication.willTerminateNotification)
      ) { _ in model.stop() }
      .onAppear { NSApp.activate(ignoringOtherApps: true) }
    }.defaultSize(width: 970, height: 665).windowStyle(.hiddenTitleBar)
    MenuBarExtra("ClaudeClash", systemImage: "waveform.path") {
      MenuContent(m: model)
    }
  }
}
struct MenuContent: View {
  @ObservedObject var m: StateModel
  @Environment(\.openWindow) var show
  var body: some View {
    Text(m.running ? "本地代理 · 17896" : "未接管网络")
    Button("打开 ClaudeClash") {
      show(id: "main")
      NSApp.activate(ignoringOtherApps: true)
    }
    if m.profile != nil {
      Divider()
      ForEach(modes, id: \.self) { v in
        Button((v == m.p.mode ? "✓  " : "    ") + v) { m.changeMode(v) }.disabled(
          m.busy || m.stopping || m.transition.uncertain)
      }
      Menu("默认线路") {
        ForEach(m.p.options, id: \.self) { v in Button(v) { m.update { $0.selected = v } } }
      }.disabled(m.busy || m.running)
    }
    Divider()
    Button("退出 ClaudeClash") {
      m.stop()
      NSApp.terminate(nil)
    }.keyboardShortcut("q")
  }
}
