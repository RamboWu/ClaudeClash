// Compiled as an offline integration check. Never linked into the unsigned preview.
// Requires an entitled, signed host and provider; no startup path auto-installs it.
import Foundation
import NetworkExtension
import SystemExtensions

final class HostBridge: NSObject, OSSystemExtensionRequestDelegate {
  static let id = "local.claudeclash.client.filter"
  enum Stage: Equatable {
    case idle, submitted, awaitingApproval, rebootRequired, configured
    case failed(String)
  }
  private(set) var stage: Stage = .idle
  private var pending: OSSystemExtensionRequest?
  // Release builds must invoke only after explicit system-filter consent.
  func activateAfterConsent() {
    guard pending == nil, stage == .idle,
      Bundle.main.bundleIdentifier == "local.claudeclash.client",
      Bundle.main.bundleURL.path == "/Applications/ClaudeClash.app",
      let url = Bundle.main.resourceURL
    else {
      stage = .failed("未找到正式签名的宿主应用")
      return
    }
    let path = url.deletingLastPathComponent().appendingPathComponent(
      "Library/SystemExtensions/" + Self.id + ".systemextension")
    guard Bundle(url: path)?.bundleIdentifier == Self.id else {
      stage = .failed("缺少过滤组件")
      return
    }
    let r = OSSystemExtensionRequest.activationRequest(
      forExtensionWithIdentifier: Self.id, queue: .main)
    r.delegate = self
    pending = r
    stage = .submitted
    OSSystemExtensionManager.shared.submitRequest(r)
  }
  func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) { stage = .awaitingApproval }
  func request(
    _ request: OSSystemExtensionRequest,
    actionForReplacingExtension existing: OSSystemExtensionProperties,
    withExtension ext: OSSystemExtensionProperties
  ) -> OSSystemExtensionRequest.ReplacementAction {
    return .cancel
  }
  func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
    pending = nil
    stage = .failed("系统未批准过滤组件")
  }
  func request(
    _ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result
  ) {
    guard request === pending else { return }
    pending = nil
    guard result == .completed else {
      stage = .rebootRequired
      return
    }
    let manager = NEFilterManager.shared()
    manager.loadFromPreferences { [weak self] error in
      guard let self else { return }
      guard error == nil else {
        self.stage = .failed("无法读取系统过滤设置")
        return
      }
      if let existing = manager.providerConfiguration,
        existing.filterDataProviderBundleIdentifier != Self.id
      {
        self.stage = .failed("已有其他过滤配置，保持原样")
        return
      }
      let config = NEFilterProviderConfiguration()
      config.filterSockets = true
      config.filterPackets = false
      config.filterDataProviderBundleIdentifier = Self.id
      manager.providerConfiguration = config
      manager.localizedDescription = "ClaudeClash · 目标连接保护"
      manager.isEnabled = true
      manager.saveToPreferences { err in
        guard err == nil else {
          self.stage = .failed("未能保存过滤设置")
          return
        }
        manager.loadFromPreferences { reloadError in
          let ok =
            reloadError == nil && manager.isEnabled
            && manager.providerConfiguration?.filterDataProviderBundleIdentifier == Self.id
          self.stage = ok ? .configured : .failed("系统未确认过滤设置")
        }
      }
    }
  }
}
