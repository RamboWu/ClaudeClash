import Foundation
import NetworkExtension
import Security

// Source-only provider. It is never registered or enabled by the preview app.
@objc(ClaudeClashFilter)
final class ClaudeClashFilter: NEFilterDataProvider {
  override func startFilter(completionHandler: @escaping (Error?) -> Void) {
    apply(
      NEFilterSettings(rules: [], defaultAction: .filterData), completionHandler: completionHandler)
  }
  private func target(_ data: Data?) -> Bool {
    guard let data, data.count == MemoryLayout<audit_token_t>.size else { return false }
    var code: SecCode?
    let attributes = [kSecGuestAttributeAudit as String: data] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code
    else { return false }
    var stat: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &stat) == errSecSuccess, let stat else { return false }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(stat, [], &info) == errSecSuccess,
      let props = info as? [String: Any]
    else { return false }
    let path = (props[kSecCodeInfoMainExecutable as String] as? URL)?.path ?? ""
    let id = props[kSecCodeInfoIdentifier as String] as? String ?? ""
    return OutboundDecision.blocked(path: path, identifier: id)
  }
  override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
    guard flow.direction == .outbound else { return .allow() }
    if let host = flow.url?.host, OutboundDecision.matches(host) { return .drop() }
    if let host = (flow as? NEFilterSocketFlow)?.remoteHostname, OutboundDecision.matches(host) {
      return .drop()
    }
    if target(flow.sourceAppAuditToken) || target(flow.sourceProcessAuditToken) { return .drop() }
    return .allow()
  }
}
@main enum ExtensionService {
  static func main() {
    autoreleasepool { NEProvider.startSystemExtensionMode() }
    dispatchMain()
  }
}
