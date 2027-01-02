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
  override func handleNewFlow(_ flow: NEFilterFlow) -> NEFilterNewFlowVerdict {
    let drop = OutboundDecision.deny(
      outbound: flow.direction == .outbound, urlHost: flow.url?.host,
      socketHost: (flow as? NEFilterSocketFlow)?.remoteHostname,
      app: FlowIdentity.target(flow.sourceAppAuditToken), process: FlowIdentity.target(flow.sourceProcessAuditToken))
    return drop ? .drop() : .allow()
  }
}
@main enum ExtensionService {
  static func main() {
    autoreleasepool { NEProvider.startSystemExtensionMode() }
    dispatchMain()
  }
}
