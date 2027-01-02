import Foundation
import Darwin

@main enum Probe {
  static func main() {
    var token = audit_token_t()
    var count = mach_msg_type_number_t(MemoryLayout<audit_token_t>.size / MemoryLayout<integer_t>.size)
    let result = withUnsafeMutablePointer(to: &token) { ptr in
      ptr.withMemoryRebound(to: integer_t.self, capacity: Int(count)) {
        task_info(mach_task_self_, task_flavor_t(TASK_AUDIT_TOKEN), $0, &count)
      }
    }
    precondition(result == KERN_SUCCESS)
    let data = withUnsafeBytes(of: token) { Data($0) }
    precondition(!FlowIdentity.target(nil) && !FlowIdentity.target(data.dropLast()))
    let expected = CommandLine.arguments[1] == "target"
    precondition(FlowIdentity.target(data) == expected)
    precondition(OutboundDecision.deny(outbound: true, urlHost: nil, socketHost: nil,
      app: false, process: FlowIdentity.target(data)) == expected)
    print("independent identity:", expected ? "would deny" : "would allow")
  }
}
