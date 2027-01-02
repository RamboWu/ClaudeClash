import Foundation
import Security
import Darwin

enum FlowIdentity {
  static func target(_ data: Data?) -> Bool {
    guard let data, data.count == MemoryLayout<audit_token_t>.size else { return false }
    // Resolve the exact process incarnation, including unsigned command-line executables.
    var token = data.withUnsafeBytes { $0.loadUnaligned(as: audit_token_t.self) }
    var raw = [CChar](repeating: 0, count: 4096)
    if proc_pidpath_audittoken(&token, &raw, 4096) > 0,
       OutboundDecision.blocked(path: String(cString: raw), identifier: "") { return true }
    var code: SecCode?
    let attributes = [kSecGuestAttributeAudit as String: data] as CFDictionary
    guard SecCodeCopyGuestWithAttributes(nil, attributes, [], &code) == errSecSuccess, let code
    else { return false }
    var stat: SecStaticCode?
    guard SecCodeCopyStaticCode(code, [], &stat) == errSecSuccess, let stat else { return false }
    // A CLI executable may have no signing identifier.
    var location: CFURL?
    if SecCodeCopyPath(stat, [], &location) == errSecSuccess, let location,
      OutboundDecision.blocked(path: (location as URL).path, identifier: "") { return true }
    var info: CFDictionary?
    guard SecCodeCopySigningInformation(stat, [], &info) == errSecSuccess,
      let props = info as? [String: Any]
    else { return false }
    let path = (props[kSecCodeInfoMainExecutable as String] as? URL)?.path ?? ""
    let id = props[kSecCodeInfoIdentifier as String] as? String ?? ""
    return OutboundDecision.blocked(path: path, identifier: id)
  }
}
