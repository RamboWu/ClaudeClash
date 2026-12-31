import AppKit
import SwiftUI

@MainActor func renderPreview() {
  let app = NSApplication.shared
  app.setActivationPolicy(.prohibited)
  app.appearance = NSAppearance(named: .aqua)
  let model = StateModel()
  for i in 0...4 {
    model.page = i
    let v = NSHostingView(rootView: Root(m: model).frame(width: 970, height: 665))
    v.appearance = NSAppearance(named: .aqua)
    v.frame = NSMakeRect(0, 0, 970, 665)
    v.layoutSubtreeIfNeeded()
    let rect = v.bounds
    guard let rep = v.bitmapImageRepForCachingDisplay(in: rect) else { continue }
    v.cacheDisplay(in: rect, to: rep)
    try! rep.representation(using: .png, properties: [:])!.write(
      to: URL(fileURLWithPath: "../view\(i).png"))
  }
}
