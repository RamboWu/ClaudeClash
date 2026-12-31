import AppKit

let dir = URL(fileURLWithPath: "../AppIcon.iconset")
try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
for n in [16, 32, 128, 256, 512] {
  for scale in [1, 2] {
    let d = n * scale
    let rep = NSBitmapImageRep(
      bitmapDataPlanes: nil, pixelsWide: d, pixelsHigh: d, bitsPerSample: 8, samplesPerPixel: 4,
      hasAlpha: true, isPlanar: false, colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
    let gc = NSGraphicsContext(bitmapImageRep: rep)!
    NSGraphicsContext.saveGraphicsState()
    NSGraphicsContext.current = gc
    gc.cgContext.scaleBy(x: CGFloat(d) / 1024, y: CGFloat(d) / 1024)
    let panel = NSBezierPath(
      roundedRect: NSRect(x: 74, y: 74, width: 876, height: 876), xRadius: 204, yRadius: 204)
    let shadow = NSShadow()
    shadow.shadowColor = NSColor.black.withAlphaComponent(0.18)
    shadow.shadowOffset = NSSize(width: 0, height: -16)
    shadow.shadowBlurRadius = 22
    shadow.set()
    NSColor.systemBlue.setFill()
    panel.fill()
    NSShadow().set()
    NSGradient(colors: [
      NSColor(calibratedRed: 0.12, green: 0.79, blue: 0.96, alpha: 1),
      NSColor(calibratedRed: 0.12, green: 0.37, blue: 0.96, alpha: 1),
      NSColor(calibratedRed: 0.11, green: 0.16, blue: 0.56, alpha: 1),
    ])!.draw(in: panel, angle: -58)
    let path = NSBezierPath()
    path.move(to: .init(x: 196, y: 507))
    for (x, y) in [(338, 507), (423, 727), (557, 298), (650, 563), (708, 507), (828, 507)] {
      path.line(to: .init(x: x, y: y))
    }
    NSColor.white.setStroke()
    path.lineCapStyle = .round
    path.lineJoinStyle = .round
    path.lineWidth = 70
    path.stroke()
    NSGraphicsContext.restoreGraphicsState()
    try rep.representation(using: .png, properties: [:])!.write(
      to: dir.appendingPathComponent("icon_\(n)x\(n)" + (scale == 2 ? "@2x" : "") + ".png"))
  }
}
