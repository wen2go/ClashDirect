import AppKit

let folder = URL(fileURLWithPath: CommandLine.arguments[1])
for size in [16, 32, 128, 256, 512] {
    for density in [1, 2] {
        let pixels = size * density
        let image = NSBitmapImageRep(bitmapDataPlanes: nil, pixelsWide: pixels, pixelsHigh: pixels,
            bitsPerSample: 8, samplesPerPixel: 4, hasAlpha: true, isPlanar: false,
            colorSpaceName: .deviceRGB, bytesPerRow: 0, bitsPerPixel: 0)!
        let context = NSGraphicsContext(bitmapImageRep: image)!
        NSGraphicsContext.saveGraphicsState()
        NSGraphicsContext.current = context
        context.cgContext.scaleBy(x: CGFloat(pixels)/1024, y: CGFloat(pixels)/1024)
        let tile = NSBezierPath(roundedRect: NSRect(x: 95, y: 95, width: 834, height: 834), xRadius: 200, yRadius: 200)
        NSGraphicsContext.saveGraphicsState()
        let shadow = NSShadow()
        shadow.shadowColor = NSColor.black.withAlphaComponent(0.24)
        shadow.shadowBlurRadius = 28 * CGFloat(pixels)/1024
        shadow.shadowOffset = NSSize(width: 0, height: -13 * CGFloat(pixels)/1024)
        shadow.set()
        NSColor.systemBlue.setFill()
        tile.fill()
        NSGraphicsContext.restoreGraphicsState()
        NSGradient(starting: NSColor(srgbRed: 0.03, green: 0.77, blue: 0.69, alpha: 1),
                   ending: NSColor(srgbRed: 0.06, green: 0.27, blue: 0.77, alpha: 1))!.draw(in: tile, angle: -60)
        let line = NSBezierPath()
        line.move(to: NSPoint(x: 503, y: 305))
        line.line(to: NSPoint(x: 503, y: 495))
        line.curve(to: NSPoint(x: 707, y: 699), controlPoint1: NSPoint(x: 503, y: 630),
                   controlPoint2: NSPoint(x: 638, y: 699))
        line.line(to: NSPoint(x: 561, y: 699))
        line.move(to: NSPoint(x: 707, y: 699))
        line.line(to: NSPoint(x: 707, y: 553))
        line.lineCapStyle = .round
        line.lineJoinStyle = .round
        line.lineWidth = 73
        NSColor.white.setStroke()
        line.stroke()
        let branch = NSBezierPath()
        branch.move(to: NSPoint(x: 502, y: 443))
        branch.curve(to: NSPoint(x: 303, y: 653), controlPoint1: NSPoint(x: 471, y: 580),
                     controlPoint2: NSPoint(x: 303, y: 534))
        branch.lineCapStyle = .round
        branch.lineWidth = 67
        NSColor(srgbRed: 0.55, green: 1, blue: 0.87, alpha: 1).set()
        branch.stroke()
        NSBezierPath(ovalIn: NSRect(x: 227, y: 604, width: 152, height: 152)).fill()
        NSColor.white.set()
        NSBezierPath(ovalIn: NSRect(x: 413, y: 216, width: 180, height: 180)).fill()
        NSGraphicsContext.restoreGraphicsState()
        let suffix = density == 2 ? "@2x" : ""
        try image.representation(using: .png, properties: [:])!.write(to: folder.appendingPathComponent("icon_\(size)x\(size)\(suffix).png"))
    }
}
