import AppKit
import ApplicationServices
import CoreGraphics
import Foundation
import Vision

func attribute<T>(_ element: AXUIElement, _ name: String) -> T? {
    var result: CFTypeRef?
    guard AXUIElementCopyAttributeValue(element, name as CFString, &result) == .success else { return nil }
    return result as? T
}

func children(_ element: AXUIElement) -> [AXUIElement] {
    attribute(element, "AXChildren") ?? []
}

func labels(_ element: AXUIElement) -> [String] {
    ["AXTitle", "AXDescription", "AXHelp", "AXValue"].compactMap { attribute(element, $0) }
}

func search(_ root: AXUIElement, in limit: Int = 1000) -> [AXUIElement] {
    var elements = [root]
    var next = 0
    while next < elements.count && elements.count < limit {
        elements += children(elements[next])
        next += 1
    }
    return elements
}

func tap(_ point: CGPoint) -> Bool {
    guard let down = CGEvent(mouseEventSource: nil, mouseType: .leftMouseDown, mouseCursorPosition: point, mouseButton: .left),
          let up = CGEvent(mouseEventSource: nil, mouseType: .leftMouseUp, mouseCursorPosition: point, mouseButton: .left) else {
        return false
    }
    down.post(tap: .cghidEventTap)
    up.post(tap: .cghidEventTap)
    return true
}

func center(_ element: AXUIElement) -> CGPoint? {
    guard let position: AXValue = attribute(element, "AXPosition"),
          let dimensions: AXValue = attribute(element, "AXSize") else { return nil }
    var point = CGPoint.zero
    var size = CGSize.zero
    guard AXValueGetValue(position, .cgPoint, &point), AXValueGetValue(dimensions, .cgSize, &size),
          size.width > 0, size.width <= 55, size.height > 0, size.height <= 40 else { return nil }
    return CGPoint(x: point.x + size.width / 2, y: point.y + size.height / 2)
}

func switchInUC001Row(_ root: AXUIElement) -> AXUIElement? {
    let elements = search(root)
    for element in elements where labels(element).contains(where: { $0 == "UC001" || $0.contains("vip.ucnnn.uc001.macos") }) {
        var current: AXUIElement? = element
        for _ in 0..<4 {
            guard let row = current else { break }
            let inputs = search(row, in: 24).filter {
                let role: String = attribute($0, "AXRole") ?? ""
                return role == "AXCheckBox" || role == "AXSwitch"
            }
            if inputs.count == 1 { return inputs[0] }
            if inputs.count > 1 { break }
            current = attribute(row, "AXParent")
        }
    }
    return nil
}

func openApprovalSettings() -> Bool {
    let windows = CGWindowListCopyWindowInfo([.optionOnScreenOnly, .excludeDesktopElements], kCGNullWindowID)
        as? [[String: Any]] ?? []
    let pids = Set(windows.compactMap { $0[kCGWindowOwnerPID as String] as? Int32 })
    for pid in pids {
        let app = AXUIElementCreateApplication(pid)
        for window in (attribute(app, "AXWindows") as [AXUIElement]?) ?? [] {
            let members = search(window, in: 80)
            if members.flatMap(labels).contains(where: {
                $0.contains("UC001") && $0.localizedCaseInsensitiveContains("network extension")
            }), let button = members.first(where: { labels($0).contains("Open System Settings") }) {
                if AXUIElementPerformAction(button, "AXPress" as CFString) == .success { return true }
            }
        }
    }
    let capture = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
    defer { try? FileManager.default.removeItem(at: capture) }
    let tool = Process()
    tool.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    tool.arguments = ["-x", capture.path]
    do {
        try tool.run()
        tool.waitUntilExit()
        guard tool.terminationStatus == 0 else { return false }
        let screenText = VNRecognizeTextRequest()
        try? VNImageRequestHandler(url: capture).perform([screenText])
        let lines = (screenText.results ?? []).compactMap { line in
            line.topCandidates(1).first.map { ($0.string, line.boundingBox) }
        }
        let combined = lines.map(\.0).joined(separator: " ").lowercased()
        let bounds = CGDisplayBounds(CGMainDisplayID())
        let click: CGPoint
        if combined.contains("uc001"), combined.contains("network extension"),
           let button = lines.first(where: { $0.0.localizedCaseInsensitiveContains("Open System Settings") }) {
            click = CGPoint(x: bounds.minX + button.1.midX * bounds.width,
                            y: bounds.minY + (1 - button.1.midY) * bounds.height)
        } else {
            // The isolated runner's first capture showed the system alert at
            // these bounds. Require its two button colors before clicking.
            guard bounds.width == 1024, bounds.height == 768,
                  let pixels = NSBitmapImageRep(data: try Data(contentsOf: capture)),
                  pixels.pixelsWide == 1024, pixels.pixelsHigh == 768,
                  let ok = pixels.colorAt(x: 440, y: 335)?.usingColorSpace(NSColorSpace.deviceRGB),
                  let settings = pixels.colorAt(x: 440, y: 368)?.usingColorSpace(NSColorSpace.deviceRGB),
                  ok.blueComponent > 0.8, ok.redComponent < 0.3,
                  settings.redComponent > 0.65, abs(settings.redComponent - settings.blueComponent) < 0.08 else {
                return false
            }
            click = CGPoint(x: 510, y: 371)
        }
        return tap(click)
    } catch {
        return false
    }
}

var status: [String: Any] = [
    "accessibility_trusted": AXIsProcessTrusted(),
    "event_posting": CGPreflightPostEventAccess(),
    "uc001_approval_dialog_opened": false,
    "uc001_switch_found": false,
    "uc001_press_requested": false,
]
let confirmOnly = CommandLine.arguments.dropFirst().first == "confirm-only"
if !confirmOnly && CGPreflightPostEventAccess() {
    status["uc001_approval_dialog_opened"] = openApprovalSettings()
    Thread.sleep(forTimeInterval: 2)
}
if AXIsProcessTrusted() {
    for _ in 0..<12 {
        if let settings = NSRunningApplication.runningApplications(withBundleIdentifier: "com.apple.systempreferences").first {
            _ = settings.activate(options: [])
            let root = AXUIElementCreateApplication(settings.processIdentifier)
            if let control = switchInUC001Row(root) {
                status["uc001_switch_found"] = true
                let current: NSNumber? = attribute(control, "AXValue")
                status["uc001_already_enabled"] = current?.boolValue ?? false
                if confirmOnly {
                    if current?.boolValue == true,
                       let done = search(root).first(where: { element in
                           let role: String = attribute(element, "AXRole") ?? ""
                           return role == "AXButton" && labels(element).contains("Done")
                       }) {
                        status["uc001_done_pressed"] = AXUIElementPerformAction(done, "AXPress" as CFString) == .success
                        break
                    }
                    Thread.sleep(forTimeInterval: 1)
                    continue
                }
                if current?.boolValue == false {
                    if let point = center(control), CGPreflightPostEventAccess() {
                        status["uc001_pointer_position"] = ["x": point.x, "y": point.y]
                        status["uc001_press_requested"] = tap(point)
                    } else {
                        let result = AXUIElementPerformAction(control, "AXPress" as CFString)
                        status["uc001_press_requested"] = result == .success
                        status["uc001_press_ax_status"] = result.rawValue
                    }
                    Thread.sleep(forTimeInterval: 2)
                    let after: NSNumber? = attribute(control, "AXValue")
                    status["uc001_switch_after_press"] = after?.boolValue ?? false
                    if after?.boolValue == true,
                       let done = search(root).first(where: {
                           let role: String = attribute($0, "AXRole") ?? ""
                           return role == "AXButton" && labels($0).contains("Done")
                       }) {
                        status["system_settings_done"] = AXUIElementPerformAction(done, "AXPress" as CFString).rawValue
                    }
                }
                break
            }
            let visible = search(root).compactMap { element -> [String: Any]? in
                let text = labels(element).filter { !$0.isEmpty }
                if text.isEmpty { return nil }
                let role: String = attribute(element, "AXRole") ?? ""
                return ["role": role, "labels": text]
            }
            status["settings_controls"] = Array(visible.prefix(140))
        }
        Thread.sleep(forTimeInterval: 0.5)
    }
}
let evidence = try JSONSerialization.data(withJSONObject: status, options: .sortedKeys)
print(String(decoding: evidence, as: UTF8.self))
