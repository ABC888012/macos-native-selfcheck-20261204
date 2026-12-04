import AppKit
import ApplicationServices
import Foundation
import Vision

// Used only on a fresh GitHub-hosted desktop with a disposable local account.
let environment = ProcessInfo.processInfo.environment
guard environment["RUNNER_ENVIRONMENT"] == "github-hosted",
      CGPreflightPostEventAccess() else { exit(2) }

let capture = FileManager.default.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
defer { try? FileManager.default.removeItem(at: capture) }
let tool = Process()
tool.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
tool.arguments = ["-x", capture.path]
try tool.run()
tool.waitUntilExit()
let request = VNRecognizeTextRequest()
try VNImageRequestHandler(url: capture).perform([request])
let lines = (request.results ?? []).compactMap { line in
    line.topCandidates(1).first.map { ($0.string.lowercased(), line.boundingBox) }
}
let words = lines.map(\.0).joined(separator: " ").lowercased()
let bounds = CGDisplayBounds(CGMainDisplayID())
let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
let authFront = windows.prefix(8).contains {
    let owner = $0[kCGWindowOwnerName as String] as? String ?? ""
    return owner == "SecurityAgent" || owner == "CoreServicesUIAgent" || owner == "System Settings"
}
func click(_ x: CGFloat, _ y: CGFloat) {
    let point = CGPoint(x: x, y: y)
    for type: CGEventType in [.leftMouseDown, .leftMouseUp] {
        CGEvent(mouseEventSource: nil, mouseType: type, mouseCursorPosition: point, mouseButton: .left)?
            .post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.2)
}
func key(_ code: CGKeyCode, flags: CGEventFlags = []) {
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        event?.flags = flags
        event?.post(tap: .cghidEventTap)
    }
}
func enter(_ text: String) {
    let characters = Array(text.utf16)
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down)
        characters.withUnsafeBufferPointer {
            event?.keyboardSetUnicodeString(stringLength: $0.count, unicodeString: $0.baseAddress)
        }
        event?.post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.2)
}
if CommandLine.arguments.dropFirst().first == "vpn-profile" {
    guard words.contains("uc001"), words.contains("vpn"), words.contains("configuration") else { exit(3) }
    if let allow = lines.first(where: { $0.0 == "allow" }) {
        click(bounds.minX + allow.1.midX * bounds.width,
              bounds.minY + (1 - allow.1.midY) * bounds.height)
    } else {
        // At this verified UC001 prompt the OCR can group both buttons
        // into one result. Require the native Allow and Don't Allow colors.
        guard bounds.width == 1024, bounds.height == 768,
              let pixels = NSBitmapImageRep(data: try Data(contentsOf: capture)),
              let allow = pixels.colorAt(x: 414, y: 306)?.usingColorSpace(.deviceRGB),
              let deny = pixels.colorAt(x: 532, y: 302)?.usingColorSpace(.deviceRGB),
              allow.redComponent > 0.65, abs(allow.redComponent - allow.blueComponent) < 0.08,
              deny.blueComponent > 0.8, deny.redComponent < 0.3 else { exit(4) }
        click(452, 309)
    }
    print("uc001_vpn_profile_allow_clicked=true")
    exit(0)
}
guard let username = environment["UC001_QA_LOCAL_USER"], username.hasPrefix("uc001qa"),
      let secretPath = environment["UC001_QA_LOCAL_SECRET"],
      let password = try? String(contentsOfFile: secretPath, encoding: .utf8),
      !password.isEmpty else { exit(2) }
guard words.contains("system extensions"), words.contains("password"), words.contains("cancel"),
      authFront, bounds.width == 1024, bounds.height == 768 else {
    print("verified_system_extensions_password_dialog=false")
    exit(3)
}
print("verified_system_extensions_password_dialog=true")
click(515, 325)
key(0, flags: .maskCommand)
enter(username)
click(515, 361)
enter(password)
key(36)
print("submitted_disposable_local_admin_once=true")
