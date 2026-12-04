import AppKit
import ApplicationServices
import Foundation
import Vision

let env = ProcessInfo.processInfo.environment
let app = "/Applications/UC001.app"
let files = FileManager.default
guard env["RUNNER_ENVIRONMENT"] == "github-hosted",
      CGPreflightPostEventAccess(),
      let user = env["UC001_QA_LOCAL_USER"], user.hasPrefix("uc001qa"),
      let secret = env["UC001_QA_LOCAL_SECRET"],
      let password = try? String(contentsOfFile: secret, encoding: .utf8),
      files.fileExists(atPath: app) else { exit(2) }

let capture = files.temporaryDirectory.appendingPathComponent(UUID().uuidString + ".png")
defer { try? files.removeItem(at: capture) }

func front() -> String {
    NSWorkspace.shared.frontmostApplication?.bundleIdentifier ?? ""
}

func recognize() throws -> [(text: String, position: CGRect)] {
    try? files.removeItem(at: capture)
    let process = Process()
    process.executableURL = URL(fileURLWithPath: "/usr/sbin/screencapture")
    process.arguments = ["-x", capture.path]
    try process.run()
    process.waitUntilExit()
    guard process.terminationStatus == 0 else { return [] }
    let request = VNRecognizeTextRequest()
    try VNImageRequestHandler(url: capture).perform([request])
    return (request.results ?? []).compactMap { item in
        item.topCandidates(1).first.map { ($0.string.lowercased(), item.boundingBox) }
    }
}

func key(_ code: CGKeyCode, flags: CGEventFlags = []) {
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: code, keyDown: down)
        event?.flags = flags
        event?.post(tap: .cghidEventTap)
    }
}

func type(_ value: String) {
    let units = Array(value.utf16)
    for down in [true, false] {
        let event = CGEvent(keyboardEventSource: nil, virtualKey: 0, keyDown: down)
        units.withUnsafeBufferPointer {
            event?.keyboardSetUnicodeString(stringLength: $0.count, unicodeString: $0.baseAddress)
        }
        event?.post(tap: .cghidEventTap)
    }
}

func click(_ rectangle: CGRect, x: CGFloat? = nil) {
    let screen = CGDisplayBounds(CGMainDisplayID())
    let point = CGPoint(x: screen.minX + (x ?? rectangle.midX) * screen.width,
                        y: screen.minY + (1 - rectangle.midY) * screen.height)
    for kind: CGEventType in [.leftMouseDown, .leftMouseUp] {
        CGEvent(mouseEventSource: nil, mouseType: kind, mouseCursorPosition: point, mouseButton: .left)?
            .post(tap: .cghidEventTap)
    }
    Thread.sleep(forTimeInterval: 0.25)
}

func receipt(_ label: String) {
    print(label)
    fflush(stdout)
}

let reveal = Process()
reveal.executableURL = URL(fileURLWithPath: "/usr/bin/open")
reveal.arguments = ["-R", app]
try reveal.run()
reveal.waitUntilExit()
guard reveal.terminationStatus == 0 else { exit(3) }

var verified = false
for _ in 0..<12 {
    if front() == "com.apple.finder",
       try recognize().contains(where: { $0.text == "uc001" || $0.text == "uc001.app" }) {
        verified = true
        break
    }
    Thread.sleep(forTimeInterval: 0.5)
}
guard verified else {
    receipt("finder_selection_not_visible")
    exit(4)
}
receipt("finder_revealed_uc001")
key(51, flags: .maskCommand)
receipt("finder_move_to_trash_requested")

var acknowledged = false
var submitted = false
for _ in 0..<32 {
    if !files.fileExists(atPath: app) {
        receipt("finder_application_removed")
        exit(0)
    }
    let observations = try recognize()
    let words = observations.map(\.text).joined(separator: " ")
    let owner = front()
    let allowed = owner == "com.apple.finder" || owner == "com.apple.SecurityAgent" || owner == "com.apple.coreservices.uiagent"
    if allowed && words.contains("system extension") && words.contains("cancel") {
        if !submitted, words.contains("password"),
           let name = observations.first(where: { $0.text == "user name:" || $0.text == "username:" || $0.text == "name:" }),
           let pass = observations.first(where: { $0.text == "password:" }),
           abs(name.position.midY - pass.position.midY) < 0.13 {
            let field = max(name.position.maxX, pass.position.maxX) + 0.12
            guard field < 0.83 else { exit(5) }
            click(name.position, x: field); key(0, flags: .maskCommand); type(user)
            click(pass.position, x: field); key(0, flags: .maskCommand); type(password); key(36)
            submitted = true
            receipt("finder_system_extension_admin_prompt_submitted")
        } else if !acknowledged, words.contains("uc001"), words.contains("remove"), !words.contains("password"),
                  let button = observations.first(where: { ["continue", "remove", "move to trash"].contains($0.text) }) {
            click(button.position)
            acknowledged = true
            receipt("finder_uc001_system_extension_prompt_confirmed")
        }
    }
    Thread.sleep(forTimeInterval: 0.8)
}
receipt("finder_removal_not_completed")
exit(6)
