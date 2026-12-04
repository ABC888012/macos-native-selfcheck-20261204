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

func systemWindow() -> Bool {
    let windows = CGWindowListCopyWindowInfo(.optionOnScreenOnly, kCGNullWindowID) as? [[String: Any]] ?? []
    return windows.prefix(12).contains {
        let owner = ($0[kCGWindowOwnerName as String] as? String ?? "").lowercased()
        return ["securityagent", "coreservicesuiagent", "authorizationhost"].contains(owner)
    }
}

var acknowledged = false
var submitted = false
var reported = Set<String>()
let until = Date().addingTimeInterval(140)
while Date() < until {
    if !files.fileExists(atPath: app) {
        receipt("finder_application_removed")
        exit(0)
    }
    let observations = try recognize()
    let words = observations.map(\.text).joined(separator: " ")
    let owner = front()
    let trustedWindow = systemWindow()
    let finderOwner = owner == "com.apple.finder"
    let targeted = words.contains("uc001") || words.contains("system extension") ||
        (words.contains("finder") && words.contains("trash"))
    let known = ["uc001","system extension","trash","remove","delete","continue","password","cancel","move","allow","finder","name"]
    let matches = known.filter { words.contains($0) }.joined(separator: ",")
    let state = "\(owner) authWindow=\(trustedWindow) textMarkers=\(matches)"
    if reported.insert(state).inserted { receipt("finder_dialog_state=" + state) }
    if !submitted, targeted, trustedWindow, words.contains("password"), words.contains("cancel") {
        let name = observations.first { ["user name","username","name"].contains($0.text.trimmingCharacters(in: CharacterSet(charactersIn: ": "))) }
        let pass = observations.first { $0.text.trimmingCharacters(in: CharacterSet(charactersIn: ": ")) == "password" }
        if let name, let pass, abs(name.position.midY - pass.position.midY) < 0.13 {
            let field = max(name.position.maxX, pass.position.maxX) + 0.12
            guard field < 0.83 else { exit(5) }
            click(name.position, x: field); key(0, flags: .maskCommand); type(user)
            click(pass.position, x: field); key(0, flags: .maskCommand); type(password); key(36)
            submitted = true
            receipt("finder_admin_authorization_submitted_via_labels")
        } else if words.contains("system extension"),
                  CGDisplayPixelsWide(CGMainDisplayID()) == 1024,
                  CGDisplayPixelsHigh(CGMainDisplayID()) == 768 {
            let bounds = CGDisplayBounds(CGMainDisplayID())
            let one = CGRect(x: 515 / bounds.width, y: 1 - 325 / bounds.height, width: 0, height: 0)
            let two = CGRect(x: 515 / bounds.width, y: 1 - 361 / bounds.height, width: 0, height: 0)
            click(one); key(0, flags: .maskCommand); type(user)
            click(two); key(0, flags: .maskCommand); type(password); key(36)
            submitted = true
            receipt("finder_admin_authorization_submitted_via_native_dialog")
        }
    } else if !acknowledged, (finderOwner || trustedWindow), targeted, words.contains("cancel"), !words.contains("password"),
              let button = observations.first(where: {
                  ["continue", "remove", "move to trash", "delete", "allow", "ok"].contains($0.text)
              }) {
        click(button.position)
        acknowledged = true
        receipt("finder_targeted_confirmation_clicked")
    }
    Thread.sleep(forTimeInterval: 0.6)
}
receipt("finder_removal_not_completed")
exit(6)
