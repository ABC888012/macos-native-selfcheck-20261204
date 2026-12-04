import AppKit
import Darwin
import Foundation
import SystemExtensions

func emitUC001QAReceipt(_ object: [String: Any]) {
    print(String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self))
    fflush(stdout)
}


private final class UninstallWindow: NSObject, NSApplicationDelegate, OSSystemExtensionRequestDelegate {
    private let file: URL
    private var window: NSWindow?
    private var retainedRequest: OSSystemExtensionRequest?

    init(file: URL) { self.file = file }
    func record(_ message: String) {
        guard let handle = try? FileHandle(forWritingTo: file) else { return }
        handle.seekToEndOfFile()
        handle.write(Data((message + "\n").utf8))
        handle.closeFile()
    }

    @MainActor
    func applicationDidFinishLaunching(_ notification: Notification) {
        let panel = NSWindow(contentRect: NSRect(x: 0, y: 0, width: 470, height: 150),
                             styleMask: [.titled], backing: .buffered, defer: false)
        panel.title = "UC001 Native Uninstall"
        let button = NSButton(title: "Remove UC001 Extension", target: self, action: #selector(remove(_:)))
        button.frame = NSRect(x: 75, y: 52, width: 320, height: 42)
        panel.contentView?.addSubview(button)
        panel.center()
        panel.makeKeyAndOrderFront(nil)
        window = panel
        NSApp.activate(ignoringOtherApps: true)
        record("appkit_uninstall_window_open")
    }

    @objc @MainActor
    func remove(_ button: NSButton) {
        button.isEnabled = false
        record("appkit_uninstall_button_invoked")
        let request = OSSystemExtensionRequest.deactivationRequest(
            forExtensionWithIdentifier: "vip.ucnnn.uc001.macos.tunnel", queue: .main)
        request.delegate = self
        retainedRequest = request
        OSSystemExtensionManager.shared.submitRequest(request)
    }

    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        record("appkit_uninstall_requires_user_approval")
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        record("appkit_uninstall_result=\(result.rawValue)")
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let native = error as NSError
        record("appkit_uninstall_error=\(native.domain)/\(native.code) \(native.localizedDescription)")
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension old: OSSystemExtensionProperties,
                 withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }
}

@MainActor
private func showUninstallWindow(path: String) {
    let log = URL(fileURLWithPath: path)
    guard log.lastPathComponent == "uc001-appkit-uninstall.log",
          FileManager.default.fileExists(atPath: log.path) else { exit(3) }
    let app = NSApplication.shared
    let delegate = UninstallWindow(file: log)
    app.setActivationPolicy(.regular)
    app.delegate = delegate
    app.run()
    withExtendedLifetime(delegate) {}
}

@main
struct Qualification {
    @MainActor
    static func main() async {
        let arguments = CommandLine.arguments
        if arguments.count == 3 && arguments[1] == "--open-uninstall-window" {
            showUninstallWindow(path: arguments[2])
            return
        }
        do {
            try await TunnelConnection.shared.authorizeExtension()
            emitUC001QAReceipt(["event": "product-activation-completed"])
        } catch {
            let failure = error as NSError
            emitUC001QAReceipt(["event": "product-activation-error", "domain": failure.domain, "code": failure.code,
                     "description": failure.localizedDescription])
            exit(1)
        }
    }
}
