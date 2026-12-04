import Darwin
import Foundation
import SystemExtensions

func observe(_ object: [String: Any]) {
    print(String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self))
    fflush(stdout)
}

private final class Removal: NSObject, OSSystemExtensionRequestDelegate {
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        observe(["event": "removal-needs-approval"])
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        observe(["event": "removal-result", "result": result.rawValue])
        exit(0)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let failure = error as NSError
        observe(["event": "removal-error", "domain": failure.domain, "code": failure.code,
                 "description": failure.localizedDescription])
        exit(1)
    }

    func request(_ request: OSSystemExtensionRequest,
                 actionForReplacingExtension old: OSSystemExtensionProperties,
                 withExtension replacement: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction {
        .cancel
    }
}

@main
struct Qualification {
    @MainActor
    static func main() async {
        if CommandLine.arguments.dropFirst().first == "deactivate" {
            let delegate = Removal()
            let request = OSSystemExtensionRequest.deactivationRequest(
                forExtensionWithIdentifier: "vip.ucnnn.uc001.macos.tunnel", queue: .main)
            request.delegate = delegate
            OSSystemExtensionManager.shared.submitRequest(request)
            try? await Task.sleep(nanoseconds: 20_000_000_000)
            withExtendedLifetime(delegate) {}
            observe(["event": "removal-timeout"])
            exit(2)
        }
        do {
            try await TunnelConnection.shared.authorizeExtension()
            observe(["event": "product-activation-completed"])
        } catch {
            let failure = error as NSError
            observe(["event": "product-activation-error", "domain": failure.domain, "code": failure.code,
                     "description": failure.localizedDescription])
            exit(1)
        }
    }
}
