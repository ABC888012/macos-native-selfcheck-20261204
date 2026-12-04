import Darwin
import Foundation
import SystemExtensions

func emitUC001QAReceipt(_ object: [String: Any]) {
    print(String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self))
    fflush(stdout)
}

private final class Removal: NSObject, OSSystemExtensionRequestDelegate {
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        emitUC001QAReceipt(["event": "removal-needs-approval"])
    }

    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        emitUC001QAReceipt(["event": "removal-result", "result": result.rawValue])
        exit(0)
    }

    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let failure = error as NSError
        emitUC001QAReceipt(["event": "removal-error", "domain": failure.domain, "code": failure.code,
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
            emitUC001QAReceipt(["event": "removal-timeout"])
            exit(2)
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
