import Darwin
import Foundation
import SystemExtensions

final class Probe: NSObject, OSSystemExtensionRequestDelegate {
    func request(_ request: OSSystemExtensionRequest, didFinishWithResult result: OSSystemExtensionRequest.Result) {
        finish(["event": "finished", "result": result.rawValue])
    }
    func request(_ request: OSSystemExtensionRequest, didFailWithError error: Error) {
        let e = error as NSError
        finish(["event": "rejected", "domain": e.domain, "code": e.code, "description": e.localizedDescription])
    }
    func requestNeedsUserApproval(_ request: OSSystemExtensionRequest) {
        record(["event": "user-approval"])
    }
    func request(_ request: OSSystemExtensionRequest, actionForReplacingExtension old: OSSystemExtensionProperties,
                 withExtension new: OSSystemExtensionProperties) -> OSSystemExtensionRequest.ReplacementAction { .cancel }
    func record(_ data: [String: Any]) {
        print(String(decoding: try! JSONSerialization.data(withJSONObject: data, options: .sortedKeys), as: UTF8.self))
        fflush(nil)
    }
    func finish(_ data: [String: Any]) -> Never {
        record(data)
        exit(0)
    }
}

let probe = Probe()
let identifier = "vip.ucnnn.uc001.macos.tunnel"
let deactivating = CommandLine.arguments.dropFirst().first == "deactivate"
let request = deactivating
    ? OSSystemExtensionRequest.deactivationRequest(forExtensionWithIdentifier: identifier, queue: .main)
    : OSSystemExtensionRequest.activationRequest(forExtensionWithIdentifier: identifier, queue: .main)
request.delegate = probe
OSSystemExtensionManager.shared.submitRequest(request)
DispatchQueue.main.asyncAfter(deadline: .now() + (deactivating ? 16 : 145)) { probe.finish(["event":"timeout"]) }
dispatchMain()
