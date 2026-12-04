import Darwin
import Foundation
import SystemExtensions

func emitUC001QAReceipt(_ object: [String: Any]) {
    print(String(decoding: try! JSONSerialization.data(withJSONObject: object), as: UTF8.self))
    fflush(stdout)
}

@main
struct Qualification {
    @MainActor
    static func main() async {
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
