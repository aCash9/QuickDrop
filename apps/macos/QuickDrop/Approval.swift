import Foundation

/// One decision per offer; late UI replies cannot revive an expired approval.
final class Approval: @unchecked Sendable {
    private let lock = NSLock()
    private let ready = DispatchSemaphore(value: 0)
    private var decision: Bool?

    func resolve(_ accepted: Bool) {
        lock.withLock {
            guard decision == nil else { return }
            decision = accepted
            ready.signal()
        }
    }

    func wait(timeout: DispatchTime = .now() + .seconds(60)) -> Bool {
        guard ready.wait(timeout: timeout) == .success else {
            resolve(false)
            return false
        }
        return lock.withLock { decision == true }
    }
}
