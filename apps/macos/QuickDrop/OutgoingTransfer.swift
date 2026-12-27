import SwiftUI

@MainActor
extension ReceivePanel {
    #if os(macOS)
    func send(_ files: [URL], to phone: NearbyPhones.Phone) {
        guard receiver != nil, !sending, !files.isEmpty, !hasUnfinishedBatch, recoveryError == nil, trustStore.key(forTLSPin: phone.fingerprint) == nil else { return }
        receiptTimer?.cancel()
        receipt = nil
        transferDevice = phone.id
        completedFiles = 0
        totalFiles = files.count
        sending = true
        sendStatus = "Waiting for \(phone.id) to accept…"
        let key = "phone-pin." + phone.id
        let pin = phone.fingerprint
        let firstConnection = UserDefaults.standard.string(forKey: key) != pin
        let challenge = firstConnection ? UUID().uuidString.replacingOccurrences(of: "-", with: "").lowercased() : nil
        if let challenge { showPairing(code: pairingCode(pin, challenge), device: phone.id) }
        byteProgress = 0; progressDetail = ""
        let generation = UUID(); outgoingGeneration = generation
        outgoingTask = Task { [self] in
            let uploader = PhoneUpload(endpoint: phone.endpoint, pin: pin)
            activeUploader = uploader
            defer {
                pairingPanel?.close()
                pairingPanel = nil
                uploader.close()
                activeUploader = nil
                legacyPairing = nil
                sending = false
                outgoingTask = nil
            }
            var completed = 0
            do {
                let token = try await uploader.offer(count: files.count, challenge: challenge)
                pairingPanel?.close()
                pairingPanel = nil
                if firstConnection { UserDefaults.standard.set(pin, forKey: key) }
                let total = files.reduce(Int64(0)) { total, file in
                    let access = file.startAccessingSecurityScopedResource()
                    defer { if access { file.stopAccessingSecurityScopedResource() } }
                    return total + Int64((try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
                }
                meter = TransferMeter(total: total, saved: 0)
                for file in files {
                    try Task.checkCancellation()
                    let size = Int64((try? file.resourceValues(forKeys: [.fileSizeKey]).fileSize) ?? 0)
                    uploader.onProgress = { [weak self] bytes in
                        Task { @MainActor in
                            guard let self, self.sending, self.outgoingGeneration == generation else { return }
                            self.meter?.update(bytes, size: size); self.updateProgress()
                        }
                    }
                    sendStatus = "Sending…"
                    try await uploader.send(file: file, token: token)
                    completed += 1
                    completedFiles = completed
                    meter?.finish(size: size); updateProgress()
                }
                byteProgress = 1
                sendStatus = ""
                receipt = "Sent to \(phone.id)"
                receiptTimer = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(4.5))
                    if !Task.isCancelled { self?.receipt = nil }
                }
            } catch {
                sendStatus = "Couldn’t finish sending. Check the receiving device."
            }
        }
    }

    #endif
    func showPairing(code: String, device: String) {
        legacyPairing = "Compare on \(device): \(code)"
    }

}

@MainActor
extension ReceivePanel {
    var hasUnfinishedBatch: Bool { outgoingBatch.map { !$0.complete && $0.state != "cancelled" } ?? false }

    func restoreOutgoing() {
        do {
            let recovered = try outgoingRecovery.load()
            recoveryError = nil
            outgoingBatch = recovered.flatMap { ["abandoned", "cancelled"].contains($0.state) ? nil : $0 }
            if let batch = outgoingBatch, !batch.complete {
                completedFiles = batch.receipts.count; totalFiles = batch.files.count
                transferDevice = batch.destinationName
                #if !os(macOS)
                sendStatus = "Transfer interrupted."
                #endif
            }
        } catch {
            recoveryError = "Transfer recovery could not be read. Preserve outgoing-v2.json and resolve it before sending again."
        }
    }

    func canRetry(on phone: NearbyPhones.Phone) -> Bool {
        guard let batch = outgoingBatch, hasUnfinishedBatch, !sending, recoveryError == nil else { return false }
        if let key = batch.receiverKey { return trustStore.key(forTLSPin: phone.fingerprint) == key }
        return phone.fingerprint == batch.destinationPin
    }

    func sendVerified(_ files: [URL], to phone: NearbyPhones.Phone) {
        guard receiver != nil, !sending, !files.isEmpty, !hasUnfinishedBatch,
              recoveryError == nil, let identity = signingIdentity else { return }
        sending = true
        totalFiles = files.count
        transferDevice = verifiedName(for: phone) ?? phone.id
        byteProgress = 0
        progressDetail = ""
        sendStatus = "Preparing…"
        let generation = UUID(); outgoingGeneration = generation
        outgoingTask = Task { [self] in
            do {
                let preparation = Task.detached(priority: .userInitiated) {
                    try OutgoingBatch.prepare(files, senderId: identity.deviceId,
                        destinationPin: phone.fingerprint, destinationName: phone.id)
                }
                let batch = try await withTaskCancellationHandler { try await preparation.value } onCancel: { preparation.cancel() }
                try Task.checkCancellation()
                try outgoingRecovery.save(batch)
                outgoingBatch = batch
                sending = false
                retryOutgoing(to: phone)
            } catch {
                guard outgoingGeneration == generation else { return }
                sending = false; outgoingTask = nil
                if Task.isCancelled { sendStatus = "Transfer cancelled" }
                else if (error as? TransferFailure)?.status == 413 { sendStatus = error.localizedDescription }
                else { sendStatus = "File access lost. Choose the files again." }
            }
        }
    }

    func retryOutgoing(to phone: NearbyPhones.Phone) {
        guard receiver != nil, canRetry(on: phone), let identity = signingIdentity,
              let batch = outgoingBatch else { return }
        let generation = UUID(); outgoingGeneration = generation
        sending = true
        completedFiles = batch.receipts.count; totalFiles = batch.files.count; transferDevice = phone.id
        receiptTimer?.cancel(); receipt = nil
        sendStatus = "Connecting…"
        meter = TransferMeter(total: batch.files.reduce(0) { $0 + $1.size }, saved: batch.savedBytes)
        byteProgress = meter?.fraction ?? 0; progressDetail = ""
        outgoingTask = Task { [self] in
            let uploader = PhoneUpload(endpoint: phone.endpoint, pin: phone.fingerprint)
            activeUploader = uploader
            defer {
                uploader.close()
                if outgoingGeneration == generation { activeUploader = nil; sending = false; outgoingTask = nil }
            }
            do {
                try batch.checkRetention()
                guard identity.deviceId == batch.senderId else { throw TrustWire.Failure.revoked }
                let supportsStream = try await uploader.requireManifestSupport()
                let streaming = StreamingOffer.enabled && supportsStream
                guard batch.streamTags == nil || streaming else { throw PhoneUpload.UploadError.unsupported }
                if !streaming || (batch.receiverKey != nil && batch.streamTags == nil) {
                    _ = try TransferManifest(batch.files.map(\.object), hash: batch.manifestHash)
                }
                _ = try await uploader.pair(identity: identity, store: trustStore, peerName: phone.id) { name, code in
                    await self.confirmIdentity(name: name, code: code)
                }
                try Task.checkCancellation()
                guard let session = uploader.authenticated, let current = outgoingBatch,
                      current.receiverKey == nil || current.receiverKey == session.receiverKey else { throw TrustWire.Failure.revoked }
                var bound = current
                if streaming && bound.receiverKey == nil {
                    bound.streamTags = try bound.files.map { _ in try TrustWire.random() }
                }
                let manifest = try bound.manifest
                bound.receiverKey = session.receiverKey
                try saveOutgoing(bound)
                let revision = trustStore.revision
                // A previous process may have left an unfinished grant alive. Revoke it with
                // fresh proof before requesting new consent for the same immutable transfer.
                if !manifest.streaming { try await uploader.cancel(transferId: batch.transferId, identity: identity) }
                try Task.checkCancellation()
                sendStatus = "Waiting for approval…"
                let grant = try await uploader.offer(manifest: manifest, transferId: batch.transferId, identity: identity)
                try Task.checkCancellation()
                // Query every manifest window, including sparse pages, before sending any body.
                try await reconcile(uploader, manifest: manifest, batch: batch, identity: identity)
                meter = TransferMeter(total: manifest.total, saved: outgoingBatch?.savedBytes ?? 0)
                for (index, file) in manifest.files.enumerated() {
                    try Task.checkCancellation()
                    guard receiver != nil, trustStore.revision == revision,
                          trustStore.contains(session.receiverKey) else { throw TrustWire.Failure.revoked }
                    if outgoingBatch?.receipts[file.fileId] != nil { continue }
                    guard let current = outgoingBatch else { throw TrustWire.Failure.revoked }
                    let source: URL
                    do { source = try current.source(at: index) }
                    catch { throw TransferFailure(409, "source-unavailable") }
                    let access = source.startAccessingSecurityScopedResource()
                    defer { if access { source.stopAccessingSecurityScopedResource() } }
                    sendStatus = "Preparing…"
                    if !manifest.streaming {
                        let validation = Task.detached { try TransferManifest.validateSource(source, against: file) }
                        try await withTaskCancellationHandler { try await validation.value } onCancel: { validation.cancel() }
                    }
                    try Task.checkCancellation()
                    sendStatus = "Sending…"
                    updateProgress()
                    uploader.onProgress = { [weak self] bytes in
                        Task { @MainActor in
                            guard let self, self.outgoingGeneration == generation, self.sending,
                                  self.outgoingBatch?.receipts[file.fileId] == nil else { return }
                            self.meter?.update(bytes, size: file.size)
                            self.updateProgress()
                        }
                    }
                    do {
                        let proof = try await uploader.send(file: source, metadata: file, manifest: manifest,
                            transferId: batch.transferId, grantId: grant, identity: identity)
                        try Task.checkCancellation()
                        try recordReceipts([file.fileId: proof])
                    } catch {
                        // Lost final replies are reconciled with the receiver; never fabricate completion.
                        if !Task.isCancelled { try? await reconcile(uploader, manifest: manifest, batch: batch, identity: identity) }
                        if outgoingBatch?.receipts[file.fileId] == nil || Task.isCancelled { throw error }
                    }
                    meter?.finish(size: file.size); updateProgress()
                }
                try Task.checkCancellation()
                guard var completed = outgoingBatch, completed.complete else { throw PhoneUpload.UploadError.invalidResponse }
                completed.state = "saved"; try saveOutgoing(completed)
                byteProgress = 1; progressDetail = ""
                sendStatus = ""; receipt = "Sent to \(phone.id)"
                receiptTimer = Task { [weak self] in
                    try? await Task.sleep(for: .seconds(4))
                    if !Task.isCancelled { self?.receipt = nil }
                }
            } catch {
                if Task.isCancelled { sendStatus = "Cancelled" }
                else if let failure = error as? TransferFailure, failure.code == "expired" { sendStatus = "Request expired" }
                else if let failure = error as? TransferFailure, failure.code == "declined" { sendStatus = "Request declined" }
                else if let failure = error as? TransferFailure, failure.code == "source-changed" { sendStatus = "File changed" }
                else if let failure = error as? TransferFailure, failure.code == "source-unavailable" { sendStatus = "File access lost" }
                else if case PhoneUpload.UploadError.rejected(507) = error { sendStatus = "The phone needs more free space." }
                else if case PhoneUpload.UploadError.rejected(409) = error { sendStatus = "Phone busy or unavailable. Try again shortly." }
                else if case PhoneUpload.UploadError.rejected(403) = error { sendStatus = "Declined or timed out." }
                else { sendStatus = "Couldn’t finish sending. Check the receiving device." }
                if let current = outgoingBatch, !current.complete, current.streamTags == nil {
                    // Independent task can revoke while the failed/cancelled file task unwinds.
                    Task { try? await uploader.cancel(transferId: current.transferId, identity: identity) }
                }
            }
        }
    }

    private func reconcile(_ uploader: PhoneUpload, manifest: TransferManifest, batch: OutgoingBatch,
                           identity: MacSigningIdentity) async throws {
        for start in stride(from: 0, to: manifest.files.count, by: 100) {
            try Task.checkCancellation()
            let receipts = try await uploader.savedReceipts(manifest: manifest, transferId: batch.transferId, start: start, identity: identity)
            try Task.checkCancellation()
            try recordReceipts(receipts)
        }
    }

    private func recordReceipts(_ receipts: [String: Data]) throws {
        guard var batch = outgoingBatch else { throw TrustWire.Failure.invalidMessage }
        batch.receipts.merge(receipts) { existing, _ in existing }
        batch.state = batch.complete ? "saved" : "interrupted"
        try saveOutgoing(batch)
    }

    private func saveOutgoing(_ batch: OutgoingBatch) throws {
        try outgoingRecovery.save(batch)
        outgoingBatch = batch
        completedFiles = batch.receipts.count
    }

    private func updateProgress() {
        guard let meter else { return }
        byteProgress = meter.fraction
        let sent = ByteCountFormatter.string(fromByteCount: meter.saved + meter.current, countStyle: .file)
        let total = ByteCountFormatter.string(fromByteCount: meter.total, countStyle: .file)
        progressDetail = "\(sent) of \(total)"
    }

    func cancelOutgoing(userInitiated: Bool = false) {
        guard sending else { return }
        outgoingTask?.cancel()
        if userInitiated, var batch = outgoingBatch, !batch.complete {
            // Preserve receipts for the result view, but never resume an explicit stop.
            batch.state = "cancelled"
            do { try saveOutgoing(batch) }
            catch { recoveryError = "Couldn’t save the cancellation." }
        }
        activeUploader?.close()
        comparisons.forEach { $0.decision.resolve("declined") }
        if let batch = outgoingBatch, let uploader = activeUploader, let identity = signingIdentity {
            Task { try? await uploader.cancel(transferId: batch.transferId, identity: identity) }
        }
        sendStatus = "Stopping transfer…"
    }

    func locateSource(at index: Int, url: URL) {
        guard !sending, var batch = outgoingBatch, batch.files.indices.contains(index),
              batch.receipts[batch.files[index].fileId] == nil else { return }
        sending = true
        outgoingTask = Task {
            defer { sending = false; outgoingTask = nil }
            do {
                let access = url.startAccessingSecurityScopedResource()
                defer { if access { url.stopAccessingSecurityScopedResource() } }
                let validation = Task.detached { try TransferManifest.validateSource(url, against: batch.files[index]) }
                try await withTaskCancellationHandler { try await validation.value } onCancel: { validation.cancel() }
                try Task.checkCancellation()
                batch.sources[index] = OutgoingBatch.Source(bookmark: try url.bookmarkData(options: OutgoingBatch.bookmarkOptions,
                    includingResourceValuesForKeys: nil, relativeTo: nil), path: url.path)
                try saveOutgoing(batch)
                sendStatus = "Original file located. Retry when the device is nearby."
            } catch { sendStatus = error.localizedDescription }
        }
    }

    /// The caller must show an explicit warning about unknown save outcomes first.
    func abandonOutgoing() {
        guard !sending, var batch = outgoingBatch else { return }
        batch.state = "abandoned"
        // Retain evidence on disk until a user-authorized replacement batch is saved.
        do { try outgoingRecovery.save(batch); outgoingBatch = nil; sendStatus = "" }
        catch { recoveryError = "Could not retain transfer recovery evidence." }
    }
}
