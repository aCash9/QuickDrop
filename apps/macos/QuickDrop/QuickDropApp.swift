import CoreImage.CIFilterBuiltins
import SwiftUI
import ImageIO
import UserNotifications

@main
struct QuickDropApp: App {
    @NSApplicationDelegateAdaptor(QuickDropDelegate.self) private var delegate
    var body: some Scene { Settings { EmptyView() } }
}

private struct QuickDropPanel: View {
    @Environment(\.accessibilityReduceTransparency) private var reduceTransparency
    @Environment(\.colorSchemeContrast) private var contrast
    @ObservedObject var phones: NearbyPhones
    @State private var reviewing: NearbyPhones.Phone?
    @State private var files: [URL] = []
    @State private var sizes: [URL: Int] = [:]
    private enum Page { case home, devices, forgot, qrError, declined }
    @State private var page: Page = .home
    @State private var forgetting: TrustedDevice?
    @State private var minimized = false
    @State private var pendingLegacy: NearbyPhones.Phone?
    @State private var changedCode: UUID?
    @State private var thumbnail: NSImage?
    @State private var stopping = false
    @State private var stoppingReceive: String?
    @State private var contentHeight: CGFloat = 180
    @ObservedObject var model: ReceivePanel
    var resize: (CGFloat) -> Void
    var body: some View { panel(model: model) }

    private func panel(model: ReceivePanel) -> some View {
        ReceiveControls(model: model, phones: phones) { model, phones in
            ScrollView { VStack(alignment: .leading, spacing: 16) {
                HStack {
                    if page == .devices {
                        headerButton("Back", "arrow.left") {
                            if forgetting != nil { forgetting = nil } else { page = .home }
                        }
                        Text("Paired devices").font(.system(size: 17, weight: .semibold))
                    } else {
                        Image(systemName: "arrow.left.arrow.right").font(.title2)
                        Text("QuickDrop").font(.system(size: 16, weight: .semibold))
                    }
                    Spacer()
                    if atHome && !model.sending {
                        headerButton("Show QR code", "qrcode", showQR)
                        headerButton("Pause sharing", "pause.fill") { model.stop() }
                        headerButton("Paired devices", "ellipsis") { page = .devices }
                    } else if model.availability.paused && page == .home {
                        headerButton("Resume sharing", "play.fill") { model.start() }
                        headerButton("Paired devices", "ellipsis") { page = .devices }
                    }
                }
                .contentShape(Rectangle())
                .contextMenu {
                    if atHome { Button("Paired devices") { page = .devices } }
                    Button("Quit QuickDrop") { NSApp.terminate(nil) }
                }

                if minimized && transferActive && page == .home { transferStrip }
                if atHome {
                    if !model.sending { nearby }
                } else if page == .devices && model.incoming.isEmpty && model.comparisons.isEmpty && model.legacyIncoming.isEmpty {
                    optionsView
                } else {
                    VStack(alignment: .leading, spacing: 12) { activeScreen }
                        .frame(maxWidth: .infinity, alignment: .leading)
                        .padding(12).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))
                }
            }
            .padding(16)
            .frame(width: 360, alignment: .leading)
            .onGeometryChange(for: CGFloat.self) { $0.size.height } action: {
                contentHeight = ceil($0)
                resize(min(contentHeight, 600))
            }
            }
            .frame(width: 360, height: min(contentHeight, 600))
            .scrollBounceBehavior(.basedOnSize)
            .onChange(of: phones.phones) { _, devices in model.recognize(devices) }
            .onChange(of: model.trustedDevices) { _, _ in model.recognize(phones.phones) }
            .onAppear {
                model.recognize(phones.phones)
                if model.receiver != nil && !model.sending { phones.start() }
            }
            .onChange(of: model.receiver != nil && !model.sending) { _, enabled in
                if enabled { phones.start() } else { phones.stop() }
            }
            .onChange(of: model.networkRevision) { _, _ in
                phones.stop()
                if model.receiver != nil && !model.sending { phones.start() }
            }
            .onChange(of: model.sending) { _, _ in stopping = false; minimized = false }
            .onChange(of: model.receiving?.grantId) { _, _ in
                stoppingReceive = nil
                if !model.sending { minimized = false }
            }
            .onChange(of: model.comparisons.first?.id) { _, id in
                if id != nil { model.qr = nil; page = .home }
            }
            .onChange(of: model.trustedDevices.map(\.id)) { before, after in
                if !model.sending, !model.pairing, let peer = model.trustedDevices.first(where: { !before.contains($0.id) }),
                   after.count > before.count {
                    model.qr = nil
                    model.pairingResult = "Paired with " + peer.displayName
                }
            }
            .tint(.primary)
            .background {
                if reduceTransparency || contrast == .increased {
                    Color(nsColor: .windowBackgroundColor)
                } else {
                    Rectangle().fill(.regularMaterial)
                }
            }
        }
    }

    private var transferActive: Bool { model.receiving != nil || (model.sending && model.sendStatus == "Sending…") }
    private var transferStrip: some View {
        let incoming = model.sending ? nil : model.receiving
        let fraction = incoming.map { Double($0.bytes) / Double(max(1, $0.total)) } ?? model.byteProgress
        return Button {
            model.qr = nil
            minimized = false
        } label: {
            VStack(spacing: 8) {
                HStack {
                    Text(incoming.map { "Receiving from " + $0.sender } ?? "Sending to " + model.transferDevice)
                        .lineLimit(1).fontWeight(.semibold)
                    Spacer()
                    Text(fraction.formatted(.percent.precision(.fractionLength(0)))).monospacedDigit()
                    Image(systemName: "chevron.right").accessibilityHidden(true)
                }
                ProgressView(value: fraction, total: 1).tint(.blue)
            }.padding(12).background(.primary.opacity(0.07), in: RoundedRectangle(cornerRadius: 12))
        }.buttonStyle(.plain)
    }

    private var atHome: Bool {
        model.comparisons.isEmpty && model.incoming.isEmpty && model.legacyIncoming.isEmpty &&
        !model.pairing && ((minimized && transferActive) || (!model.sending && model.receiving == nil &&
        model.receipt == nil && model.sendStatus.isEmpty && model.lastSaved == nil)) && reviewing == nil &&
        model.qr == nil && model.receiveIssue == nil && model.pairingResult == nil && page == .home && pendingLegacy == nil &&
        model.receiver != nil && model.trustStatus == nil && model.recoveryError == nil
    }

    private func title(_ text: String) -> some View {
        Text(text).font(.system(size: 20, weight: .semibold)).fixedSize(horizontal: false, vertical: true)
    }

    private func hint(_ text: String) -> some View {
        Text(text).font(.system(size: 13)).foregroundStyle(.secondary).fixedSize(horizontal: false, vertical: true)
    }

    private func quiet(_ label: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label).fontWeight(.semibold).frame(maxWidth: .infinity, minHeight: 36).background(.primary.opacity(0.1), in: Capsule()).contentShape(Capsule())
        }.buttonStyle(.plain)
    }

    private func message(_ icon: String, _ label: String, _ detail: String, _ button: String = "Done",
                         _ action: @escaping () -> Void) -> some View {
        VStack(alignment: .leading, spacing: 12) {
            Image(systemName: icon).font(.title2).frame(width: 44, height: 44)
                .background(.primary.opacity(0.07), in: Circle())
            title(label)
            hint(detail)
            primary(button, action: action)
        }
    }

    private func hero(_ name: String, detail: String? = nil) -> some View {
        HStack(spacing: 14) {
            Image(systemName: "smartphone").font(.system(size: 30, weight: .light))
            VStack(alignment: .leading, spacing: 4) {
                Text(name).font(.system(size: 14, weight: .semibold))
                if let detail { hint(detail) } else {
                    HStack(spacing: 4) {
                        Image(systemName: "checkmark.circle").foregroundStyle(.blue)
                        Text("Verified").foregroundStyle(.secondary)
                    }.font(.callout)
                }
            }
            Spacer()
        }
    }

    private func codeBlock(_ code: String) -> some View {
        let parts = code.split(separator: " ")
        let lines = parts.count == 8 ? parts.prefix(4).joined(separator: " ") + "\n" + parts.suffix(4).joined(separator: " ") : code
        return Text(lines).font(.system(size: 17, weight: .semibold, design: .monospaced))
            .lineSpacing(6).multilineTextAlignment(.center).frame(maxWidth: .infinity).padding(.vertical, 12)
            .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 14)).textSelection(.enabled)
    }

    @ViewBuilder private var activeScreen: some View {
        if let comparison = model.comparisons.first {
            if comparison.name.hasSuffix(" (identity changed)") && changedCode != comparison.id {
                message("exclamationmark.circle", "Device identity changed", "Only continue if you expected this change. Compare a fresh code on both devices.", "Compare again") { changedCode = comparison.id }
                quiet("Back") { comparison.decision.resolve("declined") }
            } else {
                hero(comparison.name, detail: "Verify this device")
                title("Do the codes match?")
                hint("Compare every group on both screens.")
                codeBlock(comparison.code)
                primary("Codes match") { comparison.decision.resolve("accepted") }
                quiet("Codes differ") {
                    model.pairingResult = "Pairing stopped"
                    comparison.decision.resolve("declined")
                }
            }
        } else if let request = model.incoming.first {
            requestView(request)
        } else if let request = model.legacyIncoming.first {
            title("Receive from \(request.sender)?")
            hint("Unverified sender · \(countLabel(request.count)). Compare this code on both devices.")
            if let code = request.code { codeBlock(code) }
            consent(request.decision)
        } else if model.pairing {
            hero(model.pairingName ?? "Phone", detail: "Connecting…")
            hint("Keep both devices nearby.")
            quiet("Cancel") { model.cancelPairing() }
        } else if model.sending && !minimized {
            sendingView
        } else if let progress = model.receiving, !minimized {
            receivingView(progress)
        } else if let receipt = model.receipt {
            message("checkmark", receipt, countLabel(model.totalFiles)) { model.receipt = nil }
        } else if !model.sendStatus.isEmpty && !model.sending {
            failedView
        } else if let result = model.pairingResult {
            let paired = result.hasPrefix("Paired with ")
            message(paired ? "checkmark" : "exclamationmark.circle", result,
                    paired ? "You’ll still approve each incoming transfer." :
                    result == "Pairing expired" ? "Both devices need to confirm the same code in time." :
                    result == "Pairing stopped" ? "The codes didn’t match. No files were sent." : "Check both devices and try again.",
                    paired ? "Done" : "Start again") { model.pairingResult = nil }
        } else if let issue = model.receiveIssue {
            message("exclamationmark.circle", issue.title, issue.detail) { model.receiveIssue = nil }
        } else if let saved = model.lastSaved, model.receiving == nil {
            HStack {
                Image(systemName: "checkmark").frame(width: 38, height: 38).background(.primary.opacity(0.08), in: Circle())
                VStack(alignment: .leading) {
                    title("Saved to Downloads")
                    if let batch = model.savedBatch { hint("From " + batch.sender) }
                }
            }
            if let batch = model.savedBatch, batch.files.count > 1 {
                fileList(batch.files)
            } else { hint(saved.lastPathComponent) }
            HStack(spacing: 10) {
                quiet("Done") { model.dismissSaved() }.frame(width: 100)
                primary("Open Downloads") {
                    NSWorkspace.shared.activateFileViewerSelecting([saved])
                    model.dismissSaved()
                }
            }
        } else if let phone = reviewing {
            review(phone)
        } else if let qr = model.qr {
            title("Pair with Android")
            hint("On Android, tap Scan Mac QR code.")
            Image(nsImage: qr.image).interpolation(.none).padding(12).background(.white)
                .frame(maxWidth: .infinity).accessibilityLabel("QuickDrop pairing QR")
                .contextMenu {
                    Button("Copy Pairing Link") {
                        NSPasteboard.general.clearContents()
                        NSPasteboard.general.setString(qr.link, forType: .string)
                    }
                }
            quiet("Cancel") { model.qr = nil }
        } else if let phone = pendingLegacy {
            message("exclamationmark.circle", "Use legacy sharing?", "The sender is unverified and file details are hidden before approval. Compare the code on both devices.", "Use legacy sharing") {
                pendingLegacy = nil
                guard phones.phones.contains(phone), model.verifiedName(for: phone) == nil else { return }
                let picker = NSOpenPanel()
                picker.allowsMultipleSelection = true
                picker.canChooseDirectories = false
                if picker.runModal() == .OK { model.send(picker.urls, to: phone) }
                model.showPanel?()
            }
            quiet("Back") { pendingLegacy = nil }
        } else if page != .home {
            optionsView
        } else if model.availability.paused {
            message("pause", "Sharing paused", "This device is hidden. Resume sharing to find nearby devices.", "Resume sharing") { model.start() }
        } else if !model.availability.online {
            message("exclamationmark.circle", "No local network", "Connect both devices to the same Wi-Fi or hotspot.", "Check again") { model.start() }
        } else if model.trustStatus != nil {
            message("exclamationmark.circle", "Can’t verify this device", "Unlock the device and reopen QuickDrop to access its signing key.", "Try again") { model.stop(); model.start() }
        } else if model.recoveryError != nil {
            message("exclamationmark.circle", "Transfer interrupted", "Check Downloads before starting a new transfer. Files may have been saved.", "Try again") { model.restoreOutgoing() }
        } else {
            message("exclamationmark.circle", "Receiving unavailable", "Check your network and reopen QuickDrop.", "Try again") { model.start() }
        }
    }

    private func countLabel(_ count: Int) -> String { count == 1 ? "1 file" : "\(count) files" }

    private func consent(_ decision: ConsentDecision) -> some View {
        HStack(spacing: 6) {
            quiet("Decline") { decision.resolve("declined"); page = .declined }
            primary("Receive") { decision.resolve("accepted") }
        }
    }

    @ViewBuilder private func requestView(_ request: IncomingConsent) -> some View {
        let list = request.manifest.files
        let single = list.count == 1
        let photo = single && isPhoto(list[0].basename)
        hero(request.sender)
        title(photo ? "Receive this photo?" : single ? "Receive this file?" : "Receive \(list.count) files?")
        if single { fileRow(list[0].basename, list[0].size) }
        else { fileList(list).id(request.id) }
        Label("Saves to Downloads", systemImage: "folder").foregroundStyle(.secondary)
        if request.storageUnknown { hint("Free space is unknown. Saving may fail.") }
        consent(request.decision)
    }

    private func fileList(_ files: [TransferManifest.File]) -> some View {
        DisclosureGroup(countLabel(files.count) + " · " + sizeLabel(files.reduce(0) { $0 + $1.size })) {
            ScrollView {
                LazyVStack(spacing: 6) {
                    ForEach(files, id: \.fileId) { file in fileRow(file.basename, file.size) }
                }
            }.frame(height: min(208, CGFloat(files.count) * 50))
        }.disclosureGroupStyle(FileDisclosure())
    }

    private func isPhoto(_ name: String) -> Bool {
        ["jpg", "jpeg", "png", "heic", "webp"].contains((name as NSString).pathExtension.lowercased())
    }

    private func sizeLabel(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    private func fileRow(_ name: String, _ bytes: Int64?) -> some View {
        HStack(spacing: 12) {
            Image(systemName: isPhoto(name) ? "photo" : "doc").frame(width: 32, height: 32)
                .background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 10))
            VStack(alignment: .leading) {
                Text(name).fontWeight(.semibold).lineLimit(1).truncationMode(.middle).help(name)
                if let bytes { hint(sizeLabel(bytes)) }
            }
            Spacer()
        }.frame(minHeight: 40)
    }

    @ViewBuilder private var failedView: some View {
        if let batch = model.outgoingBatch, !batch.complete, !batch.receipts.isEmpty {
            title(model.sendStatus == "Cancelled" ? "Transfer cancelled" : "Connection lost")
            hint("Check Downloads on \(batch.destinationName) before sending again.")
            Divider()
            Text("Saved").bold()
            ForEach(batch.files.filter { batch.receipts[$0.fileId] != nil }, id: \.fileId) { file in fileRow(file.basename, file.size) }
            Divider()
            Text("Unconfirmed").bold()
            ForEach(batch.files.filter { batch.receipts[$0.fileId] == nil }, id: \.fileId) { file in fileRow(file.basename, file.size) }
            primary("Done") { model.sendStatus = "" }
        } else {
            let result = failureMessage
            message(result.icon, result.title, result.hint) { model.sendStatus = "" }
        }
    }

    private var failureMessage: (icon: String, title: String, hint: String) {
        let error = "exclamationmark.circle"
        switch model.sendStatus {
        case "Cancelled", "Transfer cancelled":
            return ("pause", "Transfer cancelled", "Check Downloads for any files saved before cancellation.")
        case "Request declined":
            return ("arrow.down", "Request declined", "No files were transferred.")
        case "Request expired":
            return (error, "Request expired", "The approval window closed. No files were sent.")
        case "Transfer interrupted.":
            return (error, "Transfer interrupted", "Check Downloads before starting a new transfer. Files may have been saved.")
        case "File changed", "File access lost", "File access lost. Choose the files again.":
            return (error, model.sendStatus == "File changed" ? "File changed" : "File access lost",
                    "Select the original file again and review it before sending.")
        case "The phone needs more free space.":
            return (error, "Transfer declined", "The other device needs more free space.")
        case "Phone busy or unavailable. Try again shortly.":
            return (error, "Device busy", "The phone is handling another request. Try again shortly.")
        case "Couldn’t finish sending. Check the receiving device.":
            return (error, "Delivery unconfirmed", "Check Downloads on " + model.transferDevice + " before sending again.")
        default:
            return (error, model.sendStatus, "Check both devices before trying again.")
        }
    }

    private func headerButton(_ label: String, _ symbol: String, _ action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Image(systemName: symbol).frame(width: 32, height: 32)
                .background(.primary.opacity(0.07), in: Circle())
        }.buttonStyle(.plain).help(label).accessibilityLabel(label)
    }

    @ViewBuilder private var optionsView: some View {
        switch page {
        case .devices:
            if let device = forgetting {
                VStack(alignment: .leading, spacing: 14) {
                    hero(device.displayName)
                    title("Forget this device?")
                    hint("Active transfers will stop. Saved files will stay in Downloads. Pair again to resume sharing.")
                    HStack(spacing: 10) {
                        quiet("Cancel") { forgetting = nil }
                        Button(role: .destructive) {
                            model.forgetDevice(device.id)
                            forgetting = nil
                            page = .forgot
                        } label: {
                            Text("Forget device").fontWeight(.semibold).foregroundStyle(.red)
                                .frame(maxWidth: .infinity, minHeight: 36).background(.red.opacity(0.15), in: Capsule())
                        }.buttonStyle(.plain)
                    }
                }.padding(14).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))
            } else if model.trustedDevices.isEmpty {
                message("shield", "No paired devices", "Pair with a nearby device to see it here.", "Find devices") { page = .home }
            } else {
                ForEach(model.trustedDevices) { device in
                    VStack(alignment: .leading, spacing: 12) {
                        HStack {
                            hero(device.displayName)
                            Menu {
                                Button("Forget device…", systemImage: "trash", role: .destructive) { forgetting = device }
                            } label: {
                                Image(systemName: "ellipsis").frame(width: 32, height: 32)
                                    .background(.primary.opacity(0.08), in: Circle())
                            }.menuStyle(.borderlessButton).menuIndicator(.hidden).fixedSize()
                                .accessibilityLabel("Options for " + device.displayName)
                        }
                        Divider()
                        HStack {
                            Text("Clipboard Sync")
                            Spacer()
                            Toggle("Clipboard Sync", isOn: Binding(
                                get: { model.clipboardPeers.contains(device.id) },
                                set: { model.setClipboard($0, for: device.id) })).labelsHidden().toggleStyle(.switch).tint(.blue)
                        }
                    }.padding(14).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))
                }
            }
        case .forgot:
            message("checkmark", "Pairing removed", "You can pair again from Nearby devices.") { page = .home }
        case .declined:
            message("arrow.down", "Request dismissed", "No files were transferred.") { page = .home }
        case .qrError:
            message("exclamationmark.circle", "Show a new QR code", "Use a fresh code from this Mac.", "Show QR code", showQR)
            quiet("Back") { page = .home }
        case .home: EmptyView()
        }
    }

    private func showQR() {
        model.showReceiverQR()
        page = model.qr == nil ? .qrError : .home
    }

    private func refresh() {
        phones.stop()
        phones.start()
    }

    @ViewBuilder private var nearby: some View {
        if phones.phones.isEmpty {
            discoveryEmpty
        } else {
            Divider()
            discoveryHeader
            VStack(spacing: 8) {
                ForEach(phones.phones) { phone in
                    if phone.id != phones.phones.first?.id { Divider() }
                    filePickerButton(for: phone, model: model)
                        .contextMenu {
                            if model.verifiedName(for: phone) == nil, !model.hasUnfinishedBatch {
                                Button("Use legacy sharing…") { pendingLegacy = phone }
                            }
                        }
                }
            }.padding(12).background(Color(nsColor: .controlBackgroundColor), in: RoundedRectangle(cornerRadius: 14))
        }
    }

    private var discoveryHeader: some View {
        HStack {
            Text("Nearby devices").font(.system(size: 14, weight: .semibold))
            Spacer()
            Button(action: refresh) {
                Image(systemName: "arrow.clockwise").frame(width: 32, height: 32)
                    .background(.primary.opacity(0.07), in: Circle())
            }.buttonStyle(.plain).accessibilityLabel("Refresh nearby devices")
        }
    }

    private var discoveryEmpty: some View {
        VStack(spacing: 12) {
            ZStack {
                Circle().stroke(.primary.opacity(0.16)).frame(width: 116, height: 116)
                Circle().stroke(.primary.opacity(0.16)).frame(width: 86, height: 86)
                Image(systemName: "smartphone").font(.system(size: 30, weight: .light))
                    .frame(width: 60, height: 60).background(.primary.opacity(0.07), in: Circle())
            }.padding(.vertical, 10)
            title(phones.searching ? "Looking nearby…" : "No devices found")
            hint("Open QuickDrop on both devices and connect to the same Wi-Fi.").multilineTextAlignment(.center)
            Button(action: refresh) {
                Text(phones.searching ? "Refresh" : "Search again")
                    .fontWeight(.semibold).frame(maxWidth: .infinity, minHeight: 35)
                    .overlay(Capsule().stroke(.primary.opacity(0.2))).contentShape(Capsule())
            }.buttonStyle(.plain)
        }.frame(maxWidth: .infinity)
    }

    private func primary(_ label: String, action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Text(label).fontWeight(.semibold).foregroundStyle(Color(nsColor: .windowBackgroundColor))
                .frame(maxWidth: .infinity, minHeight: 36).background(Color.primary, in: Capsule())
        }.buttonStyle(.plain)
    }

    private func route(incoming: Bool) -> some View {
        HStack(spacing: 14) {
            Image(systemName: incoming ? "smartphone" : "laptopcomputer")
            Text("··· → ···").font(.body).tracking(3).foregroundStyle(.secondary)
            Image(systemName: incoming ? "laptopcomputer" : "smartphone")
        }.font(.system(size: 32, weight: .light)).frame(maxWidth: .infinity).padding(.vertical, 7)
    }

    private func stopView(keep: @escaping () -> Void, stop: @escaping () -> Void) -> some View {
        VStack(alignment: .leading, spacing: 10) {
            message("pause", "Stop this transfer?", "Completed files stay in Downloads. The unfinished file will be removed.", "Keep transferring", keep)
            quiet("Stop transfer", stop)
        }
    }

    @ViewBuilder private func receivingView(_ progress: ManifestReceiver.Progress) -> some View {
        if stoppingReceive == progress.grantId {
            stopView { stoppingReceive = nil } stop: {
                model.stopReceiving(progress.grantId)
                stoppingReceive = nil
            }
        } else {
            hero(progress.sender)
            if progress.bytes == progress.total {
                title("Checking files…")
                hint("Waiting for the save to finish.")
            } else {
                HStack {
                    title(progress.count > 0 ? "Receiving · \(progress.index) of \(progress.count)" : "Receiving")
                    Spacer()
                    Text("\(progress.bytes * 100 / max(1, progress.total))%").bold().foregroundStyle(.blue)
                }
                if !progress.name.isEmpty { Text(progress.name).lineLimit(1).truncationMode(.middle).help(progress.name) }
                ProgressView(value: Double(progress.bytes), total: Double(max(1, progress.total))).tint(.blue)
                Text("\(sizeLabel(progress.bytes)) of \(sizeLabel(progress.total))").monospacedDigit().bold()
                if progress.speed > 0 { hint(sizeLabel(progress.speed) + "/s · \(max(1, (progress.total - progress.bytes) / progress.speed)) sec left") }
                HStack {
                    quiet("Stop…") { stoppingReceive = progress.grantId }
                    primary("Minimize") { minimized = true }
                }
            }
        }
    }

    @ViewBuilder private var sendingView: some View {
        let summary = countLabel(model.totalFiles) + (model.outgoingBatch.map { " · " + sizeLabel($0.files.reduce(0) { $0 + $1.size }) } ?? "")
        if stopping {
            stopView { stopping = false } stop: { stopping = false; model.cancelOutgoing(userInitiated: true) }
        } else if model.sendStatus == "Preparing…" || model.sendStatus == "Connecting…" {
            hero(model.transferDevice, detail: model.sendStatus)
            title(model.sendStatus == "Preparing…" ? "Preparing files…" : "Connecting…")
            hint(summary)
            quiet("Cancel") { stopping = true }
        } else {
            if model.byteProgress >= 1 && model.sendStatus == "Sending…" {
                title("Confirming delivery…")
                hint("Waiting for the save to finish.")
            } else if model.sendStatus.hasPrefix("Waiting") {
                title("Waiting for approval")
                hint(model.transferDevice + " · " + summary)
                if let code = model.legacyPairing { codeBlock(code) }
                quiet("Cancel") { stopping = true }
            } else {
                hero(model.transferDevice, detail: model.legacyPairing == nil ? nil : "Legacy sharing · Unverified")
                HStack {
                    title("Sending · \(min(model.completedFiles + 1, model.totalFiles)) of \(model.totalFiles)")
                    Spacer()
                    Text(model.byteProgress.formatted(.percent.precision(.fractionLength(0)))).bold().foregroundStyle(.blue)
                }
                if let batch = model.outgoingBatch, let file = batch.files.first(where: { batch.receipts[$0.fileId] == nil }) {
                    Text(file.basename).lineLimit(1).truncationMode(.middle).help(file.basename)
                }
                if !model.progressDetail.isEmpty {
                    ProgressView(value: model.byteProgress, total: 1).tint(.blue)
                    Text(model.progressDetail).monospacedDigit().bold()
                }
                if let meter = model.meter, let eta = meter.eta(), meter.speed() > 0 {
                    hint(sizeLabel(Int64(meter.speed())) + "/s · \(max(1, Int(eta))) sec left")
                }
                HStack {
                    quiet("Stop…") { stopping = true }
                    primary("Minimize") { minimized = true }
                }
            }
        }
    }

    private func heading(_ phone: NearbyPhones.Phone) -> some View {
        let verified = model.verifiedName(for: phone)
        return hero(verified ?? phone.id, detail: verified == nil ? "New device" : nil)
    }

    private func choose(_ phone: NearbyPhones.Phone) {
        let picker = NSOpenPanel()
        picker.allowsMultipleSelection = true
        picker.canChooseDirectories = false
        picker.prompt = "Review"
        NSApp.activate()
        let response = picker.runModal()
        model.showPanel?()
        guard response == .OK, !picker.urls.isEmpty else {
            return
        }
        sizes = [:]
        thumbnail = nil
        files = picker.urls
        reviewing = phone
    }

    private func leaveReview() {
        reviewing = nil
        files = []
        sizes = [:]
        thumbnail = nil
    }

    @ViewBuilder private func review(_ phone: NearbyPhones.Phone) -> some View {
        if let live = phones.phones.first(where: { $0.fingerprint == phone.fingerprint }),
           model.receiver != nil, model.verifiedName(for: live) != nil {
            if files.isEmpty {
                message("exclamationmark.circle", "No files selected", "Choose photos or files to send to \(live.id).", "Choose files") { choose(live) }
                quiet("Back", leaveReview)
            } else if let large = files.first(where: { (sizes[$0] ?? 0) > (StreamingOffer.enabled ? StreamingOffer.maxFileBytes : 1_073_741_824) }) {
                message("exclamationmark.circle", "File too large", "\(large.lastPathComponent) exceeds the \(StreamingOffer.enabled ? 64 : 1) GiB limit. Choose a smaller file.", "Choose files") { choose(live) }
                quiet("Back", leaveReview)
            } else {
                let problem = TransferManifest.selectionFailure(files.map { sizes[$0] }, localStream: StreamingOffer.enabled)
                heading(live)
                HStack {
                    title("Selected files")
                    Spacer()
                    Button { choose(live) } label: {
                        Label("Edit", systemImage: "pencil").padding(.horizontal, 12).frame(height: 32)
                            .background(.primary.opacity(0.1), in: Capsule())
                    }.buttonStyle(.plain)
                }
                if model.recoveryError != nil {
                    hint("Couldn’t open the previous transfer. Reopen QuickDrop and try again.")
                } else if let problem { hint(problem.localizedDescription) }
                Divider()
                Group {
                    if files.count == 1, let url = files.first {
                        if let thumbnail {
                            Image(nsImage: thumbnail).resizable().scaledToFill()
                                .frame(width: 302, height: 92).clipShape(RoundedRectangle(cornerRadius: 14))
                        }
                        fileRow(url.lastPathComponent, sizes[url].map(Int64.init))
                    } else {
                        let total = sizes.values.reduce(Int64(0)) { $0 + Int64($1) }
                        DisclosureGroup(countLabel(files.count) + (sizes.count == files.count ? " · " + sizeLabel(total) : "")) {
                            ScrollView {
                                LazyVStack(spacing: 8) {
                                    ForEach(files, id: \.self) { url in
                                        fileRow(url.lastPathComponent, sizes[url].map(Int64.init))
                                    }
                                }
                            }.frame(height: min(224, CGFloat(files.count) * 62))
                        }.disclosureGroupStyle(FileDisclosure()).id(files)
                    }
                }.task(id: files) {
                    let selection = files
                    let result = await Task.detached(priority: .utility) {
                        var sizes: [URL: Int] = [:]
                        for url in selection { sizes[url] = try? url.resourceValues(forKeys: [.fileSizeKey]).fileSize }
                        var image: CGImage?
                        if selection.count == 1, let url = selection.first, let source = CGImageSourceCreateWithURL(url as CFURL, nil) {
                            let options: [CFString: Any] = [kCGImageSourceCreateThumbnailFromImageAlways: true,
                                kCGImageSourceCreateThumbnailWithTransform: true, kCGImageSourceThumbnailMaxPixelSize: 640]
                            image = CGImageSourceCreateThumbnailAtIndex(source, 0, options as CFDictionary)
                        }
                        return (sizes, image)
                    }.value
                    guard !Task.isCancelled else { return }
                    sizes = result.0
                    thumbnail = result.1.map { NSImage(cgImage: $0, size: .zero) }
                }
                HStack {
                    quiet("Back", leaveReview)
                    if model.recoveryError == nil && problem == nil {
                        primary(files.count == 1 && isPhoto(files[0].lastPathComponent) ? "Send photo" : "Send " + countLabel(files.count)) {
                            if model.hasUnfinishedBatch { model.abandonOutgoing() }
                            guard model.recoveryError == nil else { return }
                            model.sendVerified(files, to: live)
                            leaveReview()
                        }.frame(width: 172)
                    }
                }

            }
        } else {
            message("exclamationmark.circle", "Device left the network", "Bring \(phone.id) back online before sending.", "Find device") {
                leaveReview()
                if model.receiver != nil { refresh() }
            }
            quiet("Back", leaveReview)
        }
    }

    private func filePickerButton(for phone: NearbyPhones.Phone, model: ReceivePanel) -> some View {
        let known = model.verifiedName(for: phone) != nil
        let action = { if known { choose(phone) } else { model.verifyIdentity(of: phone) } }
        return VStack(spacing: 14) {
            if phones.phones.count == 1 {
                heading(phone)
                primary(known ? "Send files" : "Pair", action: action)
            } else {
                Button(action: action) {
                    HStack {
                        heading(phone)
                        if known { Image(systemName: "chevron.right") } else { Text("Pair") }
                    }.contentShape(Rectangle())
                }.buttonStyle(.plain)
            }
            if known, model.canRetry(on: phone), let batch = model.outgoingBatch,
               (try? batch.checkRetention()) != nil {
                quiet("Retry previous transfer (\(countLabel(batch.files.count)))") {
                    model.retryOutgoing(to: phone)
                }
            }
        }
    }

}

private struct FileDisclosure: DisclosureGroupStyle {
    func makeBody(configuration: Configuration) -> some View {
        VStack(spacing: 8) {
            Button { configuration.isExpanded.toggle() } label: {
                HStack {
                    Image(systemName: "doc.on.doc")
                    configuration.label.fontWeight(.semibold)
                    Spacer()
                    Image(systemName: configuration.isExpanded ? "chevron.up" : "chevron.down")
                }.padding(.horizontal, 12).frame(minHeight: 42)
                    .background(.primary.opacity(0.075), in: RoundedRectangle(cornerRadius: 11))
            }.buttonStyle(.plain).accessibilityValue(configuration.isExpanded ? "Expanded" : "Collapsed")
            if configuration.isExpanded { configuration.content }
        }
    }
}

private struct ReceiveControls<Content: View>: View {
    @ObservedObject var model: ReceivePanel
    @ObservedObject var phones: NearbyPhones
    @ViewBuilder let content: (ReceivePanel, NearbyPhones) -> Content
    var body: some View { content(model, phones) }
}

@MainActor
private final class QuickDropDelegate: NSObject, NSApplicationDelegate, UNUserNotificationCenterDelegate {
    let model = ReceivePanel()
    private var item: NSStatusItem!
    private let panel = TransferPanel(contentRect: NSRect(x: 0, y: 0, width: 360, height: 180),
                                      styleMask: [.borderless], backing: .buffered, defer: false)
    private var panelHeight: CGFloat = 180
    func applicationDidFinishLaunching(_ notification: Notification) {
        item = NSStatusBar.system.statusItem(withLength: NSStatusItem.squareLength)
        item.button?.image = NSImage(systemSymbolName: "arrow.left.arrow.right.circle", accessibilityDescription: "QuickDrop")
        item.button?.target = self
        item.button?.action = #selector(togglePanel)
        item.button?.sendAction(on: .leftMouseDown)
        panel.title = "QuickDrop"
        panel.hidesOnDeactivate = false
        panel.isOpaque = false
        panel.backgroundColor = .clear
        panel.hasShadow = true
        panel.level = .floating
        panel.isReleasedWhenClosed = false
        panel.collectionBehavior = [.moveToActiveSpace, .fullScreenAuxiliary]
        let view = QuickDropPanel(phones: model.phones, model: model, resize: { [weak self] height in
            DispatchQueue.main.async {
                self?.panelHeight = height
                self?.positionPanel()
            }
        }).clipShape(RoundedRectangle(cornerRadius: 18))
          .overlay(RoundedRectangle(cornerRadius: 18).strokeBorder(.primary.opacity(0.12)))
        let hosting = NSHostingController(rootView: view)
        hosting.sizingOptions = []
        panel.contentViewController = hosting
        model.showPanel = { [weak self] in self?.openPanel() }
        let center = UNUserNotificationCenter.current()
        center.delegate = self
        center.requestAuthorization(options: [.alert, .sound]) { _, _ in }
        model.notifyRequest = { [weak self] id, message in
            guard let self, !self.panel.isVisible else { return }
            let content = UNMutableNotificationContent()
            content.title = "QuickDrop"
            content.body = message
            content.userInfo = ["requestId": id]
            center.add(UNNotificationRequest(identifier: id, content: content, trigger: nil))
            // The pending request also remains available from the menu bar if notifications are denied.
        }
        model.restoreOutgoing()
        model.observeAvailability()
        if !UserDefaults.standard.bool(forKey: "nearby-paused") { model.start() }
        if !ProcessInfo.processInfo.arguments.contains("--background") { openPanel() }
    }
    func applicationShouldHandleReopen(_ sender: NSApplication, hasVisibleWindows flag: Bool) -> Bool {
        openPanel()
        return false
    }

    func applicationDidResignActive(_ notification: Notification) {
        panel.orderOut(nil)
    }

    @objc private func togglePanel() {
        // Clicking the status item can move focus away from a visible panel.
        if panel.isVisible { panel.orderOut(nil) }
        else { openPanel() }
    }

    private func openPanel() {
        // The status window can briefly have a placeholder frame during launch.
        DispatchQueue.main.async { [weak self] in self?.presentPanel(attempt: 0) }
    }

    private func presentPanel(attempt: Int) {
        guard positionPanel(allowFallback: attempt >= 20) else {
            DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { [weak self] in
                self?.presentPanel(attempt: attempt + 1)
            }
            return
        }
        NSApp.activate()
        panel.makeKeyAndOrderFront(nil)
        panel.orderFrontRegardless()
    }

    @discardableResult
    private func positionPanel(allowFallback: Bool = false) -> Bool {
        guard let screen = item.button?.window?.screen ?? NSScreen.main else { return allowFallback }
        let bounds = screen.visibleFrame
        let anchor = item.button.flatMap { button -> NSRect? in
            guard let window = button.window, window.isVisible else { return nil }
            let frame = window.convertToScreen(button.convert(button.bounds, to: nil))
            guard !frame.isEmpty, frame.midX > screen.frame.minX + frame.width,
                  frame.midX < screen.frame.maxX,
                  abs(frame.maxY - screen.frame.maxY) <= NSStatusBar.system.thickness else { return nil }
            return frame
        }
        guard anchor != nil || allowFallback else { return false }
        let center = anchor?.midX ?? bounds.maxX - 186
        let x = min(max(bounds.minX + 6, center - 180), bounds.maxX - 366)
        panel.setFrame(NSRect(x: x.rounded(), y: bounds.maxY - 5 - panelHeight,
                              width: 360, height: panelHeight), display: true)
        panel.invalidateShadow()
        return true
    }
    nonisolated func userNotificationCenter(_ center: UNUserNotificationCenter, didReceive response: UNNotificationResponse,
                                           withCompletionHandler completionHandler: @escaping () -> Void) {
        Task { @MainActor in
            // All live approvals are at the top; stale notifications cannot approve anything.
            if let id = response.notification.request.content.userInfo["requestId"] as? String { self.model.focusRequest(id) }
            self.openPanel()
            completionHandler()
        }
    }
}


private final class TransferPanel: NSPanel {
    override var canBecomeKey: Bool { true }
    override func cancelOperation(_ sender: Any?) { orderOut(nil) }
}
