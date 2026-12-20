import SwiftUI
struct Host { static func current() -> Host { Host() }; let localizedName: String? = "iPhone" }
import CryptoKit
import PhotosUI

// Store the TLS key and its exact signed certificate together to preserve the pin.
enum PhoneTLS {
    static func identity() throws -> SecIdentity {
        var query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: "com.akash.quickdrop.ios.tls",
            kSecAttrAccount as String: "receiver",
            kSecReturnData as String: true
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        let bytes: Data
        if status == errSecItemNotFound {
            let key = P256.Signing.PrivateKey()
            bytes = key.x963Representation + (try certificate(key))
            query.removeValue(forKey: kSecReturnData as String)
            query[kSecAttrAccessible as String] = kSecAttrAccessibleWhenUnlockedThisDeviceOnly
            query[kSecValueData as String] = bytes
            let result = SecItemAdd(query as CFDictionary, nil)
            guard result == errSecSuccess else { throw TrustError.keychain(result) }
        } else {
            guard status == errSecSuccess, let data = item as? Data else { throw TrustError.keychain(status) }
            bytes = data
        }
        let attributes = [kSecAttrKeyType: kSecAttrKeyTypeECSECPrimeRandom, kSecAttrKeyClass: kSecAttrKeyClassPrivate]
        guard let key = SecKeyCreateWithData(bytes.prefix(97) as CFData, attributes as CFDictionary, nil),
              let cert = SecCertificateCreateWithData(nil, bytes.dropFirst(97) as CFData),
              let identity = SecIdentityCreate(nil, cert, key) else { throw TrustWire.Failure.invalidSignature }
        return identity
    }

    // Fixed X.509 profile for certificate-pinned TLS, ECDSA with SHA-256.
    private static func certificate(_ key: P256.Signing.PrivateKey) throws -> Data {
        func der(_ tag: UInt8, _ value: Data) -> Data {
            let n = value.count
            let length: [UInt8] = n < 128 ? [UInt8(n)] : n < 256 ? [129, UInt8(n)] : [130, UInt8(n >> 8), UInt8(n & 255)]
            return Data([tag] + length) + value
        }
        func sequence(_ value: Data) -> Data { der(0x30, value) }
        func bits(_ value: Data) -> Data { der(3, Data([0]) + value) }
        let algorithm = sequence(Data([6,8,42,134,72,206,61,4,3,2]))
        let name = sequence(der(0x31, sequence(Data([6,3,85,4,3]) + der(12, Data("QuickDrop".utf8)))))
        let dates = sequence(der(23, Data("250101000000Z".utf8)) + der(23, Data("490101000000Z".utf8)))
        let ec = sequence(Data([6,7,42,134,72,206,61,2,1,6,8,42,134,72,206,61,3,1,7]))
        let info = sequence(ec + bits(key.publicKey.x963Representation))
        let body = sequence(Data([2,1,1]) + algorithm + name + dates + name + info)
        return try sequence(body + algorithm + bits(key.signature(for: body).derRepresentation))
    }
}

@main
struct QuickDropApp: App {
    @StateObject private var model = ReceivePanel()
    var body: some Scene {
        WindowGroup { Home(model: model, phones: model.phones) }
    }
}

private struct MediaFile: Transferable {
    let url: URL
    static var transferRepresentation: some TransferRepresentation {
        FileRepresentation(importedContentType: .data) { received in
            let folder = URL.temporaryDirectory.appending(path: UUID().uuidString)
            try FileManager.default.createDirectory(at: folder, withIntermediateDirectories: true)
            let copy = folder.appendingPathComponent(received.file.lastPathComponent)
            try FileManager.default.copyItem(at: received.file, to: copy)
            return Self(url: copy)
        }
    }
}

@MainActor
private final class PhoneClipboard: ObservableObject {
    @Published private(set) var peer = UserDefaults.standard.string(forKey: "clipboardMac")
    private let defaults = UserDefaults.standard
    private let receivedType = "com.akash.quickdrop.received-clipboard"

    func select(_ id: String?) {
        defaults.set(id, forKey: "clipboardMac")
        defaults.set(UIPasteboard.general.changeCount, forKey: "clipboardCount")
        defaults.removeObject(forKey: "clipboardCursor")
        peer = id
    }

    func sync(_ route: NearbyPhones.Phone, peerID: String, identity: MacSigningIdentity, store: MacTrustStore) async {
        let board = UIPasteboard.general
        while !Task.isCancelled && peer == peerID {
            let client = PhoneUpload(endpoint: route.endpoint, pin: route.fingerprint)
            defer { client.close() }
            do {
                let revision = store.revision
                _ = try await client.pair(identity: identity, store: store, peerName: route.id, knownOnly: true) { _, _ in false }
                guard let key = client.authenticated?.receiverKey,
                      MacSigningIdentity.deviceId(for: key) == peerID else { return }
                var sequence = 0
                while !Task.isCancelled && peer == peerID && store.revision == revision {
                    let count = board.changeCount
                    let changed = count != defaults.integer(forKey: "clipboardCount")
                    let outgoing = changed ? read(board) : nil
                    if changed && outgoing == nil { defaults.set(count, forKey: "clipboardCount") }
                    try Task.checkCancellation()
                    sequence += 1
                    let (cursor, incoming) = try await client.syncClipboard(identity: identity,
                        cursor: defaults.string(forKey: "clipboardCursor") ?? "", sequence: sequence, item: outgoing)
                    try Task.checkCancellation()
                    guard peer == peerID, store.revision == revision else { return }
                    if UIApplication.shared.applicationState == .active && board.changeCount == count {
                        if let incoming {
                            let type: String
                            if incoming.kind == "text" { type = "public.utf8-plain-text" }
                            else { type = incoming.bytes.starts(with: [137, 80, 78, 71]) ? "public.png" : "public.jpeg" }
                            board.setItems([[type: incoming.bytes, receivedType: Data([1])]], options: [.localOnly: true])
                        }
                        if peer == peerID && store.revision == revision {
                            defaults.set(incoming == nil ? count : board.changeCount, forKey: "clipboardCount")
                            defaults.set(cursor, forKey: "clipboardCursor")
                        }
                    }
                    try await Task.sleep(for: .milliseconds(1200))
                }
            } catch {
                try? await Task.sleep(for: .seconds(5))
            }
        }
    }

    private func read(_ board: UIPasteboard) -> ClipboardItem? {
        guard !board.contains(pasteboardTypes: [receivedType]) else { return nil }
        if board.hasImages, let image = board.image {
            return (image.pngData() ?? image.jpegData(compressionQuality: 0.8)).flatMap(ClipboardItem.image)
        }
        if board.hasStrings, let text = board.string {
            return try? ClipboardItem(kind: "text", bytes: Data(text.utf8))
        }
        if board.hasURLs, let url = board.url {
            return try? ClipboardItem(kind: "text", bytes: Data(url.absoluteString.utf8))
        }
        return nil
    }
}

private struct Home: View {
    @ObservedObject var model: ReceivePanel
    @ObservedObject var phones: NearbyPhones
    @StateObject private var macs = NearbyPhones()
    @StateObject private var clipboard = PhoneClipboard()

    private var clipboardRoute: NearbyPhones.Phone? {
        guard phase == .active, model.receiver != nil, let selected = clipboard.peer else { return nil }
        return (macs.phones + [scanned].compactMap { $0 }).first { route in
            if let key = model.trustStore.key(forTLSPin: route.fingerprint) {
                return MacSigningIdentity.deviceId(for: key) == selected
            }
            guard let proof = route.proof.flatMap({ try? TrustWire.decode($0) }),
                  let device = model.trustedDevices.first(where: { $0.id == selected }) else { return false }
            return MacSigningIdentity.verify(proof, operation: "route", payload: Data(route.fingerprint.utf8),
                                            publicKey: device.publicKey)
        }
    }

    @Environment(\.scenePhase) private var phase
    @State private var options = false
    @State private var forgetting: TrustedDevice?
    @State private var target: NearbyPhones.Phone?
    private enum Source { case photos, files }
    @State private var nextSource: Source?
    @State private var sources = false
    @State private var browse = false
    @State private var photos = false
    @State private var selection: [PhotosPickerItem] = []
    @State private var files: [URL] = []
    @State private var sizes: [Int?] = []
    @State private var loading = false
    @State private var media: [URL] = []
    @State private var stopping = false
    @State private var stoppingGrant: String?
    @State private var scanning = false

    @State private var scanned: NearbyPhones.Phone?
    @State private var message: String?

    private var keepAwake: Bool {
        phase == .active && (model.receiver != nil || model.sending || model.receiving != nil)
    }

    private var peers: [NearbyPhones.Phone] {
        var seen = Set<String>()
        return (phones.phones + macs.phones + [scanned].compactMap { $0 }).filter {
            $0.fingerprint != model.receiver?.fingerprint && seen.insert($0.fingerprint).inserted
        }
    }

    private func presentSource() {
        photos = nextSource == .photos
        browse = nextSource == .files
        nextSource = nil
    }

    private var content: some View {
        NavigationStack {
            ScrollView {
                VStack(spacing: 18) {
                    if atHome { nearby }
                    else { card { screen } }
                }
                    .multilineTextAlignment(.center).padding(20)
            }
            .background(Color(uiColor: .systemBackground))
            .safeAreaInset(edge: .top) {
                HStack(spacing: 10) {
                    Text("QuickDrop").font(.largeTitle.bold()).minimumScaleFactor(0.7).lineLimit(1)
                    Spacer()
                    if atHome {
                        let paused = model.availability.paused
                        Button {
                            if paused { model.start() } else { model.stop() }
                        } label: {
                            Image(systemName: paused ? "play.fill" : "pause.fill")
                                .frame(width: 44, height: 44).background(.primary.opacity(0.1), in: Circle())
                        }.accessibilityLabel(paused ? "Resume sharing" : "Pause sharing")
                        Button { options = true } label: {
                            Image(systemName: "ellipsis").frame(width: 44, height: 44)
                                .background(.primary.opacity(0.1), in: Circle())
                        }.accessibilityLabel("Paired devices")
                    }
                }.padding(.horizontal, 20).padding(.vertical, 8).background(.background)
            }
            .safeAreaInset(edge: .bottom) {
                if atHome && model.receiver != nil {
                    Text("Keep QuickDrop open to receive files.").font(.footnote)
                        .foregroundStyle(.secondary).padding(.vertical, 12)
                }
            }
            .tint(.primary)
        }
        .confirmationDialog("Stop this transfer?", isPresented: $stopping, titleVisibility: .visible) {
            Button("Stop transfer", role: .destructive) {
                if let grant = stoppingGrant { model.stopReceiving(grant) }
                else { model.cancelOutgoing() }
            }
            Button("Keep transferring", role: .cancel) {}
        } message: { Text("Files already saved will stay on the receiving device.") }
        .sheet(isPresented: $scanning) {
            NavigationStack {
                QRScanner { value in
                    scanning = false

                    guard !value.isEmpty else {
                        message = "Camera unavailable. Check camera access in Settings."; return
                    }
                    guard let peer = QRScanner.peer(value), peer.fingerprint != model.receiver?.fingerprint else {
                        message = "Use a QuickDrop QR code from another device."; return
                    }
                    scanned = peer
                    model.recognize([peer])
                }
                .navigationTitle("Scan Mac QR code").navigationBarTitleDisplayMode(.inline)
                .toolbar { Button("Cancel") { scanning = false } }
            }
        }
        .onAppear {
            macs.serviceType = "_quickdrop._tcp."
            model.observeAvailability()
            if !model.availability.paused { model.start() }
            syncBrowser()
        }
        .onChange(of: phase) { _, value in
            if value == .background { model.setBackground(true) }
            if value == .active { model.setBackground(false) }
        }
        .onChange(of: keepAwake, initial: true) { _, keepAwake in
            UIApplication.shared.isIdleTimerDisabled = keepAwake
        }
        .onChange(of: model.receiver?.fingerprint) { syncBrowser() }
        .onChange(of: peers) { model.recognize(peers) }
        .onChange(of: model.trustedDevices) {
            model.recognize(peers)
            if let selected = clipboard.peer, !model.trustedDevices.contains(where: { $0.id == selected }) {
                clipboard.select(nil)
            }
        }
        .task(id: clipboardRoute) {
            guard let route = clipboardRoute, let id = clipboard.peer, let identity = model.signingIdentity else { return }
            model.recognize([route])
            await clipboard.sync(route, peerID: id, identity: identity, store: model.trustStore)
        }
        .onChange(of: model.sending) { if !model.sending { clearFiles() } }
        .onChange(of: model.incoming.first?.id) { options = false; scanning = false }
        .onChange(of: model.comparisons.first?.id) { options = false; scanning = false }
    }

    var body: some View {
        content
        .sheet(isPresented: $options) { settings.presentationDetents([.medium, .large]) }
        .sheet(isPresented: $sources, onDismiss: presentSource) {
            VStack(alignment: .leading, spacing: 16) {
                Text("Send to " + (target.flatMap { model.verifiedName(for: $0) } ?? "device")).font(.title3.bold())
                Button { nextSource = .photos; sources = false } label: { option("Photos and videos", "photo.on.rectangle") }
                Button { nextSource = .files; sources = false } label: { option("Browse files", "folder") }
            }.padding(24).tint(.primary).presentationDetents([.height(250), .medium]).presentationDragIndicator(.visible)
        }
        .fileImporter(isPresented: $browse, allowedContentTypes: [.data], allowsMultipleSelection: true) {
            do { files = try $0.get() } catch { message = error.localizedDescription }
        }
        .photosPicker(isPresented: $photos, selection: $selection, matching: .any(of: [.images, .videos]), preferredItemEncoding: .current)
        .onChange(of: selection) {
            guard !selection.isEmpty else { return }
            let items = selection
            selection = []
            loading = true
            Task {
                defer { loading = false }
                do {
                    for item in items {
                        guard let file = try await item.loadTransferable(type: MediaFile.self) else { throw CocoaError(.fileReadUnknown) }
                        media.append(file.url)
                    }
                    files = media
                } catch { clearFiles(); message = error.localizedDescription }
            }
        }
    }

    private var atHome: Bool {
        model.comparisons.isEmpty && model.incoming.isEmpty && model.receiving == nil &&
        !model.sending && !model.pairing && !model.hasUnfinishedBatch && model.sendStatus.isEmpty &&
        message == nil && model.pairingResult == nil && model.receipt == nil && model.receiveIssue == nil &&
        model.lastSaved == nil && !loading && files.isEmpty && model.qr == nil
    }

    private func card<Content: View>(@ViewBuilder content: () -> Content) -> some View {
        VStack(spacing: 18, content: content).padding(18).frame(maxWidth: .infinity)
            .background(Color.primary.opacity(0.065), in: RoundedRectangle(cornerRadius: 22))
    }

    private func option(_ text: String, _ icon: String) -> some View {
        HStack(spacing: 14) {
            Image(systemName: icon).frame(width: 30)
            Text(text).font(.headline)
            Spacer()
            Image(systemName: "chevron.right").font(.footnote).foregroundStyle(.secondary)
        }.padding(16).background(.primary.opacity(0.06), in: RoundedRectangle(cornerRadius: 16))
    }

    private func glyph(_ symbol: String) -> some View {
        Image(systemName: symbol).font(.system(size: 23, weight: .medium))
            .frame(width: 54, height: 54).background(.primary.opacity(0.07), in: Circle())
    }

    private func fileRow(_ name: String, detail: String = "") -> some View {
        HStack {
            let ext = (name as NSString).pathExtension.lowercased()
            Image(systemName: ["jpg", "jpeg", "heic", "png", "webp"].contains(ext) ? "photo" : "doc")
                .foregroundStyle(.secondary)
            Text(name).lineLimit(2).truncationMode(.middle).multilineTextAlignment(.leading)
            Spacer()
            Text(detail).foregroundStyle(.secondary)
        }.font(.subheadline)
    }

    private func syncBrowser() {
        if model.receiver == nil { macs.stop() } else { macs.start() }
    }

    private func clearFiles() {
        for url in media { try? FileManager.default.removeItem(at: url) }
        media = []
        sizes = []
        files = []
        target = nil
    }

    private func action(_ label: String, perform: @escaping () -> Void) -> some View {
        Button(action: perform) {
            Text(label).font(.headline).frame(maxWidth: .infinity).padding(.vertical, 16)
                .foregroundStyle(Color(uiColor: .systemBackground)).background(.primary, in: Capsule())
        }.buttonStyle(.plain)
    }

    private func title(_ text: String) -> some View {
        Text(text).font(.title2.bold())
    }

    private func size(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }

    @ViewBuilder private var screen: some View {
        if let check = model.comparisons.first {
            glyph("lock.shield")
            title(check.name)
            if check.name.hasSuffix("(identity changed)") {
                Text("Only continue if you expected this device’s identity to change.").font(.headline)
            }
            Text("Compare every group on both screens. Only continue if they match.")
            let groups = check.code.split(separator: " ")
            let code = groups.count == 8 ? groups.prefix(4).joined(separator: " ") + "\n" + groups.suffix(4).joined(separator: " ") : check.code
            Text(code).font(.headline.monospaced()).minimumScaleFactor(0.65)
                .padding(14).frame(maxWidth: .infinity).background(.background, in: RoundedRectangle(cornerRadius: 14))
            action("Codes match") { check.decision.resolve("accepted") }
            Button("Codes differ") { check.decision.resolve("declined") }
        } else if let request = model.incoming.first {
            title("Receive from " + request.sender + "?")
            ForEach(request.manifest.files, id: \.fileId) { file in
                fileRow(file.basename, detail: size(file.size))
            }
            Text("Save to Files → On My iPhone → QuickDrop").foregroundStyle(.secondary)
            action("Accept · " + size(request.manifest.total)) { request.decision.resolve("accepted") }
            Button("Decline") { request.decision.resolve("declined") }
        } else if let progress = model.receiving {
            title("Receiving from " + progress.sender)
            ProgressView(value: Double(progress.bytes), total: Double(max(1, progress.total)))
            Text(size(progress.bytes) + " of " + size(progress.total))
            Button("Cancel") { stoppingGrant = progress.grantId; stopping = true }
        } else if model.pairing {
            ProgressView("Verifying " + (model.pairingName ?? "device"))
            Button("Cancel") { model.cancelPairing() }
        } else if model.sending {
            title(model.transferDevice)
            ProgressView(value: model.byteProgress)
            Text(model.sendStatus)
            Text(model.progressDetail)
            Button("Cancel") { stoppingGrant = nil; stopping = true }
        } else if model.hasUnfinishedBatch || !model.sendStatus.isEmpty {
            title(model.sendStatus)
            if let batch = model.outgoingBatch, !batch.complete {
                let count = batch.files.filter { batch.receipts[$0.fileId] == nil }.count
                Text(count == 1 ? "1 file unconfirmed" : "\(count) files unconfirmed").font(.headline)
                Text("Unconfirmed files may already be saved. Sending again may create duplicates.")
            }
            action("Done") { model.abandonOutgoing(); model.sendStatus = "" }
        } else if let result = message ?? model.pairingResult ?? model.receipt ?? model.receiveIssue?.title {
            glyph(result.hasPrefix("Paired with") || result.hasPrefix("Sent to") ? "checkmark" : "exclamationmark")
            title(result)
            if let issue = model.receiveIssue { Text(issue.detail.replacingOccurrences(of: "Downloads", with: "Files")) }
            action("Done") { message = nil; model.pairingResult = nil; model.receipt = nil; model.receiveIssue = nil }
        } else if let saved = model.lastSaved {
            glyph("checkmark")
            title("Saved to Files")
            Text(saved.lastPathComponent)
            ShareLink(item: saved)
            action("Done") { model.dismissSaved() }
        } else if loading {
            ProgressView("Preparing files…")
        } else if let target, !files.isEmpty {
            review(target)
        } else if let qr = model.qr {
            title("Scan with QuickDrop on Android")
            Image(uiImage: qr.image).interpolation(.none).resizable().scaledToFit().padding().background(.white)
            action("Done") { model.qr = nil }
        }
    }

    private func review(_ peer: NearbyPhones.Phone) -> some View {
        let problem = TransferManifest.selectionFailure(sizes)
        let count = files.count == 1 ? "1 file" : "\(files.count) files"
        let known = sizes.compactMap { $0 }
        let total = problem == nil && known.count == files.count ? " · " + size(known.reduce(0) { $0 + Int64($1) }) : ""
        return VStack(spacing: 16) {
            HStack {
                VStack(alignment: .leading, spacing: 4) {
                    Text(model.verifiedName(for: peer) ?? peer.id).font(.headline)
                    if model.verifiedName(for: peer) != nil {
                        Label("Verified", systemImage: "checkmark.seal.fill").font(.subheadline).foregroundStyle(.blue)
                    }
                }.multilineTextAlignment(.leading)
                Spacer()
                if problem == nil {
                    Button("Send " + count) {
                        guard model.receiver != nil, model.verifiedName(for: peer) != nil else {
                            clearFiles(); message = "Reconnect and verify this device first."; return
                        }
                        model.sendVerified(files, to: peer)
                    }.font(.headline).buttonStyle(.borderedProminent).buttonBorderShape(.capsule).tint(Color.primary)
                        .foregroundStyle(Color(uiColor: .systemBackground)).controlSize(.large)
                        .disabled(sizes.count != files.count)
                }
            }
            if let problem { Text(problem.localizedDescription) }
            HStack {
                Button("Cancel") { clearFiles() }
                Spacer()
                Button("Change selection") { clearFiles(); target = peer; sources = true }
            }.frame(minHeight: 44)
            Divider()
            if files.count == 1, let first = files.first {
                fileRow(first.lastPathComponent, detail: known.first.map { size(Int64($0)) } ?? "")
            } else {
                DisclosureGroup(count + total) {
                    ScrollView {
                        LazyVStack(spacing: 16) {
                            ForEach(files.indices, id: \.self) { index in
                                let bytes = sizes.indices.contains(index) ? sizes[index] : nil
                                fileRow(files[index].lastPathComponent, detail: bytes.map { size(Int64($0)) } ?? "")
                            }
                        }.padding(.vertical, 12)
                    }.frame(height: min(240, CGFloat(files.count) * 48))
                }.id(files)
            }
        }.task(id: files) {
            let selection = files
            let result = await Task.detached(priority: .utility) { selection.map(TransferManifest.fileSize) }.value
            if !Task.isCancelled { sizes = result }
        }
    }

    @ViewBuilder private var nearby: some View {
        if model.receiver == nil {
            card {
                glyph(model.availability.paused ? "pause" : "wifi.exclamationmark")
                title(model.availability.paused ? "Sharing paused" : "Connecting…")
                Text(model.status).foregroundStyle(.secondary)
                action(model.availability.paused ? "Resume" : "Try again") { model.start() }
            }
        } else {
            if peers.isEmpty {
                let searching = phones.searching || macs.searching
                ZStack {
                    ForEach(1...3, id: \.self) { step in
                        Circle().stroke(.primary.opacity(0.23 / Double(step)), lineWidth: 1)
                            .frame(width: CGFloat(52 + step * 34))
                    }
                    glyph("antenna.radiowaves.left.and.right").symbolEffect(.pulse, isActive: searching)
                }.padding(.top, 32)
                title(searching ? "Looking for devices…" : "No devices found")
                Text("Open QuickDrop on both devices and connect to the same Wi-Fi.")
                    .font(.subheadline).foregroundStyle(.secondary)
                Button(action: refresh) {
                    Text(searching ? "Refresh" : "Search again").font(.headline)
                        .frame(maxWidth: .infinity, minHeight: 48).overlay(Capsule().stroke(.primary.opacity(0.35)))
                }
            } else {
                HStack {
                    Text("Nearby devices").font(.headline)
                    Spacer()
                    Button(action: refresh) {
                        Image(systemName: "arrow.clockwise").frame(width: 42, height: 42)
                            .background(.primary.opacity(0.06), in: Circle())
                    }.accessibilityLabel("Refresh nearby devices")
                }
                card {
                    ForEach(peers, id: \.fingerprint) { peer in
                        let name = model.verifiedName(for: peer)
                        let single = peers.count == 1
                        if peer != peers.first { Divider() }
                        HStack(spacing: 14) {
                            glyph(phones.phones.contains(peer) ? "iphone" : "laptopcomputer")
                            VStack(alignment: .leading, spacing: 5) {
                                Text(name ?? peer.id).font(.headline).lineLimit(2)
                                if name != nil {
                                    Label("Verified", systemImage: "checkmark.seal.fill").foregroundStyle(.blue).font(.subheadline)
                                } else { Text("New device").foregroundStyle(.secondary).font(.subheadline) }
                            }.multilineTextAlignment(.leading)
                            Spacer()
                            if !single { peerAction(peer).frame(width: 78) }
                        }
                        if single { peerAction(peer) }
                    }
                }
            }
            Button {
                if QRScanner.available { scanning = true }
                else { message = "Camera unavailable. Enable camera access in Settings or use nearby discovery." }
            } label: { option("Scan Mac QR code", "qrcode.viewfinder") }
            Button("Show QR code for Android", systemImage: "qrcode") {
                model.showReceiverQR()
                if model.qr == nil { message = "Connect to Wi-Fi to show a QR code." }
            }.font(.subheadline.weight(.semibold))
        }
    }

    private func refresh() {
        scanned = nil
        phones.stop(); macs.stop()
        phones.start(); macs.start()
    }

    private func peerAction(_ peer: NearbyPhones.Phone) -> some View {
        let known = model.verifiedName(for: peer) != nil
        return action(known ? "Send" : "Pair") {
            if known { target = peer; sources = true }
            else { model.verifyIdentity(of: peer) }
        }
    }

    private var settings: some View {
        NavigationStack {
            List {
                ForEach(model.trustedDevices) { peer in
                    Section {
                        DisclosureGroup {
                            Button("Forget device…", role: .destructive) { forgetting = peer }
                                .buttonStyle(.borderless).padding(.vertical, 8)
                        } label: {
                            VStack(alignment: .leading, spacing: 5) {
                                Text(peer.displayName).font(.headline)
                                Label("Verified", systemImage: "checkmark.seal.fill")
                                    .foregroundStyle(.blue).font(.subheadline)
                            }.padding(.vertical, 6)
                        }
                        if !phones.phones.contains(where: { route in
                            model.trustStore.key(forTLSPin: route.fingerprint) == peer.publicKey
                        }) {
                            Toggle("Clipboard Sync", isOn: Binding(get: { clipboard.peer == peer.id },
                                set: { clipboard.select($0 ? peer.id : nil) })).tint(.green)
                        }
                    }
                }
            }
            .overlay { if model.trustedDevices.isEmpty { ContentUnavailableView("No paired devices", systemImage: "iphone") } }
            .navigationTitle("Paired devices").navigationBarTitleDisplayMode(.inline)
            .toolbar { Button("Close", systemImage: "xmark") { options = false } }
            .alert("Forget this device?", isPresented: Binding(get: { forgetting != nil }, set: { if !$0 { forgetting = nil } }), presenting: forgetting) { peer in
                Button("Forget", role: .destructive) { model.forgetDevice(peer.id) }
                Button("Cancel", role: .cancel) {}
            } message: { Text("You’ll need to verify " + $0.displayName + " again.") }
        }
    }
}

import VisionKit
import AVFoundation

private struct QRScanner: UIViewControllerRepresentable {
    let result: (String) -> Void
    static var available: Bool {
        DataScannerViewController.isSupported && DataScannerViewController.isAvailable
    }

    static func peer(_ text: String) -> NearbyPhones.Phone? {
        guard text.utf8.count <= 2048, let link = URLComponents(string: text),
              link.scheme == "quickdrop", link.host == "pair", let items = link.queryItems,
              Set(items.map(\.name)).count == items.count else { return nil }
        func field(_ key: String) -> String? { items.first { $0.name == key }?.value }
        guard let host = field("host"), let pin = field("id"), pin.count == 64,
              pin.allSatisfy({ $0.isASCII && $0.isHexDigit }),
              let name = field("name"), !name.isEmpty, name.utf8.count <= 128 else { return nil }
        let ip = host.split(separator: ".").compactMap { UInt8($0) }
        guard ip.count == 4, ip.map(String.init).joined(separator: ".") == host,
              ip[0] == 10 || ip[0] == 192 && ip[1] == 168 || ip[0] == 172 && (16...31).contains(ip[1]) ||
              ip[0] == 169 && ip[1] == 254, let url = URL(string: "https://\(host):8765") else { return nil }
        return .init(id: name, endpoint: url, fingerprint: pin.lowercased(), proof: field("proof"), localIPv4: true)
    }

    @MainActor final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        let result: (String) -> Void
        var finished = false
        init(result: @escaping (String) -> Void) { self.result = result }
        func dataScanner(_ scanner: DataScannerViewController, didAdd items: [RecognizedItem], allItems: [RecognizedItem]) {
            guard !finished, case .barcode(let code) = items.first, let text = code.payloadStringValue else { return }
            finished = true
            scanner.stopScanning()
            result(text)
        }
    }

    func makeCoordinator() -> Coordinator { Coordinator(result: result) }
    func makeUIViewController(context: Context) -> DataScannerViewController {
        let scanner = DataScannerViewController(recognizedDataTypes: [.barcode(symbologies: [.qr])], recognizesMultipleItems: false)
        scanner.delegate = context.coordinator
        Task { @MainActor [weak scanner] in
            guard await AVCaptureDevice.requestAccess(for: .video) else { result(""); return }
            do { try scanner?.startScanning() } catch { result("") }
        }
        return scanner
    }
    func updateUIViewController(_ controller: DataScannerViewController, context: Context) {}
    static func dismantleUIViewController(_ controller: DataScannerViewController, coordinator: Coordinator) {
        controller.stopScanning()
    }
}
