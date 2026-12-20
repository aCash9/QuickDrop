import Foundation
import Network

@MainActor
final class NearbyPhones: NSObject, ObservableObject, @preconcurrency NetServiceBrowserDelegate, @preconcurrency NetServiceDelegate {
    struct Phone: Identifiable, Equatable {
        let id: String
        let endpoint: URL
        let fingerprint: String
        var proof: String? = nil
        var localIPv4 = false
    }

    @Published private(set) var phones: [Phone] = []
    @Published private(set) var searching = false
    var announcement: Data?
    private var browser: NetServiceBrowser?
    private var services: [String: NetService] = [:]
    private var candidates: [String: [Phone]] = [:]
    private var checks: Task<Void, Never>?
    private var browserRetry: Task<Void, Never>?
    private var searchTimeout: Task<Void, Never>?
    private var resolutionRetries: [String: Int] = [:]
    private var retryTasks: [String: Task<Void, Never>] = [:]

    #if os(macOS)
    private var alternate: NearbyPhones?
    #endif
    var serviceType = "_quickdrop-phone._tcp."

    func start() {
        guard browser == nil else { return }
        searching = true
        searchTimeout = Task { [weak self] in
            try? await Task.sleep(for: .seconds(4))
            if !Task.isCancelled { self?.searching = false }
        }
        let browser = NetServiceBrowser()
        self.browser = browser
        browser.delegate = self
        browser.searchForServices(ofType: serviceType, inDomain: "local.")
        #if os(macOS)
        // iPhone also publishes on its NWListener. Use it if the phone service is missing.
        if serviceType == "_quickdrop-phone._tcp." {
            let alternate = NearbyPhones()
            alternate.serviceType = "_quickdrop._tcp."
            self.alternate = alternate
            alternate.start()
        }
        #endif
        checks = Task { [weak self] in
            while !Task.isCancelled {
                guard let self else { return }
                let snapshot = self.candidates.sorted { $0.key.localizedStandardCompare($1.key) == .orderedAscending }
                var online: [Phone] = []
                for (id, routes) in snapshot {
                    for phone in routes {
                        guard !Task.isCancelled else { return }
                        var reachable = await Self.isReachable(phone.endpoint)
                        if !reachable && self.phones.contains(phone) {
                            try? await Task.sleep(for: .milliseconds(500))
                            guard !Task.isCancelled else { return }
                            reachable = await Self.isReachable(phone.endpoint)
                        }
                        guard self.candidates[id] == routes else { break }
                        guard reachable else { continue }
                        online.append(phone)
                        if !Task.isCancelled, phone.localIPv4, phone.proof != nil, phone.endpoint.port == 8765,
                           let body = self.announcement {
                            let client = PhoneUpload(endpoint: phone.endpoint, pin: phone.fingerprint)
                            defer { client.close() }
                            _ = try? await client.trustRequest("nearby", body: body)
                        }
                        break
                    }
                }
                guard !Task.isCancelled else { return }
                online.removeAll { self.candidates[$0.id]?.contains($0) != true }
                #if os(macOS)
                for phone in self.alternate?.phones ?? [] where !online.contains(where: { $0.fingerprint == phone.fingerprint }) {
                    online.append(phone)
                }
                #endif
                if self.phones != online { self.phones = online }
                if !online.isEmpty { self.searching = false }
                try? await Task.sleep(for: snapshot.isEmpty ? .seconds(1) : .seconds(10))
            }
        }
    }

    func stop() {
        #if os(macOS)
        alternate?.stop()
        alternate = nil
        #endif
        browserRetry?.cancel(); browserRetry = nil
        retryTasks.values.forEach { $0.cancel() }
        retryTasks.removeAll(); resolutionRetries.removeAll()
        searchTimeout?.cancel()
        searchTimeout = nil
        searching = false
        checks?.cancel()
        checks = nil
        browser?.stop()
        browser = nil
        services.values.forEach { $0.stopMonitoring(); $0.stop() }
        services.removeAll()
        candidates.removeAll()
        phones.removeAll()
    }

    private nonisolated static func isReachable(_ endpoint: URL) async -> Bool {
        guard let host = endpoint.host, let port = endpoint.port, let rawPort = UInt16(exactly: port),
              let networkPort = NWEndpoint.Port(rawValue: rawPort) else { return false }
        return await withCheckedContinuation { continuation in
            let queue = DispatchQueue(label: "QuickDrop.peer-check")
            let connection = NWConnection(host: NWEndpoint.Host(host), port: networkPort, using: .tcp)
            let finish: @Sendable (Bool) -> Void = { reachable in
                guard connection.stateUpdateHandler != nil else { return }
                connection.stateUpdateHandler = nil
                connection.cancel()
                continuation.resume(returning: reachable)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready: finish(true)
                case .failed, .cancelled: finish(false)
                default: break
                }
            }
            connection.start(queue: queue)
            queue.asyncAfter(deadline: .now() + .seconds(1)) { finish(false) }
        }
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didNotSearch errorDict: [String: NSNumber]) {
        guard self.browser === browser else { return }
        browserRetry?.cancel()
        browserRetry = Task { [weak self, weak browser] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, let self, let browser, self.browser === browser else { return }
            self.stop(); self.start()
        }
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didFind service: NetService, moreComing: Bool) {
        guard self.browser === browser else { return }
        services[service.name] = service
        service.delegate = self
        service.startMonitoring()
        service.resolve(withTimeout: 7)
    }

    func netServiceBrowser(_ browser: NetServiceBrowser, didRemove service: NetService, moreComing: Bool) {
        guard self.browser === browser else { return }
        retryTasks.removeValue(forKey: service.name)?.cancel()
        resolutionRetries.removeValue(forKey: service.name)
        if let removed = services.removeValue(forKey: service.name) {
            removed.stopMonitoring()
            removed.stop()
        }
        let name = service.name
        Task { [weak self, weak browser] in
            try? await Task.sleep(for: .milliseconds(1500))
            guard let self, let browser, self.browser === browser, self.services[name] == nil else { return }
            self.candidates.removeValue(forKey: name)
            self.phones.removeAll { $0.id == name }
        }
    }

    func netService(_ sender: NetService, didNotResolve errorDict: [String: NSNumber]) {
        scheduleResolution(sender)
    }

    private func scheduleResolution(_ service: NetService) {
        guard services[service.name] === service, (resolutionRetries[service.name] ?? 0) < 3 else { return }
        resolutionRetries[service.name, default: 0] += 1
        retryTasks[service.name]?.cancel()
        retryTasks[service.name] = Task { [weak self, weak service] in
            try? await Task.sleep(for: .seconds(2))
            guard !Task.isCancelled, let self, let service, self.services[service.name] === service else { return }
            service.resolve(withTimeout: 7)
        }
    }

    func netServiceDidResolveAddress(_ sender: NetService) {
        updateCandidate(sender, txt: sender.txtRecordData())
    }

    func netService(_ sender: NetService, didUpdateTXTRecord data: Data) {
        updateCandidate(sender, txt: data)
    }

    // A USB-connected iPhone can advertise link-local IPv4 before its Wi-Fi address.
    nonisolated static func routeHosts(_ addresses: [String], hostname: String) -> [String] {
        let lan = addresses.filter { !$0.hasPrefix("169.254.") }
        let linkLocal = addresses.filter { $0.hasPrefix("169.254.") }
        var seen = Set<String>()
        return (lan + [hostname] + linkLocal).filter { seen.insert($0).inserted }
    }

    private func updateCandidate(_ sender: NetService, txt: Data?) {
        guard services[sender.name] === sender else { return }
        guard let hostname = sender.hostName, sender.port > 0 else { scheduleResolution(sender); return }
        var components = URLComponents()
        components.scheme = "https"
        let ipv4 = sender.addresses?.compactMap { data in
            data.withUnsafeBytes { raw -> String? in
                guard raw.count >= MemoryLayout<sockaddr_in>.size, let base = raw.baseAddress else { return nil }
                let address = base.assumingMemoryBound(to: sockaddr.self)
                guard address.pointee.sa_family == AF_INET else { return nil }
                var buffer = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                guard getnameinfo(address, socklen_t(raw.count), &buffer, socklen_t(buffer.count),
                                  nil, 0, NI_NUMERICHOST) == 0 else { return nil }
                return String(cString: buffer)
            }
        } ?? []
        components.port = sender.port
        guard let txt,
              let data = NetService.dictionary(fromTXTRecord: txt)["id"],
              let pin = String(data: data, encoding: .ascii),
              pin.range(of: "^[a-f0-9]{64}$", options: .regularExpression) != nil else { scheduleResolution(sender); return }
        #if os(macOS)
        if serviceType == "_quickdrop._tcp." && NetService.dictionary(fromTXTRecord: txt)["platform"] != Data("ios".utf8) {
            candidates.removeValue(forKey: sender.name)
            return
        }
        #endif
        resolutionRetries.removeValue(forKey: sender.name)
        retryTasks.removeValue(forKey: sender.name)?.cancel()
        let proof = NetService.dictionary(fromTXTRecord: txt)["proof"].flatMap { String(data: $0, encoding: .ascii) }
        candidates[sender.name] = Self.routeHosts(ipv4, hostname: hostname).compactMap { host in
            components.host = host
            guard let endpoint = components.url else { return nil }
            let octets = host.split(separator: ".").compactMap { Int($0) }
            let local = ipv4.contains(host) && octets.count == 4 && (octets[0] == 10 ||
                (octets[0] == 192 && octets[1] == 168) || (octets[0] == 172 && (16...31).contains(octets[1])) ||
                (octets[0] == 169 && octets[1] == 254))
            return Phone(id: sender.name, endpoint: endpoint, fingerprint: pin, proof: proof, localIPv4: local)
        }
    }
}
