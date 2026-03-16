import Foundation
import Network
import NetworkExtension
import XunKernel

final class PacketTunnelProvider: NEPacketTunnelProvider {
    private var kernel: KernelHandle?
    private var activeConfiguration: TunnelConfiguration?
    private var proxyListener: NWListener?
    private let proxyQueue = DispatchQueue(label: "com.gongxun.Xun.http-proxy")
    private let localHTTPProxyPort: UInt16 = 9080

    override func startTunnel(options: [String: NSObject]?, completionHandler: @escaping (Error?) -> Void) {
        updateStatus(
            vpnState: "starting",
            kernelState: kernel?.currentState.rawValue ?? "idle",
            diagnostic: "startTunnel invoked",
            appendLog: "startTunnel invoked"
        )
        do {
            let configuration = try TunnelConfigurationStore.load()
            var kernelConfig = configuration.kernel
            if let scenarioID = options?["scenarioID"] as? NSString {
                kernelConfig.scenarioID = scenarioID as String
            }
            updateStatus(
                diagnostic: "configuration loaded",
                appendLog: "loaded configuration for node=\(configuration.selectedNodeName) mode=\(configuration.connectionMode.rawValue)"
            )

            let kernel = KernelHandle.create(config: kernelConfig)
            kernel.setEventHandler { event in
                switch event {
                case let .stateChanged(state):
                    NSLog("XunKernel state changed: %@", state.rawValue)
                    self.updateStatus(
                        kernelState: state.rawValue,
                        diagnostic: "kernel state changed to \(state.rawValue)",
                        appendLog: "kernel state changed to \(state.rawValue)",
                        clearLastError: state == .running
                    )
                case let .error(error):
                    NSLog("XunKernel reported an error: %@", error.localizedDescription)
                    self.updateStatus(
                        vpnState: "failed",
                        kernelState: "failed",
                        lastError: error.localizedDescription,
                        diagnostic: "kernel emitted error",
                        appendLog: "kernel error: \(error.localizedDescription)"
                    )
                }
            }

            try kernel.start()
            self.kernel = kernel
            self.activeConfiguration = configuration
            updateStatus(
                diagnostic: "kernel.start completed",
                appendLog: "kernel.start completed"
            )
            let settings = makeNetworkSettings(configuration: configuration)
            updateStatus(
                diagnostic: "calling setTunnelNetworkSettings",
                appendLog: "calling setTunnelNetworkSettings"
            )
            setTunnelNetworkSettings(settings) { [weak self] error in
                self?.updateStatus(
                    appendLog: error == nil
                        ? "setTunnelNetworkSettings completion success"
                        : "setTunnelNetworkSettings completion error"
                )
                if let error {
                    self?.updateStatus(
                        appendLog: "stopping kernel because setTunnelNetworkSettings failed"
                    )
                    self?.stopHTTPProxy()
                    try? self?.kernel?.stop()
                    self?.kernel = nil
                    self?.activeConfiguration = nil
                    self?.updateStatus(
                        vpnState: "disconnected",
                        kernelState: "stopped",
                        lastError: error.localizedDescription,
                        diagnostic: "setTunnelNetworkSettings failed",
                        appendLog: "setTunnelNetworkSettings failed: \(error.localizedDescription)"
                    )
                    completionHandler(error)
                    return
                }
                do {
                    try self?.startHTTPProxyIfNeeded(configuration: configuration)
                    self?.updateStatus(
                        vpnState: "connected",
                        kernelState: kernel.currentState.rawValue,
                        diagnostic: "network settings applied",
                        appendLog: "network settings applied",
                        clearLastError: true
                    )
                    self?.updateStatus(
                        diagnostic: "http proxy ready",
                        appendLog: "http proxy ready at \(configuration.network.tunnelAddress):\(self?.localHTTPProxyPort ?? 0)"
                    )
                    completionHandler(nil)
                } catch {
                    self?.updateStatus(
                        appendLog: "stopping kernel because proxy startup failed"
                    )
                    self?.stopHTTPProxy()
                    try? self?.kernel?.stop()
                    self?.kernel = nil
                    self?.activeConfiguration = nil
                    self?.updateStatus(
                        vpnState: "failed",
                        kernelState: "failed",
                        lastError: error.localizedDescription,
                        diagnostic: "proxy startup failed after network settings",
                        appendLog: "proxy startup failed: \(error.localizedDescription)"
                    )
                    completionHandler(error)
                }
            }
        } catch {
            stopHTTPProxy()
            kernel = nil
            activeConfiguration = nil
            updateStatus(
                vpnState: "failed",
                kernelState: "failed",
                lastError: error.localizedDescription,
                diagnostic: "startTunnel threw before completion",
                appendLog: "startTunnel threw: \(error.localizedDescription)"
            )
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason, completionHandler: @escaping () -> Void) {
        updateStatus(
            appendLog: "stopTunnel entered reason=\(describeStopReason(reason))"
        )
        stopHTTPProxy()
        do {
            updateStatus(
                appendLog: "stopTunnel calling kernel.stop()"
            )
            try kernel?.stop()
        } catch {
            NSLog("Failed stopping XunKernel: %@", error.localizedDescription)
            updateStatus(
                lastError: error.localizedDescription,
                appendLog: "stopTunnel kernel.stop() failed: \(error.localizedDescription)"
            )
        }

        kernel = nil
        activeConfiguration = nil
        let preservedError = (try? TunnelRuntimeStatusStore.load().lastError) ?? ""
        updateStatus(
            vpnState: "disconnected",
            kernelState: "stopped",
            lastError: preservedError,
            diagnostic: "stopTunnel reason=\(describeStopReason(reason))",
            appendLog: "stopTunnel reason=\(describeStopReason(reason))"
        )
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data, completionHandler: ((Data?) -> Void)?) {
        guard let completionHandler else {
            return
        }

        let payload: [String: String] = [
            "state": kernel?.currentState.rawValue ?? KernelState.idle.rawValue,
            "configurationURL": (try? TunnelConfigurationStore.configurationURL().path) ?? "",
            "lastError": (try? TunnelRuntimeStatusStore.load().lastError) ?? "",
            "diagnostic": (try? TunnelRuntimeStatusStore.load().diagnostic) ?? "",
        ]
        completionHandler(try? JSONSerialization.data(withJSONObject: payload))
    }

    override func sleep(completionHandler: @escaping () -> Void) {
        do {
            updateStatus(
                appendLog: "sleep calling kernel.stop()"
            )
            stopHTTPProxy()
            try kernel?.stop()
        } catch {
            NSLog("Failed putting XunKernel to sleep: %@", error.localizedDescription)
            updateStatus(
                lastError: error.localizedDescription,
                appendLog: "sleep kernel.stop() failed: \(error.localizedDescription)"
            )
        }
        let preservedError = (try? TunnelRuntimeStatusStore.load().lastError) ?? ""
        updateStatus(
            vpnState: "sleeping",
            kernelState: kernel?.currentState.rawValue ?? "idle",
            lastError: preservedError,
            diagnostic: "provider sleep invoked",
            appendLog: "provider sleep invoked"
        )
        completionHandler()
    }

    override func wake() {
        guard let kernel else {
            updateStatus(
                appendLog: "wake ignored because kernel is nil"
            )
            return
        }

        do {
            updateStatus(
                appendLog: "wake calling kernel.start()"
            )
            try kernel.start()
            if let activeConfiguration {
                try startHTTPProxyIfNeeded(configuration: activeConfiguration)
            }
            updateStatus(
                vpnState: "connected",
                kernelState: kernel.currentState.rawValue,
                diagnostic: "provider wake restarted kernel",
                appendLog: "provider wake restarted kernel",
                clearLastError: true
            )
        } catch {
            NSLog("Failed waking XunKernel: %@", error.localizedDescription)
            updateStatus(
                vpnState: "failed",
                kernelState: "failed",
                lastError: error.localizedDescription,
                diagnostic: "provider wake failed",
                appendLog: "provider wake failed: \(error.localizedDescription)"
            )
        }
    }

    private func startHTTPProxyIfNeeded(configuration: TunnelConfiguration) throws {
        guard proxyListener == nil else {
            return
        }
        guard let port = NWEndpoint.Port(rawValue: localHTTPProxyPort) else {
            throw ProxyServerError.invalidPort
        }

        let parameters = NWParameters.tcp
        parameters.allowLocalEndpointReuse = true
        parameters.requiredLocalEndpoint = .hostPort(
            host: NWEndpoint.Host(configuration.network.tunnelAddress),
            port: port
        )

        let listener = try NWListener(using: parameters)
        let listenerState = ListenerStartState()
        listener.stateUpdateHandler = { [weak self] state in
            switch state {
            case .ready:
                self?.updateStatus(appendLog: "proxy listener ready on \(configuration.network.tunnelAddress):\(self?.localHTTPProxyPort ?? 0)")
                listenerState.finish(with: nil)
            case let .failed(error):
                self?.updateStatus(lastError: error.localizedDescription, appendLog: "proxy listener failed: \(error.localizedDescription)")
                listenerState.finish(with: error)
            case .cancelled:
                listenerState.finish(with: ProxyServerError.connectionCancelled)
            default:
                break
            }
        }
        listener.newConnectionHandler = { [weak self] connection in
            self?.handleProxyConnection(connection, configuration: configuration)
        }
        listener.start(queue: proxyQueue)
        proxyListener = listener
        updateStatus(appendLog: "proxy listener starting on \(configuration.network.tunnelAddress):\(localHTTPProxyPort)")
        if let error = listenerState.waitUntilReady(timeout: 2.0) {
            proxyListener = nil
            listener.cancel()
            throw error
        }
    }

    private func stopHTTPProxy() {
        proxyListener?.cancel()
        proxyListener = nil
    }

    private func handleProxyConnection(_ connection: NWConnection, configuration: TunnelConfiguration) {
        Task {
            do {
                try await startAndWaitReady(connection)
                let requestData = try await readHTTPRequestHead(from: connection)
                let request = try parseProxyRequest(from: requestData)
                updateStatus(appendLog: "proxy request \(request.method) \(request.host):\(request.port)")
                let outbound = try await openPacketTunnelConnection(
                    host: request.host,
                    port: request.port,
                    packetAddress: configuration.kernel.listeners.packetAddress
                )
                updateStatus(appendLog: "packet upstream connected \(request.host):\(request.port)")

                switch request.kind {
                case .connect:
                    try await sendData(Data("HTTP/1.1 200 Connection Established\r\nProxy-Agent: XunTunnel\r\n\r\n".utf8), to: connection)
                case let .forwardHTTP(payload):
                    try await sendData(payload, to: outbound)
                }

                try await relayBidirectional(client: connection, outbound: outbound)
            } catch {
                updateStatus(lastError: error.localizedDescription, appendLog: "proxy connection failed: \(error.localizedDescription)")
                connection.cancel()
            }
        }
    }

    private func openPacketTunnelConnection(host: String, port: UInt16, packetAddress: String) async throws -> NWConnection {
        let (listenHost, listenPort) = try parseHostPort(packetAddress)
        guard let endpointPort = NWEndpoint.Port(rawValue: listenPort) else {
            throw ProxyServerError.invalidPort
        }
        let connection = NWConnection(host: .init(listenHost), port: endpointPort, using: .tcp)
        try await startAndWaitReady(connection)

        let family = host.contains(":") ? "ipv6" : "ipv4"
        let header = PacketConnectHeader(protocol: "tcp", host: host, port: port, family: family)
        let encoded = try JSONEncoder().encode(header)
        var payload = encoded
        payload.append(0x0A)
        try await sendData(payload, to: connection)
        let reply = try await readLine(from: connection)
        guard reply == "OK" else {
            throw ProxyServerError.upstreamRejected(reply)
        }
        return connection
    }

    private func startAndWaitReady(_ connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            let startState = ConnectionStartState()
            connection.stateUpdateHandler = { nwState in
                guard startState.takeResumeSlot() else { return }
                switch nwState {
                case .ready:
                    continuation.resume(returning: ())
                case let .failed(error):
                    continuation.resume(throwing: error)
                case .cancelled:
                    continuation.resume(throwing: ProxyServerError.connectionCancelled)
                default:
                    startState.releaseResumeSlot()
                    break
                }
            }
            connection.start(queue: proxyQueue)
        }
    }

    private func readHTTPRequestHead(from connection: NWConnection) async throws -> Data {
        var buffer = Data()
        while !buffer.contains(Data("\r\n\r\n".utf8)) {
            let chunk = try await receiveChunk(from: connection)
            guard !chunk.isEmpty else {
                throw ProxyServerError.badRequest
            }
            buffer.append(chunk)
            if buffer.count > 64 * 1024 {
                throw ProxyServerError.badRequest
            }
        }
        return buffer
    }

    private func readLine(from connection: NWConnection) async throws -> String {
        var data = Data()
        while true {
            let chunk = try await receiveChunk(from: connection)
            guard !chunk.isEmpty else {
                throw ProxyServerError.connectionClosed
            }
            data.append(chunk)
            if let newline = data.firstIndex(of: 0x0A) {
                let line = data[..<newline]
                return String(decoding: line, as: UTF8.self).trimmingCharacters(in: .whitespacesAndNewlines)
            }
            if data.count > 4096 {
                throw ProxyServerError.badRequest
            }
        }
    }

    private func sendData(_ data: Data, to connection: NWConnection) async throws {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Void, Error>) in
            connection.send(content: data, completion: .contentProcessed { error in
                if let error {
                    continuation.resume(throwing: error)
                } else {
                    continuation.resume(returning: ())
                }
            })
        }
    }

    private func receiveChunk(from connection: NWConnection) async throws -> Data {
        try await withCheckedThrowingContinuation { (continuation: CheckedContinuation<Data, Error>) in
            connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
                if let error {
                    continuation.resume(throwing: error)
                    return
                }
                if let data {
                    continuation.resume(returning: data)
                    return
                }
                if isComplete {
                    continuation.resume(returning: Data())
                    return
                }
                continuation.resume(throwing: ProxyServerError.connectionClosed)
            }
        }
    }

    private func relayBidirectional(client: NWConnection, outbound: NWConnection) async throws {
        async let uplink: Void = relay(from: client, to: outbound)
        async let downlink: Void = relay(from: outbound, to: client)
        _ = try await (uplink, downlink)
        client.cancel()
        outbound.cancel()
    }

    private func relay(from source: NWConnection, to destination: NWConnection) async throws {
        while true {
            let chunk = try await receiveChunk(from: source)
            if chunk.isEmpty {
                destination.cancel()
                return
            }
            try await sendData(chunk, to: destination)
        }
    }

    private func parseProxyRequest(from data: Data) throws -> ProxyRequest {
        guard let raw = String(data: data, encoding: .utf8),
              let firstLine = raw.components(separatedBy: "\r\n").first
        else {
            throw ProxyServerError.badRequest
        }

        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else {
            throw ProxyServerError.badRequest
        }

        let method = String(parts[0]).uppercased()
        let target = String(parts[1])
        let version = parts.count >= 3 ? String(parts[2]) : "HTTP/1.1"

        if method == "CONNECT" {
            let hostPort = target.split(separator: ":", maxSplits: 1, omittingEmptySubsequences: false)
            guard hostPort.count == 2, let port = UInt16(hostPort[1]) else {
                throw ProxyServerError.badRequest
            }
            return ProxyRequest(method: method, host: String(hostPort[0]), port: port, kind: .connect)
        }

        guard let url = URL(string: target), let host = url.host else {
            throw ProxyServerError.badRequest
        }

        let port = UInt16(url.port ?? (url.scheme?.lowercased() == "http" ? 80 : 443))
        let path: String = {
            let base = url.path.isEmpty ? "/" : url.path
            if let query = url.query, !query.isEmpty {
                return "\(base)?\(query)"
            }
            return base
        }()

        var rewritten: [String] = []
        let lines = raw.components(separatedBy: "\r\n")
        rewritten.append("\(method) \(path) \(version)")
        for line in lines.dropFirst() {
            if line.isEmpty {
                rewritten.append("")
                continue
            }
            if line.lowercased().hasPrefix("proxy-connection:") {
                continue
            }
            rewritten.append(line)
        }
        if !rewritten.contains(where: { $0.lowercased().hasPrefix("host:") }) {
            rewritten.insert("Host: \(host)", at: 1)
        }
        return ProxyRequest(
            method: method,
            host: host,
            port: port,
            kind: .forwardHTTP(Data(rewritten.joined(separator: "\r\n").utf8))
        )
    }

    private func parseHostPort(_ value: String) throws -> (String, UInt16) {
        guard let separator = value.lastIndex(of: ":"),
              let port = UInt16(value[value.index(after: separator)...])
        else {
            throw ProxyServerError.invalidAddress(value)
        }
        return (String(value[..<separator]), port)
    }

    private func updateStatus(
        vpnState: String? = nil,
        kernelState: String? = nil,
        lastError: String? = nil,
        diagnostic: String? = nil,
        appendLog: String? = nil,
        clearLastError: Bool = false
    ) {
        try? TunnelRuntimeStatusStore.update(
            vpnState: vpnState,
            kernelState: kernelState,
            lastError: lastError,
            diagnostic: diagnostic,
            appendLog: appendLog,
            clearLastError: clearLastError
        )
    }

    private func describeStopReason(_ reason: NEProviderStopReason) -> String {
        switch reason {
        case .none:
            "none"
        case .userInitiated:
            "userInitiated"
        case .providerFailed:
            "providerFailed"
        case .noNetworkAvailable:
            "noNetworkAvailable"
        case .unrecoverableNetworkChange:
            "unrecoverableNetworkChange"
        case .providerDisabled:
            "providerDisabled"
        case .authenticationCanceled:
            "authenticationCanceled"
        case .configurationFailed:
            "configurationFailed"
        case .idleTimeout:
            "idleTimeout"
        case .configurationDisabled:
            "configurationDisabled"
        case .configurationRemoved:
            "configurationRemoved"
        case .superceded:
            "superceded"
        case .userLogout:
            "userLogout"
        case .userSwitch:
            "userSwitch"
        case .connectionFailed:
            "connectionFailed"
        case .sleep:
            "sleep"
        case .appUpdate:
            "appUpdate"
        case .internalError:
            "internalError"
        @unknown default:
            "unknown(\(reason.rawValue))"
        }
    }

    private func makeNetworkSettings(configuration: TunnelConfiguration) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: configuration.network.tunnelRemoteAddress
        )
        settings.mtu = configuration.network.mtu.map(NSNumber.init(value:))

        let ipv4 = NEIPv4Settings(
            addresses: [configuration.network.tunnelAddress],
            subnetMasks: [configuration.network.tunnelSubnetMask]
        )
        // Raw packet bridging from NEPacketTunnelFlow into the kernel is not enabled yet,
        // so do not install the default route. We still need a host route for the local
        // proxy endpoint bound on the tunnel address; otherwise the system cannot reach it.
        ipv4.includedRoutes = [
            NEIPv4Route(
                destinationAddress: configuration.network.tunnelAddress,
                subnetMask: "255.255.255.255"
            )
        ]
        settings.ipv4Settings = ipv4

        if !configuration.network.dnsServers.isEmpty {
            let dns = NEDNSSettings(servers: configuration.network.dnsServers)
            dns.matchDomains = configuration.network.matchDomains
            settings.dnsSettings = dns
        } else {
            settings.dnsSettings = nil
        }

        let proxy = NEProxySettings()
        proxy.excludeSimpleHostnames = false
        proxy.matchDomains = [""]
        let proxyServer = NEProxyServer(address: configuration.network.tunnelAddress, port: Int(localHTTPProxyPort))
        proxy.httpEnabled = true
        proxy.httpServer = proxyServer
        proxy.httpsEnabled = true
        proxy.httpsServer = proxyServer
        proxy.autoProxyConfigurationEnabled = true
        proxy.proxyAutoConfigurationJavaScript =
            "function FindProxyForURL(url, host) { return 'PROXY \(configuration.network.tunnelAddress):\(localHTTPProxyPort); DIRECT'; }"
        settings.proxySettings = proxy

        return settings
    }
}

private final class ConnectionStartState: @unchecked Sendable {
    private let lock = NSLock()
    private var resumed = false

    func takeResumeSlot() -> Bool {
        lock.lock()
        defer { lock.unlock() }
        guard !resumed else {
            return false
        }
        resumed = true
        return true
    }

    func releaseResumeSlot() {
        lock.lock()
        resumed = false
        lock.unlock()
    }
}

private final class ListenerStartState: @unchecked Sendable {
    private let semaphore = DispatchSemaphore(value: 0)
    private let lock = NSLock()
    private var result: Error??

    func finish(with error: Error?) {
        lock.lock()
        defer { lock.unlock() }
        guard result == nil else {
            return
        }
        result = error
        semaphore.signal()
    }

    func waitUntilReady(timeout: TimeInterval) -> Error? {
        let deadline = DispatchTime.now() + timeout
        _ = semaphore.wait(timeout: deadline)
        lock.lock()
        defer { lock.unlock() }
        return result ?? ProxyServerError.listenerStartupTimedOut
    }
}

private struct PacketConnectHeader: Encodable {
    let `protocol`: String
    let host: String
    let port: UInt16
    let family: String
}

private struct ProxyRequest {
    enum Kind {
        case connect
        case forwardHTTP(Data)
    }

    let method: String
    let host: String
    let port: UInt16
    let kind: Kind
}

private enum ProxyServerError: LocalizedError {
    case invalidPort
    case invalidAddress(String)
    case badRequest
    case upstreamRejected(String)
    case connectionCancelled
    case connectionClosed
    case listenerStartupTimedOut

    var errorDescription: String? {
        switch self {
        case .invalidPort:
            return "Invalid local proxy port."
        case let .invalidAddress(value):
            return "Invalid listener address: \(value)"
        case .badRequest:
            return "Malformed proxy request."
        case let .upstreamRejected(message):
            return "Packet upstream rejected request: \(message)"
        case .connectionCancelled:
            return "Connection cancelled."
        case .connectionClosed:
            return "Connection closed."
        case .listenerStartupTimedOut:
            return "Proxy listener startup timed out."
        }
    }
}
