import Dispatch
import Foundation

#if os(iOS)
import XunKernelFFI
#endif

public struct KernelPacket: Sendable, Equatable {
    public let bytes: Data
    public let protocolNumber: UInt32

    public init(bytes: Data, protocolNumber: UInt32) {
        self.bytes = bytes
        self.protocolNumber = protocolNumber
    }
}

public enum KernelState: String, Sendable, Equatable {
    case idle
    case starting
    case running
    case stopping
    case stopped
    case failed
}

public enum KernelEvent: Sendable, Equatable {
    case stateChanged(KernelState)
    case error(KernelError)
}

public enum KernelError: Error, Sendable, Equatable {
    case ffiUnavailable
    case invalidState(expected: KernelState, actual: KernelState)
    case backendFailure(code: Int32, message: String)
}

extension KernelError: LocalizedError {
    public var errorDescription: String? {
        switch self {
        case .ffiUnavailable:
            return "The XunKernel FFI binary is not available for this build. Generate ios/XunKernelPackage/artifacts/apple/XunKernelFFI.xcframework first."
        case let .invalidState(expected, actual):
            return "Kernel is in state \(actual.rawValue); expected \(expected.rawValue)."
        case let .backendFailure(code, message):
            return "Kernel backend failed with code \(code): \(message)"
        }
    }
}

public final class KernelHandle: @unchecked Sendable {
    private let stateLock = NSLock()
    private let backend: any KernelBackend
    private var state: KernelState = .idle

    public static func create(config: KernelConfig) -> KernelHandle {
        KernelHandle(config: config)
    }

    public init(config: KernelConfig) {
        #if os(iOS)
        self.backend = FFIKernelBackend(config: config)
        #else
        self.backend = FFIUnavailableKernelBackend()
        #endif
        installBackendBridges()
    }

    internal init(backend: any KernelBackend) {
        self.backend = backend
        installBackendBridges()
    }

    public var currentState: KernelState {
        withStateLock { state }
    }

    public func setEventHandler(
        on queue: DispatchQueue = .main,
        _ handler: @escaping @Sendable (KernelEvent) -> Void
    ) {
        backend.setEventHandler { event in
            queue.async {
                handler(event)
            }
        }
    }

    public func setPacketHandler(
        on queue: DispatchQueue = .main,
        _ handler: @escaping @Sendable ([KernelPacket]) -> Void
    ) {
        backend.setPacketHandler { packets in
            queue.async {
                handler(packets)
            }
        }
    }

    public func start() throws {
        try transition(from: [.idle, .stopped], to: .starting)

        do {
            try backend.start()
            updateState(.running)
        } catch {
            updateState(.failed)
            throw error
        }
    }

    public func stop() throws {
        let startingState = currentState
        guard startingState == .running || startingState == .starting else {
            if startingState == .stopped || startingState == .idle {
                return
            }

            throw KernelError.invalidState(expected: .running, actual: startingState)
        }

        updateState(.stopping)

        do {
            try backend.stop()
            updateState(.stopped)
        } catch {
            updateState(.failed)
            throw error
        }
    }

    public func writePackets(_ packets: [KernelPacket]) throws {
        try ensureRunning()
        try backend.writePackets(packets)
    }

    public func readPackets(maxCount: Int) throws -> [KernelPacket] {
        try ensureRunning()
        return try backend.readPackets(maxCount: maxCount)
    }

    private func installBackendBridges() {
        backend.setStateBridge { [weak self] state in
            self?.updateState(state)
        }

        backend.setErrorBridge { [weak self] error in
            self?.updateState(.failed)
            self?.backend.emitEvent(.error(error))
        }
    }

    private func ensureRunning() throws {
        let current = currentState
        guard current == .running else {
            throw KernelError.invalidState(expected: .running, actual: current)
        }
    }

    private func transition(from expected: Set<KernelState>, to next: KernelState) throws {
        try withStateLock {
            guard expected.contains(state) else {
                throw KernelError.invalidState(expected: expected.sortedByRawValue.first ?? .idle, actual: state)
            }

            state = next
        }

        backend.emitEvent(.stateChanged(next))
    }

    private func updateState(_ next: KernelState) {
        withStateLock {
            state = next
        }

        backend.emitEvent(.stateChanged(next))
    }

    private func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        stateLock.lock()
        defer { stateLock.unlock() }
        return try body()
    }
}

internal protocol KernelBackend: Sendable {
    func start() throws
    func stop() throws
    func writePackets(_ packets: [KernelPacket]) throws
    func readPackets(maxCount: Int) throws -> [KernelPacket]
    func setPacketHandler(_ handler: @escaping @Sendable ([KernelPacket]) -> Void)
    func setEventHandler(_ handler: @escaping @Sendable (KernelEvent) -> Void)
    func setStateBridge(_ handler: @escaping @Sendable (KernelState) -> Void)
    func setErrorBridge(_ handler: @escaping @Sendable (KernelError) -> Void)
    func emitEvent(_ event: KernelEvent)
}

private extension Set where Element == KernelState {
    var sortedByRawValue: [KernelState] {
        sorted { $0.rawValue < $1.rawValue }
    }
}

private final class FFIUnavailableKernelBackend: KernelBackend, @unchecked Sendable {
    private let callbackLock = NSLock()
    private var eventHandler: (@Sendable (KernelEvent) -> Void)?

    func start() throws {
        throw KernelError.ffiUnavailable
    }

    func stop() throws {}

    func writePackets(_ packets: [KernelPacket]) throws {
        _ = packets
        throw KernelError.ffiUnavailable
    }

    func readPackets(maxCount: Int) throws -> [KernelPacket] {
        _ = maxCount
        throw KernelError.ffiUnavailable
    }

    func setPacketHandler(_ handler: @escaping @Sendable ([KernelPacket]) -> Void) {
        _ = handler
    }

    func setEventHandler(_ handler: @escaping @Sendable (KernelEvent) -> Void) {
        callbackLock.lock()
        eventHandler = handler
        callbackLock.unlock()
    }

    func setStateBridge(_ handler: @escaping @Sendable (KernelState) -> Void) {
        _ = handler
    }

    func setErrorBridge(_ handler: @escaping @Sendable (KernelError) -> Void) {
        _ = handler
    }

    func emitEvent(_ event: KernelEvent) {
        callbackLock.lock()
        let handler = eventHandler
        callbackLock.unlock()
        handler?(event)
    }
}

#if os(iOS)
private final class FFIKernelBackend: KernelBackend, @unchecked Sendable {
    private let config: KernelConfig
    private let callbackLock = NSLock()
    private let callbackQueue = DispatchQueue(label: "com.gongxun.XunKernel.ffi")
    private var handle: OpaquePointer?
    private var eventHandler: (@Sendable (KernelEvent) -> Void)?
    private var packetHandler: (@Sendable ([KernelPacket]) -> Void)?
    private var stateBridge: (@Sendable (KernelState) -> Void)?
    private var errorBridge: (@Sendable (KernelError) -> Void)?

    init(config: KernelConfig) {
        self.config = config
    }

    deinit {
        if let handle {
            xun_kernel_destroy(handle)
        }
    }

    func start() throws {
        if handle == nil {
            handle = try config.withFFIConfig { ffiConfig in
                xun_kernel_create(ffiConfig)
            }
        }

        guard let handle else {
            throw KernelError.backendFailure(code: XUN_KERNEL_ERROR_INTERNAL, message: "xun_kernel_create returned null")
        }

        installCallbacks(handle: handle)
        let code = xun_kernel_start(handle)
        guard code == XUN_KERNEL_OK else {
            throw makeError(code: code)
        }
    }

    func stop() throws {
        guard let handle else {
            return
        }

        let code = xun_kernel_stop(handle)
        guard code == XUN_KERNEL_OK else {
            throw makeError(code: code)
        }
    }

    func writePackets(_ packets: [KernelPacket]) throws {
        guard let handle else {
            throw KernelError.invalidState(expected: .running, actual: .idle)
        }
        guard !packets.isEmpty else {
            return
        }

        let packetStorage: [UnsafeMutablePointer<UInt8>?] = packets.map { packet in
            guard !packet.bytes.isEmpty else {
                return nil
            }
            let pointer = UnsafeMutablePointer<UInt8>.allocate(capacity: packet.bytes.count)
            _ = packet.bytes.copyBytes(to: UnsafeMutableBufferPointer(start: pointer, count: packet.bytes.count))
            return pointer
        }
        defer {
            for pointer in packetStorage where pointer != nil {
                pointer?.deallocate()
            }
        }

        var ffiPackets = zip(packets, packetStorage).map { packet, pointer in
            xun_kernel_packet_t(
                bytes: UnsafePointer(pointer),
                length: packet.bytes.count,
                protocol_number: packet.protocolNumber
            )
        }

        let code = ffiPackets.withUnsafeMutableBufferPointer { buffer in
            xun_kernel_write_packets(handle, buffer.baseAddress, buffer.count)
        }
        guard code == XUN_KERNEL_OK else {
            throw makeError(code: code)
        }
    }

    func readPackets(maxCount: Int) throws -> [KernelPacket] {
        guard let handle else {
            throw KernelError.invalidState(expected: .running, actual: .idle)
        }
        precondition(maxCount > 0, "maxCount must be positive")

        var ffiPackets = Array(
            repeating: xun_kernel_packet_t(bytes: nil, length: 0, protocol_number: 0),
            count: maxCount
        )
        var writtenCount = 0
        let code = ffiPackets.withUnsafeMutableBufferPointer { buffer in
            xun_kernel_read_packets(handle, buffer.baseAddress, buffer.count, &writtenCount)
        }
        guard code == XUN_KERNEL_OK else {
            throw makeError(code: code)
        }

        return ffiPackets.prefix(writtenCount).compactMap { ffiPacket in
            guard let bytes = ffiPacket.bytes else {
                return KernelPacket(bytes: Data(), protocolNumber: ffiPacket.protocol_number)
            }
            let data = Data(bytes: bytes, count: ffiPacket.length)
            return KernelPacket(bytes: data, protocolNumber: ffiPacket.protocol_number)
        }
    }

    func setPacketHandler(_ handler: @escaping @Sendable ([KernelPacket]) -> Void) {
        callbackLock.lock()
        packetHandler = handler
        callbackLock.unlock()
    }

    func setEventHandler(_ handler: @escaping @Sendable (KernelEvent) -> Void) {
        callbackLock.lock()
        eventHandler = handler
        callbackLock.unlock()
    }

    func setStateBridge(_ handler: @escaping @Sendable (KernelState) -> Void) {
        callbackLock.lock()
        stateBridge = handler
        callbackLock.unlock()
    }

    func setErrorBridge(_ handler: @escaping @Sendable (KernelError) -> Void) {
        callbackLock.lock()
        errorBridge = handler
        callbackLock.unlock()
    }

    func emitEvent(_ event: KernelEvent) {
        callbackLock.lock()
        let handler = eventHandler
        callbackLock.unlock()
        handler?(event)
    }

    private func makeError(code: Int32) -> KernelError {
        let message: String
        if let handle, let cString = xun_kernel_last_error_message(handle) {
            message = String(cString: cString)
        } else {
            message = "unknown kernel error"
        }
        return KernelError.backendFailure(code: code, message: message)
    }

    private func installCallbacks(handle: OpaquePointer) {
        let context = Unmanaged.passUnretained(self).toOpaque()
        _ = xun_kernel_set_packet_callback(handle, ffiPacketCallback, context)
        _ = xun_kernel_set_event_callback(handle, ffiEventCallback, context)
    }

    fileprivate func receivePackets(_ packets: [KernelPacket]) {
        callbackQueue.async { [weak self] in
            guard let self else {
                return
            }
            self.callbackLock.lock()
            let handler = self.packetHandler
            self.callbackLock.unlock()
            handler?(packets)
        }
    }

    fileprivate func receiveEvent(code: Int32, message: String) {
        callbackQueue.async { [weak self] in
            guard let self else {
                return
            }
            if let state = Self.state(for: message) {
                self.callbackLock.lock()
                let bridge = self.stateBridge
                let eventHandler = self.eventHandler
                self.callbackLock.unlock()
                bridge?(state)
                eventHandler?(.stateChanged(state))
                return
            }

            let error = KernelError.backendFailure(code: code, message: message)
            self.callbackLock.lock()
            let bridge = self.errorBridge
            let eventHandler = self.eventHandler
            self.callbackLock.unlock()
            bridge?(error)
            eventHandler?(.error(error))
        }
    }

    private static func state(for message: String) -> KernelState? {
        switch message {
        case "starting":
            .starting
        case "running":
            .running
        case "stopping":
            .stopping
        case "stopped":
            .stopped
        default:
            nil
        }
    }
}

private func ffiBackend(from context: UnsafeMutableRawPointer?) -> FFIKernelBackend? {
    guard let context else {
        return nil
    }
    return Unmanaged<FFIKernelBackend>.fromOpaque(context).takeUnretainedValue()
}

private let ffiPacketCallback: xun_kernel_packet_callback_t = { packets, count, context in
    guard let backend = ffiBackend(from: context), let packets else {
        return
    }

    let buffer = UnsafeBufferPointer(start: packets, count: count)
    let swiftPackets = buffer.map { packet -> KernelPacket in
        let data: Data
        if let bytes = packet.bytes {
            data = Data(bytes: bytes, count: packet.length)
        } else {
            data = Data()
        }
        return KernelPacket(bytes: data, protocolNumber: packet.protocol_number)
    }
    backend.receivePackets(swiftPackets)
}

private let ffiEventCallback: xun_kernel_event_callback_t = { code, message, context in
    guard let backend = ffiBackend(from: context) else {
        return
    }
    let text = message.map { String(cString: $0) } ?? "kernel event"
    backend.receiveEvent(code: code, message: text)
}
#endif

internal final class InMemoryKernelBackend: KernelBackend, @unchecked Sendable {
    private let stateLock = NSLock()
    private let callbackLock = NSLock()
    private var packetQueue: [KernelPacket] = []
    private var eventHandler: (@Sendable (KernelEvent) -> Void)?
    private var packetHandler: (@Sendable ([KernelPacket]) -> Void)?

    func start() throws {}

    func stop() throws {}

    func writePackets(_ packets: [KernelPacket]) throws {
        stateLock.lock()
        packetQueue.append(contentsOf: packets)
        stateLock.unlock()
        packetHandler?(packets)
    }

    func readPackets(maxCount: Int) throws -> [KernelPacket] {
        precondition(maxCount > 0, "maxCount must be positive")

        stateLock.lock()
        defer { stateLock.unlock() }
        let drainedCount = min(maxCount, packetQueue.count)
        let drained = Array(packetQueue.prefix(drainedCount))
        packetQueue.removeFirst(drainedCount)
        return drained
    }

    func setPacketHandler(_ handler: @escaping @Sendable ([KernelPacket]) -> Void) {
        callbackLock.lock()
        packetHandler = handler
        callbackLock.unlock()
    }

    func setEventHandler(_ handler: @escaping @Sendable (KernelEvent) -> Void) {
        callbackLock.lock()
        eventHandler = handler
        callbackLock.unlock()
    }

    func setStateBridge(_ handler: @escaping @Sendable (KernelState) -> Void) {
        _ = handler
    }

    func setErrorBridge(_ handler: @escaping @Sendable (KernelError) -> Void) {
        _ = handler
    }

    func emitEvent(_ event: KernelEvent) {
        callbackLock.lock()
        let handler = eventHandler
        callbackLock.unlock()
        handler?(event)
    }
}
