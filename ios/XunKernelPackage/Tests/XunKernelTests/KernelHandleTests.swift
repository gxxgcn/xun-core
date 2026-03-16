import Foundation
import Testing
@testable import XunKernel

struct KernelHandleTests {
    @Test
    func transitionsThroughLifecycle() throws {
        let kernel = KernelHandle(backend: InMemoryKernelBackend())

        #expect(kernel.currentState == .idle)

        try kernel.start()
        #expect(kernel.currentState == .running)

        try kernel.stop()
        #expect(kernel.currentState == .stopped)
    }

    @Test
    func roundTripsPacketsThroughBackend() throws {
        let kernel = KernelHandle(backend: InMemoryKernelBackend())
        let packet = KernelPacket(bytes: Data([0x45, 0x00, 0x00, 0x54]), protocolNumber: 2)

        try kernel.start()
        try kernel.writePackets([packet])

        let drained = try kernel.readPackets(maxCount: 4)
        #expect(drained == [packet])
    }

    @Test
    func unavailableFFIReturnsPredictableError() throws {
        let kernel = KernelHandle.create(config: .tunnelPrototype())

#if !os(iOS)
        #expect(throws: KernelError.ffiUnavailable) {
            try kernel.start()
        }

        #expect(kernel.currentState == .failed)
#endif
    }
}
