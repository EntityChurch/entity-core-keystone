// DrainFromDecisionTests.swift — K-02d-1 (keystone's call, 2026-12-02): after a refused first
// `authenticate`, the declared drain deadline runs FROM THE DECISION. One budget bounds writing the
// coded refusal, writing the responder's CLOSE, and the drain; it is not restarted when the drain
// begins. Keystone's reading of PROPOSAL-POST-0.8.3.42-A DRAFT 6 §4.2 (the peer declares its drain
// deadline, §4.0, and the text does not say when it starts).
//
//   DD1  the refusal's write stalls (an initiator that never reads; a test hook holds the write until
//        the transport is shut under it, or 6 s) — every binding, drain deadline shortened to 1 s:
//        the session ends within the deadline of the refused `authenticate` being sent.
//   DD2  the same with the responder's CLOSE write stalled (the refusal goes out): the refusal
//        arrives, then the session ends within the deadline.
//
// RED BEFORE (2026-12-02): both, every binding (DD1 ~7.0 s, DD2 ~6.0 s; limit 2.5 s) — the deadline was armed in `beginClose`, after the
// refusal was written, and its expiry entered the session's actor (`finish`), which a blocked write
// holds: the session ended only when the stalled write returned (~6 s, then the drain's 1 s).
// PLANT: arm the deadline in `beginClose` again instead of at the decision → DD1 red; drop the
// transport shutdown from the deadline's expiry → DD1 and DD2 red.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class DrainFromDecisionTests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: 0xD6, count: 32))
    let deadlineMs: UInt64 = 1_000
    let stallCapMs: UInt64 = 6_000

    /// Seconds from sending a refused `authenticate` to the transport's end, with one write stalled;
    /// and whether the refusal arrived.
    func run(_ b: ChannelBinding, stall: Connection.WriteStallForTesting) async throws -> (Double, Bool) {
        let peer = try await Peer(seed: Array(repeating: 0x1D, count: 32), seedPolicy: .debugOpen())
        let server = try Server(peer: peer, port: 0, bindings: [b])
        await server.setConnectionHooksForTesting(drainDeadlineMs: deadlineMs, writeStall: (stall, stallCapMs))
        await server.start()
        let port = await server.port
        let sock = try Listener.tcpConnect(port: port)
        let ch = try await onBlockingThread { () -> Result<SessionChannel, Error> in
            Result { try SessionChannel.initiate(sock, binding: b) }
        }.get()
        defer { ch.close() }
        guard case .frame = try await readFrameBounded(ch, "\(b): the first frame") else {
            XCTFail("\(b): no first frame"); await server.stop(); return (-1, false)
        }
        let refused = try authenticateEnvelope(client, binding: [UInt8](repeating: 0, count: 32),
                                               requestID: "dd-auth", proofChannel: b.rawValue)
        let start = Date()
        let sent = await onBlockingThread { ch.writeFrame(refused) }
        XCTAssertTrue(sent, "\(b)")
        var refusal = false
        while true {
            let r = try await readFrameBounded(ch, "\(b): until the transport ends", within: 20)
            if case .frame(let bytes) = r {
                let env = try Wire.decodeEnvelope(bytes)
                if env.root.data.uintAt("status") == 401 { refusal = true }
                continue
            }
            if case .closeReceived = r {
                // After the responder's CLOSE the channel reads nothing more: wait for the
                // transport itself to end (EOF), as D3 does.
                let tail = try await bounded(20, "\(b): the transport's end after the CLOSE") {
                    await onBlockingThread { ch.stream.readExact(1) }
                }
                XCTAssertNil(tail.bytes, "\(b): a byte after the responder's CLOSE")
            }
            break
        }
        let dt = Date().timeIntervalSince(start)
        await server.stop()
        return (dt, refusal)
    }

    func testDD1AStalledRefusalWriteIsUnderTheDrainDeadline() async throws {
        let limit = Double(deadlineMs) / 1000 + 1.5
        for b in ChannelBinding.allCases {
            let (dt, _) = try await run(b, stall: .refusal)
            XCTAssertLessThan(dt, limit, "\(b): a stalled refusal write: the session ended \(dt) s after the refused authenticate, the drain deadline is \(deadlineMs) ms from the decision")
        }
    }

    func testDD2AStalledCloseWriteIsUnderTheDrainDeadline() async throws {
        let limit = Double(deadlineMs) / 1000 + 1.5
        for b in ChannelBinding.allCases {
            let (dt, refusal) = try await run(b, stall: .close)
            XCTAssertTrue(refusal, "\(b): the refusal is written before the CLOSE")
            XCTAssertLessThan(dt, limit, "\(b): a stalled CLOSE write: the session ended \(dt) s after the refused authenticate, the drain deadline is \(deadlineMs) ms from the decision")
        }
    }
}
