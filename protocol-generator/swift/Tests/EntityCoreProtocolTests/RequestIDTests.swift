// RequestIDTests.swift — outbound request_id allocation is atomic (§6.11(b): ids are
// unique per connection). Checked for the 0.8.3.23 sweep because go's CLIENT counter was
// an unsynchronized `++`: two concurrent Executes took the same id, the second pending
// registration replaced the first, and the first waited forever (run-s3 hung ~1 in 300).
// This peer was already atomic on both sides — `PeerClient.nextRequestID` under
// `seqLock`, `Connection.freshRequestID` on the actor — so these rows PIN it.
//
// F108 (K-29-1): the counters are gone — every allocator is `Wire.freshRequestID` (16 random
// bytes, hex). R1's plant (drop `seqLock`) has nothing left to drop; the uniqueness row stays.
// PLANT F108a: `PeerClient.nextRequestID` back to a per-client counter
//           → testResendOnANewConnectionGetsANewRequestID.
// PLANT F108b: dispatch-outbound's id back to `requestID + "-reentry"`
//           → testOutboundRequestIDIsFreshNotDerived.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class RequestIDTests: XCTestCase {

    func testClientRequestIDsAreUniqueUnderConcurrency() async throws {
        let me = try Identity(seed: Array(repeating: 0xD1, count: 32))
        let peer = try await Peer(seed: Array(repeating: 0xD0, count: 32))
        let (a, b) = try await sessionPair()
        defer { a.close(); b.close() }
        let client = PeerClient(identity: me, connection: Connection(channel: b, peer: peer, connID: 1, role: .initiator),
                                channel: b, remotePeerID: "", remoteHello: .null)
        let tasks = 8, perTask = 20_000
        let ids = await withTaskGroup(of: [String].self) { g in
            for _ in 0..<tasks {
                g.addTask { (0..<perTask).map { _ in client.nextRequestID() } }
            }
            var all: [String] = []
            for await chunk in g { all += chunk }
            return all
        }
        XCTAssertEqual(ids.count, tasks * perTask)
        XCTAssertEqual(Set(ids).count, ids.count, "two concurrent callers took the same request_id")
    }

    /// F108 (carried-request DRAFT 3 §4.2a): every allocator mints 16 random bytes, hex — the
    /// one function `Wire.freshRequestID`, which the outbound seam (`Connection.originate`'s
    /// fallback, dispatch-outbound) and the client both call. Unique under concurrency, and of
    /// the declared form.
    func testServerOriginatedRequestIDsAreUnique() async throws {
        let ids = await withTaskGroup(of: [String].self) { g in
            for _ in 0..<8 {
                g.addTask { (0..<2_000).map { _ in Wire.freshRequestID() } }
            }
            var all: [String] = []
            for await chunk in g { all += chunk }
            return all
        }
        XCTAssertEqual(Set(ids).count, ids.count)
        for id in ids.prefix(50) {
            XCTAssertEqual(id.count, 32, "16 bytes, hex")
            XCTAssertTrue(id.allSatisfy { "0123456789abcdef".contains($0) }, "lowercase hex: \(id)")
        }
    }

    /// F108: a resend on a NEW connection is a new request — the client's first `request_id`
    /// on a second connection is not its first on the first. BEFORE: a per-client counter
    /// (`c-1`, …) restarted with each client, so both first sends were `c-1`.
    /// PLANT F108a: `nextRequestID` back to a per-client counter → red.
    func testResendOnANewConnectionGetsANewRequestID() async throws {
        let me = try Identity(seed: Array(repeating: 0xD3, count: 32))
        let peer = try await Peer(seed: Array(repeating: 0xD4, count: 32))
        var firsts: [String] = []
        for i in 0..<2 {
            let (a, b) = try await sessionPair()
            defer { a.close(); b.close() }
            let client = PeerClient(identity: me, connection: Connection(channel: b, peer: peer, connID: 10 + i, role: .initiator),
                                    channel: b, remotePeerID: "", remoteHello: .null)
            firsts.append(client.nextRequestID())
        }
        XCTAssertNotEqual(firsts[0], firsts[1], "a resend on a new connection reused its first send's request_id")
    }

    /// F108 at the outbound seam: dispatch-outbound originates under a FRESH id, never one
    /// derived from the inbound request's — so the same inbound id on two sessions originates
    /// two different ids. PLANT F108b: restore `requestID + "-reentry"` → red.
    func testOutboundRequestIDIsFreshNotDerived() async throws {
        var seen: [String] = []
        for _ in 0..<2 {
            let f = try await ReentryFixture()
            try await f.send(try f.requestDispatchOutbound("same-id"), "dispatch-outbound")
            let reentry = try await readRemote(f.remote, within: 10, "the originated reentry")
            let rid = try XCTUnwrap(reentry?.requestID)
            XCTAssertEqual(rid.count, 32, "16 random bytes, hex: \(rid)")
            XCTAssertFalse(rid.contains("same-id"), "derived from the inbound id: \(rid)")
            seen.append(rid)
            await f.close()
        }
        XCTAssertNotEqual(seen[0], seen[1])
    }
}
