// RequestIDTests.swift — outbound request_id allocation is atomic (§6.11(b): ids are
// unique per connection). Checked for the 0.8.3.23 sweep because go's CLIENT counter was
// an unsynchronized `++`: two concurrent Executes took the same id, the second pending
// registration replaced the first, and the first waited forever (run-s3 hung ~1 in 300).
// This peer was already atomic on both sides — `PeerClient.nextRequestID` under
// `seqLock`, `Connection.freshRequestID` on the actor — so these rows PIN it.
//
// PLANT R1: drop `seqLock` from `PeerClient.nextRequestID` (`seq += 1; return …`)
//           → testClientRequestIDsAreUniqueUnderConcurrency.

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

    func testServerOriginatedRequestIDsAreUnique() async throws {
        let peer = try await Peer(seed: Array(repeating: 0xD2, count: 32))
        let (a, b) = try await sessionPair()
        defer { a.close(); b.close() }
        let conn = Connection(channel: a, peer: peer, connID: 2, role: .responder)
        let ids = await withTaskGroup(of: [String].self) { g in
            for _ in 0..<8 {
                g.addTask { var out: [String] = []; for _ in 0..<2_000 { out.append(await conn.freshRequestID()) }; return out }
            }
            var all: [String] = []
            for await chunk in g { all += chunk }
            return all
        }
        XCTAssertEqual(Set(ids).count, ids.count)
    }
}
