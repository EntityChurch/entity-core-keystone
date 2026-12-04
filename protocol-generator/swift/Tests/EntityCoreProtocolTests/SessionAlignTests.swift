// SessionAlignTests.swift — three readings of core 0.8.3.26 the M1 cohort fixed where the text is
// silent or two sections disagree:
//   A1 exactly one session proof (§4.6 step 1, §4.7 "the included proof"): zero or two-plus
//      `session-proof` entities in `authenticate`'s `included` → 401 authentication_failed; in the
//      responder's first frame → the initiator ends the session with no frame.
//   A2 §4.2a governs a non-connect EXECUTE with no `author` on an established session: 401
//      not_session_author, after the address gate (400 first).
//   A3 §3.13 connection state: `system/connection/{peer_id}/{session}` written `active` on
//      establishment, updated to `closed` on close or failure, closed entries bounded
//      (`Peer.maxClosedConnections`, the newest kept).
//
// PLANTS (each must redden a named test):
//   L1 count only the proofs that match (skip the rest)     → testA1TwoProofsOneValidIs401
//   L2 drop the no-author arm of §4.2a                       → testA2NoAuthorOwnNamespaceIsNotSessionAuthor
//   L3 run the no-author arm before the address gate         → testA2NoAuthorForeignNamespaceIsAddressFirst
//   L4 unbind the entry at close instead of updating it     → testA3CloseUpdatesTheSameEntryToClosed
//   L5 never evict a closed entry                            → testA3ClosedEntriesAreBoundedUnderChurn

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class SessionAlignTests: XCTestCase {

    let client = try! Identity(seed: Array(repeating: UInt8(0xA7), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xA8), count: 32))
    let localSeed = Array(repeating: UInt8(0xA6), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }

    func status(_ r: Peer.DispatchResult) -> (UInt64?, String?) {
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // MARK: - A1

    /// PLANT L1. Two proofs, one of them valid (role, peer_id, binding, signed): 401
    /// authentication_failed, and the session does not establish.
    func testA1TwoProofsOneValidIs401() async throws {
        let p = try await Peer(seed: localSeed)
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(7, binding: h, role: .responder)
        let second = try Peer.sessionProof(role: "initiator", peerID: client.peerID, binding: [UInt8](repeating: 0x5A, count: 32))
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "a1-two", extra: [second]))
        XCTAssertEqual(env.included.values.filter { $0.type == "system/protocol/connect/session-proof" }.count, 2,
                       "precondition: two proofs ride")
        let r = await p.dispatch(env, connID: 7, outbound: nil)
        let (st, code) = status(r)
        XCTAssertEqual(st, 401); XCTAssertEqual(code, "authentication_failed")
        let est = await p.isEstablished(7)
        XCTAssertFalse(est, "two proofs established the session")
    }

    /// Zero proofs: 401 authentication_failed.
    func testA1ZeroProofsIs401() async throws {
        let p = try await Peer(seed: localSeed)
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(8, binding: h, role: .responder)
        let r = await p.dispatch(try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "a1-zero",
                                                                                 includeProof: false)),
                                 connID: 8, outbound: nil)
        let (st, code) = status(r)
        XCTAssertEqual(st, 401); XCTAssertEqual(code, "authentication_failed")
    }

    /// Admit twin: exactly one valid proof establishes.
    func testA1OneValidProofEstablishes() async throws {
        let p = try await Peer(seed: localSeed)
        let r = try await p.authenticateSession(9, as: client)
        XCTAssertEqual(status(r).0, 200)
        let est = await p.isEstablished(9)
        XCTAssertTrue(est)
    }

    /// The responder's first frame with two proofs (or none): the initiator ends the session
    /// with no frame — `firstFrameDefect` refuses it, and `establish` closes on any defect.
    func testA1InitiatorRefusesAFirstFrameWithTwoOrZeroProofs() async throws {
        let p = try await Peer(seed: localSeed)
        let h = [UInt8](repeating: 0x33, count: 32)
        let good = try Wire.decodeEnvelope(try await p.responderFirstFrame(binding: h))
        XCTAssertNil(PeerClient.firstFrameDefect(good, expecting: local.peerID, binding: h), "antecedent")
        let extra = try Peer.sessionProof(role: "responder", peerID: local.peerID, binding: [UInt8](repeating: 0x44, count: 32))
        let root = try Model.make(type: good.root.type, data: good.root.data)
        let entities = try good.included.values.map { try Model.make(type: $0.type, data: $0.data) }
        let two = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root, included: entities + [extra]))
        XCTAssertNotNil(PeerClient.firstFrameDefect(two, expecting: local.peerID, binding: h), "two proofs accepted")
        let none = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: root, included: entities.filter { $0.type != "system/protocol/connect/session-proof" }))
        XCTAssertNotNil(PeerClient.firstFrameDefect(none, expecting: local.peerID, binding: h), "zero proofs accepted")
    }

    // MARK: - A2

    func bare(_ uri: String) throws -> Envelope {
        try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "a2", uri: uri, operation: "get",
            params: try Model.make(type: "system/tree/get-request", fields: []))))
    }

    /// PLANT L2. No `author`, own namespace, established session: 401 not_session_author (§4.2a).
    func testA2NoAuthorOwnNamespaceIsNotSessionAuthor() async throws {
        let p = try await Peer(seed: localSeed)
        _ = try await p.authenticateSession(20, as: client)
        let (st, code) = status(await p.dispatch(try bare("/" + local.peerID + "/system/tree"), connID: 20, outbound: nil))
        XCTAssertEqual(st, 401); XCTAssertEqual(code, "not_session_author")
        let (st2, code2) = status(await p.dispatch(try bare("system/tree"), connID: 20, outbound: nil))
        XCTAssertEqual(st2, 401); XCTAssertEqual(code2, "not_session_author", "the relative form")
    }

    /// PLANT L3. No `author`, foreign namespace: the address gate answers first — 400
    /// invalid_request; an invalid path is 400 invalid_path.
    func testA2NoAuthorForeignNamespaceIsAddressFirst() async throws {
        let p = try await Peer(seed: localSeed)
        _ = try await p.authenticateSession(21, as: client)
        var (st, code) = status(await p.dispatch(try bare("/" + other.peerID + "/system/tree"), connID: 21, outbound: nil))
        XCTAssertEqual(st, 400); XCTAssertEqual(code, "invalid_request")
        (st, code) = status(await p.dispatch(try bare("/foo/system/tree"), connID: 21, outbound: nil))
        XCTAssertEqual(st, 400); XCTAssertEqual(code, "invalid_path")
    }

    /// Admit twin: `author` = the session's peer proceeds past §4.2a (served here: 200).
    func testA2AuthorIsTheSessionPeerProceeds() async throws {
        let p = try await Peer(seed: localSeed)
        let g = try await p.authenticateSession(22, as: client)
        let tok = try XCTUnwrap(g.included.first { $0.entity.type == "system/capability/token" })
        let exec = try Wire.buildExecute(requestID: "a2-ok", uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: tok.hash,
                                         resourceTargets: ["system/type/system/peer"], audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try client.signatureEntity(target: exec.hash), client.peerEntity] + g.included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let r = await p.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc)),
                                 connID: 22, outbound: nil)
        XCTAssertEqual(status(r).0, 200, "\(status(r).1 ?? "")")
    }

    // MARK: - A3

    func connectionEntries(_ p: Peer, remote: String) async -> [(path: String, entity: Entity)] {
        let prefix = "/" + (await p.localPeerID) + "/system/connection/" + remote + "/"
        return await p.store.allBindings().filter { $0.path.hasPrefix(prefix) }
    }

    /// Established → one `system/connection` entry at `system/connection/{peer_id}/{session}`,
    /// `status: "active"`, on the responder (in process and on the wire) and on the initiator.
    func testA3EstablishedWritesAnActiveEntry() async throws {
        let p = try await Peer(seed: localSeed)
        _ = try await p.authenticateSession(30, as: client)
        let es = await connectionEntries(p, remote: client.peerID)
        XCTAssertEqual(es.count, 1)
        let e = try XCTUnwrap(es.first?.entity)
        XCTAssertEqual(e.type, "system/connection")
        XCTAssertEqual(e.data.textAt("status"), "active")
        XCTAssertEqual(e.data.textAt("peer_id"), client.peerID)
        XCTAssertEqual(e.data.textAt("transport"), "tcp")
        XCTAssertNotNil(e.data.uintAt("established_at"))

        // On the wire: the responder's entry and the initiator's (its serve peer) both active.
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let me = client
        let pid = local.peerID
        let serve = try await Peer(seed: Array(repeating: 0xA7, count: 32))
        let c = try await bounded(10, "dial") {
            try await PeerClient.connect(to: port, expecting: pid, identity: me, servePeer: serve)
        }
        let both = await connectionEntries(p, remote: client.peerID).filter { $0.entity.data.textAt("status") == "active" }
        XCTAssertEqual(both.count, 2, "the wire session wrote no active entry on the responder")
        XCTAssertTrue(both.contains { ($0.entity.data.textAt("address") ?? "").hasPrefix("127.0.0.1:") },
                      "the wire entry names no address")
        let mine = await connectionEntries(serve, remote: pid)
        XCTAssertEqual(mine.map { $0.entity.data.textAt("status") }, ["active"], "the initiator wrote no entry")
        await c.connection.abort()
        await server.stop()
    }

    /// PLANT L4. After close (here: the transport ends), the SAME path is updated to `closed`;
    /// nothing is unbound.
    func testA3CloseUpdatesTheSameEntryToClosed() async throws {
        let p = try await Peer(seed: localSeed)
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let me = client
        let pid = local.peerID
        let c = try await bounded(10, "dial") { try await PeerClient.connect(to: port, expecting: pid, identity: me) }
        let before = await connectionEntries(p, remote: client.peerID)
        XCTAssertEqual(before.map { $0.entity.data.textAt("status") }, ["active"])
        let path = try XCTUnwrap(before.first?.path)
        await c.connection.abort()
        var after: Entity?
        for _ in 0..<200 {
            after = await p.store.getAt(path: path)
            if after?.data.textAt("status") == "closed" { break }
            try await Task.sleep(nanoseconds: 25_000_000)
        }
        XCTAssertEqual(after?.data.textAt("status"), "closed", "the entry was not updated to closed (or was unbound)")
        XCTAssertEqual(after?.data.uintAt("established_at"), before.first?.entity.data.uintAt("established_at"))
        await server.stop()
    }

    /// PLANT L5. Under churn the closed entries stay within `Peer.maxClosedConnections` (64), the
    /// newest kept; a live session's `active` entry is never evicted.
    func testA3ClosedEntriesAreBoundedUnderChurn() async throws {
        XCTAssertEqual(Peer.maxClosedConnections, 64)
        let p = try await Peer(seed: localSeed)
        _ = try await p.authenticateSession(1000, as: client)          // stays live
        var newest = ""
        for i in 0..<(Peer.maxClosedConnections + 40) {
            let before = Set(await connectionEntries(p, remote: client.peerID).map { $0.path })
            _ = try await p.authenticateSession(2000 + i, as: client)
            newest = await connectionEntries(p, remote: client.peerID).map { $0.path }.first { !before.contains($0) } ?? ""
            await p.dropSession(2000 + i)
        }
        let es = await connectionEntries(p, remote: client.peerID)
        let closed = es.filter { $0.entity.data.textAt("status") == "closed" }
        let active = es.filter { $0.entity.data.textAt("status") == "active" }
        XCTAssertEqual(closed.count, Peer.maxClosedConnections, "the closed entries are not bounded at the declared bound")
        XCTAssertEqual(active.count, 1, "the live session's entry was evicted")
        XCTAssertTrue(closed.contains { $0.path == newest }, "the newest closed entry was evicted")
    }
}
