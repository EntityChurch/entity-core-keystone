// Release41Tests.swift — the release's three drafts (entity-core-protocol 51ce6d6:
// PROPOSAL-POST-0.8.3.41-A DRAFT 6, -B DRAFT 9, -C DRAFT 7), the rows NO oracle check drives at
// go 934d066e, each derived from the draft text:
//
//   row                                                                       test
//   -C F9 (§6.8 item 5): the minting chain's ROOT issuance record was re-read  testF9ProvenanceRereadsTheRootRecord
//        at dispatch; superseded by §5.1 as core -F §10.1 (F6) rules it: the
//        record is NOT read, a dropped record leaves the handler served, and a
//        `revoke` of the root ends it (403 permission_denied)
//   -C F4: a present manifest.pattern differing BY BYTES from the resource's   testF4ManifestPatternMismatch
//        pattern → 400 manifest_pattern_mismatch, nothing installed; equal or
//        absent → installed
//   -C F3: requested_scope is read from the REQUEST, never the manifest         testF3RequestedScopeIsTheRequests
//   -B G3: a repeated request is never refused for repeating                    testG3ARepeatedRequestIsServed
//   -B G14 (§4.10(i)): a dial is bounded from its start to a verified           testG14TheDialIsBounded
//        authenticate response; a counterpart that accepts and never writes
//        fails the dial at the bound
//
// Read, not driven here (each already has a row): -C F2-a (revoke on its marker path) is
// Rev14Tests.testB7…; -C F6-a's allowances arm is ConstraintAllowanceTests.testAllowance…; -C F9-a
// (the registrant's token revoked) is Rev14Tests.testB4…; -B G2-b (a non-text request_id → "")
// is AmendDraft2Tests' D-8 row.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Release41Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xB0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xB0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xB1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    var any: CBORValue { .textMap([("include", .array([.text("*")]))]) }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handler: String, _ op: String) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])), ("resources", scope([lp + "*"]))])
    }

    /// A root from the local peer to `to`, with what verifying it needs.
    func rootCap(_ to: Identity, grants: [CBORValue]) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(to.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)),
        ])
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: Int(by.seed[0]), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result)
    }

    func register(_ peer: Peer, by: Identity, cap: BuiltEntity, included: [BuiltEntity], pattern: String,
                  fields: [(String, CBORValue)], rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/handler", op: "register",
                       params: try Model.make(type: "system/handler/register-request", fields: fields),
                       cap: cap.hash, included: included, targets: ["system/handler/" + pattern], rid: rid)
    }

    /// Dispatch the registered (body-less) handler: 501 while its grant holds, 403
    /// permission_denied once dispatch-time validation fails it (§6.8).
    func run(_ peer: Peer, _ pattern: String, rid: String) async throws -> Resp {
        let (op, oinc) = try rootCap(x, grants: [.textMap([("handlers", any), ("operations", any),
                                                           ("resources", scope([lp + "*"]))])])
        return try await send(peer, by: x, uri: lp + pattern, op: "run",
                              params: try Model.make(type: "primitive/any", fields: []),
                              cap: op.hash, included: oinc, rid: rid)
    }

    // MARK: - -C F9

    /// §5.1 (core -F §10.1, F6): a handler grant minted under a caller's token does not read its
    /// root's issuance record at dispatch. A dropped record leaves the handler served; a `revoke`
    /// of the root ends it (403 permission_denied).
    /// BEFORE (2026-12-01 to 2026-12-07): -C F9 — a dropped record answered 403 permission_denied.
    func testF9ProvenanceRereadsTheRootRecord() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register"), tget = grant("system/tree", "get")
        let (t, tinc) = try rootCap(y, grants: [reg, tget])
        var r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f9",
                                   fields: [("requested_scope", .array([tget]))], rid: "f9-reg")
        XCTAssertEqual(r.status, 200, "antecedent: registered (\(r.code ?? ""))")
        r = try await run(peer, "app/f9", rid: "f9-a")
        XCTAssertEqual(r.status, 501, "antecedent: the grant holds; no runnable body (\(r.code ?? ""))")
        await peer.store.unbind(path: peer.issuanceRecordPath(t.hash))
        r = try await run(peer, "app/f9", rid: "f9-b")
        XCTAssertEqual(r.status, 501, "§5.1: the registrant's root record dropped, the handler still served (\(r.code ?? ""))")
        let marker = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes(t.hash)), ("revoked_at", .uint(now))]))
        await peer.store.bind(path: peer.revocationMarkerPath(t.hash), marker.entity)
        r = try await run(peer, "app/f9", rid: "f9-c")
        XCTAssertEqual(r.status, 403, "control: the registrant's root revoked")
        XCTAssertEqual(r.code, "permission_denied", "6.8 item 5: a grant whose chain is revoked")
    }

    // MARK: - -C F4

    func testF4ManifestPatternMismatch() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register")
        let (t, tinc) = try rootCap(y, grants: [reg])
        func manifest(_ pattern: String?) -> [(String, CBORValue)] {
            var m: [(String, CBORValue)] = [("operations", .textMap([]))]
            if let pattern { m.append(("pattern", .text(pattern))) }
            return [("manifest", .textMap(m))]
        }
        var r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f4a",
                                   fields: manifest("system/tree"), rid: "f4-a")
        XCTAssertEqual(r.status, 400); XCTAssertEqual(r.code, "manifest_pattern_mismatch")
        var installed = await peer.store.getAt(path: lp + "app/f4a")
        XCTAssertNil(installed, "nothing installed at the resource's pattern")
        installed = await peer.store.getAt(path: lp + "system/tree")
        XCTAssertEqual(installed?.type, "system/handler", "the built-in is untouched")
        // Byte inequality, not a match: a glob that would cover the resource's pattern differs.
        r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f4a",
                               fields: manifest("app/*"), rid: "f4-b")
        XCTAssertEqual(r.status, 400); XCTAssertEqual(r.code, "manifest_pattern_mismatch")
        r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f4a",
                               fields: manifest("app/f4a"), rid: "f4-c")
        XCTAssertEqual(r.status, 200, "equal by bytes: installed (\(r.code ?? ""))")
        r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f4b",
                               fields: manifest(nil), rid: "f4-d")
        XCTAssertEqual(r.status, 200, "absent: installed at the resource's pattern (\(r.code ?? ""))")
        installed = await peer.store.getAt(path: lp + "app/f4b")
        XCTAssertEqual(installed?.type, "system/handler")
    }

    // MARK: - -C F3

    func testF3RequestedScopeIsTheRequests() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register"), tget = grant("system/tree", "get")
        let (t, tinc) = try rootCap(y, grants: [reg, tget])
        // A `requested_scope` inside the manifest is no member of it: the grant is empty.
        var r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f3a",
                                   fields: [("manifest", .textMap([("requested_scope", .array([tget]))]))], rid: "f3-a")
        XCTAssertEqual(r.status, 200, "(\(r.code ?? ""))")
        XCTAssertEqual(r.result?.mapValue("data")?.mapValue("grant")?.arrayAt("grants")?.count, 0,
                       "the manifest's requested_scope is not read")
        // On the request it is the grant.
        r = try await register(peer, by: y, cap: t, included: tinc, pattern: "app/f3b",
                               fields: [("requested_scope", .array([tget]))], rid: "f3-b")
        XCTAssertEqual(r.status, 200, "(\(r.code ?? ""))")
        XCTAssertEqual(r.result?.mapValue("data")?.mapValue("grant")?.arrayAt("grants")?.count, 1)
    }

    // MARK: - -B G3

    /// "A core peer MUST NOT refuse a request because it repeats one it has answered."
    func testG3ARepeatedRequestIsServed() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, tinc) = try rootCap(y, grants: [grant("system/tree", "get")])
        let exec = try Wire.buildExecute(requestID: "g3", uri: lp + "system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: y.identityHash, capability: t.hash,
                                         resourceTargets: ["system/handler/system/tree"], audience: local.peerID,
                                         expiresAt: now + 60_000)
        let bytes = try Wire.encodeEnvelope(root: exec, included: [try y.signatureEntity(target: exec.hash)] + tinc)
        for n in 0..<2 {
            let d = try await peer.dispatchEstablished(try Wire.decodeEnvelope(bytes), connID: 7, as: y)
            XCTAssertEqual(d.response.entity.data.uintAt("status"), 200, "presentation \(n + 1)")
        }
    }

    // MARK: - -B G14

    /// A counterpart that accepts the TCP connection and never writes: the dial fails at its
    /// bound, never later. (The listener's backlog completes the connect; nothing is accepted.)
    func testG14TheDialIsBounded() async throws {
        let silent = try Listener(port: 0)
        defer { silent.close() }
        let started = Date()
        do {
            _ = try await PeerClient.connect(to: silent.port, expecting: local.peerID, identity: y, boundMs: 400)
            XCTFail("a silent counterpart established")
        } catch let e as HandshakeError {
            XCTAssertEqual(e, .dialDeadline(400))
        }
        let took = Date().timeIntervalSince(started)
        XCTAssertLessThan(took, 3.0, "the dial ended at its bound (took \(took) s)")
        XCTAssertEqual(PeerClient.dialBoundMs, 10_000, "the declared bound is the RECOMMENDED 10 s")
    }

    /// DRAFT 10: one bound over the whole establishment, the TCP connect included. A connect
    /// that spends most of the bound leaves the binding's exchange only what is left: a 1 s bound
    /// with a 0.8 s connect to a silent counterpart ends near 1 s. (Before the fix the watchdog
    /// was armed after the connect with a full bound of its own, and this took about 1.8 s.)
    func testG14TheConnectSpendsTheSameBound() async throws {
        let silent = try Listener(port: 0)
        defer { silent.close() }
        let started = Date()
        do {
            _ = try await PeerClient.bounded(1_000, { socket in
                let channel = try await PeerClient.openChannel(socket: socket, binding: .ecs)
                return try await PeerClient.establish(channel: channel, expecting: local.peerID, identity: y, servePeer: nil)
            }, connect: { leftMs in
                usleep(800_000)
                return try Listener.tcpConnect(port: silent.port, timeoutMs: leftMs)
            })
            XCTFail("a silent counterpart established")
        } catch let e as HandshakeError {
            XCTAssertEqual(e, .dialDeadline(1_000))
        }
        let took = Date().timeIntervalSince(started)
        XCTAssertLessThan(took, 1.5, "the connect and the exchange shared one bound (took \(took) s)")
    }
}
