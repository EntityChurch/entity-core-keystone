// AlignK30Tests.swift — K-30-1, the fold (core 0.8.3.27, built to 0.8.3.28): the delta from
// carried-request DRAFT 7 (arch's packet §2.1 items 1–7), one row per changed rule, each
// derived from the vendored text (protocol-generator/shared/spec-data/v0.8.3.28/):
//
//   F1 §5.2's order, §4.2b item 3, §6.5: the `once` step comes AFTER operation-existence — a
//      `once` request naming an operation the handler does not implement is
//      `501 unsupported_operation` (never `once_unsupported`), and permission still first.
//   F2 §3.2 / §5.2: `once: false` is the same request as no `once`, never refused for it.
//   (F1 and F2 RE-DERIVED at 0.8.3.40, `once` leaves the core: `once` is an unknown member and
//   is ignored, §2.10 — F1 keeps operation-existence's 501 and permission's 403, and an
//   implemented operation carrying `once: true` is SERVED (was 501 once_unsupported); F2's
//   `once: true` with no `expires_at` is the own request it would be without it, 200 on `ecs`
//   (was 400 invalid_request, structure).)
//   F3 §4.2a, §4.0's first place: on a binding that is NOT secure every authored request is
//      unprotected — no `expires_at` → 400 invalid_request; on `ecs` the own request needs none.
//   F4 §1.8 item 1 / §5.2a / §9.1: every `included` key is bound at the boundary, referenced or
//      not — an UNREFERENCED mis-keyed entry → `400 hash_mismatch`, signed, no `request`.
//   F5 §5.2's member types (F126): `deliver_to` is typed, and so is `deliver_token` (core -C
//      Am. 9 row 66); a member §3.2 does not declare is never typed.
//   F6 §3.13: `parameters.channel` is written on every session record, `ecs` included, and
//      `suite` is the binding's own (absent for `plain`).
//   F7 §4.0 *Close* (3), §4.0's second place: a CLOSE received over `plain` proves nothing —
//      outstanding requests end outcome-unknown (`connection_broken`), never *not admitted*;
//      over `ecs` they were not admitted.
//   F8 PLAIN §7: a response altered in transit over `plain` is discarded.
//   F9 operation-existence's table (`Peer.implementedOperations`) is each handler's own switch.
//
// The switch itself (§2.1 item 1: §3a, K-1, K-2 always on, the off arm deleted) is
// CarriedRequestDraft7Tests' K1/K2 and AlignK29Tests' AL-5 (F127).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class AlignK30Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD6), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xD7), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xD8), count: 32))

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func st(_ r: Peer.DispatchResult) -> (UInt64?, String?) {
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// A token the local peer issues to `grantee`, over `system/tree` `operations`.
    func token(to grantee: Identity, operations: [String] = ["get"]) throws -> (BuiltEntity, [BuiltEntity]) {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array(operations.map { .text($0) }))])),
                ("resources", .textMap([("include", .array([.text("/*/*")]))])),
            ])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("created_at", .uint(now() - 1000)),
        ]))
        return (cap, [try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    func treeEnvelope(author: Identity, cap: BuiltEntity, inc: [BuiltEntity], operation: String = "get",
                      expiresAt: UInt64? = nil, once: Bool? = nil) throws -> Envelope {
        let exec = try Wire.buildExecute(requestID: "k30", uri: "/" + local.peerID + "/system/tree", operation: operation,
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: author.identityHash, capability: cap.hash,
                                         resourceTargets: ["system/type/system/peer"], audience: local.peerID,
                                         expiresAt: expiresAt, once: once)
        var seen = Set<HashKey>()
        let all = ([try author.signatureEntity(target: exec.hash), author.peerEntity, cap] + inc)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: all))
    }

    /// `authenticate` as `id` on session `connID`, opened over `channel` (as its exchange would).
    func established(_ p: Peer, _ connID: Int, as id: Identity, channel: ChannelBinding,
                     suite: String? = SessionSuite.name) async throws {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(connID, binding: h, role: .responder, channel: channel, suite: suite)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(id, binding: h, requestID: "k30-auth",
                                                                   proofChannel: channel.rawValue))
        let r = await p.dispatchRecorded(env, connID: connID, outbound: nil)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, "precondition: authenticate over \(channel)")
    }

    // MARK: - F1

    func testF1OnceComesAfterOperationExistence() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client, channel: .ecs)
        let later = now() + 60_000
        let (wide, wi) = try token(to: client, operations: ["get", "frob"])
        let (narrow, ni) = try token(to: client, operations: ["get"])
        // Antecedent: `frob` is permitted and not implemented → 501 unsupported_operation.
        var r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: wide, inc: wi, operation: "frob"), connID: 1, outbound: nil))
        XCTAssertEqual(r.0, 501); XCTAssertEqual(r.1, "unsupported_operation", "antecedent")
        // THE ROW: `once` on that operation is operation-existence's refusal, not the once step's.
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: wide, inc: wi, operation: "frob",
                                                 expiresAt: later, once: true), connID: 1, outbound: nil))
        XCTAssertEqual(r.0, 501)
        XCTAssertEqual(r.1, "unsupported_operation", "the once step comes after operation-existence (§5.2, §4.2b item 3)")
        // 0.8.3.40: an implemented operation carrying `once: true` is served as if it were
        // absent (§2.10). BEFORE (until 2026-12-01): 501 once_unsupported.
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: wide, inc: wi, operation: "get",
                                                 expiresAt: later, once: true), connID: 1, outbound: nil))
        XCTAssertEqual(r.0, 200, "once is an unknown member, ignored (\(r.1 ?? ""))")
        // Permission before both: `frob` outside the grant is 403, implemented or not.
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: narrow, inc: ni, operation: "frob",
                                                 expiresAt: later, once: true), connID: 1, outbound: nil))
        XCTAssertEqual(r.0, 403, "every 501 only after check_permission"); XCTAssertEqual(r.1, "capability_denied")
    }

    // MARK: - F2

    func testF2OnceFalseIsTheSameRequestAsNoOnce() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 2, as: client, channel: .ecs)
        let (cap, ci) = try token(to: client)
        var r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: cap, inc: ci, once: false), connID: 2, outbound: nil))
        XCTAssertEqual(r.0, 200, "own, no expires_at, once: false (\(r.1 ?? ""))")
        let (oc, oi) = try token(to: other)
        r = st(await p.dispatchRecorded(try treeEnvelope(author: other, cap: oc, inc: oi, expiresAt: now() + 60_000, once: false),
                                connID: 2, outbound: nil))
        XCTAssertEqual(r.0, 200, "carried, once: false (\(r.1 ?? ""))")
        // 0.8.3.40: `once: true` with no `expires_at` is no longer structure — an own request on
        // `ecs` needs no expiry, and `once` is ignored. BEFORE (until 2026-12-01): 400.
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: cap, inc: ci, once: true), connID: 2, outbound: nil))
        XCTAssertEqual(r.0, 200, "own, no expires_at, once: true (\(r.1 ?? ""))")
    }

    // MARK: - F3

    func testF3OnPlainEveryAuthoredRequestIsUnprotected() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 3, as: client, channel: .plain, suite: nil)
        try await established(p, 4, as: client, channel: .ecs)
        let (cap, ci) = try token(to: client)
        var r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: cap, inc: ci), connID: 3, outbound: nil))
        XCTAssertEqual(r.0, 400, "plain: the session's own request with no expires_at"); XCTAssertEqual(r.1, "invalid_request")
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: cap, inc: ci, expiresAt: now() + 60_000), connID: 3, outbound: nil))
        XCTAssertEqual(r.0, 200, "plain: with expires_at it runs under the session's grant (\(r.1 ?? ""))")
        r = st(await p.dispatchRecorded(try treeEnvelope(author: client, cap: cap, inc: ci), connID: 4, outbound: nil))
        XCTAssertEqual(r.0, 200, "ecs: the own request is protected and needs none (\(r.1 ?? ""))")
    }

    // MARK: - F4, F5 (on the wire)

    func wire(_ connID: Int) async throws -> (Connection, SessionChannel) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let (conn, s) = try await responderSession(peer: p, connID: connID)
        XCTAssertTrue(s.writeFrame(try authenticateEnvelope(client, binding: s.binding, requestID: "k30-wire")))
        guard case let .frame(b) = try await readFrameBounded(s, "authenticate") else { throw SessionError.transportClosed }
        XCTAssertEqual(try Wire.decodeEnvelope(b).root.data.uintAt("status"), 200, "precondition")
        return (conn, s)
    }

    func ask(_ s: SessionChannel, _ bytes: [UInt8], _ what: String) async throws -> Envelope? {
        XCTAssertTrue(s.writeFrame(bytes), what)
        guard case let .frame(b) = try await readFrameBounded(s, what) else { return nil }
        return try Wire.decodeEnvelope(b)
    }

    func testF4AnUnreferencedMisKeyedEntryIs400HashMismatchWithNoRequest() async throws {
        let (conn, s) = try await wire(1301)
        defer { s.close() }
        let root = try Wire.buildExecute(requestID: "k30-f4", uri: "system/protocol/connect", operation: "renew",
                                         params: try Model.emptyParams())
        let stray = try Model.make(type: "primitive/any", fields: [("unreferenced", .uint(1))])
        let goodKey = try CBOR.encode(.map([(key: .text("included"), value: .map([(key: .bytes(stray.hash), value: try CBOR.decode(stray.bytes))])),
                                            (key: .text("root"), value: try CBOR.decode(root.bytes))]))
        let a0 = try await ask(s, goodKey, "the correctly keyed antecedent")
        XCTAssertEqual(a0?.root.data.uintAt("status"), 200, "antecedent: an unreferenced, correctly keyed entry is fine")
        let badKey = try CBOR.encode(.map([(key: .text("included"), value: .map([
            (key: .bytes([0x00] + [UInt8](repeating: 0x5C, count: 32)), value: try CBOR.decode(stray.bytes))])),
                                           (key: .text("root"), value: try CBOR.decode(root.bytes))]))
        let a = try await ask(s, badKey, "the mis-keyed entry")
        XCTAssertEqual(a?.root.data.uintAt("status"), 400)
        XCTAssertEqual(a?.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "hash_mismatch",
                       "every key is bound at the boundary, referenced or not (§1.8 item 1)")
        XCTAssertNil(a?.root.data.bytesAt("request"), "a boundary refusal names no request")
        XCTAssertTrue(a.map { Wire.responseSigned($0, signerHash: local.identityHash, publicKey: local.publicKey) } ?? false)
        await conn.abort()
    }

    func testF5MemberTypesTypeDeliverToAndDeliverToken() async throws {
        let (conn, s) = try await wire(1302)
        defer { s.close() }
        func exec(_ rid: String, _ extra: (String, CBORValue)) throws -> [UInt8] {
            try Wire.encodeEnvelope(root: try Model.make(type: Wire.executeType, data: .textMap([
                ("request_id", .text(rid)), ("uri", .text("system/validate/echo")), ("operation", .text("echo")),
                ("params", try CBOR.decode(try Model.emptyParams().bytes)), extra])))
        }
        let bad = try exec("k30-f5a", ("deliver_to", .text("not-a-delivery-spec")))
        let a = try await ask(s, bad, "deliver_to mistyped")
        XCTAssertEqual(a?.root.data.uintAt("status"), 400)
        XCTAssertEqual(a?.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "invalid_request")
        XCTAssertEqual(a?.root.data.bytesAt("request"), try Wire.decodeEnvelope(bad).name, "member types name the envelope")
        // core -C Am. 9 row 66: `deliver_token` is declared (system/hash), so text is member types'
        // 400; the open-member arm uses a member §3.2 does not declare. BEFORE (until 2026-12-21)
        // this arm sent deliver_token and wanted 401 (F126's note).
        let tok = try exec("k30-f5c", ("deliver_token", .text("open content")))
        let c = try await ask(s, tok, "deliver_token mistyped (row 66)")
        XCTAssertEqual(c?.root.data.uintAt("status"), 400, "row 66: deliver_token is typed")
        XCTAssertEqual(c?.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "invalid_request")
        let open = try exec("k30-f5b", ("x_extension_member", .text("open content")))
        let b = try await ask(s, open, "an undeclared member is open")
        XCTAssertEqual(b?.root.data.uintAt("status"), 401, "reaches the signature step (no author), not member types")
        XCTAssertEqual(b?.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "authentication_failed")
        await conn.abort()
    }

    // MARK: - F6

    func testF6TheSessionRecordNamesItsChannel() async throws {
        let p = try await Peer(seed: localSeed)
        let rows: [(ChannelBinding, String?)] = [(.ecs, SessionSuite.name), (.tls13, "TLS_AES_256_GCM_SHA384"), (.plain, nil)]
        for (i, (ch, suite)) in rows.enumerated() {
            try await established(p, 20 + i, as: client, channel: ch, suite: suite)
        }
        let prefix = "/" + local.peerID + "/system/connection/" + client.peerID + "/"
        let records = await p.store.allBindings().filter { $0.path.hasPrefix(prefix) }.map { $0.entity }
        XCTAssertEqual(records.count, 3)
        for (ch, suite) in rows {
            let r = records.first { $0.data.mapValue("parameters")?.textAt("channel") == ch.rawValue }
            XCTAssertNotNil(r, "\(ch): parameters.channel is written (§3.13: required on every record)")
            XCTAssertEqual(r?.data.mapValue("parameters")?.textAt("suite"), suite, "\(ch): the binding's own suite")
        }
    }

    // MARK: - F7, F8 (a Connection over each binding's channel)

    func plainPair() async throws -> (SessionChannel, SessionChannel) {
        let (a, b) = socketPair()
        async let r: SessionChannel? = onBlockingThread {
            SessionChannel.respond(a, budget: ByteBudget(), serving: [.plain])
        }
        let i = try await onBlockingThread { () -> Result<SessionChannel, Error> in
            Result { try SessionChannel.initiatePlain(b) } }.get()
        guard let resp = await r else { throw SessionError.handshakeFailed("plain responder") }
        return (resp, i)
    }

    func originateThenClose(_ pair: (SessionChannel, SessionChannel)) async throws -> Error? {
        let (a, remote) = pair
        let p = try await Peer(seed: localSeed)
        let conn = Connection(channel: a, peer: p, connID: 1400, role: .responder)
        await conn.markEstablishedForTesting(remote: testRemote)
        await conn.start()
        let call = Task { () -> Error? in
            do { _ = try await conn.originate(try bareExecute("k30-f7")); return nil } catch { return error }
        }
        guard case .frame = try await readFrameBounded(remote, "the EXECUTE") else { XCTFail("no EXECUTE"); return nil }
        remote.writeClose()
        let e = try await bounded(10, "the outcome") { await call.value }
        await conn.abort(); remote.close()
        return e
    }

    func testF7ACloseOverPlainProvesNothing() async throws {
        let overPlain = try await originateThenClose(try await plainPair())
        XCTAssertEqual(overPlain as? SocketError, .cannotConnect,
                       "plain: outcome unknown (connection_broken), never not-admitted — got \(String(describing: overPlain))")
        let overECS = try await originateThenClose(try await sessionPair())
        XCTAssertEqual(overECS as? OutboundError, .notAdmitted, "ecs: a received CLOSE proves not admitted")
    }

    func testF8AResponseAlteredInTransitOverPlainIsDiscarded() async throws {
        for alter in [true, false] {
            let (a, remote) = try await plainPair()
            let p = try await Peer(seed: localSeed)
            let conn = Connection(channel: a, peer: p, connID: 1401, role: .responder)
            await conn.markEstablishedForTesting(remote: testRemote)
            await conn.start()
            let call = Task { () -> UInt64? in
                try? await conn.originate(try bareExecute("k30-f8"), deadlineMs: 400).root.data.uintAt("status")
            }
            guard case .frame = try await readFrameBounded(remote, "the EXECUTE") else { return XCTFail("no EXECUTE") }
            // The path rewrites the status of a genuine, signed, named 200 to 403.
            var bytes = try responseBytes("k30-f8", status: 200)
            if alter, let i = bytes.indices.first(where: { bytes[$0] == 0x18 && bytes[$0 + 1] == 0xC8 }) { bytes[i + 1] = 0x93 }
            XCTAssertTrue(remote.writeFrame(bytes))
            let got = try await bounded(10, "the outcome") { await call.value }
            if alter {
                XCTAssertNil(got, "an altered response is discarded; the call times out")
                let n = await conn.discardedResponses
                XCTAssertEqual(n, 1, "and counted")
            } else {
                XCTAssertEqual(got, 200, "antecedent: the unaltered response is accepted")
            }
            await conn.abort(); remote.close()
        }
    }

    // MARK: - F9

    /// Every operation in the table is one its handler's body runs (never its 501 arm), and an
    /// operation outside it reaches the 501 arm: the table and the switches cannot drift apart.
    func testF9ImplementedOperationsAreTheHandlersOwn() async throws {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let exec = try Wire.buildExecute(requestID: "k30-f9", uri: "system/tree", operation: "x",
                                         params: try Model.emptyParams())
        // The caller is the local peer: `delegate` answers 501 from its BODY for any other caller
        // (§6.2, delegate v1) — a body's refusal, which is not operation-existence.
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "", suffix: "", resourceTarget: nil,
                                 callerIdentityHash: local.identityHash, callerCapability: nil, serveBound: nil, outbound: nil)
        for (pattern, ops) in Peer.implementedOperations {
            for op in ops {
                let r = await p.invokeHandler(pattern: pattern, operation: op, requestID: "k30-f9", ctx: ctx)
                XCTAssertFalse(r.entity.data.uintAt("status") == 501
                               && r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code") == "unsupported_operation",
                               "\(pattern):\(op) is in the table but its handler answers 501")
            }
            let r = await p.invokeHandler(pattern: pattern, operation: "k30-not-an-operation", requestID: "k30-f9", ctx: ctx)
            XCTAssertEqual(r.entity.data.uintAt("status"), 501, "\(pattern): an operation outside the table")
        }
        XCTAssertFalse(Peer.implementsOperation(pattern: "some/registered/handler", operation: "get"),
                       "a pattern with no runnable body implements nothing")
    }
}
