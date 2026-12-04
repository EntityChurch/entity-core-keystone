// AlignK29Tests.swift — K-29-1's alignment round: ONE cohort reading for each of the seven
// points the M1 builders split on (carried-request DRAFT 7 onto 0.8.3.26, `ecs` only). The
// census sees none of them, so each is a unit row here.
//
//   AL-1 the deadline's place: `403 request_expired` immediately after the author's signature
//        (401) and BEFORE `401 unresolvable_grantee`, `400 chain_depth_exceeded` and every
//        chain refusal (`unresolvable_grantee` is §3.3's authz carve-out, part of the chain step).
//   AL-2 `once: true` with no `author` → 400 invalid_request, including on a session's own
//        `renew` — signed and named. `once: false` is read as absent.
//        RE-DERIVED at 0.8.3.40 (`once` leaves the core, §2.10; §4.7 step 4 no longer refuses
//        it): `renew` carrying `once: true` is served, 200, signed and named.
//   AL-3 a frame whose root reads (liberally) as an EXECUTE_RESPONSE and which fails the receive
//        boundary is discarded and counted, and NO frame is written back.
//   AL-4 a response is matched only to the outstanding call with its `request_id` AND its name.
//   AL-5 (F127, ruled at the fold) a response's signature is the one whose `target` is the
//        response root. A signature over anything else (a grant token's) decides nothing: a
//        response carrying only such a signature is discarded, named or not. (Before the fold
//        this row read the trigger's legacy arm, which the fold deleted.)
//   AL-6 a mistyped EXECUTE → 400 invalid_request, signed and named, AFTER 503 session_closing
//        and BEFORE the address gate.
//   AL-7 served types: TypeRegistryTests (execute's `audience`, hello/authenticate's
//        `once_max_ms`, each digest the candidate oracle's render).
//
// RESULT ON THE DRAFT 7 TREE (97b3c10d): AL-1..AL-6 GREEN FROM THE START; AL-7 RED (three
// census WARNs) → fixed in TypeRegistry.swift. Each green-from-start row was then reddened by
// planting the OTHER reading in a scratch copy (output/scratch/), and restored:
//   Q1 the deadline judged after the chain walk (after verifyChainDetailed)
//                                                             → testAL1DeadlineBeforeTheChainStep
//   Q2 the connect path's `once` refusal deleted (renew runs)  → testAL2OnceWithNoAuthorOnRenew
//   Q3 a boundary-failing response refused (400) like a request → testAL3BoundaryFailingResponseIsDiscarded
//   Q4 a named, signed response routed by its NAME when its request_id matches nothing
//                                                             → testAL4RoutedByRequestIDAndName
//   Q5 any `system/signature` in `included` by the session's peer is taken as the response's
//      (re-planted at the fold as K-30 plant S5)              → testAL5OnlyARootSignatureCounts
//   Q6a the mistyped test before the closing test            → testAL6MistypedOnAClosingSession
//   Q6b the mistyped test after the address gate (transport's check removed)
//                                                             → testAL6MistypedBeforeTheAddressGate

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class AlignK29Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xB6), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xB7), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xB8), count: 32))

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func ev(_ b: BuiltEntity) throws -> CBORValue { try CBOR.decode(b.bytes) }
    func plus(_ v: CBORValue, _ k: CBORValue, _ x: CBORValue) -> CBORValue {
        guard case let .map(p) = v else { return v }
        return .map(p + [(key: k, value: x)])
    }
    func minus(_ v: CBORValue, _ k: String) -> CBORValue {
        guard case let .map(p) = v else { return v }
        return .map(p.filter { if case .text(k) = $0.key { return false } else { return true } })
    }
    func frame(_ pairs: [(CBORValue, CBORValue)]) throws -> [UInt8] {
        try CBOR.encode(.map(pairs.map { (key: $0.0, value: $0.1) }))
    }
    func status(_ e: Envelope?) -> UInt64? { e?.root.data.uintAt("status") }
    func code(_ e: Envelope?) -> String? { e?.root.data.mapValue("result")?.mapValue("data")?.textAt("code") }
    func named(_ e: Envelope?) -> [UInt8]? { e?.root.data.bytesAt("request") }
    func signed(_ e: Envelope?, by id: Identity) -> Bool {
        guard let e else { return false }
        return Wire.responseSigned(e, signerHash: id.identityHash, publicKey: id.publicKey)
    }
    func readEnv(_ s: SessionChannel, _ what: String, within: Double = 10) async throws -> Envelope? {
        try await bounded(within, what) {
            guard case let .frame(b) = await onBlockingThread({ s.readFrame() }) else { return nil }
            return try Wire.decodeEnvelope(b)
        }
    }
    func ask(_ s: SessionChannel, _ bytes: [UInt8], _ what: String) async throws -> Envelope? {
        XCTAssertTrue(s.writeFrame(bytes), "write: \(what)")
        return try await readEnv(s, what)
    }
    func established(_ connID: Int, handlers: Bool = false) async throws -> (Connection, SessionChannel) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: handlers)
        await p.setHandshakeRateLimit(10_000)
        let (conn, remote) = try await responderSession(peer: p, connID: connID)
        let a = try await ask(remote, try authenticateEnvelope(client, binding: remote.binding, requestID: "al-auth"), "authenticate")
        XCTAssertEqual(status(a), 200, "precondition: authenticate")
        return (conn, remote)
    }

    // MARK: - AL-1, the deadline's place

    /// A `system/tree:get` token. `grantee: nil` writes no grantee (unresolvable).
    func tok(granter: [UInt8], grantee: [UInt8]?, parent: [UInt8]? = nil, n: UInt64 = 0) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("get")]))])),
                ("resources", .textMap([("include", .array([.text("/*/*")]))])),
            ])])),
            ("granter", .bytes(granter)),
            ("created_at", .uint(now() - 1000 - n)),
        ]
        if let g = grantee { f.append(("grantee", .bytes(g))) }
        if let p = parent { f.append(("parent", .bytes(p))) }
        return try Model.make(type: "system/capability/token", data: .textMap(f))
    }

    func row(_ p: Peer, cap: BuiltEntity, inc: [BuiltEntity], expiresAt: UInt64?, badSignature: Bool = false,
             rid: String) async throws -> (UInt64?, String?) {
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: cap.hash,
                                         resourceTargets: ["system/type/system/peer"], audience: local.peerID,
                                         expiresAt: expiresAt)
        let sig = try client.signatureEntity(target: badSignature ? cap.hash : exec.hash)
        var seen = Set<HashKey>()
        let all = ([sig, client.peerEntity, cap] + inc).filter { seen.insert(HashKey($0.hash)).inserted }
        let r = try await p.dispatchEstablished(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: all)),
                                                as: client)
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// Each refusal's ANTECEDENT is shown first with a live request (so the fixture does reach
    /// that refusal); then the same request EXPIRED answers `403 request_expired`. A bad author
    /// signature still answers 401 first.
    func testAL1DeadlineBeforeTheChainStep() async throws {
        let p = try await Peer(seed: localSeed)
        let past = now() - Capability.SKEW_S_MS - 5_000
        let later = now() + 60_000

        // (a) the leaf's grantee is absent → 401 unresolvable_grantee.
        let noGrantee = try tok(granter: local.identityHash, grantee: nil)
        let a = [local.peerEntity, try local.signatureEntity(target: noGrantee.hash)]
        var r = try await row(p, cap: noGrantee, inc: a, expiresAt: later, rid: "al1-a0")
        XCTAssertEqual(r.0, 401); XCTAssertEqual(r.1, "unresolvable_grantee", "antecedent (a)")
        r = try await row(p, cap: noGrantee, inc: a, expiresAt: past, rid: "al1-a1")
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired", "(a) the deadline before unresolvable_grantee")

        // (b) the leaf's grantee is the zero hash (well-formed in length, names no peer). On this
        // peer a NON-leaf link's grantee is the next link's granter, which the signature walk
        // has already resolved, so the leaf's is the reachable unresolvable_grantee.
        let zero = try tok(granter: local.identityHash, grantee: [0x00] + [UInt8](repeating: 0, count: 32))
        let b = [local.peerEntity, try local.signatureEntity(target: zero.hash)]
        r = try await row(p, cap: zero, inc: b, expiresAt: later, rid: "al1-b0")
        XCTAssertEqual(r.0, 401); XCTAssertEqual(r.1, "unresolvable_grantee", "antecedent (b)")
        r = try await row(p, cap: zero, inc: b, expiresAt: past, rid: "al1-b1")
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired", "(b) the deadline before unresolvable_grantee")

        // (c) an over-deep chain: 66 links, the leaf's grantee the author.
        var links: [BuiltEntity] = [try tok(granter: local.identityHash, grantee: w.identityHash)]
        for i in 1..<66 {
            links.append(try tok(granter: w.identityHash, grantee: i == 65 ? client.identityHash : w.identityHash,
                                 parent: links[i - 1].hash, n: UInt64(i)))
        }
        let leaf = links[65]
        let c = [local.peerEntity, w.peerEntity] + links
        r = try await row(p, cap: leaf, inc: c, expiresAt: later, rid: "al1-c0")
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "chain_depth_exceeded", "antecedent (c)")
        r = try await row(p, cap: leaf, inc: c, expiresAt: past, rid: "al1-c1")
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired", "(c) the deadline before chain_depth_exceeded")

        // (d) unchanged: a bad author signature is judged first.
        r = try await row(p, cap: noGrantee, inc: a, expiresAt: past, badSignature: true, rid: "al1-d")
        XCTAssertEqual(r.0, 401); XCTAssertEqual(r.1, "authentication_failed", "(d) the signature before the deadline")
    }

    // MARK: - AL-2, `once` with no author

    /// On the wire, on an established session: `renew` carrying `once: true` → 200, signed and
    /// named (0.8.3.40: an unknown member, ignored; the sender drops `expires_at` on a connect
    /// EXECUTE, D-13, so both rows send `once` alone); `once: false` is absent → 200.
    /// BEFORE (until 2026-12-01): `once: true` → 400 invalid_request (D-7).
    func testAL2OnceWithNoAuthorOnRenew() async throws {
        let (conn, s) = try await established(811)
        defer { s.close() }
        for (what, ea) in [("once, no expires_at", UInt64?.none), ("once and expires_at", now() + 60_000)] {
            let bytes = try Wire.encodeEnvelope(root: try Wire.buildExecute(
                requestID: "al2-\(ea == nil ? "a" : "b")", uri: "system/protocol/connect", operation: "renew",
                params: try Model.emptyParams(), expiresAt: ea, once: true))
            let a = try await ask(s, bytes, what)
            XCTAssertEqual(status(a), 200, "\(what) (\(code(a) ?? ""))")
            XCTAssertTrue(signed(a, by: local), "\(what): signed")
            XCTAssertEqual(named(a), try Wire.decodeEnvelope(bytes).name, "\(what): named")
        }
        let f = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "al2-false", uri: "system/protocol/connect", operation: "renew",
            params: try Model.emptyParams(), once: false))
        let a = try await ask(s, f, "once: false")
        XCTAssertEqual(status(a), 200, "once: false is read as absent (\(code(a) ?? ""))")
        await conn.abort()
    }

    // MARK: - AL-3 / AL-4 / AL-5, the caller

    /// The fixture's peer originates a reentry EXECUTE (via dispatch-outbound, deadline 400 ms);
    /// the remote writes `respond(...)`; the next frame read must be dispatch-outbound's OWN
    /// answer (its request_id) — so a refusal written back for the response would be seen here.
    func caller(_ respond: (ReentryFixture, Envelope) throws -> [UInt8]) async throws -> (UInt64?, String?, Int) {
        let f = try await ReentryFixture()
        let rid = "al-\(UUID().uuidString.prefix(8))"
        try await f.send(try f.requestDispatchOutbound(rid, deadlineMs: .uint(400)), "dispatch")
        let read = try await readEnv(f.remote, "reentry")
        let reentry = try XCTUnwrap(read)
        XCTAssertTrue(f.remote.writeFrame(try respond(f, reentry)))
        let out = try await readEnv(f.remote, "the next frame")
        XCTAssertEqual(out?.root.data.textAt("request_id"), rid,
                       "the next frame is dispatch-outbound's answer — nothing was written back for the response")
        let discarded = await f.conn.discardedResponses
        await f.close()
        let st = status(out)
        return (st, st == 200 ? nil : code(out), discarded)
    }

    func sealed(_ re: Envelope, f: ReentryFixture, rid: String? = nil) throws -> [UInt8] {
        let root = try Wire.buildResponse(requestID: rid ?? re.root.data.textAt("request_id") ?? "", status: 200,
                                          result: try Model.emptyParams())
        return try Wire.sealResponse(root: root, included: [], request: re.name, signer: f.client)
    }

    /// An otherwise-genuine, signed, named response that fails the receive boundary, each way:
    /// no frame written back, the call times out (503 recv_timeout), the discard counter is 1.
    func testAL3BoundaryFailingResponseIsDiscarded() async throws {
        func top(_ b: [UInt8]) throws -> (CBORValue, CBORValue) {
            let v = try CBOR.decode(b)
            return (try XCTUnwrap(v.mapValue("root")), try XCTUnwrap(v.mapValue("included")))
        }
        let rows: [(String, (ReentryFixture, Envelope) throws -> [UInt8])] = [
            ("one extra envelope key", { f, re in
                let (r, i) = try top(try self.sealed(re, f: f))
                return try self.frame([(.text("included"), i), (.text("root"), r), (.text("zz"), .uint(1))]) }),
            ("an extra key in the root's entity map", { f, re in
                let (r, i) = try top(try self.sealed(re, f: f))
                return try self.frame([(.text("included"), i), (.text("root"), self.plus(r, .text("zz"), .uint(1)))]) }),
            ("included: {}", { f, re in
                let (r, _) = try top(try self.sealed(re, f: f))
                return try self.frame([(.text("included"), .map([])), (.text("root"), r)]) }),
            ("F119: the root has no content_hash", { f, re in
                let (r, i) = try top(try self.sealed(re, f: f))
                return try self.frame([(.text("included"), i), (.text("root"), self.minus(r, "content_hash"))]) }),
            ("the root's hash does not bind", { f, re in
                let (r, i) = try top(try self.sealed(re, f: f))
                let bad = self.plus(self.minus(r, "content_hash"), .text("content_hash"),
                                    .bytes([0x00] + [UInt8](repeating: 0x33, count: 32)))
                return try self.frame([(.text("included"), i), (.text("root"), bad)]) }),
            ("the width rule: an included key of a code not run", { f, re in
                let (r, i) = try top(try self.sealed(re, f: f))
                guard case let .map(ip) = i, let sig = ip.first?.value else { throw CodecError.malformed("no included") }
                return try self.frame([(.text("included"), .map([(key: .bytes([0x02] + [UInt8](repeating: 0x44, count: 32)), value: sig)])),
                                       (.text("root"), r)]) }),
            ("non-canonical: the envelope head written non-minimally", { f, re in
                let b = try self.sealed(re, f: f)
                XCTAssertEqual(b[0], 0xa2)
                return [0xb8, 0x02] + b.dropFirst() }),
        ]
        for (what, respond) in rows {
            let r = try await caller(respond)
            XCTAssertEqual(r.0, 503, "\(what): the call waited to its deadline"); XCTAssertEqual(r.1, "recv_timeout", what)
            XCTAssertEqual(r.2, 1, "\(what): discarded and counted")
        }
        // Unchanged: a frame that is not CBOR at all is §4.11's 400, answered.
        let (conn, s) = try await established(812)
        defer { s.close() }
        let a = try await ask(s, [0xff, 0x00, 0x01], "not CBOR")
        XCTAssertEqual(status(a), 400); XCTAssertEqual(code(a), "invalid_request")
        await conn.abort()
    }

    /// A signed response naming the OUTSTANDING envelope but carrying another `request_id` is
    /// discarded; the call times out. The right pair is accepted.
    func testAL4RoutedByRequestIDAndName() async throws {
        let r = try await caller { f, re in try self.sealed(re, f: f, rid: "not-the-outstanding-id") }
        XCTAssertEqual(r.0, 503); XCTAssertEqual(r.1, "recv_timeout"); XCTAssertEqual(r.2, 1)
        let ok = try await caller { f, re in try self.sealed(re, f: f) }
        XCTAssertEqual(ok.0, 200); XCTAssertEqual(ok.2, 0)
    }

    /// §3.3 (0.8.3.27, F127): "the signature is one whose `target` is the response's root; any
    /// other signature in `included`, such as one on a grant token the response carries, is not
    /// the response's and decides nothing here." A response NAMED right (and unnamed), whose
    /// only signature by the session's peer is over another entity → discarded, the call waits
    /// to its deadline. The same response with a root signature added → accepted.
    func testAL5OnlyARootSignatureCounts() async throws {
        let other = try Model.make(type: "primitive/any", fields: [("grant-token-stand-in", .uint(1))])
        for (what, nameIt) in [("named", true), ("unnamed", false)] {
            let r = try await caller { f, re in
                var root = try Wire.buildResponse(requestID: re.root.data.textAt("request_id") ?? "", status: 200,
                                                  result: try Model.emptyParams())
                if nameIt, case let .map(p) = root.data {
                    root = try Model.make(type: root.type, data: .map(p + [(key: .text("request"), value: .bytes(re.name))]))
                }
                return try Wire.encodeEnvelope(root: root, included: [try f.client.signatureEntity(target: other.hash)])
            }
            XCTAssertEqual(r.0, 503, "\(what): a signature over another entity is not the response's")
            XCTAssertEqual(r.1, "recv_timeout", what); XCTAssertEqual(r.2, 1, "\(what): discarded and counted")
        }
        let ok = try await caller { f, re in
            let root = try Wire.buildResponse(requestID: re.root.data.textAt("request_id") ?? "", status: 200,
                                              result: try Model.emptyParams())
            return try Wire.sealResponse(root: root, included: [try f.client.signatureEntity(target: other.hash)],
                                         request: re.name, signer: f.client)
        }
        XCTAssertEqual(ok.0, 200, "the root signature decides; the other one is carried and ignored"); XCTAssertEqual(ok.2, 0)
    }

    // MARK: - AL-6, the mistyped EXECUTE

    func mistyped(_ rid: String, uri: String) throws -> [UInt8] {
        let root = try Model.make(type: Wire.executeType, data: .textMap([
            ("request_id", .text(rid)), ("uri", .text(uri)), ("operation", .uint(7)),
            ("params", try ev(try Model.emptyParams())),
        ]))
        return try Wire.encodeEnvelope(root: root)
    }

    /// On a closing session a mistyped EXECUTE is `503 session_closing`, named.
    func testAL6MistypedOnAClosingSession() async throws {
        let f = try await ReentryFixture()
        try await f.send(try f.requestDispatchOutbound("al6-hold"), "dispatch-outbound")
        _ = try await readRemote(f.remote, within: 10, "the reentry (left unanswered)")
        await f.conn.close()
        let bytes = try mistyped("al6-late", uri: "system/validate/echo")
        XCTAssertTrue(f.remote.writeFrame(bytes))
        let a = try await readEnv(f.remote, "503")
        XCTAssertEqual(status(a), 503); XCTAssertEqual(code(a), "session_closing")
        XCTAssertEqual(named(a), try Wire.decodeEnvelope(bytes).name)
        await f.close()
    }

    /// A mistyped `operation` whose `uri` also fails the address gate → 400 invalid_request,
    /// signed and named — not the gate's `invalid_path`. Antecedent: the well-typed request at
    /// the same `uri` IS `invalid_path`.
    func testAL6MistypedBeforeTheAddressGate() async throws {
        let (conn, s) = try await established(813, handlers: true)
        defer { s.close() }
        let bad = "/foo/system/validate/echo"
        let typed = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "al6-typed", uri: bad, operation: "echo", params: try Model.emptyParams()))
        let t = try await ask(s, typed, "well-typed")
        XCTAssertEqual(status(t), 400); XCTAssertEqual(code(t), "invalid_path", "antecedent: the uri fails the gate")
        let bytes = try mistyped("al6-gate", uri: bad)
        let a = try await ask(s, bytes, "mistyped")
        XCTAssertEqual(status(a), 400); XCTAssertEqual(code(a), "invalid_request", "structure before the address gate")
        XCTAssertTrue(signed(a, by: local)); XCTAssertEqual(named(a), try Wire.decodeEnvelope(bytes).name)
        await conn.abort()
    }
}
