// CarriedRequestDraft7Tests.swift — K-29-1, the M1 carry of the carried-request proposal
// (post-0.8.3.26 proposal A, DRAFT 7) onto this peer, `ecs` only:
//
//   N  the name (§3a, DRAFT 6/7): 0x00 ‖ SHA-256(ECF([root.content_hash, included keys in ECF
//      §1.3 order])) — the known-answer vector, computed by THIS peer's codec, and the
//      length-first key order at go's pair (a 33-byte key vs a 49-byte one).
//   W  the closed wrapper (§3.1, F121): every shape → 400 invalid_request with NO `request`.
//   H  the width rule (§6.3 put step 1, DRAFT 7) and F119, F118, the binding: no `request`.
//   S  every response signed and, past the receive boundary, named (§3a).
//   O  §5.2's new order: structure (400) → signature (401) → the author's deadline (403
//      request_expired) → capability (403) → … → `once` last (501 once_unsupported).
//      RE-DERIVED at 0.8.3.40 (`once` leaves the core, §2.10): there is no `once` step and no
//      `once` structure refusal; a request carrying `once` is served as if it were absent.
//   C  the carried request (§4.2a replaced): verified on its own, under its own capability.
//   K  the caller and F113's fold trigger (emit first, enforce second).
//   E  the encoder writes `{root}` when `included` is empty (F122).
//   T  (a2): the transport ends mid-frame → a best-effort signed 400, no `request`.
//
// PLANTS (each was applied to a scratch copy and reddened the named row; see the K-29-1
// report for the run):
//   P1  drop the envelope-key check in decodeEnvelope          → testW1ExtraEnvelopeKeys
//   P2  accept `included: {}`                                    → testW2EmptyIncluded
//   P3  drop closedEntityShape's fourth-key check                → testW3ExtraEntityKeys
//   P4  hashForm judges the length before the code              → testH1WidthRule
//   P5  admit a root with no content_hash                       → testH2F119AndTheEntityTest
//   P6  sort the name's keys bytewise on content, not length-first → testN2KeyOrderIsLengthFirst
//   P7  sealResponse signs nothing                               → testS1EveryResponseIsSignedAndNamed
//   P8  a mistyped EXECUTE's refusal names nothing               → testS2PastTheBoundaryIsNamed
//   P9  the caller matches `request` against the ROOT hash      → testK3NamedWrongIsDiscarded
//   P10 the fold trigger unconditional (the spike's behaviour)  → testK1TriggerOffHearsAnUnbuiltSeat
//   P11 a carried request with no expires_at admitted            → testC1CarriedRequestRules
//   P12 the deadline judged after the capability                → testO1TheOrder
//   P13 the `once` step before check_permission                 → testO1TheOrder
//   P14 (a2)'s refusal not sent                                  → testT1TransportEndsMidFrame
//   P15 encodeEnvelope writes `included: {}` when empty          → testE1EmptyIncludedEncodesAsOneEntryMap

import XCTest
import Foundation
#if canImport(Glibc)
import Glibc
#endif
@testable import EntityCoreProtocol

final class CarriedRequestDraft7Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xA6), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xA7), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xA8), count: 32))

    // MARK: - fixtures

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    /// An entity as the CBOR value it is written as on the wire (`{type, data, content_hash}`).
    func ev(_ b: BuiltEntity) throws -> CBORValue { try CBOR.decode(b.bytes) }

    /// `v`, a map, with one more pair.
    func plus(_ v: CBORValue, _ k: CBORValue, _ x: CBORValue) -> CBORValue {
        guard case let .map(p) = v else { return v }
        return .map(p + [(key: k, value: x)])
    }

    /// `v`, a map, without the text key `k`.
    func minus(_ v: CBORValue, _ k: String) -> CBORValue {
        guard case let .map(p) = v else { return v }
        return .map(p.filter { if case .text(k) = $0.key { return false } else { return true } })
    }

    func frame(_ pairs: [(CBORValue, CBORValue)]) throws -> [UInt8] {
        try CBOR.encode(.map(pairs.map { (key: $0.0, value: $0.1) }))
    }

    /// A probe EXECUTE with no author: `system/validate/echo` on the local peer — answered
    /// 401 authentication_failed once it passes the boundary.
    func probeRoot(_ rid: String) throws -> BuiltEntity {
        try Wire.buildExecute(requestID: rid, uri: "system/validate/echo", operation: "echo",
                              params: try Model.make(type: "primitive/any", fields: [("v", .uint(1))]))
    }

    /// A responder session with the client authenticated over it. Returns the peer, its
    /// `Connection`, the client's channel, and the `authenticate` response envelope.
    func established(_ connID: Int, handlers: Bool = false) async throws
        -> (Peer, Connection, SessionChannel, Envelope, [UInt8]) {
        let p = try await Peer(seed: localSeed, conformanceHandlers: handlers)
        await p.setHandshakeRateLimit(10_000)
        let (conn, remote) = try await responderSession(peer: p, connID: connID)
        let auth = try authenticateEnvelope(client, binding: remote.binding, requestID: "k29-auth")
        XCTAssertTrue(remote.writeFrame(auth))
        let read = try await readEnv(remote, "authenticate's answer")
        let a = try XCTUnwrap(read)
        XCTAssertEqual(a.root.data.uintAt("status"), 200, "precondition: authenticate")
        return (p, conn, remote, a, try Wire.decodeEnvelope(auth).name)
    }

    /// One frame read on `s`, decoded strictly — `nil` for anything but a frame.
    func readEnv(_ s: SessionChannel, _ what: String, within: Double = 10) async throws -> Envelope? {
        try await bounded(within, what) {
            guard case let .frame(b) = await onBlockingThread({ s.readFrame() }) else { return nil }
            return try Wire.decodeEnvelope(b)
        }
    }

    func status(_ e: Envelope?) -> UInt64? { e?.root.data.uintAt("status") }
    func code(_ e: Envelope?) -> String? { e?.root.data.mapValue("result")?.mapValue("data")?.textAt("code") }
    func named(_ e: Envelope?) -> [UInt8]? { e?.root.data.bytesAt("request") }
    func signed(_ e: Envelope?, by id: Identity) -> Bool {
        guard let e else { return false }
        return Wire.responseSigned(e, signerHash: id.identityHash, publicKey: id.publicKey)
    }

    /// Write `bytes` on the session and read the answer.
    func ask(_ s: SessionChannel, _ bytes: [UInt8], _ what: String) async throws -> Envelope? {
        XCTAssertTrue(s.writeFrame(bytes), "write: \(what)")
        return try await readEnv(s, what)
    }

    // MARK: - N, the name

    /// The known-answer vector (go -16-a §4; tools/spike/k29/DESIGN.md), by THIS codec.
    func testN1NameKnownAnswer() throws {
        let root = try Model.make(type: "test/request-name", fields: [("n", .uint(1))])
        let a = try Model.make(type: "test/a", fields: [("n", .uint(2))])
        let b = try Model.make(type: "test/b", fields: [("n", .uint(3))])
        XCTAssertEqual(Hex.encode(try CBOR.encode(root.data)), "a1616e01")
        let pre = Wire.requestNamePreimage(rootHash: root.hash, includedKeys: [b.hash, a.hash])
        XCTAssertEqual(pre.count, 106)
        XCTAssertEqual(Hex.encode(pre),
                       "83582100b573043411fc6130c34e369cae222202acb705e55a6ece4dac5ede2befc6caf9"
                       + "582100223f069cbbea516891fe5e87bbf16e4d7a579dffbc02f3339cfda371e224972e"
                       + "58210084f9038104a97b80e10a600e6d4fb2c25182aa0f3f1800b5ae67a860f1345e38")
        let want = "0012fb05aeb4893c06681dea29017f57ee73399fea71c36342e419e1b20132fc2d"
        XCTAssertEqual(Hex.encode(Wire.requestName(rootHash: root.hash, includedKeys: [a.hash, b.hash])), want)
        // The same name off the wire: the envelope this peer encodes, decoded strictly.
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root, included: [b, a]))
        XCTAssertEqual(Hex.encode(env.name), want)
        // With no included entries the array has one element.
        XCTAssertEqual(Wire.requestNamePreimage(rootHash: root.hash, includedKeys: []),
                       try CBOR.encode(.array([.bytes(root.hash)])))
    }

    /// ECF §1.3 order: ENCODED length first. A 33-byte key `0x00 0xff…` sorts before a 49-byte
    /// key `0x00 0x00…`; a content-bytewise sort would put the 49-byte one first.
    func testN2KeyOrderIsLengthFirst() throws {
        let k33 = [UInt8(0x00)] + [UInt8](repeating: 0xff, count: 32)
        let k49 = [UInt8](repeating: 0x00, count: 49)
        let r = [UInt8(0x00)] + [UInt8](repeating: 0x11, count: 32)
        XCTAssertTrue(k49.lexicographicallyPrecedes(k33), "antecedent: bytewise on content, 49 first")
        let pre = Wire.requestNamePreimage(rootHash: r, includedKeys: [k49, k33])
        XCTAssertEqual(pre, try CBOR.encode(.array([.bytes(r), .bytes(k33), .bytes(k49)])))
        XCTAssertEqual(Wire.requestName(rootHash: r, includedKeys: [k49, k33]),
                       Wire.requestName(rootHash: r, includedKeys: [k33, k49]), "order in does not matter")
    }

    // MARK: - W, the closed wrapper (F121)

    /// ① an extra key in the envelope map — text, integer, and a byte string spelling `root`
    /// beside the real root. Each → 400 invalid_request, signed, NO `request`; the honest R is
    /// served and named.
    func testW1ExtraEnvelopeKeys() async throws {
        let (_, conn, s, _, _) = try await established(701)
        defer { s.close() }
        let root = try probeRoot("w1")
        let r = try ev(root)
        let honest = try Wire.encodeEnvelope(root: root)
        let shapes: [(String, [UInt8])] = [
            ("text key", try frame([(.text("root"), r), (.text("zz"), .uint(1))])),
            ("integer key", try frame([(.text("root"), r), (.uint(1), .uint(0))])),
            ("bytes key spelling root", try frame([(.text("root"), r), (.bytes(Array("root".utf8)), r)])),
            ("only a bytes key spelling root", try frame([(.bytes(Array("root".utf8)), r)])),
        ]
        for (what, f) in shapes {
            let a = try await ask(s, f, what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), "invalid_request", what)
            XCTAssertNil(named(a), "\(what): a pre-boundary refusal names nothing")
            XCTAssertTrue(signed(a, by: local), "\(what): signed")
        }
        let h = try await ask(s, honest, "honest R")
        XCTAssertEqual(status(h), 401, "the probe passes the boundary (no author)")
        XCTAssertEqual(named(h), try Wire.decodeEnvelope(honest).name)
        await conn.abort()
    }

    /// ④ `included: {}`, and `included` that is not a map.
    func testW2EmptyIncluded() async throws {
        let (_, conn, s, _, _) = try await established(702)
        defer { s.close() }
        let r = try ev(try probeRoot("w2"))
        for (what, inc) in [("included: {}", CBORValue.map([])), ("included not a map", .uint(0))] {
            let a = try await ask(s, try frame([(.text("root"), r), (.text("included"), inc)]), what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), "invalid_request", what)
            XCTAssertNil(named(a), what)
        }
        await conn.abort()
    }

    /// ② an extra key in the root's entity map; ③ an extra key in one included entity's map.
    /// A key INSIDE `data` stays open (the content hash covers it).
    func testW3ExtraEntityKeys() async throws {
        let (_, conn, s, _, _) = try await established(703)
        defer { s.close() }
        let root = try probeRoot("w3")
        let carried = try Model.make(type: "primitive/any", fields: [("x", .uint(1))])
        let r = try ev(root), c = try ev(carried)
        let rows: [(String, [UInt8])] = [
            ("② root map", try frame([(.text("root"), plus(r, .text("zz"), .uint(1)))])),
            ("② root map, integer key", try frame([(.text("root"), plus(r, .uint(9), .uint(1)))])),
            ("③ included entity map", try frame([(.text("root"), r),
                                                (.text("included"), .map([(key: .bytes(carried.hash), value: plus(c, .text("zz"), .uint(1)))]))])),
        ]
        for (what, f) in rows {
            let a = try await ask(s, f, what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), "invalid_request", what)
            XCTAssertNil(named(a), what)
        }
        // Open inside `data`: an unknown member of an included entity's data is content.
        let open = try Model.make(type: "primitive/any", fields: [("x", .uint(1)), ("unknown", .text("ok"))])
        let a = try await ask(s, try Wire.encodeEnvelope(root: root, included: [open]), "open data")
        XCTAssertEqual(status(a), 401, "passes the boundary")
        XCTAssertNotNil(named(a))
        await conn.abort()
    }

    // MARK: - H, the width rule, F119, the binding, F118

    /// The DRAFT 7 width rule on the root's content_hash and on an included KEY.
    func testH1WidthRule() async throws {
        let (_, conn, s, _, _) = try await established(704)
        defer { s.close() }
        let r = try ev(try probeRoot("h1"))
        let d32 = [UInt8](repeating: 0x5a, count: 32)
        let rows: [(String, [UInt8], String)] = [
            ("0x02 at 33 bytes", [0x02] + d32, "unsupported_content_hash_format"),
            ("0x02 at 65 bytes", [0x02] + d32 + d32, "unsupported_content_hash_format"),
            ("0x01 at 33 bytes", [0x01] + d32, "unsupported_content_hash_format"),
            ("the format byte alone", [0x00], "invalid_request"),
            ("a reserved code alone (empty digest)", [0x02], "invalid_request"),
            ("empty", [], "invalid_request"),
            ("truncated varint", [0x80], "invalid_request"),
            ("non-minimal varint 0x80 0x00", [0x80, 0x00] + d32, "invalid_request"),
            ("0x00 at 32 bytes", [0x00] + [UInt8](repeating: 0x5a, count: 31), "invalid_request"),
            ("0x00 at 34 bytes", [0x00] + d32 + [0x01], "invalid_request"),
        ]
        for (what, h, want) in rows {
            let root = plus(minus(r, "content_hash"), .text("content_hash"), .bytes(h))
            let a = try await ask(s, try frame([(.text("root"), root)]), "root " + what)
            XCTAssertEqual(status(a), 400, "root " + what); XCTAssertEqual(code(a), want, "root " + what)
            XCTAssertNil(named(a), "root " + what)
            // The same hash as an included KEY (over an honest entity).
            let c = try ev(try Model.make(type: "primitive/any", fields: [("x", .uint(2))]))
            let b = try await ask(s, try frame([(.text("root"), r), (.text("included"), .map([(key: .bytes(h), value: c)]))]),
                                  "key " + what)
            XCTAssertEqual(status(b), 400, "key " + what); XCTAssertEqual(code(b), want, "key " + what)
            XCTAssertNil(named(b), "key " + what)
        }
        await conn.abort()
    }

    /// F119 and put step 1's entity test: a root with no content_hash (a `renew`, which would
    /// run), no type, a non-text type, an empty type, no data → 400 invalid_request, no
    /// `request`, never executed.
    func testH2F119AndTheEntityTest() async throws {
        let (_, conn, s, _, _) = try await established(705)
        defer { s.close() }
        let renew = try ev(try Wire.buildExecute(requestID: "f119", uri: "system/protocol/connect",
                                                 operation: "renew", params: try Model.emptyParams()))
        let rows: [(String, CBORValue)] = [
            ("no content_hash (renew)", minus(renew, "content_hash")),
            ("no type", minus(renew, "type")),
            ("a type that is not text", plus(minus(renew, "type"), .text("type"), .uint(7))),
            ("an empty type", plus(minus(renew, "type"), .text("type"), .text(""))),
            ("no data", minus(renew, "data")),
        ]
        for (what, root) in rows {
            let a = try await ask(s, try frame([(.text("root"), root)]), what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), "invalid_request", what)
            XCTAssertNil(named(a), what)
        }
        await conn.abort()
    }

    /// A root failing its hash and a mis-keyed included entry → hash_mismatch; a non-canonical
    /// envelope → non_canonical_ecf. Each a signed refusal with NO `request` and the salvaged
    /// request_id kept.
    func testH3BindingAndCanonicalNoName() async throws {
        let (_, conn, s, _, _) = try await established(706)
        defer { s.close() }
        let root = try probeRoot("h3")
        let r = try ev(root)
        let c1 = try Model.make(type: "primitive/any", fields: [("x", .uint(1))])
        let c2 = try Model.make(type: "primitive/any", fields: [("x", .uint(2))])
        let wrongHash = plus(minus(r, "content_hash"), .text("content_hash"), .bytes(c1.hash))
        let rows: [(String, [UInt8], String)] = [
            ("root fails its hash", try frame([(.text("root"), wrongHash)]), "hash_mismatch"),
            ("mis-keyed included", try frame([(.text("root"), r), (.text("included"), .map([(key: .bytes(c1.hash), value: try ev(c2))]))]),
             "hash_mismatch"),
        ]
        for (what, f, want) in rows {
            let a = try await ask(s, f, what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), want, what)
            XCTAssertNil(named(a), what)
            XCTAssertEqual(a?.root.data.textAt("request_id"), "h3", "\(what): the salvaged request_id is kept")
        }
        // Non-canonical: the honest bytes with the envelope's head written non-minimally.
        let honest = try Wire.encodeEnvelope(root: root)
        XCTAssertEqual(honest[0], 0xa1)
        let a = try await ask(s, [0xb8, 0x01] + honest.dropFirst(), "non-minimal map head")
        XCTAssertEqual(status(a), 400); XCTAssertEqual(code(a), "non_canonical_ecf")
        XCTAssertNil(named(a))
        await conn.abort()
    }

    // MARK: - S, every response signed; named past the boundary

    /// `authenticate`'s, `renew`'s, a handler's result and a refusal: each signed by the
    /// responder (target = the response root's hash, signer = its identity, no `algorithm`) and carrying `request` = the envelope's name.
    func testS1EveryResponseIsSignedAndNamed() async throws {
        let (p, conn, s, auth, authName) = try await established(707)
        defer { s.close() }
        XCTAssertTrue(signed(auth, by: local), "authenticate's response is signed")
        XCTAssertEqual(named(auth), authName, "authenticate's response names its envelope")
        let sig = try XCTUnwrap(auth.included.values.first {
            $0.type == "system/signature" && ($0.data.bytesAt("target")?.elementsEqual(auth.root.contentHash ?? []) ?? false) })
        XCTAssertEqual(sig.data.bytesAt("signer"), local.identityHash)
        XCTAssertNil(sig.data.mapValue("algorithm"), "C DRAFT 5 item 7a: algorithm is never emitted")
        // renew
        let renew = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "s1-renew", uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()))
        let rn = try await ask(s, renew, "renew")
        XCTAssertEqual(status(rn), 200)
        XCTAssertTrue(signed(rn, by: local)); XCTAssertEqual(named(rn), try Wire.decodeEnvelope(renew).name)
        // a handler result (tree:get under the session's grant). The grant is the one `renew`
        // delivered: §4.2 (0.8.3.38, -P) revokes the authenticate token the renew replaced.
        // BEFORE (until 2026-11-27): the authenticate token, which is now 403 capability_revoked.
        let renewed = try XCTUnwrap(rn)
        let tok = try XCTUnwrap(renewed.included.values.first { $0.type == "system/capability/token" })
        let exec = try Wire.buildExecute(requestID: "s1-get", uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: tok.contentHash,
                                         resourceTargets: ["system/type/system/peer"], audience: local.peerID)
        var inc: [BuiltEntity] = [try client.signatureEntity(target: exec.hash), client.peerEntity]
        for e in renewed.included.values where e.type != "system/signature" || !(e.data.bytesAt("target")?.elementsEqual(renewed.root.contentHash ?? []) ?? false) {
            inc.append(try Model.make(type: e.type, data: e.data))
        }
        var seen = Set<HashKey>()
        inc = inc.filter { seen.insert(HashKey($0.hash)).inserted }
        let get = try Wire.encodeEnvelope(root: exec, included: inc)
        let g = try await ask(s, get, "tree get")
        XCTAssertEqual(status(g), 200, "\(code(g) ?? "")")
        XCTAssertTrue(signed(g, by: local)); XCTAssertEqual(named(g), try Wire.decodeEnvelope(get).name)
        // a refusal past the boundary (no author → 401)
        let probe = try Wire.encodeEnvelope(root: try probeRoot("s1-401"))
        let f = try await ask(s, probe, "401")
        XCTAssertEqual(status(f), 401)
        XCTAssertTrue(signed(f, by: local)); XCTAssertEqual(named(f), try Wire.decodeEnvelope(probe).name)
        _ = p
        await conn.abort()
    }

    /// Refusals made past the receive boundary but before admission carry `request`: an
    /// integer `operation` (F114/F117), a mistyped `expires_at`, and `503 session_closing`.
    /// 0.8.3.40: an integer `once` is no longer mistyped — `once` is no member, so it is ignored
    /// and the probe meets the refusal it meets without it (401, no `author`), still named.
    /// BEFORE (until 2026-12-01): an integer `once` was a member-types 400.
    func testS2PastTheBoundaryIsNamed() async throws {
        let (_, conn, s, _, _) = try await established(708)
        defer { s.close() }
        let r = try ev(try probeRoot("s2"))
        for (what, k, v) in [("integer operation", "operation", CBORValue.uint(7)),
                             ("text expires_at", "expires_at", .text("soon"))] {
            guard let data = r.mapValue("data") else { return XCTFail("data") }
            let root = try Model.make(type: Wire.executeType, data: plus(minus(data, k), .text(k), v))
            let bytes = try Wire.encodeEnvelope(root: root)
            let a = try await ask(s, bytes, what)
            XCTAssertEqual(status(a), 400, what); XCTAssertEqual(code(a), "invalid_request", what)
            XCTAssertEqual(named(a), try Wire.decodeEnvelope(bytes).name, "\(what): named")
            XCTAssertTrue(signed(a, by: local), what)
        }
        guard let data = r.mapValue("data") else { return XCTFail("data") }
        let onceRoot = try Model.make(type: Wire.executeType, data: plus(minus(data, "once"), .text("once"), .uint(1)))
        let onceBytes = try Wire.encodeEnvelope(root: onceRoot)
        let o = try await ask(s, onceBytes, "integer once")
        XCTAssertEqual(status(o), 401, "integer once is ignored (0.8.3.40): the unauthored probe's own 401")
        XCTAssertEqual(code(o), "authentication_failed")
        XCTAssertEqual(named(o), try Wire.decodeEnvelope(onceBytes).name, "integer once: named")
        await conn.abort()
    }

    /// `503 session_closing` names the envelope it refuses (F108's kept-503 row is about this
    /// answer). The session is held open by an outstanding outbound call of the peer's.
    func testS3SessionClosingIsNamed() async throws {
        let f = try await ReentryFixture()
        try await f.send(try f.requestDispatchOutbound("s3-hold"), "dispatch-outbound")
        _ = try await readRemote(f.remote, within: 10, "the reentry (left unanswered)")
        await f.conn.close()
        let probe = try Wire.encodeEnvelope(root: try probeRoot("s3-late"))
        XCTAssertTrue(f.remote.writeFrame(probe))
        let a = try await readEnv(f.remote, "503")
        XCTAssertEqual(status(a), 503); XCTAssertEqual(code(a), "session_closing")
        XCTAssertEqual(named(a), try Wire.decodeEnvelope(probe).name)
        XCTAssertTrue(signed(a, by: f.local))
        await f.close()
    }

    /// F120, the broken copy: a copy of R with the author's signature altered gets a signed
    /// 401 named as the COPY's envelope, which is not R's name.
    func testS4TheBrokenCopyIsNamedAsTheCopy() async throws {
        let (_, conn, s, auth, _) = try await established(709)
        defer { s.close() }
        let tok = try XCTUnwrap(auth.included.values.first { $0.type == "system/capability/token" })
        let exec = try Wire.buildExecute(requestID: "s4-r", uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: tok.contentHash,
                                         resourceTargets: ["system/type/system/peer"], audience: local.peerID)
        let good = try client.signatureEntity(target: exec.hash)
        guard var sb = good.data.bytesAt("signature") else { return XCTFail("signature bytes") }
        sb[0] ^= 0x01
        let bad = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(exec.hash)), ("signer", .bytes(client.identityHash)),
            ("signature", .bytes(sb))])
        let rest = auth.included.values.filter { $0.type != "system/signature" }.map { try! Model.make(type: $0.type, data: $0.data) }
        let copy = try Wire.encodeEnvelope(root: exec, included: [bad, client.peerEntity] + rest)
        let real = try Wire.encodeEnvelope(root: exec, included: [good, client.peerEntity] + rest)
        let a = try await ask(s, copy, "the broken copy")
        XCTAssertEqual(status(a), 401)
        XCTAssertEqual(named(a), try Wire.decodeEnvelope(copy).name)
        XCTAssertNotEqual(named(a), try Wire.decodeEnvelope(real).name, "the copy's name is not R's")
        await conn.abort()
    }

    // MARK: - O, §5.2's order; C, the carried request

    /// The session (connID 1) is the client's; requests are built here and dispatched in process.
    func dispatchRow(_ p: Peer, author: Identity, cap: BuiltEntity, capIncluded: [BuiltEntity],
                     expiresAt: UInt64? = nil, once: Bool? = nil, badSignature: Bool = false,
                     targets: [String] = ["system/type/system/peer"], connID: Int = 1) async throws -> (UInt64?, String?) {
        let exec = try Wire.buildExecute(requestID: "o", uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: author.identityHash, capability: cap.hash,
                                         resourceTargets: targets, audience: local.peerID,
                                         expiresAt: expiresAt, once: once)
        let sig = try author.signatureEntity(target: badSignature ? cap.hash : exec.hash)
        var seen = Set<HashKey>()
        let inc = ([sig, author.peerEntity, cap] + capIncluded).filter { seen.insert(HashKey($0.hash)).inserted }
        let r = try await p.dispatchEstablished(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc)),
                                                connID: connID, as: client)
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// A token the LOCAL peer issues to `grantee`, over `system/tree:get` on `resources`.
    func token(to grantee: Identity, resources: [String] = ["/*/*"]) throws -> (BuiltEntity, [BuiltEntity]) {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("get")]))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("created_at", .uint(now() - 1000)),
        ]))
        return (cap, [try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    /// §5.2's order (carried-request §3, §9's order rows): an expired request with a bad
    /// signature → 401; an expired, validly signed request outside its capability → 403
    /// request_expired; a `once` request outside its capability → 403, never 501; `once`
    /// within it → 501 once_unsupported; structure (once with no expires_at) → 400 before all.
    /// 0.8.3.40 (§2.10): `once` within the capability is served (200); `once` with no
    /// `expires_at` is not structure, so a bad signature is the signature step's 401.
    /// BEFORE (until 2026-12-01): 501 once_unsupported and 400 invalid_request.
    func testO1TheOrder() async throws {
        let p = try await Peer(seed: localSeed)
        let (cap, ci) = try token(to: client)
        let (narrow, ni) = try token(to: client, resources: ["/" + local.peerID + "/nothing/*"])
        let past = now() - Capability.SKEW_S_MS - 5_000
        let later = now() + 60_000
        var r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci)
        XCTAssertEqual(r.0, 200, "antecedent: own session, no expires_at (\(r.1 ?? ""))")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, expiresAt: later)
        XCTAssertEqual(r.0, 200, "own session, a live expires_at")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, expiresAt: past)
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, expiresAt: now() - Capability.SKEW_S_MS + 10_000)
        XCTAssertEqual(r.0, 200, "within the skew: expired only at or past expires_at + S")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, expiresAt: past, badSignature: true)
        XCTAssertEqual(r.0, 401, "a forgery first"); XCTAssertEqual(r.1, "authentication_failed")
        r = try await dispatchRow(p, author: client, cap: narrow, capIncluded: ni, expiresAt: past)
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired", "the deadline before the capability")
        r = try await dispatchRow(p, author: client, cap: narrow, capIncluded: ni, expiresAt: later, once: true)
        XCTAssertEqual(r.0, 403, "once outside the capability is 403, never 501"); XCTAssertEqual(r.1, "capability_denied")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, expiresAt: later, once: true)
        XCTAssertEqual(r.0, 200, "once is an unknown member, ignored (\(r.1 ?? ""))")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, once: true, badSignature: true)
        XCTAssertEqual(r.0, 401, "once with no expires_at is no structure refusal: the signature")
        XCTAssertEqual(r.1, "authentication_failed")
        r = try await dispatchRow(p, author: client, cap: cap, capIncluded: ci, once: false)
        XCTAssertEqual(r.0, 200, "once: false is no request for at-most-once")
    }

    /// `once` with no author (non-connect and connect), and on a session operation.
    /// RE-DERIVED at 0.8.3.40 (§2.10): `once` is ignored, so an unauthored non-connect EXECUTE
    /// is the signature step's 401 (§5.2), and `renew` is served (§4.7 step 4 no longer refuses
    /// `once`). BEFORE (until 2026-12-01): both 400 invalid_request.
    func testO2OnceWithNoAuthorHasNoKey() async throws {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        for (uri, op, want, code) in [("system/validate/echo", "echo", UInt64(401), Optional("authentication_failed")),
                                      ("system/protocol/connect", "renew", 200, nil)] {
            let exec = try Wire.buildExecute(requestID: "o2", uri: uri, operation: op, params: try Model.emptyParams(),
                                             expiresAt: now() + 60_000, once: true)
            let r = try await p.dispatchEstablished(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec)), as: client)
            XCTAssertEqual(r.response.entity.data.uintAt("status"), want, uri)
            if let code {
                XCTAssertEqual(r.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), code, uri)
            }
        }
    }

    /// §4.2a replaced. A CARRIED request (author ≠ the session's peer): with no expires_at →
    /// 400 invalid_request (unprotected); with one, under its OWN capability → it executes; under
    /// the session peer's capability (a grant that covers it, held by the carrier) → refused —
    /// the carrier's authority is never lent (M-2); expired → 403 request_expired. A replay
    /// within its expiry executes again (the *Not provided* row: no at-most-once without `once`).
    func testC1CarriedRequestRules() async throws {
        let p = try await Peer(seed: localSeed)
        let (mine, mi) = try token(to: other)
        let (carriers, cri) = try token(to: client)
        let later = now() + 60_000
        var r = try await dispatchRow(p, author: other, cap: mine, capIncluded: mi)
        XCTAssertEqual(r.0, 400); XCTAssertEqual(r.1, "invalid_request", "a carried request carries expires_at")
        r = try await dispatchRow(p, author: other, cap: mine, capIncluded: mi, expiresAt: later)
        XCTAssertEqual(r.0, 200, "verified on its own, whoever sent it (\(r.1 ?? ""))")
        r = try await dispatchRow(p, author: other, cap: mine, capIncluded: mi, expiresAt: later)
        XCTAssertEqual(r.0, 200, "a replay within its expiry executes again (Not provided)")
        r = try await dispatchRow(p, author: other, cap: carriers, capIncluded: cri, expiresAt: later)
        XCTAssertEqual(r.0, 403, "the carrier's grant is never lent"); XCTAssertEqual(r.1, "capability_denied")
        r = try await dispatchRow(p, author: other, cap: mine, capIncluded: mi, expiresAt: now() - Capability.SKEW_S_MS - 1)
        XCTAssertEqual(r.0, 403); XCTAssertEqual(r.1, "request_expired")
        r = try await dispatchRow(p, author: other, cap: mine, capIncluded: mi, expiresAt: later, badSignature: true)
        XCTAssertEqual(r.0, 401, "verified on its own signature")
    }

    // MARK: - K, the caller, and the fold trigger (F113)

    /// The fixture's peer originates a reentry EXECUTE to the remote (the session's peer is the
    /// fixture's `client`). The remote answers with `respond(reentryEnvelope)`; the result is
    /// what dispatch-outbound relays: 200 when the caller ACCEPTED the answer, 503 recv_timeout
    /// when it discarded it and waited to the deadline.
    func callerRow(_ respond: (ReentryFixture, Envelope) throws -> [UInt8]) async throws
        -> (UInt64?, String?, Int) {
        let f = try await ReentryFixture()
        try await f.send(try f.requestDispatchOutbound("k-\(UUID().uuidString.prefix(8))", deadlineMs: .uint(400)), "dispatch")
        let read = try await readEnv(f.remote, "reentry")
        let reentry = try XCTUnwrap(read)
        XCTAssertTrue(f.remote.writeFrame(try respond(f, reentry)))
        let out = try await readEnv(f.remote, "dispatch-outbound's answer")
        let discarded = await f.conn.discardedResponses
        await f.close()
        let st = status(out)
        let resultCode = st == 200 ? nil : code(out)
        return (st, resultCode, discarded)
    }

    /// The remote's answer to the reentry: optionally named, optionally signed by `signer`.
    func answer(_ reentry: Envelope, request: [UInt8]?, signer: Identity?, extraWrapperKey: Bool = false) throws -> [UInt8] {
        let rid = reentry.root.data.textAt("request_id") ?? ""
        let root = try Wire.buildResponse(requestID: rid, status: 200, result: try Model.emptyParams())
        if let s = signer { return try Wire.sealResponse(root: root, included: [], request: request, signer: s) }
        var sealed = root
        if let r = request, case let .map(p) = root.data {
            sealed = try Model.make(type: root.type, data: .map(p + [(key: .text("request"), value: .bytes(r))]))
        }
        if extraWrapperKey { return try frame([(.text("root"), try ev(sealed)), (.text("zz"), .uint(1))]) }
        return try Wire.encodeEnvelope(root: sealed)
    }

    /// THE FOLD (0.8.3.27; K-30 §2.1 item 1): §3a, K-1 and K-2 always on, the switch and its
    /// off arm deleted. An unsigned, unnamed response is DISCARDED (the call waits to its
    /// deadline, counted); a session proof without `channel` and `declarations` is REFUSED in
    /// both directions — `401 authentication_failed` at the responder, a first-frame defect at
    /// the initiator. BEFORE: this was the trigger's OFF arm (testK1TriggerOffHearsAnUnbuiltSeat),
    /// which heard the response and accepted both proofs; plants FT1–FT3 retired with it, and
    /// K-30's S1/S2 (a stale off arm restored) redden this row.
    func testK1TheFoldDiscardsTheUnsignedAndRefusesTheBareProof() async throws {
        let r = try await callerRow { _, re in try self.answer(re, request: nil, signer: nil) }
        XCTAssertEqual(r.0, 503, "an unsigned unnamed response is discarded"); XCTAssertEqual(r.1, "recv_timeout")
        XCTAssertEqual(r.2, 1, "and counted")
        // The proof without channel/declarations, both directions.
        let p = try await Peer(seed: localSeed)
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(31, binding: h, role: .responder)
        let proof = try Peer.sessionProof(role: "initiator", peerID: client.peerID, binding: h, declarations: nil, channel: nil)
        let x = try Wire.buildExecute(requestID: "k1-auth", uri: "system/protocol/connect", operation: "authenticate",
                                      params: try authenticateParams(client))
        let env = try Wire.encodeEnvelope(root: x, included: [client.peerEntity, proof, try client.signatureEntity(target: proof.hash)])
        let a = await p.dispatchRecorded(try Wire.decodeEnvelope(env), connID: 31, outbound: nil)
        XCTAssertEqual(a.response.entity.data.uintAt("status"), 401, "a proof without channel/declarations is refused")
        XCTAssertEqual(a.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), "authentication_failed")
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(local.peerID)), ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(now()))])
        let rp = try Peer.sessionProof(role: "responder", peerID: local.peerID, binding: h, declarations: nil, channel: nil)
        let first = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hello, included: [
            local.peerEntity, rp, try local.signatureEntity(target: rp.hash)]))
        XCTAssertNotNil(PeerClient.firstFrameDefect(first, expecting: local.peerID, binding: h),
                        "the initiator refuses a responder proof without channel/declarations")
    }

    /// The fold's positive half: a signed, named response is accepted; the unsigned one is not.
    /// (BEFORE: the trigger's ON arm, `testK2TriggerOnDiscardsTheUnsigned`, which set the
    /// switch this row no longer has.)
    func testK2SignedAndNamedIsAccepted() async throws {
        let r = try await callerRow { _, re in try self.answer(re, request: nil, signer: nil) }
        XCTAssertEqual(r.0, 503); XCTAssertEqual(r.1, "recv_timeout"); XCTAssertEqual(r.2, 1)
        let good = try await callerRow { f, re in try self.answer(re, request: re.name, signer: f.client) }
        XCTAssertEqual(good.0, 200, "a signed, named response is accepted"); XCTAssertEqual(good.2, 0)
    }

    /// Held to BOTH, whatever the trigger: signed by the session's peer but naming the ROOT
    /// hash, or another envelope → discarded; named right but signed by a stranger, or with a
    /// signature that does not verify → discarded; signed with no `request` → discarded (a
    /// no-name refusal ends nothing); an open wrapper → discarded. Every one is counted.
    func testK3NamedWrongIsDiscarded() async throws {
        let stranger = try Identity(seed: Array(repeating: 0xAF, count: 32))
        let rows: [(String, (ReentryFixture, Envelope) throws -> [UInt8])] = [
            ("names the root hash", { f, re in try self.answer(re, request: re.root.contentHash, signer: f.client) }),
            ("names another envelope", { f, re in try self.answer(re, request: [0x00] + [UInt8](repeating: 7, count: 32), signer: f.client) }),
            ("signed by a stranger", { _, re in try self.answer(re, request: re.name, signer: stranger) }),
            ("named, unsigned", { _, re in try self.answer(re, request: re.name, signer: nil) }),
            ("signed, no request", { f, re in try self.answer(re, request: nil, signer: f.client) }),
            ("an open wrapper", { _, re in try self.answer(re, request: nil, signer: nil, extraWrapperKey: true) }),
        ]
        for (what, respond) in rows {
            let r = try await callerRow(respond)
            XCTAssertEqual(r.0, 503, "\(what): the call waited to its deadline"); XCTAssertEqual(r.1, "recv_timeout", what)
            XCTAssertEqual(r.2, 1, "\(what): discarded and counted")
        }
        let ok = try await callerRow { f, re in try self.answer(re, request: re.name, signer: f.client) }
        XCTAssertEqual(ok.0, 200, "the right answer is accepted"); XCTAssertEqual(ok.2, 0)
    }

    /// §6.12 `protocol_error` (core 0.8.3.27): a response the caller ACCEPTS — signed by the
    /// session's peer over its root, naming the envelope it answers — but that is malformed ends
    /// as `502 protocol_error`: an error status with no `code`, no `status`, no `result`. It is
    /// accepted (nothing discarded), so it is not `recv_timeout`. The control: a well-formed error
    /// is relayed (dispatch-outbound answers 200, carrying it). K-30 reconciliation; red before
    /// PeerCapabilityHandler's `responseWellFormed` (each malformed row relayed as 200).
    func testK4AcceptedButMalformedIsProtocolError() async throws {
        func reply(_ data: [(String, CBORValue)]) -> (ReentryFixture, Envelope) throws -> [UInt8] {
            { f, re in
                let root = try Model.make(type: Wire.responseType,
                                          fields: [("request_id", .text(re.root.data.textAt("request_id") ?? ""))] + data)
                return try Wire.sealResponse(root: root, included: [], request: re.name, signer: f.client)
            }
        }
        let noCode = try ev(try Model.make(type: "system/protocol/error", fields: [("message", .text("no code"))]))
        let withCode = try ev(try Wire.errorEntity(code: "not_found"))
        let rows: [(String, [(String, CBORValue)])] = [
            ("an error status with no code", [("status", .uint(404)), ("result", noCode)]),
            ("no status", [("result", try ev(try Model.emptyParams()))]),
            ("no result", [("status", .uint(200))]),
            ("a status that is not a uint", [("status", .text("200")), ("result", try ev(try Model.emptyParams()))]),
        ]
        for (what, data) in rows {
            let r = try await callerRow(reply(data))
            XCTAssertEqual(r.0, 502, "\(what): 502"); XCTAssertEqual(r.1, "protocol_error", what)
            XCTAssertEqual(r.2, 0, "\(what): accepted by §3.3's tests, not discarded")
        }
        let ok = try await callerRow(reply([("status", .uint(404)), ("result", withCode)]))
        XCTAssertEqual(ok.0, 200, "a well-formed error is relayed"); XCTAssertEqual(ok.2, 0)
    }

    // MARK: - E, the encoder (F122)

    /// An envelope with no included entries encodes as a ONE-entry map `{root}`, and a sealed
    /// response always carries its signature in `included`.
    func testE1EmptyIncludedEncodesAsOneEntryMap() throws {
        let root = try probeRoot("e1")
        let bytes = try Wire.encodeEnvelope(root: root, included: [])
        XCTAssertEqual(bytes[0], 0xa1, "a one-entry map")
        guard case let .map(top) = try CBOR.decode(bytes) else { return XCTFail("not a map") }
        XCTAssertEqual(top.count, 1)
        XCTAssertNoThrow(try Wire.decodeEnvelope(bytes), "and this peer reads its own")
        let resp = try Wire.sealResponse(root: try Wire.buildResponse(requestID: "e1", status: 200, result: try Model.emptyParams()),
                                         included: [], request: nil, signer: local)
        guard case let .map(rt) = try CBOR.decode(resp) else { return XCTFail("not a map") }
        XCTAssertEqual(rt.count, 2, "{root, included: {signature}}")
    }

    // MARK: - T, (a2)

    /// The transport ends MID-FRAME with no CLOSE (the remote half-closes after a partial
    /// frame): the peer's write side is open, so (a2)'s best-effort 400 invalid_request is sent
    /// — signed, no `request` — and then the session ends. A CLOSE off a frame boundary ends it
    /// with no byte (§4.0), which ScopeAlgebraTests' rows keep.
    func testT1TransportEndsMidFrame() async throws {
        let (_, conn, s, _, _) = try await established(710)
        defer { s.close() }
        let honest = try Wire.encodeEnvelope(root: try probeRoot("t1"))
        XCTAssertTrue(s.writeMessageForTesting(type: SessionSuite.typeData, body: Wire.frame(honest).dropLast(3).map { $0 }))
        shutdown(s.socket.fd, Int32(SHUT_WR))
        let a = try await readEnv(s, "(a2)'s refusal")
        XCTAssertEqual(status(a), 400); XCTAssertEqual(code(a), "invalid_request")
        XCTAssertNil(named(a)); XCTAssertTrue(signed(a, by: local))
        let end = try await readFrameBounded(s, "the end")
        if case .frame = end { XCTFail("nothing follows the refusal") }
        await conn.abort()
    }
}
