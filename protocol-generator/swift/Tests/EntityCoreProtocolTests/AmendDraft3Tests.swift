// AmendDraft3Tests.swift — K-32-1: amendment
// PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF, DRAFT 3 (2026-10-18),
// Part D's D-10…D-14, built on the vendored 0.8.3.28 text. One test (or group) per ruling:
//
//   D-10 (F151)   a core `get` with no `resource` is checked on its prefix (the root) → 403;
//                 under a catch-all grant, absent == `targets: [""]` (CORE-RESOURCE-TWO-EMPTIES-1 (a)).
//   D-11 (F152)   a stated minimum is member types: `targets: []` and `request_id: ""` → 400
//                 invalid_request; `targets: [P], exclude: [P]` stays 400 path_required.
//   D-12 (F154)   inside D-4's hash-format cause, malformed before unsupported, order-independent.
//   D-13 (F155 a) a connect EXECUTE carrying `author`/`capability`/`audience`/`expires_at` → 400 at
//                 §4.7 step 4, after 501 and 409; and the sender half.
//   D-14 (F155 b) resource admission canonicalizes every `exclude` entry too → 400 invalid_path.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class AmendDraft3Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD1), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func st(_ r: Peer.DispatchResult) -> (UInt64?, String?) {
        let d = r.response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
    func assertAnswer(_ r: (UInt64?, String?), _ status: UInt64, _ code: String?, _ why: String,
                      file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(r.0, status, "\(why): answered \(r.0.map(String.init) ?? "nil") \(r.1 ?? "")", file: file, line: line)
        if let c = code { XCTAssertEqual(r.1, c, why, file: file, line: line) }
    }

    /// A token the local peer issues to `grantee`: every handler and operation, `resources`.
    func token(to grantee: Identity, resources: [String] = ["/*/*"]) throws -> (BuiltEntity, [BuiltEntity]) {
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("*")]))])),
                ("operations", .textMap([("include", .array([.text("*")]))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("created_at", .uint(now() - 600_000)),
        ]))
        return (cap, [try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    /// An EXECUTE built RAW, signed by `author` when given, `inc` in `included`.
    func raw(_ fields: [(String, CBORValue)], author: Identity? = nil, inc: [BuiltEntity] = []) throws -> Envelope {
        let exec = try Model.make(type: Wire.executeType, data: .textMap(fields))
        var all: [BuiltEntity] = []
        if let a = author { all += [try a.signatureEntity(target: exec.hash), a.peerEntity] }
        all += inc
        var seen = Set<HashKey>()
        all = all.filter { seen.insert(HashKey($0.hash)).inserted }
        return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: all))
    }

    func emptyParamsValue() throws -> CBORValue { try CBOR.decode(try Model.emptyParams().bytes) }

    /// An authored tree `get` from `client` under `cap`; `resource` written as given (nil = absent).
    func treeGet(_ rid: String, cap: BuiltEntity, resource: CBORValue?, extra: [(String, CBORValue)] = []) throws -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [
            ("request_id", .text(rid)), ("uri", .text("/" + local.peerID + "/system/tree")), ("operation", .text("get")),
            ("params", try CBOR.decode(try Model.make(type: "system/tree/get-request", fields: []).bytes)),
            ("author", .bytes(client.identityHash)), ("capability", .bytes(cap.hash)), ("audience", .text(local.peerID)),
        ]
        if let r = resource { f.append(("resource", r)) }
        for (k, v) in extra { f.removeAll { $0.0 == k }; f.append((k, v)) }
        return f
    }
    func targets(_ t: [String], exclude: [String]? = nil) -> CBORValue {
        var m: [(String, CBORValue)] = [("targets", .array(t.map { .text($0) }))]
        if let e = exclude { m.append(("exclude", .array(e.map { .text($0) }))) }
        return .textMap(m)
    }

    func established(_ p: Peer, _ connID: Int) async throws {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(connID, binding: h, role: .responder)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(client, binding: h, requestID: "d3-auth"))
        let r = await p.dispatchRecorded(env, connID: connID, outbound: nil)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, "precondition: authenticate")
    }

    /// A connect EXECUTE built raw: `operation`, empty params, plus `extra` members.
    func connect(_ rid: String, _ operation: String, _ extra: [(String, CBORValue)] = [],
                 params: BuiltEntity? = nil, inc: [BuiltEntity] = []) throws -> Envelope {
        var f: [(String, CBORValue)] = [
            ("request_id", .text(rid)), ("uri", .text("system/protocol/connect")), ("operation", .text(operation)),
            ("params", try CBOR.decode(try (params ?? Model.emptyParams()).bytes)),
        ]
        for (k, v) in extra { f.removeAll { $0.0 == k }; f.append((k, v)) }
        return try raw(f, inc: inc)
    }

    func rawAuthenticate(binding h: [UInt8], _ extra: [(String, CBORValue)]) throws -> Envelope {
        let p = try authenticateParams(client)
        let proof = try Peer.sessionProof(role: "initiator", peerID: client.peerID, binding: h,
                                          declarations: p.hash, channel: ChannelBinding.ecs.rawValue)
        return try connect("d3-a", "authenticate", extra, params: p,
                           inc: [client.peerEntity, proof, try client.signatureEntity(target: proof.hash)])
    }

    // MARK: - D-10

    /// D-10 (F151): a `get` with NO `resource` checks the listing's prefix — the root — with
    /// `check_path_permission`; denied → 403 capability_denied. A grant covering the root as a
    /// named target covers it absent: under a catch-all grant, absent == `targets: [""]`.
    func testD10GetWithNoResourceIsCheckedOnItsPrefix() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        // A narrowed child: it covers `system/type/*` and not the root.
        let (narrow, ni) = try token(to: client, resources: ["system/type/*"])
        assertAnswer(st(await p.dispatchRecorded(try raw(try treeGet("d10-a", cap: narrow, resource: targets([""])), author: client,
                                                 inc: [narrow] + ni), connID: 1, outbound: nil)),
                     403, "capability_denied", "antecedent: the root NAMED is refused at dispatch")
        assertAnswer(st(await p.dispatchRecorded(try raw(try treeGet("d10-b", cap: narrow, resource: nil), author: client,
                                                 inc: [narrow] + ni), connID: 1, outbound: nil)),
                     403, "capability_denied", "D-10: the root ABSENT is refused the same (was 200, count 0)")
        assertAnswer(st(await p.dispatchRecorded(try raw(try treeGet("d10-c", cap: narrow, resource: targets(["system/type/system/peer"])),
                                                 author: client, inc: [narrow] + ni), connID: 1, outbound: nil)),
                     200, nil, "antecedent: the narrowed child is served what it covers")
        // A catch-all grant: absent and `targets: [""]` give the same 200 and the same count.
        let (wide, wi) = try token(to: client)
        let named = await p.dispatchRecorded(try raw(try treeGet("d10-d", cap: wide, resource: targets([""])), author: client,
                                             inc: [wide] + wi), connID: 1, outbound: nil)
        let absent = await p.dispatchRecorded(try raw(try treeGet("d10-e", cap: wide, resource: nil), author: client,
                                              inc: [wide] + wi), connID: 1, outbound: nil)
        assertAnswer(st(named), 200, nil, "catch-all, targets: [\"\"]")
        assertAnswer(st(absent), 200, nil, "catch-all, resource absent (CORE-RESOURCE-TWO-EMPTIES-1 arm (a))")
        let count: (Peer.DispatchResult) -> UInt64? = { $0.response.entity.data.mapValue("result")?.mapValue("data")?.uintAt("count") }
        XCTAssertNotNil(count(absent))
        XCTAssertEqual(count(absent), count(named), "absent and targets: [\"\"] list the same entries")
        XCTAssertGreaterThan(count(absent) ?? 0, 0, "the root is not empty, so the equivalence is not vacuous")
    }

    // MARK: - D-11

    /// D-11 (F152): `resource: {targets: []}` and `request_id: ""` are mistyped at member types
    /// (400 invalid_request, before signature and authority); the two empties are untouched.
    func testD11StatedMinimumsAreMemberTypes() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let (cap, ci) = try token(to: client)
        func ask(_ f: [(String, CBORValue)], signed: Bool = true) async throws -> (UInt64?, String?) {
            st(await p.dispatchRecorded(try raw(f, author: signed ? client : nil, inc: [cap] + ci + (signed ? [] : [client.peerEntity])),
                                connID: 1, outbound: nil))
        }
        assertAnswer(try await ask(try treeGet("d11-a", cap: cap, resource: targets([]))), 400, "invalid_request",
                     "targets: [] (was 400 path_required)")
        // Before the signature: unsigned, still 400 (not 401).
        assertAnswer(try await ask(try treeGet("d11-b", cap: cap, resource: targets([])), signed: false), 400, "invalid_request",
                     "targets: [], unsigned — member types precede the signature")
        // `targets: []` with an `exclude` beside it is the same.
        assertAnswer(try await ask(try treeGet("d11-c", cap: cap, resource: targets([], exclude: ["system/tree"]))), 400, "invalid_request",
                     "targets: [], exclude: [P]")
        let emptyID = await p.dispatchRecorded(try raw(try treeGet("", cap: cap, resource: targets(["system/type/system/peer"])),
                                               author: client, inc: [cap] + ci), connID: 1, outbound: nil)
        assertAnswer(st(emptyID), 400, "invalid_request", "request_id: \"\"")
        XCTAssertEqual(emptyID.response.entity.data.mapValue("request_id")?.textValue, "",
                       "the refusal carries request_id \"\" (D-8's value: it read nothing it may echo)")
        assertAnswer(try await ask(try treeGet("", cap: cap, resource: nil), signed: false), 400, "invalid_request",
                     "request_id: \"\", unsigned — before the signature")
        // The function the transport runs first agrees.
        XCTAssertTrue(Wire.executeMistyped(try raw(try treeGet("d11-w", cap: cap, resource: targets([]))).root))
        XCTAssertTrue(Wire.executeMistyped(try raw(try treeGet("", cap: cap, resource: nil)).root))
        XCTAssertFalse(Wire.executeMistyped(try raw(try treeGet("d11-ok", cap: cap, resource: targets(["system/tree"]))).root))
        // Controls: the two empties are untouched, and a resource with no `targets` key is D-2's.
        assertAnswer(try await ask(try treeGet("d11-e", cap: cap, resource: targets(["system/type/system/peer"], exclude: ["system/type/system/peer"]))),
                     400, "path_required", "targets: [P], exclude: [P] is well-typed and narrowed to empty")
        assertAnswer(try await ask(try treeGet("d11-f", cap: cap, resource: .textMap([("exclude", .array([]))]))),
                     400, "invalid_request", "resource: {exclude: []} — no targets key (G-K32-2 guard)")
        assertAnswer(try await ask(try treeGet("d11-g", cap: cap, resource: targets(["system/type/system/peer"]))),
                     200, nil, "antecedent")
    }

    /// D-11 on the wire: the transport's member-types refusal of `request_id: ""` — what it
    /// writes as its own `request_id` (D-8 reserves `""` for a refusal that read none).
    func testD11EmptyRequestIDOnTheWire() async throws {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let (conn, s) = try await responderSession(peer: p, connID: 3201)
        defer { s.close() }
        XCTAssertTrue(s.writeFrame(try authenticateEnvelope(client, binding: s.binding, requestID: "d11-auth")))
        guard case let .frame(b0) = try await readFrameBounded(s, "authenticate") else { throw SessionError.transportClosed }
        XCTAssertEqual(try Wire.decodeEnvelope(b0).root.data.uintAt("status"), 200, "precondition")
        let bytes = try Wire.encodeEnvelope(root: try Model.make(type: Wire.executeType, data: .textMap([
            ("request_id", .text("")), ("uri", .text("system/validate/echo")), ("operation", .text("echo")),
            ("params", try emptyParamsValue())])))
        XCTAssertTrue(s.writeFrame(bytes))
        guard case let .frame(b) = try await readFrameBounded(s, "the refusal") else { throw SessionError.transportClosed }
        let env = try Wire.decodeEnvelope(b)
        XCTAssertEqual(env.root.data.uintAt("status"), 400)
        XCTAssertEqual(env.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "invalid_request")
        XCTAssertEqual(env.root.data.mapValue("request_id")?.textValue, "", "request_id present and \"\"")
        await conn.abort()
    }

    // MARK: - D-12

    /// D-12 (F154): across ALL hashes of one envelope, any MALFORMED hash (undecodable, or a
    /// format this peer runs at the wrong width) → invalid_request; otherwise any UNSUPPORTED
    /// format (whatever its length) → unsupported_content_hash_format. Order-independent: both
    /// sort orders of the two `included` keys, ×16, and the root's own hash against a key.
    func testD12MalformedBeforeUnsupportedOrderIndependent() throws {
        let root = try Wire.buildExecute(requestID: "d12", uri: "system/protocol/connect", operation: "renew",
                                         params: try Model.emptyParams())
        let stray = try CBOR.decode(try Model.make(type: "primitive/any", fields: [("d12", .uint(1))]).bytes)
        func code(_ inc: [[UInt8]], rootHash: [UInt8]? = nil) -> String? {
            var rootV = (try? CBOR.decode(root.bytes)) ?? .null
            if let rh = rootHash, case .map(let pairs) = rootV {
                rootV = .map(pairs.map { $0.key == .text("content_hash") ? (key: $0.key, value: .bytes(rh)) : $0 })
            }
            var top: [(key: CBORValue, value: CBORValue)] = [(key: .text("root"), value: rootV)]
            if !inc.isEmpty { top.append((key: .text("included"), value: .map(inc.map { (key: .bytes($0), value: stray) }))) }
            guard let bytes = try? CBOR.encode(.map(top)) else { return "encode failed" }
            do { _ = try Wire.decodeEnvelope(bytes); return nil } catch { return Wire.preAdmissionRefusal(error).code }
        }
        // Antecedents: each class alone.
        XCTAssertEqual(code([[0x01] + [UInt8](repeating: 7, count: 32)]), "unsupported_content_hash_format", "unsupported alone")
        XCTAssertEqual(code([[0x01, 0x07]]), "unsupported_content_hash_format", "unsupported, whatever its length")
        XCTAssertEqual(code([[0x00] + [UInt8](repeating: 7, count: 20)]), "invalid_request", "supported, wrong width")
        XCTAssertEqual(code([[0x80, 0x00, 0x07]]), "invalid_request", "does not decode (non-minimal varint)")
        // Together: malformed wins, whichever sorts first (a short key sorts ahead of a long one).
        for i in 0..<16 {
            let f = UInt8(i * 16 + 3)
            let pairs: [([UInt8], [UInt8], String)] = [
                ([0x01, f], [0x00] + [UInt8](repeating: f, count: 40), "unsupported sorts FIRST, wrong width"),
                ([0x01] + [UInt8](repeating: f, count: 40), [0x00] + [UInt8](repeating: f, count: 4), "malformed (wrong width) sorts first"),
                ([0x05] + [UInt8](repeating: f, count: 32), [0x80, 0x00, f], "malformed (undecodable) sorts first"),
                ([0x05, f], [0x80, 0x00] + [UInt8](repeating: f, count: 40), "unsupported sorts first, undecodable"),
            ]
            for (unsup, mal, why) in pairs {
                XCTAssertEqual(code([unsup, mal]), "invalid_request", "D-12 variant \(i): \(why)")
                XCTAssertEqual(code([mal, unsup]), "invalid_request", "D-12 variant \(i): \(why), written reversed")
            }
            // The root's OWN hash unsupported (judged first positionally) against a malformed key.
            XCTAssertEqual(code([[0x00] + [UInt8](repeating: f, count: 8)], rootHash: [0x01] + [UInt8](repeating: f, count: 32)),
                           "invalid_request", "D-12 variant \(i): the root's unsupported hash does not win over a malformed key")
        }
    }

    // MARK: - D-13

    /// D-13 (F155 a): `author`, `capability`, `audience` or `expires_at` on a connect EXECUTE →
    /// 400 invalid_request at §4.7 step 4, AFTER 501 (step 2) and 409 (step 3).
    func testD13ConnectExecuteCarriesNoAuthoringMember() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        assertAnswer(st(await p.dispatchRecorded(try connect("d13-ok", "renew"), connID: 1, outbound: nil)), 200, nil, "antecedent: a bare renew")
        let rows: [(String, [(String, CBORValue)], String)] = [
            ("d13-a", [("audience", .text(local.peerID))], "renew + audience only (was 200)"),
            ("d13-b", [("expires_at", .uint(now() + 60_000))], "renew + a future expires_at only (was 200)"),
            ("d13-c", [("expires_at", .uint(now() - 60_000))], "renew + an elapsed expires_at only (never 403)"),
            ("d13-d", [("audience", .text("not-this-peer"))], "renew + a foreign audience"),
            ("d13-e", [("author", .bytes(client.identityHash))], "renew + author (D-6)"),
        ]
        for (rid, extra, why) in rows {
            assertAnswer(st(await p.dispatchRecorded(try connect(rid, "renew", extra, inc: [client.peerEntity]), connID: 1, outbound: nil)),
                         400, "invalid_request", "D-13: \(why)")
        }
        // Earlier steps first, whatever these members hold.
        let all4: [(String, CBORValue)] = [("audience", .text(local.peerID)), ("expires_at", .uint(now() - 60_000))]
        assertAnswer(st(await p.dispatchRecorded(try connect("d13-f", "frob", all4), connID: 1, outbound: nil)),
                     501, "unsupported_operation", "unimplemented + audience/expires_at: step 2 before step 4")
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(binding: h, all4), connID: 1, outbound: nil)),
                     409, "connection_already_established", "second authenticate + audience/expires_at: step 3 before step 4")
        // Order guards (G-K32-1): `once` + `author` + `expires_at`.
        let guardM: [(String, CBORValue)] = [("once", .bool(true)), ("author", .bytes(client.identityHash)),
                                             ("expires_at", .uint(now() + 60_000))]
        assertAnswer(st(await p.dispatchRecorded(try connect("d13-g", "frob", guardM, inc: [client.peerEntity]), connID: 1, outbound: nil)),
                     501, "unsupported_operation", "G-K32-1: once+author+expires_at on an unimplemented op")
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(binding: h, guardM), connID: 1, outbound: nil)),
                     409, "connection_already_established", "G-K32-1: once+author+expires_at on a second authenticate")
        // Before establishment: an `authenticate` with `expires_at` is refused at step 4.
        await p.openSession(2, binding: h, role: .responder)
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(binding: h, [("expires_at", .uint(now() + 60_000))]), connID: 2, outbound: nil)),
                     400, "invalid_request", "pre-establishment authenticate + expires_at")
        let e2 = await p.isEstablished(2)
        XCTAssertFalse(e2, "a refused authenticate establishes nothing")
        await p.openSession(3, binding: h, role: .responder)
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(binding: h, [("audience", .text(local.peerID))]), connID: 3, outbound: nil)),
                     400, "invalid_request", "pre-establishment authenticate + audience")
        // Antecedent: the bare authenticate establishes.
        await p.openSession(4, binding: h, role: .responder)
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(binding: h, []), connID: 4, outbound: nil)), 200, nil, "antecedent: bare authenticate")
    }

    /// D-13's sender half (MUST): a connect EXECUTE is SENT with none of `author`, `capability`,
    /// `audience`, `expires_at` — at the one builder every originated EXECUTE goes through, so
    /// the general execute path is covered, not only the `renew` helper.
    func testD13SenderSendsABareConnectExecute() throws {
        for uri in ["system/protocol/connect", "/" + local.peerID + "/system/protocol/connect",
                    "entity://" + local.peerID + "/system/protocol/connect"] {
            let x = try Wire.buildExecute(requestID: "d13-s", uri: uri, operation: "renew", params: try Model.emptyParams(),
                                          author: client.identityHash, capability: [0x00] + [UInt8](repeating: 3, count: 32),
                                          audience: local.peerID, expiresAt: now() + 60_000)
            for k in ["author", "capability", "audience", "expires_at"] {
                XCTAssertNil(x.data.mapValue(k), "\(uri): no \(k)")
            }
        }
        let tree = try Wire.buildExecute(requestID: "d13-t", uri: "system/tree", operation: "get", params: try Model.emptyParams(),
                                         author: client.identityHash, capability: [0x00] + [UInt8](repeating: 3, count: 32),
                                         audience: local.peerID, expiresAt: now() + 60_000)
        for k in ["author", "capability", "audience", "expires_at"] {
            XCTAssertNotNil(tree.data.mapValue(k), "antecedent: a non-connect EXECUTE keeps its \(k)")
        }
    }

    // MARK: - D-14

    /// D-14 (F155 b): every entry of `exclude` is admitted as `targets` are; one yielding
    /// NEVER_MATCH → 400 invalid_path, before 404 and 403.
    func testD14ExcludeEntriesAreAdmitted() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1)
        let (wide, wi) = try token(to: client)
        let (narrow, ni) = try token(to: client, resources: ["system/type/*"])
        func ask(_ rid: String, _ cap: BuiltEntity, _ inc: [BuiltEntity], _ r: CBORValue, uri: String? = nil) async throws -> (UInt64?, String?) {
            var f = try treeGet(rid, cap: cap, resource: r)
            if let u = uri { f.removeAll { $0.0 == "uri" }; f.append(("uri", .text(u))) }
            return st(await p.dispatchRecorded(try raw(f, author: client, inc: inc), connID: 1, outbound: nil))
        }
        let t = "system/type/system/peer"
        assertAnswer(try await ask("d14-ok", wide, wi + [wide], targets([t], exclude: ["system/type/x"])), 200, nil, "antecedent: a well-formed exclude")
        for (i, bad) in ["../x", "./x", "*/x"].enumerated() {
            assertAnswer(try await ask("d14-a\(i)", wide, wi + [wide], targets([t], exclude: [bad])), 400, "invalid_path",
                         "exclude [\(bad)], a caller holding everything (was 400 path_required)")
            assertAnswer(try await ask("d14-b\(i)", narrow, ni + [narrow], targets(["system/tree"], exclude: [bad])), 400, "invalid_path",
                         "exclude [\(bad)], target out of scope: admission before 403")
            assertAnswer(try await ask("d14-c\(i)", wide, wi + [wide], targets([t], exclude: [bad]),
                                       uri: "/" + local.peerID + "/no/handler/here"), 400, "invalid_path",
                         "exclude [\(bad)] at a path with no handler: admission before 404")
        }
        // The second layer is kept: the in-predicate rule still treats an unmatchable exclude as
        // covering everything, for a path reaching it without admission.
        let rt = Capability.ResourceTarget(targets: [t], exclude: ["../x"])
        XCTAssertFalse(Peer.resourceAdmissible(rt, localPeerID: local.peerID), "admission refuses it")
        XCTAssertTrue(Peer.resourceAdmissible(Capability.ResourceTarget(targets: [t], exclude: ["system/x"]), localPeerID: local.peerID))
    }
}
