// AmendDraft2Tests.swift — K-31-1: amendment
// PROPOSAL-POST-0.8.3.28-THE-FOLD-IS-CORRECTED-WHERE-IT-CONTRADICTS-ITSELF, DRAFT 2 (2026-10-18),
// built on the vendored 0.8.3.28 text. One test (or group) per ruling, each citing its id:
//
//   F128  §5.2's tail: resource admission (400 invalid_path) → handler resolution (404) → scope
//         → validity → revocation; a `../` target is 400 whatever the caller holds, handler or not.
//   D-1   member types is §4.7 step 1a: before establishment a frame is an `authenticate` by its
//         `uri` and `operation`; a mistyped one is refused 400; a non-text `uri` ends the session.
//   D-2   member types through every declared type, `params` binds; and the permission path
//         REFUSES (never skips) a `resource` it cannot read.
//   D-4   receive-boundary causes cause-major, independent of `included`'s key order.
//   D-5   any verifying signature by `author` over the root suffices; order-independent.
//   D-6   a connect EXECUTE carrying `author`/`capability` → 400 at §4.7 step 4; the sender half.
//   D-7   `once: true` on a connect operation at §4.7 step 4: 501 / 409 / 400. RE-DERIVED at
//         0.8.3.40 (`once` leaves the core, §2.10): 501 / 409 / 200, and `once: 5` is 501.
//   D-8   a refusal that read no `request_id` carries ""; the sender never writes "".
//   D-9   core member types judges only §3.2's members (an undeclared one → 401 on a bad signature;
//         `deliver_token` is declared, core -C Am. 9 row 66 → 400 invalid_request).
//   F135  zero-hash leaf grantee → 401 unresolvable_grantee.
//   Part B  the grant-scope condition without truthiness; absent / present-invalid grant → 403.
//   §3.9  a zero `authenticate` `grant.token` → 400 invalid_request. RE-DERIVED at -41-A DRAFT 6
//         (Z-h / Z-i): `ZERO_HASH` is a well-typed `system/hash` nothing at authenticate resolves,
//         so it ESTABLISHES (200); `h''` and `0x00` at the wrong width do not decode as one: 400.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class AmendDraft2Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE1), count: 32)
    var local: Identity { try! Identity(seed: localSeed) }
    let client = try! Identity(seed: Array(repeating: UInt8(0xE2), count: 32))
    let other = try! Identity(seed: Array(repeating: UInt8(0xE3), count: 32))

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
    func token(to grantee: Identity, resources: [String] = ["/*/*"], handlers: [String] = ["*"],
               expiresAt: UInt64? = nil, granteeHash: [UInt8]? = nil) throws -> (BuiltEntity, [BuiltEntity]) {
        var f: [(String, CBORValue)] = [
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array(handlers.map { .text($0) }))])),
                ("operations", .textMap([("include", .array([.text("*")]))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(granteeHash ?? grantee.identityHash)),
            ("created_at", .uint(now() - 600_000)),
        ]
        if let e = expiresAt { f.append(("expires_at", .uint(e))) }
        let cap = try Model.make(type: "system/capability/token", data: .textMap(f))
        return (cap, [try local.signatureEntity(target: cap.hash), local.peerEntity])
    }

    /// An EXECUTE built RAW (so a row can carry any member at any type), signed by `author`
    /// unless `sign` is false, with `author`'s `system/peer` and `inc` in `included`.
    func raw(_ fields: [(String, CBORValue)], author: Identity? = nil, sign: Bool = true,
             inc: [BuiltEntity] = [], extraSigs: (BuiltEntity) throws -> [BuiltEntity] = { _ in [] }) throws -> Envelope {
        let exec = try Model.make(type: Wire.executeType, data: .textMap(fields))
        var all: [BuiltEntity] = []
        if let a = author {
            if sign { all.append(try a.signatureEntity(target: exec.hash)) }
            all.append(a.peerEntity)
        }
        all += try extraSigs(exec)
        all += inc
        var seen = Set<HashKey>()
        all = all.filter { seen.insert(HashKey($0.hash)).inserted }
        return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: all))
    }

    func emptyParamsValue() throws -> CBORValue { try CBOR.decode(try Model.emptyParams().bytes) }

    /// The members of an authored tree `get` from `author` under `cap`, at `uri`.
    func authoredFields(_ rid: String, uri: String? = nil, operation: String = "get", cap: BuiltEntity,
                        author: Identity, targets: [String]? = ["system/type/system/peer"],
                        extra: [(String, CBORValue)] = []) throws -> [(String, CBORValue)] {
        var f: [(String, CBORValue)] = [
            ("request_id", .text(rid)), ("uri", .text(uri ?? "/" + local.peerID + "/system/tree")),
            ("operation", .text(operation)),
            ("params", try CBOR.decode(try Model.make(type: "system/tree/get-request", fields: []).bytes)),
            ("author", .bytes(author.identityHash)), ("capability", .bytes(cap.hash)), ("audience", .text(local.peerID)),
        ]
        if let t = targets { f.append(("resource", .textMap([("targets", .array(t.map { .text($0) }))]))) }
        for (k, v) in extra { f.removeAll { $0.0 == k }; f.append((k, v)) }
        return f
    }

    /// `authenticate` as `id` on session `connID` over `ecs` (as its exchange would).
    func established(_ p: Peer, _ connID: Int, as id: Identity) async throws {
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(connID, binding: h, role: .responder)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(id, binding: h, requestID: "d2-auth"))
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

    /// A pre-establishment `authenticate` as `id`, bound to `h`, with `extra` EXECUTE members.
    func rawAuthenticate(_ id: Identity, binding h: [UInt8], _ extra: [(String, CBORValue)]) throws -> Envelope {
        let p = try authenticateParams(id)
        let proof = try Peer.sessionProof(role: "initiator", peerID: id.peerID, binding: h,
                                          declarations: p.hash, channel: ChannelBinding.ecs.rawValue)
        return try connect("d-auth", "authenticate", extra, params: p,
                           inc: [id.peerEntity, proof, try id.signatureEntity(target: proof.hash)])
    }

    // MARK: - F128

    /// F128 / CORE-TREE-PATH-FLEX-1: resource admission precedes handler resolution and scope.
    func testF128ResourceAdmissionFirst() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (narrow, ni) = try token(to: client, resources: ["system/type/*"])
        // Antecedent: an admissible target the token covers → 200; one it does not → 403.
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-a", cap: narrow, author: client), author: client, inc: [narrow] + ni),
                                         connID: 1, outbound: nil)), 200, nil, "antecedent")
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-b", cap: narrow, author: client, targets: ["system/tree"]),
                                                 author: client, inc: [narrow] + ni), connID: 1, outbound: nil)),
                     403, "capability_denied", "antecedent: out of scope")
        // THE ROW: `../system/tree` is 400 invalid_path whatever the caller holds …
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-c", cap: narrow, author: client, targets: ["../system/tree"]),
                                                 author: client, inc: [narrow] + ni), connID: 1, outbound: nil)),
                     400, "invalid_path", "a `../` target, out of scope (was 403 capability_denied)")
        let (wide, wi) = try token(to: client)
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-d", cap: wide, author: client, targets: ["../system/tree"]),
                                                 author: client, inc: [wide] + wi), connID: 1, outbound: nil)),
                     400, "invalid_path", "a `../` target, a caller holding everything")
        // … and whether or not a handler exists (was 404 handler_not_found).
        let noHandler = "/" + local.peerID + "/no/handler/here"
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-e", uri: noHandler, cap: wide, author: client,
                                                                    targets: ["../system/tree"]),
                                                 author: client, inc: [wide] + wi), connID: 1, outbound: nil)),
                     400, "invalid_path", "a `../` target at a path with no handler")
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-f", uri: noHandler, cap: wide, author: client),
                                                 author: client, inc: [wide] + wi), connID: 1, outbound: nil)),
                     404, "handler_not_found", "antecedent: an admissible target at no handler")
        // Handler resolution precedes validity: an EXPIRED capability at no handler is 404.
        let (expired, ei) = try token(to: client, expiresAt: now() - 120_000)
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-g", cap: expired, author: client), author: client, inc: [expired] + ei),
                                         connID: 1, outbound: nil)), 403, "capability_expired", "antecedent: expired at a handler")
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f128-h", uri: noHandler, cap: expired, author: client),
                                                 author: client, inc: [expired] + ei), connID: 1, outbound: nil)),
                     404, "handler_not_found", "handler resolution before validity (§5.2 as amended)")
    }

    // MARK: - D-1

    /// D-1: before establishment a frame is an `authenticate` by `uri` and `operation`; its other
    /// members are typed at §4.7 step 1a and it is refused as an `authenticate` is.
    func testD1MemberTypesOnTheConnectPath() async throws {
        let p = try await Peer(seed: localSeed)
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        await p.openSession(1, binding: h, role: .responder)
        // A mistyped `audience` on the first `authenticate`: 400, not established.
        let r1 = await p.dispatchRecorded(try rawAuthenticate(client, binding: h, [("audience", .uint(5))]), connID: 1, outbound: nil)
        assertAnswer(st(r1), 400, "invalid_request", "pre-establishment authenticate, audience: 5")
        XCTAssertFalse(r1.endSession, "an authenticate is answered")
        let established1 = await p.isEstablished(1)
        XCTAssertFalse(established1, "a refused authenticate establishes nothing")
        // A `uri` that is not text is not an `authenticate`: the session ends with no frame.
        await p.openSession(2, binding: h, role: .responder)
        let r2 = await p.dispatchRecorded(try raw([("request_id", .text("d1-u")), ("uri", .uint(5)),
                                           ("operation", .text("authenticate")), ("params", try emptyParamsValue())]),
                                  connID: 2, outbound: nil)
        XCTAssertTrue(r2.endSession, "uri not text before establishment ends the session")
        let r2b = await p.dispatchRecorded(try raw([("request_id", .text("d1-o")), ("uri", .text("system/protocol/connect")),
                                            ("operation", .bytes([1])), ("params", try emptyParamsValue())]),
                                   connID: 2, outbound: nil)
        XCTAssertTrue(r2b.endSession, "operation not text before establishment ends the session")
        // Established: a second `authenticate` with a mistyped `audience` is step 1a's 400, not 409.
        try await established(p, 3, as: client)
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(client, binding: h, []), connID: 3, outbound: nil)),
                     409, "connection_already_established", "antecedent")
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(client, binding: h, [("audience", .uint(5))]), connID: 3, outbound: nil)),
                     400, "invalid_request", "a second authenticate, audience mistyped: step 1a before step 3")
    }

    // MARK: - D-2

    /// D-2: member types through every type the declaration names; `params` binds.
    func testD2MemberTypesJudgeTheDeclaredTypesInFull() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (cap, ci) = try token(to: client)
        func ask(_ rid: String, _ extra: [(String, CBORValue)], targets: [String]? = ["system/type/system/peer"]) async throws -> (UInt64?, String?) {
            st(await p.dispatchRecorded(try raw(try authoredFields(rid, cap: cap, author: client, targets: targets, extra: extra),
                                        author: client, inc: [cap] + ci), connID: 1, outbound: nil))
        }
        assertAnswer(try await ask("d2-ok", []), 200, nil, "antecedent")
        let good = try Model.make(type: "system/tree/get-request", fields: [])
        var lying = try CBOR.decode(good.bytes)
        if case .map(var pairs) = lying {
            pairs = pairs.map { $0.key == .text("content_hash") ? (key: $0.key, value: .bytes([0x00] + [UInt8](repeating: 0x77, count: 32))) : $0 }
            lying = .map(pairs)
        }
        let rows: [(String, [(String, CBORValue)], String)] = [
            ("d2-p0", [("params", .map([]))], "params = {} (not a core/entity)"),
            ("d2-p1", [("params", lying)], "params whose content_hash is false (never 500)"),
            ("d2-p2", [("params", .textMap([("type", .text("primitive/any")), ("data", .map([]))]))], "params with no content_hash"),
            ("d2-r0", [("resource", .textMap([("targets", .uint(5))]))], "resource: {targets: 5} (was 400 path_required)"),
            ("d2-r1", [("resource", .textMap([("targets", .array([.uint(5)]))]))], "resource: {targets: [5]}"),
            ("d2-r2", [("resource", .textMap([("targets", .array([.text("system/type/x")])), ("exclude", .text("x"))]))], "exclude not a list"),
            ("d2-r3", [("resource", .textMap([("exclude", .array([]))]))], "resource with no targets"),
            ("d2-b0", [("bounds", .textMap([("ttl", .text("x"))]))], "bounds.ttl not a uint"),
            ("d2-b1", [("bounds", .textMap([("visited", .array([.uint(1)]))]))], "bounds.visited not a path list"),
            ("d2-t0", [("deliver_to", .textMap([("uri", .uint(5)), ("operation", .text("x"))]))], "deliver_to.uri not a path"),
            // core §3.11 / NATIVE §10.7: `operation` is OPTIONAL (arch -27-a §3.2), so a mistyped
            // one is the refusal; its absence is well-typed (the row below). BEFORE (until
            // 2026-11-27): `deliver_to.operation absent` → 400, as the old descriptor required it.
            ("d2-t1", [("deliver_to", .textMap([("uri", .text("x")), ("operation", .uint(5))]))], "deliver_to.operation not text"),
        ]
        for (rid, extra, why) in rows {
            assertAnswer(try await ask(rid, extra), 400, "invalid_request", "D-2: \(why)")
        }
        // A path is typed as a STRING only: an ill-formed path string is still invalid_path.
        assertAnswer(try await ask("d2-path", [], targets: ["../system/tree"]), 400, "invalid_path", "the invalid_path arm stays reachable")
        // Well-typed optional structs pass member types.
        assertAnswer(try await ask("d2-b-ok", [("bounds", .textMap([("ttl", .uint(5)), ("chain_id", .text("c"))]))]), 200, nil, "bounds typed")
        assertAnswer(try await ask("d2-t-ok", [("deliver_to", .textMap([("uri", .text("x"))]))]), 200, nil,
                     "deliver_to without operation (optional, defaults to receive)")
        // The same at the function the transport runs first.
        let mistyped = try raw(try authoredFields("d2-w", cap: cap, author: client, extra: [("resource", .textMap([("targets", .uint(5))]))]))
        XCTAssertTrue(Wire.executeMistyped(mistyped.root))
    }

    /// D-2's second wall (keystone's own defect): the permission path REFUSES a `resource` it
    /// cannot read, never skips it — for a caller that reaches it without member types.
    func testD2PermissionPathRefusesAnUnreadableResource() throws {
        let pid = local.peerID
        func permits(_ v: CBORValue?) -> Bool {
            Capability.checkPermission(operation: "get", handlerPattern: "system/tree", targetPeer: pid,
                                       resourceTarget: Capability.ResourceTarget.from(v),
                                       grants: [Capability.GrantEntry.from(readableAnyGrant)],
                                       localPeerID: pid, granterFrame: pid)
        }
        XCTAssertTrue(permits(nil), "antecedent: an absent resource is no resource check")
        XCTAssertTrue(permits(.textMap([("targets", .array([.text("system/tree")]))])), "antecedent: a readable target in scope")
        XCTAssertFalse(permits(.textMap([("targets", .uint(5))])), "targets: 5 is refused, not skipped")
        XCTAssertFalse(permits(.textMap([("targets", .array([.uint(5)]))])), "targets: [5] is refused, not an empty list")
        XCTAssertFalse(permits(.uint(5)), "resource: 5 is refused")
        XCTAssertFalse(permits(.textMap([("targets", .array([.text("system/tree")])), ("exclude", .uint(1))])), "exclude: 1")
    }

    // MARK: - D-4

    /// D-4: a not-entity entry and a mis-keyed entry together → invalid_request (the entity test
    /// is the earlier cause), however their keys sort.
    func testD4ReceiveBoundaryCausesAreCauseMajor() throws {
        let root = try Wire.buildExecute(requestID: "d4", uri: "system/protocol/connect", operation: "renew",
                                         params: try Model.emptyParams())
        let stray = try Model.make(type: "primitive/any", fields: [("stray", .uint(1))])
        let notEntity: CBORValue = .textMap([("type", .text("primitive/any")), ("data", .map([])), ("content_hash", .text("not a hash"))])
        let misKey: [UInt8] = [0x00] + [UInt8](repeating: 0x5C, count: 32)
        for fill in [UInt8(0x00), 0x10, 0xA0, 0xFF] {
            let neKey: [UInt8] = [0x00] + [UInt8](repeating: fill, count: 32)
            let bytes = try CBOR.encode(.map([
                (key: .text("included"), value: .map([(key: .bytes(neKey), value: notEntity),
                                                      (key: .bytes(misKey), value: try CBOR.decode(stray.bytes))])),
                (key: .text("root"), value: try CBOR.decode(root.bytes))]))
            do {
                _ = try Wire.decodeEnvelope(bytes)
                XCTFail("refused")
            } catch {
                let r = Wire.preAdmissionRefusal(error)
                XCTAssertEqual(r.status, 400)
                XCTAssertEqual(r.code, "invalid_request",
                               "not-entity key 0x\(String(fill, radix: 16)) sorts \(fill < 0x5C ? "first" : "last"): the entity test precedes the key binding")
            }
        }
        // Antecedent: the mis-keyed entry alone is hash_mismatch.
        let alone = try CBOR.encode(.map([
            (key: .text("included"), value: .map([(key: .bytes(misKey), value: try CBOR.decode(stray.bytes))])),
            (key: .text("root"), value: try CBOR.decode(root.bytes))]))
        XCTAssertThrowsError(try Wire.decodeEnvelope(alone)) { XCTAssertEqual(($0 as? CodecError).map { Wire.preAdmissionRefusal($0).code }, "hash_mismatch") }
        // A hash-format failure in a LATER entry precedes the ROOT's binding.
        var rootV = try CBOR.decode(root.bytes)
        if case .map(let pairs) = rootV {
            rootV = .map(pairs.map { $0.key == .text("content_hash") ? (key: $0.key, value: .bytes([0x00] + [UInt8](repeating: 1, count: 32))) : $0 })
        }
        let fmt = try CBOR.encode(.map([
            (key: .text("included"), value: .map([(key: .bytes([0x00, 0x01]), value: try CBOR.decode(stray.bytes))])),
            (key: .text("root"), value: rootV)]))
        XCTAssertThrowsError(try Wire.decodeEnvelope(fmt)) {
            XCTAssertEqual(($0 as? CodecError).map { Wire.preAdmissionRefusal($0).code }, "invalid_request", "hash format over every hash before the root binding")
        }
    }

    // MARK: - D-5

    /// D-5: any signature with target = root and signer = author that verifies suffices; others
    /// over the root are ignored, in any `included` order.
    func testD5AnyAuthorSignatureSuffices() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (cap, ci) = try token(to: client)
        func forged(_ exec: BuiltEntity, by signer: Identity, _ fill: UInt8) throws -> BuiltEntity {
            try Model.make(type: "system/signature", fields: [
                ("target", .bytes(exec.hash)), ("signer", .bytes(signer.identityHash)),
                ("signature", .bytes([UInt8](repeating: fill, count: 64)))])
        }
        for i in 0..<16 {
            let fill = UInt8(i * 16 + 1)
            // An extra author-FORGED signature beside the genuine one.
            let a = st(await p.dispatchRecorded(try raw(try authoredFields("d5-a\(i)", cap: cap, author: client), author: client,
                                                inc: [cap] + ci, extraSigs: { [try forged($0, by: self.client, fill)] }),
                                        connID: 1, outbound: nil))
            assertAnswer(a, 200, nil, "D-5: a forged author signature beside the genuine one (variant \(i))")
            // An extra VALID signature by another signer, and a forged one by another.
            let b = st(await p.dispatchRecorded(try raw(try authoredFields("d5-b\(i)", cap: cap, author: client), author: client,
                                                inc: [cap, other.peerEntity] + ci,
                                                extraSigs: { [try self.other.signatureEntity(target: $0.hash), try forged($0, by: self.other, fill)] }),
                                        connID: 1, outbound: nil))
            assertAnswer(b, 200, nil, "D-5: other signers' signatures are ignored (variant \(i))")
        }
        // Fail-closed: only a forged author signature → 401; only another's valid one → 401.
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("d5-c", cap: cap, author: client), author: client, sign: false,
                                                 inc: [cap] + ci, extraSigs: { [try forged($0, by: self.client, 9)] }), connID: 1, outbound: nil)),
                     401, "authentication_failed", "no verifying author signature")
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("d5-d", cap: cap, author: client), author: client, sign: false,
                                                 inc: [cap, other.peerEntity] + ci,
                                                 extraSigs: { [try self.other.signatureEntity(target: $0.hash)] }), connID: 1, outbound: nil)),
                     401, "authentication_failed", "a valid signature by someone else is not the author's")
    }

    // MARK: - D-6

    /// D-6: a connect EXECUTE carrying `author` or `capability` → 400 invalid_request at §4.7
    /// step 4, after 501 (step 2) and 409 (step 3).
    func testD6ConnectOperationIsBare() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (cap, ci) = try token(to: client)
        assertAnswer(st(await p.dispatchRecorded(try connect("d6-ok", "renew"), connID: 1, outbound: nil)), 200, nil, "antecedent: a bare renew")
        let author: [(String, CBORValue)] = [("author", .bytes(client.identityHash))]
        let rows: [(String, [(String, CBORValue)], [BuiltEntity], String)] = [
            ("d6-a", author, [client.peerEntity], "renew + author"),
            ("d6-b", author + [("audience", .text(local.peerID)), ("expires_at", .uint(now() + 60_000))], [client.peerEntity],
             "renew + author/audience/expires_at"),
            ("d6-c", [("capability", .bytes(cap.hash))], [cap] + ci, "renew + capability and its chain"),
        ]
        for (rid, extra, inc, why) in rows {
            assertAnswer(st(await p.dispatchRecorded(try connect(rid, "renew", extra, inc: inc), connID: 1, outbound: nil)), 400, "invalid_request", why)
        }
        // renew + author + a signature by the author over the root.
        var f: [(String, CBORValue)] = [("request_id", .text("d6-d")), ("uri", .text("system/protocol/connect")),
                                        ("operation", .text("renew")), ("params", try emptyParamsValue())]
        f += author
        assertAnswer(st(await p.dispatchRecorded(try raw(f, author: client), connID: 1, outbound: nil)), 400, "invalid_request", "renew + author, signed")
        // Earlier steps first: unimplemented → 501; a second authenticate → 409.
        assertAnswer(st(await p.dispatchRecorded(try connect("d6-e", "frob", author, inc: [client.peerEntity]), connID: 1, outbound: nil)),
                     501, "unsupported_operation", "step 2 before step 4")
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(client, binding: h, author), connID: 1, outbound: nil)),
                     409, "connection_already_established", "step 3 before step 4")
        // Before establishment: an authored `authenticate` is refused at step 4, and establishes nothing.
        await p.openSession(2, binding: h, role: .responder)
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(client, binding: h, author), connID: 2, outbound: nil)),
                     400, "invalid_request", "pre-establishment authenticate + author")
        let established2 = await p.isEstablished(2)
        XCTAssertFalse(established2)
    }

    /// D-6's sender half (MUST): a connect EXECUTE is SENT with no `author` and no `capability`,
    /// by construction — at the one builder every originated EXECUTE goes through.
    func testD6SenderNeverAuthorsAConnectOperation() throws {
        for uri in ["system/protocol/connect", "/" + local.peerID + "/system/protocol/connect",
                    "entity://" + local.peerID + "/system/protocol/connect"] {
            let x = try Wire.buildExecute(requestID: "d6-s", uri: uri, operation: "renew", params: try Model.emptyParams(),
                                          author: client.identityHash, capability: [0x00] + [UInt8](repeating: 3, count: 32),
                                          audience: local.peerID)
            XCTAssertNil(x.data.mapValue("author"), "\(uri): no author")
            XCTAssertNil(x.data.mapValue("capability"), "\(uri): no capability")
            XCTAssertNil(x.data.mapValue("audience"), "\(uri): no audience")
        }
        let tree = try Wire.buildExecute(requestID: "d6-t", uri: "system/tree", operation: "get", params: try Model.emptyParams(),
                                         author: client.identityHash, capability: [0x00] + [UInt8](repeating: 3, count: 32),
                                         audience: local.peerID)
        XCTAssertNotNil(tree.data.mapValue("author"), "antecedent: a non-connect EXECUTE keeps its author")
    }

    // MARK: - D-7

    /// D-7: `once: true` on a connect operation is judged at §4.7 step 4. 0.8.3.40 withdrew the
    /// refusal: `once` is an unknown member, ignored (§2.10), so step 2's 501 and step 3's 409 are
    /// unchanged, `renew` + `once: true` is served, and `once: 5` is not mistyped (it is no
    /// member) — an unimplemented operation carrying it is step 2's 501. BEFORE (until
    /// 2026-12-01): renew + once → 400 invalid_request; once: 5 → 400 (step 1a).
    func testD7OnceOnConnectIsJudgedAtStep4() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let once: [(String, CBORValue)] = [("once", .bool(true))]
        assertAnswer(st(await p.dispatchRecorded(try connect("d7-a", "frob", once), connID: 1, outbound: nil)),
                     501, "unsupported_operation", "unimplemented connect op + once (was 400)")
        let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
        assertAnswer(st(await p.dispatchRecorded(try rawAuthenticate(client, binding: h, once), connID: 1, outbound: nil)),
                     409, "connection_already_established", "a second authenticate + once (was 400)")
        assertAnswer(st(await p.dispatchRecorded(try connect("d7-c", "renew", once), connID: 1, outbound: nil)),
                     200, nil, "renew + once: once is ignored (0.8.3.40)")
        assertAnswer(st(await p.dispatchRecorded(try connect("d7-d", "renew", [("once", .bool(false))]), connID: 1, outbound: nil)),
                     200, nil, "renew + once: false is renew")
        assertAnswer(st(await p.dispatchRecorded(try connect("d7-e", "frob", [("once", .uint(5))]), connID: 1, outbound: nil)),
                     501, "unsupported_operation", "once: 5 is no member since 0.8.3.40: step 2's 501")
    }

    // MARK: - D-8

    /// D-8: a refusal that read no `request_id` carries "" — an EXECUTE with `request_id: 7` and
    /// a mis-keyed entry → 400 hash_mismatch with `request_id: ""`.
    func testD8RefusalThatReadNoRequestIDCarriesEmpty() async throws {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        let (conn, s) = try await responderSession(peer: p, connID: 1501)
        defer { s.close() }
        XCTAssertTrue(s.writeFrame(try authenticateEnvelope(client, binding: s.binding, requestID: "d8-auth")))
        guard case let .frame(b0) = try await readFrameBounded(s, "authenticate") else { throw SessionError.transportClosed }
        XCTAssertEqual(try Wire.decodeEnvelope(b0).root.data.uintAt("status"), 200, "precondition")
        let root = try Model.make(type: Wire.executeType, data: .textMap([
            ("request_id", .uint(7)), ("uri", .text("system/protocol/connect")), ("operation", .text("renew")),
            ("params", try emptyParamsValue())]))
        let stray = try Model.make(type: "primitive/any", fields: [("d8", .uint(1))])
        let bytes = try CBOR.encode(.map([
            (key: .text("included"), value: .map([(key: .bytes([0x00] + [UInt8](repeating: 0x5C, count: 32)),
                                                   value: try CBOR.decode(stray.bytes))])),
            (key: .text("root"), value: try CBOR.decode(root.bytes))]))
        XCTAssertTrue(s.writeFrame(bytes))
        guard case let .frame(b) = try await readFrameBounded(s, "the refusal") else { throw SessionError.transportClosed }
        let env = try Wire.decodeEnvelope(b)
        XCTAssertEqual(env.root.data.uintAt("status"), 400)
        XCTAssertEqual(env.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "hash_mismatch")
        XCTAssertEqual(env.root.data.mapValue("request_id")?.textValue, "", "request_id present and \"\"")
        await conn.abort()
    }

    /// D-8's sender half: the peer never writes "" as a `request_id` — refused at the builder and
    /// at the one registration point.
    func testD8SenderNeverWritesAnEmptyRequestID() async throws {
        XCTAssertThrowsError(try Wire.buildExecute(requestID: "", uri: "system/tree", operation: "get",
                                                   params: try Model.emptyParams()), "the builder refuses \"\"")
        let p = try await Peer(seed: localSeed)
        let (conn, s) = try await responderSession(peer: p, connID: 1502)
        defer { s.close() }
        let rawEmpty = try Wire.encodeEnvelope(root: try Model.make(type: Wire.executeType, data: .textMap([
            ("request_id", .text("")), ("uri", .text("system/validate/echo")), ("operation", .text("echo")),
            ("params", try emptyParamsValue())])))
        do {
            _ = try await conn.execute(rawEmpty, requestID: "", deadlineMs: 2_000)
            XCTFail("an EXECUTE with request_id \"\" was sent")
        } catch {
            XCTAssertEqual(error as? OutboundError, .emptyRequestID, "\(error)")
        }
        do {
            _ = try await conn.execute(rawEmpty, requestID: "nonempty", deadlineMs: 2_000)
            XCTFail("a frame whose own request_id is \"\" was sent")
        } catch {
            XCTAssertEqual(error as? OutboundError, .emptyRequestID, "\(error)")
        }
        await conn.abort()
    }

    // MARK: - D-9

    /// D-9: core member types judges only §3.2's members; a mistyped member §3.2 does not declare
    /// on a request whose signature fails is 401, not a core 400. core -C Am. 9 row 66:
    /// `deliver_token` IS declared (system/hash), so a mistyped one is 400 invalid_request at
    /// member types, ahead of the signature. BEFORE (until 2026-12-21) it was in the 401 list.
    func testD9OnlyTheDeclaredMembersAreTyped() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (cap, ci) = try token(to: client)
        let undeclared = try raw(try authoredFields("d9-x", cap: cap, author: client, extra: [("x_extension_member", .uint(5))]), author: client, sign: false, inc: [cap] + ci)
        XCTAssertFalse(Wire.executeMistyped(undeclared.root), "x_extension_member is not a §3.2 member")
        assertAnswer(st(await p.dispatchRecorded(undeclared, connID: 1, outbound: nil)), 401, "authentication_failed", "undeclared, bad signature")
        for (rid, signed) in [("d9-tok", false), ("d9-tok-signed", true)] {
            let env = try raw(try authoredFields(rid, cap: cap, author: client, extra: [("deliver_token", .text("not a hash"))]), author: client, sign: signed, inc: [cap] + ci)
            XCTAssertTrue(Wire.executeMistyped(env.root), "row 66: deliver_token is a §3.2 member")
            assertAnswer(st(await p.dispatchRecorded(env, connID: 1, outbound: nil)), 400, "invalid_request", "row 66: deliver_token mistyped, signed \(signed)")
        }
    }

    // MARK: - F135

    /// F135: a zero-hash leaf grantee is not a well-formed grantee (§3.9) → 401 unresolvable_grantee.
    func testF135ZeroHashGranteeIs401() async throws {
        let p = try await Peer(seed: localSeed)
        try await established(p, 1, as: client)
        let (zero, zi) = try token(to: client, granteeHash: [0x00] + [UInt8](repeating: 0, count: 32))
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f135", cap: zero, author: client), author: client, inc: [zero] + zi),
                                         connID: 1, outbound: nil)), 401, "unresolvable_grantee", "zero-hash grantee")
        let (mis, mi) = try token(to: other)
        assertAnswer(st(await p.dispatchRecorded(try raw(try authoredFields("f135-b", cap: mis, author: client), author: client, inc: [mis] + mi),
                                         connID: 1, outbound: nil)), 403, "capability_denied", "antecedent: a well-formed other grantee")
    }

    // MARK: - Part B

    /// Part B: grant scope empty iff `requested_scope` and `internal_scope` are EACH absent or empty.
    func testPartBGrantScopeConditionHasNoTruthiness() throws {
        func h(_ f: [(String, CBORValue)]) throws -> Entity { try Model.make(type: "system/handler", fields: f).entity }
        let scope: CBORValue = .array([readableAnyGrant])
        XCTAssertTrue(Peer.grantScopeEmpty(try h([])), "both absent")
        XCTAssertTrue(Peer.grantScopeEmpty(try h([("requested_scope", .array([])), ("internal_scope", .array([]))])), "both empty")
        XCTAssertFalse(Peer.grantScopeEmpty(try h([("requested_scope", .array([])), ("internal_scope", scope)])),
                       "requested_scope: [] beside a non-empty internal_scope IS a grant scope (F146)")
        XCTAssertFalse(Peer.grantScopeEmpty(try h([("requested_scope", scope)])), "requested_scope non-empty")
        XCTAssertFalse(Peer.grantScopeEmpty(try h([("internal_scope", .uint(1))])), "a non-list is not empty")
        XCTAssertTrue(Peer.grantScopeEmpty(try h([("max_scope", scope)])), "max_scope is reach, not grant scope")
    }

    /// Part B: a compiled handler with a grant scope and an absent grant → 403 permission_denied;
    /// a present grant failing a check → 403 permission_denied; an empty-scope one is served.
    func testPartBCompiledHandlerGrantRefusals() async throws {
        let p = try await Peer(seed: localSeed, conformanceHandlers: true)
        try await established(p, 1, as: client)
        let (cap, ci) = try token(to: client)
        func ask(_ rid: String, _ rel: String, _ op: String) async throws -> (UInt64?, String?) {
            st(await p.dispatchRecorded(try raw(try authoredFields(rid, uri: "/" + local.peerID + "/" + rel, operation: op, cap: cap,
                                                           author: client, targets: nil,
                                                           extra: [("params", try emptyParamsValue())]),
                                        author: client, inc: [cap] + ci), connID: 1, outbound: nil))
        }
        assertAnswer(try await ask("pb-echo", "system/validate/echo", "echo"), 200, nil, "an empty-scope compiled handler, no grant, is served")
        let gp = Capability.grantPath(localPeerID: local.peerID, pattern: "system/capability")
        // Present and failing a check: its signature binding removed.
        let g = await p.store.getAt(path: gp)
        XCTAssertNotNil(g, "precondition: system/capability declares internal_scope and holds a grant")
        await p.store.unbind(path: "/" + local.peerID + "/system/signature/" + Hex.encode(g?.contentHash ?? []))
        assertAnswer(try await ask("pb-bad", "system/capability", "request"), 403, "permission_denied", "a present grant failing a check")
        // Absent.
        await p.store.unbind(path: gp)
        assertAnswer(try await ask("pb-absent", "system/capability", "request"), 403, "permission_denied", "a grant scope and no grant")
    }

    // MARK: - §3.9

    /// -41-A Z-h / Z-i (DRAFT 6), §4.7 step 4: `grant.token` is judged by its declared type only —
    /// nothing at `authenticate` resolves it (§4.4). `ZERO_HASH` (33 zero bytes, nothing included)
    /// establishes, and the grant confers nothing; `h''` → 400 invalid_request; `0x00` with a
    /// 31-byte digest → 400 invalid_request. BEFORE (until 2026-12-01): `ZERO_HASH` → 400.
    func testZeroAuthenticateGrantTokenIs400() async throws {
        let p = try await Peer(seed: localSeed)
        let zero = try authenticateParams(client, extra: [("grant", .textMap([("token", .bytes(Capability.zeroHash))]))])
        let r = try await p.authenticateSession(1, as: client, params: zero)
        assertAnswer(st(r), 200, nil, "Z-h: a ZERO_HASH grant.token establishes")
        for (n, (what, bad)) in [("Z-i: h''", [UInt8]()), ("0x00 at 32 bytes", [UInt8](repeating: 0, count: 32))].enumerated() {
            let params = try authenticateParams(client, extra: [("grant", .textMap([("token", .bytes(bad))]))])
            let r = try await p.authenticateSession(10 + n, as: client, params: params)
            assertAnswer(st(r), 400, "invalid_request", what)
        }
        let ok = try await p.authenticateSession(2, as: client)
        assertAnswer(st(ok), 200, nil, "antecedent")
    }
}
