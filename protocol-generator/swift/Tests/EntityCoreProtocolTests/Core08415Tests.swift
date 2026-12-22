// Core08415Tests.swift — the M1 re-pin core 0.8.4.13 → 0.8.4.15 (2026-12-10), one row per item of
// the builder brief, each derived from the 0.8.4.15 text (ENTITY-CORE-PROTOCOL 0.8.4.15,
// `9f2e95fd…`), never from the oracle's source:
//
//   O    core -O (0.8.4.15) removes core -I: the dispatch mark, its inheritance, its 503 code and
//        dispatch-outbound's param field. The rows that asserted it are deleted (Core08413Tests:
//        testINoOpenSessionDialsNothing, testIOpenSessionCarriesInEitherDirection,
//        testIMarkIsNeverOnTheWire); the failed-send row stays there, unmarked. Nothing here tests
//        an absence beyond OP-1: the removed param field is an unknown member, ignored.
//   LA   §1.5 *Where this binds*, §5.2 step 2: an `author` whose `key_type` this peer does not verify
//        (§7.3) — allocated-unverified, Reserved-by-absence (an unlisted string) — is 400
//        unsupported_key_type at the signature step, never 401.
//   LG   §1.5, §5.5 `verify_capability_chain`: a single-sig `granter` in the chain whose `key_type`
//        this peer does not verify is 400 unsupported_key_type at that link; a ROOT is the
//        exception (root trust denies first, 403).
//   LM   §1.5, §5.5 (multi-granter): such a signer is NOT COUNTED and nothing is refused for it.
//   LK   §1.5 / §6.2 `keep`'s `signer`: already built and gated by
//        SignatureKeepTests.testKeyTypeCannotBeVerified* (no new row).
//   LP   §5.2 *How deep member types goes*, §3.2's `params` row, §5.2a: `params.content_hash` under
//        a format this peer does not run is 400 unsupported_content_hash_format at member types,
//        after every member is well-typed (malformed wins); the same on `connect:renew` (§4.7 step 1a).
//   LPA  §4.11 pre-admission: the root's and every `included` value's `content_hash`, and every
//        `included` key, under an unrun format → 400 unsupported_content_hash_format (already
//        built; row added).
//   D    dispatch-outbound reaches a third peer (keystone decision 2026-12-10): a `target` naming a
//        peer P that is not the caller is DIALED at P's `tcp` profile under the local
//        `system/peer/transport/{h}/`, expecting P (§4.7); no profile, and an establishment that
//        fails, are 503 service_unavailable; the wrong peer at the address reads no frame.
//   E    K-09c-3 (core §4.2a): an authored request this peer originates over a binding that is not
//        secure carries `expires_at` — the reentry, the third-peer dial, and `PeerClient.execute`.
//
// PLANTS (run 2026-12-10: each break applied alone to the green tree, this class run, the break
// reverted byte-for-byte; every plant turned the rows named red):
//   P-LA  the `verifiesKeyType(author)` guard in `verifyRequestBody` removed → testLA red (401).
//   P-LG  the `verifiesKeyType(granter)` guard in `verifyChainDetailed` made `true` → testLG red (403).
//   P-LM  the multi-granter's unverifiable signer refused (`return .invalid`) instead of skipped →
//         testLM red (threshold 2 denied).
//   P-LP  `memberTypesRefusal`'s unrun-`params` arm disabled → testLPParamsUnrunFormatAtMemberTypes and
//         testLPRenewParamsUnrunFormatOnTheWire red.
//   P-D   `transportProfiles` always [] → testDThirdPeerIsDialedAtItsProfile, testDWrongPeer… (the
//         impostor never dialed: its bounded read times out) and testEPeerClientAndDialOverPlain red.
//   P-D2  the dial made a DISCOVERY dial (`PeerClient.discover`: whoever answers, no §4.7 expectation) →
//         testDWrongPeerAtTheAddressReadsNoFrame red (the impostor read frames; not 503).
//   P-E   the dispatch-outbound route's `routeSecure` forced true → testEReentryOverPlainCarriesExpiresAt
//         and testEPeerClientAndDialOverPlain (the dial leg) red.
//   P-E2  `PeerClient.execute`'s `expires_at` never written → testEPeerClientAndDialOverPlain red.
//   (LPA has no plant: it pins pre-admission that was already built; its rows passed before this change.)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Core08415Tests: XCTestCase {

    let seed = Array(repeating: UInt8(0xA1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xA2), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xA3), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xA4), count: 32))
    let bSeed = Array(repeating: UInt8(0xA5), count: 32)
    let cSeed = Array(repeating: UInt8(0xA6), count: 32)

    var lp: String { "/" + local.peerID + "/" }
    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    typealias Answer = (status: UInt64?, code: String?)
    func answer(_ r: BuiltEntity) -> Answer {
        (r.entity.data.uintAt("status"), r.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
    func expect(_ a: Answer, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): answered \(a.status.map(String.init) ?? "nil") \(a.code ?? "")",
                       file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    /// A `system/peer` under a `key_type` this peer does not verify (the key bytes are arbitrary).
    func foreignPeer(_ keyType: String, _ fill: UInt8) throws -> BuiltEntity {
        try Model.make(type: "system/peer", fields: [
            ("public_key", .bytes([UInt8](repeating: fill, count: 32))), ("key_type", .text(keyType)),
        ])
    }
    /// A `system/signature` by `signer` over `target` whose bytes verify under nothing.
    func fakeSignature(_ signer: BuiltEntity, over target: [UInt8]) throws -> BuiltEntity {
        try Model.make(type: "system/signature", fields: [
            ("target", .bytes(target)), ("signer", .bytes(signer.hash)),
            ("signature", .bytes([UInt8](repeating: 0x5A, count: 64))),
        ])
    }

    // MARK: - fixtures (in-process dispatch)

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    var wideGrant: CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                  ("resources", scope([lp + "*"])), ("peers", scope(["*"]))])
    }

    func cap(_ handlers: [String], _ ops: [String], grantee: [UInt8]? = nil) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: handlers, resources: [], operations: ops).toValue()])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee ?? client.identityHash)),
            ("created_at", .uint(now())),
        ]))
    }

    /// Dispatch `exec` on an established session `connID` (authenticated as `client`), with
    /// `included` as given.
    func dispatch(_ p: Peer, _ exec: BuiltEntity, included: [BuiltEntity], outbound: OutboundDispatch? = nil,
                  connID: Int = 1) async throws -> Answer {
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        if !(await p.isEstablished(connID)) {
            let a = try await p.authenticateSession(connID, as: client)
            XCTAssertEqual(a.response.entity.data.uintAt("status"), 200, "precondition: authenticate")
        }
        return answer(await p.dispatchRecorded(env, connID: connID, outbound: outbound).response)
    }

    /// The ordinary signed request from `client` under `capability` (the session's own peer).
    func send(_ p: Peer, _ exec: BuiltEntity, _ capability: BuiltEntity, outbound: OutboundDispatch? = nil,
              connID: Int = 1) async throws -> Answer {
        try await dispatch(p, exec, included: [try client.signatureEntity(target: exec.hash), client.peerEntity,
                                               capability, try local.signatureEntity(target: capability.hash),
                                               local.peerEntity], outbound: outbound, connID: connID)
    }

    func treeGet(_ rid: String, _ capability: BuiltEntity, author: [UInt8]? = nil,
                 expiresAt: UInt64? = nil) throws -> BuiltEntity {
        try Wire.buildExecute(requestID: rid, uri: lp + "system/tree", operation: "get",
                              params: try Model.make(type: "system/tree/get-request", fields: []),
                              author: author ?? client.identityHash, capability: capability.hash,
                              resourceTargets: [lp + "app/x"], audience: local.peerID, expiresAt: expiresAt)
    }

    /// `e` with its `data` member `key` replaced.
    func with(_ e: BuiltEntity, _ key: String, _ v: CBORValue) throws -> BuiltEntity {
        guard case let .map(pairs) = e.data else { return e }
        var out = pairs.filter { $0.key != .text(key) }
        out.append((key: .text(key), value: v))
        return try Model.make(type: e.type, data: .map(out))
    }

    // MARK: - LA (§1.5, §5.2 step 2; oracle row security.keytype_author_unverifiable_400_unsupported_key_type)

    /// KEYTYPE-AUTHOR-1: a carried request (author ≠ the session's peer; `expires_at` present, so
    /// the structure step passes) whose `author` is a `system/peer` under `ml-dsa-65` (allocated,
    /// not verified here), `ed448`, or a string §1.5's table does not list → 400
    /// unsupported_key_type. CONTROL per arm: the author absent from `included` → 401.
    func testLAAuthorKeyTypeNotVerifiedIs400() async throws {
        let p = try await peer()
        for (i, kt) in ["ml-dsa-65", "ed448", "x-not-in-the-table"].enumerated() {
            let author = try foreignPeer(kt, 0x30 + UInt8(i))
            let c = try cap(["system/tree"], ["get"], grantee: author.hash)
            let exec = try treeGet("la-\(i)", c, author: author.hash, expiresAt: now() + 60_000)
            let sigE = try fakeSignature(author, over: exec.hash)
            let chain = [c, try local.signatureEntity(target: c.hash), local.peerEntity]
            expect(try await dispatch(p, exec, included: [author, sigE] + chain), 400, "unsupported_key_type",
                   "LA \(kt): author's key_type not verified")
            expect(try await dispatch(p, exec, included: [sigE] + chain), 401, "authentication_failed",
                   "LA CONTROL \(kt): the author absent from included")
        }
    }

    // MARK: - LG (§1.5, §5.5; oracle row security.keytype_granter_unverifiable_400_unsupported_key_type)

    func link(granter: CBORValue, grantee: [UInt8], parent: [UInt8]?) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("granter", granter), ("grantee", .bytes(grantee)),
                                        ("grants", .array([wideGrant])), ("created_at", .uint(1))]
        if let p = parent { f.append(("parent", .bytes(p))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    func outcome(_ leaf: BuiltEntity, _ entities: [BuiltEntity]) -> Capability.ChainOutcome {
        var inc: [HashKey: Entity] = [:]
        for e in entities + [local.peerEntity, x.peerEntity, y.peerEntity, client.peerEntity] {
            inc[HashKey(e.hash)] = e.entity
        }
        return Capability.verifyChainDetailed(
            leaf.entity, included: inc, localPeerID: local.peerID, now: now(), resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    /// KEYTYPE-GRANTER-1: a two-link chain whose delegating link's single-sig granter is an
    /// `ml-dsa-65` identity → 400 unsupported_key_type (in-process and on dispatch). CONTROL: the
    /// same chain under Ed25519, that link's signature tampered → 403 capability_denied. The ROOT
    /// exception: a single-sig root whose granter is that identity → 403 (root trust first).
    func testLGGranterKeyTypeNotVerifiedIs400() async throws {
        let m = try foreignPeer("ml-dsa-65", 0x41)
        let root = try link(granter: .bytes(local.identityHash), grantee: m.hash, parent: nil)
        let leaf = try link(granter: .bytes(m.hash), grantee: y.identityHash, parent: root.hash)
        let ents = [root, leaf, m, try local.signatureEntity(target: root.hash), try fakeSignature(m, over: leaf.hash)]
        XCTAssertEqual(outcome(leaf, ents).verdict, .unsupportedKeyType, "LG: the delegating link's granter")
        // CONTROL — Ed25519 throughout, the leaf's signature tampered.
        let root2 = try link(granter: .bytes(local.identityHash), grantee: x.identityHash, parent: nil)
        let leaf2 = try link(granter: .bytes(x.identityHash), grantee: y.identityHash, parent: root2.hash)
        XCTAssertEqual(outcome(leaf2, [root2, leaf2, try local.signatureEntity(target: root2.hash),
                                       try fakeSignature(x.peerEntity, over: leaf2.hash)]).verdict,
                       .authzDeny(code: "capability_denied"), "LG CONTROL: Ed25519, signature tampered")
        // The ROOT exception (§1.5): root trust denies first.
        let fRoot = try link(granter: .bytes(m.hash), grantee: y.identityHash, parent: nil)
        XCTAssertEqual(outcome(fRoot, [fRoot, m, try fakeSignature(m, over: fRoot.hash)]).verdict,
                       .authzDeny(code: "capability_denied"), "LG: a root's unverifiable granter is root trust's 403")
        // On dispatch: the client presents root(local → m) and leaf(m → client).
        let p = try await peer()
        let dRoot = try link(granter: .bytes(local.identityHash), grantee: m.hash, parent: nil)
        let dLeaf = try link(granter: .bytes(m.hash), grantee: client.identityHash, parent: dRoot.hash)
        let exec = try treeGet("lg-d", dLeaf)
        expect(try await dispatch(p, exec, included: [
            try client.signatureEntity(target: exec.hash), client.peerEntity, dLeaf, dRoot, m,
            try local.signatureEntity(target: dRoot.hash), local.peerEntity, try fakeSignature(m, over: dLeaf.hash),
        ]), 400, "unsupported_key_type", "LG on dispatch")
    }

    // MARK: - row 69 (core -C Am. 9; oracle rows security.keytype_author_names_no_key_type_401,
    // security.keytype_granter_names_no_key_type_403_capability_denied)

    /// An identity whose `key_type` is absent (`nil`) or not a string.
    func unnamedPeer(_ keyType: CBORValue?, _ fill: UInt8) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("public_key", .bytes([UInt8](repeating: fill, count: 32)))]
        if let kt = keyType { f.append(("key_type", kt)) }
        return try Model.make(type: "system/peer", fields: f)
    }

    /// Row 69: an identity that names no `key_type` string verifies nothing — 401 as an author,
    /// 403 capability_denied as a single-sig granter, never 400 unsupported_key_type. CONTROL: the
    /// same requests under `rot13` (a string naming no algorithm) stay the named 400.
    /// PLANTS P-69A / P-69G: see `Peer.verifyRequest` / `Capability.verifyChainDetailed`.
    func testRow69AnIdentityNamingNoKeyTypeVerifiesNothing() async throws {
        let p = try await peer()
        let cases: [(String, CBORValue?, UInt64, String)] = [
            ("absent", nil, 401, "authentication_failed"), ("an integer", .uint(1), 401, "authentication_failed"),
            ("rot13 (CONTROL)", .text("rot13"), 400, "unsupported_key_type"),
        ]
        for (i, (name, kt, st, code)) in cases.enumerated() {
            let author = try unnamedPeer(kt, 0x50 + UInt8(i))
            let c = try cap(["system/tree"], ["get"], grantee: author.hash)
            let exec = try treeGet("r69a-\(i)", c, author: author.hash, expiresAt: now() + 60_000)
            let chain = [c, try local.signatureEntity(target: c.hash), local.peerEntity]
            expect(try await dispatch(p, exec, included: [author, try fakeSignature(author, over: exec.hash)] + chain),
                   st, code, "row 69 author key_type \(name)")
        }
        let gcases: [(String, CBORValue?, Verdict, UInt64, String)] = [
            ("absent", nil, .authzDeny(code: "capability_denied"), 403, "capability_denied"),
            ("an integer", .uint(1), .authzDeny(code: "capability_denied"), 403, "capability_denied"),
            ("rot13 (CONTROL)", .text("rot13"), .unsupportedKeyType, 400, "unsupported_key_type"),
        ]
        for (i, (name, kt, verdict, st, code)) in gcases.enumerated() {
            let g = try unnamedPeer(kt, 0x60 + UInt8(i))
            let root = try link(granter: .bytes(local.identityHash), grantee: g.hash, parent: nil)
            let leaf = try link(granter: .bytes(g.hash), grantee: y.identityHash, parent: root.hash)
            XCTAssertEqual(outcome(leaf, [root, leaf, g, try local.signatureEntity(target: root.hash),
                                          try fakeSignature(g, over: leaf.hash)]).verdict, verdict, "row 69 granter key_type \(name)")
            let dRoot = try link(granter: .bytes(local.identityHash), grantee: g.hash, parent: nil)
            let dLeaf = try link(granter: .bytes(g.hash), grantee: client.identityHash, parent: dRoot.hash)
            let exec = try treeGet("r69g-\(i)", dLeaf)
            expect(try await dispatch(p, exec, included: [
                try client.signatureEntity(target: exec.hash), client.peerEntity, dLeaf, dRoot, g,
                try local.signatureEntity(target: dRoot.hash), local.peerEntity, try fakeSignature(g, over: dLeaf.hash),
            ]), st, code, "row 69 granter key_type \(name), on dispatch")
        }
    }

    // MARK: - LM (§1.5, §5.5 multi-granter)

    /// A K-of-N root listing `local`, `x` and an `ml-dsa-65` signer, signed by all three: at
    /// threshold 2 the two Ed25519 signatures meet it (allow — nothing refused for the third); at
    /// threshold 3 the third is not counted (403 capability_denied, never 400).
    func testLMMultiGranterDoesNotCountAnUnverifiableSigner() throws {
        let m = try foreignPeer("ml-dsa-65", 0x42)
        for (threshold, want) in [(UInt64(2), Verdict.allow), (UInt64(3), Verdict.authzDeny(code: "capability_denied"))] {
            let granter: CBORValue = .textMap([
                ("signers", .array([.bytes(local.identityHash), .bytes(x.identityHash), .bytes(m.hash)])),
                ("threshold", .uint(threshold)),
            ])
            let root = try link(granter: granter, grantee: y.identityHash, parent: nil)
            let ents = [root, m, try local.signatureEntity(target: root.hash), try x.signatureEntity(target: root.hash),
                        try fakeSignature(m, over: root.hash)]
            XCTAssertEqual(outcome(root, ents).verdict, want, "LM threshold \(threshold)")
        }
    }

    // MARK: - LP (§5.2 member types; oracle rows format_agility.params_content_hash_unrun_format_… and
    // format_agility.connect_params_unrun_format_…)

    let unrunHash: [UInt8] = [0x02] + [UInt8](repeating: 0xCD, count: 32)

    func paramsWith(contentHash h: [UInt8]) -> CBORValue {
        .textMap([("type", .text("system/tree/get-request")), ("data", .map([])), ("content_hash", .bytes(h))])
    }

    /// PARAMS-FMT-1 in-process: an otherwise valid request whose `params.content_hash` is under
    /// `0x02` → 400 unsupported_content_hash_format. Malformed wins: the same with `resource:
    /// {targets: 5}`, or a `content_hash` that does not decode (`h'80'`), → 400 invalid_request.
    /// CONTROL: under `0x00`, not binding → 400 invalid_request.
    func testLPParamsUnrunFormatAtMemberTypes() async throws {
        let p = try await peer()
        let c = try cap(["system/tree"], ["get"])
        let base = try treeGet("lp-0", c)
        let rows: [(BuiltEntity, String, String)] = [
            (try with(base, "params", paramsWith(contentHash: unrunHash)), "unsupported_content_hash_format", "params under 0x02"),
            (try with(try with(base, "params", paramsWith(contentHash: unrunHash)), "resource",
                      .textMap([("targets", .uint(5))])), "invalid_request", "malformed wins: resource mistyped"),
            (try with(base, "params", paramsWith(contentHash: [0x80])), "invalid_request", "a content_hash that does not decode"),
            (try with(base, "params", paramsWith(contentHash: [0x00] + [UInt8](repeating: 0xCD, count: 32))),
             "invalid_request", "CONTROL: SHA-256, not binding"),
        ]
        for (i, (exec0, code, what)) in rows.enumerated() {
            let exec = try with(exec0, "request_id", .text("lp-\(i)"))
            XCTAssertEqual(Wire.memberTypesRefusal(exec.entity), code, "LP (Wire) \(what)")
            expect(try await send(p, exec, c), 400, code, "LP \(what)")
        }
        XCTAssertNil(Wire.memberTypesRefusal(base.entity), "LP antecedent: the base request is well-typed")
    }

    /// PARAMS-FMT-1 on the connect path (§4.7 step 1a), over a real session: a `connect:renew`
    /// whose `params.content_hash` is under `0x02` → 400 unsupported_content_hash_format, carrying
    /// `request`; CONTROL: under SHA-256, not binding → 400 invalid_request; and the ordinary renew
    /// → 200.
    func testLPRenewParamsUnrunFormatOnTheWire() async throws {
        let p = try await Peer(seed: seed)
        let server = try Server(peer: p, port: 0)
        await server.start()
        let port = await server.port
        let ch = try await dialSession(port: port, as: client, expecting: local.peerID)
        let renew0 = try Wire.buildExecute(requestID: "lp-r", uri: "system/protocol/connect", operation: "renew",
                                           params: try Model.emptyParams())
        for (rid, params, status, code) in [
            ("lp-r1", paramsWith(contentHash: unrunHash), UInt64(400), "unsupported_content_hash_format"),
            ("lp-r2", paramsWith(contentHash: [0x00] + [UInt8](repeating: 0xCD, count: 32)), 400, "invalid_request"),
            ("lp-r3", nil, 200, nil),
        ] as [(String, CBORValue?, UInt64, String?)] {
            var exec = try with(renew0, "request_id", .text(rid))
            if let pv = params { exec = try with(exec, "params", pv) }
            let bytes = try Wire.encodeEnvelope(root: exec)
            let sent = try Wire.decodeEnvelope(bytes)
            let wrote = await onBlockingThread { ch.writeFrame(bytes) }
            XCTAssertTrue(wrote)
            let got = try await readRemote(ch, within: 10, rid)
            let a = try XCTUnwrap(got, "\(rid): an answer")
            XCTAssertEqual(a.status, status, "LP renew \(rid)")
            if let code { XCTAssertEqual(a.code, code, "LP renew \(rid)") }
            XCTAssertEqual(a.requestID, rid)
            _ = sent
        }
        ch.close()
        await server.stop()
    }

    // MARK: - LPA (§4.11 pre-admission)

    func entityMap(_ e: BuiltEntity, hash: [UInt8]? = nil) -> CBORValue {
        .textMap([("type", .text(e.type)), ("data", e.data), ("content_hash", .bytes(hash ?? e.hash))])
    }

    /// The root's `content_hash`, an `included` value's `content_hash`, and an `included` key,
    /// each under `0x02` → 400 unsupported_content_hash_format; malformed wins across the frame
    /// (an unrun key beside a truncated one → 400 invalid_request).
    func testLPAPreAdmissionHashFormats() throws {
        let root = try Model.emptyParams()
        let inc = client.peerEntity
        func refusal(_ env: CBORValue) -> String? {
            do { _ = try Wire.decodeEnvelope(try CBOR.encode(env)); return nil }
            catch { return Wire.preAdmissionRefusal(error).code }
        }
        let rows: [(CBORValue, String, String)] = [
            (.textMap([("root", entityMap(root, hash: unrunHash))]), "unsupported_content_hash_format", "the root's content_hash"),
            (.textMap([("root", entityMap(root)), ("included", .map([(key: .bytes(inc.hash), value: entityMap(inc, hash: unrunHash))]))]),
             "unsupported_content_hash_format", "an included value's content_hash"),
            (.textMap([("root", entityMap(root)), ("included", .map([(key: .bytes(unrunHash), value: entityMap(inc))]))]),
             "unsupported_content_hash_format", "an included key"),
            (.textMap([("root", entityMap(root)), ("included", .map([(key: .bytes(unrunHash), value: entityMap(inc)),
                                                                     (key: .bytes([0x00, 0x01]), value: entityMap(inc))]))]),
             "invalid_request", "malformed wins"),
        ]
        for (env, code, what) in rows { XCTAssertEqual(refusal(env), code, "LPA \(what)") }
        XCTAssertNil(refusal(.textMap([("root", entityMap(root))])), "LPA CONTROL: a clean frame is admitted")
    }

    // MARK: - D (dispatch-outbound reaches a third peer; oracle row
    // origination.a_dial_that_names_a_peer_refuses_a_listener_answering_as_another)

    final class Seam: @unchecked Sendable {
        private let lock = NSLock()
        private var _sent: [[UInt8]] = []
        var sent: [[UInt8]] { lock.lock(); defer { lock.unlock() }; return _sent }
        private func record(_ b: [UInt8]) { lock.lock(); _sent.append(b); lock.unlock() }
        var dispatch: OutboundDispatch {
            { bytes, _ in
                self.record(bytes)
                let rid = (try Wire.decodeEnvelope(bytes)).root.data.textAt("request_id") ?? "x"
                let root = try Wire.buildResponse(requestID: rid, status: 200, result: try Model.emptyParams())
                return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root))
            }
        }
    }

    /// A dispatch-outbound EXECUTE from `client` to echo at `targetPeerID` (peer-relative when nil),
    /// carrying a credential that peer minted for `local` (PD-2). `granter` is that peer's identity.
    /// `minter`, when given, is the granter's running peer: it records the issuance (§5.1), as a
    /// peer that mints does, or it refuses its own root (§5.2 step 4b).
    func outboundRequest(_ rid: String, targetPeerID: String?, granter: Identity, expiresAt: UInt64? = nil,
                         minter: Peer? = nil) async throws -> (BuiltEntity, BuiltEntity) {
        let reentry = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([
                ("handlers", scope(["system/validate/echo"])), ("operations", scope(["echo"])),
                ("resources", scope(["/" + granter.peerID + "/*"])),
            ])])),
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(1)),
        ]))
        if let m = minter {
            let recorded = await m.recordIssuance(reentry)
            XCTAssertTrue(recorded, "precondition: the minter recorded its issuance")
        }
        func ent(_ b: BuiltEntity) -> CBORValue { .textMap([("type", .text(b.type)), ("data", b.data)]) }
        let fields: [(String, CBORValue)] = [
            ("target", .text(targetPeerID.map { "/" + $0 + "/system/validate/echo" } ?? "system/validate/echo")),
            ("operation", .text("echo")), ("value", .textMap([("v", .uint(42))])),
            ("reentry_capability", ent(reentry)), ("reentry_granters", .array([ent(granter.peerEntity)])),
            ("reentry_cap_signatures", .array([ent(try granter.signatureEntity(target: reentry.hash))])),
        ]
        let c = try cap(["system/validate/dispatch-outbound"], ["dispatch"])
        let exec = try Wire.buildExecute(requestID: rid, uri: lp + "system/validate/dispatch-outbound",
                                         operation: "dispatch",
                                         params: try Model.make(type: "primitive/any", data: .textMap(fields)),
                                         author: client.identityHash, capability: c.hash, audience: local.peerID,
                                         expiresAt: expiresAt)
        return (exec, c)
    }

    /// Bind a `system/peer/transport/tcp` profile for `forPeer` at `id`, naming `port`.
    func bindProfile(_ p: Peer, for forPeer: Identity, id: String, port: UInt16, priority: UInt64? = nil,
                     channel: String? = nil, transportType: String = "tcp") async throws {
        var f: [(String, CBORValue)] = [
            ("peer_id", .text(forPeer.peerID)), ("transport_type", .text(transportType)),
            ("endpoint", .textMap([("url", .text("tcp://127.0.0.1:\(port)"))])),
            ("supported_ops", .array([.text("EXECUTE")])), ("freshness", .text("live")),
            ("nonce_required", .bool(true)), ("cap_flow", .text("both")),
        ]
        if let pr = priority { f.append(("priority", .uint(pr))) }
        if let c = channel { f.append(("channel", .text(c))) }
        let e = try Model.make(type: "system/peer/transport/tcp", fields: f)
        let path = lp + "system/peer/transport/" + Hex.encode(forPeer.identityHash) + "/" + id
        let bound = await p.store.bind(path: path, e.entity)
        XCTAssertTrue(bound, "precondition: profile bound at \(path)")
    }

    /// The relayed downstream `status` inside dispatch-outbound's 200 result.
    func relayed(_ p: Peer, _ e: BuiltEntity, _ c: BuiltEntity, outbound: @escaping OutboundDispatch) async throws -> (UInt64?, UInt64?, String?) {
        let included = [try client.signatureEntity(target: e.hash), client.peerEntity, c,
                        try local.signatureEntity(target: c.hash), local.peerEntity]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: e, included: included))
        if !(await p.isEstablished(1)) { _ = try await p.authenticateSession(1, as: client) }
        let r = await p.dispatchRecorded(env, connID: 1, outbound: outbound).response.entity.data
        let res = r.mapValue("result")?.mapValue("data")
        let downData = res?.mapValue("result")?.mapValue("data")
        return (r.uintAt("status"), res?.uintAt("status"),
                (res == nil ? (r.mapValue("result")?.mapValue("data")?.textAt("message")) : nil)
                    ?? downData?.textAt("code") ?? downData?.textAt("message"))
    }

    /// D-1 right peer → the echo answered 200 by B, not sent over the inbound session; D-3 no
    /// profile → 503 service_unavailable, nothing sent; a profile naming a type other than its
    /// suffix (D5) is no profile; D-4 several profiles → `(priority asc, profile-id lex)`, the first
    /// that connects (a dead `primary` first, B's second).
    func testDThirdPeerIsDialedAtItsProfile() async throws {
        let b = try Identity(seed: bSeed)
        let bPeer = try await Peer(seed: bSeed, conformanceHandlers: true)
        let bServer = try Server(peer: bPeer, port: 0)
        await bServer.start()
        let bPort = await bServer.port
        let p = try await peer()
        let inbound = Seam()
        // D-3: no profile.
        let (e0, c0) = try await outboundRequest("d-0", targetPeerID: b.peerID, granter: b, minter: bPeer)
        expect(try await send(p, e0, c0, outbound: inbound.dispatch), 503, "service_unavailable", "D-3: no profile")
        // A profile whose transport_type is not its type's suffix is rejected (EXTENSION-NETWORK D5).
        try await bindProfile(p, for: b, id: "primary", port: bPort, transportType: "websocket")
        let (e0b, c0b) = try await outboundRequest("d-0b", targetPeerID: b.peerID, granter: b, minter: bPeer)
        expect(try await send(p, e0b, c0b, outbound: inbound.dispatch), 503, "service_unavailable", "D-3: transport_type mismatch")
        XCTAssertEqual(inbound.sent.count, 0, "D-3: nothing went over the inbound session")
        // D-1: the right peer at its profile.
        try await bindProfile(p, for: b, id: "primary", port: bPort)
        let (e1, c1) = try await outboundRequest("d-1", targetPeerID: b.peerID, granter: b, minter: bPeer)
        let r1 = try await relayed(p, e1, c1, outbound: inbound.dispatch)
        XCTAssertEqual(r1.0, 200, "D-1: dispatch-outbound answered")
        XCTAssertEqual(r1.1, 200, "D-1: B answered the echo 200 (\(r1.2 ?? ""))")
        XCTAssertEqual(inbound.sent.count, 0, "D-1: not sent to the caller")
        // The dialed session stays open after the answer (lead, 2026-12-10).
        let held = await p.dialedSessions[b.peerID]
        XCTAssertNotNil(held, "D-1: the dialed session to B is held open after the answer")
        // D-4: a dead `primary` (priority 0) is tried first, then `b-alt` (priority 100) connects.
        let dead = try Listener(port: 0)
        let deadPort = dead.port
        dead.close()
        try await bindProfile(p, for: b, id: "primary", port: deadPort)
        try await bindProfile(p, for: b, id: "b-alt", port: bPort)
        let (e2, c2) = try await outboundRequest("d-2", targetPeerID: b.peerID, granter: b, minter: bPeer)
        let r2 = try await relayed(p, e2, c2, outbound: inbound.dispatch)
        XCTAssertEqual(r2.1, 200, "D-4: the second profile in order connected (\(r2.2 ?? ""))")
        // CONTROL: a peer-relative target is still the reentry.
        let (e3, c3) = try await outboundRequest("d-3", targetPeerID: nil, granter: client)
        expect(try await send(p, e3, c3, outbound: inbound.dispatch), 200, nil, "D CONTROL: peer-relative → reentry")
        XCTAssertEqual(inbound.sent.count, 1, "D CONTROL: over the inbound session")
        await bServer.stop()
    }

    /// D-2: B's profile names a listener that answers as C. The dial expects B, C's first frame
    /// proves C (§4.7), and the session ends with no frame from this peer: C reads nothing — no
    /// `authenticate`, no EXECUTE — and the answer is 503 service_unavailable, never 200.
    func testDWrongPeerAtTheAddressReadsNoFrame() async throws {
        let b = try Identity(seed: bSeed)
        let cPeer = try await Peer(seed: cSeed)
        let impostor = try Listener(port: 0)
        let port = impostor.port
        let reads = Task<Int, Error> {
            guard let sock = await onBlockingThread({ impostor.accept() }) else { return -1 }
            guard let ch = await onBlockingThread({ SessionChannel.respond(sock, budget: ByteBudget()) }) else { return -2 }
            let first = try await cPeer.responderFirstFrame(binding: ch.binding)
            _ = await onBlockingThread { ch.writeFrame(first) }
            var n = 0
            while case .frame = await onBlockingThread({ ch.readFrame() }) { n += 1 }
            return n
        }
        let p = try await peer()
        try await bindProfile(p, for: b, id: "primary", port: port)
        let inbound = Seam()
        let (e, c) = try await outboundRequest("d-w", targetPeerID: b.peerID, granter: b)
        let a = try await send(p, e, c, outbound: inbound.dispatch)
        expect(a, 503, "service_unavailable", "D-2: the wrong peer at the address")
        let n = try await bounded(20, "D-2 impostor") { try await reads.value }
        XCTAssertEqual(n, 0, "D-2: the impostor read no frame (no authenticate, no EXECUTE)")
        XCTAssertEqual(inbound.sent.count, 0)
        impostor.close()
    }

    // MARK: - E (K-09c-3, core §4.2a: expires_at on a binding that is not secure)

    /// The reentry over a `plain` session carries `expires_at`; over `ecs` it carries none.
    func testEReentryOverPlainCarriesExpiresAt() async throws {
        let p = try await peer()
        for (connID, channel) in [(1, ChannelBinding.ecs), (2, ChannelBinding.plain)] {
            let h = (0..<32).map { _ in UInt8.random(in: 0...255) }
            await p.openSession(connID, binding: h, role: .responder, channel: channel)
            let ar = await p.dispatch(try Wire.decodeEnvelope(try authenticateEnvelope(
                client, binding: h, requestID: "e-auth-\(connID)", proofChannel: channel.rawValue)), connID: connID, outbound: nil)
            XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200, "precondition: authenticate over \(channel)")
            let s = Seam()
            let (e, c) = try await outboundRequest("e-\(connID)", targetPeerID: nil, granter: client,
                                             expiresAt: channel.secure ? nil : now() + 60_000)
            expect(try await send(p, e, c, outbound: s.dispatch, connID: connID), 200, nil, "E antecedent over \(channel)")
            let out = try Wire.decodeEnvelope(try XCTUnwrap(s.sent.last)).root.data
            if channel.secure {
                XCTAssertNil(out.mapValue("expires_at"), "E: over \(channel), no expires_at")
            } else {
                let ea = try XCTUnwrap(out.uintAt("expires_at"), "E: over plain, expires_at carried")
                XCTAssertGreaterThan(ea, now(), "E: in the future")
            }
        }
    }

    /// `PeerClient.execute` over a `plain` session: the responder admits the authored request
    /// (it carries `expires_at`); without it §4.2a's structure step refuses 400 invalid_request.
    /// And the third-peer dial over a `plain` profile: B answers the echo 200.
    func testEPeerClientAndDialOverPlain() async throws {
        let bPeer = try await Peer(seed: bSeed, conformanceHandlers: true)
        let b = try Identity(seed: bSeed)
        let server = try Server(peer: bPeer, port: 0, bindings: [.plain])
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") {
            try await PeerClient.connect(to: port, binding: .plain, expecting: b.peerID, identity: me)
        }
        let r = try await bounded(10, "execute") {
            try await client.execute(uri: "/" + b.peerID + "/system/tree", operation: "get",
                                     params: try Model.make(type: "system/tree/get-request", fields: []))
        }
        let code = r.root.data.mapValue("result")?.mapValue("data")?.textAt("code")
        XCTAssertNotEqual(code, "invalid_request", "E: PeerClient.execute over plain was refused at structure")
        await client.close()
        // The dial path over a plain profile.
        let p = try await peer()
        try await bindProfile(p, for: b, id: "primary", port: port, channel: "plain")
        let (e, c) = try await outboundRequest("e-d", targetPeerID: b.peerID, granter: b, minter: bPeer)
        let rr = try await relayed(p, e, c, outbound: Seam().dispatch)
        XCTAssertEqual(rr.1, 200, "E: B admitted the dialed echo over plain (\(rr.2 ?? ""))")
        await server.stop()
    }
}
