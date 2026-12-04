// OneFormTests.swift — R-u of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23: one peer-id per identity
// (§1.5 "One form per key_type", 0.8.3.21). A value that decodes as a peer-id in a
// hash_type other than its key_type's canonical one is NOT a peer-id: refused at hello
// (§4.7 step 7) and authenticate (§4.6 step 3's place) with 400 unsupported_key_type, at
// mint with 400 unsupported_key_type / invalid_request (§3.6 rule 1), as an absolute
// path's first segment with 400 invalid_path (§5.4), and in a received capability's
// `peers` scope — or as the dispatch target — it satisfies no grant (§3.6 rule 2, §5.2).
// Arch's proposal-§4 cases (1)–(7) plus our (8), each dispatch case at check_permission
// AND the §1.4 PD-2 gate. No oracle has 0.8.3.21; this file is the gate. Mirrors go's
// one_form_test.go.
//
// Replaces TargetCanonicalTests.swift (R-T, 0.8.3.20) and PeerScopeTests.swift (R-g,
// 0.8.2.29), whose ALLOW rows asserted the withdrawn canonicalization — R-T's case 6
// ({include:[X SHA-256]}, target X) is this file's case 4 and now DENIES; PeerScopeTests'
// wire row (a SHA-256-form `peers` include of the local peer reads, 200) is
// `testRuDispatchSha256FormPeersIncludeIsDenied`, inverted to 403.
//
// PLANTS (each must redden a named test):
//   U1 accept the SHA-256 form at hello                → testRuHelloSha256FormIsUnsupportedKeyType
//   U2 skip peers_scope_readable on exclude only       → testRuUnreadableExcludeDeniesEveryone
//   U3 skip the target predicate                       → testRuSha256TargetOfExcludedPeerDenies
//   U4 keep a canonicalizing arm                       → testRuSha256IncludeDoesNotReachItsPeer
//   U5 skip the form test in validate_absolute_path    → testRuNonCanonicalFirstSegmentIsInvalidPath,
//                                                        testRuWireDispatchPathNonCanonicalIsInvalidPath
//   U6 deny everything                                 → testRuCanonicalIncludeAdmitsItsPeer (+ others)

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class OneFormTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x80), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x80), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x81), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0x82), count: 32))

    /// The SHA-256-form spelling of an Ed25519 identity's peer-id — which 0.8.3.21 says is
    /// not a peer-id at all. Built by hand: nothing in the peer constructs one.
    func sha(_ id: Identity) -> String {
        PeerID(keyType: 0x01, hashType: 0x01, digest: Array(SHA256.hash(data: id.publicKey))).format()
    }

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    func peersValue(_ include: [CBORValue], _ exclude: [CBORValue]?) -> CBORValue {
        var peers: [(String, CBORValue)] = [("include", .array(include))]
        if let exclude { peers.append(("exclude", .array(exclude))) }
        return .textMap(peers)
    }
    func texts(_ v: [String]) -> [CBORValue] { v.map { .text($0) } }

    /// check_permission for an EXECUTE whose target peer is `target`, spelled as given.
    func permits(target: String, _ peers: CBORValue) -> Bool {
        let g = Capability.GrantEntry.from(.textMap([
            ("handlers", .textMap([("include", .array([.text("*")]))])),
            ("operations", .textMap([("include", .array([.text("*")]))])),
            ("resources", .textMap([("include", .array([.text("*")]))])),
            ("peers", peers),
        ]))
        return Capability.checkPermission(
            operation: "get", handlerPattern: "system/tree", targetPeer: target, resourceTarget: nil,
            grants: [g], localPeerID: local.peerID, granterFrame: local.peerID)
    }

    var echoResource: Capability.ResourceTarget {
        Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: [])
    }

    /// The PD-2 gate, ambient arm (no credential): the handler grant's `peers` decides.
    func gateAdmits(target: String, _ peers: CBORValue) throws -> Bool {
        let own = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
                ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
                ("peers", peers),
            ])])),
        ])
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: target, handlerPattern: "system/validate/echo",
            operation: "echo", handlerGrant: own.entity, resource: echoResource,
            cred: nil, included: [:], now: 0, resolve: { _ in nil },
            granterPeerID: { _ in nil })
    }

    func bothDeny(_ what: String, target: String, include: [String], exclude: [String]? = nil,
                  file: StaticString = #filePath, line: UInt = #line) throws {
        let pv = peersValue(texts(include), exclude.map(texts))
        XCTAssertFalse(permits(target: target, pv), "\(what): check_permission ADMITTED", file: file, line: line)
        XCTAssertFalse(try gateAdmits(target: target, pv), "\(what): PD-2 gate ADMITTED", file: file, line: line)
    }

    func bothAllow(_ what: String, target: String, include: [String], exclude: [String]? = nil,
                   file: StaticString = #filePath, line: UInt = #line) throws {
        let pv = peersValue(texts(include), exclude.map(texts))
        XCTAssertTrue(permits(target: target, pv), "\(what): check_permission REFUSED", file: file, line: line)
        XCTAssertTrue(try gateAdmits(target: target, pv), "\(what): PD-2 gate REFUSED", file: file, line: line)
    }

    // MARK: - the predicate, and derive_peer_id

    func testRuIsCanonicalPeerID() {
        let ed448 = PeerID(keyType: 0x02, hashType: 0x01, digest: [UInt8](repeating: 0, count: 32)).format()
        let ed448id = PeerID(keyType: 0x02, hashType: 0x00, digest: [UInt8](repeating: 0, count: 57)).format()
        let reserved = PeerID(keyType: 0x04, hashType: 0x00, digest: [UInt8](repeating: 0, count: 32)).format()
        let experimental = PeerID(keyType: 0xFE, hashType: 0x01, digest: [UInt8](repeating: 0, count: 32)).format()
        let empty = PeerID(keyType: 0x01, hashType: 0x00, digest: []).format()
        let rows: [(String, String, Bool)] = [
            ("Ed25519 identity form", x.peerID, true),
            ("Ed25519 SHA-256 form", sha(x), false),
            ("Ed448 SHA-256 form (its canonical)", ed448, true),
            ("Ed448 identity form", ed448id, false),
            ("reserved key_type 0x04", reserved, false),
            // post-0.8.3.24 rev 1 X-5: allocated is §1.5's table, 0xFE included (was false).
            ("experimental key_type 0xFE, declared form", experimental, true),
            ("empty digest (does not decode, section 7.4)", empty, false),
            ("not Base58", "0OIl", false),
            ("*", "*", false),
        ]
        for (what, p, want) in rows {
            XCTAssertEqual(Capability.isCanonicalPeerID(p), want, what)
        }
        XCTAssertThrowsError(try PeerID.parse(empty), "decode_peer_id must refuse an empty digest")
    }

    // derive_peer_id never constructs a non-canonical id (§1.5, §7.4): every identity and
    // every peer_id_of answer is canonical, and a key that is not an Ed25519 key derives
    // nothing rather than a SHA-256 form chosen by its size.
    func testRuDeriveIsCanonical() throws {
        for id in [local, x, y] { XCTAssertTrue(Capability.isCanonicalPeerID(id.peerID)) }
        XCTAssertEqual(Capability.peerIDOf(x.peerEntity.entity), x.peerID)
        let long = try Model.make(type: "system/peer", fields: [
            ("public_key", .bytes([UInt8](repeating: 7, count: 40))), ("key_type", .text("ed25519"))])
        if let pid = Capability.peerIDOf(long.entity) {
            XCTAssertTrue(Capability.isCanonicalPeerID(pid), "a 40-byte Ed25519 key derived a non-canonical id \(pid)")
        }
    }

    // MARK: - (1) / (1b) the handshake (0.8.3.26: the initiator's peer_id rides in `authenticate`)

    struct Hs {
        let p: Peer
        let connID = 21
        let binding = [UInt8](repeating: 0x2E, count: 32)
    }

    func hs() async throws -> Hs {
        let h = Hs(p: try await peer())
        await h.p.openSession(h.connID, binding: h.binding, role: .responder)
        return h
    }

    /// `authenticate` by `x` claiming `peerID` (its proof names it), `set` overriding members;
    /// the proof and its signature carried only when `sign`.
    func authenticate(_ h: Hs, peerID: String, sign: Bool, set: [(String, CBORValue)] = []) async throws -> (UInt64?, String?) {
        let params = try authenticateParams(x, extra: [("peer_id", .text(peerID))] + set)
        let env = try Wire.decodeEnvelope(try authenticateEnvelope(x, binding: h.binding, requestID: "ru", params: params,
                                                                   proofPeerID: peerID, includeSignature: sign,
                                                                   includeProof: sign))
        let r = await h.p.dispatchRecorded(env, connID: h.connID, outbound: nil).response.entity.data
        let st = r.uintAt("status")
        return (st, st == 200 ? nil : r.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // (1) PLANT U1. A SHA-256-form peer_id in the initiator's declaration is §4.7 step 7.
    func testRuHelloSha256FormIsUnsupportedKeyType() async throws {
        let h = try await hs()
        let r = try await authenticate(h, peerID: sha(x), sign: true)
        XCTAssertEqual(r.0, 400, "authenticate with an Ed25519 SHA-256-form peer_id: \(r.1 ?? "")")
        XCTAssertEqual(r.1, "unsupported_key_type")
        let est = await h.p.session(h.connID).established
        XCTAssertFalse(est, "a refused authenticate established the session")
    }

    // (1) ordered at step 7: a declaration that ALSO fails step 6 answers step 6.
    func testRuHelloSha256FormIsStepSeven() async throws {
        let h = try await hs()
        let r = try await authenticate(h, peerID: sha(x), sign: true,
                                       set: [("hash_formats", .array([.text("ecfv1-sha384")]))])
        XCTAssertEqual(r.0, 400)
        XCTAssertEqual(r.1, "incompatible_hash_format", "SHA-256-form peer_id AND no common hash format")
    }

    // (1b) INVERTED by 0.8.3.26: a form §1.5 does not admit "never reaches" §4.6 step 3 and is
    // ordered with the key types (§4.7 step 7) — AHEAD of the proof steps, so it is 400
    // unsupported_key_type signed or not (the unsigned arm was 401 authentication_failed).
    func testRuAuthenticateSha256FormIsUnsupportedKeyType() async throws {
        let h = try await hs()
        let r = try await authenticate(h, peerID: sha(x), sign: true)
        XCTAssertEqual(r.0, 400, "signed authenticate, SHA-256-form peer_id: \(r.1 ?? "")")
        XCTAssertEqual(r.1, "unsupported_key_type")
        let est = await h.p.session(h.connID).established
        XCTAssertFalse(est, "the session was established")
        let g = try await hs()
        let u = try await authenticate(g, peerID: sha(x), sign: false)
        XCTAssertEqual(u.0, 400, "UNSIGNED authenticate, SHA-256-form peer_id")
        XCTAssertEqual(u.1, "unsupported_key_type")
        let c = try await hs()
        let ok = try await authenticate(c, peerID: x.peerID, sign: true)
        XCTAssertEqual(ok.0, 200, "ANTECEDENT: the canonical id, signed")
    }

    // MARK: - (2)–(5), (8) the `peers` match

    // (2) PLANT U3: {include:["*"], exclude:[Y]}, target Y spelled in SHA-256 form; and
    // `*` alone does not admit a SHA-256-form target.
    func testRuSha256TargetOfExcludedPeerDenies() throws {
        try bothDeny("case 2 (exclude Y, target Y SHA-256)", target: sha(y), include: ["*"], exclude: [y.peerID])
        try bothDeny("case 2' (include *, target X SHA-256)", target: sha(x), include: ["*"])
    }

    // (3) PLANT U2: a received {include:["*"], exclude:[Y SHA-256]} satisfies nothing —
    // target Z != Y canonical is DENIED (an unreadable exclude must not carve out nobody).
    func testRuUnreadableExcludeDeniesEveryone() throws {
        try bothDeny("case 3 (exclude Y SHA-256, target Z)", target: x.peerID, include: ["*"], exclude: [sha(y)])
        // A non-text exclude entry is unreadable too (Scope.from drops it).
        let pv = peersValue([.text("*")], [.uint(7)])
        XCTAssertFalse(permits(target: x.peerID, pv), "exclude [7]: check_permission ADMITTED")
        XCTAssertFalse(try gateAdmits(target: x.peerID, pv), "exclude [7]: PD-2 gate ADMITTED")
    }

    // (3') antecedent of (3): the same grant with Y canonical admits Z.
    func testRuReadableExcludeAdmitsOthers() throws {
        try bothAllow("case 3' (exclude Y canonical, target Z)", target: x.peerID, include: ["*"], exclude: [y.peerID])
    }

    // (4) PLANT U4: {include:[X SHA-256]}, target X canonical -> DENY, X's key recorded or
    // not. This is R-T's case 6, reversed (arch -a section 1 case 4).
    // (The matchers take no store at all since 0.8.3.21 — "recorded or not" is now true by
    // construction rather than by a row.)
    func testRuSha256IncludeDoesNotReachItsPeer() throws {
        try bothDeny("case 4 (include X SHA-256)", target: x.peerID, include: [sha(x)])
        try bothDeny("case 4 (include [X, X SHA-256])", target: x.peerID, include: [x.peerID, sha(x)])
    }

    // (5) positive control, PLANT U6: {include:[X]}, target X, both canonical.
    func testRuCanonicalIncludeAdmitsItsPeer() throws {
        try bothAllow("case 5 (include X, target X)", target: x.peerID, include: [x.peerID])
    }

    // (8) a path-shaped or prefix-shaped `peers` value is not a peer-id: DENY for every
    // target. The path-form exclude used to exclude nobody.
    func testRuNonPeerIDScopeValuesDenyEveryTarget() throws {
        for target in [x.peerID, y.peerID, local.peerID] {
            try bothDeny("case 8 (include abc/*)", target: target, include: ["abc/*"])
            try bothDeny("case 8 (include *, exclude /x/y)", target: target, include: ["*"], exclude: ["/x/y"])
        }
    }

    // The credential's relaxation is a `peers` matcher too: a relaxation whose exclude is
    // unreadable relaxes NOTHING; the same relaxation with a canonical exclude relaxes.
    func testRuRelaxationWithUnreadableExcludeRelaxesNothing() throws {
        func cred(exclude: String) throws -> (BuiltEntity, [HashKey: Entity]) {
            let c = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(x.identityHash)), ("grantee", .bytes(local.identityHash)),
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("*")]))])),
                    ("operations", .textMap([("include", .array([.text("*")]))])),
                    ("resources", .textMap([("include", .array([.text("/*/*")]))])),
                    ("peers", .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(exclude)]))])),
                ])])),
            ])
            var inc: [HashKey: Entity] = [:]
            for e in [c, try x.signatureEntity(target: c.hash), x.peerEntity, local.peerEntity] { inc[HashKey(e.hash)] = e.entity }
            return (c, inc)
        }
        let own = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
                ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
            ])])),
        ])
        func gate(_ c: BuiltEntity, _ inc: [HashKey: Entity]) -> Bool {
            Capability.checkOutboundSubDispatch(
                localPeerID: local.peerID, targetPeerID: x.peerID, handlerPattern: "system/validate/echo",
                operation: "echo", handlerGrant: own.entity, resource: echoResource, cred: c.entity,
                included: inc, now: 0, resolve: { inc[HashKey($0)] },
                granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
        }
        let (good, gi) = try cred(exclude: y.peerID)
        XCTAssertTrue(gate(good, gi), "antecedent: X's credential with a canonical exclude did not relax Dimension 4")
        // INVERTED by -I DRAFT 1 (I1, §6 "a single grant whose `peers` … is unreadable … sent;
        // refused at the target"): the credential's own `peers` is no longer read at the sender,
        // so an unreadable exclude in it relaxes Dimension 4 to the target like any other
        // target-minted credential. BEFORE (0.8.3.33): XCTAssertFalse — it relaxed nothing.
        let (bad, bi) = try cred(exclude: sha(y))
        XCTAssertTrue(gate(bad, bi), "-I: a target-minted credential whose exclude is not a peer-id was refused at the sender")
    }

    // End to end through `Peer.dispatch` (INVERTED from PeerScopeTests' wire row): a
    // capability whose `peers` names the LOCAL peer in SHA-256 form no longer reads (403);
    // the same capability in identity form reads (200).
    func testRuDispatchSha256FormPeersIncludeIsDenied() async throws {
        let p = try await peer()
        let client = try Identity(seed: Array(repeating: 0x83, count: 32))
        let thing = try Model.make(type: "primitive/string", data: .text("ru-thing"))
        await p.store.bind(path: "/" + local.peerID + "/public/thing", thing.entity)
        func get(_ peersSpelling: String) async throws -> UInt64? {
            let g = SeedGrant(handlers: ["system/tree"], resources: ["public/*"], operations: ["get"], peers: [peersSpelling])
            let cap = try Model.make(type: "system/capability/token", data: .textMap([
                ("grants", .array([g.toValue()])), ("granter", .bytes(local.identityHash)),
                ("grantee", .bytes(client.identityHash)),
                ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
            ]))
            let exec = try Wire.buildExecute(
                requestID: "ru-\(peersSpelling)", uri: "/" + local.peerID + "/system/tree", operation: "get",
                params: try Model.make(type: "system/tree/get-request", fields: []),
                author: client.identityHash, capability: cap.hash, resourceTargets: ["public/thing"],
                audience: local.peerID)
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
                try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
                try local.signatureEntity(target: cap.hash), local.peerEntity]))
            return try await p.dispatchEstablished(env, as: client).response.entity.data.uintAt("status")
        }
        let identityForm = try await get(local.peerID)
        XCTAssertEqual(identityForm, 200, "antecedent: identity-form peers include of the local peer")
        let shaForm = try await get(sha(local))
        XCTAssertEqual(shaForm, 403, "a SHA-256-form peers include of the local peer authorized a read")
    }

    // MARK: - (6) mint

    func mintGrants(_ peers: [String]) -> CBORValue {
        .array([.textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
            ("operations", .textMap([("include", .array([.text("get")]))])),
            ("resources", .textMap([("include", .array([.text("app/*")]))])),
            ("peers", .textMap([("include", .array(peers.map { .text($0) }))])),
        ])])
    }

    func mint(_ p: Peer, _ op: String, _ grants: CBORValue) async throws -> (UInt64?, String?) {
        let params: BuiltEntity
        switch op {
        case "configure":
            params = try Model.make(type: "system/capability/policy-entry", fields: [
                ("peer_pattern", .text("default")), ("grants", grants)])
        case "request":
            params = try Model.make(type: "system/capability/request", fields: [("grants", grants)])
        default:
            params = try Model.make(type: "system/capability/delegate-request", fields: [("grants", grants)])
        }
        let callerCap = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("*")]))])),
                ("operations", .textMap([("include", .array([.text("*")]))])),
                ("resources", .textMap([("include", .array([.text("*"), .text("/*/*")]))])),
                ("peers", .textMap([("include", .array([.text("*")]))])),
            ])])),
        ])
        let exec = try Wire.buildExecute(requestID: "ru-mint", uri: "system/capability", operation: op,
                                         params: params, author: x.identityHash, capability: callerCap.hash)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: x.identityHash,
                                 callerCapability: callerCap.entity, serveBound: nil, outbound: nil)
        let r = try await p.capabilityHandler(operation: op, requestID: "ru-mint", ctx: ctx).entity.data
        let st = r.uintAt("status")
        return (st, st == 200 ? nil : r.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func testRuMintRefusesNonPeerIDPeersValues() async throws {
        let p = try await peer()
        for op in ["configure", "request"] {
            var r = try await mint(p, op, mintGrants([sha(x)]))
            XCTAssertEqual(r.0, 400, "\(op) with a SHA-256-form peers value")
            XCTAssertEqual(r.1, "unsupported_key_type", "\(op) with a SHA-256-form peers value")
            r = try await mint(p, op, mintGrants(["foo/*"]))
            XCTAssertEqual(r.0, 400, "\(op) with peers foo/*")
            XCTAssertEqual(r.1, "invalid_request", "\(op) with peers foo/*")
            r = try await mint(p, op, mintGrants([x.peerID, "/x/y"]))
            XCTAssertEqual(r.0, 400, "\(op) with peers [X, /x/y]")
            XCTAssertEqual(r.1, "invalid_request", "\(op) with peers [X, /x/y]")
            // Positive control: a canonical peer-id and `*` mint.
            r = try await mint(p, op, mintGrants([x.peerID, "*"]))
            XCTAssertEqual(r.0, 200, "\(op) with peers [X, *]: \(r.1 ?? "")")
        }
        // `delegate` is not implemented on this peer (v1 self-attenuation only): it answers
        // 501 for every input, so there is no mint for §3.6 rule 1 to refuse. Pinned so a
        // delegate implementation cannot land without this row being revisited.
        let d = try await mint(p, "delegate", mintGrants([sha(x)]))
        XCTAssertEqual(d.0, 501)
        XCTAssertEqual(d.1, "unsupported_operation")
    }

    // Gap (b) of the sweep brief: the `peers` dimension of the mint-time subset check is
    // id-scope — literal (§3.6 "No §5.4 path canonicalization applies to a `peers` value";
    // §5.6 scope_subset by dimension type). A caller capability whose `peers` is the
    // path-form `/*/*` covers NO peer-id, so requesting `[X]` under it exceeds authority;
    // a path-canonicalizing subset would read `X` as `/L/X` and admit it.
    // PLANT B1: compare `peers` in grantSubset with kind .path.
    func testRuMintPeersSubsetIsLiteral() async throws {
        // No policy entry matches the caller, so the CALLER-CAP bound is the only one in
        // play (landed §6.2 step 3: "only enforces bounds that exist"). Under the standard
        // seed the `default` entry (the floor) ceilings the request too — fix-up F1.
        let p = try await Peer(seed: seed, seedPolicy: .of([]), conformanceHandlers: true)
        for (parent, want) in [("/*/*", UInt64(403)), ("*", 200), (x.peerID, 200)] {
            let callerCap = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("*")]))])),
                    ("operations", .textMap([("include", .array([.text("*")]))])),
                    ("resources", .textMap([("include", .array([.text("*")]))])),
                    ("peers", .textMap([("include", .array([.text(parent)]))])),
                ])])),
            ])
            let params = try Model.make(type: "system/capability/request", fields: [("grants", mintGrants([x.peerID]))])
            let exec = try Wire.buildExecute(requestID: "ru-sub", uri: "system/capability", operation: "request",
                                             params: params, author: x.identityHash, capability: callerCap.hash)
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                     resourceTarget: nil, callerIdentityHash: x.identityHash,
                                     callerCapability: callerCap.entity, serveBound: nil, outbound: nil)
            let r = try await p.capabilityHandler(operation: "request", requestID: "ru-sub", ctx: ctx).entity.data
            XCTAssertEqual(r.uintAt("status"), want, "request [X] under a caller capability with peers [\(parent)]")
        }
    }

    // MARK: - (7) validate_absolute_path

    // (7) PLANT U5: an absolute path whose first segment is an Ed25519 SHA-256-form id is
    // invalid — a resource target (pathFlexOK) and the authorization predicate alike.
    func testRuNonCanonicalFirstSegmentIsInvalidPath() async throws {
        let p = try await peer()
        let flexSha = await p.pathFlexOK("/" + sha(x) + "/app/x")
        XCTAssertFalse(flexSha, "a resource target under a SHA-256-form first segment was admitted")
        let flexOK = await p.pathFlexOK("/" + x.peerID + "/app/x")
        XCTAssertTrue(flexOK, "antecedent: a resource target under a canonical first segment was refused")
        XCTAssertTrue(Capability.nonCanonicalPeerSegment("/" + sha(local) + "/system/tree"))
        XCTAssertFalse(Capability.nonCanonicalPeerSegment("/" + local.peerID + "/system/tree"))
        XCTAssertFalse(Capability.validateAbsolutePath("/" + sha(local) + "/app/x"))
        XCTAssertTrue(Capability.validateAbsolutePath("/" + local.peerID + "/app/x"))
    }

    // (7) over the wire: an EXECUTE whose uri names the responder in SHA-256 form is 400
    // invalid_path — not the foreign-namespace invalid_request, not a dispatch. A real
    // Server and a real handshaken PeerClient. PLANT U5 (the dispatch arm).
    func testRuWireDispatchPathNonCanonicalIsInvalidPath() async throws {
        let responder = try await peer()
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let shaURI = "/" + sha(local) + "/system/tree", canonURI = "/" + local.peerID + "/system/tree"
        let bad = try await bounded(10, "execute sha uri") {
            try await client.execute(uri: shaURI, operation: "get", params: params)
        }
        XCTAssertEqual(bad.root.data.uintAt("status"), 400)
        XCTAssertEqual(bad.root.data.mapValue("result")?.mapValue("data")?.textAt("code"), "invalid_path",
                       "uri under the responder's SHA-256 form")
        let good = try await bounded(10, "execute canonical uri") {
            try await client.execute(uri: canonURI, operation: "get", params: params)
        }
        XCTAssertNotEqual(good.root.data.uintAt("status"), 400, "antecedent: the canonical uri was refused 400")
        await client.close()
        await server.stop()
    }
}
