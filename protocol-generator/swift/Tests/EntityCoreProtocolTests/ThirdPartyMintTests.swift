// ThirdPartyMintTests.swift — core PROPOSAL-POST-0.8.3.33-A DRAFT 1, items 1 and 2: a grant minted
// for a third party is presented at its granter, ends with what it was minted under, and the
// handshake's grant type carries `held`.
//
// Item 1 replaces §5.2 step 3's "any presented link carrying `minted_under` → 403
// capability_denied" (0.8.3.27–0.8.3.32) with, per such link: grantee is this peer → denied
// (stored authority); granter is not this peer → denied; what it names is not HELD in durable
// state → denied; otherwise that capability's chain is walked from durable state, recursively
// through every `minted_under`, its links join step 4's validity pass and then its revocation
// pass, and the total counts against §4.10(b). Every link here is signed by the LOCAL peer key O
// (a third-party mint is a root at its granter); the minted_under capability C_A is RETAINED the
// way `persistAuthority` retains it for `register` and `configure` — against an owner (the mint
// T) bound in the tree.
//
//   C_A : O → A           (what T was minted under; retained against T)
//   T   : O → B, minted_under C_A        B presents T at O
//
// Rows (the draft's §5 ids where one applies): K-1 accepted · K-2 marker on C_A → revoked · K-3 a
// revoked parent of C_A → revoked · K-4 two levels, the bottom revoked → revoked · K-5 shape, a
// minted_under link whose granter is not O → denied · K-6 shape, a stored-authority link (grantee
// O) → denied · K-7 C_A only in `included`, or only in the content store → denied · K-10 the walk
// past the bound → 400 chain_depth_exceeded (and 65 links in total admitted) · the joined order
// (T revoked AND C_A expired → capability_expired) · the chain step's place (before invalid_path
// and handler_not_found) · the stored readers (a handler grant and a policy entry minted under T
// die with C_A) · `held` absent on authenticate and renew, the bound 64, the typedef digest.
//
// PLANTS (2026-11-12, a scratch copy of the peer, one defect in Peer.swift at a time, a full
// `swift test` each, 594 executed; the unplanted copy 594 · 0; each red set is exactly the tests
// named, nothing else in the suite):
//   (a) granter clause removed                    → testK5GranterNotLocalIsDenied
//   (b) durable-held clause removed               → testK7MintedUnderOnlyCarriedIsDenied,
//                                                   testMintedUnderRefusalIsAtTheChainStep
//   (c) the walked links' marker read removed (`walkRevoked`, every site)
//                                                 → testK2, testK3, testK4, testStoredReadersEndWithMintedUnder
//   (c′) the same term removed at the chain step only → testK2, testK3, testK4
//   (d) nested order (presented revocation before walked validity)
//                                                 → testJoinedOrderValidityBeforeRevocation
// (A first K-5 wrote X's link with a relative `*` — /X/* in X's frame — so it was refused by
// scope with or without the clause and plant (a) left it green; it now has an accepted antecedent.)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ThirdPartyMintTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0x7A), count: 32)
    var o: Identity { try! Identity(seed: localSeed) }
    let a = try! Identity(seed: Array(repeating: UInt8(0x7B), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0x7C), count: 32))
    let c2 = try! Identity(seed: Array(repeating: UInt8(0x7D), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x7E), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var O: String { o.peerID }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }
    var gAll: CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                  ("resources", scope(["*"])), ("peers", scope(["*"]))])
    }

    /// Every resource under this peer, written ABSOLUTELY so it reads the same in every granter's
    /// frame (§5.5a) — a link granted by X with a relative `*` would cover /X/*, not /O/*.
    var gAbs: CBORValue {
        .textMap([("handlers", scope(["*"])), ("operations", scope(["*"])),
                  ("resources", scope(["/" + O + "/*"])), ("peers", scope(["*"]))])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]? = nil, mintedUnder: [UInt8]? = nil,
               expiresAt: UInt64? = nil, n: UInt64 = 0, grants: CBORValue? = nil) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([grants ?? gAll])), ("created_at", .uint(now - 60_000 - n)),
        ]
        if let parent { f.append(("parent", .bytes(parent))) }
        if let mintedUnder { f.append(("minted_under", .bytes(mintedUnder))) }
        if let expiresAt { f.append(("expires_at", .uint(expiresAt))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    func peer() async throws -> Peer {
        let p = try await Peer(seed: localSeed)
        let secret = try Model.make(type: "primitive/string", data: .text("k-secret"))
        await p.store.bind(path: "/" + O + "/public/x", secret.entity)
        return p
    }

    /// Retain `cap`'s chain against `owner`, bound at a test path — the state `persistAuthority`
    /// leaves for `register`'s grant and `configure`'s entry (C DRAFT 10 item 3c).
    func retain(_ p: Peer, _ cap: BuiltEntity, chain: [BuiltEntity], owner: BuiltEntity) async {
        var view: [HashKey: Entity] = [:]
        for e in chain + [o.peerEntity, a.peerEntity, b.peerEntity, x.peerEntity] { view[HashKey(e.hash)] = e.entity }
        await p.persistAuthority(cap.entity, view: view, owner: owner.entity,
                                 at: "/" + O + "/test/mint/" + Hex.encode(owner.hash))
    }

    func mark(_ p: Peer, _ h: [UInt8]) async throws {
        let m = try Model.make(type: "system/capability/revocation",
                               data: .textMap([("token", .bytes(h)), ("revoked_at", .uint(now))]))
        await p.store.bind(path: p.revocationMarkerPath(h), m.entity)
    }

    struct Resp { let status: UInt64?; let code: String? }

    /// `system/tree:get` of `path` by `by`, presenting `cap`, with `inc` (the presented chain, its
    /// signatures, the identities) in `included`.
    func get(_ p: Peer, by: Identity, cap: BuiltEntity, inc: [BuiltEntity], rel: String = "system/tree",
             path: String = "public/x", rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + O + "/" + rel, operation: "get", params: params,
                                         author: by.identityHash, capability: cap.hash, resourceTargets: [path],
                                         audience: O)
        var seen = Set<HashKey>()
        let all = [try by.signatureEntity(target: exec.hash), by.peerEntity, o.peerEntity] + inc
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: exec, included: all.filter { seen.insert(HashKey($0.hash)).inserted }))
        let d = try await p.dispatchEstablished(env, connID: Int(by.seed[0]), as: by)
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: d.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func want(_ r: Resp, _ st: UInt64, _ code: String?, _ what: String) {
        XCTAssertEqual(r.status, st, "\(what) (got \(r.status ?? 0) \(r.code ?? ""))")
        if let code { XCTAssertEqual(r.code, code, what) }
    }

    func signed(_ t: BuiltEntity, by: Identity) throws -> [BuiltEntity] { [t, try by.signatureEntity(target: t.hash)] }

    /// The K-1 world: C_A retained against T; B presents T.
    func world() async throws -> (Peer, ca: BuiltEntity, t: BuiltEntity) {
        let p = try await peer()
        let ca = try token(o, a)
        let t = try token(o, b, mintedUnder: ca.hash)
        await retain(p, ca, chain: try signed(ca, by: o), owner: t)
        return (p, ca, t)
    }

    // MARK: - K-1 .. K-4

    func testK1ThirdPartyMintAtItsGranterIsAccepted() async throws {
        let (p, _, t) = try await world()
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k1"), 200, nil, "K-1 T at O")
    }

    func testK2MarkerOnMintedUnderIsRevoked() async throws {
        let (p, ca, t) = try await world()
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k2-a"), 200, nil, "antecedent")
        try await mark(p, ca.hash)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k2"), 403, "capability_revoked",
             "K-2 a marker on C_A")
    }

    func testK3RevokedParentOfMintedUnderIsRevoked() async throws {
        let p = try await peer()
        let p0 = try token(o, x)                       // O → X, root
        let ca = try token(x, a, parent: p0.hash)      // X → A, a delegation
        let t = try token(o, b, mintedUnder: ca.hash)
        await retain(p, ca, chain: try signed(ca, by: x) + (try signed(p0, by: o)), owner: t)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k3-a"), 200, nil, "antecedent")
        try await mark(p, p0.hash)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k3"), 403, "capability_revoked",
             "K-3 C_A's parent revoked")
    }

    func testK4RecursionRevokedAtTheBottom() async throws {
        let (p, ca, t) = try await world()
        let d = try token(o, c2, mintedUnder: t.hash)  // D : O → C, minted under T
        await retain(p, t, chain: try signed(t, by: o), owner: d)
        want(try await get(p, by: c2, cap: d, inc: try signed(d, by: o), rid: "k4-a"), 200, nil, "antecedent")
        try await mark(p, ca.hash)
        want(try await get(p, by: c2, cap: d, inc: try signed(d, by: o), rid: "k4"), 403, "capability_revoked",
             "K-4 D → T → C_A, C_A revoked")
    }

    // MARK: - K-5 / K-6 / K-7 (chain-step refusals)

    /// A link carrying `minted_under` whose granter is X, not O, inside a chain O roots — so root
    /// trust, signatures, linkage and scope all hold (the antecedent: the same chain without
    /// `minted_under` is accepted) and only the granter clause refuses it.
    func testK5GranterNotLocalIsDenied() async throws {
        let (p, ca, _) = try await world()
        let r = try token(o, x, grants: gAbs)                                          // O → X
        let l0 = try token(x, b, parent: r.hash, grants: gAbs)                         // X → B
        want(try await get(p, by: b, cap: l0, inc: try signed(l0, by: x) + (try signed(r, by: o)) + [x.peerEntity],
                           rid: "k5-a"), 200, nil, "antecedent: the chain without minted_under")
        let l = try token(x, b, parent: r.hash, mintedUnder: ca.hash, grants: gAbs)    // minted_under C_A (held)
        want(try await get(p, by: b, cap: l, inc: try signed(l, by: x) + (try signed(r, by: o)) + [x.peerEntity],
                           rid: "k5"), 403, "capability_denied", "K-5 granter is not this peer")
    }

    /// Stored authority (grantee O) on the chain: O → O minted_under C_A, delegated O → B.
    func testK6StoredAuthorityIsDenied() async throws {
        let (p, ca, _) = try await world()
        let g = try token(o, o, mintedUnder: ca.hash)
        let l = try token(o, b, parent: g.hash)
        want(try await get(p, by: b, cap: l, inc: try signed(l, by: o) + (try signed(g, by: o)), rid: "k6"),
             403, "capability_denied", "K-6 a stored-authority link")
    }

    func testK7MintedUnderOnlyCarriedIsDenied() async throws {
        let p = try await peer()
        let ca = try token(o, a)
        let t = try token(o, b, mintedUnder: ca.hash)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o) + (try signed(ca, by: o)), rid: "k7"),
             403, "capability_denied", "K-7 C_A carried in included only")
        await p.store.putEntity(ca.entity)                 // content-store presence is not held
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o) + (try signed(ca, by: o)), rid: "k7-cs"),
             403, "capability_denied", "K-7 C_A in the content store, retained by nothing")
    }

    /// The chain step's place in §5.2's order: before resource admission (400 invalid_path) and
    /// handler resolution (404).
    func testMintedUnderRefusalIsAtTheChainStep() async throws {
        let p = try await peer()
        let ca = try token(o, a)
        let t = try token(o, b, mintedUnder: ca.hash)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), path: "../x", rid: "ord-path"),
             403, "capability_denied", "before 400 invalid_path")
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rel: "no/such/handler", rid: "ord-404"),
             403, "capability_denied", "before 404 handler_not_found")
    }

    // MARK: - K-10, the bound

    /// T (1 link) plus a walked C_A chain of `n` links: 65 in total is admitted, 66 is not.
    func testK10WalkPastTheDepthBound() async throws {
        for (n, st, code) in [(64, UInt64(200), String?.none), (65, 400, "chain_depth_exceeded")] {
            let p = try await peer()
            var links = [try token(o, a, n: 0)]
            for i in 1..<n { links.append(try token(a, a, parent: links[i - 1].hash, n: UInt64(i))) }
            let ca = links[n - 1]
            let t = try token(o, b, mintedUnder: ca.hash)
            await retain(p, ca, chain: links, owner: t)
            want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "k10-\(n)"), st, code,
                 "K-10 1 + \(n) links")
        }
    }

    // MARK: - joined order

    /// T (presented) revoked AND C_A (walked) expired: validity of EVERY link is judged before
    /// revocation of any, so the answer is capability_expired.
    func testJoinedOrderValidityBeforeRevocation() async throws {
        let p = try await peer()
        let ca = try token(o, a, expiresAt: now - 120_000)
        let t = try token(o, b, mintedUnder: ca.hash)
        await retain(p, ca, chain: try signed(ca, by: o), owner: t)
        try await mark(p, t.hash)
        want(try await get(p, by: b, cap: t, inc: try signed(t, by: o), rid: "join"), 403, "capability_expired",
             "presented revoked + walked expired")
    }

    // MARK: - stored readers (rule 3's own reads)

    /// A handler grant `register` mints under T, and a policy entry `configure` mints under T,
    /// end when C_A — what T was minted under — is revoked (the walk, at the stored readers).
    func testStoredReadersEndWithMintedUnder() async throws {
        let (p, ca, t) = try await world()
        let inc = try signed(t, by: o)
        let params = try Model.make(type: "system/handler/register-request", fields: [
            ("requested_scope", .array([gAll]))])
        let exec = try Wire.buildExecute(requestID: "sr-reg", uri: "/" + O + "/system/handler", operation: "register",
                                         params: params, author: b.identityHash, capability: t.hash,
                                         resourceTargets: ["system/handler/app/k-sr"], audience: O)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: exec, included: [try b.signatureEntity(target: exec.hash), b.peerEntity, o.peerEntity] + inc))
        let r = try await p.dispatchEstablished(env, connID: 9, as: b)
        XCTAssertEqual(r.response.entity.data.uintAt("status"), 200, "antecedent: register under T")
        let cfg = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([gAll])), ("peer_pattern", .text(c2.peerID))])
        let ce = try Wire.buildExecute(requestID: "sr-cfg", uri: "/" + O + "/system/capability", operation: "configure",
                                       params: cfg, author: b.identityHash, capability: t.hash, audience: O)
        let cenv = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: ce, included: [try b.signatureEntity(target: ce.hash), b.peerEntity, o.peerEntity] + inc))
        let cr = try await p.dispatchEstablished(cenv, connID: 9, as: b)
        XCTAssertEqual(cr.response.entity.data.uintAt("status"), 200, "antecedent: configure under T")
        let entryPath = "/" + O + "/system/capability/policy/" + c2.peerID
        let grantBefore = await p.validateOwnGrant(pattern: "app/k-sr")
        XCTAssertNotNil(grantBefore, "antecedent: the handler's grant is live")
        let entryOpt = await p.store.getAt(path: entryPath)
        let entry = try XCTUnwrap(entryOpt)
        let liveBefore = await p.entryIsLive(entry)
        XCTAssertTrue(liveBefore, "antecedent: the policy entry is live")
        try await mark(p, ca.hash)
        let grantAfter = await p.validateOwnGrant(pattern: "app/k-sr")
        XCTAssertNil(grantAfter, "the handler's grant outlived C_A's revocation")
        let liveAfter = await p.entryIsLive(entry)
        XCTAssertFalse(liveAfter, "the policy entry outlived C_A's revocation")
    }

    // MARK: - item 2, `held`

    func grantData(_ d: Peer.DispatchResult) -> CBORValue? { d.response.entity.data.mapValue("result")?.mapValue("data") }

    func testHeldIsAbsentOnAuthenticateAndRenew() async throws {
        let p = try await peer()
        let held = await p.heldGrants(for: b.identityHash)
        XCTAssertTrue(held.isEmpty, "core makes no third-party mint: the held set is empty")
        XCTAssertEqual(Peer.maxHeldGrants, 64)
        let ar = try await p.authenticateSession(3, as: b)
        XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200)
        XCTAssertNotNil(grantData(ar)?.bytesAt("token"), "authenticate: the grant names its token")
        XCTAssertNil(grantData(ar)?.mapValue("held"), "authenticate: an empty `held` is written absent")
        let renew = try Wire.encodeEnvelope(root: try Wire.buildExecute(
            requestID: "held-renew", uri: "system/protocol/connect", operation: "renew", params: try Model.emptyParams()))
        let rr = await p.dispatch(try Wire.decodeEnvelope(renew), connID: 3, outbound: nil)
        XCTAssertEqual(rr.response.entity.data.uintAt("status"), 200)
        XCTAssertNotNil(grantData(rr)?.bytesAt("token"), "renew: the grant names its token")
        XCTAssertNil(grantData(rr)?.mapValue("held"), "renew: an empty `held` is written absent")
    }

    func testGrantTypeCarriesHeld() throws {
        let def = try XCTUnwrap(TypeRegistry.allTypes.first(where: { $0.name == "system/capability/grant" }))
        XCTAssertEqual(def.fields.map { $0.0 }, ["token", "held"])
        XCTAssertEqual(def.fields.first(where: { $0.0 == "held" })?.1.optional, true)
        let digests = Dictionary(uniqueKeysWithValues: try TypeRegistry.renderedDigests().map { ($0.0, Hex.encode($0.1)) })
        XCTAssertEqual(digests["system/capability/grant"],
                       "83ebcd4122542ae9f17fe448b4c2f0134a958b5b05142cac1d3c0e2e077eae78",
                       "the oracle's render of the draft's §2 block")
    }
}
