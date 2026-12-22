// Rev56Tests.swift — core proposal post-0.8.3.25 REVISIONS 5 + 6 on M1 (swift), against
// the text at `entity-core-protocol` dev @ 2bb6a16 (revision 6). Every row is driven
// through `dispatch` on an established connection unless it says otherwise.
//
//   1. S-6 / L-18 / S-8 — the validity codes and the one predicate with skew S:
//      expired → 403 capability_expired, not yet valid → 403 capability_not_yet_valid,
//      revoked (marker, withdrawal-killed root, revoked key) → 403 capability_revoked;
//      S-5's pinned order: chain, scope, expiry, THEN revocation.
//   2. rev 5 §6.2/§6.13: unregister removes no signature.
//   3. the withdrawal record, read by tree:get; revoke answers the empty params (fix-up C).
//   4. a marker's expires_at is the EARLIEST on the target's chain; charged_to on (b).
//   5. (S-9, peer key revocation — deleted in the rev-12 M1 round.)
//   6. (rev 6's multi-granter field — deleted in the rev-12 M1 round.)
//   7. the quota: charged to the root grantee; the held group; pre-threshold withdrawal
//      charged to its constituent; counts are private state rebuilt at start.
//   8. the K-of-N count is over the signatures in `included` (first use admitted).
//
// BEFORE (red against the rev-4 code, 2026-10-08): recorded in the run log of the report.
//
// FIX-UP (2026-10-08, after the go 7f10079 census): B. S-8's §5.7 delegation edits;
// C. revoke answers the empty params again; D. go's authz_expired_1.
//
// REV-12 M1 ROUND (2026-10-11): proposal revision 12 withdraws S-9, `revoked_by` and the
// multi-granter `audience`. DELETED here: every S-9 row (5) and the audience row (6); the
// group fixtures are the landed `{signers, threshold}` shape; the marker row asserts no
// `revoked_by`. Replacements are in Rev12Tests.
//
// REV-11 M1 ROUND (2026-10-11): back to landed text plus what keystone's revision-11
// analysis keeps. DELETED here with the code they tested: the withdrawal-killed root and
// the withdrawal record (D3), the case-(b) charge / quota / held group / restart rebuild
// (D1, D2, D4), the bounded revocation cache and the chain-named charge (D7, D1), and the
// audience switch's off-row (D5). CHANGED: every revoke here is the ordinary check (a
// holder of a revoke-covering token); S-9 retention is the one sentence (B3); a
// future-dated link is 403 capability_not_yet_valid (B6); the audience rule always binds
// (D5). New rows for the round are in Rev11Tests.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Rev56Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xD3), count: 32))
    let a = try! Identity(seed: Array(repeating: UInt8(0xD4), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0xD5), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xD6), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    // MARK: - fixtures

    func wideGrant() -> CBORValue {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        return .textMap([
            ("handlers", any), ("operations", any),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
            ("peers", any),
        ])
    }

    func narrowGrant(handler: String, op: String) -> CBORValue {
        .textMap([
            ("handlers", .textMap([("include", .array([.text(handler)]))])),
            ("operations", .textMap([("include", .array([.text(op)]))])),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
        ])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]? = nil,
               createdAt: UInt64? = nil, expiresAt: UInt64? = nil, notBefore: UInt64? = nil,
               nonce: UInt64 = 0) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)),
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants ?? [wideGrant()])),
            ("created_at", .uint((createdAt ?? (now - 10_000)) + nonce)),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        if let n = notBefore { fields.append(("not_before", .uint(n))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    /// A K-of-N root in the landed `{signers, threshold}` shape (rev 12: no `audience`).
    func groupRoot(signers: [Identity], threshold: UInt64, grantee: Identity,
                   expiresAt: UInt64? = nil) throws -> BuiltEntity {
        let g: [(String, CBORValue)] = [("signers", .array(signers.map { .bytes($0.identityHash) })),
                                        ("threshold", .uint(threshold))]
        var fields: [(String, CBORValue)] = [
            ("granter", .textMap(g)),
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([wideGrant()])),
            ("created_at", .uint(now - 10_000)),
        ]
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r56", conn: Int? = nil) async throws -> Resp {
        let aud = await peer.localPeerID
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets,
                                         audience: aud)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: conn ?? connID(by), as: by).response
        let result = resp.entity.data.mapValue("result")
        return Resp(status: resp.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result)
    }

    func revoke(_ peer: Peer, by: Identity, target: [UInt8], presenting cap: [UInt8],
                included: [BuiltEntity], rid: String = "r56-revoke") async throws -> Resp {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String = "public/x",
             rid: String = "r56-get", conn: Int? = nil) async throws -> Resp {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "get", params: params,
                              capability: cap, included: included, targets: [path], rid: rid, conn: conn)
    }

    func put(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             entity: BuiltEntity, rid: String = "r56-put") async throws -> Resp {
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "put", params: params,
                              capability: cap, included: included, targets: [path], rid: rid)
    }

    /// A wide root local → `to`, with its signature and the two peers.
    func rootCap(_ to: Identity, expiresAt: UInt64? = nil) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try token(local, to, parent: nil, expiresAt: expiresAt)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    /// Run hello + authenticate as `id` on `conn`; the authenticate's (status, code).
    func authenticate(_ peer: Peer, as id: Identity, conn: Int) async throws -> (UInt64?, String?) {
        let (s, c, _) = try await authenticateFull(peer, as: id, conn: conn)
        return (s, c)
    }

    /// As `authenticate`, plus the response envelope's `included` (the minted token).
    func authenticateFull(_ peer: Peer, as id: Identity, conn: Int) async throws -> (UInt64?, String?, [BuiltEntity]) {
        let ar = try await peer.authenticateSession(conn, as: id)
        return (ar.response.entity.data.uintAt("status"),
                ar.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"), ar.included)
    }

    func markerPath(_ h: [UInt8]) -> String { "/" + local.peerID + "/system/capability/revocations/" + Hex.encode(h) }
    struct Chain { let root: BuiltEntity, l1: BuiltEntity, l2: BuiltEntity; let all: [BuiltEntity] }

    /// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
    func chain(rootExp: UInt64? = nil, l1Exp: UInt64? = nil, l2Exp: UInt64? = nil, l2Nonce: UInt64 = 0) throws -> Chain {
        let root = try token(local, x, parent: nil, expiresAt: rootExp)
        let l1 = try token(x, y, parent: root.hash, expiresAt: l1Exp)
        let l2 = try token(y, z, parent: l1.hash, expiresAt: l2Exp, nonce: l2Nonce)
        let all = [local.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity, root, l1, l2,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash),
                   try y.signatureEntity(target: l2.hash)]
        return Chain(root: root, l1: l1, l2: l2, all: all)
    }

    struct Group { let root: BuiltEntity; let all: [BuiltEntity] }

    /// M = {local, A, B} threshold 2, granted to Z, signed by `signedBy`.
    func group(signedBy: [Identity], expiresAt: UInt64? = nil) throws -> Group {
        let m = try groupRoot(signers: [local, a, b], threshold: 2, grantee: z, expiresAt: expiresAt)
        var all = [local.peerEntity, a.peerEntity, b.peerEntity, z.peerEntity, m]
        for s in signedBy { all.append(try s.signatureEntity(target: m.hash)) }
        return Group(root: m, all: all)
    }

    func readAsZ(_ peer: Peer, _ g: Group, extra: [BuiltEntity] = [], rid: String = "r56-z") async throws -> Resp {
        try await get(peer, by: z, cap: g.root.hash, included: g.all + extra, rid: rid)
    }

    // MARK: - 1. S-6 / L-18 / S-8 validity codes

    func testS6ExpiredIsCapabilityExpired() async throws {
        let peer = try await Peer(seed: localSeed)
        var (cap, inc) = try rootCap(y, expiresAt: now - 60_000)
        var r = try await get(peer, by: y, cap: cap.hash, included: inc)
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_expired", "S-6: expiry has its own code")
        (cap, inc) = try rootCap(y, expiresAt: now - 5_000)
        r = try await get(peer, by: y, cap: cap.hash, included: inc)
        XCTAssertNotEqual(r.status, 403, "S-8: within the declared skew S = 30 s it is still valid (got \(r.code ?? ""))")
        // ttl 0: an empty interval, valid at no instant.
        let t = now - 1_000
        let empty = try token(local, y, parent: nil, createdAt: t, expiresAt: t)
        r = try await get(peer, by: y, cap: empty.hash,
                          included: [local.peerEntity, y.peerEntity, empty, try local.signatureEntity(target: empty.hash)])
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_expired", "S-8: start < end fails — an empty interval")
    }

    func testS6NotYetValid() async throws {
        let peer = try await Peer(seed: localSeed)
        func use(_ t: BuiltEntity) async throws -> Resp {
            try await get(peer, by: y, cap: t.hash,
                          included: [local.peerEntity, y.peerEntity, t, try local.signatureEntity(target: t.hash)])
        }
        var r = try await use(try token(local, y, parent: nil, notBefore: now + 120_000))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_not_yet_valid", "not_before beyond F + S")
        r = try await use(try token(local, y, parent: nil, createdAt: now + 120_000))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_not_yet_valid", "S-8: start = created_at when not_before is absent")
        r = try await use(try token(local, y, parent: nil, createdAt: now + 5_000))
        XCTAssertNotEqual(r.status, 403, "created_at within S is valid (got \(r.code ?? ""))")
    }

    func testS6RevokedIsCapabilityRevoked() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var r = try await get(peer, by: z, cap: c.l2.hash, included: c.all)
        XCTAssertNotEqual(r.status, 403, "positive control: the chain is honoured before the revoke")
        r = try await revoke(peer, by: x, target: c.l1.hash, presenting: c.root.hash, included: c.all)
        XCTAssertEqual(r.status, 200, "X revokes l1 with its root, which covers revoke (got \(r.code ?? ""))")
        r = try await get(peer, by: z, cap: c.l2.hash, included: c.all, rid: "r56-get2")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_revoked", "L-18: revocation is 403 capability_revoked")
    }

    /// S-5's pinned order: chain, scope and expiry (403) BEFORE revocation (403).
    func testS5ScopeAndExpiryPrecedeRevocation() async throws {
        let peer = try await Peer(seed: localSeed)
        let root = try token(local, x, parent: nil)
        let narrow = try token(x, y, parent: root.hash, grants: [narrowGrant(handler: "system/tree", op: "get")])
        let dead = try token(x, y, parent: root.hash, expiresAt: now - 60_000, nonce: 7)
        let inc = [local.peerEntity, x.peerEntity, y.peerEntity, root, narrow, dead,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: narrow.hash),
                   try x.signatureEntity(target: dead.hash)]
        var r = try await revoke(peer, by: x, target: narrow.hash, presenting: root.hash, included: inc)
        XCTAssertEqual(r.status, 200)
        r = try await revoke(peer, by: x, target: dead.hash, presenting: root.hash, included: inc, rid: "r56-rv2")
        XCTAssertEqual(r.status, 200, "revoking an expired link is authorized by X's root")
        r = try await put(peer, by: y, cap: narrow.hash, included: inc, path: "public/x",
                          entity: try Model.make(type: "primitive/string", data: .text("v")))
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_denied", "out of scope AND revoked: scope answers first")
        r = try await get(peer, by: y, cap: narrow.hash, included: inc)
        XCTAssertEqual(r.code, "capability_revoked", "in scope and revoked")
        r = try await get(peer, by: y, cap: dead.hash, included: inc, rid: "r56-get3")
        XCTAssertEqual(r.code, "capability_expired", "expired AND revoked: expiry answers first")
    }

    // MARK: - 2. unregister removes no signature (rev 5)

    func testRev5UnregisterRemovesNoSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        // K9 (2026-12-07): a peer-own register of a compiled empty-scope handler writes no grant; this row needs one, so it declares a scope.
        try await peer.registerHandler(pattern: "app/u56", request: k9ScopedRequest(), authority: .ownAct)
        let p = "/" + local.peerID + "/"
        guard let g = await peer.store.getAt(path: p + "system/capability/grants/app/u56"),
              let gh = g.contentHash else { return XCTFail("precondition: the grant is bound") }
        let slot = p + "system/signature/" + Hex.encode(gh)
        try await peer.unregisterHandler(pattern: "app/u56")
        let sigBound = await peer.store.isBound(path: slot)
        XCTAssertTrue(sigBound, "rev 5: unregister removes no signature")
        for path in [p + "app/u56", p + "system/capability/grants/app/u56", p + "system/handler/app/u56"] {
            let v = await peer.store.isBound(path: path)
            XCTAssertFalse(v, "unregister unbinds \(path)")
        }
    }

    // MARK: - 3/4. what revoke answers, and the marker

    /// Fix-up C (2026-10-08): `revoke` answers the empty params entity — the text
    /// declares no output type for it. The marker is read where it is bound, by a wire
    /// `tree:get` of the marker path. (The withdrawal half is deleted with withdrawals, D3.)
    func testRevokeAnswersEmptyAndTreeGetReadsTheBoundRecord() async throws {
        let peer = try await Peer(seed: localSeed)
        let (reader, rinc) = try rootCap(y)
        let c = try chain()
        var r = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.root.hash, included: c.all, rid: "r56-rv2")
        XCTAssertEqual(r.status, 200)
        XCTAssertEqual(r.result?.textAt("type"), "primitive/any", "revoke declares no output: the empty params entity")
        let mpath = String(markerPath(c.l2.hash).dropFirst(local.peerID.count + 2))
        r = try await get(peer, by: y, cap: reader.hash, included: rinc, path: mpath, rid: "r56-tg2")
        XCTAssertEqual(r.result?.textAt("type"), "system/capability/revocation")
        XCTAssertEqual(r.result?.mapValue("data")?.bytesAt("token"), c.l2.hash)
    }

    // (4. the marker's earliest `expires_at`: DELETED in the rev-14 M1 round with the code it
    // tested — revision 13 §0.4 withdraws it. Rev12Tests.testX2MarkerIsTheLandedShape asserts
    // the landed marker.)

    // (5. S-9 and 6. the multi-granter `audience`: DELETED in the rev-12 M1 round with the
    // code they tested — proposal revision 12 withdraws both. Rev12Tests holds what replaces
    // them: X1, carried and bound `system/peer/…` entities decide nothing; X3, landed M6.)

    // MARK: - B. S-8's delegation edits (revision 5, §5.7)

    func get2(_ peer: Peer, _ parent: BuiltEntity, _ child: BuiltEntity,
              rid: String) async throws -> Resp {
        try await get(peer, by: z, cap: child.hash, included: [
            local.peerEntity, y.peerEntity, z.peerEntity, parent, child,
            try local.signatureEntity(target: parent.hash), try y.signatureEntity(target: child.hash)], rid: rid)
    }

    /// "a link is refused when its `created_at` is later than `F + S`" — even when its
    /// `not_before` (S-8's start) is in the past. B6 (G-2, rev 7): the code is 403
    /// `capability_not_yet_valid`, answered at the validity step. BEFORE (2026-10-11):
    /// 403 capability_denied.
    func testS8FutureDatedLinkIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil)
        let child = try token(y, z, parent: parent.hash, createdAt: now + 120_000, notBefore: now - 60_000)
        var r = try await get2(peer, parent, child, rid: "r56-fd1")
        XCTAssertEqual(r.status, 403, "a link created_at beyond F + S is refused")
        XCTAssertEqual(r.code, "capability_not_yet_valid", "G-2: the predicate's not-yet-valid arm")
        let ok = try token(y, z, parent: parent.hash, createdAt: now + 5_000, notBefore: now - 60_000)
        r = try await get2(peer, parent, ok, rid: "r56-fd2")
        XCTAssertNotEqual(r.status, 403, "within S it is accepted (got \(r.code ?? ""))")
    }

    // MARK: - E6 created_at first (§5.5 Validity, core 0.8.4 / 0.8.4.10)
    //
    // "A link whose `created_at` is later than `now + S` is 403 `capability_not_yet_valid`,
    // whatever its `not_before` [MUST] …, and this test is decided before the interval test."
    // The chain step still answers first: "a link that fails this test and a chain-step test (it
    // also outlives its parent, §5.7) answers the chain step's 403 capability_denied".
    // RED before 2026-12-08: the expired and empty rows answered capability_expired (the
    // created_at test ran only when the interval verdict was `.valid`).

    /// E6 created_at first (§5.5): future `created_at` + an EXPIRED interval → not yet valid.
    func testE6CreatedAtFirstBeatsAnExpiredInterval() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil)
        let child = try token(y, z, parent: parent.hash, createdAt: now + 120_000,
                              expiresAt: now - 3_600_000, notBefore: now - 7_200_000)
        let r = try await get2(peer, parent, child, rid: "e6-cf1")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_not_yet_valid", "§5.5: the created_at test is decided before the interval test")
    }

    /// E6 created_at first (§5.5): future `created_at` + an EMPTY interval (`not_before ==
    /// expires_at`, start within S) → not yet valid, not the empty interval's expired.
    func testE6CreatedAtFirstBeatsAnEmptyInterval() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil)
        let t = now
        let child = try token(y, z, parent: parent.hash, createdAt: t + 120_000,
                              expiresAt: t + 30_000, notBefore: t + 30_000)
        let r = try await get2(peer, parent, child, rid: "e6-cf2")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_not_yet_valid", "§5.5: the created_at test is decided before the interval test")
    }

    /// E6 created_at first (§5.5), control: an ordinary `created_at` + an expired interval is
    /// still capability_expired.
    func testE6CreatedAtFirstControlExpiredStaysExpired() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil)
        let child = try token(y, z, parent: parent.hash, createdAt: now - 7_200_000,
                              expiresAt: now - 3_600_000, notBefore: now - 7_200_000)
        let r = try await get2(peer, parent, child, rid: "e6-cf3")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_expired", "control: no future created_at, the interval decides")
    }

    /// E6 created_at first (§5.5), control: future `created_at` on a link that also outlives its
    /// parent (§5.7) answers the chain step's capability_denied — §5.2's order governs the code.
    func testE6CreatedAtFirstControlOutlivesParentIsDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = now
        let parent = try token(local, y, parent: nil, expiresAt: t + 600_000)
        let child = try token(y, z, parent: parent.hash, createdAt: t + 120_000, expiresAt: t + 900_000)
        let r = try await get2(peer, parent, child, rid: "e6-cf4")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_denied", "§5.2: the chain step's refusal is emitted first")
    }

    // (testS8NilChildExpiryUnderFiniteParentIsAccepted: DELETED in the rev-14 M1 round with the
    // acceptance arm it tested — landed 5.6's nil-vs-finite rule stands, revision 14 S-8.
    // Rev14Tests.testX2NoExpiryUnderAFiniteParentIsRefused asserts the refusal.)

    /// "The comparison with the parent's `created_at` is not made."
    func testS8ChildCreatedBeforeParentIsNotRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil, createdAt: now - 1_000)
        let child = try token(y, z, parent: parent.hash, createdAt: now - 7_200_000, notBefore: now - 7_100_000)
        let r = try await get2(peer, parent, child, rid: "r56-cb1")
        XCTAssertNotEqual(r.status, 403, "no comparison with the parent's created_at (got \(r.code ?? ""))")
    }

    /// Under `max_delegation_ttl`: no `expires_at` is refused; `child_ttl` is measured
    /// from `min(created_at, F + S)`.
    func testS8MaxDelegationTTL() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(y.identityHash)),
            ("grants", .array([wideGrant()])), ("created_at", .uint(now - 10_000)),
            ("delegation_caveats", .textMap([("max_delegation_ttl", .uint(600_000))]))])
        var r = try await get2(peer, parent, try token(y, z, parent: parent.hash), rid: "r56-tt1")
        XCTAssertEqual(r.status, 403, "under max_delegation_ttl a link with no expires_at is refused")
        XCTAssertEqual(r.code, "capability_denied")
        let t = now
        r = try await get2(peer, parent, try token(y, z, parent: parent.hash, createdAt: t - 1_000,
                                                   expiresAt: t + 500_000), rid: "r56-tt2")
        XCTAssertNotEqual(r.status, 403, "child_ttl within the caveat (got \(r.code ?? ""))")
        r = try await get2(peer, parent, try token(y, z, parent: parent.hash, createdAt: t - 1_000,
                                                   expiresAt: t + 700_000), rid: "r56-tt3")
        XCTAssertEqual(r.status, 403, "child_ttl beyond the caveat is refused")
    }

    // MARK: - D. go's authz_expired_1, as a unit test

    /// Parent = the capability a fresh connection receives (the census runs the host with
    /// the `debugOpen` seed); the child, signed by the connection's own identity Y, was
    /// created an hour BEFORE its parent, is not_before −1 h −1 min and expired an hour
    /// ago, and grants `system/tree get`; used against `system/type/system/peer`.
    ///
    /// A1 TRACE (2026-10-08, after fix-up B): the chain walk ALLOWS (verdict allow, S-8
    /// validity `expired`) — no attenuation or created_at check refuses it. The 403
    /// `capability_denied` is check_permission's RESOURCE SCOPE: the child's bare `*` is
    /// canonicalized in its granter's frame (§5.5a — granter-local, never universal), and
    /// the granter is Y, so it names `/Y/*`, which does not cover the local peer's
    /// `system/type/system/peer`. S-5 orders scope before expiry, so out-of-scope AND
    /// expired answers `capability_denied`. The same child granting `/<local>/*` or
    /// `/*/*` answers `capability_expired`. go's row expects expiry from a bare `*`; that
    /// is a §5.5a reading divergence, reported, not matched here.
    func testAuthzExpired1() async throws {
        let peer = try await Peer(seed: localSeed, seedPolicy: .debugOpen())
        let (st, _, issued) = try await authenticateFull(peer, as: y, conn: connID(y))
        XCTAssertEqual(st, 200)
        guard let conn = issued.first(where: { $0.entity.type == "system/capability/token" }) else {
            return XCTFail("authenticate minted no token")
        }
        let t = now
        for (res, want) in [("*", "capability_denied"), ("/" + local.peerID + "/*", "capability_expired"),
                            ("/*/*", "capability_expired")] {
            let child = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(y.identityHash)), ("grantee", .bytes(y.identityHash)), ("parent", .bytes(conn.hash)),
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                    ("operations", .textMap([("include", .array([.text("get")]))])),
                    ("resources", .textMap([("include", .array([.text(res)]))]))])])),
                ("created_at", .uint(t - 3_720_000)), ("not_before", .uint(t - 3_660_000)),
                ("expires_at", .uint(t - 3_600_000))])
            let inc = issued + [y.peerEntity, child, try y.signatureEntity(target: child.hash)]
            let r = try await get(peer, by: y, cap: child.hash, included: inc, path: "system/type/system/peer",
                                  rid: "r56-ae-\(res)")
            XCTAssertEqual(r.status, 403, "resources \(res)")
            XCTAssertEqual(r.code, want, "resources \(res): \(want)")
        }
    }

    // MARK: - 8. the K-of-N count over `included`

    func testRev6FirstUseCountsSignaturesInIncluded() async throws {
        let peer = try await Peer(seed: localSeed)
        let g = try group(signedBy: [local, a])
        let slotA = "/" + a.peerID + "/system/signature/" + Hex.encode(g.root.hash)
        let before = await peer.store.isBound(path: slotA)
        XCTAssertFalse(before, "precondition: nothing bound — the signatures are only in included")
        let r = try await readAsZ(peer, g)
        XCTAssertNotEqual(r.status, 403, "a valid root on first use is admitted (got \(r.code ?? ""))")
    }
}
