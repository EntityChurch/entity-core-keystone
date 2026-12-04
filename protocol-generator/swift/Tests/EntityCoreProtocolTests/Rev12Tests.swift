// Rev12Tests.swift — the rev-12 M1 round (2026-10-11). Authority, in order: core proposal
// revision 12 (§0.3, §0.4, S-6, S-7, S-8, S-10, S-13, S-15); landed 0.8.3.25 where
// revision 12 has no edit (§5.5 M3–M7, §6.2 `revoke` / `register` / `unregister`, §3.6).
//
// The rule every row applies: A TOKEN GRANTS WHAT IT GRANTS. No write happens that no token
// authorizes; nothing is decided by who a party is.
//
//   X1  S-9 is withdrawn (§0.4): a `system/peer/revocation` or `system/peer/deny` entity —
//       carried, or bound by an ordinary tree:put — has no effect on authenticate, on a
//       request its key authors, on a chain naming the key, on a K-of-N count, or on a
//       live session; and a tree:put under `system/peer/…` is an ordinary write.
//   X2  the `system/capability/revocation` marker carries no `revoked_by` (and, since the
//       rev-14 M1 round, rev 13 §0.4: no `expires_at` either — the landed shape).
//   X3  the multi-granter has no `audience`: landed §5.5 M6 accepts a K-of-N root iff the
//       local peer is listed in `signers` AND its signature is among the verified ones.
//   C1  `revoke` by a holder whose token does not cover `system/capability:revoke` is
//       403 capability_denied (rev 12 S-7), never scope_exceeds_authority.
//   C2  `unregister` removes no signature, even after `grants/{pattern}` was rebound to
//       another token this peer signed (rev 12 S-7, K-23's last clause).
//   C3  a handshake token minted under an entry with `ttl_ms: 0` is an empty interval:
//       presented, it is 403 capability_expired (S-6 / S-8).
//   C4  the handler-internal path re-check (a listing's per-entry check) canonicalizes the
//       CALLER's capability in its GRANTER's frame (landed §5.5a, third surface), as the
//       dispatch check does; the serve bound (this peer's own grant) stays local.
//
// RED first: written and run against the rev-11 tree (HEAD e2ca1dfe) before any source
// change; the per-row outcome is in the round's report.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Rev12Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xC0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xC0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xC1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xC2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xC3), count: 32))
    let a = try! Identity(seed: Array(repeating: UInt8(0xC4), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0xC5), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xC6), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    // MARK: - fixtures

    var any: CBORValue { .textMap([("include", .array([.text("*")]))]) }

    func wideGrant() -> CBORValue {
        .textMap([("handlers", any), ("operations", any),
                  ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
                  ("peers", any)])
    }

    func narrowGrant(handler: String, op: String) -> CBORValue {
        .textMap([
            ("handlers", .textMap([("include", .array([.text(handler)]))])),
            ("operations", .textMap([("include", .array([.text(op)]))])),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
        ])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]? = nil,
               expiresAt: UInt64? = nil, nonce: UInt64 = 0) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants ?? [wideGrant()])), ("created_at", .uint(now - 10_000 + nonce)),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    func rootCap(_ to: Identity, grants: [CBORValue]? = nil, nonce: UInt64 = 0) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try token(local, to, parent: nil, grants: grants, nonce: nonce)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    struct Chain { let root: BuiltEntity, l1: BuiltEntity, l2: BuiltEntity; let all: [BuiltEntity] }

    /// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
    func chain(rootExp: UInt64? = nil, l1Exp: UInt64? = nil) throws -> Chain {
        let root = try token(local, x, parent: nil, expiresAt: rootExp)
        let l1 = try token(x, y, parent: root.hash, expiresAt: l1Exp)
        let l2 = try token(y, z, parent: l1.hash)
        let all = [local.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity, root, l1, l2,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash),
                   try y.signatureEntity(target: l2.hash)]
        return Chain(root: root, l1: l1, l2: l2, all: all)
    }

    /// A K-of-N root over `signers`, granted to Z, signed by `signedBy`, in the LANDED
    /// shape `{signers, threshold}`; `extra` adds fields to the granter map.
    func group(signers: [Identity], signedBy: [Identity], extra: [(String, CBORValue)] = []) throws
        -> (root: BuiltEntity, all: [BuiltEntity]) {
        let g: [(String, CBORValue)] = [("signers", .array(signers.map { .bytes($0.identityHash) })),
                                        ("threshold", .uint(2))] + extra
        let m = try Model.make(type: "system/capability/token", fields: [
            ("granter", .textMap(g)), ("grantee", .bytes(z.identityHash)),
            ("grants", .array([wideGrant()])), ("created_at", .uint(now - 10_000))])
        var all = signers.map { $0.peerEntity } + [z.peerEntity, m]
        for s in signedBy { all.append(try s.signatureEntity(target: m.hash)) }
        return (m, all)
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r12", conn: Int? = nil) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets)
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
                included: [BuiltEntity], rid: String = "r12-revoke") async throws -> Resp {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String = "public/x",
             rid: String = "r12-get") async throws -> Resp {
        try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []),
                       capability: cap, included: included, targets: [path], rid: rid)
    }

    func put(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             entity: BuiltEntity, rid: String = "r12-put") async throws -> Resp {
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "put", params: params,
                              capability: cap, included: included, targets: [path], rid: rid)
    }

    /// hello + authenticate as `id` on `conn`, `extra` in the authenticate's `included`.
    func authenticate(_ peer: Peer, as id: Identity, conn: Int, extra: [BuiltEntity] = []) async throws
        -> (status: UInt64?, code: String?, token: Entity?) {
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(id.peerID)), ("nonce", .bytes([UInt8](repeating: 9, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])), ("timestamp", .uint(now)),
            ("hash_formats", .array([.text("ecfv1-sha256")])), ("key_types", .array([.text("ed25519")])),
        ])
        let hx = try Wire.buildExecute(requestID: "r12-hello", uri: "system/protocol/connect", operation: "hello", params: hello)
        let hr = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hx)), connID: conn, outbound: nil)
        guard let nonce = hr.response.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else {
            XCTFail("hello as \(id.peerID) answered no nonce"); return (nil, nil, nil)
        }
        let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
            ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
        ])
        let ax = try Wire.buildExecute(requestID: "r12-auth", uri: "system/protocol/connect", operation: "authenticate", params: auth)
        var seen = Set<HashKey>()
        let inc = ([try id.signatureEntity(target: auth.hash), id.peerEntity] + extra).filter { seen.insert(HashKey($0.hash)).inserted }
        let ar = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ax, included: inc)),
                                     connID: conn, outbound: nil)
        return (ar.response.entity.data.uintAt("status"),
                ar.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"),
                ar.included.first(where: { $0.entity.type == "system/capability/token" })?.entity)
    }

    /// A raw `tree:get` by `who` on its own connection `conn`, presenting the handshake
    /// token `tok` (no re-handshake).
    func rawGet(_ peer: Peer, as who: Identity, conn: Int, token tok: BuiltEntity, rid: String) async throws
        -> (status: UInt64?, code: String?) {
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: who.identityHash, capability: tok.hash,
                                         resourceTargets: ["system/handler/system/tree"])
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
            try who.signatureEntity(target: exec.hash), who.peerEntity, local.peerEntity, tok,
            try local.signatureEntity(target: tok.hash)]))
        let d = await peer.dispatch(env, connID: conn, outbound: nil).response.entity.data
        return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    /// `who`'s own signed `system/peer/revocation` — now just an entity of a type this peer
    /// gives no meaning — with its signature and its peer entity.
    func selfRevocation(_ who: Identity) throws -> [BuiltEntity] {
        let r = try Model.make(type: "system/peer/revocation", fields: [
            ("peer", .bytes(who.identityHash)), ("revoked_at", .uint(now))])
        return [r, try who.signatureEntity(target: r.hash), who.peerEntity]
    }

    func markerPath(_ h: [UInt8]) -> String { "/" + local.peerID + "/system/capability/revocations/" + Hex.encode(h) }
    func policyPath(_ key: String) -> String { "/" + local.peerID + "/system/capability/policy/" + key }
    var refusedCap: [UInt8] { [0x00] + [UInt8](repeating: 0x11, count: 32) }

    func served(_ s: UInt64?) -> Bool { !(s.map { [401, 403].contains($0) } ?? true) }

    // MARK: - X1: S-9 is withdrawn

    /// BEFORE (rev-11 round): a carried self-revocation made W's authenticate 401
    /// peer_revoked, W's own request 403 peer_revoked, a chain naming X capability_revoked,
    /// a revoked constituent at exactly threshold a killed root, and — W having a live
    /// session — the revocation was bound and W's session ended.
    func testX1CarriedPeerRevocationDecidesNothing() async throws {
        let peer = try await Peer(seed: localSeed)
        // A live session of W's, then W's revocation carried by Y.
        let r0 = try await authenticate(peer, as: w, conn: 320)
        XCTAssertEqual(r0.status, 200, "precondition: W connected")
        guard let wTok = r0.token else { return XCTFail("no handshake token") }
        let tok = try Model.make(type: wTok.type, data: wTok.data)
        _ = try await get(peer, by: y, cap: refusedCap, included: try selfRevocation(w))
        let alive = await peer.session(320).established
        XCTAssertTrue(alive, "no session ends because of a key's revocation")
        let afterRaw = try await rawGet(peer, as: w, conn: 320, token: tok, rid: "r12-x1a")
        XCTAssertTrue(served(afterRaw.status), "W's session still serves W (got \(afterRaw.code ?? ""))")
        let bindings = await peer.store.allBindings()
        let hexW = Hex.encode(w.identityHash)
        XCTAssertFalse(bindings.contains { $0.path.contains(hexW) || $0.path.contains(w.peerID) }, "nothing about W is bound")
        // An authenticate carrying W's own revocation.
        let a1 = try await authenticate(peer, as: w, conn: 321, extra: try selfRevocation(w))
        XCTAssertEqual(a1.status, 200, "authenticate is not refused by a carried revocation (got \(a1.code ?? ""))")
        // A request W authors carrying its own revocation.
        let (cap, inc) = try rootCap(w)
        let g = try await get(peer, by: w, cap: cap.hash, included: inc + (try selfRevocation(w)), rid: "r12-x1b")
        XCTAssertTrue(served(g.status), "W's request is decided by its token (got \(g.code ?? ""))")
        // A chain naming X, X's revocation carried beside it.
        let c = try chain()
        let ch = try await get(peer, by: z, cap: c.l2.hash, included: c.all + (try selfRevocation(x)), rid: "r12-x1c")
        XCTAssertTrue(served(ch.status), "a chain through X is not revoked by X's statement (got \(ch.code ?? ""))")
        // A K-of-N root signed by exactly threshold, one constituent's revocation carried.
        let m = try group(signers: [local, a, b], signedBy: [local, a])
        let k = try await get(peer, by: z, cap: m.root.hash, included: m.all + (try selfRevocation(a)), rid: "r12-x1d")
        XCTAssertTrue(served(k.status), "the count is of signatures that verify (landed 5.5) (got \(k.code ?? ""))")
    }

    /// BEFORE: a put under `system/peer/revocations/` was verify-before-bind (junk 403
    /// permission_denied), a bound revocation or deny entry refused W's authenticate (401
    /// peer_revoked), and binding either ended W's live session.
    func testX1PeerSubtreeIsAnOrdinaryWrite() async throws {
        let peer = try await Peer(seed: localSeed)
        let r0 = try await authenticate(peer, as: w, conn: 330)
        XCTAssertEqual(r0.status, 200, "precondition: W connected")
        let (cap, inc) = try rootCap(y)
        let hex = Hex.encode(w.identityHash)
        var r = try await put(peer, by: y, cap: cap.hash, included: inc, path: "system/peer/revocations/" + hex,
                              entity: try Model.make(type: "primitive/string", data: .text("junk")))
        XCTAssertEqual(r.status, 200, "an ordinary authorized write (got \(r.code ?? ""))")
        let rev = try selfRevocation(w)
        r = try await put(peer, by: y, cap: cap.hash, included: inc + rev, path: "system/peer/revocations/" + hex,
                          entity: rev[0], rid: "r12-put2")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let deny = try Model.make(type: "system/peer/deny", fields: [("peer", .bytes(w.identityHash))])
        r = try await put(peer, by: y, cap: cap.hash, included: inc, path: "system/peer/deny/" + hex,
                          entity: deny, rid: "r12-put3")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let alive = await peer.session(330).established
        XCTAssertTrue(alive, "binding either entity ends no session")
        let a1 = try await authenticate(peer, as: w, conn: 331)
        XCTAssertEqual(a1.status, 200, "neither entity refuses W's authenticate (got \(a1.code ?? ""))")
        let (wcap, winc) = try rootCap(w, nonce: 1)
        let g = try await get(peer, by: w, cap: wcap.hash, included: winc, rid: "r12-x1e")
        XCTAssertTrue(served(g.status), "nor W's request (got \(g.code ?? ""))")
    }

    // MARK: - X2: no `revoked_by` (and, since rev 13, no `expires_at`)

    /// BEFORE (rev-11 tree): every marker carried `revoked_by` (the caller's hash, or this
    /// peer's). Rev 13 §0.4 (rev-14 M1 round, X1): the marker is the LANDED `{token, reason?,
    /// revoked_at}` again — "a marker is a write `revoke`'s authority caused, and it is kept,
    /// as landed". BEFORE (rev-12 tree): it also carried the earliest `expires_at` on the
    /// target's chain (this row asserted it as `testX2MarkerHasNoRevokedByAndKeepsExpiresAt`).
    func testX2MarkerIsTheLandedShape() async throws {
        let peer = try await Peer(seed: localSeed)
        let e2 = now + 3_600_000, e1 = now + 1_800_000
        let c = try chain(rootExp: e2, l1Exp: e1)
        let r = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.root.hash, included: c.all)
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let m = await peer.store.getAt(path: markerPath(c.l2.hash))
        XCTAssertNil(m?.data.mapValue("revoked_by"), "rev 12: the marker carries no revoked_by")
        XCTAssertNil(m?.data.mapValue("expires_at"), "rev 13: the marker carries no expires_at")
        XCTAssertEqual(m?.data.bytesAt("token"), c.l2.hash)
        XCTAssertNotNil(m?.data.uintAt("revoked_at"))
        // This peer's own decision (no author).
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(c.l1.hash))])
        let exec = try Wire.buildExecute(requestID: "own", uri: "system/capability", operation: "revoke", params: params)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                 serveBound: nil, outbound: nil)
        _ = try await peer.capabilityHandler(operation: "revoke", requestID: "own", ctx: ctx)
        let own = await peer.store.getAt(path: markerPath(c.l1.hash))
        XCTAssertNotNil(own, "antecedent: the marker is bound")
        XCTAssertNil(own?.data.mapValue("revoked_by"), "no revoked_by on this peer's own revocation either")
    }

    // MARK: - X3: the landed multi-granter, landed M6

    /// BEFORE: `audience` was required, a member of `signers`, and the local peer's hash —
    /// a landed-shape root (no `audience`) was 403 capability_denied.
    func testX3LandedMultiGranterAcceptance() async throws {
        let peer = try await Peer(seed: localSeed)
        func read(_ g: (root: BuiltEntity, all: [BuiltEntity]), _ rid: String) async throws -> Resp {
            try await get(peer, by: z, cap: g.root.hash, included: g.all, rid: rid)
        }
        var r = try await read(try group(signers: [local, a, b], signedBy: [local, a]), "r12-x3a")
        XCTAssertTrue(served(r.status), "landed shape, local listed and signed (got \(r.code ?? ""))")
        r = try await read(try group(signers: [local, a, b], signedBy: [local, a],
                                     extra: [("audience", .bytes(a.identityHash))]), "r12-x3b")
        XCTAssertTrue(served(r.status), "an `audience` field is not read (got \(r.code ?? ""))")
        r = try await read(try group(signers: [local, a, b], signedBy: [a, b]), "r12-x3c")
        XCTAssertEqual(r.status, 403, "local listed but its signature is not among the verified")
        XCTAssertEqual(r.code, "capability_denied")
        r = try await read(try group(signers: [a, b, w], signedBy: [a, b]), "r12-x3d")
        XCTAssertEqual(r.status, 403, "local not listed in signers")
        XCTAssertEqual(r.code, "capability_denied")
    }

    // MARK: - C1: revoke's scope refusal is capability_denied

    func testC1RevokeNotCoveringRevokeIsCapabilityDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        let (cap, inc) = try rootCap(y, grants: [narrowGrant(handler: "system/capability", op: "request")])
        let r = try await revoke(peer, by: y, target: c.l2.hash, presenting: cap.hash, included: inc + c.all)
        XCTAssertEqual(r.status, 403, "Y's token covers system/capability:request, not revoke")
        XCTAssertEqual(r.code, "capability_denied", "rev 12 S-7: the dispatch check's code, never scope_exceeds_authority")
        let bound = await peer.store.isBound(path: markerPath(c.l2.hash))
        XCTAssertFalse(bound, "a refused revoke writes nothing")
    }

    // MARK: - C2: unregister removes no signature, after a rebind

    func testC2UnregisterAfterRebindingKeepsTheOtherTokensSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        try await peer.registerHandler(pattern: "app/c2")
        let p = "/" + local.peerID + "/"
        // Another token this peer signed, its signature bound at its slot.
        let other = try token(local, y, parent: nil, nonce: 42)
        let otherSlot = p + "system/signature/" + Hex.encode(other.hash)
        await peer.store.bind(path: otherSlot, try local.signatureEntity(target: other.hash).entity)
        let (cap, inc) = try rootCap(x)
        // Rebind grants/app/c2 to that token — an ordinary write the token covers.
        var r = try await put(peer, by: x, cap: cap.hash, included: inc, path: "system/capability/grants/app/c2",
                              entity: other)
        XCTAssertEqual(r.status, 200, "antecedent: the rebind (got \(r.code ?? ""))")
        r = try await send(peer, by: x, uri: "/" + local.peerID + "/system/handler", op: "unregister",
                           params: try Model.emptyParams(), capability: cap.hash, included: inc,
                           targets: ["system/handler/app/c2"], rid: "r12-unreg")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let still = await peer.store.isBound(path: otherSlot)
        XCTAssertTrue(still, "a verified signature binding is never displaced by unregister")
        let gone = await peer.store.isBound(path: p + "system/capability/grants/app/c2")
        XCTAssertFalse(gone, "the grant binding is unbound")
    }

    // MARK: - C3: a ttl_ms 0 handshake token is expired

    func testC3HandshakeTTLZeroTokenIsExpired() async throws {
        let peer = try await Peer(seed: localSeed)
        let e = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(w.peerID)), ("ttl_ms", .uint(0))])
        await peer.store.bind(path: policyPath(w.peerID), e.entity)
        let r0 = try await authenticate(peer, as: w, conn: 340)
        XCTAssertEqual(r0.status, 200)
        guard let t = r0.token else { return XCTFail("no handshake token") }
        XCTAssertEqual(t.data.uintAt("expires_at"), t.data.uintAt("created_at"), "antecedent: an empty interval")
        let r = try await rawGet(peer, as: w, conn: 340, token: try Model.make(type: t.type, data: t.data), rid: "r12-c3")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "capability_expired", "S-8: start < end fails — expired")
    }

    // MARK: - C4: the listing's entry check is in the caller capability's granter frame

    /// BEFORE (2026-10-11, traced for the rev-12 round): `pathPermitted` canonicalized the
    /// caller's grants in the LOCAL frame. A link X granted with a bare `public/secret`
    /// (X's namespace, §5.5a) was refused `get` on this peer's `public/secret` at dispatch,
    /// and the SAME capability's listing of `public/` returned `secret` and its hash.
    func testC4ListingEntryCheckUsesTheGranterFrame() async throws {
        let peer = try await Peer(seed: localSeed)
        func g(_ inc: [String], _ exc: [String] = []) -> CBORValue {
            var r: [(String, CBORValue)] = [("include", .array(inc.map { .text($0) }))]
            if !exc.isEmpty { r.append(("exclude", .array(exc.map { .text($0) }))) }
            return .textMap([("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                             ("operations", .textMap([("include", .array([.text("get")]))])),
                             ("resources", .textMap(r))])
        }
        let lp = "/" + local.peerID + "/"
        let root = try token(local, x, parent: nil, grants: [g(["/*/*"])])
        let l1 = try token(x, z, parent: root.hash, grants: [g([lp + "public/*"], [lp + "public/secret"]),
                                                             g(["public/secret"])])
        let all = [local.peerEntity, x.peerEntity, z.peerEntity, root, l1,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash)]
        let v = try Model.make(type: "primitive/string", data: .text("v"))
        await peer.store.bind(path: lp + "public/a", v.entity)
        await peer.store.bind(path: lp + "public/secret", v.entity)
        let sec = try await get(peer, by: z, cap: l1.hash, included: all, path: "public/secret", rid: "r12-c4a")
        XCTAssertEqual(sec.status, 403, "antecedent: the dispatch check reads `public/secret` in X's frame")
        XCTAssertEqual(sec.code, "capability_denied")
        let ls = try await get(peer, by: z, cap: l1.hash, included: all, path: "public/", rid: "r12-c4b")
        XCTAssertEqual(ls.status, 200, "(got \(ls.code ?? ""))")
        let entries = ls.result?.mapValue("data")?.mapValue("entries")
        XCTAssertNotNil(entries?.mapValue("a"), "control: `a` is covered in any frame")
        XCTAssertNil(entries?.mapValue("secret"), "the listing must not show what the same capability cannot get")
    }
}
