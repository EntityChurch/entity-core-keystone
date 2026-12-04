// Rev11Tests.swift — the rev-11 M1 round (2026-10-11): M1 back to landed 0.8.3.25 text
// plus what keystone's revision-11 analysis keeps. Authority, in order: keystone's
// revision-11 analysis (§2, §3, §5); landed 0.8.3.25 (§6.2 *Authorization on `revoke`*,
// *Writing policy entries*, `request`'s subset validation; §4.4; §3.6 `ttl_ms`; §5.5);
// proposal revision 11 (S-7, S-9, S-10, S-15) for what is kept.
//
// The rule every row applies: AUTHORIZATION COMES FROM THE TOKEN PRESENTED AND NOTHING
// ELSE; a record lives as long as what it cancels.
//
//   D2  `revoke` is the ordinary check only — no case (b), no granter-identity route.
//   D3/D4 no withdrawal: a constituent's revoke of its group root is refused.
//   D6  revocations/, withdrawals/, peer/revocations/ are ordinary writes (and unregister).
//   D8  carriage persists nothing; tree:put binds only the signatures over ITS entity; a
//       granter that does not resolve through the request's view is a REFUSAL, never the
//       local frame (the fallback row).
//   B1  S-15 at `register` and `configure` (403 scope_exceeds_authority).
//   B2  the handshake token's lifetime is the matched policy entry's `ttl_ms`.
//   B3  S-9 retention in one sentence; a carried revocation denies its own request only.
//   B4  `revoked_by` on every marker; `expires_at` only when the chain resolves here.
//   B5  the leaf grantee matched by hash before any resolution.
//   B6  (in Rev56Tests.testS8FutureDatedLinkIsRefused) G-2's code; here, its order.
//
// RED first: run against the pre-round tree (HEAD 1a61392b) in a scratch copy; the
// per-row outcome is in the round's report.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Rev11Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xE1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xE2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xE3), count: 32))
    let a = try! Identity(seed: Array(repeating: UInt8(0xE4), count: 32))
    let b = try! Identity(seed: Array(repeating: UInt8(0xE5), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xE6), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    // MARK: - fixtures

    var any: CBORValue { .textMap([("include", .array([.text("*")]))]) }

    func wideGrant() -> CBORValue {
        .textMap([("handlers", any), ("operations", any),
                  ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
                  ("peers", any)])
    }

    func narrowGrant(handler: String, op: String, resource: String? = nil) -> CBORValue {
        .textMap([
            ("handlers", .textMap([("include", .array([.text(handler)]))])),
            ("operations", .textMap([("include", .array([.text(op)]))])),
            ("resources", .textMap([("include", .array([.text(resource ?? "/" + local.peerID + "/*")]))])),
        ])
    }

    func token(_ granter: [UInt8], _ grantee: [UInt8], parent: [UInt8]?, grants: [CBORValue]? = nil,
               createdAt: UInt64? = nil, expiresAt: UInt64? = nil, nonce: UInt64 = 0) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter)), ("grantee", .bytes(grantee)),
            ("grants", .array(grants ?? [wideGrant()])),
            ("created_at", .uint((createdAt ?? (now - 10_000)) + nonce)),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]? = nil,
               createdAt: UInt64? = nil, expiresAt: UInt64? = nil, nonce: UInt64 = 0) throws -> BuiltEntity {
        try token(granter.identityHash, grantee.identityHash, parent: parent, grants: grants,
                  createdAt: createdAt, expiresAt: expiresAt, nonce: nonce)
    }

    /// A root local → `to` with `grants`, its signature and both peers.
    func rootCap(_ to: Identity, grants: [CBORValue]? = nil, nonce: UInt64 = 0) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try token(local, to, parent: nil, grants: grants, nonce: nonce)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    struct Chain { let root: BuiltEntity, l1: BuiltEntity, l2: BuiltEntity; let all: [BuiltEntity] }

    /// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
    func chain(l2Exp: UInt64? = nil) throws -> Chain {
        let root = try token(local, x, parent: nil)
        let l1 = try token(x, y, parent: root.hash)
        let l2 = try token(y, z, parent: l1.hash, expiresAt: l2Exp)
        let all = [local.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity, root, l1, l2,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash),
                   try y.signatureEntity(target: l2.hash)]
        return Chain(root: root, l1: l1, l2: l2, all: all)
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue? }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r11", conn: Int? = nil) async throws -> Resp {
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
                included: [BuiltEntity], rid: String = "r11-revoke") async throws -> Resp {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String = "public/x",
             rid: String = "r11-get") async throws -> Resp {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "get", params: params,
                              capability: cap, included: included, targets: [path], rid: rid)
    }

    func put(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             entity: BuiltEntity, rid: String = "r11-put") async throws -> Resp {
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/tree", op: "put", params: params,
                              capability: cap, included: included, targets: [path], rid: rid)
    }

    func unregister(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                    rid: String = "r11-unreg") async throws -> Resp {
        try await send(peer, by: by, uri: "/" + local.peerID + "/system/handler", op: "unregister",
                       params: try Model.emptyParams(), capability: cap, included: included,
                       targets: ["system/handler/" + pattern], rid: rid)
    }

    /// hello + authenticate as `id` on `conn`, `extra` in the authenticate's `included`.
    func authenticate(_ peer: Peer, as id: Identity, conn: Int, extra: [BuiltEntity] = []) async throws
        -> (status: UInt64?, code: String?, token: Entity?) {
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(id.peerID)), ("nonce", .bytes([UInt8](repeating: 9, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])), ("timestamp", .uint(now)),
            ("hash_formats", .array([.text("ecfv1-sha256")])), ("key_types", .array([.text("ed25519")])),
        ])
        let hx = try Wire.buildExecute(requestID: "r11-hello", uri: "system/protocol/connect", operation: "hello", params: hello)
        let hr = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hx)), connID: conn, outbound: nil)
        guard let nonce = hr.response.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else {
            XCTFail("hello as \(id.peerID) answered no nonce"); return (nil, nil, nil)
        }
        let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
            ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
        ])
        let ax = try Wire.buildExecute(requestID: "r11-auth", uri: "system/protocol/connect", operation: "authenticate", params: auth)
        var seen = Set<HashKey>()
        let inc = ([try id.signatureEntity(target: auth.hash), id.peerEntity] + extra).filter { seen.insert(HashKey($0.hash)).inserted }
        let ar = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ax, included: inc)),
                                     connID: conn, outbound: nil)
        return (ar.response.entity.data.uintAt("status"),
                ar.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"),
                ar.included.first(where: { $0.entity.type == "system/capability/token" })?.entity)
    }

    /// `who`'s own signed `system/peer/revocation`, its signature, its peer entity.
    func selfRevocation(_ who: Identity, at: UInt64? = nil) throws -> [BuiltEntity] {
        let r = try Model.make(type: "system/peer/revocation", fields: [
            ("peer", .bytes(who.identityHash)), ("revoked_at", .uint(at ?? now))])
        return [r, try who.signatureEntity(target: r.hash), who.peerEntity]
    }

    func peerRevocationPath(_ who: Identity) -> String {
        "/" + local.peerID + "/system/peer/revocations/" + Hex.encode(who.identityHash)
    }
    func markerPath(_ h: [UInt8]) -> String { "/" + local.peerID + "/system/capability/revocations/" + Hex.encode(h) }
    func policyPath(_ key: String) -> String { "/" + local.peerID + "/system/capability/policy/" + key }
    var refusedCap: [UInt8] { [0x00] + [UInt8](repeating: 0x11, count: 32) }

    // MARK: - D2: revoke is the ordinary capability check, and nothing else

    /// BEFORE (rev 4–6): X presenting l1 and Y presenting l2 were case (b) → 200 + marker.
    func testD2RevokeIsTheOrdinaryCheckOnly() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain()
        var r = try await revoke(peer, by: x, target: c.l1.hash, presenting: c.l1.hash, included: c.all)
        XCTAssertEqual(r.status, 403, "X granted l1 but holds no token covering revoke on it as presented")
        XCTAssertEqual(r.code, "capability_denied")
        r = try await revoke(peer, by: y, target: c.l2.hash, presenting: c.l2.hash, included: c.all, rid: "r11-rv2")
        XCTAssertEqual(r.status, 403, "no granter-identity route: Y granted l2, presents l2 (granted to Z)")
        for h in [c.l1.hash, c.l2.hash] {
            let bound = await peer.store.isBound(path: markerPath(h))
            XCTAssertFalse(bound, "a refused revoke writes nothing")
        }
        r = try await revoke(peer, by: x, target: c.l1.hash, presenting: c.root.hash, included: c.all, rid: "r11-rv3")
        XCTAssertEqual(r.status, 200, "control: X's root covers revoke (got \(r.code ?? ""))")
        let bound = await peer.store.isBound(path: markerPath(c.l1.hash))
        XCTAssertTrue(bound)
    }

    // MARK: - D3 / D4: no withdrawal

    /// BEFORE: A (a constituent that signed M) presenting M → 200 and a withdrawal bound.
    func testD3ConstituentRevokeOfItsGroupRootIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let m = try Model.make(type: "system/capability/token", fields: [
            ("granter", .textMap([("signers", .array([local, a, b].map { .bytes($0.identityHash) })),
                                  ("threshold", .uint(2)), ("audience", .bytes(local.identityHash))])),
            ("grantee", .bytes(z.identityHash)), ("grants", .array([wideGrant()])), ("created_at", .uint(now - 10_000))])
        let inc = [local.peerEntity, a.peerEntity, b.peerEntity, z.peerEntity, m,
                   try local.signatureEntity(target: m.hash), try a.signatureEntity(target: m.hash),
                   try b.signatureEntity(target: m.hash)]
        let r = try await revoke(peer, by: a, target: m.hash, presenting: m.hash, included: inc)
        XCTAssertEqual(r.status, 403, "A is not M's grantee: the ordinary check refuses")
        XCTAssertEqual(r.code, "capability_denied")
        let wd = await peer.store.listing(prefix: "/" + local.peerID + "/system/capability/withdrawals/")
        XCTAssertTrue(wd.isEmpty, "no withdrawal record is written")
        let g = try await get(peer, by: z, cap: m.hash, included: inc, rid: "r11-z")
        XCTAssertNotEqual(g.status, 403, "the root still verifies (got \(g.code ?? ""))")
    }

    // MARK: - D6: the reserved subtrees are ordinary writes

    /// BEFORE: 403 permission_denied for every caller, under revocations/ and withdrawals/,
    /// and for an unregister naming a marker.
    func testD6RevocationSubtreesAreOrdinaryWrites() async throws {
        let peer = try await Peer(seed: localSeed)
        let (wide, winc) = try rootCap(y)
        let v = try Model.make(type: "primitive/string", data: .text("v"))
        var r = try await put(peer, by: y, cap: wide.hash, included: winc, path: "system/capability/revocations/aa", entity: v)
        XCTAssertEqual(r.status, 200, "a token covering the path writes it (got \(r.code ?? ""))")
        r = try await put(peer, by: y, cap: wide.hash, included: winc, path: "system/capability/withdrawals/aa/bb",
                          entity: v, rid: "r11-put2")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let (narrow, ninc) = try rootCap(y, grants: [narrowGrant(handler: "system/tree", op: "put",
                                                                 resource: "/" + local.peerID + "/public/*")], nonce: 1)
        r = try await put(peer, by: y, cap: narrow.hash, included: ninc, path: "system/capability/revocations/bb",
                          entity: v, rid: "r11-put3")
        XCTAssertEqual(r.status, 403, "a token NOT covering the path is refused by the ordinary check")
        XCTAssertEqual(r.code, "capability_denied")
        // A marker `revoke` wrote is unbound by an unregister the caller's token covers.
        let c = try chain()
        r = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.root.hash, included: c.all)
        XCTAssertEqual(r.status, 200)
        let rel = String(markerPath(c.l2.hash).dropFirst(local.peerID.count + 2))
        r = try await unregister(peer, by: y, cap: wide.hash, included: winc, pattern: rel)
        XCTAssertEqual(r.status, 200, "unregister is authorized by the ordinary check (got \(r.code ?? ""))")
        let still = await peer.store.isBound(path: markerPath(c.l2.hash))
        XCTAssertFalse(still, "what the token grants: the marker is unbound")
    }

    // MARK: - D8: carriage persists nothing; resolution through the view or refusal

    /// tree:put binds the verified signatures carried over THE ENTITY IT BINDS, and no
    /// other carried signature. BEFORE: §6.5 ingestion bound both.
    func testD8PutBindsOnlySignaturesOverItsEntity() async throws {
        let peer = try await Peer(seed: localSeed)
        let (wide, winc) = try rootCap(y)
        let e = try Model.make(type: "primitive/any", fields: [("d8", .text("bound"))])
        let f = try Model.make(type: "primitive/any", fields: [("d8", .text("other"))])
        let res = try await put(peer, by: y, cap: wide.hash,
                                included: winc + [x.peerEntity, try x.signatureEntity(target: e.hash),
                                                  try x.signatureEntity(target: f.hash)],
                                path: "public/e", entity: e)
        XCTAssertEqual(res.status, 200, "(got \(res.code ?? ""))")
        let onE = await peer.store.isBound(path: "/" + x.peerID + "/system/signature/" + Hex.encode(e.hash))
        XCTAssertTrue(onE, "the carried signature over the bound entity is bound at its slot")
        let onF = await peer.store.isBound(path: "/" + x.peerID + "/system/signature/" + Hex.encode(f.hash))
        XCTAssertFalse(onF, "a carried signature over another entity is NOT bound")
        let fSig = await peer.store.getByHash(try x.signatureEntity(target: f.hash).hash)
        XCTAssertNil(fSig, "nor stored")
        let capSig = await peer.store.getByHash(try local.signatureEntity(target: wide.hash).hash)
        XCTAssertNil(capSig, "the carried capability's signature is not stored")
    }

    /// THE FALLBACK ROW. A delegated link whose granter's `system/peer` yields no peer_id
    /// here (Y's key filed under `key_type: "ed448"`, which §7.4 gives no peer_id) has no
    /// §5.5a frame. Its bare `*` must NOT be read in the local frame. BEFORE (2026-10-11):
    /// the chain walk's attenuation and check_permission both fell back to `?? localPeerID`,
    /// so the link read `/<local>/*` and Z was served (404 not_found, i.e. authorized).
    func testD8UnresolvableGranterFrameIsARefusalNotTheLocalFrame() async throws {
        func y448() throws -> BuiltEntity {
            try Model.make(type: "system/peer", fields: [("public_key", .bytes(y.publicKey)), ("key_type", .text("ed448"))])
        }
        func grant(_ res: String) -> CBORValue {
            .textMap([("handlers", any), ("operations", any),
                      ("resources", .textMap([("include", .array([.text(res)]))])), ("peers", any)])
        }
        let bare = grant("*"), absolute = grant("/" + local.peerID + "/*")
        func run(_ granterPeer: BuiltEntity, _ l1Grant: CBORValue, _ rid: String) async throws -> Resp {
            let peer = try await Peer(seed: localSeed)
            let root = try token(local.identityHash, granterPeer.hash, parent: nil, grants: [absolute])
            let l1 = try token(granterPeer.hash, z.identityHash, parent: root.hash, grants: [l1Grant])
            let sig = try Model.make(type: "system/signature", fields: [
                ("target", .bytes(l1.hash)), ("signer", .bytes(granterPeer.hash)),
                ("signature", .bytes(try y.sign(contentHash: l1.hash)))])
            return try await get(peer, by: z, cap: l1.hash, included: [
                local.peerEntity, granterPeer, z.peerEntity, root, l1,
                try local.signatureEntity(target: root.hash), sig], rid: rid)
        }
        let ok = try await run(y.peerEntity, absolute, "r11-fb-ok")
        XCTAssertNotEqual(ok.status, 403, "ANTECEDENT: the chain through an ed25519 granter, absolute resource (got \(ok.code ?? ""))")
        let foreign = try await run(y.peerEntity, bare, "r11-fb-bare")
        XCTAssertEqual(foreign.status, 403, "ANTECEDENT: a bare `*` is the GRANTER's namespace, not this peer's")
        let r = try await run(try y448(), bare, "r11-fb")
        XCTAssertEqual(r.status, 403, "a granter with no frame is a refusal, never the local frame")
        XCTAssertEqual(r.code, "capability_denied")
    }

    // MARK: - B1: S-15 at register and configure

    func register(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                  scope: [CBORValue]?, rid: String) async throws -> Resp {
        var fields: [(String, CBORValue)] = []
        if let scope { fields.append(("requested_scope", .array(scope))) }
        let params = try Model.make(type: "system/handler/register-request", fields: fields)
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/handler", op: "register",
                              params: params, capability: cap, included: included,
                              targets: ["system/handler/" + pattern], rid: rid)
    }

    /// BEFORE: 200 for a scope beyond the caller (granted "attenuated from the peer
    /// root", which bounds nothing), and the default self-grant for a caller's handler
    /// that declares no scope.
    func testB1RegisterGrantIsWithinTheCallersCapability() async throws {
        let peer = try await Peer(seed: localSeed)
        let regGrant = narrowGrant(handler: "system/handler", op: "register")
        let (cap, inc) = try rootCap(y, grants: [regGrant])
        let p = "/" + local.peerID + "/"
        var r = try await register(peer, by: y, cap: cap.hash, included: inc, pattern: "app/b1", scope: [wideGrant()], rid: "r11-b1a")
        XCTAssertEqual(r.status, 403, "a requested scope beyond the caller's capability")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        let wrote = await peer.store.isBound(path: p + "app/b1")
        XCTAssertFalse(wrote, "a refused register writes nothing")
        r = try await register(peer, by: y, cap: cap.hash, included: inc, pattern: "app/b1", scope: [regGrant], rid: "r11-b1b")
        XCTAssertEqual(r.status, 200, "a scope within the caller's capability (got \(r.code ?? ""))")
        r = try await register(peer, by: y, cap: cap.hash, included: inc, pattern: "app/b1e", scope: nil, rid: "r11-b1c")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let g = await peer.store.getAt(path: p + "system/capability/grants/app/b1e")
        XCTAssertEqual(g?.data.arrayAt("grants")?.count, 0,
                       "a handler a CALLER registers with no scope gets an EMPTY grant, never the default self-grant")
        // The operator path: a token covering `*` covers anything.
        let (op, oinc) = try rootCap(x)
        r = try await register(peer, by: x, cap: op.hash, included: oinc, pattern: "app/b1w", scope: [wideGrant()], rid: "r11-b1d")
        XCTAssertEqual(r.status, 200, "an operator token covers the wide scope (got \(r.code ?? ""))")
    }

    func configure(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                   grants: [CBORValue], rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array(grants)), ("peer_pattern", .text(pattern))])
        return try await send(peer, by: by, uri: "/" + local.peerID + "/system/capability", op: "configure",
                              params: params, capability: cap, included: included, rid: rid)
    }

    /// BEFORE: `configure` stored any readable grant (200), with no bound against its caller.
    func testB1ConfigureGrantsAreWithinTheCallersCapability() async throws {
        let peer = try await Peer(seed: localSeed)
        let cfg = narrowGrant(handler: "system/capability", op: "configure")
        let (cap, inc) = try rootCap(y, grants: [cfg])
        var r = try await configure(peer, by: y, cap: cap.hash, included: inc, pattern: w.peerID, grants: [wideGrant()], rid: "r11-c1")
        XCTAssertEqual(r.status, 403, "an entry granting beyond the caller's capability")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        let wrote = await peer.store.isBound(path: policyPath(w.peerID))
        XCTAssertFalse(wrote, "nothing written")
        r = try await configure(peer, by: y, cap: cap.hash, included: inc, pattern: w.peerID, grants: [], rid: "r11-c2")
        XCTAssertEqual(r.status, 200, "an empty grants stays valid (CAP-2) (got \(r.code ?? ""))")
        r = try await configure(peer, by: y, cap: cap.hash, included: inc, pattern: w.peerID, grants: [cfg], rid: "r11-c3")
        XCTAssertEqual(r.status, 200, "within the caller's capability (got \(r.code ?? ""))")
        let (op, oinc) = try rootCap(x)
        r = try await configure(peer, by: x, cap: op.hash, included: oinc, pattern: w.peerID, grants: [wideGrant()], rid: "r11-c4")
        XCTAssertEqual(r.status, 200, "an operator token covers it (got \(r.code ?? ""))")
    }

    // MARK: - B2: the handshake token's lifetime is the matched entry's ttl_ms

    func entry(_ grants: [CBORValue], ttl: UInt64?) throws -> Entity {
        var f: [(String, CBORValue)] = [("grants", .array(grants)), ("peer_pattern", .text("x"))]
        if let ttl { f.append(("ttl_ms", .uint(ttl))) }
        return try Model.make(type: "system/capability/policy-entry", fields: f).entity
    }

    /// BEFORE: the handshake read the in-memory seed policy only (a stored entry was never
    /// consulted) and minted no `expires_at`.
    func testB2HandshakeTokenTakesTheMatchedEntrysTTL() async throws {
        let peer = try await Peer(seed: localSeed)
        var r = try await authenticate(peer, as: y, conn: 300)
        XCTAssertEqual(r.status, 200)
        XCTAssertNil(r.token?.data.mapValue("expires_at"), "ANTECEDENT: `default` (the floor) sets no ttl_ms: no expires_at")
        let tree = narrowGrant(handler: "system/tree", op: "get")
        await peer.store.bind(path: policyPath(w.peerID), try entry([tree], ttl: 60_000))
        r = try await authenticate(peer, as: w, conn: 301)
        XCTAssertEqual(r.status, 200)
        let created = r.token?.data.uintAt("created_at")
        XCTAssertNotNil(created)
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), created.map { $0 + 60_000 },
                       "expires_at = created_at + the exact-match entry's ttl_ms")
        XCTAssertEqual(r.token?.data.arrayAt("grants")?.count, 3, "the floor (2) ∪ the matched entry's grant")
        await peer.store.bind(path: policyPath(Hex.encode(a.identityHash)), try entry([], ttl: 0))
        r = try await authenticate(peer, as: a, conn: 302)
        XCTAssertEqual(r.status, 200)
        XCTAssertNotNil(r.token?.data.uintAt("expires_at"))
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at"),
                       "ttl_ms 0 (hex-keyed entry): expires_at = created_at")
        // `default` with a ttl applies to an unnamed identity.
        await peer.store.bind(path: policyPath("default"), try entry([], ttl: 5_000))
        r = try await authenticate(peer, as: b, conn: 303)
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at").map { $0 + 5_000 },
                       "the `default` entry's ttl_ms")
    }

    func testB2FloorOnlyHasNoExpiry() async throws {
        let peer = try await Peer(seed: localSeed, seedPolicy: .of([]))
        let r = try await authenticate(peer, as: y, conn: 304)
        XCTAssertEqual(r.status, 200)
        XCTAssertNil(r.token?.data.mapValue("expires_at"), "no entry matched (floor only): no forced floor expiry")
        XCTAssertEqual(r.token?.data.arrayAt("grants")?.count, 2, "the floor alone")
    }

    /// A-49: the seed loader accepts an entry's optional `ttl_ms` and writes it into the
    /// policy entry, which the handshake then applies.
    func testB2SeedEntryTTLIsWrittenAndApplied() async throws {
        let peer = try await Peer(seed: localSeed, seedPolicy: .of([
            SeedEntry(grantee: "default", grants: SeedPolicy.discoveryFloor, ttlMs: 7_000)]))
        let stored = await peer.store.getAt(path: policyPath("default"))
        XCTAssertEqual(stored?.data.uintAt("ttl_ms"), 7_000, "the seed's ttl_ms is in the policy entry")
        let r = try await authenticate(peer, as: y, conn: 305)
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at").map { $0 + 7_000 })
        let plain = try await Peer(seed: localSeed)
        let none = await plain.store.getAt(path: policyPath("default"))
        XCTAssertNil(none?.data.mapValue("ttl_ms"), "absent stays absent")
    }

    // MARK: - B3: S-9 retention, one sentence

    /// BEFORE: W's revocation, carried by Y, was held in the bounded cache and W's later
    /// authenticate was 401.
    ///
    /// Revised by fix-up F2 (a live session is a dependency): W's first handshake is
    /// dropped before the carrying authenticate, so nothing here depends on W there; the
    /// request W authors carrying its own revocation runs on a LIVE session of W's, so that
    /// one IS kept and the session ends (until 2026-10-11 this row asserted W's next
    /// request was served).
    func testB3ACarriedRevocationDeniesOnlyTheRequestThatCarriedIt() async throws {
        let peer = try await Peer(seed: localSeed)
        _ = try await get(peer, by: y, cap: refusedCap, included: try selfRevocation(w))
        var bound = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertFalse(bound, "nothing here depends on W: not kept")
        var r = try await authenticate(peer, as: w, conn: 310)
        XCTAssertEqual(r.status, 200, "not kept, not carried now: W authenticates (got \(r.code ?? ""))")
        await peer.dropSession(310)
        r = try await authenticate(peer, as: w, conn: 311, extra: try selfRevocation(w))
        XCTAssertEqual(r.status, 401, "an authenticate CARRYING W's revocation")
        XCTAssertEqual(r.code, "peer_revoked")
        bound = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertFalse(bound, "a refused authenticate is no session: not kept")
        // A request W authors, carrying its own revocation, is refused — and W's session is
        // a dependency, so the revocation is kept and the session ends.
        let (cap, inc) = try rootCap(w)
        let g = try await get(peer, by: w, cap: cap.hash, included: inc + (try selfRevocation(w)), rid: "r11-w1")
        XCTAssertEqual(g.status, 403)
        XCTAssertEqual(g.code, "peer_revoked")
        bound = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertTrue(bound, "carried on W's live session: kept")
        let alive = await peer.session(connID(w)).established
        XCTAssertFalse(alive, "and W's session ended")
    }

    /// Kept while something here depends on the key — each of the four, one peer each.
    /// BEFORE: a bound statement the key signed did not count (the revocation was cached).
    func testB3KeptWhileSomethingHereDependsOnTheKey() async throws {
        func carriedThenBound(_ setup: (Peer) async throws -> Void, _ why: String) async throws {
            let peer = try await Peer(seed: localSeed)
            try await setup(peer)
            _ = try await get(peer, by: y, cap: refusedCap, included: try selfRevocation(w))
            let bound = await peer.store.isBound(path: peerRevocationPath(w))
            XCTAssertTrue(bound, "kept: \(why)")
        }
        try await carriedThenBound({ p in
            await p.store.bind(path: self.policyPath(self.w.peerID), try self.entry([], ttl: nil))
        }, "a policy entry names W")
        try await carriedThenBound({ p in
            let d = try Model.make(type: "system/peer/deny", fields: [("peer", .bytes(self.w.identityHash)), ("before", .uint(1))])
            await p.store.bind(path: "/" + self.local.peerID + "/system/peer/deny/" + Hex.encode(self.w.identityHash), d.entity)
        }, "a deny entry names W")
        try await carriedThenBound({ p in
            let t = try Model.make(type: "primitive/any", fields: [("b3", .text("stmt"))])
            await p.store.putEntity(self.w.peerEntity.entity)
            let ok = await p.store.bind(path: "/" + self.w.peerID + "/system/signature/" + Hex.encode(t.hash),
                                        try self.w.signatureEntity(target: t.hash).entity)
            XCTAssertTrue(ok, "precondition: W's statement is bound")
        }, "a statement W signed is bound here")
        try await carriedThenBound({ p in
            let t = try self.token(self.local, self.w, parent: nil)
            await p.store.bind(path: "/" + self.local.peerID + "/app/tok", t.entity)
        }, "a stored chain names W")
        // And a key nothing depends on is not kept (the control).
        let peer = try await Peer(seed: localSeed)
        _ = try await get(peer, by: y, cap: refusedCap, included: try selfRevocation(w))
        let bound = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertFalse(bound, "control: nothing depends on W")
    }

    /// A tree:put at `system/peer/revocations/` is an ordinary authorized write with
    /// verify-before-bind. BEFORE: an overwrite (even by the key's own verified
    /// revocation) and an unregister were refused for every caller (grow-only).
    func testB3PeerRevocationsPutIsAnOrdinaryVerifiedWrite() async throws {
        let peer = try await Peer(seed: localSeed)
        let (cap, inc) = try rootCap(y)
        let rel = "system/peer/revocations/" + Hex.encode(w.identityHash)
        let first = try selfRevocation(w, at: now - 2_000), second = try selfRevocation(w, at: now - 1_000)
        var r = try await put(peer, by: y, cap: cap.hash, included: inc + first, path: rel, entity: first[0])
        XCTAssertEqual(r.status, 200, "W's verified revocation at its path (got \(r.code ?? ""))")
        let sigBound = await peer.store.isBound(path: "/" + w.peerID + "/system/signature/" + Hex.encode(first[0].hash))
        XCTAssertTrue(sigBound, "the revocation's own signature binds with it (D8's exception)")
        r = try await put(peer, by: y, cap: cap.hash, included: inc + second, path: rel, entity: second[0], rid: "r11-put2")
        XCTAssertEqual(r.status, 200, "an overwrite is what the token grants (got \(r.code ?? ""))")
        r = try await put(peer, by: y, cap: cap.hash, included: inc, path: rel,
                          entity: try Model.make(type: "primitive/string", data: .text("junk")), rid: "r11-put3")
        XCTAssertEqual(r.status, 403, "verify-before-bind: not a verified revocation by the key")
        XCTAssertEqual(r.code, "permission_denied")
        r = try await put(peer, by: y, cap: cap.hash, included: inc + (try selfRevocation(x)),
                          path: rel, entity: (try selfRevocation(x))[0], rid: "r11-put4")
        XCTAssertEqual(r.status, 403, "X's revocation at W's path")
        let (s, code, _) = try await authenticate(peer, as: w, conn: 312)
        XCTAssertEqual(s, 401, "the bound revocation is enforced")
        XCTAssertEqual(code, "peer_revoked")
        r = try await unregister(peer, by: y, cap: cap.hash, included: inc, pattern: rel)
        XCTAssertEqual(r.status, 200, "unregister is authorized like any write (got \(r.code ?? ""))")
        let still = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertFalse(still)
    }

    // MARK: - B4: revoked_by; expires_at only when the chain resolves

    /// BEFORE: the marker took l2's `expires_at` though l1 was neither carried nor stored,
    /// and a revoke with no author wrote no `revoked_by`.
    func testB4MarkerRevokedByAndPermanentWhenTheChainDoesNotResolve() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try chain(l2Exp: now + 600_000)
        let partial = c.all.filter { $0.hash != c.l1.hash }
        var r = try await revoke(peer, by: x, target: c.l2.hash, presenting: c.root.hash, included: partial)
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let m = await peer.store.getAt(path: markerPath(c.l2.hash))
        XCTAssertEqual(m?.data.bytesAt("revoked_by"), x.identityHash, "revoked_by: the revoking caller")
        XCTAssertNil(m?.data.mapValue("expires_at"), "the chain does not resolve here: no expires_at, permanent")
        r = try await revoke(peer, by: x, target: [0x00] + [UInt8](repeating: 0x42, count: 32),
                             presenting: c.root.hash, included: c.all, rid: "r11-rv2")
        XCTAssertEqual(r.status, 200, "a hash that resolves to nothing: a permanent marker, no 404")
        // This peer's own decision (no author): revoked_by is the local peer.
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(c.l1.hash))])
        let exec = try Wire.buildExecute(requestID: "own", uri: "system/capability", operation: "revoke", params: params)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                 serveBound: nil, outbound: nil)
        _ = try await peer.capabilityHandler(operation: "revoke", requestID: "own", ctx: ctx)
        let own = await peer.store.getAt(path: markerPath(c.l1.hash))
        XCTAssertEqual(own?.data.bytesAt("revoked_by"), local.identityHash, "own decision: this peer's hash")
    }

    // MARK: - B5: the leaf grantee is matched before it is resolved

    /// BEFORE: the walk resolved W (not carried) first and answered 401 unresolvable_grantee.
    func testB5LeafGranteeMatchedBeforeResolution() async throws {
        let peer = try await Peer(seed: localSeed)
        let toW = try token(local, w, parent: nil)
        var r = try await get(peer, by: y, cap: toW.hash,
                              included: [local.peerEntity, toW, try local.signatureEntity(target: toW.hash)])
        XCTAssertEqual(r.status, 403, "a well-formed grantee that is not the author, never resolved")
        XCTAssertEqual(r.code, "capability_denied")
        for (label, g) in [("zero", [0x00] + [UInt8](repeating: 0, count: 32)), ("malformed", [UInt8]([0x00, 0x01, 0x02]))] {
            let t = try token(local.identityHash, g, parent: nil)
            r = try await get(peer, by: y, cap: t.hash,
                              included: [local.peerEntity, t, try local.signatureEntity(target: t.hash)], rid: "r11-g-\(label)")
            XCTAssertEqual(r.status, 401, "\(label) grantee")
            XCTAssertEqual(r.code, "unresolvable_grantee", "\(label) grantee")
        }
    }

    // MARK: - B6: G-2's code, in S-5's order

    /// A future-dated link is refused at the VALIDITY step: presented outside its scope it
    /// answers the scope's `capability_denied` first.
    func testB6FutureDatedLinkAnswersAfterScope() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil)
        let child = try token(y, z, parent: parent.hash, grants: [narrowGrant(handler: "system/type", op: "validate")],
                              createdAt: now + 120_000)
        let inc = [local.peerEntity, y.peerEntity, z.peerEntity, parent, child,
                   try local.signatureEntity(target: parent.hash), try y.signatureEntity(target: child.hash)]
        var r = try await get(peer, by: z, cap: child.hash, included: inc)
        XCTAssertEqual(r.code, "capability_denied", "out of scope AND future-dated: scope answers first")
        let inScope = try token(y, z, parent: parent.hash, createdAt: now + 120_000, nonce: 1)
        r = try await get(peer, by: z, cap: inScope.hash, included: [local.peerEntity, y.peerEntity, z.peerEntity, parent,
                          inScope, try local.signatureEntity(target: parent.hash), try y.signatureEntity(target: inScope.hash)],
                          rid: "r11-b6b")
        XCTAssertEqual(r.code, "capability_not_yet_valid")
    }

    // MARK: - F1: `request` applies the matched policy entry (landed §6.2 request steps 3–4)

    /// `capability:request` as `by`, presenting `cap`; the minted token from `included`.
    func request(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], grants: [CBORValue],
                 ttl: UInt64? = nil, rid: String = "r11-req") async throws -> (status: UInt64?, code: String?, token: Entity?) {
        var f: [(String, CBORValue)] = [("grants", .array(grants))]
        if let ttl { f.append(("ttl_ms", .uint(ttl))) }
        let params = try Model.make(type: "system/capability/request", fields: f)
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/capability", operation: "request",
                                         params: params, author: by.identityHash, capability: cap, resourceTargets: nil)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let r = try await peer.dispatchEstablished(env, connID: connID(by), as: by)
        return (r.response.entity.data.uintAt("status"),
                r.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"),
                r.included.first(where: { $0.entity.type == "system/capability/token" })?.entity)
    }

    /// BEFORE: the mint checked only the caller's presented capability, so an entry
    /// narrower than the caller's token bounded nothing.
    func testF1EntryNarrowerThanTheCallersTokenBoundsTheRequest() async throws {
        let peer = try await Peer(seed: localSeed)
        let (cap, inc) = try rootCap(y)   // wide: covers every request below
        let get = narrowGrant(handler: "system/tree", op: "get"), put = narrowGrant(handler: "system/tree", op: "put")
        await peer.store.bind(path: policyPath(y.peerID), try entry([get], ttl: nil))
        var r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [put])
        XCTAssertEqual(r.status, 403, "outside the exact-match entry, inside the caller's token")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [get], rid: "r11-req2")
        XCTAssertEqual(r.status, 200, "inside both bounds (got \(r.code ?? ""))")
        // The hex-keyed and `default` entries match the same way the handshake's do.
        let peer2 = try await Peer(seed: localSeed)
        await peer2.store.bind(path: policyPath("default"), try entry([get], ttl: nil))
        r = try await request(peer2, by: y, cap: cap.hash, included: inc, grants: [put], rid: "r11-req3")
        XCTAssertEqual(r.status, 403, "the `default` entry bounds an unnamed caller")
        await peer2.store.bind(path: policyPath(Hex.encode(y.identityHash)), try entry([put], ttl: nil))
        r = try await request(peer2, by: y, cap: cap.hash, included: inc, grants: [put], rid: "r11-req4")
        XCTAssertEqual(r.status, 200, "an exact (hex) match wins over `default` (got \(r.code ?? ""))")
    }

    func testF1EntryTTLCapsTheMintedLifetime() async throws {
        let peer = try await Peer(seed: localSeed)
        let (cap, inc) = try rootCap(y)
        let get = narrowGrant(handler: "system/tree", op: "get")
        await peer.store.bind(path: policyPath(y.peerID), try entry([get], ttl: 60_000))
        var r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [get], ttl: 600_000)
        XCTAssertEqual(r.status, 200, "an over-long ask is clamped, not refused (got \(r.code ?? ""))")
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at").map { $0 + 60_000 },
                       "MIN_DEFINED(created_at + entry.ttl_ms, created_at + request.ttl_ms)")
        r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [get], ttl: 1_000, rid: "r11-req2")
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at").map { $0 + 1_000 },
                       "the request's shorter ttl_ms wins")
        await peer.store.bind(path: policyPath(y.peerID), try entry([get], ttl: 0))
        r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [get], rid: "r11-req3")
        XCTAssertNotNil(r.token?.data.uintAt("expires_at"))
        XCTAssertEqual(r.token?.data.uintAt("expires_at"), r.token?.data.uintAt("created_at"), "ttl_ms 0: expire immediately")
        await peer.store.bind(path: policyPath(y.peerID), try entry([get], ttl: UInt64.max))
        r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [get], rid: "r11-req4")
        XCTAssertEqual(r.status, 200)
        XCTAssertNil(r.token?.data.mapValue("expires_at"), "an overflowing term is dropped, never saturated")
    }

    func testF1NoEntryUnchangedEmptyEntryRefuses() async throws {
        let peer = try await Peer(seed: localSeed, seedPolicy: .of([]))
        let (cap, inc) = try rootCap(y)
        let put = narrowGrant(handler: "system/tree", op: "put")
        var r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [put])
        XCTAssertEqual(r.status, 200, "no entry matched: that bound does not exist (got \(r.code ?? ""))")
        XCTAssertNil(r.token?.data.mapValue("expires_at"), "no entry, no ttl: no expires_at")
        await peer.store.bind(path: policyPath(y.peerID), try entry([], ttl: nil))
        r = try await request(peer, by: y, cap: cap.hash, included: inc, grants: [put], rid: "r11-req2")
        XCTAssertEqual(r.status, 403, "an EMPTY entry matched: every non-empty request fails")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
    }

    // MARK: - F2: a live session is a dependency (S-9 retention)

    /// BEFORE: K's revocation carried by Y was not kept (nothing STORED depended on K), so
    /// K's session lived on and K re-authenticated.
    func testF2CarriedRevocationOfAKeyWithALiveSessionIsBound() async throws {
        let peer = try await Peer(seed: localSeed)
        let r0 = try await authenticate(peer, as: w, conn: 320)
        XCTAssertEqual(r0.status, 200, "precondition: W connected")
        guard let wTok = r0.token else { return XCTFail("no handshake token") }
        let tok = try Model.make(type: wTok.type, data: wTok.data)
        // W's request on its own connection — raw, so nothing re-handshakes it.
        func wGet(_ rid: String) async throws -> UInt64? {
            let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: "get",
                                             params: try Model.make(type: "system/tree/get-request", fields: []),
                                             author: w.identityHash, capability: tok.hash,
                                             resourceTargets: ["system/handler/system/tree"])
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
                try w.signatureEntity(target: exec.hash), w.peerEntity, local.peerEntity, tok,
                try local.signatureEntity(target: tok.hash)]))
            return await peer.dispatch(env, connID: 320, outbound: nil).response.entity.data.uintAt("status")
        }
        let before = try await wGet("r11-f2a")
        XCTAssertFalse([401, 403].contains(before ?? 0), "ANTECEDENT: W's request is served (got \(before ?? 0))")
        // Carried by ANOTHER peer, without W's system/peer: the key resolves from W's session.
        let rev = try selfRevocation(w)
        _ = try await get(peer, by: y, cap: refusedCap, included: [rev[0], rev[1]])
        let bound = await peer.store.isBound(path: peerRevocationPath(w))
        XCTAssertTrue(bound, "W has a live session here: its revocation is kept")
        let alive = await peer.session(320).established
        XCTAssertFalse(alive, "binding ended W's session")
        let after = try await wGet("r11-f2b")
        XCTAssertTrue([401, 403].contains(after ?? 0), "W's next request on its session is refused (got \(after ?? 0))")
        let a = try await authenticate(peer, as: w, conn: 321)
        XCTAssertEqual(a.status, 401, "W's next authenticate")
        XCTAssertEqual(a.code, "peer_revoked")
    }

    // MARK: - F3: authenticate writes nothing durable about the remote

    /// BEFORE: authenticate stored W's system/peer and bound it at /{W}/system/peer/{hex}.
    func testF3AuthenticateWritesNothingAboutTheRemote() async throws {
        let peer = try await Peer(seed: localSeed)
        let r = try await authenticate(peer, as: w, conn: 330)
        XCTAssertEqual(r.status, 200)
        await peer.dropSession(330)
        let stored = await peer.store.getByHash(w.identityHash)
        XCTAssertNil(stored, "the content store holds no W system/peer")
        let hex = Hex.encode(w.identityHash)
        let bindings = await peer.store.allBindings()
        for (path, e) in bindings {
            XCTAssertFalse(path.contains(w.peerID) || path.contains(hex), "a binding about W: \(path)")
            for k in ["granter", "grantee", "peer", "signer"] {
                XCTAssertFalse(e.data.bytesAt(k)?.elementsEqual(w.identityHash) ?? false, "\(path) names W in \(k)")
            }
        }
    }
}
