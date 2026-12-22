// SignatureKeepTests.swift — PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-
// INVARIANT-POINTER-IS-WHERE-YOU-LOOK, DRAFT 5 (2026-10-25), built ahead of its fold. The §6 rows
// for `system/signature:keep` (§2 item 3c) and the exact strict set (§2 item 7):
//
//   §6 keep stores what verifies        genuine over a held target → 200 stored:true, the pointer
//                                       holds it; controls S + L, a relabelled target → 400
//                                       signature_unverified (pointer unchanged); unheld → 404
//   §6 keep repairs junk / leaves a     junk at the pointer → stored:true; a verifying one there →
//      genuine signature alone          stored:false, unchanged; control a relabel → 400
//   §6 keep is decided by the request   absent identity → 400 invalid_params; wrong-hash identity,
//                                       extra-member identity → 400 signature_unverified (pointer
//                                       unchanged); target only in the keep request's included →
//                                       404 and nothing stored; control target stored first → 200.
//                                       Each run at a peer that has stored the signer's identity
//                                       and one that has not: the same answer
//   §6 keep is authorized by the op     a grant naming system/signature + keep, no path grant →
//                                       200; a grant not naming keep → 403
//   §6 exact strict set                 every ed25519-strict vector through `Signing.verify`
//   item 7a                             no `algorithm` emitted; a leftover one is kept as received
//                                       and ignored
//
//   C DRAFT 6/7 (2026-10-26)            held is a binding or a declared retention (bind, unbind,
//                                       keep → 404 though the target is still in the content
//                                       store; control bound at a second path → 200); an
//                                       unverifiable key_type (ml-dsa-65, slh-dsa-sha2-128s, ed448)
//                                       → 400 unsupported_key_type; keep-request / keep-result
//                                       published beside the floor of 54; §6.3 tree:put with
//                                       `entity` absent or null removes the binding (404 not_found
//                                       on an unbound path).
//
// A target is made HELD by binding it at a test path (`hold`) — C DRAFT 6: content-store presence
// is not held. BEFORE (DRAFT 5): `store.putEntity(t)` made it held.
//
// X-2 (core 0.8.3.32 §6.2, "The peer's own `keep` and a remote caller's differ `[MUST]`"): a
// REMOTE caller's keep names the path P its target is bound at, signs as itself, may `get` P, and
// is held only at P. The shape, identity, key-type, bytes, junk-repair and held rows here assert
// the PEER'S OWN road (`keep` below → `Peer.keepOwn`), which is unchanged — any signer, held =
// bound anywhere or retained; "they are exercised by the peer's own keep". The remote road's
// order is `X2RemoteKeepTests`.
// BEFORE (until 2026-11-09, X-2): every row was driven through `dispatch` as x keeping y's
// signature with no `resource` — the withdrawn remote rule (any signer over the wire, held =
// bound anywhere or retained).

import XCTest
import Foundation
import Crypto
@testable import EntityCoreProtocol

final class SignatureKeepTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE0), count: 32))
    /// The caller.
    let x = try! Identity(seed: Array(repeating: UInt8(0xE1), count: 32))
    /// The signer — a third party the caller keeps a signature by.
    let y = try! Identity(seed: Array(repeating: UInt8(0xE2), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    func pointer(_ signer: Identity, _ target: [UInt8]) -> String {
        "/" + signer.peerID + "/system/signature/" + Hex.encode(target)
    }

    /// Bind `e` at a test path: C DRAFT 6's *held* is a binding or a declared retention, never
    /// content-store presence.
    func hold(_ peer: Peer, _ e: Entity) async {
        await peer.store.bind(path: "/" + local.peerID + "/test/held/" + Hex.encode(e.contentHash ?? []), e)
    }

    func target(_ tag: String) throws -> BuiltEntity {
        try Model.make(type: "primitive/any", fields: [("c5k", .text(tag))])
    }

    /// A `system/signature` DATA map. `bytes` overrides the signature; `names`/`over` relabel.
    func sigData(_ t: [UInt8], by signer: Identity, names: [UInt8]? = nil, over: [UInt8]? = nil,
                 bytes: [UInt8]? = nil, algorithm: String? = nil) throws -> CBORValue {
        var f: [(String, CBORValue)] = [("target", .bytes(over ?? t)), ("signer", .bytes(names ?? signer.identityHash))]
        if let a = algorithm { f.append(("algorithm", .text(a))) }
        f.append(("signature", .bytes(try bytes ?? signer.sign(contentHash: t))))
        return .textMap(f)
    }

    func peerData(_ i: Identity, extra: [(String, CBORValue)] = []) -> CBORValue {
        .textMap([("public_key", .bytes(i.publicKey)), ("key_type", .text("ed25519"))] + extra)
    }

    /// local → x, granting `grants`.
    func cap(_ grants: [CBORValue]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 10_000)),
        ])
    }

    func grant(_ handler: String, _ ops: [String], resources: [String] = []) -> CBORValue {
        .textMap([
            ("handlers", .textMap([("include", .array([.text(handler)]))])),
            ("operations", .textMap([("include", .array(ops.map { .text($0) }))])),
            ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
        ])
    }


    struct Answer { let status: UInt64?; let code: String?; let result: CBORValue? }

    func dispatch(_ peer: Peer, uri: String, op: String, params: BuiltEntity, cap c: BuiltEntity,
                  targets: [String]? = nil, extra: [BuiltEntity] = [], rid: String) async throws -> Answer {
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/" + uri, operation: op,
                                         params: params, author: x.identityHash, capability: c.hash,
                                         resourceTargets: targets, audience: local.peerID)
        let inc = [try x.signatureEntity(target: exec.hash), x.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)] + extra
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 9, as: x).response
        let r = resp.entity.data.mapValue("result")
        return Answer(status: resp.entity.data.uintAt("status"), code: r?.mapValue("data")?.textAt("code"), result: r)
    }

    /// The PEER'S OWN keep with a raw keep-request data map (`Peer.keepOwn`). `rid` names the row.
    /// BEFORE (until 2026-11-09, X-2): `system/signature:keep` dispatched by x under a keep grant naming no resources.
    func keepRaw(_ peer: Peer, _ data: CBORValue, rid: String) async throws -> Answer {
        switch await peer.keepOwn(data) {
        case let .refused(st, code):
            return Answer(status: st, code: code, result: nil)
        case let .kept(path, st):
            return Answer(status: 200, code: nil,
                          result: .textMap([("data", .textMap([("path", .text(path)), ("stored", .bool(st))]))]))
        }
    }

    func keep(_ peer: Peer, _ sig: CBORValue, identity: CBORValue?, rid: String) async throws -> Answer {
        var f: [(String, CBORValue)] = [("signature", sig)]
        if let i = identity { f.append(("identity", i)) }
        return try await keepRaw(peer, .textMap(f), rid: rid)
    }

    /// A REMOTE caller's keep over the wire: x keeps ITS OWN signature, naming `targets`.
    func remoteKeep(_ peer: Peer, _ sig: CBORValue, cap c: BuiltEntity, targets: [String]?,
                    extra: [BuiltEntity] = [], rid: String) async throws -> Answer {
        let params = try Model.make(type: "system/signature/keep-request",
                                    data: .textMap([("signature", sig), ("identity", peerData(x))]))
        return try await dispatch(peer, uri: "system/signature", op: "keep", params: params, cap: c,
                                  targets: targets, extra: extra, rid: rid)
    }

    func stored(_ a: Answer) -> Bool? {
        guard case let .bool(b)? = a.result?.mapValue("data")?.mapValue("stored") else { return nil }
        return b
    }

    /// The two peers every *decided by the request* row runs at: one that has stored the signer's
    /// `system/peer`, and one that has never met it.
    func peers() async throws -> [(String, Peer)] {
        let met = try await Peer(seed: localSeed)
        await met.store.putEntity(y.peerEntity.entity)
        let unmet = try await Peer(seed: localSeed)
        return [("met", met), ("unmet", unmet)]
    }

    // MARK: - registered always

    func testKeepHandlerIsInstalledLikeTheOtherSystemHandlers() async throws {
        let peer = try await Peer(seed: localSeed)
        let iface = await peer.store.getAt(path: "/" + local.peerID + "/system/handler/system/signature")
        XCTAssertEqual(iface?.type, "system/handler/interface")
        XCTAssertNotNil(iface?.data.mapValue("operations")?.mapValue("keep"), "declares keep")
        let manifest = await peer.store.getAt(path: "/" + local.peerID + "/system/signature")
        XCTAssertEqual(manifest?.type, "system/handler")
        XCTAssertTrue(Peer.implementsOperation(pattern: "system/signature", operation: "keep"))
        let g = await peer.store.isBound(path: "/" + local.peerID + "/system/capability/grants/system/signature")
        XCTAssertFalse(g, "no own grant: the store at the pointer is the peer's own write, not a path grant")
    }

    // MARK: - M1 DRAFT 5 agreement (SPEC-AMBIGUITY-LOG, DRAFT 5 entry)

    /// C DRAFT 7 item 3c: a peer hosting the handler registers both keep types at system/type/*;
    /// neither is in the §9.5 floor, so the floor stays 54 and 56 are bound.
    /// BEFORE (DRAFT 5 decision 3): not published, exactly 54 bound. PLANT: publish `allTypes` only.
    func testKeepTypesArePublishedBesideTheFloorOf54() async throws {
        let peer = try await Peer(seed: localSeed)
        let pfx = "/" + local.peerID + "/system/type/"
        for n in ["system/signature/keep-request", "system/signature/keep-result"] {
            let e = await peer.store.getAt(path: pfx + n)
            XCTAssertEqual(e?.type, "system/type", "\(n) is not published (C DRAFT 7 item 3c)")
        }
        XCTAssertEqual(TypeRegistry.coreTypeCount, 54, "the §9.5 floor does not move")
        let published = await peer.store.allBindings().filter { $0.path.hasPrefix(pfx) }.count
        // K-08l-1 (2026-12-08, core 0.8.4.11 §9.5's conditional class): + the type handler's 3
        // (K08lTests). BEFORE: 56.
        XCTAssertEqual(published, 59, "the floor of 54 plus the 2 keep types plus the type handler's 3")
    }

    /// Decision 1: item 2's "at a pointer no field of the entity is compared" includes its `type`.
    /// An entity of ANOTHER type at y's pointer whose `signature` bytes verify over t under y's key
    /// IS y's signature there — to the read recipe and to keep's step f.
    func testPointerComparesNoTypeField() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("other-type")
        await hold(peer, t.entity)
        let p = pointer(y, t.hash)
        let other = try Model.make(type: "test/not-a-signature", fields: [("signature", .bytes(try y.sign(contentHash: t.hash)))])
        await peer.store.bind(path: p, other.entity)
        let found = await peer.store.signatureFoundAtPointer(signer: y.peerEntity.entity, target: t.hash)
        XCTAssertTrue(found, "an entity of another type whose bytes verify is y's signature at the pointer")
        let r = try await keep(peer, try sigData(t.hash, by: y), identity: peerData(y), rid: "k-ot")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))"); XCTAssertEqual(stored(r), false, "left alone")
        do { let h = await peer.store.hashAt(path: p); XCTAssertEqual(h, other.hash) }
        // Control: the same type with junk bytes is not found.
        let junk = try Model.make(type: "test/not-a-signature", fields: [("signature", .bytes([UInt8](repeating: 0, count: 64)))])
        await peer.store.bind(path: p, junk.entity)
        let notFound = await peer.store.signatureFoundAtPointer(signer: y.peerEntity.entity, target: t.hash)
        XCTAssertFalse(notFound, "junk bytes of another type are not found")
    }

    /// Decision 2: a `signature` member that is not a map, or lacks any of signer, target,
    /// signature (bytes), fails keep-request's shape → 400 invalid_params (step a), never
    /// signature_unverified — at a peer that has met the signer and one that has not.
    func testKeepShapelessSignatureIsInvalidParams() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("shapeless"); await hold(peer, t.entity)
            let full = try sigData(t.hash, by: y)
            guard case let .map(pairs) = full else { return XCTFail("sigData is not a map") }
            var bad: [(String, CBORValue)] = [("not a map", .bytes(t.hash))]
            for k in ["signer", "target", "signature"] {
                bad.append(("lacking \(k)", .map(pairs.filter { $0.key.textValue != k })))
            }
            for (i, (what, sd)) in bad.enumerated() {
                let r = try await keep(peer, sd, identity: peerData(y), rid: "k-sh\(i)")
                XCTAssertEqual(r.status, 400, "\(where_): signature \(what)")
                XCTAssertEqual(r.code, "invalid_params", "\(where_): signature \(what)")
            }
            let b = await peer.store.isBound(path: pointer(y, t.hash)); XCTAssertFalse(b, where_)
            let ok = try await keep(peer, full, identity: peerData(y), rid: "k-sh-ok")
            XCTAssertEqual(ok.status, 200, "\(where_) control")
        }
    }

    // MARK: - §6 keep stores what verifies

    func testKeepStoresWhatVerifies() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("stores"), u = try target("other")
            await hold(peer, t.entity)
            await hold(peer, u.entity)
            let p = pointer(y, t.hash)
            // Control: S + L → 400, pointer unchanged.
            let good = try y.sign(contentHash: t.hash)
            var r = try await keep(peer, try sigData(t.hash, by: y, bytes: SignatureMathTests.plusL(good)),
                                   identity: peerData(y), rid: "k-sl")
            XCTAssertEqual(r.status, 400, where_); XCTAssertEqual(r.code, "signature_unverified", where_)
            do { let b = await peer.store.isBound(path: p); XCTAssertFalse(b, "\(where_): S + L stored") }
            // Control: the genuine bytes over t, relabelled to name u as target → 400.
            r = try await keep(peer, try sigData(t.hash, by: y, over: u.hash), identity: peerData(y), rid: "k-rt")
            XCTAssertEqual(r.status, 400, where_); XCTAssertEqual(r.code, "signature_unverified", where_)
            do { let b = await peer.store.isBound(path: pointer(y, u.hash)); XCTAssertFalse(b, where_) }
            // Control: a genuine signature over an entity the peer does not hold → 404.
            let unheld = try target("unheld")
            r = try await keep(peer, try sigData(unheld.hash, by: y), identity: peerData(y), rid: "k-uh")
            XCTAssertEqual(r.status, 404, where_); XCTAssertEqual(r.code, "target_not_held", where_)
            do { let b = await peer.store.isBound(path: pointer(y, unheld.hash)); XCTAssertFalse(b, where_) }
            // The row: 200, stored:true, and a get at the pointer returns it.
            let sd = try sigData(t.hash, by: y)
            r = try await keep(peer, sd, identity: peerData(y), rid: "k-ok")
            XCTAssertEqual(r.status, 200, "\(where_) (got \(r.code ?? ""))")
            XCTAssertEqual(stored(r), true, where_)
            // (The wire result's `type`, keep-result, is asserted on the remote road, X2RemoteKeepTests.)
            XCTAssertEqual(r.result?.mapValue("data")?.textAt("path"), p, where_)
            let held = await peer.store.hashAt(path: p)
            XCTAssertEqual(held, try Model.make(type: "system/signature", data: sd).hash, where_)
            let found = await peer.store.signatureFoundAtPointer(signer: y.peerEntity.entity, target: t.hash)
            XCTAssertTrue(found, where_)
            let idKept = await peer.store.getByHash(y.identityHash)
            XCTAssertNotNil(idKept, "\(where_): identity stored in the content store")
            // ...and over the wire, a tree:get at the pointer returns it.
            let getCap = try cap([grant("system/tree", ["get"], resources: [p])])
            let g = try await dispatch(peer, uri: "system/tree", op: "get", params: try Model.emptyParams(),
                                       cap: getCap, targets: [p], rid: "k-get")
            XCTAssertEqual(g.status, 200, where_)
            XCTAssertEqual(g.result?.mapValue("data")?.bytesAt("signature"), sd.bytesAt("signature"), where_)
        }
    }

    // MARK: - §6 keep repairs junk and leaves a genuine signature alone

    func testKeepRepairsJunkAndLeavesAGenuineSignatureAlone() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("repair")
        await hold(peer, t.entity)
        let p = pointer(y, t.hash)
        let junk = try Model.make(type: "system/signature", data: try sigData(t.hash, by: y, bytes: [UInt8](repeating: 0, count: 64)))
        await peer.store.bind(path: p, junk.entity)
        let sd = try sigData(t.hash, by: y)
        var r = try await keep(peer, sd, identity: peerData(y), rid: "k-rp1")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))"); XCTAssertEqual(stored(r), true, "junk is repaired")
        let genuineHash = try Model.make(type: "system/signature", data: sd).hash
        do { let h = await peer.store.hashAt(path: p); XCTAssertEqual(h, genuineHash) }
        r = try await keep(peer, sd, identity: peerData(y), rid: "k-rp2")
        XCTAssertEqual(r.status, 200); XCTAssertEqual(stored(r), false, "a verifying signature is already there")
        do { let h = await peer.store.hashAt(path: p); XCTAssertEqual(h, genuineHash, "unchanged") }
        // A DIFFERENT verifying entity there (a relabel of y's bytes — item 2: it IS y's signature
        // over t) is left alone too: no field is compared at the pointer.
        let relabelAtPointer = try Model.make(type: "system/signature", data: try sigData(t.hash, by: y, names: x.identityHash))
        await peer.store.bind(path: p, relabelAtPointer.entity)
        r = try await keep(peer, sd, identity: peerData(y), rid: "k-rp3")
        XCTAssertEqual(stored(r), false, "a relabel at the pointer verifies there")
        do { let h = await peer.store.hashAt(path: p); XCTAssertEqual(h, relabelAtPointer.hash) }
        // Control: a relabel SENT to keep → 400 (keep locates by the fields and verifies against
        // the signer and target they name). Signer rewritten (identity follows the field — x):
        await peer.store.bind(path: p, junk.entity)
        r = try await keep(peer, try sigData(t.hash, by: y, names: x.identityHash), identity: peerData(x), rid: "k-rl1")
        XCTAssertEqual(r.status, 400); XCTAssertEqual(r.code, "signature_unverified", "signer relabelled")
        // ...and target rewritten:
        let u = try target("u"); await hold(peer, u.entity)
        r = try await keep(peer, try sigData(t.hash, by: y, over: u.hash), identity: peerData(y), rid: "k-rl2")
        XCTAssertEqual(r.status, 400); XCTAssertEqual(r.code, "signature_unverified", "target relabelled")
        do { let h = await peer.store.hashAt(path: p); XCTAssertEqual(h, junk.hash, "nothing written by a refused keep") }
        do { let b = await peer.store.isBound(path: pointer(x, t.hash)); XCTAssertFalse(b) }
    }

    // MARK: - §6 keep is decided by the request, never by what the peer has met

    func testKeepAbsentIdentityIsInvalidParams() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("noid"); await hold(peer, t.entity)
            let r = try await keep(peer, try sigData(t.hash, by: y), identity: nil, rid: "k-ni")
            XCTAssertEqual(r.status, 400, where_); XCTAssertEqual(r.code, "invalid_params", where_)
            // The shape faults beside it: identity lacking a member, not a map; signature absent.
            for (i, bad) in [CBORValue.textMap([("public_key", .bytes(y.publicKey))]),
                             .textMap([("key_type", .text("ed25519"))]), .bytes(y.publicKey)].enumerated() {
                let rb = try await keep(peer, try sigData(t.hash, by: y), identity: bad, rid: "k-ni\(i)")
                XCTAssertEqual(rb.code, "invalid_params", "\(where_) shape \(i)")
            }
            let rs = try await keepRaw(peer, .textMap([("identity", peerData(y))]), rid: "k-ns")
            XCTAssertEqual(rs.code, "invalid_params", where_)
            let b = await peer.store.isBound(path: pointer(y, t.hash)); XCTAssertFalse(b, where_)
            // Control at the same peer: identity present → 200.
            let ok = try await keep(peer, try sigData(t.hash, by: y), identity: peerData(y), rid: "k-ni-ok")
            XCTAssertEqual(ok.status, 200, "\(where_) control (got \(ok.code ?? ""))")
        }
    }

    func testKeepWrongHashOrExtraMemberIdentityIsSignatureUnverified() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("wrongid"); await hold(peer, t.entity)
            let p = pointer(y, t.hash)
            let cases: [(String, CBORValue)] = [
                ("identity whose hash is not signer", peerData(x)),
                ("identity with a member beyond {public_key, key_type}",
                 peerData(y, extra: [("peer_id", .text(y.peerID))])),
                ("the same, an unknown member", peerData(y, extra: [("zz", .uint(1))])),
            ]
            for (i, (what, id)) in cases.enumerated() {
                let r = try await keep(peer, try sigData(t.hash, by: y), identity: id, rid: "k-wi\(i)")
                XCTAssertEqual(r.status, 400, "\(where_): \(what)")
                XCTAssertEqual(r.code, "signature_unverified", "\(where_): \(what)")
                let b = await peer.store.isBound(path: p); XCTAssertFalse(b, "\(where_): \(what): pointer unchanged")
            }
            let ok = try await keep(peer, try sigData(t.hash, by: y), identity: peerData(y), rid: "k-wi-ok")
            XCTAssertEqual(ok.status, 200, "\(where_) control")
        }
    }

    /// Over the wire — the one road with an `included` to read. x keeps its own signature over t
    /// at P, under a grant covering keep and get P: t carried only in the request is not held.
    /// BEFORE (until 2026-11-09, X-2): x kept y's signature with no `resource`, and the control
    /// held t at any path; now the control binds t AT P.
    func testKeepReadsNothingFromItsIncluded() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("onlyincluded-\(where_)")
            let sd = try sigData(t.hash, by: x)
            let sigEntity = try Model.make(type: "system/signature", data: sd)
            let p = "/" + local.peerID + "/test/held/" + Hex.encode(t.hash)
            let c = try cap([grant("system/signature", ["keep"], resources: ["*"]),
                             grant("system/tree", ["get"], resources: ["test/*"])])
            // The target (and the signature and identity) carried only in the keep's own included.
            let r = try await remoteKeep(peer, sd, cap: c, targets: [p], extra: [t, sigEntity], rid: "k-oi")
            XCTAssertEqual(r.status, 404, where_); XCTAssertEqual(r.code, "target_not_held", where_)
            let tHeld = await peer.store.getByHash(t.hash); XCTAssertNil(tHeld, "\(where_): target stored")
            let sHeld = await peer.store.getByHash(sigEntity.hash); XCTAssertNil(sHeld, "\(where_): signature stored")
            let b = await peer.store.isBound(path: pointer(x, t.hash)); XCTAssertFalse(b, where_)
            // Control: the same target bound at P first, then the same keep → 200.
            await hold(peer, t.entity)
            let ok = try await remoteKeep(peer, sd, cap: c, targets: [p], extra: [t, sigEntity], rid: "k-oi-ok")
            XCTAssertEqual(ok.status, 200, "\(where_) control (got \(ok.code ?? ""))")
            XCTAssertEqual(stored(ok), true, where_)
        }
    }

    // MARK: - §6 keep is authorized by the operation AND by get P (remote road)

    /// A remote caller's keep needs the keep grant over P (dispatch) and that it may `get` P
    /// (§6.2 0.8.3.32: "a `system/tree:get` of P by this caller would pass `check_caller_path`").
    /// BEFORE (until 2026-11-09, X-2): "a grant naming system/signature + keep, no path grant →
    /// 200" — keep was authorized by the operation alone, with y's signature and no resource.
    func testKeepIsAuthorizedByTheOperation() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("auth"); await hold(peer, t.entity)
        let p = "/" + local.peerID + "/test/held/" + Hex.encode(t.hash)
        let sd = try sigData(t.hash, by: x)
        // A grant over every signature path by tree:put, and the handler without the operation.
        let noKeep = try cap([grant("system/signature", ["get"], resources: ["*"]),
                              grant("system/tree", ["put"], resources: ["/*/system/signature/*"]),
                              grant("system/tree", ["get"], resources: ["test/*"])])
        var r = try await remoteKeep(peer, sd, cap: noKeep, targets: [p], rid: "k-a403")
        XCTAssertEqual(r.status, 403, "a grant not naming keep (got \(r.code ?? ""))")
        do { let b = await peer.store.isBound(path: pointer(x, t.hash)); XCTAssertFalse(b) }
        // The keep grant alone, over every path: no get P → 403 capability_denied.
        let keepOnly = try cap([grant("system/signature", ["keep"], resources: ["*"])])
        r = try await remoteKeep(peer, sd, cap: keepOnly, targets: [p], rid: "k-a403g")
        XCTAssertEqual(r.status, 403, "keep alone, no get P (got \(r.code ?? ""))")
        XCTAssertEqual(r.code, "capability_denied")
        do { let b = await peer.store.isBound(path: pointer(x, t.hash)); XCTAssertFalse(b) }
        // keep + get P → 200.
        let both = try cap([grant("system/signature", ["keep"], resources: ["*"]),
                            grant("system/tree", ["get"], resources: [p])])
        r = try await remoteKeep(peer, sd, cap: both, targets: [p], rid: "k-a200")
        XCTAssertEqual(r.status, 200, "keep + get P (got \(r.code ?? ""))")
        XCTAssertEqual(stored(r), true)
    }

    // MARK: - item 7a — algorithm

    func testNoAlgorithmEmittedAndALeftoverIsIgnored() async throws {
        let sig = try local.signatureEntity(target: [0x00] + [UInt8](repeating: 7, count: 32))
        XCTAssertNil(sig.entity.data.mapValue("algorithm"), "the peer never emits algorithm")
        let def = TypeRegistry.allTypes.first { $0.name == "system/signature" }
        XCTAssertEqual(Set(def?.fields.map { $0.0 } ?? []), ["signature", "signer", "target"], "removed from the type")
        // keep of a signature carrying a leftover algorithm (any value) → verified the same.
        let peer = try await Peer(seed: localSeed)
        for (i, alg) in ["ed25519", "ed448", ""].enumerated() {
            let t = try target("alg\(i)"); await hold(peer, t.entity)
            let r = try await keep(peer, try sigData(t.hash, by: y, algorithm: alg), identity: peerData(y), rid: "k-al\(i)")
            XCTAssertEqual(r.status, 200, "algorithm \(alg) ignored (got \(r.code ?? ""))")
        }
    }

    // MARK: - §6 exact strict set — the ed25519-strict corpus through the ONE verification entry point

    struct StrictVector: Decodable {
        let name: String, public_key: String, message: String, signature: String, expect: String
    }
    struct StrictCorpus: Decodable { let corpus: String; let vectors: [StrictVector] }

    func testEd25519StrictCorpus() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json")
        let corpus = try JSONDecoder().decode(StrictCorpus.self, from: try Data(contentsOf: url))
        XCTAssertEqual(corpus.corpus, "ed25519-strict")
        XCTAssertEqual(corpus.vectors.count, 11, "the corpus is 11 vectors")
        var verdicts: [String] = []
        for v in corpus.vectors {
            let pk = try XCTUnwrap(SignatureMathTests.unhex(v.public_key)), m = try XCTUnwrap(SignatureMathTests.unhex(v.message))
            let s = try XCTUnwrap(SignatureMathTests.unhex(v.signature))
            let got = Signing.verify(publicKey: pk, message: m, signature: s) ? "accept" : "refuse"
            verdicts.append("\(v.name)=\(got)")
            XCTAssertEqual(got, v.expect, v.name)
        }
        print("ed25519-strict verdicts: " + verdicts.joined(separator: " "))
        XCTAssertTrue(verdicts.contains("mixed_order_A_k_multiple_of_8=accept"))
    }

    /// MEASURED, not assumed: swift-crypto 3.14.0's `isValidSignature` ALONE (BoringSSL's
    /// `ED25519_verify` on Linux), per vector — what the explicit pre-checks in `Signing.verify`
    /// have to add. Pinned so a library bump that changes it is seen. Measured 2026-10-25: the
    /// library alone is too LENIENT on exactly four vectors — small_order_R, small_order_A,
    /// identity_A_and_R_S0 and noncanonical_A (it reduces y mod p and has no small-order test) —
    /// and agrees with the corpus on the other seven (it refuses S ≥ L, and its R comparison is
    /// byte-wise against a canonical re-encoding, so a non-canonical R never matches).
    func testLibraryAloneVerdictsMeasured() throws {
        let url = URL(fileURLWithPath: #filePath).deletingLastPathComponent().deletingLastPathComponent()
            .deletingLastPathComponent().deletingLastPathComponent()
            .appendingPathComponent("shared/test-vectors/ed25519-strict/ed25519-strict-vectors.json")
        let corpus = try JSONDecoder().decode(StrictCorpus.self, from: try Data(contentsOf: url))
        var lib: [String: String] = [:]
        for v in corpus.vectors {
            let pk = try XCTUnwrap(SignatureMathTests.unhex(v.public_key)), m = try XCTUnwrap(SignatureMathTests.unhex(v.message))
            let s = try XCTUnwrap(SignatureMathTests.unhex(v.signature))
            let ok = (try? Curve25519.Signing.PublicKey(rawRepresentation: pk))?.isValidSignature(Data(s), for: Data(m)) ?? false
            lib[v.name] = ok ? "accept" : "refuse"
        }
        print("ed25519-strict LIBRARY-ALONE verdicts: " + corpus.vectors.map { "\($0.name)=\(lib[$0.name]!)" }.joined(separator: " "))
        let lenient: Set<String> = ["small_order_R", "small_order_A", "identity_A_and_R_S0", "noncanonical_A"]
        for v in corpus.vectors {
            XCTAssertEqual(lib[v.name], lenient.contains(v.name) ? "accept" : v.expect, "library alone: \(v.name)")
        }
    }

    /// The pre-checks alone, so a library that happens to refuse a case cannot hide a missing one.
    func testStrictPreChecksByteLevel() {
        let p = Ed25519Strict.p, one = Ed25519Strict.one
        XCTAssertFalse(Ed25519Strict.isCanonical(p), "y = p")
        var pPlus1 = p; pPlus1[0] = 0xee
        XCTAssertFalse(Ed25519Strict.isCanonical(pPlus1), "y = p + 1")
        var oneSigned = one; oneSigned[31] |= 0x80
        XCTAssertFalse(Ed25519Strict.isCanonical(oneSigned), "x = 0 with the sign bit")
        var pm1Signed = Ed25519Strict.pMinus1; pm1Signed[31] |= 0x80
        XCTAssertFalse(Ed25519Strict.isCanonical(pm1Signed), "x = 0 (y = −1) with the sign bit")
        XCTAssertTrue(Ed25519Strict.isCanonical(one)); XCTAssertTrue(Ed25519Strict.isCanonical(Ed25519Strict.pMinus1))
        XCTAssertTrue(Ed25519Strict.isCanonical(local.publicKey), "control: a real key")
        for (name, e) in [("identity", one), ("order 2", Ed25519Strict.pMinus1), ("order 4", Ed25519Strict.zero),
                          ("order 8", Ed25519Strict.y8a), ("order 8′", Ed25519Strict.y8b)] {
            XCTAssertTrue(Ed25519Strict.isSmallOrder(e), name)
            var signed = e; signed[31] |= 0x80
            XCTAssertTrue(Ed25519Strict.isSmallOrder(signed), name + " (sign bit)")
        }
        XCTAssertFalse(Ed25519Strict.isSmallOrder(local.publicKey), "control: a real key")
        XCTAssertFalse(Ed25519Strict.scalarBelowOrder(Ed25519Strict.order), "S = L")
        var lMinus1 = Ed25519Strict.order; lMinus1[0] -= 1
        XCTAssertTrue(Ed25519Strict.scalarBelowOrder(lMinus1), "S = L − 1")
    }

    // MARK: - C DRAFTs 6 and 7 (2026-10-26)

    /// §6 "Held is visible retention": t bound at a path, the binding removed, then keep of a
    /// genuine signature over t → 404 target_not_held, though t is still in the content store
    /// (§6.3: removal leaves the entity there). Control: t bound at a second path → 200.
    /// PLANT: `Store.held` reading the content store.
    func testKeepHeldIsVisibleRetention() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("held-visible")
        let a = "/" + local.peerID + "/test/held-a/" + Hex.encode(t.hash)
        let b = "/" + local.peerID + "/test/held-b/" + Hex.encode(t.hash)
        await peer.store.bind(path: a, t.entity)
        await peer.store.unbind(path: a)
        let inStore = await peer.store.getByHash(t.hash)
        XCTAssertNotNil(inStore, "ANTECEDENT: removal left t in the content store")
        let sd = try sigData(t.hash, by: y)
        var r = try await keep(peer, sd, identity: peerData(y), rid: "k-hv1")
        XCTAssertEqual(r.status, 404, "keep after t's only binding was removed (got \(r.code ?? ""))")
        XCTAssertEqual(r.code, "target_not_held")
        do { let bd = await peer.store.isBound(path: pointer(y, t.hash)); XCTAssertFalse(bd, "nothing stored") }
        await peer.store.bind(path: a, t.entity)
        await peer.store.bind(path: b, t.entity)
        await peer.store.unbind(path: a)
        r = try await keep(peer, sd, identity: peerData(y), rid: "k-hv2")
        XCTAssertEqual(r.status, 200, "control: t still bound at a second path (got \(r.code ?? ""))")
        XCTAssertEqual(stored(r), true)
    }

    /// C DRAFT 6 (§1.5): an identity whose key_type this peer cannot verify → 400
    /// unsupported_key_type, after step b (the identity is the signer's) and before the math.
    /// This peer verifies Ed25519 only. BEFORE (DRAFT 5): 400 signature_unverified.
    /// PLANT: answer signature_unverified at step c.
    func testKeepUnverifiableKeyTypeIsUnsupportedKeyType() async throws {
        for (where_, peer) in try await peers() {
            let t = try target("kt-\(where_)"); await hold(peer, t.entity)
            let sb = try y.sign(contentHash: t.hash)
            for kt in ["ml-dsa-65", "slh-dsa-sha2-128s", "ed448", "x-unknown"] {
                let id = CBORValue.textMap([("public_key", .bytes(y.publicKey)), ("key_type", .text(kt))])
                let idHash = try Model.make(type: "system/peer", data: id).hash
                let sd = CBORValue.textMap([("target", .bytes(t.hash)), ("signer", .bytes(idHash)), ("signature", .bytes(sb))])
                let r = try await keep(peer, sd, identity: id, rid: "k-kt-\(kt)")
                XCTAssertEqual(r.status, 400, "\(where_): key_type \(kt)")
                XCTAssertEqual(r.code, "unsupported_key_type", "\(where_): key_type \(kt)")
                // Step b still precedes it: the same identity under a signer it does not hash to.
                let wrong = CBORValue.textMap([("target", .bytes(t.hash)), ("signer", .bytes(y.identityHash)), ("signature", .bytes(sb))])
                let rb = try await keep(peer, wrong, identity: id, rid: "k-kt-b-\(kt)")
                XCTAssertEqual(rb.code, "signature_unverified", "\(where_): \(kt) identity not the signer's")
            }
            let ok = try await keep(peer, try sigData(t.hash, by: y), identity: peerData(y), rid: "k-kt-ok")
            XCTAssertEqual(ok.status, 200, "\(where_) control: ed25519 (got \(ok.code ?? ""))")
        }
    }

    /// §6.3: "When `entity` is absent or null: removes the binding at the path. The entity remains
    /// in the content store." 200 and a `system/hash` ZERO_HASH (0.8.4.20 §6.3, -M; `system/tree/
    /// put-result {removed: true}` until 2026-12-22); an unbound path → 404 not_found.
    /// PLANT: the pre-2026-10-26 refusal.
    func testTreePutWithoutEntityRemovesTheBinding() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("tree-remove")
        let path = "/" + local.peerID + "/test/remove/" + Hex.encode(t.hash)
        await peer.store.bind(path: path, t.entity)
        let putCap = try cap([grant("system/tree", ["put"], resources: [path])])
        for (name, data) in [("absent", CBORValue.textMap([])), ("null", .textMap([("entity", .null)]))] {
            let params = try Model.make(type: "system/tree/put-request", data: data)
            var r = try await dispatch(peer, uri: "system/tree", op: "put", params: params, cap: putCap,
                                       targets: [path], rid: "tr-\(name)")
            XCTAssertEqual(r.status, 200, "remove with entity \(name) (got \(r.code ?? ""))")
            XCTAssertEqual(r.result?.mapValue("type")?.textValue, "system/hash", name)
            XCTAssertEqual(r.result?.mapValue("data")?.bytesValue, [UInt8](repeating: 0, count: 33), name)
            let b = await peer.store.isBound(path: path); XCTAssertFalse(b, "entity \(name): the binding is still there")
            let kept = await peer.store.getByHash(t.hash); XCTAssertNotNil(kept, "entity \(name): t left the content store")
            r = try await dispatch(peer, uri: "system/tree", op: "put", params: params, cap: putCap,
                                   targets: [path], rid: "tr-\(name)-2")
            XCTAssertEqual(r.status, 404, "remove of an unbound path, entity \(name)")
            XCTAssertEqual(r.code, "not_found", name)
            await peer.store.bind(path: path, t.entity)
        }
    }
}
