// SignatureMathTests.swift — PROPOSAL-POST-0.8.3.30-C-A-SIGNATURE-MEANS-WHAT-ITS-MATH-SAYS-AND-THE-
// INVARIANT-POINTER-IS-WHERE-YOU-LOOK, DRAFT 2, brought to DRAFT 5 (2026-10-25: no field is compared
// at a pointer, so a relabel is the signer's signature; `algorithm` removed), built ahead of its fold.
// `keep` and the exact strict set are SignatureKeepTests. Its §6 rows
// that are observable in-process, each refused input beside an admitted control:
//
//   §6 Strictness            a request signed with S + L → 401; the same request with S → admitted
//   §6 Not found ≠ unsigned  junk at the peer's pointer is returned by `get`, fails the read recipe,
//                            and a request carrying the genuine one succeeds; a relabel there IS found
//   §6 No write rule         a put of ANY entity at `/{p}/system/signature/{hex(t)}` under a
//                            covering capability → 200 and bound; a non-covering one → 403
//   §6 Carrying persists     N verifying signatures over the put entity, each by a fresh key → 200,
//      nothing               no signature and no identity stored; control: the caller's own
//                            signature written at its pointer under a covering capability is stored
//   §6 algorithm is ignored  a capability signature carried with `algorithm` rewritten, and absent →
//                            verified the same; the same for a signed response
//   §2 item 5a               the peer's own grant / seed signature replaced at its pointer → the
//                            reader fails closed; the genuine signature restored → admitted again
//   §2 item 5                unregister removes no signature
//
// RETIRED here (C §6 *Retired*): every row that asserted `400 signature_path_conflict`, a held
// pointer, "a verified binding is never displaced", or that a carried signature is bound by the
// operation that carries it (S-10's K-34 binding half). They stood in SignatureSlotTests.swift
// (deleted 2026-10-25) and in Rev11Tests' D8 row (inverted: it now asserts nothing is bound).
//
// Every wire row is driven through `dispatch` on an established connection.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class SignatureMathTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    func pointer(_ signer: Identity, _ target: [UInt8]) -> String {
        "/" + signer.peerID + "/system/signature/" + Hex.encode(target)
    }

    func target(_ tag: String) throws -> BuiltEntity {
        try Model.make(type: "primitive/any", fields: [("c30", .text(tag))])
    }

    /// A `system/signature` over `target` naming `signer`. No `algorithm` member unless a test
    /// asks for a leftover one (DRAFT 5 item 7a removed it).
    func sig(_ target: [UInt8], signer: Identity, names: [UInt8]? = nil, bytes: [UInt8]? = nil,
             algorithm: String? = nil) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("target", .bytes(target)), ("signer", .bytes(names ?? signer.identityHash))]
        if let a = algorithm { f.append(("algorithm", .text(a))) }
        let b = try bytes ?? signer.sign(contentHash: target)
        f.append(("signature", .bytes(b)))
        return try Model.make(type: "system/signature", fields: f)
    }

    static func unhex(_ s: String) -> [UInt8]? {
        let c = Array(s.utf8)
        guard c.count % 2 == 0 else { return nil }
        return stride(from: 0, to: c.count, by: 2).compactMap { UInt8(String(decoding: c[$0..<$0 + 2], as: UTF8.self), radix: 16) }
    }

    /// RFC 8032's group order L, little-endian.
    static let order: [UInt8] = [
        0xed, 0xd3, 0xf5, 0x5c, 0x1a, 0x63, 0x12, 0x58, 0xd6, 0x9c, 0xf7, 0xa2, 0xde, 0xf9, 0xde, 0x14,
        0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x10,
    ]

    /// `R ‖ (S + L)`: the same signature with L added to its scalar — anyone can compute it from
    /// public bytes, and a lenient verifier (one that reduces S mod L) accepts it (F175).
    static func plusL(_ sig: [UInt8]) -> [UInt8] {
        var out = Array(sig[0..<32])
        var carry = 0
        for i in 0..<32 {
            let v = Int(sig[32 + i]) + Int(order[i]) + carry
            out.append(UInt8(v & 0xFF)); carry = v >> 8
        }
        return out
    }

    /// local → grantee: tree put and get under `resources`.
    func cap(to grantee: Identity, resources: [String]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("put"), .text("get")]))])),
                ("resources", .textMap([("include", .array(resources.map { .text($0) }))])),
            ])])),
            ("created_at", .uint(now - 10_000)),
        ])
    }

    /// Every signature pointer of x, y and the local peer, and one data subtree.
    func covering() throws -> BuiltEntity {
        try cap(to: x, resources: [
            "/" + x.peerID + "/system/signature/*", "/" + y.peerID + "/system/signature/*",
            "/" + local.peerID + "/system/signature/*", "/" + local.peerID + "/c30/*",
        ])
    }

    struct Answer { let status: UInt64?; let code: String?; let result: CBORValue? }

    /// A tree operation as x on its established connection. `capSig` replaces the carried
    /// capability signature; `ownSig` rewrites the request's own signature bytes.
    func call(_ peer: Peer, _ op: String, at path: String, entity: BuiltEntity? = nil, cap c: BuiltEntity? = nil,
              capSig: BuiltEntity? = nil, ownSig: (([UInt8]) -> [UInt8])? = nil, rid: String,
              extra: [BuiltEntity] = []) async throws -> Answer {
        let c = try c ?? covering()
        let params: BuiltEntity
        if let e = entity {
            params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(e.bytes))])
        } else {
            params = try Model.emptyParams()
        }
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: op,
                                         params: params, author: x.identityHash, capability: c.hash,
                                         resourceTargets: [path], audience: local.peerID)
        var own = try x.signatureEntity(target: exec.hash)
        if let f = ownSig {
            own = try sig(exec.hash, signer: x, bytes: f(try XCTUnwrap(own.entity.data.bytesAt("signature"))))
        }
        let inc = [own, x.peerEntity, local.peerEntity, c, try capSig ?? local.signatureEntity(target: c.hash)] + extra
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 7, as: x).response
        let r = resp.entity.data.mapValue("result")
        return Answer(status: resp.entity.data.uintAt("status"), code: r?.mapValue("data")?.textAt("code"), result: r)
    }

    func put(_ peer: Peer, _ e: BuiltEntity, at path: String, rid: String, cap c: BuiltEntity? = nil,
             extra: [BuiltEntity] = []) async throws -> Answer {
        try await call(peer, "put", at: path, entity: e, cap: c, rid: rid, extra: extra)
    }

    // MARK: - §6 No write rule

    /// Every input the deleted write rule refused is an ordinary write: junk at an empty
    /// pointer, the genuine signature, junk over it (nothing is permanent), a second verifying
    /// entity, a stranger's signature at x's pointer, a signature over t′ at t's pointer, and a
    /// non-signature. Each → 200, and the pointer holds what was last written.
    /// BEFORE (S-10 / D-17): each refused input was 400 `signature_path_conflict`.
    func testNoWriteRuleCoveringCapabilityStoresWhatever() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("wire"), u = try target("other")
        let p = pointer(x, t.hash)
        let junk = try sig(t.hash, signer: x, bytes: [UInt8](repeating: 0, count: 64))
        let genuine = try sig(t.hash, signer: x)
        let noAlg = try sig(t.hash, signer: x, algorithm: "ed25519")  // a leftover member: a second verifying entity
        let cases: [(String, BuiltEntity)] = [
            ("junk at an empty pointer", junk), ("the genuine signature", genuine),
            ("junk over the genuine one", junk), ("another verifying entity", noAlg),
            ("a stranger's verifying signature", try sig(t.hash, signer: y)),
            ("a signature over t′", try sig(u.hash, signer: x)),
            ("a non-signature", try Model.make(type: "primitive/string", data: .text("x"))),
        ]
        for (i, (what, e)) in cases.enumerated() {
            let r = try await put(peer, e, at: p, rid: "c30-nw\(i)")
            XCTAssertEqual(r.status, 200, "\(what): an ordinary write (got \(r.code ?? ""))")
            let held = await peer.store.hashAt(path: p)
            XCTAssertEqual(held, e.hash, "\(what): the pointer holds what was written")
        }
        XCTAssertNotEqual(try sig(t.hash, signer: y).hash, genuine.hash)
        // Nothing relocated: the stranger's signature is not at y's own pointer.
        let atY = await peer.store.isBound(path: pointer(y, t.hash))
        XCTAssertFalse(atY, "a write that names a path is never relocated")
    }

    /// Control: a caller whose capability does not cover the pointer → 403, nothing written.
    func testNoWriteRuleNonCoveringCapabilityIs403() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("nc")
        let narrow = try cap(to: x, resources: ["/" + local.peerID + "/c30/*"])
        let r = try await put(peer, try sig(t.hash, signer: x), at: pointer(x, t.hash), rid: "c30-nc", cap: narrow)
        XCTAssertEqual(r.status, 403, "a write the caller's capability does not cover (got \(r.code ?? ""))")
        let bound = await peer.store.isBound(path: pointer(x, t.hash))
        XCTAssertFalse(bound)
        let ok = try await put(peer, try sig(t.hash, signer: x), at: pointer(x, t.hash), rid: "c30-nc-ok")
        XCTAssertEqual(ok.status, 200, "control: the same write under a covering capability (got \(ok.code ?? ""))")
    }

    // MARK: - §6 Carrying persists nothing

    /// N verifying signatures over the put entity, each by a fresh key with its `system/peer`
    /// carried → 200, and afterwards no signature and no identity from `included` is stored.
    /// BEFORE (0.8.3.26 §6.5 first bullet, rev-11 D8): every one was bound at its pointer, with
    /// its signer's `system/peer` — one signature and one identity per key, per request.
    func testCarryingPersistsNothingFreshKeys() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("carried")
        var carried: [BuiltEntity] = []
        var keys: [Identity] = []
        for i in 0..<8 {
            let k = try Identity(seed: [UInt8](repeating: UInt8(0x40 + i), count: 32))
            keys.append(k)
            carried += [k.peerEntity, try sig(t.hash, signer: k)]
        }
        let r = try await put(peer, t, at: "/" + local.peerID + "/c30/t", rid: "c30-cp", extra: carried)
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let boundT = await peer.store.hashAt(path: "/" + local.peerID + "/c30/t")
        XCTAssertEqual(boundT, t.hash, "antecedent: the put bound its entity")
        for e in carried {
            let held = await peer.store.getByHash(e.hash)
            XCTAssertNil(held, "\(e.entity.type) from included was stored")
        }
        for k in keys {
            let bound = await peer.store.isBound(path: pointer(k, t.hash))
            XCTAssertFalse(bound, "a carried signature was bound at its pointer")
        }
        let tops = await peer.store.listing(prefix: "/").map(\.segment)
        XCTAssertEqual(tops, [local.peerID], "nothing was written under any carried signer's namespace")
    }

    /// Control: the same put with the caller's own signature WRITTEN by the caller at its
    /// pointer, under a capability covering that path, stores it — the party that needs a
    /// signature later keeps it as its own effect (§6.5 *Who keeps a signature*).
    func testCarryingPersistsNothingControlCallerWritesItsOwn() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("kept")
        let mine = try sig(t.hash, signer: x)
        var r = try await put(peer, t, at: "/" + local.peerID + "/c30/t", rid: "c30-kc1", extra: [mine])
        XCTAssertEqual(r.status, 200)
        do { let v = await peer.store.getByHash(mine.hash); XCTAssertNil(v, "carried: not stored") }
        r = try await put(peer, mine, at: pointer(x, t.hash), rid: "c30-kc2")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let held = await peer.store.hashAt(path: pointer(x, t.hash))
        XCTAssertEqual(held, mine.hash, "written at its pointer: stored")
        let found = await peer.store.signatureFoundAtPointer(signer: x.peerEntity.entity, target: t.hash)
        XCTAssertTrue(found, "and a reader that knows x's key finds it by §3.5's read recipe")
    }

    // MARK: - §6 algorithm is ignored

    /// A request whose capability's signature is carried with `algorithm` rewritten to another
    /// value, and separately absent → verified the same as the original. BEFORE: no check on
    /// this path read `algorithm`, but the slot rule and the §4.6 proof check did (deleted).
    func testAlgorithmIgnoredOnTheCarriedCapabilitySignature() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try covering()
        let p = "/" + local.peerID + "/c30/alg"
        let e = try target("alg")
        var r = try await put(peer, e, at: p, rid: "c30-a0")
        XCTAssertEqual(r.status, 200, "precondition")
        for (what, alg) in [("original", Optional("ed25519")), ("rewritten", "ed448"), ("rewritten", "system/peer"),
                            ("absent", nil)] {
            let capSig = try sig(c.hash, signer: local, algorithm: alg)
            r = try await call(peer, "get", at: p, cap: c, capSig: capSig, rid: "c30-a-\(alg ?? "none")")
            XCTAssertEqual(r.status, 200, "algorithm \(what) (\(alg ?? "—")): verified (got \(r.code ?? ""))")
        }
    }

    /// The same for a signed response (§6.5's EXECUTE_RESPONSE arm, `Wire.responseSigned`, the
    /// caller's half on every outbound and client path).
    func testAlgorithmIgnoredOnASignedResponse() throws {
        let root = try Model.make(type: "system/protocol/execute-response", fields: [("status", .uint(200))])
        for alg in [Optional("ed25519"), "ed448", "", nil] {
            let s = try sig(root.hash, signer: local, algorithm: alg)
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root, included: [s, local.peerEntity]))
            XCTAssertTrue(Wire.responseSigned(env, signerHash: local.identityHash, publicKey: local.publicKey),
                          "algorithm \(alg ?? "absent"): the response signature verifies")
        }
        let bad = try sig(root.hash, signer: local, bytes: [UInt8](repeating: 1, count: 64))
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: root, included: [bad]))
        XCTAssertFalse(Wire.responseSigned(env, signerHash: local.identityHash, publicKey: local.publicKey), "control")
    }

    // MARK: - §6 Strictness (§7.3 as amended, RFC 8032 §5.1.7)

    /// A request signed with S + L → 401. Control: the same request with S → admitted.
    func testStrictVerificationRequestSignedWithSPlusLIs401() async throws {
        let peer = try await Peer(seed: localSeed)
        let p = "/" + local.peerID + "/c30/strict"
        var sawTopBitsClear = false
        let r = try await call(peer, "put", at: p, entity: try target("strict"), ownSig: { s in
            let m = SignatureMathTests.plusL(s)
            sawTopBitsClear = (m[63] & 0xE0) == 0
            return m
        }, rid: "c30-sl")
        XCTAssertTrue(sawTopBitsClear, "S + L must clear RFC 8032's top-3-bits test, so the S < L check is what refuses it")
        XCTAssertEqual(r.status, 401, "S + L is refused (got \(r.status.map(String.init) ?? "nil") \(r.code ?? ""))")
        let ok = try await call(peer, "put", at: p, entity: try target("strict"), rid: "c30-s")
        XCTAssertEqual(ok.status, 200, "control: the same request with S (got \(ok.code ?? ""))")
    }

    /// The verifier itself: swift-crypto 3.14.0's `Curve25519.Signing.PublicKey.isValidSignature`
    /// is BoringSSL's `ED25519_verify` on Linux, which refuses S ≥ L (curve25519.cc, "RFC 8032
    /// §5.1.7 requires that s be in the range [0, order)"). Several messages, so a test that
    /// passes only because one S happened to overflow 2^253 cannot pass.
    func testStrictVerificationSigningVerifyRefusesSPlusL() throws {
        var strictRows = 0
        for i in 0..<16 {
            let m = [UInt8](repeating: UInt8(i), count: 33)
            let s = try local.sign(contentHash: m)
            XCTAssertTrue(Signing.verify(publicKey: local.publicKey, message: m, signature: s), "control \(i)")
            let sl = SignatureMathTests.plusL(s)
            if sl[63] & 0xE0 == 0 { strictRows += 1 }
            XCTAssertFalse(Signing.verify(publicKey: local.publicKey, message: m, signature: sl), "S + L verified (\(i))")
        }
        XCTAssertGreaterThan(strictRows, 0, "no row reached the S < L check")
    }

    // MARK: - §6 Not found is not unsigned; a relabel is the signer's signature (F173)

    /// DRAFT 5 §6 *Not found is not unsigned*: junk at the local pointer for the capability's
    /// hash, and the genuine signature carried in `included` → the operation that needed it
    /// succeeds; the read recipe at the pointer says *not found here*. Then *a relabel is the
    /// signer's signature* (§2 item 2, in-process: no core operation reads a pointer on a caller's
    /// behalf): the genuine bytes with `signer` rewritten to x, at the local pointer, ARE found.
    /// BEFORE (DRAFT 2): the relabel was *not found* (signer comparison).
    func testNotFoundIsNotUnsigned() async throws {
        let peer = try await Peer(seed: localSeed)
        let c = try covering()
        let genuine = try local.signatureEntity(target: c.hash)
        let gb = try XCTUnwrap(genuine.entity.data.bytesAt("signature"))
        let junk = try sig(c.hash, signer: local, bytes: [UInt8](repeating: 0, count: 64))
        let p = pointer(local, c.hash)
        var r = try await put(peer, junk, at: p, rid: "c30-nf1")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        var found = await peer.store.signatureFoundAtPointer(signer: local.peerEntity.entity, target: c.hash)
        XCTAssertFalse(found, "control: junk alone → not found here")
        // The get's capability chain needs the local signature over `c`: it is carried genuine in
        // `included` (call's default), and the junk at the pointer does not stop it.
        r = try await call(peer, "get", at: p, rid: "c30-nf2")
        XCTAssertEqual(r.status, 200, "the operation that needed the genuine signature succeeds")
        let got = try XCTUnwrap(r.result.map { Entity(type: $0.mapValue("type")?.textValue ?? "", data: $0.mapValue("data") ?? .null) })
        XCTAssertEqual(got.data.bytesAt("signature"), [UInt8](repeating: 0, count: 64), "the peer returns what it holds")
        // A relabel at the pointer: the signer's signature (no field compared).
        for (i, relabel) in [try sig(c.hash, signer: local, names: x.identityHash, bytes: gb),
                             try sig(x.identityHash, signer: local, bytes: gb)].enumerated() {
            r = try await put(peer, relabel, at: p, rid: "c30-nf-rl\(i)")
            XCTAssertEqual(r.status, 200)
            found = await peer.store.signatureFoundAtPointer(signer: local.peerEntity.entity, target: c.hash)
            XCTAssertTrue(found, "relabel \(i) (\(i == 0 ? "signer" : "target") rewritten) is the local signature over c")
        }
    }

    // MARK: - §2 item 5a — the peer's own grant and seed signatures fail closed

    /// `system/capability:revoke` of `token` as x, under a capability covering exactly that
    /// (handler, operation, the marker subtree). No `resource` on the EXECUTE.
    func revokeAsX(_ peer: Peer, _ token: [UInt8], rid: String) async throws -> Answer {
        let c = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/capability")]))])),
                ("operations", .textMap([("include", .array([.text("revoke")]))])),
                ("resources", .textMap([("include", .array([.text("system/capability/revocations/*")]))])),
            ])])),
            ("created_at", .uint(now - 10_000)),
        ])
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(token))])
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/capability", operation: "revoke",
                                         params: params, author: x.identityHash, capability: c.hash, audience: local.peerID)
        let inc = [try x.signatureEntity(target: exec.hash), x.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 7, as: x).response
        let r = resp.entity.data.mapValue("result")
        return Answer(status: resp.entity.data.uintAt("status"), code: r?.mapValue("data")?.textAt("code"), result: r)
    }

    /// A party granted a write over the local `system/signature/` replaces the signature over
    /// `system/capability`'s own grant: the handler then fails closed (403 `permission_denied`).
    /// It cannot make the grant verify: a relabel and junk both fail. Writing the genuine
    /// signature back restores it.
    /// (M1 alignment A3, 2026-12-07: re-pointed from `system/tree`, which declares only
    /// `max_scope` and so holds no grant to tamper with — §6.2 0.8.3.27/0.8.3.29.)
    func testOwnGrantSignatureReplacedFailsClosed() async throws {
        let peer = try await Peer(seed: localSeed)
        let grant = await peer.store.getAt(path: Capability.grantPath(localPeerID: local.peerID, pattern: "system/capability"))
        let g = try XCTUnwrap(grant?.contentHash)
        let p = pointer(local, g)
        let genuine = try local.signatureEntity(target: g)
        var n: UInt8 = 0
        func token() -> [UInt8] { n += 1; return [0x01] + [UInt8](repeating: n, count: 32) }
        var r = try await revokeAsX(peer, token(), rid: "c30-og0")
        XCTAssertEqual(r.status, 200, "antecedent (got \(r.code ?? ""))")
        // Junk, and a genuine local signature over ANOTHER hash (its bytes do not verify over g).
        // BEFORE (DRAFT 2) the second was a relabel of the genuine one, which DRAFT 5 item 2 makes
        // the peer's signature — asserted admitted below.
        let elsewhere = try local.signatureEntity(target: try target("elsewhere").hash)
        for (i, bad) in [try sig(g, signer: local, bytes: [UInt8](repeating: 0, count: 64)),
                         try sig(g, signer: local, bytes: try XCTUnwrap(elsewhere.entity.data.bytesAt("signature")))].enumerated() {
            r = try await put(peer, bad, at: p, rid: "c30-og\(i + 1)")
            XCTAssertEqual(r.status, 200, "the replacing write is an ordinary write")
            r = try await revokeAsX(peer, token(), rid: "c30-og-rv\(i)")
            XCTAssertEqual(r.status, 403); XCTAssertEqual(r.code, "permission_denied", "the own grant fails closed")
            await peer.store.bind(path: p, genuine.entity)
            r = try await revokeAsX(peer, token(), rid: "c30-og-ok\(i)")
            XCTAssertEqual(r.status, 200, "control: the genuine signature back → served (got \(r.code ?? ""))")
        }
        // A leftover `algorithm` is ignored here too.
        await peer.store.bind(path: p, try sig(g, signer: local, algorithm: "ed448").entity)
        r = try await revokeAsX(peer, token(), rid: "c30-og-alg")
        XCTAssertEqual(r.status, 200, "the own-grant check does not read algorithm (got \(r.code ?? ""))")
        // DRAFT 5 item 2: a relabel of the genuine signature (signer rewritten to x) IS the peer's.
        await peer.store.bind(path: p, try sig(g, signer: local, names: x.identityHash,
                                               bytes: try XCTUnwrap(genuine.entity.data.bytesAt("signature"))).entity)
        r = try await revokeAsX(peer, token(), rid: "c30-og-relabel")
        XCTAssertEqual(r.status, 200, "a relabel is the peer's signature over its grant (got \(r.code ?? ""))")
    }

    /// §6.9a.1: the dispatcher verifies a detached-signature seed capability's signature at
    /// `system/signature/{cap_hash}` before treating it as authoritative. Replaced → the entry
    /// still matches and grants nothing (fail closed, never a fallback); restored → it grants.
    func testSeedCapabilitySignatureReplacedFailsClosed() async throws {
        let extra = SeedGrant(handlers: ["system/tree"], resources: ["/*/c30/*"], operations: ["get"])
        let peer = try await Peer(seed: localSeed, seedPolicy: .of([
            SeedEntry(grantee: "default", grants: SeedPolicy.discoveryFloor + [extra], ttlMs: nil)]))
        let held = await peer.store.getAt(path: "/" + local.peerID + "/system/capability/policy/default")
        let entry = try XCTUnwrap(held)
        let eh = try XCTUnwrap(entry.contentHash)
        func grants(_ conn: Int) async throws -> Int? {
            let ar = try await peer.authenticateSession(conn, as: y)
            return ar.included.first(where: { $0.entity.type == "system/capability/token" })?.entity.data.arrayAt("grants")?.count
        }
        let floor = SeedPolicy.discoveryFloor.count
        let live = try await grants(401)
        XCTAssertGreaterThan(live ?? 0, floor, "antecedent: the seed entry contributes its extra grant")
        let genuine = try local.signatureEntity(target: eh)
        await peer.store.bind(path: pointer(local, eh),
                              try sig(eh, signer: local, bytes: [UInt8](repeating: 0, count: 64)).entity)
        let dead = try await grants(402)
        XCTAssertEqual(dead, floor, "the seed cap's signature is not found at its pointer: it grants nothing")
        await peer.store.bind(path: pointer(local, eh), try sig(eh, signer: local, algorithm: "ed448").entity)
        let back = try await grants(403)
        XCTAssertEqual(back, live, "control: the genuine signature (a leftover algorithm, ignored) restores it")
        // DRAFT 5 item 2: a relabel (signer rewritten to y) is the peer's signature — it grants.
        // BEFORE (DRAFT 2): the relabel was the "dead" case above.
        await peer.store.bind(path: pointer(local, eh),
                              try sig(eh, signer: local, names: y.identityHash,
                                      bytes: try XCTUnwrap(genuine.entity.data.bytesAt("signature"))).entity)
        let relabel = try await grants(404)
        XCTAssertEqual(relabel, live, "a relabel at the seed cap's pointer is found")
    }

    // MARK: - every local signature the peer writes is found by the read recipe

    func testEveryLocalSignatureIsFoundByTheReadRecipe() async throws {
        let peer = try await Peer(seed: localSeed, conformanceHandlers: true)
        // K9 (2026-12-07): a peer-own register of a compiled empty-scope handler writes no grant; this row needs one, so it declares a scope.
        try await peer.registerHandler(pattern: "app/c30", request: k9ScopedRequest(), authority: .ownAct)
        let prefix = "/" + local.peerID + "/system/signature/"
        let entries = await peer.store.listing(prefix: prefix)
        XCTAssertGreaterThan(entries.count, 5, "precondition: bootstrap and register stored signatures")
        for e in entries {
            let t = try XCTUnwrap(SignatureMathTests.unhex(e.segment), e.segment)
            let found = await peer.store.signatureFoundAtPointer(signer: local.peerEntity.entity, target: t)
            XCTAssertTrue(found, e.segment)
        }
        let all = await peer.store.listing(prefix: "/")
        XCTAssertEqual(all.map(\.segment), [local.peerID], "the peer wrote only under its own namespace")
    }

    // MARK: - §2 item 5 — unregister removes no signature

    func testUnregisterRemovesNoSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        // K9 (2026-12-07): a peer-own register of a compiled empty-scope handler writes no grant; this row needs one, so it declares a scope.
        try await peer.registerHandler(pattern: "app/c30u", request: k9ScopedRequest(), authority: .ownAct)
        guard let g = await peer.store.getAt(path: "/" + local.peerID + "/system/capability/grants/app/c30u"),
              let gh = g.contentHash else { return XCTFail("precondition: the grant is bound") }
        do { let v = await peer.store.isBound(path: pointer(local, gh)); XCTAssertTrue(v, "precondition") }
        let r = try await put(peer, try sig(gh, signer: x), at: pointer(x, gh), rid: "c30-u")
        XCTAssertEqual(r.status, 200, "precondition: x's own signature over the grant written at x's pointer")
        try await peer.unregisterHandler(pattern: "app/c30u")
        do { let v = await peer.store.isBound(path: pointer(local, gh)); XCTAssertTrue(v, "its own grant's signature stays") }
        do { let v = await peer.store.isBound(path: pointer(x, gh)); XCTAssertTrue(v, "another signer's stays") }
    }
}
