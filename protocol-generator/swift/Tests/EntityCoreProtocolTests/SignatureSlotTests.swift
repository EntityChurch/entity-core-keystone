// SignatureSlotTests.swift — post-0.8.3.25 rev 4 S-10: "A signature is bound at its
// invariant pointer only after it verifies. A slot holding a signature that does not
// verify is reclaimed by one that does; a verified binding is never displaced." The
// invariant pointer is landed §3.5's `/{signer}/system/signature/{hex(target)}`, keyed
// by SIGNER. A refused bind through `tree:put` answers 400 `signature_path_conflict` (post-0.8.3.29
// DRAFT 2 D-17, F166; was 403 `permission_denied` until 2026-10-20).
//
// The choke point is `Store.bind` — every tree write in this peer (tree:put and the
// signatures it carries over the entity it binds, register, bootstrap, revoke's
// bindIfAbsent) passes through it, so the rule is enforced once, inside the actor step
// that writes.
//
// Every wire row is driven through `dispatch` on an established connection (the
// handshake binds the caller's system/peer, which is how the signer resolves).
//
// BEFORE (red against the pre-S-10 code, 2026-10-07, `swift test --filter
// SignatureSlotTests`; per-row BEFORE noted at each test): 8 tests, 20 failures; 6 red, the two green being the F-1 gate over this peer's
// own writers and the unregister row (antecedents: no F-1 site existed here).
//
// PLANTS (each reddens the named rows; S10p2 and S10p4 run 2026-10-07):
//   S10p1 `Store.bind` skips `slotRefusal` → every row the BEFORE run reddened, ingest
//         included (with the first-come guard gone, the rule lives only in the store).
//   S10p2 `slotRefusal` drops the "never displaced" arm → JunkGenuineJunkThroughTreePut's
//         another-verifying-signature row (junk never verifies, so only that row sees it).
//   S10p4 `signatureVerifiesAtSlot` stops comparing the slot's peer segment with the
//         signer's peer_id → SignatureAtAnotherSignersSlotIsRefused.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class SignatureSlotTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    func slot(_ signer: Identity, _ target: [UInt8]) -> String {
        "/" + signer.peerID + "/system/signature/" + Hex.encode(target)
    }

    func target(_ tag: String) throws -> BuiltEntity {
        try Model.make(type: "primitive/any", fields: [("s10", .text(tag))])
    }

    /// A `system/signature` over `target` naming `signer`, with the given bytes/algorithm.
    func sig(_ target: [UInt8], signer: Identity, bytes: [UInt8]? = nil, algorithm: String = "ed25519") throws -> BuiltEntity {
        try Model.make(type: "system/signature", fields: [
            ("target", .bytes(target)), ("signer", .bytes(signer.identityHash)),
            ("algorithm", .text(algorithm)),
            ("signature", .bytes(bytes ?? (try signer.sign(contentHash: target)))),
        ])
    }

    func junk(_ target: [UInt8], signer: Identity) throws -> BuiltEntity {
        try sig(target, signer: signer, bytes: [UInt8](repeating: 0, count: 64))
    }

    /// local → x: tree put anywhere under any peer's signature slots.
    func cap() throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                ("operations", .textMap([("include", .array([.text("put")]))])),
                ("resources", .textMap([("include", .array([
                    .text("/" + x.peerID + "/system/signature/*"),
                    .text("/" + y.peerID + "/system/signature/*"),
                    .text("/" + local.peerID + "/system/signature/*"),
                    .text("/" + local.peerID + "/d17/*"),
                ]))])),
            ])])),
            ("created_at", .uint(now - 10_000)),
        ])
    }

    /// tree:put `entity` at `path` as x on its established connection.
    func put(_ peer: Peer, _ entity: BuiltEntity, at path: String, rid: String,
             extra: [BuiltEntity] = []) async throws -> (UInt64?, String?) {
        let c = try cap()
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        let exec = try Wire.buildExecute(requestID: rid, uri: "/" + local.peerID + "/system/tree", operation: "put",
                                         params: params, author: x.identityHash, capability: c.hash,
                                         resourceTargets: [path], audience: local.peerID)
        let inc = [try x.signatureEntity(target: exec.hash), x.peerEntity, local.peerEntity, c,
                   try local.signatureEntity(target: c.hash)] + extra
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await peer.dispatchEstablished(env, connID: 7, as: x).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // MARK: - 1. the wire check: junk, genuine, junk

    // BEFORE: junk 200, genuine 200, junk 200 — the junk displaced the verified signature.
    func testJunkGenuineJunkThroughTreePut() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("wire")
        let s = slot(x, t.hash)
        let genuine = try sig(t.hash, signer: x), bad = try junk(t.hash, signer: x)
        var (st, code) = try await put(peer, bad, at: s, rid: "s10-1")
        XCTAssertEqual(st, 400, "junk at an empty slot is refused (verify BEFORE bind)")
        XCTAssertEqual(code, "signature_path_conflict")
        do { let v = await peer.store.isBound(path: s); XCTAssertFalse(v, "nothing bound by the refused junk") }
        (st, code) = try await put(peer, genuine, at: s, rid: "s10-2")
        XCTAssertEqual(st, 200, "the genuine signature binds (got \(code ?? ""))")
        (st, code) = try await put(peer, bad, at: s, rid: "s10-3")
        XCTAssertEqual(st, 400, "junk never displaces a verified binding")
        XCTAssertEqual(code, "signature_path_conflict")
        do { let v = await peer.store.hashAt(path: s); XCTAssertEqual(v, genuine.hash, "the genuine signature is what is bound") }
        // A re-put of the bound genuine signature is a no-op, not a displacement.
        (st, code) = try await put(peer, genuine, at: s, rid: "s10-4")
        XCTAssertEqual(st, 200, "re-binding the same verified signature is allowed (got \(code ?? ""))")
        // A DIFFERENT verifying signature by the same signer does not displace it either.
        // (Ed25519 is deterministic, so a second verifying entity differs only by algorithm absent.)
        let other = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(t.hash)), ("signer", .bytes(x.identityHash)),
            ("signature", .bytes(try x.sign(contentHash: t.hash))),
        ])
        (st, code) = try await put(peer, other, at: s, rid: "s10-5")
        XCTAssertEqual(st, 400, "a verified binding is NEVER displaced, even by another verifying signature")
        do { let v = await peer.store.hashAt(path: s); XCTAssertEqual(v, genuine.hash) }
    }

    // The same sequence through D8's one exception (rev-11 M1 round): a tree:put binds the
    // verified signatures its `included` carries over THE ENTITY IT BINDS. (The §6.5
    // envelope-ingest path this row drove until 2026-10-11 is deleted — carriage is the
    // request's view only.)
    func testJunkGenuineJunkThroughPutCarriage() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("carried")
        let s = slot(x, t.hash)
        let genuine = try sig(t.hash, signer: x), bad = try junk(t.hash, signer: x)
        func carry(_ e: BuiltEntity, _ tag: String) async throws {
            await peer.bindCarriedSignatures(over: t.hash, included: [
                HashKey(x.peerEntity.hash): x.peerEntity.entity, HashKey(e.hash): e.entity])
        }
        try await carry(bad, "1")
        do { let v = await peer.store.isBound(path: s); XCTAssertFalse(v, "a carried signature that does not verify is not bound") }
        try await carry(genuine, "2")
        do { let v = await peer.store.hashAt(path: s); XCTAssertEqual(v, genuine.hash, "the genuine signature is bound after the junk") }
        try await carry(bad, "3")
        do { let v = await peer.store.hashAt(path: s); XCTAssertEqual(v, genuine.hash, "junk never displaces it") }
    }

    // MARK: - D-17 (post-0.8.3.29 DRAFT 2, F166) — refused, binds nowhere, never relocated

    /// D-17's three paired inputs (§3.5 as ruled): a stranger's (y's) VERIFYING signature over
    /// `t` put at the client's (x's) slot → `400 signature_path_conflict`, and the same signature
    /// at y's own slot → 200; a signature over `t′` put at the slot for `t` → 400. After each
    /// refusal NOTHING is bound by it — not at the named path and not at the slot its signer
    /// derives (never relocated). The `(status, code)` pair is asserted, not status alone.
    /// BEFORE: 403 `permission_denied`.
    func testD17RefusedPutBindsNowhereAndIsNeverRelocated() async throws {
        let peer = try await Peer(seed: localSeed)
        await peer.store.putEntity(y.peerEntity.entity)
        let t = try target("d17"), u = try target("d17-other")
        let ySig = try sig(t.hash, signer: y)
        var (st, code) = try await put(peer, ySig, at: slot(x, t.hash), rid: "d17-1")
        XCTAssertEqual(st, 400); XCTAssertEqual(code, "signature_path_conflict", "a stranger's verifying signature at the client's slot")
        do {
            let atNamed = await peer.store.isBound(path: slot(x, t.hash))
            let atOwn = await peer.store.isBound(path: slot(y, t.hash))
            XCTAssertFalse(atNamed, "nothing bound at the path the request named")
            XCTAssertFalse(atOwn, "and nothing relocated to the slot the signer derives")
        }
        (st, code) = try await put(peer, ySig, at: slot(y, t.hash), rid: "d17-2")
        XCTAssertEqual(st, 200, "paired admitted input: the same signature at the stranger's own slot (got \(code ?? ""))")
        (st, code) = try await put(peer, try sig(u.hash, signer: x), at: slot(x, t.hash), rid: "d17-3")
        XCTAssertEqual(st, 400); XCTAssertEqual(code, "signature_path_conflict", "a signature over t′ at the slot for t")
        do {
            let atNamed = await peer.store.isBound(path: slot(x, t.hash))
            let atOwn = await peer.store.isBound(path: slot(x, u.hash))
            XCTAssertFalse(atNamed, "nothing bound at the slot for t")
            XCTAssertFalse(atOwn, "nothing relocated to the slot for t′")
        }
        // The same signature already bound is not a conflict.
        (st, code) = try await put(peer, ySig, at: slot(y, t.hash), rid: "d17-4")
        XCTAssertEqual(st, 200, "a re-put of the bound signature (got \(code ?? ""))")
    }

    /// D-17 does NOT change ingestion (§3.5 "never displaced"; keystone F167): a carried
    /// signature whose slot already holds a DIFFERENT verifying one is simply not bound, and the
    /// operation carrying it is not refused.
    func testD17IngestionSkipsAConflictingCarriedSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("d17-ingest")
        let genuine = try sig(t.hash, signer: x)
        var (st, code) = try await put(peer, genuine, at: slot(x, t.hash), rid: "d17-i1")
        XCTAssertEqual(st, 200, "precondition: x's signature over t bound (got \(code ?? ""))")
        let otherVerifying = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(t.hash)), ("signer", .bytes(x.identityHash)),
            ("signature", .bytes(try x.sign(contentHash: t.hash))),
        ])
        (st, code) = try await put(peer, t, at: "/" + local.peerID + "/d17/t", rid: "d17-i2", extra: [otherVerifying])
        XCTAssertEqual(st, 200, "the put carrying a conflicting signature is NOT refused (got \(code ?? ""))")
        let held = await peer.store.hashAt(path: slot(x, t.hash))
        XCTAssertEqual(held, genuine.hash, "the carried one is not bound; the verified binding is never displaced")
    }

    // MARK: - 2. the slot is keyed by SIGNER (the F-1 shape)

    // BEFORE: 200 — x's genuine signature bound at y's slot.
    func testSignatureAtAnotherSignersSlotIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        // y must be resolvable, or the refusal could be "unknown signer" rather than the slot rule.
        await peer.store.putEntity(y.peerEntity.entity)
        let t = try target("wrong-slot")
        let (st, code) = try await put(peer, try sig(t.hash, signer: x), at: slot(y, t.hash), rid: "s10-ws")
        XCTAssertEqual(st, 400, "x's signature at y's slot claims y signed it")
        XCTAssertEqual(code, "signature_path_conflict")
        let (ok, _) = try await put(peer, try sig(t.hash, signer: x), at: slot(x, t.hash), rid: "s10-ws-ok")
        XCTAssertEqual(ok, 200, "ANTECEDENT: the same signature at x's own slot binds")
        // The local peer's own slot is not x's either.
        let (st2, _) = try await put(peer, try sig(t.hash, signer: x), at: slot(local, t.hash), rid: "s10-ws-l")
        XCTAssertEqual(st2, 400, "x's signature at the local peer's slot is refused")
    }

    // BEFORE: 200. `algorithm` names the key type, never an entity type ("system/peer").
    func testAlgorithmMustBeTheSignersKeyType() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("alg")
        let (st, code) = try await put(peer, try sig(t.hash, signer: x, algorithm: "system/peer"), at: slot(x, t.hash), rid: "s10-alg")
        XCTAssertEqual(st, 400, "an algorithm that is not the signer's key_type does not verify")
        XCTAssertEqual(code, "signature_path_conflict")
    }

    // BEFORE: 200 — a genuine signature over ANOTHER target bound at this target's slot.
    func testSignatureOverAnotherTargetIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("t"), u = try target("u")
        let (st, code) = try await put(peer, try sig(u.hash, signer: x), at: slot(x, t.hash), rid: "s10-tm")
        XCTAssertEqual(st, 400)
        XCTAssertEqual(code, "signature_path_conflict")
    }

    // BEFORE: 200 — any entity bound at a signature slot.
    func testNonSignatureAtSlotIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let t = try target("ns")
        let (st, code) = try await put(peer, try Model.make(type: "primitive/string", data: .text("x")),
                                       at: slot(x, t.hash), rid: "s10-ns")
        XCTAssertEqual(st, 400)
        XCTAssertEqual(code, "signature_path_conflict")
    }

    // MARK: - 3. every local signature write lands at a slot where it verifies

    /// The F-1 gate for this peer's own writers: after bootstrap (handler grants, the
    /// seed-policy caps) and a `register`, every binding under the local signature
    /// prefix verifies at its slot — target is the slot's hex, signer is the local
    /// identity, algorithm is the key type, signature verifies.
    func testEveryLocalSignatureBindingVerifiesAtItsSlot() async throws {
        let peer = try await Peer(seed: localSeed, conformanceHandlers: true)
        try await peer.registerHandler(pattern: "app/s10")
        let prefix = "/" + local.peerID + "/system/signature/"
        let entries = await peer.store.listing(prefix: prefix)
        XCTAssertGreaterThan(entries.count, 5, "precondition: bootstrap and register bound signatures")
        for e in entries {
            guard let h = e.hash, let s = await peer.store.getByHash(h) else { XCTFail("unbound \(e.segment)"); continue }
            XCTAssertEqual(s.type, "system/signature", e.segment)
            XCTAssertEqual(s.data.bytesAt("target").map(Hex.encode), e.segment, "target is the slot's hex")
            XCTAssertEqual(s.data.bytesAt("signer"), local.identityHash, "signer is the slot's peer")
            XCTAssertEqual(s.data.textAt("algorithm"), "ed25519", "algorithm is the key type")
            XCTAssertTrue(Capability.verifySignature(s, by: local.peerEntity.entity), e.segment)
        }
        // Nothing was bound under ANOTHER peer's signature prefix by the peer itself.
        let all = await peer.store.listing(prefix: "/")
        XCTAssertEqual(all.map(\.segment), [local.peerID], "the peer wrote only under its own namespace")
    }

    // MARK: - 4. unregister and the reservation (C-1 / Q-33)

    /// post-0.8.3.25 rev 5 (§6.2 / §6.13(a)): unregister removes NO signature — not its own
    /// grant's, not another signer's. (Until 2026-10-08 this row asserted landed §6.13's
    /// "the grant-signature is removed"; rev 5 deleted that clause.)
    func testUnregisterRemovesNoSignature() async throws {
        let peer = try await Peer(seed: localSeed)
        try await peer.registerHandler(pattern: "app/s10u")
        guard let g = await peer.store.getAt(path: "/" + local.peerID + "/system/capability/grants/app/s10u"),
              let gh = g.contentHash else { return XCTFail("precondition: the grant is bound") }
        do { let v = await peer.store.isBound(path: slot(local, gh)); XCTAssertTrue(v, "precondition: the grant signature is bound") }
        let (st, _) = try await put(peer, try sig(gh, signer: x), at: slot(x, gh), rid: "s10-u")
        XCTAssertEqual(st, 200, "precondition: x's own signature over the grant binds at x's slot")
        try await peer.unregisterHandler(pattern: "app/s10u")
        do { let v = await peer.store.isBound(path: slot(local, gh)); XCTAssertTrue(v, "rev 5: unregister removes no signature, its own grant's included") }
        do { let v = await peer.store.isBound(path: slot(x, gh)); XCTAssertTrue(v, "another signer's verified signature is untouched") }
    }
}
