// PseudocodeTranscriptionTests.swift — "PT": one row per arm of three §5.2 pseudocode
// functions as pinned at v0.8.3.29 (ENTITY-CORE-PROTOCOL.md §5.2): `signature_verifies`
// (`Capability.signatureVerifies`), `effective_targets` (`Capability.effectiveTargets`) and
// `check_resource_scope` (`Capability.checkResourceScope`). Each test is named for its arm id;
// every refusal sits beside an admitted control that differs only in the arm's input.
//
// Arms already covered exactly elsewhere, and so not repeated here (2026-10-24):
//   ET1   ScopeAlgebraTests.testAbsentResourceIsNil
//   ET3   ScopeAlgebraTests.testF156UnmatchableCallerExcludeCoversEveryTarget
//   ET5   ScopeAlgebraTests.testSurvivorsAreRawNotCanonicalized
//   CRS11 ScopeAlgebraTests.testCheckResourceScopeDerivesItsSubjectFromEffectiveTargets
//
// post-0.8.3.30 C DRAFT 2 → DRAFT 5 (2026-10-25): SV9 (a leftover `algorithm` ignored), SV10 (S + L
// refused), the §3.5 read recipe RR1–RR9 (`Store.signatureFoundAtPointer` — DRAFT 5 compares no
// field at the pointer) and §6.5's surviving ingestion PA1–PA3 (`persistAuthority` LOCATES
// candidates by target and signer, then checks the math under the expected granter's key).
//
// Plants (executed 2026-10-24, each restored byte-for-byte):
//   SV  — drop the `signer` equality from signatureVerifies → PT SV4 red.
//   ET  — drop the caller-exclude skip in effectiveTargets → PT ET4, ET6, ET7 and CRS9 red.
//   CRS — ignore the pattern arm's caller-exclude coverage verdict in checkResourceScope
//         → PT CRS4 and CRS5 (its overlapping control) red.
//   CRS — re-hoist the NEVER_MATCH grant-exclude test above the target loop → PT CRS12 red;
//         add an empty-`targets` refusal → PT CRS13 red (both 2026-10-24, after the fix that
//         moved that test into both arms of the per-target loop, as §5.2 places it).

import XCTest
@testable import EntityCoreProtocol

final class PseudocodeTranscriptionTests: XCTestCase {

    // Real identities, so peer_ids are canonical and signatures are real Ed25519.
    let a = try! Identity(seed: [UInt8](repeating: 0x11, count: 32))
    let b = try! Identity(seed: [UInt8](repeating: 0x22, count: 32))
    var local: String { a.peerID }

    let h = [UInt8]([0x00] + [UInt8](repeating: 0xA1, count: 32))
    let x = [UInt8]([0x00] + [UInt8](repeating: 0xB2, count: 32))

    func inc(_ es: [Entity]) -> [HashKey: Entity] {
        var d = [HashKey: Entity]()
        for e in es { d[HashKey(e.contentHash!)] = e }
        return d
    }

    func sv(_ es: [Entity]) -> Bool {
        Capability.signatureVerifies(target: h, signerID: a.identityHash, signer: a.peerEntity.entity,
                                     included: inc(es))
    }

    /// A `system/signature`-shaped entity with chosen fields.
    func sigEntity(type: String = "system/signature", target: [UInt8], signer: [UInt8],
                   signature: [UInt8]) -> Entity {
        try! Model.make(type: type, fields: [
            ("target", .bytes(target)), ("signer", .bytes(signer)),
            ("signature", .bytes(signature)),
        ]).entity
    }

    var genuine: Entity { try! a.signatureEntity(target: h).entity }

    // MARK: signature_verifies

    func testPT_SV1_admitted() {
        XCTAssertTrue(sv([genuine]))
    }

    func testPT_SV2_noSignature() {
        XCTAssertFalse(sv([]), "empty included")
        XCTAssertFalse(sv([a.peerEntity.entity]), "only other types")
        XCTAssertTrue(sv([a.peerEntity.entity, genuine]), "control")
    }

    func testPT_SV3_targetMismatch() {
        XCTAssertFalse(sv([try! a.signatureEntity(target: x).entity]), "genuine signature over another hash")
        XCTAssertTrue(sv([genuine]), "control: over H")
    }

    func testPT_SV4_signerNamesAnother() {
        let bytes = try! a.sign(contentHash: h)
        XCTAssertFalse(sv([sigEntity(target: h, signer: b.identityHash, signature: bytes)]),
                       "signer field names B though the bytes are A's over H")
        XCTAssertTrue(sv([sigEntity(target: h, signer: a.identityHash, signature: bytes)]), "control")
    }

    func testPT_SV5_bytesDoNotVerify() {
        var bad = try! a.sign(contentHash: h); bad[0] ^= 0xFF
        XCTAssertFalse(sv([sigEntity(target: h, signer: a.identityHash, signature: bad)]))
        XCTAssertTrue(sv([sigEntity(target: h, signer: a.identityHash, signature: try! a.sign(contentHash: h))]),
                      "control")
    }

    /// Dictionary order is hash-seeded and cannot be pinned, so the decoy/genuine pair is
    /// re-homed at many capacities: whichever is iterated first, the answer is true.
    func testPT_SV6_orderIndependent() {
        var bad = try! a.sign(contentHash: h); bad[1] ^= 0x5A
        let decoy = sigEntity(target: h, signer: a.identityHash, signature: bad)
        XCTAssertFalse(sv([decoy]), "the decoy alone does not verify")
        var decoyFirst = 0, genuineFirst = 0
        for i in 0..<64 {
            var d = [HashKey: Entity](minimumCapacity: 2 << (i % 8))
            for e in (i % 2 == 0 ? [decoy, genuine] : [genuine, decoy]) { d[HashKey(e.contentHash!)] = e }
            if d.values.first?.contentHash == decoy.contentHash { decoyFirst += 1 } else { genuineFirst += 1 }
            XCTAssertTrue(Capability.signatureVerifies(target: h, signerID: a.identityHash,
                                                       signer: a.peerEntity.entity, included: d),
                          "decoy and genuine together verify (trial \(i))")
        }
        XCTAssertGreaterThan(decoyFirst, 0, "no trial iterated the decoy first")
        XCTAssertGreaterThan(genuineFirst, 0, "no trial iterated the genuine one first")
    }

    func testPT_SV7_otherSignersValidSignature() {
        let bs = try! b.signatureEntity(target: h).entity
        XCTAssertFalse(sv([bs]), "B's valid signature over H alone is not A's")
        XCTAssertTrue(sv([bs, genuine]), "with A's genuine one present")
    }

    func testPT_SV8_otherTypeIgnored() {
        let lookalike = sigEntity(type: "primitive/any", target: h, signer: a.identityHash,
                                  signature: try! a.sign(contentHash: h))
        XCTAssertFalse(sv([lookalike]), "another type carrying matching fields is ignored")
        XCTAssertTrue(sv([lookalike, genuine]), "control")
    }

    /// post-0.8.3.30 C DRAFT 2 §2 item 7: `algorithm` is ignored `[MUST]` — rewritten, empty and
    /// absent all verify the same as the original.
    func testPT_SV9_algorithmIgnored() {
        let bytes = try! a.sign(contentHash: h)
        func with(_ alg: String?) -> Entity {
            var f: [(String, CBORValue)] = [("target", .bytes(h)), ("signer", .bytes(a.identityHash))]
            if let alg { f.append(("algorithm", .text(alg))) }
            f.append(("signature", .bytes(bytes)))
            return try! Model.make(type: "system/signature", fields: f).entity
        }
        for alg in ["ed25519", "ed448", "system/peer", ""] {
            XCTAssertTrue(sv([with(alg)]), "algorithm \(alg) is ignored")
        }
        XCTAssertTrue(sv([with(nil)]), "algorithm absent is ignored")
    }

    /// §7.3 as amended (F175): strict RFC 8032 §5.1.7 — `S + L` is refused at every verification.
    func testPT_SV10_strictSPlusLRefused() {
        let bytes = try! a.sign(contentHash: h)
        let sl = SignatureMathTests.plusL(bytes)
        XCTAssertEqual(sl[63] & 0xE0, 0, "antecedent: S + L passes the top-bits test, so S < L decides")
        XCTAssertFalse(sv([sigEntity(target: h, signer: a.identityHash, signature: sl)]), "S + L")
        XCTAssertTrue(sv([sigEntity(target: h, signer: a.identityHash, signature: bytes)]), "control: S")
    }

    // MARK: §3.5 read recipe (post-0.8.3.30 C DRAFT 2 §2 item 2) — `Store.signatureFoundAtPointer`
    //
    // DRAFT 5 §2 item 2: "the fields locate; the math judges" — no field is compared at a pointer.
    //   RR1 the path is empty → not found          RR4 bytes do not verify → not found
    //   RR2 bytes over another hash → not found    RR5 key_type has no verifier/peer_id → not found
    //   RR3 signer field relabeled → FOUND         RR6 a leftover algorithm is not read
    //   RR7 the expected signer is the caller's: B's genuine signature at A's pointer is not A's
    //   RR8 target field relabeled → FOUND         RR9 no type test: the bytes alone

    func rr(_ at: Entity?, path: String? = nil, signer: Entity? = nil) async -> Bool {
        let st = Store()
        let pt = path ?? "/" + a.peerID + "/system/signature/" + Hex.encode(h)
        if let at { await st.bind(path: pt, at) }
        return await st.signatureFoundAtPointer(signer: signer ?? a.peerEntity.entity, target: h)
    }

    func testPT_RR1_emptyPath() async {
        let v = await rr(nil); XCTAssertFalse(v)
        let c = await rr(genuine); XCTAssertTrue(c, "control")
    }

    /// A genuine signature over X at H's pointer: its bytes do not verify over H (DRAFT 5: the math
    /// over the asked hash, not a `target` comparison, is what refuses it).
    func testPT_RR2_signatureOverAnotherHash() async {
        let v = await rr(try! a.signatureEntity(target: x).entity); XCTAssertFalse(v, "a genuine signature over another hash")
    }

    /// post-0.8.3.30 C DRAFT 5 §2 item 2: "At a pointer no field of the entity is compared" — A's
    /// bytes over H with the `signer` field relabeled to B, at A's pointer, ARE A's signature over
    /// H (F173 has no effect to mitigate). BEFORE (DRAFT 2): not found (the signer comparison).
    func testPT_RR3_signerRelabelIsFound() async {
        let v = await rr(sigEntity(target: h, signer: b.identityHash, signature: try! a.sign(contentHash: h)))
        XCTAssertTrue(v, "F173: A's bytes, the signer field relabeled to B — still A's signature over H")
    }

    /// The same for the `target` field: A's bytes over H with `target` rewritten to X, at A's
    /// pointer for H → found (the math is over H, the hash asked about). Control: A's genuine
    /// signature over X at H's pointer → not found (RR2).
    func testPT_RR8_targetRelabelIsFound() async {
        let v = await rr(sigEntity(target: x, signer: a.identityHash, signature: try! a.sign(contentHash: h)))
        XCTAssertTrue(v, "A's bytes over H, the target field relabeled to X")
        let ctl = await rr(try! a.signatureEntity(target: x).entity)
        XCTAssertFalse(ctl, "control: bytes over X do not verify over H")
    }

    /// No type test either: the math alone. A non-`system/signature` entity carrying A's bytes
    /// over H in a `signature` member verifies over H under A's key; one without the member → not.
    func testPT_RR9_noTypeOrFieldTest() async {
        let v = await rr(sigEntity(type: "primitive/any", target: x, signer: b.identityHash, signature: try! a.sign(contentHash: h)))
        XCTAssertTrue(v, "only A's key makes these bytes")
        let none = await rr(try! Model.make(type: "primitive/any", fields: [("target", .bytes(h))]).entity)
        XCTAssertFalse(none, "no signature bytes → not found")
    }

    func testPT_RR4_bytesDoNotVerify() async {
        var bad = try! a.sign(contentHash: h); bad[0] ^= 1
        let v = await rr(sigEntity(target: h, signer: a.identityHash, signature: bad)); XCTAssertFalse(v)
        let sl = await rr(sigEntity(target: h, signer: a.identityHash, signature: SignatureMathTests.plusL(try! a.sign(contentHash: h))))
        XCTAssertFalse(sl, "S + L")
    }

    func testPT_RR5_verifierFromKeyType() async {
        let ed448 = try! Model.make(type: "system/peer", fields: [("public_key", .bytes(a.publicKey)), ("key_type", .text("ed448"))]).entity
        let s = sigEntity(target: h, signer: try! Model.make(type: "system/peer", data: ed448.data).hash,
                          signature: try! a.sign(contentHash: h))
        let v = await rr(s, signer: ed448)
        XCTAssertFalse(v, "a key_type this peer has no verifier for verifies nothing (and has no pointer)")
    }

    func testPT_RR6_algorithmNotRead() async {
        let s = try! Model.make(type: "system/signature", fields: [
            ("target", .bytes(h)), ("signer", .bytes(a.identityHash)), ("algorithm", .text("ed448")),
            ("signature", .bytes(try! a.sign(contentHash: h)))]).entity
        let v = await rr(s); XCTAssertTrue(v)
    }

    func testPT_RR7_expectedSignerIsTheReaders() async {
        let v = await rr(try! b.signatureEntity(target: h).entity)
        XCTAssertFalse(v, "B's genuine signature at A's pointer is not A's signature")
        let atB = await rr(try! b.signatureEntity(target: h).entity, path: "/" + b.peerID + "/system/signature/" + Hex.encode(h),
                           signer: b.peerEntity.entity)
        XCTAssertTrue(atB, "control: at B's pointer, read for B")
    }

    // MARK: §6.5 — carrying persists nothing; a handler that stores authority for later checks first
    //
    //   PA1 a verifying granter signature over the link → kept at its pointer, with the granter's peer
    //   PA2 over another target / by a non-granter / bytes that do not verify → not kept
    //   PA3 a pointer holding junk takes the verified signature; one already found is left alone

    func link(granter: Identity) -> BuiltEntity {
        try! Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(b.identityHash)),
            ("grants", .array([])), ("created_at", .uint(1))])
    }

    func testPT_PA1_verifiedGranterSignatureKept() async throws {
        let peer = try await Peer(seed: [UInt8](repeating: 0x33, count: 32))
        let l = link(granter: a)
        let s = try a.signatureEntity(target: l.hash)
        await peer.persistAuthorityOwned(l.entity, view: inc([a.peerEntity.entity, s.entity]))
        let held = await peer.store.hashAt(path: "/" + a.peerID + "/system/signature/" + Hex.encode(l.hash))
        XCTAssertEqual(held, s.hash)
        let peerKept = await peer.store.getByHash(a.identityHash)
        XCTAssertNotNil(peerKept, "the granter's system/peer, which verifying it needs")
    }

    func testPT_PA2_unverifiedNotKept() async throws {
        let peer = try await Peer(seed: [UInt8](repeating: 0x33, count: 32))
        let l = link(granter: a)
        var bad = try a.sign(contentHash: l.hash); bad[5] ^= 1
        let candidates: [(String, Entity)] = [
            ("bytes that do not verify", sigEntity(target: l.hash, signer: a.identityHash, signature: bad)),
            ("S + L", sigEntity(target: l.hash, signer: a.identityHash, signature: SignatureMathTests.plusL(try a.sign(contentHash: l.hash)))),
            ("by a non-granter", try b.signatureEntity(target: l.hash).entity),
            ("A's bytes relabeled to B", sigEntity(target: l.hash, signer: b.identityHash, signature: try a.sign(contentHash: l.hash))),
        ]
        for (what, c) in candidates {
            await peer.persistAuthorityOwned(l.entity, view: inc([a.peerEntity.entity, b.peerEntity.entity, c]))
            for who in [a, b] {
                let bound = await peer.store.isBound(path: "/" + who.peerID + "/system/signature/" + Hex.encode(l.hash))
                XCTAssertFalse(bound, "\(what): kept at \(who.peerID)'s pointer")
            }
            let stored = await peer.store.getByHash(c.contentHash!)
            XCTAssertNil(stored, "\(what): stored")
        }
    }

    func testPT_PA3_pointerHoldingJunkTakesTheVerifiedOne() async throws {
        let peer = try await Peer(seed: [UInt8](repeating: 0x33, count: 32))
        let l = link(granter: a)
        let p = "/" + a.peerID + "/system/signature/" + Hex.encode(l.hash)
        let junk = sigEntity(target: l.hash, signer: a.identityHash, signature: [UInt8](repeating: 0, count: 64))
        await peer.store.bind(path: p, junk)
        let s = try a.signatureEntity(target: l.hash)
        await peer.persistAuthorityOwned(l.entity, view: inc([a.peerEntity.entity, s.entity]))
        var held = await peer.store.hashAt(path: p)
        XCTAssertEqual(held, s.hash, "nothing is permanent: the verified signature replaces the junk")
        // Already found → left alone (a second verifying entity, algorithm absent, is not written).
        let other = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(l.hash)), ("signer", .bytes(a.identityHash)),
            ("signature", .bytes(try a.sign(contentHash: l.hash)))])
        await peer.persistAuthorityOwned(l.entity, view: inc([a.peerEntity.entity, other.entity]))
        held = await peer.store.hashAt(path: p)
        XCTAssertEqual(held, s.hash, "a pointer the read recipe already finds is left as it is")
    }

    // MARK: effective_targets

    func et(_ t: [String], _ e: [String] = []) -> [String] {
        Capability.effectiveTargets(targets: t, exclude: e, localPeerID: local)
    }

    func testPT_ET2_targetsEmpty() {
        XCTAssertEqual(et([]), [])
        XCTAssertEqual(et(["qA"]), ["qA"], "control")
    }

    func testPT_ET4_callerExcludeSkips() {
        XCTAssertEqual(et(["qA", "qB"], ["qB"]), ["qA"])
        XCTAssertEqual(et(["qA", "qB"]), ["qA", "qB"], "control: no exclude keeps both")
    }

    func testPT_ET6_neverMatchTargetNotExcluded() {
        XCTAssertEqual(et(["../x", "qA"], ["/*"]), ["../x"],
                       "a NEVER_MATCH target survives an exclude that covers every path")
        XCTAssertEqual(et(["qA"], ["/*"]), [], "control: the same exclude removes a real target")
    }

    func testPT_ET7_orderKept() {
        XCTAssertEqual(et(["qC", "qA", "qB"], ["qZ"]), ["qC", "qA", "qB"])
        XCTAssertEqual(et(["qC", "qA", "qZ", "qB"], ["qZ"]), ["qC", "qA", "qB"])
    }

    // MARK: check_resource_scope

    func crs(_ t: [String], _ ce: [String] = [], include: [String] = ["q/*"], ge: [String] = []) -> Bool {
        Capability.checkResourceScope(Capability.ResourceTarget(targets: t, exclude: ce),
                                      Capability.Scope(include: include, exclude: ge),
                                      localPeerID: local, granterFrame: local)
    }

    func testPT_CRS1_coveredConcrete() {
        XCTAssertTrue(crs(["q/a"]))
    }

    func testPT_CRS2_invalidConcretePath() {
        XCTAssertFalse(crs(["q//a"]), "empty segment")
        XCTAssertFalse(crs(["q/a\u{1}"]), "C0 byte")
        XCTAssertFalse(crs(["q/a\u{7F}"]), "DEL byte")
        XCTAssertTrue(crs(["q/a"]), "control")
    }

    func testPT_CRS3_notCoveredByInclude() {
        XCTAssertFalse(crs(["r/a"]))
        XCTAssertTrue(crs(["q/a"]), "control")
    }

    func testPT_CRS4_overlappingGrantExclude() {
        XCTAssertFalse(crs(["q/*"], ge: ["q/secret/*"]), "overlap not covered by a caller exclude")
        XCTAssertTrue(crs(["q/*"], ["q/secret/*"], ge: ["q/secret/*"]), "covered by a caller exclude")
    }

    func testPT_CRS5_nonOverlappingGrantExclude() {
        XCTAssertTrue(crs(["q/a/*"], ge: ["q/b/*"]))
        XCTAssertFalse(crs(["q/a/*"], ge: ["q/a/b/*"]), "control: an overlapping one refuses")
    }

    func testPT_CRS6_patternNeverMatchGrantExclude() {
        XCTAssertFalse(crs(["q/a/*"], ge: ["../x"]))
        XCTAssertTrue(crs(["q/a/*"], ge: ["q/b/*"]), "control: a non-overlapping well-formed exclude")
    }

    func testPT_CRS7_concreteInGrantExclude() {
        XCTAssertFalse(crs(["q/secret"], ge: ["q/secret"]))
        XCTAssertTrue(crs(["q/secret"], ge: ["q/other"]), "control")
    }

    func testPT_CRS8_concreteNeverMatchGrantExclude() {
        XCTAssertFalse(crs(["q/a"], ge: ["../x"]))
        XCTAssertTrue(crs(["q/a"], ge: ["q/other"]), "control")
    }

    func testPT_CRS9_callerExcludedOutsiderNotChecked() {
        XCTAssertTrue(crs(["q/a", "outside"], ["outside"]))
        XCTAssertFalse(crs(["q/a", "outside"]), "control: not caller-excluded, it is checked and refused")
    }

    func testPT_CRS10_everyTargetMustPass() {
        XCTAssertFalse(crs(["q/a", "outside", "q/b"]))
        XCTAssertTrue(crs(["q/a", "q/b"]), "control")
    }

    func testPT_CRS12_emptyEffectiveSetUnderNeverMatchGrantExclude() {
        XCTAssertTrue(crs(["q/a", "q/b"], ["q/a", "q/b"], ge: ["../x"]),
                      "every target caller-excluded: nothing to check, so true despite the sentinel")
        XCTAssertFalse(crs(["q/a", "q/b"], ["q/a"], ge: ["../x"]),
                       "control: one surviving target meets the sentinel and is refused")
    }

    func testPT_CRS13_emptyTargets() {
        XCTAssertTrue(crs([]), "no targets: the loop has nothing to check")
        XCTAssertTrue(crs(["q/a"]), "control: CRS1's covered target")
        XCTAssertFalse(crs(["r/a"]), "control: an uncovered target")
    }
}
