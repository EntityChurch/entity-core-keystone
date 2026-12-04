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
            ("algorithm", .text("ed25519")), ("signature", .bytes(signature)),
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
