// AttenuationTests.swift — an ILL-TYPED scope on EITHER side of a delegation link fails
// the §5.6 subset test (M1 cohort rule, 2026-10-02; SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.md,
// "SITES — swift (attenuation, 2026-10-02)").
//
// `GrantEntry.wellFormed` (ReconciliationTests R2) closed every DISPATCH site, but
// attenuation still read scopes through `Scope.from`, which drops what it cannot keep. A
// dropped include only narrows; a dropped EXCLUDE widens. So a PARENT whose exclude is
// ill-typed (`operations exclude: "delete"`, not an array) lost that exclude, and a
// well-typed child `{operations include:["*"]}` was judged a subset — fail-open across a
// delegation chain. BEFORE (driven through `verifyChain` on a signed two-link chain):
// parent ill-typed exclude (non-array, or a non-text entry) in EVERY dimension → `.allow`;
// child ill-typed exclude under a wide parent → `.allow`. AFTER: `.authzDeny(capability_denied)`,
// the code this peer already answers for a non-attenuated chain. The mint check
// (`capabilityRequest` → `grantCoveredBy`) shares `scopeSubset`, so it is pinned here too.
//
// PLANTS (each must redden a named test):
//   A1 drop the wellFormed guard in `scopeSubset`              -> testParentIllTypedExcludeFailsTheLink,
//                                                                 testChildIllTypedExcludeFailsTheLink,
//                                                                 testMintSubsetRefusesIllTypedEitherSide
//   A2 guard only the PARENT side                              -> testChildIllTypedExcludeFailsTheLink
//   A3 drop exclude inheritance (`for pe in parent.exclude`)   -> testWellTypedExcludeMustBeInherited
//   A4 deny every link (guard always false)                    -> testWellTypedExcludeMustBeInherited (carried rows)
//                                                                 + the ANTECEDENT rows of the parent and mint tests

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class AttenuationTests: XCTestCase {

    let local = try! Identity(seed: Array(repeating: UInt8(0xA0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))

    let dims = ["handlers", "operations", "resources", "peers"]

    /// A grant-entry, every dimension `{include:["*"]}`, with `dim` overridden.
    func grant(_ overrides: [String: CBORValue] = [:]) -> CBORValue {
        .textMap(dims.map { d in (d, overrides[d] ?? .textMap([("include", .array([.text("*")]))])) })
    }

    func scope(exclude: CBORValue) -> CBORValue {
        .textMap([("include", .array([.text("*")])), ("exclude", exclude)])
    }

    /// The ill-typed exclude shapes: present and not an array; an array with a non-text entry.
    let illTyped: [(String, CBORValue)] = [
        ("exclude-not-array", .text("delete")),
        ("exclude-non-text-entry", .array([.uint(7)])),
    ]

    /// Root `local → local` carrying `parentGrants`; child `local → x` (parent = root)
    /// carrying `childGrants`. Both frames are the local peer, so every dimension is
    /// compared like-for-like and only the scope contents decide.
    func verify(parent parentGrants: [CBORValue], child childGrants: [CBORValue]) throws -> Verdict {
        let root = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(local.identityHash)),
            ("grants", .array(parentGrants)),
        ])
        let child = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(x.identityHash)),
            ("grants", .array(childGrants)),
            ("parent", .bytes(root.hash)),
        ])
        let s1 = try local.signatureEntity(target: root.hash)
        let s2 = try local.signatureEntity(target: child.hash)
        var inc: [HashKey: Entity] = [:]
        for p in [local, x] { inc[HashKey(p.identityHash)] = p.peerEntity.entity }
        for e in [root, child, s1, s2] { inc[HashKey(e.hash)] = e.entity }
        let resolve: Capability.Resolver = { inc[HashKey($0)] }
        let granterPeerID: (Entity) -> String? = { c in
            c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) }
        }
        return Capability.verifyChain(child.entity, included: inc, localPeerID: local.peerID, now: 0,
                                      resolve: resolve, granterPeerID: granterPeerID)
    }

    let denied = Verdict.authzDeny(code: "capability_denied")

    // PLANT A1: a parent whose exclude is ill-typed is never shown to contain a child —
    // the dropped exclude used to vanish, and a wider child passed.
    func testParentIllTypedExcludeFailsTheLink() throws {
        // Antecedent: the same well-typed wide child under a well-typed wide parent verifies.
        XCTAssertEqual(try verify(parent: [grant()], child: [grant()]), .allow, "ANTECEDENT")
        for d in dims {
            for (name, bad) in illTyped {
                XCTAssertEqual(try verify(parent: [grant([d: scope(exclude: bad)])], child: [grant()]),
                               denied, "parent \(d) \(name)")
            }
            // Dimension present and not a map (was already fail-closed by an empty include;
            // pinned so it stays so).
            XCTAssertEqual(try verify(parent: [grant([d: .text("*")])], child: [grant()]),
                           denied, "parent \(d) not-a-map")
        }
    }

    // PLANT A1/A2: an ill-typed CHILD under a wide, well-typed parent fails the link too.
    func testChildIllTypedExcludeFailsTheLink() throws {
        for d in dims {
            for (name, bad) in illTyped {
                XCTAssertEqual(try verify(parent: [grant()], child: [grant([d: scope(exclude: bad)])]),
                               denied, "child \(d) \(name)")
            }
            XCTAssertEqual(try verify(parent: [grant()], child: [grant([d: .text("*")])]),
                           denied, "child \(d) not-a-map")
        }
    }

    // PLANT A3/A4: the antecedent the rule is measured against — a well-typed parent
    // with a real array exclude. A child dropping it is refused; carrying it, accepted.
    func testWellTypedExcludeMustBeInherited() throws {
        let realExclude: [String: CBORValue] = [
            "handlers": .array([.text("system/tree")]),
            "operations": .array([.text("delete")]),
            "resources": .array([.text("secret")]),
            "peers": .array([.text(x.peerID)]),
        ]
        for d in dims {
            let ex = realExclude[d]!
            let parent = [grant([d: scope(exclude: ex)])]
            XCTAssertEqual(try verify(parent: parent, child: [grant()]), denied, "\(d): child dropped the exclude")
            XCTAssertEqual(try verify(parent: parent, child: [grant([d: scope(exclude: ex)])]), .allow,
                           "\(d): child carried the exclude")
        }
    }

    // PLANT A1: the §6.2 mint subset check (`capabilityRequest` asks `grantCoveredBy`
    // with both sides in the local frame) refuses an ill-typed requested grant and is
    // never covered by an ill-typed caller grant.
    func testMintSubsetRefusesIllTypedEitherSide() {
        let L = local.peerID
        func covered(_ requested: CBORValue, by caller: [CBORValue]) -> Bool {
            Capability.grantCoveredBy(Capability.GrantEntry.from(requested),
                                      caller.map { Capability.GrantEntry.from($0) },
                                      childFrame: L, parentFrame: L, localPeerID: L)
        }
        XCTAssertTrue(covered(grant(), by: [grant()]), "ANTECEDENT")
        for d in dims {
            for (name, bad) in illTyped {
                XCTAssertFalse(covered(grant(), by: [grant([d: scope(exclude: bad)])]), "caller \(d) \(name)")
                XCTAssertFalse(covered(grant([d: scope(exclude: bad)]), by: [grant()]), "requested \(d) \(name)")
            }
        }
    }
}
