// RestrictionFailClosedTests.swift — post-0.8.3.25 rev 3 S-13: a restriction a verifier
// does not understand denies (K-29), the delegation_caveats half. Ported from the go peer's
// restriction_fail_closed_test.go (same 10 rows). Landed §5.7 said unknown caveat fields
// are "not enforced by peers that do not understand them"; S-13 replaces that: a link
// carrying a delegation_caveats field this peer does not implement is denied. The
// constraints half is held (L-17), as in go.
//
// core 0.8.4.13 §5.7 (-K K1) puts the rule back on the parent→child step: an unreadable block
// denies every link delegated from its carrier, and the carrier itself is not denied for its own
// caveats (BEFORE 2026-12-09 it was read per LINK, so the presented token's own unknown caveat
// denied it; that row is an antecedent now). Malformed is unreadable too: a non-map block, or a known
// caveat of the wrong type, used to read as "no caveat" (fail open). A known caveat that
// is null reads as absent (§5.7's pseudocode).
//
// BEFORE (this file against the pre-fix tree, run 2026-10-06, `swift test --filter
// RestrictionFailClosedTests`): testS13AntecedentsAllow passed; testS13UnreadableCaveatsDeny
// failed on all five rows (each verified .allow):
//   RestrictionFailClosedTests.swift:90: error: …testS13UnreadableCaveatsDeny : XCTAssertEqual failed:
//     ("allow") is not equal to ("authzDeny(code: "capability_denied")") - <row>, for each of:
//     an unknown caveat on a parent · an unknown caveat on the presented token (no child to
//     check it against) · a known caveat of the wrong type · no_delegation that is not a bool ·
//     delegation_caveats that is not a map
//   Executed 2 tests, with 5 failures (0 unexpected)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class RestrictionFailClosedTests: XCTestCase {

    let local = try! Identity(seed: Array(repeating: UInt8(0xB0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xB1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))

    /// Every dimension wide, resources bounded to the root peer's namespace.
    func grant() -> CBORValue {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        return .textMap([
            ("handlers", any), ("operations", any),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
            ("peers", any),
        ])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, caveats: CBORValue?) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)),
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([grant()])),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let c = caveats { fields.append(("delegation_caveats", c)) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    /// local → X (root) → Y (leaf, presented), each link signed by its granter; the §5.5
    /// verdict on the leaf.
    func verdict(root rootCav: CBORValue?, leaf leafCav: CBORValue?) throws -> Verdict {
        let root = try token(local, x, parent: nil, caveats: rootCav)
        let leaf = try token(x, y, parent: root.hash, caveats: leafCav)
        var inc: [HashKey: Entity] = [:]
        for e in [local.peerEntity, x.peerEntity, y.peerEntity, root, leaf,
                  try local.signatureEntity(target: root.hash), try x.signatureEntity(target: leaf.hash)] {
            inc[HashKey(e.hash)] = e.entity
        }
        return Capability.verifyChain(
            leaf.entity, included: inc, localPeerID: local.peerID, now: nowMillis(),
            resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    func kv(_ k: String, _ v: CBORValue) -> CBORValue { .textMap([(k, v)]) }

    func testS13AntecedentsAllow() throws {
        let rows: [(CBORValue?, CBORValue?, String)] = [
            (nil, nil, "no caveats anywhere"),
            (kv("max_delegation_depth", .uint(5)), nil, "a known, well-typed caveat the child satisfies"),
            (kv("no_delegation", .bool(false)), nil, "no_delegation false"),
            (nil, kv("max_delegation_depth", .uint(5)), "a known caveat on the presented token"),
            (kv("max_delegation_depth", .null), nil, "a known caveat that is null reads as absent (§5.7)"),
            // core 0.8.4.13 §5.7 (-K K1), INVERTED 2026-12-09 from the deny rows below: "The
            // carrier itself is not denied for its own caveats" — the presented token has no child,
            // so nothing reads its caveats. (K1MarkTests holds the carrier rows in full.)
            (nil, kv("max_hops_by_region", .uint(1)), "an unknown caveat on the presented token (no child)"),
        ]
        for (r, l, why) in rows {
            XCTAssertEqual(try verdict(root: r, leaf: l), .allow, "ANTECEDENT: \(why)")
        }
    }

    func testS13UnreadableCaveatsDeny() throws {
        let unknown = kv("max_hops_by_region", .uint(1))
        let rows: [(CBORValue?, CBORValue?, String)] = [
            (unknown, nil, "an unknown caveat on a parent"),
            (kv("max_delegation_depth", .text("5")), nil, "a known caveat of the wrong type"),
            (kv("no_delegation", .uint(0)), nil, "no_delegation that is not a bool"),
            (.text("no_delegation"), nil, "delegation_caveats that is not a map"),
        ]
        for (r, l, why) in rows {
            XCTAssertEqual(try verdict(root: r, leaf: l), .authzDeny(code: "capability_denied"), why)
        }
    }
}
