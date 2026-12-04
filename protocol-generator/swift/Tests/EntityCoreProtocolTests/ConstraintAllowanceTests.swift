// ConstraintAllowanceTests.swift — §5.6 grant_subset's constraint/allowance attenuation
// (0.8.3.23 ENTITY-CORE-PROTOCOL.md, `grant_subset`, after the four scope dimensions;
// SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.md, "SITES — swift (constraints/allowances, 2026-10-02)").
//
// The text: `constraints` / `allowances` default to {} when absent and MUST be maps — a
// present non-map makes the link fail. Every PARENT constraint key must be in the child with a
// byte-equal value; every CHILD allowance key must be in the parent with a byte-equal value.
//
// BEFORE (driven through `verifyChain` on a signed two-link chain AND through the §6.2
// `request` mint check; delegate is 501 on this peer): the four key/value rows were already
// refused, but `GrantEntry.from` read a present non-map as EMPTY (`mapValue(..)?.mapPairs ?? []`),
// so a non-map on the side that is iterated read as "no keys" and the link PASSED:
// parent constraints non-map (child none) → allow / 200; child allowances non-map (parent
// none) → allow / 200; and, by symmetry, child-constraints non-map and parent-allowances
// non-map passed whenever the other side was empty. AFTER: `capability_denied` / 403
// scope_exceeds_authority, the answers this peer already gives a non-attenuated link.
//
// PLANTS (each must redden a named test):
//   C1 drop the constraint loop in `grantSubset`        -> testConstraintDroppedOrChangedFailsTheLink
//   C2 drop the allowance loop in `grantSubset`         -> testAllowanceAddedOrChangedFailsTheLink
//   C3 read a non-map as empty (`wellTypedExtras` true) -> testNonMapConstraintsOrAllowancesFailTheLink
//   (C4 deny every link)                                -> the ANTECEDENT rows in every test

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ConstraintAllowanceTests: XCTestCase {

    let seed = Array(repeating: UInt8(0xB0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xB0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xB1), count: 32))

    let dims = ["handlers", "operations", "resources", "peers"]

    /// A wide grant (every dimension `{include:["*"]}`) plus optional constraints/allowances.
    func grant(constraints: CBORValue? = nil, allowances: CBORValue? = nil) -> CBORValue {
        var f: [(String, CBORValue)] = dims.map { ($0, .textMap([("include", .array([.text("*")]))])) }
        if let c = constraints { f.append(("constraints", c)) }
        if let a = allowances { f.append(("allowances", a)) }
        return .textMap(f)
    }

    func m(_ kv: [(String, CBORValue)]) -> CBORValue { .textMap(kv) }

    // MARK: path 1 — the §5.5 chain walk

    func chain(parent parentGrant: CBORValue, child childGrant: CBORValue) throws -> Bool {
        let root = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([parentGrant])),
        ])
        let child = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([childGrant])), ("parent", .bytes(root.hash)),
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
        let v = Capability.verifyChain(child.entity, included: inc, localPeerID: local.peerID, now: 0,
                                       resolve: resolve, granterPeerID: granterPeerID)
        if v == .allow { return true }
        XCTAssertEqual(v, .authzDeny(code: "capability_denied"), "chain refusal code")
        return false
    }

    // MARK: path 2 — the §6.2 `request` mint check (caller cap = parent, requested = child)

    var peerInstance: Peer?
    func mint(parent parentGrant: CBORValue, child childGrant: CBORValue) async throws -> Bool {
        // No policy entry: the caller cap is the only bound this path measures (landed
        // §6.2 step 3, "only enforces bounds that exist"; the standard `default` entry
        // would ceiling every row at the floor — fix-up F1).
        if peerInstance == nil { peerInstance = try await Peer(seed: seed, seedPolicy: .of([]), conformanceHandlers: true) }
        let p = peerInstance!
        let params = try Model.make(type: "system/capability/request", fields: [("grants", .array([childGrant]))])
        let callerCap = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([parentGrant])),
        ])
        let exec = try Wire.buildExecute(requestID: "ca-mint", uri: "system/capability", operation: "request",
                                         params: params, author: x.identityHash, capability: callerCap.hash)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: x.identityHash,
                                 callerCapability: callerCap.entity, serveBound: nil, outbound: nil)
        let r = try await p.capabilityHandler(operation: "request", requestID: "ca-mint", ctx: ctx).entity.data
        let st = r.uintAt("status")
        if st == 200 { return true }
        // A REQUESTED grant whose constraints/allowances is a present non-null non-map is
        // unreadable at mint: 400 invalid_request BEFORE the subset bound (post-0.8.3.23
        // P-2, MintReadabilityTests). A non-map on the CALLER's side is the bound's: 403.
        let childUnreadable = !Capability.GrantEntry.from(childGrant).extrasWellTyped
        XCTAssertEqual(st, childUnreadable ? 400 : 403, "mint refusal status")
        XCTAssertEqual(r.mapValue("result")?.mapValue("data")?.textAt("code"),
                       childUnreadable ? "invalid_request" : "scope_exceeds_authority", "mint refusal code")
        return false
    }

    /// Ask both paths; both must answer `expected`.
    func both(_ what: String, parent: CBORValue, child: CBORValue, _ expected: Bool) async throws {
        let c = try chain(parent: parent, child: child)
        let mm = try await mint(parent: parent, child: child)
        XCTAssertEqual(c, expected, "chain: \(what)")
        XCTAssertEqual(mm, expected, "mint: \(what)")
    }

    let c1 = [("max_bytes", CBORValue.uint(1024))]
    let a1 = [("rate", CBORValue.uint(10))]

    // PLANT C1.
    func testConstraintDroppedOrChangedFailsTheLink() async throws {
        let pc = m(c1)
        try await both("ANTECEDENT none on either side", parent: grant(), child: grant(), true)
        try await both("ANTECEDENT child carries the constraint byte-equal", parent: grant(constraints: pc),
                       child: grant(constraints: pc), true)
        try await both("ANTECEDENT child adds a constraint the parent lacks", parent: grant(constraints: pc),
                       child: grant(constraints: m(c1 + [("region", .text("eu"))])), true)
        try await both("child drops the parent constraint (absent)", parent: grant(constraints: pc),
                       child: grant(), false)
        try await both("child drops the parent constraint (empty map)", parent: grant(constraints: pc),
                       child: grant(constraints: m([])), false)
        try await both("child changes the constraint value", parent: grant(constraints: pc),
                       child: grant(constraints: m([("max_bytes", .uint(1025))])), false)
        try await both("child changes the constraint value's type", parent: grant(constraints: pc),
                       child: grant(constraints: m([("max_bytes", .text("1024"))])), false)
    }

    // PLANT C2.
    func testAllowanceAddedOrChangedFailsTheLink() async throws {
        let pa = m(a1 + [("burst", .uint(5))])
        try await both("ANTECEDENT child carries a subset of the parent allowances", parent: grant(allowances: pa),
                       child: grant(allowances: m(a1)), true)
        try await both("ANTECEDENT child carries none", parent: grant(allowances: pa), child: grant(), true)
        try await both("child adds an allowance (parent none)", parent: grant(), child: grant(allowances: m(a1)), false)
        try await both("child adds an allowance key the parent lacks", parent: grant(allowances: pa),
                       child: grant(allowances: m(a1 + [("extra", .bool(true))])), false)
        try await both("child changes the allowance value", parent: grant(allowances: pa),
                       child: grant(allowances: m([("rate", .uint(11))])), false)
    }

    // PLANT C3: a present non-map is refused, never read as {}.
    func testNonMapConstraintsOrAllowancesFailTheLink() async throws {
        let nonMaps: [(String, CBORValue)] = [("text", .text("x")), ("array", .array([])),
                                              ("uint", .uint(0))]
        try await both("ANTECEDENT empty maps on both sides", parent: grant(constraints: m([]), allowances: m([])),
                       child: grant(constraints: m([]), allowances: m([])), true)
        // A present `null` is ABSENT, not a non-map (§5.5a `or {}`; cohort rule, as go and ocaml).
        try await both("ANTECEDENT null on both sides", parent: grant(constraints: .null, allowances: .null),
                       child: grant(constraints: .null, allowances: .null), true)
        try await both("ANTECEDENT parent null constraints, child none", parent: grant(constraints: .null),
                       child: grant(), true)
        try await both("null child constraints still drops a parent constraint", parent: grant(constraints: m(c1)),
                       child: grant(constraints: .null), false)
        for (n, v) in nonMaps {
            try await both("parent constraints \(n), child none", parent: grant(constraints: v), child: grant(), false)
            try await both("child constraints \(n), parent none", parent: grant(), child: grant(constraints: v), false)
            try await both("child constraints \(n), parent has one", parent: grant(constraints: m(c1)),
                           child: grant(constraints: v), false)
            try await both("parent allowances \(n), child none", parent: grant(allowances: v), child: grant(), false)
            try await both("child allowances \(n), parent none", parent: grant(), child: grant(allowances: v), false)
            try await both("parent allowances \(n), child has one", parent: grant(allowances: v),
                           child: grant(allowances: m(a1)), false)
        }
    }
}
