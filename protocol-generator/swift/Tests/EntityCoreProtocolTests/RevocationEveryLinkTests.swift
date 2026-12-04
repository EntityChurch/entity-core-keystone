// RevocationEveryLinkTests.swift — post-0.8.3.25 rev 3 S-7: revocation at every link,
// markers grow-only, and a granter may revoke what it granted (K-23). The wire arms
// (intermediate, leaf, marker delete) are driven by the oracle's K-23 checks; this file
// holds the arm the oracle does not drive — (b), a granter revoking its own link with no
// revoke capability — plus the in-process statement of the other three. Ported from the
// go peer's revocation_every_link_test.go.
//
// BEFORE (source read, 2026-10-06; go measured all five M1 peers red on the wire the same
// day): `isRevoked` read only the presented token and the root, and BROKE out of the walk
// on an unresolvable parent and answered NOT revoked (fail-open); tree put bound anything
// under revocations/; `revoke` overwrote an existing marker.
//
// PLANTS (run 2026-10-06 in output/scratch/plant-s7-swift/{R1,R3,R4}, `swift test --filter
// RevocationEveryLinkTests`; each copy reddened exactly the test named, the other three green):
//   R1 isRevoked checks only the presented token and the root → testS7IntermediateLink
//      (1 failure: "a marker on the intermediate link l1 must revoke the chain presented at l2")
//   R2 drop the inRevocationSubtree guard in tree put           → NOT caught here (not run): this
//      file never drives tree put; the oracle's wire check revocation_marker_delete_refused is
//      that guard's only test
//   R3 granterMayRevoke returns false                           → testS7GranterRevokesOwnLink
//      (3 failures: the three granter rows)
//   R4 granterMayRevoke matches the grantee as well             → testS7GranterRevokesOwnLink
//      (2 failures: "Y is l1's grantee", "Z is l2's grantee")

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class RevocationEveryLinkTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xB0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xB0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xB1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xB3), count: 32))

    struct Chain {
        let peer: Peer
        let root: BuiltEntity, l1: BuiltEntity, l2: BuiltEntity
        let inc: [HashKey: Entity]
    }

    /// Every dimension wide, resources bounded to the root peer's namespace.
    func grant() -> CBORValue {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        return .textMap([
            ("handlers", any), ("operations", any),
            ("resources", .textMap([("include", .array([.text("/" + local.peerID + "/*")]))])),
            ("peers", any),
        ])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)),
            ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array([grant()])),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    /// local → X (root) → Y (l1) → Z (l2), every link signed by its granter.
    func chain() async throws -> Chain {
        let peer = try await Peer(seed: localSeed)
        let root = try token(local, x, parent: nil)
        let l1 = try token(x, y, parent: root.hash)
        let l2 = try token(y, z, parent: l1.hash)
        var inc: [HashKey: Entity] = [:]
        for e in [local.peerEntity, x.peerEntity, y.peerEntity, z.peerEntity, root, l1, l2,
                  try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash),
                  try y.signatureEntity(target: l2.hash)] {
            inc[HashKey(e.hash)] = e.entity
        }
        return Chain(peer: peer, root: root, l1: l1, l2: l2, inc: inc)
    }

    func revokeExec(by: Identity, _ target: BuiltEntity) throws -> BuiltEntity {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target.hash))])
        return try Wire.buildExecute(requestID: "s7", uri: "system/capability", operation: "revoke",
                                     params: params, author: by.identityHash)
    }

    func revoke(_ c: Chain, by: Identity, _ target: BuiltEntity) async throws {
        let exec = try revokeExec(by: by, target)
        let ctx = HandlerContext(execute: exec.entity, included: c.inc, pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: by.identityHash,
                                 callerCapability: nil, serveBound: nil, outbound: nil)
        let r = try await c.peer.capabilityHandler(operation: "revoke", requestID: "s7", ctx: ctx).entity.data
        XCTAssertEqual(r.uintAt("status"), 200, "antecedent: revoke must answer 200")
    }

    func verify(_ c: Chain, _ cap: BuiltEntity) -> Verdict {
        let inc = c.inc
        return Capability.verifyChain(
            cap.entity, included: inc, localPeerID: local.peerID, now: nowMillis(),
            resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    // PLANT R1.
    func testS7IntermediateLink() async throws {
        let c = try await chain()
        XCTAssertEqual(verify(c, c.l2), .allow, "ANTECEDENT: the three-link chain must verify")
        var revoked = await c.peer.isRevoked(cap: c.l2.entity, capHash: c.l2.hash, snapshot: c.inc)
        XCTAssertFalse(revoked, "ANTECEDENT: nothing revoked yet")
        try await revoke(c, by: local, c.l1)
        revoked = await c.peer.isRevoked(cap: c.l2.entity, capHash: c.l2.hash, snapshot: c.inc)
        XCTAssertTrue(revoked, "a marker on the intermediate link l1 must revoke the chain presented at l2")
        revoked = await c.peer.isRevoked(cap: c.root.entity, capHash: c.root.hash, snapshot: c.inc)
        XCTAssertFalse(revoked, "revoking l1 must not revoke its parent")
    }

    func testS7UnresolvableLinkIsRevoked() async throws {
        let c = try await chain()
        let thin: [HashKey: Entity] = [HashKey(c.l2.hash): c.l2.entity]  // l1 resolves nowhere
        let revoked = await c.peer.isRevoked(cap: c.l2.entity, capHash: c.l2.hash, snapshot: thin)
        XCTAssertTrue(revoked, "a link that does not resolve must read as revoked (fail closed)")
    }

    func testS7MarkerSubtreeGrowOnly() async throws {
        let c = try await chain()
        try await revoke(c, by: local, c.l1)
        let path = c.peer.revocationMarkerPath(c.l1.hash)
        guard let before = await c.peer.store.hashAt(path: path) else {
            return XCTFail("ANTECEDENT: revoke must bind a marker")
        }
        let marker = await c.peer.store.getAt(path: path)
        XCTAssertEqual(marker?.data.bytesAt("revoked_by"), local.identityHash,
                       "the marker records who revoked")
        // A second revoke never overwrites the marker.
        try await revoke(c, by: x, c.l1)
        let after = await c.peer.store.hashAt(path: path)
        XCTAssertEqual(after, before, "a second revoke must not overwrite the marker")
        XCTAssertTrue(c.peer.inRevocationSubtree(path), "the marker path must be inside the grow-only subtree")
        XCTAssertTrue(c.peer.inRevocationSubtree("/" + local.peerID + "/system/capability/revocations"),
                      "the subtree root itself is inside")
        XCTAssertFalse(c.peer.inRevocationSubtree("/" + local.peerID + "/system/capability/revocationsX"),
                       "a sibling path that merely shares the prefix is not in the subtree")
    }

    // S-7 grow-only under concurrency (2026-10-06, ported from go b0554cae): `revoke` writes
    // its marker through `Store.bindIfAbsent`, the check and the write in ONE actor step.
    // PLANT (run 2026-10-06): bindIfAbsent as an unconditional `bind` + `return true` → this
    // test's two last asserts fail, and testS7MarkerSubtreeGrowOnly's no-overwrite assert too.
    func testS7BindIfAbsentKeepsTheFirstBinding() async throws {
        let store = Store()
        let path = "/" + local.peerID + "/system/capability/revocations/aa"
        let first = try Model.make(type: "system/capability/revocation",
                                   data: .textMap([("token", .bytes([0x01])), ("revoked_at", .uint(1))]))
        let second = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes([0x01])), ("revoked_at", .uint(2))]))
        XCTAssertNotEqual(first.hash, second.hash, "ANTECEDENT: the two markers must differ")
        let boundFirst = await store.bindIfAbsent(path: path, first.entity)
        XCTAssertTrue(boundFirst, "bindIfAbsent on an empty path must bind")
        let boundSecond = await store.bindIfAbsent(path: path, second.entity)
        XCTAssertFalse(boundSecond, "bindIfAbsent on a bound path must report false")
        let now = await store.hashAt(path: path)
        XCTAssertEqual(now, first.hash, "the first binding must survive the second call")
    }

    // PLANTS R3, R4.
    func testS7GranterRevokesOwnLink() async throws {
        let c = try await chain()
        let rows: [(Identity, BuiltEntity, Bool, String)] = [
            (x, c.l1, true, "X granted l1"),
            (x, c.l2, true, "X granted a link above l2"),
            (y, c.l2, true, "Y granted l2"),
            (y, c.l1, false, "Y is l1's grantee, not a granter at or above it"),
            (z, c.l2, false, "Z is l2's grantee and granted nothing"),
            (z, c.root, false, "Z granted nothing on root's chain"),
        ]
        for (by, target, want, why) in rows {
            let got = await c.peer.granterMayRevoke(execute: try revokeExec(by: by, target).entity, included: c.inc) != nil
            XCTAssertEqual(got, want, "granterMayRevoke: \(why)")
        }
    }
}
