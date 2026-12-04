// TargetCanonicalTests.swift — R-T of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19: §5.2
// `canonical_peer_id` on the TARGET operand of the `peers` match (0.8.3.20, register
// F91). The proposal's five cases plus case 6 (ours), each driven at check_permission
// AND at the §1.4 PD-2 gate. No oracle check at either oracle asks any of them; this
// file is the gate.
//
// PLANTS (each must redden a named row):
//   T1 match the target raw in `peersMatch`           → cases 1, 2, 5, 6 (with the
//      unresolvable-target guard kept, 1, 2, 6 — case 5 then needs T3)
//   T2 drop canonical_peer_id's scope-embedded arm    → case 6 (case 1 does NOT see
//      it: the fail-closed arm denies an unresolvable target anyway)
//   T3 match the raw target when it is unresolvable   → case 5
//   T4 the `peers` match always false                 → cases 4, 6

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class TargetCanonicalTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x80), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x80), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x81), count: 32))   // Z, and X in case 6
    let y = try! Identity(seed: Array(repeating: UInt8(0x82), count: 32))   // Y, the excluded peer

    func sha(_ id: Identity) -> String { Capability.sha256FormPeerID(publicKey: id.publicKey) }

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    func peersValue(include: [String], exclude: [String]?) -> CBORValue {
        var peers: [(String, CBORValue)] = [("include", .array(include.map { .text($0) }))]
        if let exclude { peers.append(("exclude", .array(exclude.map { .text($0) }))) }
        return .textMap(peers)
    }

    /// check_permission for an EXECUTE whose target peer is `target`, spelled exactly as
    /// given, with the peer's own store-backed canonicalizer.
    func permits(_ p: Peer, target: String, include: [String], exclude: [String]?) async -> Bool {
        let g = Capability.GrantEntry.from(.textMap([
            ("handlers", .textMap([("include", .array([.text("*")]))])),
            ("operations", .textMap([("include", .array([.text("*")]))])),
            ("resources", .textMap([("include", .array([.text("*")]))])),
            ("peers", peersValue(include: include, exclude: exclude)),
        ]))
        let canonical = await p.peerCanonicalizer()
        return Capability.checkPermission(
            operation: "get", handlerPattern: "system/tree", targetPeer: target, resourceTarget: nil,
            grants: [g], localPeerID: local.peerID, granterFrame: local.peerID, canonicalPeer: canonical)
    }

    /// The PD-2 gate, ambient arm (no credential): the handler grant's `peers` decides.
    func gateAdmits(_ p: Peer, target: String, include: [String], exclude: [String]?) async throws -> Bool {
        let own = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
                ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
                ("peers", peersValue(include: include, exclude: exclude)),
            ])])),
        ])
        let canonical = await p.peerCanonicalizer()
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: target, handlerPattern: "system/validate/echo",
            operation: "echo", handlerGrant: own.entity,
            resource: Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: []),
            cred: nil, included: [:], now: 0, resolve: { _ in nil },
            granterPeerID: { _ in nil }, isRevoked: { _ in false }, canonicalPeer: canonical)
    }

    func assertBothDeny(_ p: Peer, _ what: String, target: String, include: [String], exclude: [String]?,
                        file: StaticString = #filePath, line: UInt = #line) async throws {
        let cp = await permits(p, target: target, include: include, exclude: exclude)
        XCTAssertFalse(cp, "\(what): check_permission ADMITTED", file: file, line: line)
        let gate = try await gateAdmits(p, target: target, include: include, exclude: exclude)
        XCTAssertFalse(gate, "\(what): PD-2 gate ADMITTED", file: file, line: line)
    }

    func assertBothAllow(_ p: Peer, _ what: String, target: String, include: [String], exclude: [String]?,
                         file: StaticString = #filePath, line: UInt = #line) async throws {
        let cp = await permits(p, target: target, include: include, exclude: exclude)
        XCTAssertTrue(cp, "\(what): check_permission REFUSED", file: file, line: line)
        let gate = try await gateAdmits(p, target: target, include: include, exclude: exclude)
        XCTAssertTrue(gate, "\(what): PD-2 gate REFUSED", file: file, line: line)
    }

    // Case 1 — the discriminating vector. Y's key is not recorded; the identity-form
    // exclude embeds it. PLANT T1.
    func testSha256TargetOfExcludedPeerUnrecordedDenies() async throws {
        let p = try await peer()
        try await assertBothDeny(p, "case 1 (Y SHA-256, not recorded)", target: sha(y),
                                 include: ["*"], exclude: [y.peerID])
    }

    // Case 2 — the same with Y's key recorded. PLANT T1.
    func testSha256TargetOfExcludedPeerRecordedDenies() async throws {
        let p = try await peer()
        await p.store.putEntity(y.peerEntity.entity)
        try await assertBothDeny(p, "case 2 (Y SHA-256, recorded)", target: sha(y),
                                 include: ["*"], exclude: [y.peerID])
    }

    // Case 3 — control: Y in identity form. Denied before R-T as well.
    func testIdentityTargetOfExcludedPeerDenies() async throws {
        let p = try await peer()
        try await assertBothDeny(p, "case 3 (Y identity)", target: y.peerID,
                                 include: ["*"], exclude: [y.peerID])
    }

    // Case 4 — positive control: Z ≠ Y in canonical form is admitted at both sites, so
    // the denials above are not a grant that admits nothing. PLANT T4.
    func testOtherPeerIsAdmitted() async throws {
        let p = try await peer()
        try await assertBothAllow(p, "case 4 (Z canonical)", target: x.peerID,
                                  include: ["*"], exclude: [y.peerID])
    }

    // Case 5 — an unresolvable target does not satisfy even `*`. PLANTS T1, T3.
    func testUnresolvableTargetDenies() async throws {
        let p = try await peer()
        try await assertBothDeny(p, "case 5 (unrecorded SHA-256 handle under include *)", target: sha(x),
                                 include: ["*"], exclude: nil)
    }

    // Antecedent of case 5: the SAME handle resolves once its key is recorded, so case 5
    // denies for the reason it names and not because a SHA-256 target never matches.
    func testRecordedSha256TargetIsAdmitted() async throws {
        let p = try await peer()
        await p.store.putEntity(x.peerEntity.entity)
        try await assertBothAllow(p, "antecedent of case 5 (recorded SHA-256 handle under include *)",
                                  target: sha(x), include: ["*"], exclude: nil)
    }

    // Case 6 (ours; not in the proposal's §3) — the ONLY row that sees the scope-embedded
    // arm. With the third fail-closed arm in place every DENY case above denies whether
    // or not that arm exists, so it needs an ALLOW row: include X in identity form,
    // target X in SHA-256 form, X's key NOT recorded. PLANTS T1, T2, T4.
    func testSha256TargetResolvesFromTheScopesOwnIdentityEntry() async throws {
        let p = try await peer()
        try await assertBothAllow(p, "case 6 (X SHA-256 under include [X identity], not recorded)",
                                  target: sha(x), include: [x.peerID], exclude: nil)
    }
}
