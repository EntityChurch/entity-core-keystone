// IDraft1Tests.swift — post-0.8.3.33 PROPOSAL -I DRAFT 1 (amended 2026-11-17): on an outbound
// sub-dispatch the sender checks that the TARGET MINTED a presented credential, and the target
// decides what it covers. Rows from the proposal's §6 table.
//
//   §6 row                                                           here
//   rooted at a peer other than the target → not relaxed             testUnchangedRefusals (third-peer root)
//   leaf grantee is not this peer → not relaxed                      testUnchangedRefusals (wrong grantee)
//   handler grant does not cover, valid credential (COMPOSE/BYPASS)  testUnchangedRefusals (compose)
//   target-minted, REVOKED → sent                                    testRevokedTargetMintedCredentialIsSent (peer level)
//   target-minted, EXPIRED → sent                                    testTargetMintedCredentialIsSent (expired)
//   target-minted, NOT COVERING → sent                               testTargetMintedCredentialIsSent (non-covering)
//   target-minted single grant, UNREADABLE peers / constraints → sent  testTargetMintedCredentialIsSent
//   delegated credential, UNREADABLE CHILD link → not presented      testUnreadableChildLinkIsNotPresentedAuthority
//
// Every "sent" row was REFUSED at the sender before -I (0.8.3.33's coverage clause), so each is
// an A/B against the code this round replaced.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class IDraft1Tests: XCTestCase {

    let local = try! Identity(seed: Array(repeating: 0x31, count: 32))
    let target = try! Identity(seed: Array(repeating: 0x32, count: 32))
    let third = try! Identity(seed: Array(repeating: 0x33, count: 32))

    let now: UInt64 = 10_000_000

    func cap(granter: Identity, grantee: Identity, grants: [CBORValue], parent: [UInt8]? = nil,
             expiresAt: UInt64? = nil) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [("granter", .bytes(granter.identityHash)),
                                        ("grantee", .bytes(grantee.identityHash)),
                                        ("grants", .array(grants)), ("created_at", .uint(1))]
        if let parent { f.append(("parent", .bytes(parent))) }
        if let expiresAt { f.append(("expires_at", .uint(expiresAt))) }
        return try Model.make(type: "system/capability/token", fields: f)
    }

    func with(_ g: CBORValue, _ k: String, _ v: CBORValue) -> CBORValue {
        guard case .map(var pairs) = g else { return g }
        pairs.removeAll { $0.key == .text(k) }
        pairs.append((key: .text(k), value: v))
        return .map(pairs)
    }

    var narrowGrant: BuiltEntity {
        try! cap(granter: local, grantee: local, grants: Peer.ownGrants(for: "system/validate/dispatch-outbound"))
    }

    /// `checkOutboundSubDispatch` on the narrow dispatch-outbound grant, echo at `target`,
    /// presenting `cred` with `extra` (signatures, links) in the bundle.
    func gate(_ cred: BuiltEntity?, _ extra: [BuiltEntity], handlerGrant: BuiltEntity? = nil,
              operation: String = "echo") -> Bool {
        var inc: [HashKey: Entity] = [:]
        for p in [local, target, third] { inc[HashKey(p.identityHash)] = p.peerEntity.entity }
        for e in extra + [cred].compactMap({ $0 }) { inc[HashKey(e.hash)] = e.entity }
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: target.peerID, handlerPattern: "system/validate/echo",
            operation: operation, handlerGrant: (handlerGrant ?? narrowGrant).entity,
            resource: Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: []),
            cred: cred?.entity, included: inc, now: now, resolve: { inc[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
    }

    func signed(_ c: BuiltEntity, by id: Identity) throws -> [BuiltEntity] { [try id.signatureEntity(target: c.hash)] }

    func testTargetMintedCredentialIsSent() throws {
        func sent(_ grants: [CBORValue], expiresAt: UInt64? = nil, _ what: String) throws {
            let c = try cap(granter: target, grantee: local, grants: grants, expiresAt: expiresAt)
            XCTAssertTrue(gate(c, try signed(c, by: target)), "-I: \(what) is SENT — the target decides")
        }
        XCTAssertFalse(gate(nil, []), "ANTECEDENT: ambient, a foreign target is refused (Dimension 4)")
        try sent([readableAnyGrant], "control: a readable, covering, valid credential")
        try sent([readableAnyGrant], expiresAt: 1_000, "an EXPIRED credential")
        try sent([.textMap([("handlers", .textMap([("include", .array([.text("system/other")]))])),
                            ("operations", .textMap([("include", .array([.text("nothing")]))])),
                            ("resources", .textMap([("include", .array([.text("/x/y")]))]))])],
                 "a credential that does NOT COVER the request")
        try sent([with(readableAnyGrant, "peers", .textMap([("include", .array([.text("garbage")]))]))],
                 "a single grant whose `peers` is UNREADABLE")
        try sent([with(readableAnyGrant, "constraints", .uint(7))], "a single grant whose `constraints` is UNREADABLE (7)")
        try sent([], "a credential with no grants at all")
    }

    func testUnchangedRefusals() throws {
        let foreign = try cap(granter: third, grantee: local, grants: [readableAnyGrant])
        XCTAssertFalse(gate(foreign, try signed(foreign, by: third)), "rooted at a peer other than the target: not presented")
        let wrongGrantee = try cap(granter: target, grantee: third, grants: [readableAnyGrant])
        XCTAssertFalse(gate(wrongGrantee, try signed(wrongGrantee, by: target)), "leaf grantee not this peer: not presented")
        let unsigned = try cap(granter: target, grantee: local, grants: [readableAnyGrant])
        XCTAssertFalse(gate(unsigned, []), "a chain that does not verify (no signature): not presented")
        // COMPOSE / BYPASS (§9 unchanged): a valid credential, the handler's own grant not covering.
        let valid = try cap(granter: target, grantee: local, grants: [readableAnyGrant])
        XCTAssertTrue(gate(valid, try signed(valid, by: target)), "ANTECEDENT: the valid credential relaxes")
        XCTAssertFalse(gate(valid, try signed(valid, by: target), operation: "not-echo"),
                       "the handler's grant gates Dimensions 1-3: a credential is not a grant")
    }

    func testUnreadableChildLinkIsNotPresentedAuthority() throws {
        let mid = third
        let root = try cap(granter: target, grantee: mid, grants: [readableAnyGrant])
        func chain(_ childGrant: CBORValue) throws -> (BuiltEntity, [BuiltEntity]) {
            let child = try cap(granter: mid, grantee: local, grants: [childGrant], parent: root.hash)
            return (child, [root, try target.signatureEntity(target: root.hash), try mid.signatureEntity(target: child.hash)])
        }
        let (good, gx) = try chain(readableAnyGrant)
        XCTAssertTrue(gate(good, gx), "ANTECEDENT: a delegated credential rooted at the target relaxes")
        let (bad, bx) = try chain(with(readableAnyGrant, "constraints", .uint(7)))
        XCTAssertFalse(gate(bad, bx), "an unreadable grant on a CHILD link fails attenuation: not presented authority")
        let (bad2, bx2) = try chain(with(readableAnyGrant, "peers", .textMap([("include", .array([.text("garbage")]))])))
        XCTAssertFalse(gate(bad2, bx2), "an unreadable `peers` on a CHILD link fails attenuation")
    }

    /// Revocation is the target's: a marker THIS peer holds for the credential no longer refuses
    /// it (the sender's `isRevoked` read is deleted). Driven through the peer's own gate.
    func testRevokedTargetMintedCredentialIsSent() async throws {
        let p = try await Peer(seed: Array(repeating: 0x31, count: 32), conformanceHandlers: true)
        let c = try cap(granter: target, grantee: local, grants: [readableAnyGrant])
        let marker = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes(c.hash)), ("revoked_at", .uint(5))]))
        await p.store.bind(path: p.revocationMarkerPath(c.hash), marker.entity)
        let ownGrant = await p.validateOwnGrant(pattern: "system/validate/dispatch-outbound")
        let own = try XCTUnwrap(ownGrant)
        let exec = try Model.make(type: "primitive/any", fields: [("x", .uint(1))])
        let ctx = HandlerContext(execute: exec.entity, included: [HashKey(local.identityHash): local.peerEntity.entity],
                                 pattern: "system/validate/dispatch-outbound", suffix: "", resourceTarget: nil,
                                 callerIdentityHash: nil, callerCapability: nil, handlerGrant: own,
                                 serveBound: nil, outbound: nil)
        let ok = try await p.authorizeOutboundSubDispatch(
            target: "/" + target.peerID + "/system/validate/echo", operation: "echo", cred: c.entity,
            granters: [target.peerEntity.entity], capSigs: [try target.signatureEntity(target: c.hash).entity], ctx: ctx)
        XCTAssertTrue(ok, "-I: a credential this peer holds a marker for is SENT; the target judges revocation")
        let ambient = try await p.authorizeOutboundSubDispatch(
            target: "/" + target.peerID + "/system/validate/echo", operation: "echo", cred: nil,
            granters: [], capSigs: [], ctx: ctx)
        XCTAssertFalse(ambient, "control: ambient, the foreign target is refused")
    }
}
