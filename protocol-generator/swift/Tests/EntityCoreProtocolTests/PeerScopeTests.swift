// PeerScopeTests.swift — R-g of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: `resolve_peer_scope`
// (§5.2, 0.8.2.29; CONFORMANCE-MATRIX fn ¹⁴(a)). §1.5 FORM canonicalization of the
// `peers` dimension before the literal match, fail-closed asymmetric: an unresolvable
// include is DROPPED, an unresolvable exclude SKIPS THE GRANT. Applied at every `peers`
// matcher — check_permission, and the PD-2 gate's Dimension 4 on the handler's grant AND
// on a credential's relaxation. No oracle check gates any of it; this file is the gate.
//
// Carried from the go vanguard: the plant "keep an unresolvable include verbatim"
// survives every row whose target is in identity form, because a verbatim SHA-256
// string can never equal an identity-form target. The row that catches it spells the
// TARGET in the same SHA-256 form (`testUnresolvableIncludeDoesNotMatchItsOwnSpelling`).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class PeerScopeTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x80), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x80), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x81), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0x82), count: 32))

    func sha(_ id: Identity) -> String { Capability.sha256FormPeerID(publicKey: id.publicKey) }

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    func grant(include: [String], exclude: [String]? = nil) -> Capability.GrantEntry {
        var peers: [(String, CBORValue)] = [("include", .array(include.map { .text($0) }))]
        if let exclude { peers.append(("exclude", .array(exclude.map { .text($0) }))) }
        return .from(.textMap([
            ("handlers", .textMap([("include", .array([.text("*")]))])),
            ("operations", .textMap([("include", .array([.text("*")]))])),
            ("resources", .textMap([("include", .array([.text("*")]))])),
            ("peers", .textMap(peers)),
        ]))
    }

    /// check_permission for an EXECUTE whose target peer is `target`, with the peer's
    /// own store-backed resolver.
    func allows(_ p: Peer, target: String, _ g: Capability.GrantEntry) async -> Bool {
        let canonical = await p.peerCanonicalizer()
        return Capability.checkPermission(
            operation: "get", handlerPattern: "system/tree", targetPeer: target, resourceTarget: nil,
            grants: [g], localPeerID: local.peerID, granterFrame: local.peerID, canonicalPeer: canonical)
    }

    // Precondition of every SHA-256 row: the two spellings really differ.
    func testTheTwoSpellingsDiffer() {
        XCTAssertNotEqual(sha(x), x.peerID)
        XCTAssertEqual(Capability.canonicalPeerID(x.peerID, peers: []), x.peerID)
        XCTAssertNil(Capability.canonicalPeerID(sha(x), peers: []), "a SHA-256 handle with no key on hand")
        XCTAssertEqual(Capability.canonicalPeerID(sha(x), peers: [x.peerEntity.entity]), x.peerID)
    }

    // Regression: an identity-form include matches as before.
    func testIdentityFormIncludeMatches() async throws {
        let p = try await peer()
        let ok = await allows(p, target: x.peerID, grant(include: [x.peerID]))
        XCTAssertTrue(ok)
    }

    // (1) a SHA-256-form include RESOLVES when X's key is on hand.
    // PLANT G1: match `peers` literally (skip resolvePeerScope in `peersMatch`).
    func testSha256FormIncludeResolves() async throws {
        let p = try await peer()
        await p.store.putEntity(x.peerEntity.entity)
        let ok = await allows(p, target: x.peerID, grant(include: [sha(x)]))
        XCTAssertTrue(ok, "SHA-256-form include of X, X's system/peer stored: refused — the form was not canonicalized")
    }

    // (3) the same include with X's key NOT on hand is dropped, leaving no peers.
    // (Recipe row; the plant it was written for survives it — see the next row.)
    func testUnresolvableIncludeIsDropped() async throws {
        let p = try await peer()
        let ok = await allows(p, target: x.peerID, grant(include: [sha(x)]))
        XCTAssertFalse(ok, "an unresolvable include authorized target X")
    }

    // (3b) the row that separates DROPPING an unresolvable include from KEEPING it
    // verbatim: the target is spelled in the same SHA-256 form.
    // PLANT G2: keep an unresolvable include verbatim instead of dropping it.
    func testUnresolvableIncludeDoesNotMatchItsOwnSpelling() async throws {
        let p = try await peer()
        let ok = await allows(p, target: sha(x), grant(include: [sha(x)]))
        XCTAssertFalse(ok, "an unresolvable include authorized a target spelled the same way — it must be DROPPED")
    }

    // (2′) antecedent: `*` minus a RESOLVABLE exclude Y still admits X.
    func testResolvableExcludeAdmitsOthers() async throws {
        let p = try await peer()
        await p.store.putEntity(y.peerEntity.entity)
        let ok = await allows(p, target: x.peerID, grant(include: ["*"], exclude: [sha(y)]))
        XCTAssertTrue(ok, "antecedent: include * exclude Y (resolvable) refused X")
    }

    // (2) `*` minus an UNRESOLVABLE exclude refuses the grant.
    // PLANT G3: drop an unresolvable exclude instead of answering nil (the fail-open).
    func testUnresolvableExcludeRefusesTheGrant() async throws {
        let p = try await peer()
        let ok = await allows(p, target: x.peerID, grant(include: ["*"], exclude: [sha(y)]))
        XCTAssertFalse(ok, "include * with an UNRESOLVABLE exclude authorized X — the grant must be skipped")
    }

    // (2) on the RESOLVED path: Y in SHA-256 form, Y stored, target Y → excluded.
    // PLANT G4: keep the exclude in its presented spelling (append `p`, not `c`).
    func testResolvedExcludeBindsItsPeer() async throws {
        let p = try await peer()
        await p.store.putEntity(y.peerEntity.entity)
        let ok = await allows(p, target: y.peerID, grant(include: ["*"], exclude: [sha(y)]))
        XCTAssertFalse(ok, "a resolvable SHA-256-form exclude of Y did not exclude target Y")
    }

    // MARK: - the PD-2 gate (§1.4) — two more `peers` matchers

    var echoResource: Capability.ResourceTarget {
        Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: [])
    }

    func echoGrant(peers: CBORValue?) -> BuiltEntity {
        var g: [(String, CBORValue)] = [
            ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
            ("operations", .textMap([("include", .array([.text("echo")]))])),
            ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
        ]
        if let peers { g.append(("peers", peers)) }
        return try! Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap(g)])),
        ])
    }

    func gate(_ p: Peer, target: Identity, handlerGrant: BuiltEntity, cred: BuiltEntity?,
              included: [HashKey: Entity] = [:]) async -> Bool {
        let canonical = await p.peerCanonicalizer()
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: target.peerID, handlerPattern: "system/validate/echo",
            operation: "echo", handlerGrant: handlerGrant.entity, resource: echoResource,
            cred: cred?.entity, included: included, now: 0, resolve: { included[HashKey($0)] },
            granterPeerID: { c in c.data.bytesAt("granter").flatMap { included[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } },
            isRevoked: { _ in false }, canonicalPeer: canonical)
    }

    // The handler grant's own `peers` names X in SHA-256 form, X resolvable.
    // PLANT G5: match the grant's `peers` literally in checkOutboundSubDispatch.
    func testOutboundGateResolvesTheGrantsPeers() async throws {
        let p = try await peer()
        await p.store.putEntity(x.peerEntity.entity)
        let own = echoGrant(peers: .textMap([("include", .array([.text(sha(x))]))]))
        let ok = await gate(p, target: x, handlerGrant: own, cred: nil)
        XCTAssertTrue(ok, "PD-2: a SHA-256-form peers include of a resolvable X refused the dispatch to X")
    }

    /// A credential minted by `x` naming the local peer, whose `peers` is
    /// `{include: ["*"], exclude: [sha(y)]}` — the relaxation Dimension 4 relaxes TO.
    func relaxingCredential() throws -> (BuiltEntity, [HashKey: Entity]) {
        let cred = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(x.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap([
                ("peers", .textMap([("include", .array([.text("*")])), ("exclude", .array([.text(sha(y))]))])),
            ])])),
        ])
        let sig = try x.signatureEntity(target: cred.hash)
        var inc: [HashKey: Entity] = [:]
        for e in [cred, sig, x.peerEntity, local.peerEntity] { inc[HashKey(e.hash)] = e.entity }
        return (cred, inc)
    }

    // ANTECEDENT of the next row: the same relaxation with Y RESOLVABLE relaxes
    // Dimension 4 to X (the handler grant alone, default peers = local, would refuse).
    func testRelaxationWithResolvableExcludeRelaxes() async throws {
        let p = try await peer()
        await p.store.putEntity(y.peerEntity.entity)
        let (cred, inc) = try relaxingCredential()
        let unrelaxed = await gate(p, target: x, handlerGrant: echoGrant(peers: nil), cred: nil, included: inc)
        XCTAssertFalse(unrelaxed, "precondition: the handler grant alone must refuse a foreign target")
        let relaxed = await gate(p, target: x, handlerGrant: echoGrant(peers: nil), cred: cred, included: inc)
        XCTAssertTrue(relaxed, "antecedent: X's credential with a resolvable exclude did not relax Dimension 4")
    }

    // The credential's relaxation is a `peers` matcher too: an UNRESOLVABLE exclude in
    // it relaxes NOTHING. PLANT G6: match the relaxation literally.
    func testRelaxationWithUnresolvableExcludeRelaxesNothing() async throws {
        let p = try await peer()
        let (cred, inc) = try relaxingCredential()
        let ok = await gate(p, target: x, handlerGrant: echoGrant(peers: nil), cred: cred, included: inc)
        XCTAssertFalse(ok, "a relaxation whose exclude cannot be resolved admitted the dispatch")
    }

    // MARK: - the wire path uses the store-backed resolver

    // End to end through `Peer.dispatch`: a capability whose `peers` names the LOCAL
    // peer in SHA-256 form (its own system/peer is in the store from bootstrap) reads.
    // ANTECEDENT: the same capability in identity form reads.
    // PLANT G7: `dispatchInner` hands check_permission a resolver with no keys
    // (`Capability.peerCanonicalizer(peers: [])`).
    func testDispatchResolvesASha256FormPeersInclude() async throws {
        let p = try await peer()
        let client = try Identity(seed: Array(repeating: 0x83, count: 32))
        let thing = try Model.make(type: "primitive/string", data: .text("rg-thing"))
        await p.store.bind(path: "/" + local.peerID + "/public/thing", thing.entity)
        func get(_ peersSpelling: String) async throws -> UInt64? {
            let g = SeedGrant(handlers: ["system/tree"], resources: ["public/*"], operations: ["get"], peers: [peersSpelling])
            let cap = try Model.make(type: "system/capability/token", data: .textMap([
                ("grants", .array([g.toValue()])), ("granter", .bytes(local.identityHash)),
                ("grantee", .bytes(client.identityHash)),
                ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
            ]))
            let exec = try Wire.buildExecute(
                requestID: "rg-\(peersSpelling)", uri: "/" + local.peerID + "/system/tree", operation: "get",
                params: try Model.make(type: "system/tree/get-request", fields: []),
                author: client.identityHash, capability: cap.hash, resourceTargets: ["public/thing"])
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
                try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
                try local.signatureEntity(target: cap.hash), local.peerEntity]))
            return await p.dispatch(env, connID: 1, outbound: nil).response.entity.data.uintAt("status")
        }
        let identityForm = try await get(local.peerID)
        XCTAssertEqual(identityForm, 200, "antecedent: identity-form peers include of the local peer")
        let shaForm = try await get(sha(local))
        XCTAssertEqual(shaForm, 200, "SHA-256-form peers include of the local peer refused on the wire path")
    }
}
