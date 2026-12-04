// ServeBoundTests.swift — R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: the serve bound
// (§6.3 `serve_bound`, 0.8.3.2) and the default self-grant it falls back to (§6.8,
// normative since 0.8.2.3).
//
// No oracle check sees any of this — the pinned and candidate oracles implement no
// 0.8.3.x rule — so these tests are the gate. Each names the PLANT that turns it red;
// each refusal row is paired with an antecedent through the same call.
//
// Proposal §7 case (3), "reach never authorizes", needs check_caller_path and lands with
// R-a (CallerPathTests). Case (4), standing authority via a continuation's
// dispatch_capability, is N/A: this peer has no continuation extension, and nothing is
// invented to fake it.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ServeBoundTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x31), count: 32)

    func enc(_ v: CBORValue) throws -> [UInt8] { try CBOR.encode(v) }

    func ownGrants(_ peer: Peer, _ pattern: String) async throws -> CBORValue {
        let g = await peer.store.getAt(path: Capability.grantPath(localPeerID: peer.localPeerID, pattern: pattern))
        let grants = try XCTUnwrap(g?.data.mapValue("grants"), "no own grant for \(pattern)")
        return grants
    }

    func grantEntry(handlers: [String], ops: [String], resources: [String]) -> CBORValue {
        SeedGrant(handlers: handlers, resources: resources, operations: ops).toValue()
    }

    /// Register a handler with a manifest carrying `extra` fields (and an optional
    /// request-level `requested_scope`).
    func register(_ peer: Peer, _ pattern: String, _ extra: [(String, CBORValue)] = [],
                  requestedScope: CBORValue? = nil) async throws {
        var manifest: [(String, CBORValue)] = [("name", .text(pattern)), ("operations", .map([]))]
        manifest += extra
        var req: [(String, CBORValue)] = [("manifest", .textMap(manifest))]
        if let rs = requestedScope { req.append(("requested_scope", rs)) }
        try await peer.registerHandler(pattern: pattern, request: .textMap(req))
    }

    // PLANT: `Peer.ownGrants(for:)` returns `[]` again for the non-outbound handlers.
    func testBootstrapTreeTakesTheDefaultSelfGrant() async throws {
        let peer = try await Peer(seed: seed)
        let got = try await ownGrants(peer, "system/tree")
        XCTAssertEqual(try enc(got), try enc(.array(Capability.defaultSelfGrant)),
                       "system/tree's own grant is not §6.8's default self-grant — it is the serve bound of a handler with no max_scope")
    }

    // The default is PINNED, so its shape is too: peers OMITTED (local only), never "*".
    // PLANT: add `("peers", ...["*"])` to `Capability.defaultSelfGrant`.
    func testDefaultSelfGrantShape() throws {
        let entries = Capability.defaultSelfGrant
        XCTAssertEqual(entries.count, 1)
        let g = try XCTUnwrap(entries.first)
        XCTAssertNil(g.mapValue("peers"), "default self-grant names `peers`; §6.8 pins it OMITTED")
        let e = Capability.GrantEntry.from(g)
        XCTAssertEqual(e.handlers.include, ["*"])
        XCTAssertEqual(e.operations.include, ["*"])
        XCTAssertEqual(e.resources.include, ["/*/*"])
    }

    // PLANT: initialise register's grant scope to `[]` instead of the default.
    func testRegisterWithNoScopeTakesTheDefault() async throws {
        let peer = try await Peer(seed: seed)
        try await register(peer, "app/rc-default")
        let got = try await ownGrants(peer, "app/rc-default")
        XCTAssertEqual(try enc(got), try enc(.array(Capability.defaultSelfGrant)),
                       "a handler declaring neither requested_scope nor internal_scope did not get the default")
    }

    // Antecedent of the test above: an EXPLICIT empty scope is kept ("MAY be empty").
    // PLANT: treat an empty internal_scope as absent.
    func testRegisterWithExplicitEmptyScopeKeepsIt() async throws {
        let peer = try await Peer(seed: seed)
        try await register(peer, "app/rc-empty", [("internal_scope", .array([]))])
        let g = try await ownGrants(peer, "app/rc-empty")
        XCTAssertEqual(g.arrayValue?.count, 0, "explicit internal_scope [] was replaced — the default is for ABSENT, not empty")
    }

    // §6.13: requested_scope OR internal_scope — the request's scope wins.
    // PLANT: test internal_scope before requested_scope.
    func testRegisterRequestedScopeBeatsInternalScope() async throws {
        let peer = try await Peer(seed: seed)
        let requested = CBORValue.array([grantEntry(handlers: ["system/tree"], ops: ["get"], resources: ["app/rq/*"])])
        let internalScope = CBORValue.array([grantEntry(handlers: ["system/tree"], ops: ["put"], resources: ["app/in/*"])])
        try await register(peer, "app/rc-req", [("internal_scope", internalScope)], requestedScope: requested)
        let got = try await ownGrants(peer, "app/rc-req")
        XCTAssertEqual(try enc(got), try enc(requested))
    }

    // Proposal §7 case (1): a declared reach IS the bound, not the own grant.
    // PLANT: drop the max_scope arm of `Capability.serveBound`, or stop carrying
    // max_scope onto the handler entity in `registerHandler`.
    func testServeBoundIsTheDeclaredMaxScope() async throws {
        let peer = try await Peer(seed: seed)
        let reach = CBORValue.array([grantEntry(handlers: ["system/tree"], ops: ["get"], resources: ["app/rc/*"])])
        try await register(peer, "app/rc-reach", [("internal_scope", .array([])), ("max_scope", reach)])
        let grant = await peer.store.getAt(path: Capability.grantPath(localPeerID: peer.localPeerID, pattern: "app/rc-reach"))
        let b = await peer.serveBound(pattern: "app/rc-reach", handlerGrant: grant)
        let bound = try XCTUnwrap(b, "no bound for a registered handler")
        XCTAssertEqual(bound.count, 1, "serve bound is not the declared max_scope (own grant is empty)")
        XCTAssertEqual(bound.first?.resources.include, ["app/rc/*"])
    }

    // Proposal §7 case (2), the antecedent of (1): no max_scope -> the OWN grant.
    // PLANT: answer "no ceiling" (nil, or the default wildcard) when max_scope is
    // absent — the EXTENSION-TREE §8.5 reduction §6.8 names.
    func testServeBoundDefaultsToTheOwnGrant() async throws {
        let peer = try await Peer(seed: seed)
        try await register(peer, "app/rc-own", [("internal_scope", .array([]))])
        let grant = await peer.store.getAt(path: Capability.grantPath(localPeerID: peer.localPeerID, pattern: "app/rc-own"))
        let b = await peer.serveBound(pattern: "app/rc-own", handlerGrant: grant)
        let bound = try XCTUnwrap(b, "no bound although the own grant exists")
        XCTAssertEqual(bound.count, 0, "serve bound without max_scope is not the (empty) own grant")
    }

    // §6.8: never absent. No own grant and no declared reach is "no bound", which the
    // caller treats as a refusal — never "unbounded".
    // PLANT: return the default self-grant (or any wildcard) when the grant is nil.
    func testServeBoundWithNoOwnGrantIsNoBound() async throws {
        let peer = try await Peer(seed: seed)
        let b = await peer.serveBound(pattern: "system/tree", handlerGrant: nil)
        XCTAssertNil(b, "serveBound answered a bound for a handler with no own grant")
    }

    // The tree walk hands the dispatcher an ABSOLUTE pattern. The declared max_scope
    // must be found from either spelling.
    // PLANT: drop the prefix strip in `Peer.serveBound(pattern:handlerGrant:)` — the
    // absolute form then misses the handler entity and the own grant answers.
    func testServeBoundReadsMaxScopeFromTheAbsolutePattern() async throws {
        let peer = try await Peer(seed: seed)
        let reach = CBORValue.array([grantEntry(handlers: ["system/tree"], ops: ["get"], resources: ["app/abs/*"])])
        try await register(peer, "app/rc-abs", [("max_scope", reach)])
        let grant = await peer.store.getAt(path: Capability.grantPath(localPeerID: peer.localPeerID, pattern: "app/rc-abs"))
        let b = await peer.serveBound(pattern: "/" + peer.localPeerID + "/app/rc-abs", handlerGrant: grant)
        let bound = try XCTUnwrap(b)
        XCTAssertEqual(bound.first?.resources.include, ["app/abs/*"],
                       "serve bound from the absolute pattern is not the declared max_scope")
    }
}
