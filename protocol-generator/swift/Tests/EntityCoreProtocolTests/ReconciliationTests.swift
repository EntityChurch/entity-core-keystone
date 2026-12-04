// ReconciliationTests.swift — the M1 cohort reconciliation of the 0.8.3.23 sweep
// (SWEEP-RECIPE-0.8.3.20-to-0.8.3.23.md, "SITES — swift (reconciliation, 2026-10-02)").
//
// R1  §1.4 dispatch_path / §6.5: on inbound wire dispatch the WHOLE validate_absolute_path
//     runs on the canonicalized uri, AFTER verify_request (an unauthenticated request keeps
//     its 401) and BEFORE handler resolution: error -> 400 invalid_path. Before this, a
//     `/foo/system/tree` or `./system/tree` uri fell through as LOCAL (extract_peer reads a
//     non-peer-id first segment as the local peer) and answered 404 handler_not_found.
// R2  An ill-typed grant scope fails CLOSED in EVERY dimension: a received grant whose
//     handlers / operations / resources / peers carries a non-text entry, an include or
//     exclude that is not an array, or a scope that is not a map satisfies NO dispatch —
//     at check_permission, the PD-2 gate (and its relaxation) and check_path_permission.
//     The text (§3.6 rule 2) states it for `peers` only; the rest is a cohort fail-closed
//     extension, reported as a spec gap. BEFORE: `Scope.from` compactMapped non-text
//     entries away, so `exclude:[7]` excluded nobody and `include:["*", 7]` read as `*`.
// R3  At mint (configure / request; delegate is 501 here), a `peers` include/exclude
//     present and not an array, or holding a non-text entry -> 400 invalid_request.
//
// PLANTS (each must redden a named test):
//   P1 drop the dispatch-path validate (keep only the form arm)  -> testR1WireInvalidPathIsInvalidPathWhenAuthenticated
//   P2 (inverted by post-0.8.3.24 rev 1 X-2: validate IS before verify_request now; the test
//      below asserts 400 invalid_path, and AddressFloorTests' X2p is the plant)
//   P3 skip GrantEntry.wellFormed at check_permission              -> testR2IllTypedScopeSatisfiesNoDispatch (check_permission rows)
//   P4 skip it at the PD-2 gate                                    -> testR2IllTypedScopeSatisfiesNoDispatch (PD-2 rows)
//   P5 skip it at check_path_permission                            -> testR2IllTypedScopeSatisfiesNoDispatch (check_path_permission rows)
//   P6 skip it on the relaxation                                   -> testR2IllTypedRelaxationRelaxesNothing
//   P7 drop mintPeersRefusal's array/text guards                   -> testR3MintRefusesIllTypedPeers
//   P8 deny everything (wellFormed always false)                   -> testR2WellTypedAntecedentAllowsEverywhere (+ others)

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class ReconciliationTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x90), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x90), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0x91), count: 32))

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    // MARK: - R1 the dispatch path

    func code(_ e: Envelope) -> String? { e.root.data.mapValue("result")?.mapValue("data")?.textAt("code") }

    let badURIs = ["/foo/system/tree", "./system/tree", "../system/tree", "entity://foo/system/tree",
                   "*/system/tree"]

    func withClient(_ body: (PeerClient, String) async throws -> Void) async throws {
        let responder = try await peer()
        let server = try Server(peer: responder, port: 0)
        await server.start()
        let port = await server.port
        let me = x
        let client = try await bounded(10, "handshake") { try await PeerClient.connect(to: port, expecting: await responder.localPeerID, identity: me) }
        try await body(client, local.peerID)
        await client.close()
        await server.stop()
    }

    // PLANT P1: an authenticated EXECUTE whose uri fails validate_absolute_path is
    // 400 invalid_path — never 404 handler_not_found, never a dispatch.
    func testR1WireInvalidPathIsInvalidPathWhenAuthenticated() async throws {
        try await withClient { client, localID in
            let params = try Model.make(type: "system/tree/get-request", fields: [])
            for uri in badURIs {
                let r = try await bounded(10, "execute \(uri)") {
                    try await client.execute(uri: uri, operation: "get", params: params)
                }
                XCTAssertEqual(r.root.data.uintAt("status"), 400, "authenticated \(uri)")
                XCTAssertEqual(code(r), "invalid_path", "authenticated \(uri)")
            }
            // Antecedents: the local namespace in both spellings dispatches; a foreign but
            // VALID peer-id namespace keeps §1.4's 400 invalid_request.
            for uri in ["system/tree", "/" + localID + "/system/tree"] {
                let r = try await bounded(10, "execute \(uri)") {
                    try await client.execute(uri: uri, operation: "get", params: params)
                }
                XCTAssertNotEqual(r.root.data.uintAt("status"), 400, "antecedent \(uri): \(code(r) ?? "")")
                XCTAssertNotEqual(r.root.data.uintAt("status"), 404, "antecedent \(uri)")
            }
            let foreign = "/" + x.peerID + "/system/tree"
            let f = try await bounded(10, "execute foreign") {
                try await client.execute(uri: foreign, operation: "get", params: params)
            }
            XCTAssertEqual(f.root.data.uintAt("status"), 400, "foreign namespace")
            XCTAssertEqual(code(f), "invalid_request", "foreign namespace")
        }
    }

    // The same uris UNAUTHENTICATED: 400 invalid_path — the address gate runs before
    // verify_request in every state (post-0.8.3.24 proposal rev 1, X-2). Until then this row
    // asserted they "keep their 401"; the name is kept for history.
    func testR1WireInvalidPathUnauthenticatedKeepsItsAuthRefusal() async throws {
        try await withClient { client, _ in
            let params = try Model.make(type: "system/tree/get-request", fields: [])
            for uri in badURIs {
                let r = try await bounded(10, "execute \(uri)") {
                    try await client.execute(uri: uri, operation: "get", params: params, includeAuthority: false)
                }
                XCTAssertEqual(r.root.data.uintAt("status"), 400, "unauthenticated \(uri): \(code(r) ?? "")")
                XCTAssertEqual(code(r), "invalid_path", "unauthenticated \(uri)")
            }
        }
    }

    // MARK: - R2 ill-typed scopes, every dimension

    /// A permissive grant; `dim` (when given) replaced by `bad`.
    func grantValue(_ dim: String? = nil, _ bad: CBORValue? = nil) -> CBORValue {
        let good: [(String, CBORValue)] = [
            ("handlers", .textMap([("include", .array([.text("*")]))])),
            ("operations", .textMap([("include", .array([.text("*")]))])),
            ("resources", .textMap([("include", .array([.text("*"), .text("/*/*")]))])),
            ("peers", .textMap([("include", .array([.text("*")]))])),
        ]
        return .textMap(good.map { ($0.0 == dim ? ($0.0, bad!) : $0) })
    }

    /// The ill-typed shapes, each beside a wildcard that would otherwise admit.
    var shapes: [(String, CBORValue)] {
        [
            ("include [*, 7]", .textMap([("include", .array([.text("*"), .uint(7)]))])),
            ("exclude [7]", .textMap([("include", .array([.text("*")])), ("exclude", .array([.uint(7)]))])),
            ("include \"*\" (not an array)", .textMap([("include", .text("*"))])),
            ("exclude \"x\" (not an array)", .textMap([("include", .array([.text("*")])), ("exclude", .text("x"))])),
            ("exclude {} (not an array)", .textMap([("include", .array([.text("*")])), ("exclude", .textMap([]))])),
            ("scope 7 (not a map)", .uint(7)),
        ]
    }

    func checkPermission(_ g: CBORValue, resource: Bool) -> Bool {
        Capability.checkPermission(
            operation: "echo", handlerPattern: "system/validate/echo", targetPeer: local.peerID,
            resourceTarget: resource ? echoResource : nil, grants: [Capability.GrantEntry.from(g)],
            localPeerID: local.peerID, granterFrame: local.peerID)
    }

    var echoResource: Capability.ResourceTarget {
        Capability.ResourceTarget(targets: ["system/handler/system/validate/echo"], exclude: [])
    }

    /// PD-2, ambient arm. The target is the LOCAL peer, so Dimension 4 admits on `*`.
    func gate(_ g: CBORValue) throws -> Bool {
        let own = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([g])),
        ])
        return Capability.checkOutboundSubDispatch(
            localPeerID: local.peerID, targetPeerID: local.peerID, handlerPattern: "system/validate/echo",
            operation: "echo", handlerGrant: own.entity, resource: echoResource,
            cred: nil, included: [:], now: 0, resolve: { _ in nil },
            granterPeerID: { _ in nil })
    }

    func pathPermission(_ g: CBORValue) -> Bool {
        Capability.checkPathPermission(
            operation: "echo", path: "system/handler/system/validate/echo", handlerPattern: "system/validate/echo",
            grants: [Capability.GrantEntry.from(g)], localPeerID: local.peerID)
    }

    // PLANT P8 antecedent: the well-typed grant admits at every site.
    func testR2WellTypedAntecedentAllowsEverywhere() throws {
        let g = grantValue()
        XCTAssertTrue(checkPermission(g, resource: true))
        XCTAssertTrue(checkPermission(g, resource: false))
        XCTAssertTrue(try gate(g))
        XCTAssertTrue(pathPermission(g))
    }

    // PLANTS P3/P4/P5: every dimension x every ill-typed shape x every site DENIES.
    func testR2IllTypedScopeSatisfiesNoDispatch() throws {
        for dim in ["handlers", "operations", "resources", "peers"] {
            for (shape, bad) in shapes {
                let g = grantValue(dim, bad)
                let what = "\(dim) \(shape)"
                XCTAssertFalse(checkPermission(g, resource: true), "\(what): check_permission (resource) ADMITTED")
                XCTAssertFalse(checkPermission(g, resource: false), "\(what): check_permission (no resource) ADMITTED")
                XCTAssertFalse(try gate(g), "\(what): PD-2 gate ADMITTED")
                XCTAssertFalse(pathPermission(g), "\(what): check_path_permission ADMITTED")
            }
        }
    }

    // A second, well-typed grant beside the ill-typed one still authorizes: the bad
    // grant is skipped (`continue`), it does not poison the capability.
    func testR2IllTypedGrantIsSkippedNotFatal() throws {
        let bad = Capability.GrantEntry.from(grantValue("operations", shapes[1].1))
        let good = Capability.GrantEntry.from(grantValue())
        XCTAssertTrue(Capability.checkPermission(
            operation: "echo", handlerPattern: "system/validate/echo", targetPeer: local.peerID,
            resourceTarget: echoResource, grants: [bad, good], localPeerID: local.peerID, granterFrame: local.peerID))
        XCTAssertTrue(Capability.checkPathPermission(
            operation: "echo", path: "system/handler/system/validate/echo", handlerPattern: "system/validate/echo",
            grants: [bad, good], localPeerID: local.peerID))
    }

    // PLANT P6: a target-minted credential whose grant is ill-typed in a non-`peers`
    // dimension relaxes nothing; the same credential well-typed relaxes Dimension 4.
    func testR2IllTypedRelaxationRelaxesNothing() throws {
        func cred(_ ops: CBORValue) throws -> (BuiltEntity, [HashKey: Entity]) {
            let c = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(x.identityHash)), ("grantee", .bytes(local.identityHash)),
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("*")]))])),
                    ("operations", ops),
                    ("resources", .textMap([("include", .array([.text("/*/*")]))])),
                    ("peers", .textMap([("include", .array([.text("*")]))])),
                ])])),
            ])
            var inc: [HashKey: Entity] = [:]
            for e in [c, try x.signatureEntity(target: c.hash), x.peerEntity, local.peerEntity] { inc[HashKey(e.hash)] = e.entity }
            return (c, inc)
        }
        let own = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
                ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
            ])])),
        ])
        func admits(_ c: BuiltEntity, _ inc: [HashKey: Entity]) -> Bool {
            Capability.checkOutboundSubDispatch(
                localPeerID: local.peerID, targetPeerID: x.peerID, handlerPattern: "system/validate/echo",
                operation: "echo", handlerGrant: own.entity, resource: echoResource, cred: c.entity,
                included: inc, now: 0, resolve: { inc[HashKey($0)] },
                granterPeerID: { c in c.data.bytesAt("granter").flatMap { inc[HashKey($0)] }.flatMap { Capability.peerIDOf($0) } })
        }
        let (good, gi) = try cred(.textMap([("include", .array([.text("*")]))]))
        XCTAssertTrue(admits(good, gi), "antecedent: a well-typed target-minted credential did not relax Dimension 4")
        // INVERTED by -I DRAFT 1 (I1): the sender MUST NOT refuse a target-minted credential "on
        // its own `handlers`, `operations`, `peers` or `resources`" — an ill-typed `operations` is
        // the target's to judge on arrival. BEFORE (0.8.3.33): XCTAssertFalse.
        let (bad, bi) = try cred(.textMap([("include", .array([.text("*")])), ("exclude", .array([.uint(7)]))]))
        XCTAssertTrue(admits(bad, bi), "-I: a target-minted credential with operations exclude [7] was refused at the sender")
    }

    // End to end through Peer.dispatch: a signed capability whose `operations` exclude
    // is [7] is 403, the same capability well-typed reads 200.
    func testR2DispatchIllTypedOperationsIsDenied() async throws {
        let p = try await peer()
        let client = try Identity(seed: Array(repeating: 0x93, count: 32))
        let thing = try Model.make(type: "primitive/string", data: .text("rc-thing"))
        await p.store.bind(path: "/" + local.peerID + "/public/thing", thing.entity)
        func get(_ ops: CBORValue, _ tag: String) async throws -> UInt64? {
            let cap = try Model.make(type: "system/capability/token", data: .textMap([
                ("grants", .array([.textMap([
                    ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
                    ("operations", ops),
                    ("resources", .textMap([("include", .array([.text("public/*")]))])),
                ])])),
                ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
                ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
            ]))
            let exec = try Wire.buildExecute(
                requestID: "rc-\(tag)", uri: "/" + local.peerID + "/system/tree", operation: "get",
                params: try Model.make(type: "system/tree/get-request", fields: []),
                author: client.identityHash, capability: cap.hash, resourceTargets: ["public/thing"],
                audience: local.peerID)
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: [
                try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
                try local.signatureEntity(target: cap.hash), local.peerEntity]))
            return try await p.dispatchEstablished(env, as: client).response.entity.data.uintAt("status")
        }
        let ok = try await get(.textMap([("include", .array([.text("get")]))]), "good")
        XCTAssertEqual(ok, 200, "antecedent: a well-typed capability")
        let bad = try await get(.textMap([("include", .array([.text("get")])), ("exclude", .array([.uint(7)]))]), "bad")
        XCTAssertEqual(bad, 403, "operations exclude [7] authorized a read")
    }

    // MARK: - R3 mint

    func mintGrants(_ peers: CBORValue) -> CBORValue {
        .array([.textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
            ("operations", .textMap([("include", .array([.text("get")]))])),
            ("resources", .textMap([("include", .array([.text("app/*")]))])),
            ("peers", peers),
        ])])
    }

    func mint(_ p: Peer, _ op: String, _ grants: CBORValue) async throws -> (UInt64?, String?) {
        let params: BuiltEntity
        switch op {
        case "configure":
            params = try Model.make(type: "system/capability/policy-entry", fields: [
                ("peer_pattern", .text("default")), ("grants", grants)])
        case "request":
            params = try Model.make(type: "system/capability/request", fields: [("grants", grants)])
        default:
            params = try Model.make(type: "system/capability/delegate-request", fields: [("grants", grants)])
        }
        let callerCap = try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(x.identityHash)),
            ("grants", .array([.textMap([
                ("handlers", .textMap([("include", .array([.text("*")]))])),
                ("operations", .textMap([("include", .array([.text("*")]))])),
                ("resources", .textMap([("include", .array([.text("*"), .text("/*/*")]))])),
                ("peers", .textMap([("include", .array([.text("*")]))])),
            ])])),
        ])
        let exec = try Wire.buildExecute(requestID: "rc-mint", uri: "system/capability", operation: op,
                                         params: params, author: x.identityHash, capability: callerCap.hash)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: x.identityHash,
                                 callerCapability: callerCap.entity, serveBound: nil, outbound: nil)
        let r = try await p.capabilityHandler(operation: op, requestID: "rc-mint", ctx: ctx).entity.data
        let st = r.uintAt("status")
        return (st, st == 200 ? nil : r.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    // PLANT P7.
    func testR3MintRefusesIllTypedPeers() async throws {
        let p = try await peer()
        let star: CBORValue = .array([.text("*")])
        let bad: [(String, CBORValue)] = [
            ("include \"*\" (not an array)", .textMap([("include", .text("*"))])),
            ("exclude \"x\" (not an array)", .textMap([("include", star), ("exclude", .text("x"))])),
            ("include [*, 7]", .textMap([("include", .array([.text("*"), .uint(7)]))])),
            ("exclude [7]", .textMap([("include", star), ("exclude", .array([.uint(7)]))])),
        ]
        for op in ["configure", "request"] {
            let ok = try await mint(p, op, mintGrants(.textMap([("include", star), ("exclude", .array([.text(local.peerID)]))])))
            XCTAssertEqual(ok.0, 200, "antecedent: \(op) with a well-typed peers scope: \(ok.1 ?? "")")
            for (what, v) in bad {
                let r = try await mint(p, op, mintGrants(v))
                XCTAssertEqual(r.0, 400, "\(op) peers \(what)")
                XCTAssertEqual(r.1, "invalid_request", "\(op) peers \(what)")
            }
        }
        let d = try await mint(p, "delegate", mintGrants(bad[0].1))
        XCTAssertEqual(d.0, 501, "delegate is not implemented on this peer")
    }
}
