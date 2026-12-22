// CallerPathTests.swift — R-a of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: §6.8 row 1 is TWO
// authorities. Every tree access and every listing entry is `check_caller_path` (§6.3,
// 0.8.3.1) — the caller's capability AND the serve bound (0.8.3.2) — and a path the
// request's own `resource.exclude` covers is omitted from an expansion (§5.4, 0.8.3.1).
//
// Wire-invisible in the both-ALLOW case (proposal §3), and no oracle implements a
// 0.8.3.x rule: these tests are the gate. Each names the PLANT that turns it red.
//
// The serve bound is narrowed by binding a `max_scope` onto the tree's own handler
// entity — the tree ships with the default self-grant, which covers every local path.
// Most rows drive the FULL dispatch chain (signed EXECUTE, included capability), so the
// wiring from dispatch into the handler context is under test too. One row —
// "reach never authorizes" — calls the tree handler directly, because through dispatch
// `check_permission` refuses the uncovered caller first and the row would hold for an
// adjacent reason.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class CallerPathTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x41), count: 32)
    let client = try! Identity(seed: Array(repeating: 0x42, count: 32))

    struct Fixture {
        let peer: Peer
        let local: Identity
        let cap: BuiltEntity
        let capSig: BuiltEntity
    }

    func treeGrant(_ ops: [String], _ resources: [String]) -> CBORValue {
        SeedGrant(handlers: ["system/tree"], resources: resources, operations: ops).toValue()
    }

    /// A peer with entities at app/{a,c}/{x,y}, and a capability IT grants to `client`
    /// covering `callerRes` for `ops`.
    func fixture(_ callerRes: [String], ops: [String] = ["get"]) async throws -> Fixture {
        let peer = try await Peer(seed: seed)
        let local = try Identity(seed: seed)
        for path in ["app/a/x", "app/a/y", "app/c/x", "app/c/y"] {
            let e = try Model.make(type: "primitive/string", data: .text(path))
            await peer.store.bind(path: "/" + local.peerID + "/" + path, e.entity)
        }
        let cap = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([treeGrant(ops, callerRes)])),
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(UInt64(Date().timeIntervalSince1970 * 1000))),
        ]))
        return Fixture(peer: peer, local: local, cap: cap, capSig: try local.signatureEntity(target: cap.hash))
    }

    /// Narrow the tree's serve bound by declaring a `max_scope` on its handler entity.
    func declareTreeReach(_ f: Fixture, _ resources: [String]) async throws {
        let h = try Model.make(type: "system/handler", fields: [
            ("interface", .text("system/handler/system/tree")),
            ("max_scope", .array([treeGrant(["get", "put"], resources)])),
        ])
        // AL1 (2026-12-07): a tree WRITE over the installed tree's handler entity keeps the compiled
        // body (bound by installed pattern); the re-declared `max_scope` is the bound it serves
        // under. PLANT: bind the body to the installed manifest's hash → these rows go RED (501).
        await f.peer.store.bind(path: "/" + f.peer.localPeerID + "/system/tree", h.entity)
    }

    /// Dispatch a signed tree EXECUTE through the whole chain; returns (status, result data).
    func send(_ f: Fixture, op: String, target: String, exclude: [String] = [],
              params: BuiltEntity? = nil) async throws -> (UInt64?, CBORValue?) {
        let p = try params ?? Model.make(type: "system/tree/get-request", fields: [])
        var resource: [(String, CBORValue)] = [("targets", .array([.text(target)]))]
        if !exclude.isEmpty { resource.append(("exclude", .array(exclude.map { .text($0) }))) }
        let exec = try Model.make(type: Wire.executeType, data: .textMap([
            ("request_id", .text("ra-\(op)-\(target)")),
            ("uri", .text("/" + f.local.peerID + "/system/tree")),
            ("operation", .text(op)),
            ("params", try CBOR.decode(p.bytes)),
            ("resource", .textMap(resource)),
            ("author", .bytes(client.identityHash)),
            ("audience", .text(f.local.peerID)),
            ("capability", .bytes(f.cap.hash)),
        ]))
        let sig = try client.signatureEntity(target: exec.hash)
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(
            root: exec, included: [sig, client.peerEntity, f.cap, f.capSig, f.local.peerEntity]))
        let resp = try await f.peer.dispatchEstablished(env, as: client).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data"))
    }

    func listed(_ r: (UInt64?, CBORValue?), file: StaticString = #filePath, line: UInt = #line) -> [String] {
        XCTAssertEqual(r.0, 200, "listing answered \(r.0.map(String.init) ?? "nil")", file: file, line: line)
        let pairs = r.1?.mapValue("entries")?.mapPairs ?? []
        XCTAssertEqual(r.1?.uintAt("count"), UInt64(pairs.count), "count is not the filtered total", file: file, line: line)
        return pairs.compactMap { $0.key.textValue }.sorted()
    }

    // (1′) antecedent: the caller covers P and the bound (the default) covers P.
    func testCallerAndBoundAllowServes() async throws {
        let f = try await fixture(["app/a/*"])
        let (status, _) = try await send(f, op: "get", target: "app/a/x")
        XCTAssertEqual(status, 200, "both authorities cover app/a/x")
    }

    // An empty own grant serves nothing (§6.8 0.8.3.26: a handler with no `max_scope` is
    // bounded by its own grant; §6.2: a handler declaring nothing gets an EMPTY grant). The
    // tree's entity is rebound declaring nothing — no `max_scope` — so its bound is its own
    // grant, `grants: []`. The caller's token covers the target; the request is refused.
    // PLANTS: read an empty `grants` array as absent and absent as "no ceiling" in
    // `Capability.serveBound`; or let `pathPermitted` serve on a `nil` bound.
    func testHandlerDeclaringNothingServesNothing() async throws {
        let f = try await fixture(["app/a/*"])
        let h = try Model.make(type: "system/handler", fields: [
            ("interface", .text("system/handler/system/tree")),
        ])
        // AL1 (2026-12-07): a tree WRITE over the installed tree's handler entity keeps the compiled
        // body (bound by installed pattern); the re-declared `max_scope` is the bound it serves
        // under. PLANT: bind the body to the installed manifest's hash → these rows go RED (501).
        await f.peer.store.bind(path: "/" + f.peer.localPeerID + "/system/tree", h.entity)
        // M1 alignment A3 (2026-12-07): the tree declares no grant scope (only `max_scope`), so it
        // holds NO grant (§6.2 0.8.3.29); with `max_scope` gone too, its bound is §6.8 item 1's
        // "otherwise admits nothing" — `nil` here, which dispatch reads as the empty bound.
        // BEFORE: an EMPTY own grant, `grants: []`, was the bound.
        let grant = await f.peer.store.getAt(path: Capability.grantPath(localPeerID: f.local.peerID, pattern: "system/tree"))
        XCTAssertNil(grant, "precondition: the tree holds no own grant")
        let bound = await f.peer.serveBound(pattern: "system/tree", handlerGrant: grant)
        XCTAssertNil(bound, "no max_scope and no grant: no bound, which admits nothing")
        let (status, data) = try await send(f, op: "get", target: "app/a/x")
        XCTAssertEqual(status, 403, "a handler declaring nothing served a covered caller")
        XCTAssertEqual(data?.textAt("code"), "capability_denied")
    }

    // (1) the ceiling binds: caller covers P, the declared reach does not.
    // PLANTS: make `checkCallerPath` return after the caller check; or revert the tree
    // `get` site to a caller-only `checkPathPermission`; or have dispatch build the
    // bound without reading the handler entity (`serveBound(handler: nil, ...)`).
    func testServeBoundBindsTheCallerOnGet() async throws {
        let f = try await fixture(["app/a/*"])
        try await declareTreeReach(f, ["app/c/*"])
        let (status, _) = try await send(f, op: "get", target: "app/a/x")
        XCTAssertEqual(status, 403, "caller covers app/a/x but the serve bound does not")
    }

    // The same pair at the tree `put` site.
    // PLANT: revert the `put` site to a caller-only `checkPathPermission`.
    func testServeBoundBindsTheCallerOnPut() async throws {
        let entity = try Model.make(type: "primitive/string", data: .text("z"))
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        let open = try await fixture(["app/a/*"], ops: ["put"])
        let (okStatus, _) = try await send(open, op: "put", target: "app/a/z", params: params)
        XCTAssertEqual(okStatus, 200, "ANTECEDENT: both authorities cover the put")
        let f = try await fixture(["app/a/*"], ops: ["put"])
        try await declareTreeReach(f, ["app/c/*"])
        let (status, _) = try await send(f, op: "put", target: "app/a/z", params: params)
        XCTAssertEqual(status, 403, "caller covers the put target but the serve bound does not")
    }

    // R-c case (3): reach never authorizes — the bound covers P, the caller does not.
    // Called on the handler directly (see the header). PLANT: make `checkCallerPath`
    // skip the principal check (authorize on the serve bound alone).
    func testReachNeverAuthorizes() async throws {
        let f = try await fixture(["app/c/*"])
        try await declareTreeReach(f, ["app/a/*"])
        let p = f.local.peerID
        let exec = try Wire.buildExecute(requestID: "ra-reach", uri: "/" + p + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: f.cap.hash,
                                         resourceTargets: ["app/a/x"])
        let grant = await f.peer.store.getAt(path: Capability.grantPath(localPeerID: p, pattern: "system/tree"))
        let bound = await f.peer.serveBound(pattern: "/" + p + "/system/tree", handlerGrant: grant)
        XCTAssertEqual(bound?.first?.resources.include, ["app/a/*"], "precondition: the declared reach is the bound")
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                                 resourceTarget: Capability.ResourceTarget(targets: ["app/a/x"], exclude: []),
                                 callerIdentityHash: client.identityHash, callerCapability: f.cap.entity,
                                 serveBound: bound, outbound: nil)
        let resp = try await f.peer.treeHandler(operation: "get", requestID: "ra-reach", ctx: ctx)
        XCTAssertEqual(resp.entity.data.uintAt("status"), 403, "the serve bound covers app/a/x but the caller does not")
    }

    // §6.8 "never absent": a context with NO serve bound refuses rather than serving
    // unbounded. Unreachable through dispatch since R-d (a missing grant is refused
    // before any handler), so driven on the handler directly, with its antecedent.
    // PLANT: `guard let bound = ctx.serveBound else { return true }` in pathPermitted.
    func testNoServeBoundDenies() async throws {
        let f = try await fixture(["app/a/*"])
        let p = f.local.peerID
        let exec = try Wire.buildExecute(requestID: "ra-nobound", uri: "/" + p + "/system/tree", operation: "get",
                                         params: try Model.make(type: "system/tree/get-request", fields: []),
                                         author: client.identityHash, capability: f.cap.hash,
                                         resourceTargets: ["app/a/x"])
        func run(_ bound: [Capability.GrantEntry]?) async throws -> UInt64? {
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                                     resourceTarget: Capability.ResourceTarget(targets: ["app/a/x"], exclude: []),
                                     callerIdentityHash: client.identityHash, callerCapability: f.cap.entity,
                                     serveBound: bound, outbound: nil)
            return try await f.peer.treeHandler(operation: "get", requestID: "ra-nobound", ctx: ctx).entity.data.uintAt("status")
        }
        let withBound = try await run((Peer.builtinMaxScope(for: "system/tree") ?? []).map { Capability.GrantEntry.from($0) })
        XCTAssertEqual(withBound, 200, "ANTECEDENT: the same context with a bound serves")
        let without = try await run(nil)
        XCTAssertEqual(without, 403, "no serve bound must refuse, never serve unbounded")
    }

    // (2) the listing filter takes both sets, and its antecedent through the same call.
    // PLANT: filter listing entries on the caller capability only.
    func testListingFiltersOnBothAuthorities() async throws {
        let f = try await fixture(["app/a/*"])
        let before = listed(try await send(f, op: "get", target: "app/a/"))
        XCTAssertEqual(before, ["x", "y"], "ANTECEDENT: both entries list under the default bound")
        try await declareTreeReach(f, ["app/a/y"])
        let after = listed(try await send(f, op: "get", target: "app/a/"))
        XCTAssertEqual(after, ["y"], "the listing ignored the serve bound")
    }

    // (3) the request's own exclude binds the expansion (the capability covers both),
    // and its antecedent. PLANT: delete the `coveredByCallerExclude` test in buildListing.
    func testCallerExcludeBindsTheListing() async throws {
        let f = try await fixture(["app/c/*"])
        let before = listed(try await send(f, op: "get", target: "app/c/"))
        XCTAssertEqual(before, ["x", "y"], "ANTECEDENT: both entries list with no exclude")
        let after = listed(try await send(f, op: "get", target: "app/c/", exclude: ["app/c/x"]))
        XCTAssertEqual(after, ["y"], "the request's own resource.exclude did not bind the listing")
    }

    // MARK: - R-n of SWEEP-RECIPE-0.8.3.13-to-0.8.3.19 (0.8.3.17) — an AUDIT pin

    // (a) check_path_permission over a NULL authority, and over one that is not a
    // capability (a `grants` array on another type), DENIES; the same grants in a real
    // token ALLOW, so the denial is the authority's and not the path's.
    // PLANT N1: treat a null authority as covering everything (peer-root grants).
    func testRnNullAuthorityDenies() async throws {
        let f = try await fixture(["app/a/*"])
        let p = f.local.peerID, pat = "system/tree", path = "/" + p + "/app/a/x"
        XCTAssertFalse(Capability.checkPathPermission(operation: "get", path: path, handlerPattern: pat,
                                                      authority: nil, localPeerID: p), "a null authority was ALLOWED")
        let notCap = try Model.make(type: "primitive/any", data: .textMap([("grants", .array([treeGrant(["get"], ["app/a/*"])]))]))
        XCTAssertFalse(Capability.checkPathPermission(operation: "get", path: path, handlerPattern: pat,
                                                      authority: notCap.entity, localPeerID: p),
                       "an authority that is not a capability was ALLOWED")
        XCTAssertTrue(Capability.checkPathPermission(operation: "get", path: path, handlerPattern: pat,
                                                     authority: f.cap.entity, localPeerID: p),
                      "ANTECEDENT: a grant over app/a/* refused app/a/x")
    }

    // (b) the Level-2 property: same caller, no authority over app/a/ — an EXISTING path
    // and an ABSENT one get byte-identical (status, code). Called on the handler
    // directly (dispatch's check_permission would refuse first, for an adjacent reason).
    // PLANT N2: resolve the path's existence before `pathPermitted` (404 for the absent one).
    func testRnNoExistenceOracle() async throws {
        let f = try await fixture(["app/c/*"])
        let p = f.local.peerID
        let grant = await f.peer.store.getAt(path: Capability.grantPath(localPeerID: p, pattern: "system/tree"))
        let bound = await f.peer.serveBound(pattern: "/" + p + "/system/tree", handlerGrant: grant)
        func get(_ target: String) async throws -> (UInt64?, String?) {
            let exec = try Wire.buildExecute(requestID: "rn", uri: "/" + p + "/system/tree", operation: "get",
                                             params: try Model.make(type: "system/tree/get-request", fields: []),
                                             author: client.identityHash, capability: f.cap.hash,
                                             resourceTargets: [target])
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/tree", suffix: "",
                                     resourceTarget: Capability.ResourceTarget(targets: [target], exclude: []),
                                     callerIdentityHash: client.identityHash, callerCapability: f.cap.entity,
                                     serveBound: bound, outbound: nil)
            let r = try await f.peer.treeHandler(operation: "get", requestID: "rn", ctx: ctx).entity.data
            return (r.uintAt("status"), r.mapValue("result")?.mapValue("data")?.textAt("code"))
        }
        let present = try await get("app/a/x"), absent = try await get("app/a/never-bound")
        XCTAssertEqual(present.0, absent.0, "existing \(present), absent \(absent) — the answer depends on existence")
        XCTAssertEqual(present.1, absent.1, "existing \(present), absent \(absent) — the answer depends on existence")
        XCTAssertEqual(present.0, 403, "an uncovered path answered \(present)")
        XCTAssertEqual(present.1, "capability_denied")
    }
}
