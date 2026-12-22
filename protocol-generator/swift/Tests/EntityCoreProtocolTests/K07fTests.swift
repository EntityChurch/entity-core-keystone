// K07fTests.swift — pass 2 of K-07f-1 (2026-12-07): arch's rulings on core -H DRAFT 1, -F
// Amendment 3 (§12: F10–F13) and -G Amendment 1 (§10: G4), plus keystone's drifts 1 and 3, as a
// generated peer owes them. One row group per item; every row has its control.
//
//   item  row                                                                      test
//   K1    H-1 a presented `primitive/any` with a token's fields → 403              testK1H1PresentedEntityOfAnotherType
//         H-2 the same entity as the MIDDLE link of three → 403                    testK1H2ParentLinkOfAnotherType
//         H-3 stored authority: a persisted link of another type → 403             testK1H3StoredAuthorityLinkOfAnotherType
//             permission_denied at dispatch-time grant validation
//         H2  check_grant_covers: a non-token with token fields → DENY             testK1H2CheckGrantCoversReadsTheType
//   K2    F-11 the naming names an EXPIRED unrevoked root                          testK2F11NamingCountsAnExpiredRoot
//   K4    F-12 a policy entry that does not decode is dead (floor only)            testK4F12UndecodableEntryIsDead
//   K5    `minted_under: null` is absent at both stored readers, the naming        testK5NullMintedUnderIsAbsent
//         and the presented chain (controls: text/int refused, absent)            testK5PresentedNullMintedUnderIsNotCarried
//   K6    F13: a null caller capability at revoke/configure → 403, nothing         testK6NullCapabilityIsNoAuthority
//         written (control: the owner capability → written)
//   K7    G-5 the entry dispatch matched (first in order passing every test)       testK7G5MatchedEntryIsTheOneDispatchMatched
//   K8    drift 1: a tree-written compiled empty-scope handler → 501; at           testK8TreeWrittenNoScopeHandlerIs501
//         `system/validate/echo` with conformance OFF → 501, echo does not run;
//         control: non-empty internal_scope → 403 permission_denied
//   K9    drift 3: the peer's own register of a compiled empty-scope handler      testK9OwnRegisterOfNoScopeHandlerWritesNoGrant
//         writes no grant; a caller's register writes all five
//
// K3 (-F F11) has NO row of its own: the only homes on this peer that store `minted_under` are the
// handler grants `register` writes and the policy entries `configure` writes, and `issuedRootsFor`
// already walks both (FoldFTests.testF3Widened…, testF8…). Confirmed, not widened.
//
// PLANTS (2026-12-07, each in a scratch copy of the source, full suite, then the copy restored):
//   K1a drop the type test at every site (chain step, stored walk, check_grant_covers) → H-1,
//       H-2, H-3 and the check_grant_covers row red.
//   K1b test only the PRESENTED capability's type at the chain step → H-2 red (H-1 stays green).
//   K2  restore the expiry filter in `rootNamed` → F-11 red.
//   K4  read an undecodable entry as absent (`matchedPolicyEntry` skips it) → F-12 red.
//   K5  read `minted_under: null` as undecodable again → both K5 rows red.
//   K6  treat a null caller capability as the peer's own act at revoke/configure → K6 red.
//   K7  select the matched entry by `operations`/`handlers` alone → G-5 red.
//   K8a restrict the no-grant-scope exception to installed built-ins → K8 rows 1–2 red.
//   K8b bind bodies by pattern regardless of installation → K8 row 2 red (the echo body runs).
//   K9  the peer's own register mints the empty grant again → K9 red.

import XCTest
import Foundation
@testable import EntityCoreProtocol

/// K9 (2026-12-07): a register request declaring a NON-EMPTY grant scope, for the rows whose
/// subject is the grant a peer-own `register` writes — since K9, a peer-own register of a compiled
/// handler with no grant scope writes none.
func k9ScopedRequest() -> CBORValue {
    .textMap([("requested_scope", .array([SeedGrant(handlers: ["system/tree"], resources: ["app/k9/*"],
                                                    operations: ["get"]).toValue()]))])
}

final class K07fTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xA1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xA1), count: 32))
    let v = try! Identity(seed: Array(repeating: UInt8(0xA2), count: 32))   // V, holds a root R
    let w = try! Identity(seed: Array(repeating: UInt8(0xA3), count: 32))   // W, the middle grantee
    let a = try! Identity(seed: Array(repeating: UInt8(0xA4), count: 32))   // A, presents
    let r = try! Identity(seed: Array(repeating: UInt8(0xA5), count: 32))   // R, the withdrawn identity
    let q = try! Identity(seed: Array(repeating: UInt8(0xA6), count: 32))   // Q, another peer

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ s: [String]) -> CBORValue { .textMap([("include", .array(s.map { .text($0) }))]) }
    func grant(_ handler: String, _ op: String, peers: [String]? = nil,
               allowances: [(String, CBORValue)]? = nil) -> CBORValue {
        var f: [(String, CBORValue)] = [("handlers", scope([handler])), ("operations", scope([op])),
                                        ("resources", scope([lp + "*"]))]
        if let p = peers { f.append(("peers", scope(p))) }
        if let al = allowances { f.append(("allowances", .textMap(al))) }
        return .textMap(f)
    }
    var tget: CBORValue { grant("system/tree", "get") }
    func nonce() -> CBORValue { .bytes((0..<16).map { _ in UInt8.random(in: 0...255) }) }

    /// A link of `type` (a token, or another type carrying a token's fields) from `from` to `to`.
    func link(_ type: String = "system/capability/token", from: Identity, to: Identity, grants: [CBORValue],
              parent: [UInt8]? = nil, extra: [(String, CBORValue)] = []) throws -> BuiltEntity {
        var f: [(String, CBORValue)] = [
            ("granter", .bytes(from.identityHash)), ("grantee", .bytes(to.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 60_000)), ("nonce", nonce()),
        ]
        if let parent { f.append(("parent", .bytes(parent))) }
        f += extra
        return try Model.make(type: type, fields: f)
    }

    struct Resp { let status: UInt64?; let code: String?; let included: [BuiltEntity] }

    /// One EXECUTE as `by` through `dispatchEstablished` (which records the roots the fixture signed
    /// with the local key).
    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: Int(by.seed[0]), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), included: d.included)
    }

    /// `tree:get` of `system/type/system/peer` (a read `tget` covers) under `cap`.
    func present(_ peer: Peer, by: Identity, _ cap: BuiltEntity, _ inc: [BuiltEntity], rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []), cap: cap.hash,
                       included: inc + [cap], targets: ["system/type/system/peer"], rid: rid)
    }

    func expect(_ x: Resp, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(x.status, status, "\(what): status (code \(x.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(x.code, code, "\(what): code", file: file, line: line) }
    }

    // MARK: - K1: every link a system/capability/token (core -H)

    /// H-1: R = local→V (tget). C carries a token's fields (granter V, grantee A, parent R, grants
    /// within R), is of type `primitive/any`, and is signed by V. A presents C → 403
    /// capability_denied. CONTROL: C as a `system/capability/token`, the same fields → served.
    func testK1H1PresentedEntityOfAnotherType() async throws {
        let peer = try await Peer(seed: localSeed)
        let root = try link(from: local, to: v, grants: [tget])
        for (n, (type, want, code)) in [("primitive/any", UInt64(403), "capability_denied" as String?),
                                        ("system/capability/token", UInt64(200), nil)].enumerated() {
            let c = try link(type, from: v, to: a, grants: [tget], parent: root.hash)
            let inc = [root, try local.signatureEntity(target: root.hash), local.peerEntity, v.peerEntity,
                       try v.signatureEntity(target: c.hash)]
            expect(try await present(peer, by: a, c, inc, rid: "h1-\(n)"), want, code, "H-1, C of type \(type)")
        }
    }

    /// H-2: R = local→V, M (V→W, parent R) of type `primitive/any`, signed by V; leaf L (W→A, parent
    /// M) a token signed by W. A presents L → 403 capability_denied. CONTROL: M a token → served.
    func testK1H2ParentLinkOfAnotherType() async throws {
        let peer = try await Peer(seed: localSeed)
        let root = try link(from: local, to: v, grants: [tget])
        for (n, (type, want, code)) in [("primitive/any", UInt64(403), "capability_denied" as String?),
                                        ("system/capability/token", UInt64(200), nil)].enumerated() {
            let m = try link(type, from: v, to: w, grants: [tget], parent: root.hash)
            let leaf = try link(from: w, to: a, grants: [tget], parent: m.hash)
            let inc = [root, try local.signatureEntity(target: root.hash), local.peerEntity, v.peerEntity,
                       w.peerEntity, m, try v.signatureEntity(target: m.hash), try w.signatureEntity(target: leaf.hash)]
            expect(try await present(peer, by: a, leaf, inc, rid: "h2-\(n)"), want, code, "H-2, middle link of type \(type)")
        }
    }

    /// H-3 (in process): the handler grant at `app/h3` (the handler declares a grant scope, so no
    /// exception applies) carries `minted_under` naming a persisted "root" X — X of type
    /// `primitive/any` with a token's fields → the handler is refused at dispatch-time grant
    /// validation, 403 permission_denied. CONTROL: X a token → dispatched (no body: 501).
    func testK1H3StoredAuthorityLinkOfAnotherType() async throws {
        for (n, (type, want, code)) in [("primitive/any", UInt64(403), "permission_denied"),
                                        ("system/capability/token", UInt64(501), "unsupported_operation")].enumerated() {
            let peer = try await Peer(seed: localSeed)
            let pattern = "app/h3"
            let manifest: CBORValue = .textMap([("manifest", .textMap([("internal_scope", .array([tget]))]))])
            _ = try await peer.registerHandler(pattern: pattern, request: manifest, authority: .ownAct)
            let x = try link(type, from: local, to: r, grants: [grant("*", "*")])
            await peer.store.putEntity(x.entity)
            let g = try Model.make(type: "system/capability/token", fields: [
                ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
                ("grants", .array([tget])), ("created_at", .uint(now - 1000)), ("nonce", nonce()),
                ("minted_under", .bytes(x.hash))])
            await peer.store.bind(path: Capability.grantPath(localPeerID: local.peerID, pattern: pattern), g.entity)
            await peer.store.bind(path: lp + "system/signature/" + Hex.encode(g.hash),
                                  try local.signatureEntity(target: g.hash).entity)
            let caller = try link(from: local, to: a, grants: [grant("*", "*")])
            let rsp = try await send(peer, by: a, uri: lp + pattern, op: "run",
                                     params: try Model.make(type: "primitive/any", fields: []), cap: caller.hash,
                                     included: [caller, try local.signatureEntity(target: caller.hash), local.peerEntity],
                                     rid: "h3-\(n)")
            expect(rsp, want, code, "H-3, the persisted link of type \(type)")
        }
    }

    /// H2: `check_grant_covers` reads "decodable as a capability" with its type: an entity of
    /// another type carrying a token's fields → DENY. CONTROL: the same fields as a token → ALLOW.
    func testK1H2CheckGrantCoversReadsTheType() throws {
        for (type, want) in [("primitive/any", false), ("system/capability/token", true)] {
            let c = try link(type, from: local, to: a, grants: [grant("system/capability", "revoke")])
            let got = Capability.checkGrantCovers(
                handlerPath: "system/capability", operation: "revoke",
                resourceTarget: Capability.ResourceTarget(targets: ["system/capability/revocations/00"], exclude: []),
                capability: c.entity, localPeerID: local.peerID, frame: local.peerID)
            XCTAssertEqual(got, want, "check_grant_covers over a \(type)")
        }
    }

    // MARK: - K2: F-11, the naming names an expired root

    /// R holds T1 (a recorded root local→R with `expires_at`); the naming runs with its clock past
    /// `expires_at + S` → T1 IS named. CONTROL: after a marker on T1 it is not.
    func testK2F11NamingCountsAnExpiredRoot() async throws {
        let peer = try await Peer(seed: localSeed)
        let exp = now + 60_000
        let t1 = try link(from: local, to: r, grants: [tget], extra: [("expires_at", .uint(exp))])
        await peer.recordOffProtocolRoots([t1])
        let later = exp + 3_600_000
        XCTAssertEqual(Capability.validity(start: nil, end: exp, f: later), .expired, "antecedent: T1 is expired then")
        var named = completeNaming(await peer.issuedRootsFor(r.identityHash, now: later))
        XCTAssertTrue(named.contains { $0.contentHash == t1.hash }, "F-11: an expired, unrevoked root is named")
        let m = try Model.make(type: "system/capability/revocation",
                               data: .textMap([("token", .bytes(t1.hash)), ("revoked_at", .uint(now))]))
        await peer.store.bind(path: peer.revocationMarkerPath(t1.hash), m.entity)
        named = completeNaming(await peer.issuedRootsFor(r.identityHash, now: later))
        XCTAssertFalse(named.contains { $0.contentHash == t1.hash }, "control: a revoked root is not named")
    }

    // MARK: - K4: F-12, a policy entry that does not decode is dead

    /// `default` grants above the floor (`tget`); R's entry is stored and does not decode → R
    /// authenticates and receives the FLOOR ONLY. Undecodable shapes: `minted_under` a text string
    /// (the row), an entity of another type, `expires_at` text, `ttl_ms` text, `peer_pattern`
    /// absent. CONTROL: R's entry removed → `default`'s grants; R's entry decodable and live → its own.
    func testK4F12UndecodableEntryIsDead() async throws {
        let peer = try await Peer(seed: localSeed)
        let floor = try SeedPolicy.discoveryFloor.map { try CBOR.encode($0.toValue()) }
        let defaultEntry = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([tget])), ("peer_pattern", .text("default"))])
        await peer.store.bind(path: lp + "system/capability/policy/default", defaultEntry.entity)
        let rPath = lp + "system/capability/policy/" + r.peerID
        func received(_ conn: Int) async throws -> (grants: [[UInt8]], expires: Bool) {
            let d = try await peer.authenticateSession(conn, as: r)
            XCTAssertEqual(d.response.entity.data.uintAt("status"), 200, "R's authenticate")
            let t = try XCTUnwrap(d.included.first { $0.type == "system/capability/token" })
            return (try (t.data.arrayAt("grants") ?? []).map { try CBOR.encode($0) }, t.data.mapValue("expires_at") != nil)
        }
        let put = grant("system/tree", "put")
        func entry(_ f: [(String, CBORValue)], type: String = "system/capability/policy-entry") throws -> Entity {
            try Model.make(type: type, fields: f).entity
        }
        let pp: (String, CBORValue) = ("peer_pattern", .text(r.peerID))
        let dead: [(String, Entity)] = [
            ("minted_under text (F-12)", try entry([("grants", .array([put])), pp, ("minted_under", .text("x"))])),
            ("an entity of another type", try entry([("grants", .array([put])), pp], type: "primitive/any")),
            ("expires_at text", try entry([("grants", .array([put])), pp, ("expires_at", .text("never"))])),
            ("ttl_ms text", try entry([("grants", .array([put])), pp, ("ttl_ms", .text("1"))])),
            ("peer_pattern absent", try entry([("grants", .array([put]))])),
            ("grants not an array", try entry([("grants", .uint(1)), pp])),
        ]
        for (n, (what, e)) in dead.enumerated() {
            await peer.store.bind(path: rPath, e)
            let got = try await received(10 + n)
            XCTAssertEqual(got.grants, floor, "\(what): matched, grants nothing, suppresses default → the floor only")
            XCTAssertFalse(got.expires, "\(what): nothing of it applies to the mint")
        }
        // AL2: a dead entry's readable `ttl_ms` still sets the token's lifetime (§4.4 "A dead entry
        // keeps its restrictions — … its `ttl_ms` sets the token's lifetime"). PLANT: drop it → RED.
        await peer.store.bind(path: rPath, try entry([("grants", .array([put])), pp,
                                                      ("minted_under", .text("x")), ("ttl_ms", .uint(60000))]))
        let al2 = try await received(29)
        XCTAssertEqual(al2.grants, floor, "AL2: the dead entry grants nothing")
        XCTAssertTrue(al2.expires, "AL2: the dead entry's ttl_ms sets the floor token's lifetime")
        await peer.store.unbind(path: rPath)
        var got = try await received(30)
        XCTAssertEqual(got.grants, floor + [try CBOR.encode(tget)], "control: R's entry removed → default's grants")
        await peer.store.bind(path: rPath, try entry([("grants", .array([put])), pp]))
        got = try await received(31)
        XCTAssertEqual(got.grants, floor + [try CBOR.encode(put)], "control: R's decodable entry → its own grants")
    }

    // MARK: - K5: minted_under null is absent

    /// Both stored readers and the naming read `minted_under: null` as ABSENT. CONTROLS: a text and
    /// an integer value do not decode (refused / dead / the naming errors); absent reads absent.
    func testK5NullMintedUnderIsAbsent() async throws {
        let peer = try await Peer(seed: localSeed)
        let gp = Capability.grantPath(localPeerID: local.peerID, pattern: "system/capability")
        let heldGrant = await peer.store.getAt(path: gp)
        let held = try XCTUnwrap(heldGrant)
        func rebind(_ extra: [(String, CBORValue)]) async throws {
            let g = try Model.make(type: "system/capability/token", data: .textMap([
                ("grants", held.data.mapValue("grants") ?? .array([])), ("granter", .bytes(local.identityHash)),
                ("grantee", .bytes(local.identityHash)), ("created_at", .uint(now - 1000))] + extra))
            await peer.store.bind(path: gp, g.entity)
            await peer.store.bind(path: lp + "system/signature/" + Hex.encode(g.hash), try local.signatureEntity(target: g.hash).entity)
        }
        func entry(_ extra: [(String, CBORValue)]) throws -> Entity {
            try Model.make(type: "system/capability/policy-entry",
                           fields: [("grants", .array([])), ("peer_pattern", .text("default"))] + extra).entity
        }
        let cases: [(String, [(String, CBORValue)], Bool)] = [
            ("null", [("minted_under", .null)], true),
            ("absent", [], true),
            ("text", [("minted_under", .text("x"))], false),
            ("integer", [("minted_under", .uint(7))], false),
        ]
        for (what, extra, absent) in cases {
            try await rebind(extra)
            let g = await peer.validateOwnGrant(pattern: "system/capability")
            XCTAssertEqual(g != nil, absent, "handler-grant reader, minted_under \(what)")
            let live = await peer.entryIsLive(try entry(extra))
            XCTAssertEqual(live, absent, "policy reader, minted_under \(what)")
            await peer.store.bind(path: lp + "system/capability/policy/default", try entry(extra))
            let named = await peer.issuedRootsFor(r.identityHash, now: now)   // -F F14: complete, or not
            XCTAssertEqual(named.complete, absent, "the naming, minted_under \(what)")
        }
    }

    /// The presented chain: a root (local→A) carrying `minted_under: null` does not "carry"
    /// `minted_under` → served. CONTROLS: absent → served; a text value → 403 capability_denied.
    func testK5PresentedNullMintedUnderIsNotCarried() async throws {
        let peer = try await Peer(seed: localSeed)
        let cases: [(String, [(String, CBORValue)], UInt64, String?)] = [
            ("null", [("minted_under", .null)], 200, nil),
            ("absent", [], 200, nil),
            ("text", [("minted_under", .text("x"))], 403, "capability_denied"),
        ]
        for (n, (what, extra, want, code)) in cases.enumerated() {
            let c = try link(from: local, to: a, grants: [tget], extra: extra)
            let inc = [try local.signatureEntity(target: c.hash), local.peerEntity]
            expect(try await present(peer, by: a, c, inc, rid: "k5p-\(n)"), want, code, "presented, minted_under \(what)")
        }
    }

    // MARK: - K6: F13, a null caller capability is no authority

    /// In process, `revoke` and `configure` with NO caller capability → 403 capability_denied,
    /// nothing written. CONTROL: the peer's owner capability (road (b): a dispatch presenting an
    /// authority that covers the write) → 200, written.
    func testK6NullCapabilityIsNoAuthority() async throws {
        let peer = try await Peer(seed: localSeed)
        let ownerEntry = await peer.store.getAt(path: lp + "system/capability/policy/" + Hex.encode(local.identityHash))
        let owner = try XCTUnwrap(ownerEntry)
        for (n, cap) in [nil, owner as Entity?].enumerated() {
            let t: [UInt8] = [0x01] + [UInt8](repeating: UInt8(0x60 + n), count: 32)
            let pattern = try Identity(seed: [UInt8](repeating: UInt8(0x70 + n), count: 32)).peerID
            for (op, params) in [("revoke", try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(t))])),
                                 ("configure", try Model.make(type: "system/capability/policy-entry", fields: [
                                     ("grants", .array([])), ("peer_pattern", .text(pattern))]))] {
                let exec = try Wire.buildExecute(requestID: "k6-\(op)-\(n)", uri: "system/capability", operation: op,
                                                 params: params, author: local.identityHash)
                let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                         resourceTarget: nil, callerIdentityHash: local.identityHash,
                                         callerCapability: cap, serveBound: nil, callerFrame: cap == nil ? nil : local.peerID,
                                         outbound: nil)
                let rsp = try await peer.capabilityHandler(operation: op, requestID: "k6", ctx: ctx).entity.data
                let path = op == "revoke" ? peer.revocationMarkerPath(t) : lp + "system/capability/policy/" + pattern
                let written = await peer.store.isBound(path: path)
                if cap == nil {
                    XCTAssertEqual(rsp.uintAt("status"), 403, "\(op), null capability: no authority")
                    XCTAssertEqual(rsp.mapValue("result")?.mapValue("data")?.textAt("code"), "capability_denied")
                    XCTAssertFalse(written, "\(op), null capability: nothing written")
                } else {
                    XCTAssertEqual(rsp.uintAt("status"), 200, "control: \(op) under the owner capability")
                    XCTAssertTrue(written, "control: \(op) written")
                }
            }
        }
    }

    // MARK: - K7: G-5, the entry dispatch matched

    /// -G §1's split: B is scoped away (`peers: {include: [Q]}`) and carries
    /// `allowances.scope: content_store`; A passes dispatch with no allowances. With B FIRST in
    /// `grants`, the matched entry is A (its allowances — none — apply). CONTROL: B's `peers` absent
    /// and B first → B (its allowances apply). And with A first → A. This peer hosts no handler that
    /// applies `allowances`/`constraints`, so the row is on the matched-entry API dispatch uses
    /// (`Capability.matchedGrant`, carried as `HandlerContext.matchedGrant`).
    func testK7G5MatchedEntryIsTheOneDispatchMatched() throws {
        let al: [(String, CBORValue)] = [("scope", .text("content_store"))]
        let entryA = grant("system/tree", "get")
        func match(_ gs: [CBORValue]) -> Capability.GrantEntry? {
            Capability.matchedGrant(operation: "get", handlerPattern: "system/tree", targetPeer: local.peerID,
                                    resourceTarget: nil, grants: gs.map { Capability.GrantEntry.from($0) },
                                    localPeerID: local.peerID, granterFrame: local.peerID)
        }
        let scopedAway = grant("system/tree", "get", peers: [q.peerID], allowances: al)
        var m = match([scopedAway, entryA])
        XCTAssertNotNil(m, "dispatch allows (A)")
        XCTAssertTrue(m?.allowances.isEmpty ?? false, "G-5: B is scoped away; A's allowances (none) apply")
        m = match([entryA, scopedAway])
        XCTAssertTrue(m?.allowances.isEmpty ?? false, "A first: A")
        let local_ = grant("system/tree", "get", allowances: al)
        m = match([local_, entryA])
        XCTAssertEqual(m?.allowances.count, 1, "control: B's peers absent, B first → B's allowances apply")
        XCTAssertEqual(m?.allowances.first?.value, .text("content_store"))
        XCTAssertNil(match([scopedAway]), "B alone: DENY")
    }

    // MARK: - K8: drift 1, a tree-written compiled empty-scope handler is 501

    func treePutHandler(_ peer: Peer, _ rel: String, internalScope: [CBORValue]? = nil) async throws {
        var f: [(String, CBORValue)] = [("interface", .text("system/handler/" + rel))]
        if let s = internalScope { f.append(("internal_scope", .array(s))) }
        await peer.store.bind(path: lp + rel, try Model.make(type: "system/handler", fields: f).entity)
    }

    func run(_ peer: Peer, _ rel: String, _ op: String, rid: String) async throws -> Resp {
        let caller = try link(from: local, to: a, grants: [grant("*", "*")])
        return try await send(peer, by: a, uri: lp + rel, op: op,
                              params: try Model.make(type: "primitive/any", fields: [("ping", .uint(1))]), cap: caller.hash,
                              included: [caller, try local.signatureEntity(target: caller.hash), local.peerEntity], rid: rid)
    }

    /// A `system/handler` entity written into the tree at `app/k8` — compiled (no
    /// `expression_path`), no `internal_scope`, no grant → 501 unsupported_operation (not 403). The
    /// same entity at `system/validate/echo` with conformance OFF → 501, and the echo body does not
    /// run. CONTROL: a non-empty `internal_scope` with no grant → 403 permission_denied.
    func testK8TreeWrittenNoScopeHandlerIs501() async throws {
        let peer = try await Peer(seed: localSeed, conformanceHandlers: false)
        try await treePutHandler(peer, "app/k8")
        expect(try await run(peer, "app/k8", "run", rid: "k8-app"), 501, "unsupported_operation",
               "a tree-written compiled empty-scope handler")
        try await treePutHandler(peer, "system/validate/echo")
        let echo = try await run(peer, "system/validate/echo", "echo", rid: "k8-echo")
        expect(echo, 501, "unsupported_operation", "the same entity at system/validate/echo, conformance OFF")
        try await treePutHandler(peer, "app/k8c", internalScope: [tget])
        expect(try await run(peer, "app/k8c", "run", rid: "k8-ctl"), 403, "permission_denied",
               "control: a declared grant scope, no grant")
    }

    // MARK: - K9: drift 3, the peer's own register of a no-scope handler writes no grant

    /// The peer's own `register` of a compiled handler with an empty grant scope: the manifest and
    /// interface are written; NO grant, NO grant signature, NO issuance record (writes 3 and 4 do not
    /// occur); it is then dispatched under the no-grant-scope exception (501: no body). CONTROLS: a
    /// `register` at a caller's request with an empty `requested_scope` writes all five (an EMPTY
    /// grant); a peer-own register with an `expression_path` (not compiled) writes a grant.
    func testK9OwnRegisterOfNoScopeHandlerWritesNoGrant() async throws {
        let peer = try await Peer(seed: localSeed)
        let issued = lp + "system/capability/issued/"
        let before = await peer.store.listing(prefix: issued).count
        let sigsBefore = await peer.store.listing(prefix: lp + "system/signature/").count
        let g = try await peer.registerHandler(pattern: "app/k9",
                                               request: .textMap([("manifest", .textMap([("internal_scope", .array([]))]))]),
                                               authority: .ownAct)
        XCTAssertNil(g, "no grant minted")
        let grantBound = await peer.store.isBound(path: Capability.grantPath(localPeerID: local.peerID, pattern: "app/k9"))
        XCTAssertFalse(grantBound, "write 3 did not occur")
        let after = await peer.store.listing(prefix: issued).count
        XCTAssertEqual(after, before, "no issuance record")
        let sigsAfter = await peer.store.listing(prefix: lp + "system/signature/").count
        XCTAssertEqual(sigsAfter, sigsBefore, "write 4 did not occur")
        let manifest = await peer.store.isBound(path: lp + "app/k9")
        let iface = await peer.store.isBound(path: lp + "system/handler/app/k9")
        XCTAssertTrue(manifest && iface, "writes 1 and 5")
        expect(try await run(peer, "app/k9", "run", rid: "k9-run"), 501, "unsupported_operation",
               "dispatched under the no-grant-scope exception")
        // Control 1: a register at a caller's request, empty requested_scope → all five writes.
        let caller = try link(from: local, to: a, grants: [grant("system/handler", "*")])
        let rsp = try await send(peer, by: a, uri: lp + "system/handler", op: "register",
                                 params: try Model.make(type: "system/handler/register-request",
                                                        fields: [("requested_scope", .array([]))]),
                                 cap: caller.hash,
                                 included: [caller, try local.signatureEntity(target: caller.hash), local.peerEntity],
                                 targets: ["system/handler/app/k9c"], rid: "k9-caller")
        expect(rsp, 200, nil, "control: a caller's register")
        let cg = await peer.store.getAt(path: Capability.grantPath(localPeerID: local.peerID, pattern: "app/k9c"))
        XCTAssertEqual(cg?.data.arrayAt("grants")?.count, 0, "control: a caller's register writes an EMPTY grant")
        // Control 2: not compiled (an expression_path) → a grant.
        let e = try await peer.registerHandler(pattern: "app/k9e", request: .textMap([("manifest", .textMap([
            ("expression_path", .text("app/k9-expr"))]))]), authority: .ownAct)
        XCTAssertNotNil(e, "control: a handler with an expression_path gets a grant")
    }
}
