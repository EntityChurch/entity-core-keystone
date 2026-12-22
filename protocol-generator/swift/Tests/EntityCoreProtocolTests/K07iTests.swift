// K07iTests.swift — K-07g-1 / -F Amendments 4–5 (2026-12-07): core -F §13 (F-13) and §14 (F14–F17),
// core -H Amendment 1 §10 (H-4), as a generated peer owes them. One row group per item; every row
// has its control.
//
//   item  row                                                                      test
//   A     F-17 a handler registering on its own behalf beyond its own grant →      testF17OwnBehalfBeyondItsGrant
//           403 scope_exceeds_authority, nothing installed; control: the peer's
//           own act registers the same → installed, no minted_under
//         F17 within its grant → minted under that grant (minted_under, expires_at) testF17OwnBehalfWithinItsGrantMintsUnderIt
//         F17 the handler's grant does not cover register at the resource →       testF17OwnBehalfNotCoveringRegisterIsDenied
//           403 capability_denied, nothing installed
//         F17 a null capability, not the own act → 403 capability_denied,         testF17NullCapabilityIsNoAuthority
//           nothing installed (empty and non-empty requested scope)
//   B     F-14 (a) an app/ entity with a text minted_under → T1 named, complete;   testF14NamingReadsStoredAuthorityOnly
//              also under another namespace's authority home
//              (b) the same at a policy path → T1 named, INCOMPLETE
//              (c) a policy path bound to a hash not held → T1 named, INCOMPLETE
//              (d) a system/capability/token whose data is not a map    testF14dNonMapTokenAtAnAuthorityHomeIsUnjudged
//                  (uint, text, array) at the grants home and at the
//                  policy home → T1 named, INCOMPLETE, the path listed;
//                  control: a map-data own-act token → complete (2026-12-08)
//   C     F-15 a policy entry bound and not held → the floor only (authenticate);  testF15BoundNotHeldEntryIsDead
//           the ceiling of nothing (request); control: the binding removed →
//           default's grants
//   D     F-16 an undecodable ttl_ms is absent → floor, no expires_at; control:    testF16UndecodableTTLIsAbsent
//           ttl_ms 60000, grants not an array → floor, expires_at = created_at + 60000
//   E     H-4 a link of a type declared to extend system/capability/token → 403   testH4LinkOfATypeExtendingTheToken
//         F-13 a marker outlives its token's expiry → 403 (revoked); control:     testF13MarkerOutlivesExpiry
//           the record dropped → 403 at root trust, marker or not
//
// D (F16) already had its first half in K07fTests.testK4F12UndecodableEntryIsDead (`ttl_ms text` in
// the dead list: floor, no expires_at); its control with the exact lifetime is new here.
//
// PLANTS (2026-12-07, each in the working tree with the green file copied to
// ~/.cache/scratch/k07i-swift/ first, full suite, then restored from that copy):
//   A1 the own act minted under the owner capability → F-17's control red.
//   A2 no bound for a handler's own grant (scope test only under a caller capability) → F-17 red.
//   A3 the seat's coverage check dropped → the capability_denied row red.
//   A4 a null capability read as the own act → the null-capability row red.
//   B1 any unjudged entry empties the naming (F9's old fail-closed) → F-14 (b)/(c) red.
//   B2 an unjudged entry skipped silently (not listed) → F-14 (b)/(c) red.
//   C1 a bound, unheld policy path read as no entry (`getAt` only) → F-15 red.
//   H1 the link-type test reads a declared `extends` → H-4 red.

import XCTest
import Foundation
@testable import EntityCoreProtocol

/// -F F14 (2026-12-07): the naming's roots, asserting it is COMPLETE — for the rows whose subject
/// is which roots are named, on a store holding nothing the naming cannot judge.
func completeNaming(_ n: Peer.IssuedRoots, file: StaticString = #filePath, line: UInt = #line) -> [Entity] {
    XCTAssertTrue(n.complete, "the naming is incomplete: \(n.unjudged)", file: file, line: line)
    return n.roots
}

final class K07iTests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xB1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xB1), count: 32))
    let v = try! Identity(seed: Array(repeating: UInt8(0xB2), count: 32))   // V, holds a root
    let a = try! Identity(seed: Array(repeating: UInt8(0xB4), count: 32))   // A, presents
    let r = try! Identity(seed: Array(repeating: UInt8(0xB5), count: 32))   // R, the withdrawn identity
    let q = try! Identity(seed: Array(repeating: UInt8(0xB6), count: 32))   // Q, another peer

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ s: [String]) -> CBORValue { .textMap([("include", .array(s.map { .text($0) }))]) }
    func grant(_ handler: String, _ op: String, resources: [String]? = nil) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])),
                  ("resources", scope(resources ?? [lp + "*"]))])
    }
    var tget: CBORValue { grant("system/tree", "get") }
    func nonce() -> CBORValue { .bytes((0..<16).map { _ in UInt8.random(in: 0...255) }) }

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

    struct Resp { let status: UInt64?; let code: String? }

    func resp(_ d: Peer.DispatchResult) -> Resp {
        Resp(status: d.response.entity.data.uintAt("status"),
             code: d.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }
    func resp(_ e: BuiltEntity) -> Resp {
        Resp(status: e.entity.data.uintAt("status"), code: e.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func envelope(by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
                  included: [BuiltEntity], targets: [String]?, rid: String) throws -> Envelope {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: cap, resourceTargets: targets,
                                         audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        return try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
    }

    /// One EXECUTE as `by` through `dispatchEstablished` (which records the roots the fixture signed
    /// with the local key).
    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity, cap: [UInt8],
              included: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Resp {
        let env = try envelope(by: by, uri: uri, op: op, params: params, cap: cap, included: included,
                               targets: targets, rid: rid)
        return resp(try await peer.dispatchEstablished(env, connID: Int(by.seed[0]), as: by))
    }

    /// `tree:get` of `system/type/system/peer` under `cap`; `record: false` dispatches on the
    /// already-established session WITHOUT recording any root (the record is the row's input).
    func present(_ peer: Peer, by: Identity, _ cap: BuiltEntity, _ inc: [BuiltEntity], rid: String,
                 record: Bool = true) async throws -> Resp {
        let params = try Model.make(type: "system/tree/get-request", fields: [])
        if record {
            return try await send(peer, by: by, uri: lp + "system/tree", op: "get", params: params, cap: cap.hash,
                                  included: inc + [cap], targets: ["system/type/system/peer"], rid: rid)
        }
        let env = try envelope(by: by, uri: lp + "system/tree", op: "get", params: params, cap: cap.hash,
                               included: inc + [cap], targets: ["system/type/system/peer"], rid: rid)
        return resp(await peer.dispatch(env, connID: Int(by.seed[0]), outbound: nil))
    }

    func expect(_ x: Resp, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(x.status, status, "\(what): status (code \(x.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(x.code, code, "\(what): code", file: file, line: line) }
    }

    func names(_ roots: [Entity]) -> Set<String> { Set(roots.compactMap { $0.contentHash.map(Hex.encode) }) }

    /// What `register` writes at `pattern`: the handler entity, the interface, the grant.
    func installed(_ peer: Peer, _ pattern: String) async -> (handler: Bool, iface: Bool, grant: Entity?) {
        (await peer.store.isBound(path: lp + pattern),
         await peer.store.isBound(path: lp + "system/handler/" + pattern),
         await peer.store.getAt(path: Capability.grantPath(localPeerID: local.peerID, pattern: pattern)))
    }

    func registerRequest(_ scope: [CBORValue]) -> CBORValue { .textMap([("requested_scope", .array(scope))]) }

    // MARK: - A: F17, register mints under the authority its access runs under

    /// H's grant covers `system/handler` `register` at P and nothing else.
    func handlerH(_ peer: Peer, at p: String, extra cap: BuiltEntity? = nil) async throws -> Entity {
        let regAtP = grant("system/handler", "register", resources: [lp + p])
        let auth: Peer.RegisterAuthority = cap.map { .presented($0.entity) } ?? .ownAct
        let g = try await peer.registerHandler(pattern: "app/f17h", request: registerRequest([regAtP]), authority: auth)
        let held = await peer.validateOwnGrant(pattern: "app/f17h")
        XCTAssertNotNil(g, "antecedent: H holds a grant")
        return try XCTUnwrap(held, "antecedent: H's grant validates")
    }

    /// F-17 (§14.5): H registers at P, on its own behalf (no caller), a handler requesting
    /// `system/tree` `get` on `app/*` → 403 scope_exceeds_authority, nothing installed. CONTROL: the
    /// peer's own act registers the same handler → installed, its grant carrying no `minted_under`
    /// (and no `expires_at`).
    func testF17OwnBehalfBeyondItsGrant() async throws {
        let peer = try await Peer(seed: localSeed)
        _ = try await handlerH(peer, at: "system/handler/app/f17")
        let req = registerRequest([grant("system/tree", "get", resources: [lp + "app/*"])])
        let rsp = try await peer.registerOnOwnBehalf(handler: "app/f17h", resource: "system/handler/app/f17", request: req)
        expect(resp(rsp), 403, "scope_exceeds_authority", "F-17: H registers beyond its own grant")
        var got = await installed(peer, "app/f17")
        XCTAssertFalse(got.handler || got.iface || got.grant != nil, "F-17: nothing installed")
        // Control: the peer's own act.
        let g = try await peer.registerHandler(pattern: "app/f17", request: req, authority: .ownAct)
        XCTAssertNotNil(g, "control: the own act mints a grant")
        got = await installed(peer, "app/f17")
        XCTAssertTrue(got.handler && got.iface, "control: installed")
        let cg = try XCTUnwrap(got.grant, "control: the grant is written")
        XCTAssertNil(cg.data.mapValue("minted_under"), "control: the own act's grant carries no minted_under")
        XCTAssertNil(cg.data.mapValue("expires_at"), "control: the own act's grant carries no expires_at")
    }

    /// F17's third arm, within: H (registered under a caller capability C with an `expires_at`, so
    /// its own grant carries one) registers at P a handler requesting exactly H's grant → installed,
    /// the grant's `minted_under` = H's grant's content hash and its `expires_at` = H's grant's; the
    /// installed handler's grant validates. An empty requested scope (no K9 exception off the own
    /// act) → an EMPTY grant, minted under H's grant.
    func testF17OwnBehalfWithinItsGrantMintsUnderIt() async throws {
        let peer = try await Peer(seed: localSeed)
        let exp = now + 3_600_000
        let c = try link(from: local, to: a, grants: [grant("*", "*")], extra: [("expires_at", .uint(exp))])
        let h = try await handlerH(peer, at: "system/handler/app/f17w", extra: c)
        XCTAssertEqual(h.data.uintAt("expires_at"), exp, "antecedent: H's grant carries C's expires_at")
        let hHash = try XCTUnwrap(h.contentHash)
        let req = registerRequest([grant("system/handler", "register", resources: [lp + "system/handler/app/f17w"])])
        let rsp = try await peer.registerOnOwnBehalf(handler: "app/f17h", resource: "system/handler/app/f17w", request: req)
        expect(resp(rsp), 200, nil, "F17: H registers within its own grant")
        let got = await installed(peer, "app/f17w")
        let g = try XCTUnwrap(got.grant, "F17: the grant is written")
        XCTAssertEqual(g.data.bytesAt("minted_under"), hHash, "F17: minted_under = H's grant")
        XCTAssertEqual(g.data.uintAt("expires_at"), exp, "F17: expires_at = H's grant's")
        let valid = await peer.validateOwnGrant(pattern: "app/f17w")
        XCTAssertNotNil(valid, "F17: the grant minted under H's grant validates")
        // An empty requested scope: not the own act, so all five writes, an empty grant.
        let peer2 = try await Peer(seed: localSeed)
        let h2 = try await handlerH(peer2, at: "system/handler/app/f17e")
        let rsp2 = try await peer2.registerOnOwnBehalf(handler: "app/f17h", resource: "system/handler/app/f17e",
                                                       request: registerRequest([]))
        expect(resp(rsp2), 200, nil, "F17: H registers an empty scope")
        let e = await installed(peer2, "app/f17e").grant
        XCTAssertEqual(e?.data.arrayAt("grants")?.count, 0, "F17: an EMPTY grant (K9 keys on the own act)")
        XCTAssertEqual(e?.data.bytesAt("minted_under"), h2.contentHash, "F17: minted under H's grant")
    }

    /// F17's seat: H's grant does not cover `register` at the resource (another pattern), or the
    /// handler holds no grant at all → 403 capability_denied, nothing installed. CONTROL: at P → 200.
    func testF17OwnBehalfNotCoveringRegisterIsDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        _ = try await handlerH(peer, at: "system/handler/app/f17p")
        for (who, res, pattern) in [("app/f17h", "system/handler/app/f17x", "app/f17x"),
                                    ("app/no-such-handler", "system/handler/app/f17p", "app/f17p")] {
            let rsp = try await peer.registerOnOwnBehalf(handler: who, resource: res, request: registerRequest([]))
            expect(resp(rsp), 403, "capability_denied", "F17: \(who) registering at \(res)")
            let got = await installed(peer, pattern)
            XCTAssertFalse(got.handler || got.iface || got.grant != nil, "F17: \(res): nothing installed")
        }
        let ok = try await peer.registerOnOwnBehalf(handler: "app/f17h", resource: "system/handler/app/f17p",
                                                    request: registerRequest([]))
        expect(resp(ok), 200, nil, "control: H at P")
    }

    /// F17 (§14.4 `if not own_act and presented is null: return error(403, "capability_denied")`):
    /// `register` reaching the handlers handler with NO caller capability and no handler's own grant
    /// → 403 capability_denied, nothing installed — for an empty requested scope (BEFORE: installed,
    /// an empty grant with no minted_under) and a non-empty one (BEFORE: scope_exceeds_authority).
    /// CONTROL: the owner capability → 200, installed.
    func testF17NullCapabilityIsNoAuthority() async throws {
        let peer = try await Peer(seed: localSeed)
        let ownerEntry = await peer.store.getAt(path: lp + "system/capability/policy/" + Hex.encode(local.identityHash))
        let owner = try XCTUnwrap(ownerEntry)
        let cases: [(String, Entity?, [CBORValue], UInt64, String?)] = [
            ("null, empty scope", nil, [], 403, "capability_denied"),
            ("null, a scope", nil, [tget], 403, "capability_denied"),
            ("control: the owner capability", owner, [tget], 200, nil),
        ]
        for (n, (what, cap, sc, want, code)) in cases.enumerated() {
            let pattern = "app/f17n\(n)"
            let rt = Capability.ResourceTarget(targets: ["system/handler/" + pattern], exclude: [])
            let params = try Model.make(type: "system/handler/register-request", data: registerRequest(sc))
            let exec = try Wire.buildExecute(requestID: "f17n-\(n)", uri: "system/handler", operation: "register",
                                             params: params, author: local.identityHash,
                                             resourceTargets: ["system/handler/" + pattern])
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/handler", suffix: "",
                                     resourceTarget: rt, callerIdentityHash: local.identityHash,
                                     callerCapability: cap, serveBound: nil,
                                     callerFrame: cap == nil ? nil : local.peerID, outbound: nil)
            let rsp = try await peer.handlersHandler(operation: "register", requestID: "f17n", ctx: ctx)
            expect(resp(rsp), want, code, "F17: \(what)")
            let got = await installed(peer, pattern)
            if cap == nil {
                XCTAssertFalse(got.handler || got.iface || got.grant != nil, "F17: \(what): nothing installed")
            } else {
                XCTAssertTrue(got.handler && got.grant != nil, "\(what): installed")
            }
        }
    }

    // MARK: - B: F14, the naming reads stored authority and reports what it cannot judge

    /// R holds T1, recorded. (a) An entity carrying `minted_under` as a text string bound at an
    /// `app/` path — and at another peer's `system/capability/{grants,policy}/` — → the naming
    /// includes T1 and is COMPLETE. (b) The same entity at a policy path → includes T1, INCOMPLETE,
    /// that path listed. (c) A policy path bound to a hash this peer does not hold → includes T1,
    /// INCOMPLETE, that path listed.
    func testF14NamingReadsStoredAuthorityOnly() async throws {
        let peer = try await Peer(seed: localSeed)
        let t1 = try link(from: local, to: r, grants: [tget])
        await peer.recordOffProtocolRoots([t1])
        let x = try Model.make(type: "primitive/any", fields: [("minted_under", .text("x")), ("grants", .array([]))])
        func naming() async -> Peer.IssuedRoots { await peer.issuedRootsFor(r.identityHash, now: now) }
        var n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "antecedent: T1, complete")
        // (a)
        let other = "/" + q.peerID + "/system/capability/"
        for at in [lp + "app/f14/x", other + "policy/default", other + "grants/app/x"] {
            await peer.store.bind(path: at, x.entity)
            n = await naming()
            XCTAssertTrue(names(n.roots).contains(Hex.encode(t1.hash)), "F-14 (a) \(at): T1 named")
            XCTAssertTrue(n.complete, "F-14 (a) \(at): not stored authority, so complete (unjudged: \(n.unjudged))")
            await peer.store.unbind(path: at)
        }
        // (b)
        let pp = lp + "system/capability/policy/" + q.peerID
        await peer.store.bind(path: pp, x.entity)
        n = await naming()
        XCTAssertTrue(names(n.roots).contains(Hex.encode(t1.hash)), "F-14 (b): T1 named")
        XCTAssertFalse(n.complete, "F-14 (b): incomplete")
        XCTAssertEqual(n.unjudged.map(\.path), [pp], "F-14 (b): the policy path is listed")
        await peer.store.unbind(path: pp)
        // (c)
        let e = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(q.peerID)), ("nonce", nonce())])
        await peer.store.bind(path: pp, e.entity)
        await peer.store.evictContent(e.hash)
        let bound = await peer.store.isBound(path: pp)
        let held = await peer.store.getAt(path: pp)
        XCTAssertTrue(bound && held == nil, "antecedent: bound, not held")
        n = await naming()
        XCTAssertTrue(names(n.roots).contains(Hex.encode(t1.hash)), "F-14 (c): T1 named")
        XCTAssertFalse(n.complete, "F-14 (c): incomplete")
        XCTAssertEqual(n.unjudged.map(\.path), [pp], "F-14 (c): the policy path is listed")
        // Control: the binding removed → complete again.
        await peer.store.unbind(path: pp)
        n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "control: T1, complete")
    }

    /// F-14 (c) as entity-core-formalization's FM-07d-1 states it (`WithdrawalJudgeRenamed`): a
    /// withdrawal is complete only after a naming that REPORTS ITSELF COMPLETE; an entry whose bytes
    /// return is judged by naming again. A handler grant is stored minted under T1, the one entry on
    /// it; T1 has no issuance record (dropped); the grant's bytes are not held → the naming does not
    /// include T1 and is incomplete, the grant's path listed (control: that naming alone is not a
    /// complete withdrawal). The bytes return → naming again includes T1, complete. T1 revoked →
    /// the naming names nothing and is complete: the withdrawal has completed.
    /// RED BEFORE (2026-12-07): the first naming threw, naming nothing (F9's fail-closed).
    func testF14cWithdrawalCompleteOnlyAfterACompleteNaming() async throws {
        let peer = try await Peer(seed: localSeed)
        let t1 = try link(from: local, to: r, grants: [tget])
        await peer.store.putEntity(t1.entity)   // held; no issuance record
        let g = try link(from: local, to: local, grants: [], extra: [("minted_under", .bytes(t1.hash))])
        let gp = lp + "system/capability/grants/app/f14c"
        await peer.store.bind(path: gp, g.entity)
        func naming() async -> Peer.IssuedRoots { await peer.issuedRootsFor(r.identityHash, now: now) }
        var n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "antecedent: T1 named through the grant, complete")
        await peer.store.evictContent(g.hash)
        n = await naming()
        XCTAssertFalse(names(n.roots).contains(Hex.encode(t1.hash)), "F-14 (c): record dropped, grant unheld → T1 not named")
        XCTAssertFalse(n.complete, "F-14 (c) control: that naming is not complete")
        XCTAssertEqual(n.unjudged.map(\.path), [gp], "F-14 (c): the grant's path is listed")
        await peer.store.putEntity(g.entity)    // the bytes return
        n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "F-14 (c): naming again includes T1, complete")
        let marker = try Model.make(type: "system/capability/revocation", fields: [("token", .bytes(t1.hash)), ("revoked_at", .uint(now))])
        await peer.store.bind(path: peer.revocationMarkerPath(t1.hash), marker.entity)
        n = await naming()
        XCTAssertTrue(n.complete && n.roots.isEmpty, "F-14 (c): after its revoke the naming names nothing, complete")
    }

    /// K-07i-1 alignment (2026-12-07): a root whose `minted_under` is a present NULL is a root (§1.3:
    /// a present null is absent; K5) — named, and the naming is complete.
    func testNamingNullMintedUnderRootIsARoot() async throws {
        let peer = try await Peer(seed: localSeed)
        let t1 = try link(from: local, to: r, grants: [tget], extra: [("minted_under", .null)])
        await peer.store.putEntity(t1.entity)
        let g = try link(from: local, to: local, grants: [], extra: [("minted_under", .bytes(t1.hash))])
        await peer.store.bind(path: lp + "system/capability/grants/app/nr", g.entity)
        let n = await peer.issuedRootsFor(r.identityHash, now: now)
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "null minted_under root: named, complete (unjudged: \(n.unjudged))")
    }

    /// K-07i-1 alignment AL-D (2026-12-07): an entry at an authority home that does not decode, whose
    /// `minted_under` is bytes, is LISTED unjudged and its root still NAMED (F14). Green at swift
    /// from the build; ocaml and haskell moved to it.
    func testNamingUndecodableEntryIsListedAndItsRootNamed() async throws {
        let peer = try await Peer(seed: localSeed)
        let t1 = try link(from: local, to: r, grants: [tget])
        await peer.store.putEntity(t1.entity)
        let pp = lp + "system/capability/policy/k07i-ald"
        let e = try Model.make(type: "system/capability/policy-entry", fields: [
            ("peer_pattern", .text("k07i-ald")), ("grants", .text("not-an-array")), ("minted_under", .bytes(t1.hash))])
        await peer.store.bind(path: pp, e.entity)
        let n = await peer.issuedRootsFor(r.identityHash, now: now)
        XCTAssertTrue(names(n.roots).contains(Hex.encode(t1.hash)), "AL-D: T1 named")
        XCTAssertFalse(n.complete, "AL-D: incomplete")
        XCTAssertEqual(n.unjudged.map(\.path), [pp], "AL-D: the path is listed")
    }

    /// F-14 (d) (2026-12-08, core 0.8.4.10 §6.2 *Withdrawal*: an entry the naming cannot judge is one
    /// "that does not decode (its `data` not a map included)"): a `system/capability/token` whose
    /// `data` is not a map — an integer, a text string, an array — bound at the GRANTS home → T1
    /// still named, the naming INCOMPLETE, that path listed. The same at the POLICY home → listed.
    /// CONTROL: a well-formed own-act token (map data, no `minted_under`) at the grants home is a
    /// root of nothing remote → not listed, the naming complete.
    /// RED BEFORE (2026-12-08): the grants home's decode test read the entity TYPE only, so a
    /// non-map token was an own-act root, not listed, and the naming reported itself complete.
    func testF14dNonMapTokenAtAnAuthorityHomeIsUnjudged() async throws {
        let peer = try await Peer(seed: localSeed)
        let t1 = try link(from: local, to: r, grants: [tget])
        await peer.recordOffProtocolRoots([t1])
        func naming() async -> Peer.IssuedRoots { await peer.issuedRootsFor(r.identityHash, now: now) }
        var n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "antecedent: T1, complete")
        // Control: a well-formed own-act token at the grants home.
        let gp = lp + "system/capability/grants/app/f14d"
        let own = try link(from: local, to: local, grants: [tget])
        await peer.store.bind(path: gp, own.entity)
        n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)],
                      "F-14 (d) control: a map-data own-act token is judged, complete (unjudged: \(n.unjudged))")
        await peer.store.unbind(path: gp)
        let pp = lp + "system/capability/policy/f14d"
        for data: CBORValue in [.uint(7), .text("not-a-map"), .array([.uint(1)])] {
            let x = try Model.make(type: "system/capability/token", data: data)
            for at in [gp, pp] {
                await peer.store.bind(path: at, x.entity)
                n = await naming()
                XCTAssertTrue(names(n.roots).contains(Hex.encode(t1.hash)), "F-14 (d) \(at) \(data): T1 named")
                XCTAssertFalse(n.complete, "F-14 (d) \(at) \(data): incomplete")
                XCTAssertEqual(n.unjudged.map(\.path), [at], "F-14 (d) \(at) \(data): the path is listed")
                await peer.store.unbind(path: at)
            }
        }
        n = await naming()
        XCTAssertTrue(n.complete && names(n.roots) == [Hex.encode(t1.hash)], "F-14 (d): unbound again → T1, complete")
    }

    // MARK: - C: F15, a policy entry bound and not held is dead

    func received(_ peer: Peer, _ conn: Int) async throws -> (grants: [[UInt8]], token: Entity) {
        let d = try await peer.authenticateSession(conn, as: r)
        XCTAssertEqual(d.response.entity.data.uintAt("status"), 200, "R's authenticate")
        let t = try XCTUnwrap(d.included.first { $0.type == "system/capability/token" })
        return (try (t.data.arrayAt("grants") ?? []).map { try CBOR.encode($0) }, t.entity)
    }

    func withDefault(_ peer: Peer) async throws {
        let d = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([tget])), ("peer_pattern", .text("default"))])
        await peer.store.bind(path: lp + "system/capability/policy/default", d.entity)
    }

    /// `default` grants above the floor; R's policy path is bound to a hash the peer does not hold;
    /// R authenticates → the FLOOR only, no `expires_at` (the entry matched, suppresses `default`,
    /// grants nothing). And `request`'s ceiling: R asks for `tget` under a capability that covers it
    /// → 403 scope_exceeds_authority (the matched entry is the ceiling of nothing). CONTROL: the
    /// binding removed → `default`'s grants, and the request is served.
    func testF15BoundNotHeldEntryIsDead() async throws {
        let peer = try await Peer(seed: localSeed)
        try await withDefault(peer)
        let floor = try SeedPolicy.discoveryFloor.map { try CBOR.encode($0.toValue()) }
        let rPath = lp + "system/capability/policy/" + r.peerID
        let e = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([grant("system/tree", "put")])), ("peer_pattern", .text(r.peerID))])
        await peer.store.bind(path: rPath, e.entity)
        await peer.store.evictContent(e.hash)
        let held = await peer.store.getAt(path: rPath)
        XCTAssertNil(held, "antecedent: bound, not held")
        var got = try await received(peer, 51)
        XCTAssertEqual(got.grants, floor, "F-15: a bound, unheld entry is dead → the floor only")
        XCTAssertNil(got.token.data.mapValue("expires_at"), "F-15: nothing of it applies to the mint")
        let c = try link(from: local, to: r, grants: [grant("system/capability", "request"), tget])
        let inc = [c, try local.signatureEntity(target: c.hash), local.peerEntity]
        let ask = try Model.make(type: "system/capability/request", fields: [("grants", .array([tget]))])
        expect(try await send(peer, by: r, uri: lp + "system/capability", op: "request", params: ask, cap: c.hash,
                              included: inc, rid: "f15-req"), 403, "scope_exceeds_authority",
               "F-15: request — the dead entry is the ceiling of nothing")
        // Control: the binding removed.
        await peer.store.unbind(path: rPath)
        got = try await received(peer, 52)
        XCTAssertEqual(got.grants, floor + [try CBOR.encode(tget)], "control: the binding removed → default's grants")
        expect(try await send(peer, by: r, uri: lp + "system/capability", op: "request", params: ask, cap: c.hash,
                              included: inc, rid: "f15-req-ctl"), 200, nil, "control: request under default's ceiling")
    }

    // MARK: - D: F16, an undecodable ttl_ms is absent

    /// R's entry with `ttl_ms` a text string → the floor only, its token with NO `expires_at`.
    /// CONTROL: `ttl_ms` 60000 and `grants` not an array → the floor, `expires_at` = `created_at` +
    /// 60000 (a dead entry keeps its readable `ttl_ms`, §4.4).
    func testF16UndecodableTTLIsAbsent() async throws {
        let peer = try await Peer(seed: localSeed)
        try await withDefault(peer)
        let floor = try SeedPolicy.discoveryFloor.map { try CBOR.encode($0.toValue()) }
        let rPath = lp + "system/capability/policy/" + r.peerID
        let pp: (String, CBORValue) = ("peer_pattern", .text(r.peerID))
        await peer.store.bind(path: rPath, try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([grant("system/tree", "put")])), pp, ("ttl_ms", .text("60000"))]).entity)
        var got = try await received(peer, 61)
        XCTAssertEqual(got.grants, floor, "F-16: the floor only")
        XCTAssertNil(got.token.data.mapValue("expires_at"), "F-16: no expires_at from an undecodable ttl_ms")
        await peer.store.bind(path: rPath, try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .uint(1)), pp, ("ttl_ms", .uint(60000))]).entity)
        got = try await received(peer, 62)
        XCTAssertEqual(got.grants, floor, "control: the floor only")
        let ca = try XCTUnwrap(got.token.data.uintAt("created_at"))
        XCTAssertEqual(got.token.data.uintAt("expires_at"), ca + 60000, "control: expires_at = created_at + 60000")
    }

    // MARK: - E: H-4, F-13

    /// H-4 (in process; -H Amendment 1 §10.1): R = local→V. C carries a token's fields (granter V,
    /// grantee A, parent R), is signed by V, and is of type `app/k07i/receipt`, which this peer
    /// holds a type definition for that `extends` `system/capability/token` (bound at
    /// `system/type/app/k07i/receipt`, as a `system/tree` `put` of it writes) → 403
    /// capability_denied. CONTROL: C as a `system/capability/token` → served.
    func testH4LinkOfATypeExtendingTheToken() async throws {
        let peer = try await Peer(seed: localSeed)
        let receipt = "app/k07i/receipt"
        let def = try TypeDef(name: receipt, ext: "system/capability/token").toEntity()
        await peer.store.bind(path: lp + "system/type/" + receipt, def.entity)
        let declared = await peer.store.getAt(path: lp + "system/type/" + receipt)
        XCTAssertEqual(declared?.data.textAt("extends"), "system/capability/token", "antecedent: declared to extend")
        let root = try link(from: local, to: v, grants: [tget])
        for (n, (type, want, code)) in [(receipt, UInt64(403), "capability_denied" as String?),
                                        ("system/capability/token", UInt64(200), nil)].enumerated() {
            let c = try link(type, from: v, to: a, grants: [tget], parent: root.hash)
            let inc = [root, try local.signatureEntity(target: root.hash), local.peerEntity, v.peerEntity,
                       try v.signatureEntity(target: c.hash)]
            expect(try await present(peer, by: a, c, inc, rid: "h4-\(n)"), want, code, "H-4, C of type \(type)")
        }
    }

    /// F-13 (-F Amendment 4 §13.1). This peer has NO clock seam at presentation (every verify reads
    /// the wall clock, `nowMillis`); the row drives the clock where the peer takes one — its
    /// housekeeping, `sweepIssuanceRecords(now:)`, the only housekeeping that reads a clock, and it
    /// has no marker housekeeping — and "the clock set back" is the wall clock, before T1's
    /// `expires_at`. T1 (local→A, `expires_at` in 2 min, recorded) is served; T1 is revoked (`revoke`
    /// under the owner capability); housekeeping runs at a clock past `expires_at + S` (it drops T1's
    /// RECORD, which §5.1 allows, and keeps the MARKER); T1's record is held again; T1 is presented →
    /// 403, revoked. CONTROL: T1's record dropped and nothing stored resting on T1 → 403, with the
    /// marker and without it.
    ///
    /// THE CODE: §13.1's row writes `403 capability_denied` (revoked) for both. The landed core
    /// does not: §5.2's order puts *"revocation of every link (`403 capability_revoked`, §5.1)"*
    /// BEFORE *"the issuance record (`403 capability_denied` …)"*, §5.2a's table answers a revoked
    /// link `capability_revoked`, and -F's own F-5 row expects `403 capability_revoked`. The peer
    /// answers the core's codes, unchanged here: revoked → `capability_revoked` (record held, and
    /// record dropped with the marker kept, since revocation is tested first); record dropped and
    /// no marker → `capability_denied` at root trust. Every case is a 403 refusal (reported).
    func testF13MarkerOutlivesExpiry() async throws {
        let peer = try await Peer(seed: localSeed)
        let exp = now + 120_000
        let t1 = try link(from: local, to: a, grants: [tget], extra: [("expires_at", .uint(exp))])
        await peer.recordOffProtocolRoots([t1])
        let inc = [try local.signatureEntity(target: t1.hash), local.peerEntity]
        expect(try await present(peer, by: a, t1, inc, rid: "f13-0"), 200, nil, "antecedent: T1 served, unrevoked")
        // T1 revoked: `revoke` under the owner capability (a dispatch presenting an authority, F13).
        let ownerEntry = await peer.store.getAt(path: lp + "system/capability/policy/" + Hex.encode(local.identityHash))
        let owner = try XCTUnwrap(ownerEntry)
        let rp = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(t1.hash))])
        let exec = try Wire.buildExecute(requestID: "f13-rev", uri: "system/capability", operation: "revoke",
                                         params: rp, author: local.identityHash)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: local.identityHash, callerCapability: owner,
                                 serveBound: nil, callerFrame: local.peerID, outbound: nil)
        expect(resp(try await peer.capabilityHandler(operation: "revoke", requestID: "f13-rev", ctx: ctx)), 200, nil,
               "antecedent: T1 revoked")
        let marker = peer.revocationMarkerPath(t1.hash)
        // Every housekeeping that reads a clock, at a clock past T1's expires_at + S.
        let later = exp + 3_600_000
        XCTAssertEqual(Capability.validity(start: nil, end: exp, f: later), .expired, "antecedent: T1 expired then")
        await peer.sweepIssuanceRecords(now: later)
        let kept = await peer.store.isBound(path: marker)
        XCTAssertTrue(kept, "F-13: the marker outlives T1's expiry")
        let swept = await peer.holdsIssuanceRecord(t1.hash)
        XCTAssertFalse(swept, "observed: the sweep dropped T1's record (a record MAY be dropped)")
        // T1's record held; the clock (the wall clock) before T1's expires_at.
        await peer.recordOffProtocolRoots([t1])
        XCTAssertLessThan(now, exp, "antecedent: the clock is before T1's expires_at")
        expect(try await present(peer, by: a, t1, inc, rid: "f13-1", record: false), 403, "capability_revoked",
               "F-13: T1 presented after its marker outlived its expiry")
        // Control: T1's record dropped, nothing stored resting on T1 → refused (revocation is tested
        // before the record, §5.2's order, so the kept marker answers first).
        await peer.store.unbind(path: peer.issuanceRecordPath(t1.hash))
        expect(try await present(peer, by: a, t1, inc, rid: "f13-2", record: false), 403, "capability_revoked",
               "control: record dropped, marker kept")
        await peer.store.unbind(path: marker)
        expect(try await present(peer, by: a, t1, inc, rid: "f13-3", record: false), 403, "capability_denied",
               "control: record dropped, marker unbound")
    }
}
