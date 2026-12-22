// M1AlignTests.swift — the M1 alignment round of 2026-12-07 (four items, one row group each).
//
//  A1 `revoke` and `configure` call §5.2 `check_grant_covers` as §6.2 names it (0.8.3.42):
//     P = `system/capability/revocations/{hex(token)}` / `system/capability/policy/{peer_pattern}`,
//     `check_grant_covers("system/capability", op, {targets: [P]}, caller_capability, local)`,
//     DENY → 403 capability_denied, nothing written. BEFORE: `check_path_permission` on the
//     caller's grants — skipped for an absent capability, and read in `callerFrame ?? local`.
//  A2 a `minted_under` PRESENT but not a byte string does not decode (`-F` §11.3, F6's one
//     predicate; the non-bytes case is the cohort's fail-closed reading): both stored-authority
//     readers refuse it and the withdrawal naming errors. BEFORE: read as absent (`bytesAt`).
//  A3 the no-grant-scope test reads `requested_scope` and `internal_scope` ONLY, at install and
//     at dispatch, one predicate (§6.2 0.8.3.27/0.8.3.29, §6.8 item 1). BEFORE: install also read
//     `max_scope`, so `system/tree` was minted an empty grant.
//  A4 with conformance OFF, the `system/validate/*` bodies do not run: REWRITTEN 2026-12-07 by
//     K8 (K07fTests) — the no-scope exception now reads the handler's own fields, and a compiled
//     body is bound only to the entity the peer installed (`bodyBound`), so a tree-written echo
//     entity is admitted grantless and answers 501. (Was: the predicate read `ownNoScopePatterns`.)
//
// PLANTS (2026-12-07, a scratch copy mounted over the source path, the repo read-only, full
// suite each; the unplanted tree ran 651 · 0 failures · 0 skips):
//   A1  drop `peers` in the shared check_permission/check_grant_covers loop → testA1…WithPeers
//       (6; plus 5 pre-existing peers rows elsewhere). Restoring the OLD revoke/configure call
//       leaves testA1…WithPeers GREEN (post-G1 the two agree on `peers`) and reddens
//       testA1FrameIsFrameOf… (4) and the absent-capability rows in Rev12/Rev14 (3 + 3).
//   A2  `mintedUnder` reads non-bytes as `.absent` → testA2… (6: two per reader), nothing else.
//   A3  install reads `own.isEmpty && reach.isEmpty` → testA3… (6), plus the re-pointed
//       GrantDispatch/CallerPath/Rev14 rows. A grantless bound of `[]` (the old dispatch arm)
//       → 264 failures across the suite: the tree serves nothing.
//   A4  seed `ownNoScopePatterns` with `system/validate/echo` whatever the flag → testA4… (2:
//       the planted entity is admitted and the echo body answers 200 with conformance OFF).

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class M1AlignTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x71), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0x71), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0x72), count: 32))
    /// A REAL canonical peer-id for "another peer" (not a fake string).
    let other = try! Identity(seed: Array(repeating: UInt8(0x73), count: 32))
    let foreign = try! Identity(seed: Array(repeating: UInt8(0x74), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func grant(_ handlers: [String], _ ops: [String], _ resources: [String], peers: [String]? = nil) -> CBORValue {
        var f: [(String, CBORValue)] = [("handlers", scope(handlers)), ("operations", scope(ops)),
                                        ("resources", scope(resources))]
        if let p = peers { f.append(("peers", scope(p))) }
        return .textMap(f)
    }

    func token(granter: Identity, grants: [CBORValue]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", fields: [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("grants", .array(grants)), ("created_at", .uint(now - 10_000)),
        ])
    }

    struct Answer { let status: UInt64?; let code: String? }

    /// Dispatch `op` at `rel` as `client` under `cap` (granted by the local peer), no `resource`.
    func send(_ p: Peer, _ rel: String, _ op: String, params: BuiltEntity, cap: BuiltEntity, rid: String) async throws -> Answer {
        let exec = try Wire.buildExecute(requestID: rid, uri: lp + rel, operation: op, params: params,
                                         author: client.identityHash, capability: cap.hash, audience: local.peerID)
        let inc = [try client.signatureEntity(target: exec.hash), client.peerEntity, cap,
                   try local.signatureEntity(target: cap.hash), local.peerEntity]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let resp = try await p.dispatchEstablished(env, as: client).response
        return Answer(status: resp.entity.data.uintAt("status"),
                      code: resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func revokeParams(_ t: [UInt8]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(t))])
    }
    func configureParams(_ pattern: String) throws -> BuiltEntity {
        try Model.make(type: "system/capability/policy-entry", fields: [("grants", .array([])), ("peer_pattern", .text(pattern))])
    }
    func markerPath(_ t: [UInt8]) -> String { lp + "system/capability/revocations/" + Hex.encode(t) }
    func policyPath(_ k: String) -> String { lp + "system/capability/policy/" + k }

    // MARK: - A1

    /// Grant 1 passes DISPATCH (handlers `system/capability`, both ops; the EXECUTE carries no
    /// `resource`, so Dimension 3 is not consulted there) and does not cover P. Grant 2 covers P
    /// but is scoped to ANOTHER peer → check_grant_covers finds no grant matching all four
    /// dimensions → 403 capability_denied, nothing written, for revoke AND configure.
    /// CONTROL: grant 2 with `peers` absent (the default, `{include: [local]}`) → 200, written.
    /// PLANT: drop the `peers` match in the shared check_permission / check_grant_covers loop.
    func testA1RevokeAndConfigureUseCheckGrantCoversWithPeers() async throws {
        let ops = ["revoke", "configure"]
        let g1 = grant(["system/capability"], ops, ["app/*"])
        let p = try await Peer(seed: seed)
        for (i, (peers, want)) in [([other.peerID] as [String]?, UInt64(403)), (nil, UInt64(200))].enumerated() {
            let g2 = grant(["system/capability"], ops, ["system/capability/*"], peers: peers)
            let cap = try token(granter: local, grants: [g1, g2])
            let t: [UInt8] = [0x01] + [UInt8](repeating: UInt8(0x40 + i), count: 32)
            let r = try await send(p, "system/capability", "revoke", params: try revokeParams(t), cap: cap, rid: "a1-r\(i)")
            XCTAssertEqual(r.status, want, "revoke, grant 2 peers=\(peers ?? ["(absent)"]) (got \(r.code ?? ""))")
            let marked = await p.store.isBound(path: markerPath(t))
            XCTAssertEqual(marked, want == 200, "revoke: the marker is written iff authorized")
            let pattern = try Identity(seed: [UInt8](repeating: UInt8(0x50 + i), count: 32)).peerID
            let c = try await send(p, "system/capability", "configure", params: try configureParams(pattern), cap: cap, rid: "a1-c\(i)")
            XCTAssertEqual(c.status, want, "configure, grant 2 peers=\(peers ?? ["(absent)"]) (got \(c.code ?? ""))")
            let entry = await p.store.isBound(path: policyPath(pattern))
            XCTAssertEqual(entry, want == 200, "configure: the entry is written iff authorized")
            if want == 403 {
                XCTAssertEqual(r.code, "capability_denied"); XCTAssertEqual(c.code, "capability_denied")
            }
        }
    }

    /// The input on which the previous check and check_grant_covers DISAGREED (besides an absent
    /// capability, Rev12/Rev14 rows): a context whose capability frame dispatch did not resolve.
    /// §5.2 `frame_of` resolves the granter through the request's view and never falls back to
    /// local; the previous check read `callerFrame ?? localPeerID`. A capability granted by
    /// `foreign` with BARE resources `system/capability/*` covers `/{foreign}/…`, not the local P
    /// → 403. A granter that does not resolve → 403. CONTROL: the same capability granted by the
    /// local peer → 200.
    /// PLANT: the previous `callerFrame ?? localPeerID` reading (the old call) reddens rows 1–2.
    func testA1FrameIsFrameOfNeverTheLocalFallback() async throws {
        let p = try await Peer(seed: seed)
        let g = grant(["system/capability"], ["revoke"], ["system/capability/*"])
        func run(_ granter: Identity, included: [BuiltEntity], _ n: UInt8) async throws -> (UInt64?, Bool) {
            let cap = try token(granter: granter, grants: [g])
            let t: [UInt8] = [0x01] + [UInt8](repeating: n, count: 32)
            let exec = try Wire.buildExecute(requestID: "a1f\(n)", uri: "system/capability", operation: "revoke",
                                             params: try revokeParams(t), author: client.identityHash)
            var view: [HashKey: Entity] = [:]
            for e in included { view[HashKey(e.hash)] = e.entity }
            let ctx = HandlerContext(execute: exec.entity, included: view, pattern: "system/capability", suffix: "",
                                     resourceTarget: nil, callerIdentityHash: client.identityHash,
                                     callerCapability: cap.entity, serveBound: nil, callerFrame: nil, outbound: nil)
            let r = try await p.capabilityHandler(operation: "revoke", requestID: "a1f\(n)", ctx: ctx).entity.data
            return (r.uintAt("status"), await p.store.isBound(path: markerPath(t)))
        }
        var (st, w) = try await run(foreign, included: [foreign.peerEntity], 0x61)
        XCTAssertEqual(st, 403, "a foreign granter's bare `system/capability/*` is /{foreign}/…, not the local P")
        XCTAssertFalse(w)
        (st, w) = try await run(foreign, included: [], 0x62)
        XCTAssertEqual(st, 403, "a granter that does not resolve: frame_of is null → DENY")
        XCTAssertFalse(w)
        (st, w) = try await run(local, included: [], 0x63)
        XCTAssertEqual(st, 200, "control: granted by this peer, the frame is local")
        XCTAssertTrue(w)
    }

    // MARK: - A2

    /// Rebind the grant at `rel` with `fields` added (its `grants` kept), signed by the local key.
    func rebindGrant(_ p: Peer, _ rel: String, _ fields: [(String, CBORValue)]) async throws {
        let path = Capability.grantPath(localPeerID: local.peerID, pattern: rel)
        let old = await p.store.getAt(path: path)
        var data: [(String, CBORValue)] = [("grants", old?.data.mapValue("grants") ?? .array([])),
                                           ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
                                           ("created_at", .uint(now - 1000))]
        data += fields
        let g = try Model.make(type: "system/capability/token", data: .textMap(data))
        await p.store.bind(path: path, g.entity)
        await p.store.bind(path: lp + "system/signature/" + Hex.encode(g.hash), try local.signatureEntity(target: g.hash).entity)
    }

    /// A stored HANDLER GRANT whose `minted_under` is a text string or an integer is refused at
    /// dispatch-time validation; a stored POLICY ENTRY with one is not live; the withdrawal naming
    /// ERRORS on it. CONTROLS: `minted_under` absent → admitted / live / no error; valid bytes
    /// naming a held, valid, unrevoked token → admitted / live (existing behaviour).
    /// PLANT: read a non-bytes `minted_under` as absent.
    func testA2NonBytesMintedUnderDoesNotDecode() async throws {
        let p = try await Peer(seed: seed)
        // A held, valid, unrevoked token: the seed owner capability (bound at policy/{self hex}).
        let ownerCap = await p.store.getAt(path: policyPath(Hex.encode(local.identityHash)))
        let held = try XCTUnwrap(ownerCap?.contentHash)
        let bad: [(String, CBORValue)] = [("text", .text("not-a-hash")), ("uint", .uint(7))]
        // (1) the handler-grant reader (§6.8 item 5, `validateOwnGrant`).
        try await rebindGrant(p, "system/capability", [])
        var g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNotNil(g, "control: minted_under absent → the peer's own grant, admitted")
        try await rebindGrant(p, "system/capability", [("minted_under", .bytes(held))])
        g = await p.validateOwnGrant(pattern: "system/capability")
        XCTAssertNotNil(g, "control: valid bytes naming a held valid link → admitted")
        for (what, v) in bad {
            try await rebindGrant(p, "system/capability", [("minted_under", v)])
            g = await p.validateOwnGrant(pattern: "system/capability")
            XCTAssertNil(g, "handler grant with a \(what) minted_under: does not decode, refused")
        }
        // (2) the policy reader (`entryIsLive`, F6's same predicate).
        func entry(_ extra: [(String, CBORValue)]) throws -> Entity {
            // K4 (2026-12-07): `peer_pattern` is REQUIRED on the type; an entry without it does not
            // decode and is dead, so this fixture now carries it.
            try Model.make(type: "system/capability/policy-entry",
                           fields: [("grants", .array([])), ("peer_pattern", .text("default"))] + extra).entity
        }
        var live = await p.entryIsLive(try entry([]))
        XCTAssertTrue(live, "control: minted_under absent → live on its own expires_at")
        live = await p.entryIsLive(try entry([("minted_under", .bytes(held))]))
        XCTAssertTrue(live, "control: valid bytes naming a held valid link → live")
        for (what, v) in bad {
            live = await p.entryIsLive(try entry([("minted_under", v)]))
            XCTAssertFalse(live, "policy entry with a \(what) minted_under: does not decode, grants nothing")
        }
        // (3) F3/F9's withdrawal naming fails closed on such an entry (any stored entry, any grantee).
        // -F F14 (2026-12-07): it is reported UNJUDGED and the naming incomplete; BEFORE, it threw.
        try await rebindGrant(p, "system/capability", [])
        let clean = await p.issuedRootsFor(client.identityHash, now: now)
        XCTAssertTrue(clean.complete, "control: no undecodable entry → the naming is complete")
        for (what, v) in bad {
            let e = try entry([("minted_under", v)])
            await p.store.bind(path: policyPath("default"), e)
            let n = await p.issuedRootsFor(client.identityHash, now: now)
            XCTAssertFalse(n.complete, "the naming skipped a policy entry with a \(what) minted_under")
            XCTAssertEqual(n.unjudged.map(\.path), [policyPath("default")], "F14: \(what): the entry is listed unjudged")
            await p.store.unbind(path: policyPath("default"))
        }
    }

    // MARK: - A3

    /// `system/tree` is a compiled built-in whose ONLY declaration is `max_scope` (non-empty): its
    /// grant scope is empty, so at install it receives NO grant (writes 3 and 4 do not occur, and
    /// no issuance record is written for one), and at dispatch with its grant absent it takes the
    /// no-grant-scope exception: dispatched, its serve bound is its `max_scope`, its absent grant
    /// admits nothing — a covered caller's get is 200, NOT 403 permission_denied.
    /// CONTROL: the same handler entity with a non-empty `internal_scope`, grant still absent →
    /// 403 permission_denied.
    /// PLANT: install reads `own.isEmpty && reach.isEmpty` (max_scope counted) again.
    func testA3MaxScopeIsNotAGrantScope() async throws {
        let p = try await Peer(seed: seed)
        let held = await p.store.getAt(path: lp + "system/tree")
        let h = try XCTUnwrap(held)
        XCTAssertNotNil(h.data.arrayAt("max_scope"), "antecedent: the tree declares max_scope")
        XCTAssertNil(h.data.mapValue("internal_scope"), "antecedent: and no internal_scope")
        XCTAssertTrue(Peer.compiledNoGrantScope(h), "max_scope does not count toward grant scope")
        let installed = await p.store.isBound(path: Capability.grantPath(localPeerID: local.peerID, pattern: "system/tree"))
        XCTAssertFalse(installed, "install: a compiled handler with empty grant scope receives no grant")
        let issued = await p.store.listing(prefix: lp + "system/capability/issued/")
        var issuedGrants = 0
        for e in issued {
            if let hh = e.hash, let r = await p.store.getByHash(hh),
               r.data.bytesAt("grantee") == local.identityHash, r.data.arrayAt("grants")?.isEmpty == true { issuedGrants += 1 }
        }
        XCTAssertEqual(issuedGrants, 0, "no empty self-grant was minted and recorded")
        let admitted = await p.isNoGrantScopeHandler(pattern: "system/tree")
        XCTAssertTrue(admitted, "dispatch: the same predicate admits the absence")
        let own = await p.validateOwnGrant(pattern: "system/tree")
        XCTAssertNil(own, "its absent grant admits nothing")
        // Dispatch, covered caller: served under max_scope.
        let data = lp + "a3/x"
        await p.store.bind(path: data, try Model.make(type: "primitive/string", data: .text("a3")).entity)
        let cap = try token(granter: local, grants: [grant(["system/tree"], ["get"], ["a3/*"])])
        func get(_ rid: String) async throws -> Answer {
            let ex = try Wire.buildExecute(requestID: rid, uri: lp + "system/tree", operation: "get",
                                           params: try Model.emptyParams(), author: client.identityHash,
                                           capability: cap.hash, resourceTargets: [data], audience: local.peerID)
            let inc = [try client.signatureEntity(target: ex.hash), client.peerEntity, cap,
                       try local.signatureEntity(target: cap.hash), local.peerEntity]
            let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ex, included: inc))
            let resp = try await p.dispatchEstablished(env, as: client).response
            return Answer(status: resp.entity.data.uintAt("status"),
                          code: resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
        }
        var r = try await get("a3-get")
        XCTAssertEqual(r.status, 200, "the no-grant-scope exception: dispatched, served under max_scope (got \(r.code ?? ""))")
        // Control: a non-empty internal_scope, grant absent → the refusal that reports a broken install.
        var fields: [(String, CBORValue)] = []
        if case let .map(pairs) = h.data { for (k, v) in pairs { if let s = k.textValue { fields.append((s, v)) } } }
        fields.append(("internal_scope", .array([grant(["system/tree"], ["put"], ["a3/*"])])))
        await p.store.bind(path: lp + "system/tree", try Model.make(type: "system/handler", data: .textMap(fields)).entity)
        r = try await get("a3-get-ctl")
        XCTAssertEqual(r.status, 403, "control: a declared grant scope with no grant")
        XCTAssertEqual(r.code, "permission_denied")
    }

    // MARK: - A4

    /// With conformance OFF: nothing at `system/validate/echo` → 404 (an uninstalled path). A
    /// no-scope handler entity a party writes there directly IS admitted grantless (K8: the
    /// exception is keyed on the handler's own fields) but has NO runnable body — the compiled
    /// echo body is bound only to the entity the peer installed — so it answers 501, and the echo
    /// body does not run. CONTROL: conformance ON → the installed entity, served 200.
    /// REWRITTEN 2026-12-07 (K8): until then this row pinned the planted entity as NOT admitted
    /// (A4's `ownNoScopePatterns`) and asserted only "not 200".
    /// PLANT: K8 (b) bind bodies by pattern regardless of installation → the echo body answers 200.
    func testA4ConformanceOffHandlersAreNotConsulted() async throws {
        let cap = try token(granter: local, grants: [grant(["system/validate/echo"], ["echo"], [])])
        let ping = try Model.make(type: "primitive/any", fields: [("ping", .uint(1))])
        let off = try await Peer(seed: seed, conformanceHandlers: false)
        var r = try await send(off, "system/validate/echo", "echo", params: ping, cap: cap, rid: "a4-off0")
        XCTAssertEqual(r.status, 404, "conformance off, nothing written: an uninstalled path (got \(r.code ?? ""))")
        let planted = try Model.make(type: "system/handler", fields: [("interface", .text("system/handler/system/validate/echo"))])
        await off.store.bind(path: lp + "system/validate/echo", planted.entity)
        var bound = await off.bodyBound(pattern: "system/validate/echo")
        XCTAssertFalse(bound, "a tree-written entity at the conformance pattern carries no compiled body")
        r = try await send(off, "system/validate/echo", "echo", params: ping, cap: cap, rid: "a4-off1")
        XCTAssertEqual(r.status, 501, "conformance off: no runnable body (got \(r.code ?? ""))")
        XCTAssertEqual(r.code, "unsupported_operation")
        let on = try await Peer(seed: seed, conformanceHandlers: true)
        bound = await on.bodyBound(pattern: "system/validate/echo")
        XCTAssertTrue(bound, "control: conformance on → the installed entity carries the body")
        r = try await send(on, "system/validate/echo", "echo", params: ping, cap: cap, rid: "a4-on")
        XCTAssertEqual(r.status, 200, "control: conformance on → served (got \(r.code ?? ""))")
    }
}
