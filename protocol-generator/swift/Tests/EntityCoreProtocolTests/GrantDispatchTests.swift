// GrantDispatchTests.swift — R-d of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13: the handler's
// own grant is validated at DISPATCH (§6.5/§6.8, 0.8.3.13) — after check_permission,
// before the handler step, for every handler. Missing or invalid → 403
// `permission_denied`; a resolved handler with no runnable body → 501
// `unsupported_operation` (§6.1, 0.8.3.6).
//
// Every row drives the whole dispatch chain (`Peer.dispatch` with a signed EXECUTE and
// an included capability). No wire seam unbinds a grant and no oracle implements a
// 0.8.3.x rule: these are the gate. Row numbers follow the recipe's table; each names
// its PLANT, and the antecedent (A) must stay green under every plant.
//
// Row 6 has SIX inputs, not one, because each validation clause needs an input that
// ONLY it refuses: on the go vanguard, dropping the cryptographic verify alone survived
// every row that removed or mis-addressed the signature (the lookup refused first). The
// forged-bytes row, the wrong-target row and the wrong-signer row are what make the
// verify, target and signer clauses individually observable.
//
// This peer has no entity-native evaluator, so rows 4′ and 7 reach the same arm: any
// handler with no language-native body is 501. Row 7 is kept because §6.1 names the
// dangling expression_path input separately and register now carries the field.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class GrantDispatchTests: XCTestCase {

    let seed = Array(repeating: UInt8(0x61), count: 32)
    let client = try! Identity(seed: Array(repeating: 0x62, count: 32))
    let local = try! Identity(seed: Array(repeating: UInt8(0x61), count: 32))

    func now() -> UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }

    func peer() async throws -> Peer { try await Peer(seed: seed, conformanceHandlers: true) }

    /// A capability the peer grants to `client` over `handlers` × `ops` (no resources:
    /// these EXECUTEs carry no `resource`, so Dimension 3 is not consulted).
    func cap(_ handlers: [String], _ ops: [String]) throws -> BuiltEntity {
        try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([SeedGrant(handlers: handlers, resources: [], operations: ops).toValue()])),
            ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(now())),
        ]))
    }

    /// Dispatch `op` at the local `rel` path under `capability`; answers (status, code).
    func send(_ p: Peer, _ rel: String, _ op: String, _ capability: BuiltEntity) async throws -> (UInt64?, String?) {
        let params = try Model.make(type: "primitive/any", fields: [("ping", .uint(1))])
        let exec = try Wire.buildExecute(requestID: "rd-\(rel)-\(op)", uri: "/" + local.peerID + "/" + rel,
                                         operation: op, params: params,
                                         author: client.identityHash, capability: capability.hash,
                                         audience: local.peerID)
        let included = [try client.signatureEntity(target: exec.hash), client.peerEntity, capability,
                        try local.signatureEntity(target: capability.hash), local.peerEntity]
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: included))
        let resp = try await p.dispatchEstablished(env, as: client).response
        return (resp.entity.data.uintAt("status"), resp.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"))
    }

    func echoCap() throws -> BuiltEntity { try cap(["system/validate/echo"], ["echo"]) }
    /// B-2: `system/validate/echo` declares no scope and so holds NO grant; the rows that
    /// tamper with a grant's signature use a native handler that declares one.
    let granted = "system/validate/dispatch-outbound"
    func grantedCap() throws -> BuiltEntity { try cap([granted], ["dispatch"]) }
    func sendGranted(_ p: Peer) async throws -> (UInt64?, String?) { try await send(p, granted, "dispatch", try grantedCap()) }
    func grantPath(_ rel: String) -> String { Capability.grantPath(localPeerID: local.peerID, pattern: rel) }
    func sigPath(_ hash: [UInt8]) -> String { "/" + local.peerID + "/system/signature/" + Hex.encode(hash) }

    func unbindGrant(_ p: Peer, _ rel: String) async { await p.store.unbind(path: grantPath(rel)) }

    /// Replace the grant at `rel` with `fields` (its `grants` kept), signed by `signer`'s
    /// KEY with `signer` named — so only the deliberately-wrong clause is wrong.
    func rebindGrant(_ p: Peer, _ rel: String, _ fields: [(String, CBORValue)]) async throws -> BuiltEntity {
        let old = await p.store.getAt(path: grantPath(rel))
        var data: [(String, CBORValue)] = [("grants", old?.data.mapValue("grants") ?? .array([]))]
        data += fields
        let g = try Model.make(type: "system/capability/token", data: .textMap(data))
        await p.store.bind(path: grantPath(rel), g.entity)
        await p.store.bind(path: sigPath(g.hash), try local.signatureEntity(target: g.hash).entity)
        return g
    }

    /// `scoped`: the manifest declares a non-empty `internal_scope`, so the peer's own register
    /// mints a grant (K9, 2026-12-07: with no grant scope it mints none).
    func registerNoBody(_ p: Peer, _ rel: String, expressionPath: String? = nil, scoped: Bool = false) async throws {
        var manifest: [(String, CBORValue)] = [("name", .text(rel)), ("operations", .textMap([("run", .map([]))]))]
        if let e = expressionPath { manifest.append(("expression_path", .text(e))) }
        if scoped {
            manifest.append(("internal_scope", .array([SeedGrant(handlers: ["system/tree"], resources: [rel + "/*"],
                                                                 operations: ["get"]).toValue()])))
        }
        try await p.registerHandler(pattern: rel, request: .textMap([("manifest", .textMap(manifest))]), authority: .ownAct)
    }

    func assertAnswer(_ r: (UInt64?, String?), _ status: UInt64, _ code: String, _ why: String,
                      file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(r.0, status, "\(why): answered \(r.0.map(String.init) ?? "nil") \(r.1 ?? "")", file: file, line: line)
        XCTAssertEqual(r.1, code, why, file: file, line: line)
    }

    // (A) antecedent: valid grant, body present, caller covered → 200.
    // TRAP PLANT: stop binding the grant signature in `installHandler` — every request to
    // every bootstrap handler then answers permission_denied, and this row goes red.
    func testAntecedentValidGrantServes() async throws {
        let p = try await peer()
        let r = try await send(p, "system/validate/echo", "echo", try echoCap())
        XCTAssertEqual(r.0, 200, "antecedent: \(r.1 ?? "")")
    }

    // (1)/(5) a LANGUAGE-NATIVE handler that DECLARES a grant scope (`system/capability`:
    // `internal_scope`) whose grant is absent, caller covered. B-2 re-pointed this row off
    // `system/validate/echo`, which declares none and now legitimately holds no grant; M1
    // alignment A3 (2026-12-07) re-pointed it off `system/tree`, whose only declaration is
    // `max_scope` — not a grant scope (§6.2 0.8.3.29) — so it too holds none.
    // PLANTS: skip the validation; or exempt language-native (`system/*`) handlers; or widen
    // B-2's admission to every built-in.
    func testMissingGrantOnNativeHandlerIsPermissionDenied() async throws {
        let p = try await peer()
        await unbindGrant(p, "system/capability")
        assertAnswer(try await send(p, "system/capability", "configure", try cap(["system/capability"], ["configure"])),
                     403, "permission_denied", "row 1/5")
    }

    // MARK: - B-2 (PROPOSAL-POST-0.8.3.25-B, close-out B): no scope, no grant

    // A compiled built-in that declares no scope holds NO grant (nothing minted, no signature)
    // and is still served; dispatch admits the absence for it alone.
    // PLANT: mint the empty grant again; or refuse the absence for compiled no-scope handlers.
    func testB2OwnNoScopeHandlerHoldsNoGrantAndServes() async throws {
        let p = try await peer()
        // `system/tree` declares only `max_scope`, which is not a grant scope (§6.2 0.8.3.29;
        // M1 alignment A3) — BEFORE 2026-12-07 it was in the list below.
        for rel in ["system/validate/echo", "system/type", "system/protocol/connect", "system/tree"] {
            let bound = await p.store.isBound(path: grantPath(rel))
            XCTAssertFalse(bound, "\(rel): a no-scope built-in was given a grant")
            let admitted = await p.isNoGrantScopeHandler(pattern: rel)
            XCTAssertTrue(admitted, "\(rel)")
        }
        // Built-ins that declare a grant scope (`internal_scope`) are never admitted grantless.
        for rel in ["system/handler", "system/capability", granted] {
            let bound = await p.store.isBound(path: grantPath(rel))
            XCTAssertTrue(bound, "\(rel) declares a scope and holds a grant")
            let admitted = await p.isNoGrantScopeHandler(pattern: rel)
            XCTAssertFalse(admitted, "\(rel)")
        }
        let r = try await send(p, "system/validate/echo", "echo", try echoCap())
        XCTAssertEqual(r.0, 200, "the grantless no-scope built-in was refused: \(r.1 ?? "")")
    }

    // REWRITTEN 2026-12-07 (K8 + K9; until then this row pinned "a registered no-scope handler
    // still holds an EMPTY grant, and its absence is 403 permission_denied"). The PEER'S OWN
    // register of a compiled handler with no grant scope writes NO grant (§6.2's register
    // pseudocode, K9), and the no-grant-scope exception is keyed on the handler's own fields, not
    // on who installed it (§6.5 item 2, K8): admitted grantless, no body bound → 501.
    // With a declared scope and its grant removed it stays 403 permission_denied (row 4).
    // PLANTS: K9 (b) mint the empty grant again; K8 (a) restrict the exception to built-ins.
    func testB2RegisteredNoScopeHandlerHoldsNoGrantAndIs501() async throws {
        let p = try await peer()
        try await registerNoBody(p, "app/b2-reg")
        let g = await p.store.getAt(path: grantPath("app/b2-reg"))
        XCTAssertNil(g, "K9: the peer's own register of a compiled no-scope handler minted a grant")
        let admitted = await p.isNoGrantScopeHandler(pattern: "app/b2-reg")
        XCTAssertTrue(admitted, "K8: the exception reads the handler's own fields")
        assertAnswer(try await send(p, "app/b2-reg", "run", try cap(["app/b2-reg"], ["run"])),
                     501, "unsupported_operation", "K8: no grant scope, no grant, no runnable body")
    }

    // A grant left at a no-scope built-in's path by a pre-B-2 run is unbound at boot (its
    // signature is not — C DRAFT 5 item 3a).
    // PLANT: skip the stale-grant unbind in installHandler.
    func testB2StaleEmptyGrantIsUnboundAtBoot() async throws {
        let p = try await peer()
        let stale = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([])), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(local.identityHash)), ("created_at", .uint(now())),
        ]))
        await p.store.bind(path: grantPath("system/validate/echo"), stale.entity)
        await p.store.bind(path: sigPath(stale.hash), try local.signatureEntity(target: stale.hash).entity)
        let restored = try await Peer(seed: seed, conformanceHandlers: true, restoring: p.store)
        let g = await restored.store.isBound(path: grantPath("system/validate/echo"))
        XCTAssertFalse(g, "the pre-B-2 empty grant survived the boot")
        // post-0.8.3.30 C DRAFT 5 item 3a: "A peer keeps the signatures over its own handler grants
        // … at its own invariant pointers; `unregister` removes none of them" — the boot clean-up
        // is the same: the stale grant goes, its signature stays. BEFORE: asserted it was unbound.
        let sig = await restored.store.isBound(path: sigPath(stale.hash))
        XCTAssertTrue(sig, "its signature is the peer's own, and stays")
    }

    // (1b) THE .31 RECIPE'S R5 RE-POINTED. R5 pinned `403 capability_denied` for an
    // unbound dispatch-outbound grant; under 0.8.3.13 that input never reaches the
    // handler and dispatch answers `permission_denied`. (This suite never had an R5 row;
    // this is its replacement, stated so the superseded code is not re-added.)
    // PLANT: skip the validation (the in-body arm then folds it into capability_denied).
    func testMissingDispatchOutboundGrantIsPermissionDeniedNotCapabilityDenied() async throws {
        let p = try await peer()
        await unbindGrant(p, "system/validate/dispatch-outbound")
        let c = try cap(["system/validate/dispatch-outbound"], ["dispatch"])
        assertAnswer(try await send(p, "system/validate/dispatch-outbound", "dispatch", c), 403, "permission_denied", "row 1b (R5)")
    }

    // (2) a valid grant, a caller check_permission refuses → capability_denied. Pairs
    // with (1): one code for both would pass either alone.
    func testUncoveredCallerIsCapabilityDenied() async throws {
        let p = try await peer()
        assertAnswer(try await send(p, "system/validate/echo", "echo", try cap(["system/tree"], ["get"])),
                     403, "capability_denied", "row 2")
    }

    // (3) caller not covered AND grant missing → capability_denied: validation runs AFTER
    // check_permission. PLANT: validate the grant before check_permission.
    func testUncoveredCallerBeatsMissingGrant() async throws {
        let p = try await peer()
        await unbindGrant(p, "system/validate/echo")
        assertAnswer(try await send(p, "system/validate/echo", "echo", try cap(["system/tree"], ["get"])),
                     403, "capability_denied", "row 3")
    }

    // (4) covered caller, no grant AND no body → permission_denied, never 501 — for a handler
    // that DECLARES a grant scope (K8, 2026-12-07: one with none takes §6.5 item 2's exception
    // and is 501; this row was re-pointed onto a declared `internal_scope` then).
    // PLANT: test the body before the grant.
    func testNoGrantAndNoBodyIsPermissionDenied() async throws {
        let p = try await peer()
        try await registerNoBody(p, "app/rd-nobody", scoped: true)
        await unbindGrant(p, "app/rd-nobody")
        assertAnswer(try await send(p, "app/rd-nobody", "run", try cap(["app/rd-nobody"], ["run"])),
                     403, "permission_denied", "row 4")
    }

    // R-l′ (SWEEP-RECIPE-0.8.3.13-to-0.8.3.19): a caller check_permission REFUSES, at a
    // registered handler with a VALID own grant and NO body → 403 capability_denied,
    // never 501. Row (4) uses a covered caller, so it cannot see an early-501 that still
    // runs after the grant check. PLANT L1: answer 501 for a bodiless handler before
    // check_permission.
    func testRlPrimeUncoveredCallerAtBodilessHandlerIsCapabilityDenied() async throws {
        let p = try await peer()
        try await registerNoBody(p, "app/rd-nobody", scoped: true)   // K9: so it holds a grant
        assertAnswer(try await send(p, "app/rd-nobody", "run", try cap(["system/tree"], ["get"])),
                     403, "capability_denied", "row R-l′")
    }

    // (4′) antecedent of (4): grant present, no body → 501 unsupported_operation.
    // PLANT: answer the no-body arm with 404 handler_not_found.
    func testNoBodyIsUnsupportedOperation() async throws {
        let p = try await peer()
        try await registerNoBody(p, "app/rd-nobody", scoped: true)   // K9: so the grant is present
        assertAnswer(try await send(p, "app/rd-nobody", "run", try cap(["app/rd-nobody"], ["run"])),
                     501, "unsupported_operation", "row 4′")
    }

    // (7) a valid grant whose expression_path names nothing → 501, never 404.
    // PLANT: as (4′).
    func testDanglingExpressionPathIsUnsupportedOperation() async throws {
        let p = try await peer()
        try await registerNoBody(p, "app/rd-dangling", expressionPath: "app/rd-nothing-here")
        let h = await p.store.getAt(path: "/" + local.peerID + "/app/rd-dangling")
        XCTAssertEqual(h?.data.textAt("expression_path"), "app/rd-nothing-here", "precondition: register carried expression_path")
        assertAnswer(try await send(p, "app/rd-dangling", "run", try cap(["app/rd-dangling"], ["run"])),
                     501, "unsupported_operation", "row 7")
    }

    // (6a) the grant is present and its signature binding is not.
    // PLANT: drop the signature lookup/checks from validateOwnGrant.
    func testUnsignedGrantIsPermissionDenied() async throws {
        let p = try await peer()
        let g = await p.store.getAt(path: grantPath(granted))
        let gh = try XCTUnwrap(g?.contentHash)
        await p.store.unbind(path: sigPath(gh))
        assertAnswer(try await sendGranted(p), 403, "permission_denied", "row 6a (no signature)")
    }

    // (6b) a grant whose `granter` is another identity, signed with the LOCAL key, so only
    // the granter field is wrong. PLANT: drop the granter == local check.
    func testForeignGranterIsPermissionDenied() async throws {
        let p = try await peer()
        _ = try await rebindGrant(p, "system/validate/echo", [
            ("granter", .bytes(client.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(now())),
        ])
        assertAnswer(try await send(p, "system/validate/echo", "echo", try echoCap()), 403, "permission_denied", "row 6b (granter)")
    }

    // (6c) an expired grant, correctly signed. PLANT: drop the expires_at check.
    func testExpiredGrantIsPermissionDenied() async throws {
        let p = try await peer()
        _ = try await rebindGrant(p, "system/validate/echo", [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(0)), ("expires_at", .uint(1)),
        ])
        assertAnswer(try await send(p, "system/validate/echo", "echo", try echoCap()), 403, "permission_denied", "row 6c (expired)")
    }

    // (6c′) a grant not yet valid, correctly signed. PLANT: drop the not_before check.
    func testNotYetValidGrantIsPermissionDenied() async throws {
        let p = try await peer()
        _ = try await rebindGrant(p, "system/validate/echo", [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(now())), ("not_before", .uint(now() + 3_600_000)),
        ])
        assertAnswer(try await send(p, "system/validate/echo", "echo", try echoCap()), 403, "permission_denied", "row 6c′ (not_before)")
    }

    // (6c″) CAP-6a: a temporal field present but not a uint — `uintAt` cannot tell it
    // from absent, which is the fail-open. PLANT: drop the representability check.
    func testUnrepresentableTemporalFieldIsPermissionDenied() async throws {
        let p = try await peer()
        _ = try await rebindGrant(p, "system/validate/echo", [
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(local.identityHash)),
            ("created_at", .uint(now())), ("expires_at", .text("never")),
        ])
        assertAnswer(try await send(p, "system/validate/echo", "echo", try echoCap()), 403, "permission_denied", "row 6c″ (CAP-6a)")
    }

    // (6d) a signature entity that NAMES the grant and the local signer but whose bytes
    // do not verify (go's lesson: without this row, dropping only the verify survives).
    // PLANT: drop the `verifySignatureBytes` call.
    func testForgedSignatureBytesArePermissionDenied() async throws {
        let p = try await peer()
        let grant = await p.store.getAt(path: grantPath(granted))
        let g = try XCTUnwrap(grant?.contentHash)
        let other = try local.signatureEntity(target: try Model.make(type: "primitive/any", fields: [("x", .uint(7))]).hash)
        let forged = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(g)), ("signer", .bytes(local.identityHash)),
            ("signature", .bytes(try XCTUnwrap(other.data.bytesAt("signature")))),
        ])
        // post-0.8.3.30 C DRAFT 2: no write rule at a signature pointer — the store binds it (a
        // party granted a write there can replace the signature), and validateOwnGrant's own
        // read-recipe check is what refuses it, failing closed (§2 item 5a). BEFORE: the store
        // refused the bind (S-10) and the plant went through a test seam, now deleted.
        let bound = await p.store.bind(path: sigPath(g), forged.entity)
        XCTAssertTrue(bound, "no write rule: the store binds whatever is written at the pointer")
        assertAnswer(try await sendGranted(p), 403, "permission_denied", "row 6d (bad bytes)")
    }

    // (6e) a GENUINE local signature over some OTHER entity, bound at the grant's
    // signature path. Its bytes do not verify over the GRANT's hash (C DRAFT 5 item 2: the
    // math is over the hash asked about, never the entity's own `target`).
    // PLANT: verify over the entity's `target` field instead of the grant hash.
    func testSignatureOverAnotherEntityIsPermissionDenied() async throws {
        let p = try await peer()
        let grant = await p.store.getAt(path: grantPath(granted))
        let g = try XCTUnwrap(grant?.contentHash)
        let other = try local.signatureEntity(target: try Model.make(type: "primitive/any", fields: [("x", .uint(8))]).hash)
        // post-0.8.3.30 C DRAFT 2: no write rule at a signature pointer — the store binds it (a
        // party granted a write there can replace the signature), and validateOwnGrant's own
        // read-recipe check is what refuses it, failing closed (§2 item 5a). BEFORE: the store
        // refused the bind (S-10) and the plant went through a test seam, now deleted.
        let bound = await p.store.bind(path: sigPath(g), other.entity)
        XCTAssertTrue(bound, "no write rule: the store binds whatever is written at the pointer")
        assertAnswer(try await sendGranted(p), 403, "permission_denied", "row 6e (target)")
    }

    // (6f) the local key's genuine signature over the grant, but the binding names ANOTHER
    // identity as signer — a RELABEL. post-0.8.3.30 C DRAFT 5 §2 item 2: "the fields locate; the
    // math judges. At a pointer no field of the entity is compared" — its bytes verify over the
    // grant under the local key, so it IS the peer's signature over the grant, and the grant
    // validates (the request reaches the handler, which answers on its own params). BEFORE
    // (DRAFT 2): 403 permission_denied, the signer == local comparison (F173's relabel).
    // Control: junk bytes at the same pointer → 403 permission_denied (row 6d's shape).
    func testSignatureNamingAnotherSignerIsTheSignersSignature() async throws {
        let p = try await peer()
        let grant = await p.store.getAt(path: grantPath(granted))
        let g = try XCTUnwrap(grant?.contentHash)
        let genuine = try local.signatureEntity(target: g)
        let misnamed = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(g)), ("signer", .bytes(client.identityHash)),
            ("signature", .bytes(try XCTUnwrap(genuine.data.bytesAt("signature")))),
        ])
        let bound = await p.store.bind(path: sigPath(g), misnamed.entity)
        XCTAssertTrue(bound, "no write rule: the store binds whatever is written at the pointer")
        let (st, code) = try await sendGranted(p)
        XCTAssertFalse(st == 403 && code == "permission_denied", "row 6f: a relabel is the peer's signature (got \(st.map(String.init) ?? "nil") \(code ?? ""))")
        let junk = try Model.make(type: "system/signature", fields: [
            ("target", .bytes(g)), ("signer", .bytes(local.identityHash)),
            ("signature", .bytes([UInt8](repeating: 0, count: 64))),
        ])
        await p.store.bind(path: sigPath(g), junk.entity)
        assertAnswer(try await sendGranted(p), 403, "permission_denied", "row 6f control (junk)")
    }
}
