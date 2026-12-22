// KDraft2Tests.swift — post-0.8.3.33 PROPOSAL -K DRAFT 2 (+ §11.1): losing state never widens
// authority, and a root is honoured only while its issuer holds its record. Rows written FROM
// THE CONTRACT (the proposal's §8 table), against an injected store failure or an injected
// restart (a fresh `Peer` under the same key), never from one kernel's observed behaviour.
//
// Every request here goes through `Peer.dispatch` itself — NEVER `dispatchRecorded` /
// `dispatchEstablished`, which record the roots a fixture signs (`recordOffProtocolRoots`).
// A row that needs a record writes it explicitly, and a row that must not have one omits it.
//
//   §8 row                                                              test
//   present a root whose record was dropped → 403 capability_denied     testK2DroppedRecordIsDenied
//   re-bind the record of a marked root → 403 capability_revoked        testK4MarkedRootRecordReboundIsRevoked
//   drop the record of a marked root → 403 capability_revoked           testK4MarkedRootRecordDroppedIsStillRevoked
//     (DRAFT 2's marker pin: "never capability_denied")                   ← the plant target
//   off-protocol root unrecorded → 403 capability_denied; recorded → 200 testK2OffProtocolRootDeniedThenRecordedAccepted
//   `authenticate` / `request` when the record write fails → 500, no token  testK3FailedRecordWriteAt{Authenticate,Request}
//   restart, same key, tree lost → every root issued before it 403        testK5RestartRefusesEverythingIssuedBefore
//   a Phase 1 consumer halts after the commit → 207, binding present      testK7ConsumerHaltIs207WithTheBindingPresent
//   `tree:delete` whose unbind fails → 500 storage_error (never 404)      testK8FailedUnbindIs500NotAbsence
//   the peer presents its own handler grant to itself → 200               NOT WRITTEN: no road of this peer presents
//                                                                          its handler grant (no NETWORK self-execute,
//                                                                          no standing continuation); the grants are
//                                                                          recorded all the same (testK3EveryRootThePeerSignsIsRecorded)
//   a listing whose store read fails partway → 500 (§11.1)                NOT WRITTEN: `Store.listing` is one synchronous
//                                                                          actor-isolated pass over an in-memory map — it
//                                                                          cannot fail partway (see the doc on `listing`)
//
// PLANT (2026-11-19): `verifyChainDetailed`'s marker pin removed (the `if chainMarked { return
// capability_revoked }` arm deleted, so a record-less root always answers `capability_denied`).
// `swift test --filter "KDraft2Tests|IDraft1Tests"`: 17 executed, 2 failures —
// testK4MarkedRootRecordDroppedIsStillRevoked and testK4MarkerOnAnyLinkPinsTheCode, each 403
// capability_denied for capability_revoked; every other row green. Restored: 17 executed, 0.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class KDraft2Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD1), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))
    let client = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))

    var lp: String { "/" + local.peerID + "/" }
    var issuedPrefix: String { lp + "system/capability/issued/" }

    func peer() async throws -> Peer { try await Peer(seed: localSeed, seedPolicy: .debugOpen()) }

    struct Answer { let status: UInt64?; let code: String?; let included: [BuiltEntity] }

    func answer(_ r: Peer.DispatchResult) -> Answer {
        Answer(status: r.response.entity.data.uintAt("status"),
               code: r.response.entity.data.mapValue("result")?.mapValue("data")?.textAt("code"),
               included: r.included)
    }

    /// `authenticate` as `client` on a fresh session `conn` — through `dispatch`, so nothing is
    /// recorded but what the peer itself records.
    func authenticate(_ p: Peer, conn: Int) async throws -> (Answer, BuiltEntity?) {
        let a = answer(try await p.authenticateSession(conn, as: client))
        return (a, a.included.first { $0.type == "system/capability/token" })
    }

    /// A signed EXECUTE as `client` presenting `cap` (+ `chain`), dispatched as is.
    func send(_ p: Peer, conn: Int, uri: String, op: String, params: BuiltEntity, cap: BuiltEntity,
              chain: [BuiltEntity], targets: [String]? = nil, rid: String) async throws -> Answer {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: client.identityHash, capability: cap.hash,
                                         resourceTargets: targets, audience: local.peerID)
        var seen = Set<HashKey>()
        let inc = ([try client.signatureEntity(target: exec.hash), client.peerEntity, cap, local.peerEntity] + chain)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        return answer(await p.dispatch(env, connID: conn, outbound: nil))
    }

    /// Present `cap` on a read the debug-open grant covers: a `system/tree:get` of a bound path.
    func present(_ p: Peer, conn: Int, _ cap: BuiltEntity, chain: [BuiltEntity] = [], rid: String) async throws -> Answer {
        try await send(p, conn: conn, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []), cap: cap,
                       chain: chain, targets: ["system/type/system/peer"], rid: rid)
    }

    func revoke(_ p: Peer, conn: Int, _ target: BuiltEntity, presenting cap: BuiltEntity,
                chain: [BuiltEntity], rid: String) async throws -> Answer {
        try await send(p, conn: conn, uri: lp + "system/capability", op: "revoke",
                       params: try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target.hash))]),
                       cap: cap, chain: chain, rid: rid)
    }

    func put(_ p: Peer, conn: Int, path: String, _ e: BuiltEntity?, presenting cap: BuiltEntity,
             chain: [BuiltEntity], rid: String) async throws -> Answer {
        var f: [(String, CBORValue)] = []
        if let e { f.append(("entity", try CBOR.decode(e.bytes))) }
        return try await send(p, conn: conn, uri: lp + "system/tree", op: "put",
                              params: try Model.make(type: "system/tree/put-request", data: .textMap(f)),
                              cap: cap, chain: chain, targets: [path], rid: rid)
    }

    func expect(_ a: Answer, _ status: UInt64, _ code: String?, _ what: String,
                file: StaticString = #filePath, line: UInt = #line) {
        XCTAssertEqual(a.status, status, "\(what): status (code \(a.code ?? "-"))", file: file, line: line)
        if let code { XCTAssertEqual(a.code, code, "\(what): code", file: file, line: line) }
    }

    /// A root this test signs with the PEER's key — outside any of the peer's operations.
    func offProtocolRoot(createdAt: UInt64 = 7) throws -> (BuiltEntity, [BuiltEntity]) {
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        let root = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([.textMap([("handlers", any), ("operations", any),
                                         ("resources", .textMap([("include", .array([.text(lp + "*")]))]))])])),
            ("granter", .bytes(local.identityHash)), ("grantee", .bytes(client.identityHash)),
            ("created_at", .uint(createdAt)),
        ]))
        return (root, [try local.signatureEntity(target: root.hash)])
    }

    // MARK: - K3: every root the peer signs is recorded

    func testK3EveryRootThePeerSignsIsRecorded() async throws {
        let p = try await peer()
        // Seed capability entities (§6.9a item 4 as amended) and the handler grants the peer
        // mints for itself (§11 row 1): each bound root has its record.
        var roots: [String] = [lp + "system/capability/policy/" + Hex.encode(local.identityHash),
                               lp + "system/capability/policy/default"]
        // (`system/tree` holds no grant: it declares only `max_scope`, §6.2 0.8.3.29.)
        for pattern in ["system/capability", "system/handler"] {
            roots.append(lp + "system/capability/grants/" + pattern)
        }
        for path in roots {
            let bound = await p.store.hashAt(path: path)
            let h = try XCTUnwrap(bound, "\(path) bound")
            let held = await p.holdsIssuanceRecord(h)
            XCTAssertTrue(held, "\(path): the root the peer signed has its issuance record")
        }
        // authenticate (§4.2 as amended): recorded before the response is sent.
        let (a, t) = try await authenticate(p, conn: 1)
        expect(a, 200, nil, "authenticate")
        let token = try XCTUnwrap(t)
        let tHeld = await p.holdsIssuanceRecord(token.hash)
        XCTAssertTrue(tHeld, "the authenticate token is recorded")
        // `request` (§6.2 step 4 as amended).
        let r = try await send(p, conn: 1, uri: lp + "system/capability", op: "request",
                               params: try Model.make(type: "system/capability/request", fields: [("grants", .array([
                                   SeedGrant(handlers: ["system/tree"], resources: ["system/type/*"], operations: ["get"]).toValue()]))]),
                               cap: token, chain: a.included, rid: "k3-req")
        expect(r, 200, nil, "request")
        let minted = try XCTUnwrap(r.included.first { $0.type == "system/capability/token" })
        let mHeld = await p.holdsIssuanceRecord(minted.hash)
        XCTAssertTrue(mHeld, "the request token is recorded")
        // `delegate` signs a CHILD, which is not recorded — its chain's root carries the record.
        // `register` (the handler grant minted at a caller's request) is recorded.
        // K9 (2026-12-07): a peer-own register of a compiled empty-scope handler writes no grant; this row needs one, so it declares a scope.
        let registered = try await p.registerHandler(pattern: "app/k3", request: k9ScopedRequest(), authority: .ownAct)
        let grant = try XCTUnwrap(registered)
        let gHeld = await p.holdsIssuanceRecord(grant.hash)
        XCTAssertTrue(gHeld, "the handler grant `register` mints is recorded")
    }

    // MARK: - K2: root trust needs the record

    func testK2DroppedRecordIsDenied() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let token = try XCTUnwrap(t)
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k2-a"), 200, nil, "ANTECEDENT: the recorded token is honoured")
        await p.store.unbind(path: p.issuanceRecordPath(token.hash))
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k2-b"), 403, "capability_denied",
               "a root whose record was dropped")
        // A record that names some OTHER entity is no record of this root.
        let (other, _) = try offProtocolRoot()
        await p.store.bind(path: p.issuanceRecordPath(token.hash), other.entity)
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k2-c"), 403, "capability_denied",
               "a record path bound to a different entity")
        await p.store.bind(path: p.issuanceRecordPath(token.hash), token.entity)
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k2-d"), 200, nil,
               "re-bound (no marker): honoured again — a record is not revocation")
    }

    func testK2OffProtocolRootDeniedThenRecordedAccepted() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let admin = try XCTUnwrap(t)   // debug-open: administration authority over the local namespace
        let (root, sig) = try offProtocolRoot()
        expect(try await present(p, conn: 1, root, chain: sig, rid: "op-a"), 403, "capability_denied",
               "a root signed with the peer's key outside any operation, unrecorded")
        // "Such a root is recorded by the act that signs it, through a tree write to its record
        // path" — an ordinary tree:put under authority that covers the path.
        expect(try await put(p, conn: 1, path: "system/capability/issued/" + Hex.encode(root.hash), root,
                             presenting: admin, chain: a.included, rid: "op-put"), 200, nil, "tree:put of the record")
        expect(try await present(p, conn: 1, root, chain: sig, rid: "op-b"), 200, nil, "recorded: honoured")
    }

    // MARK: - K4: a record never un-revokes, and a marked root answers capability_revoked

    func testK4MarkedRootRecordReboundIsRevoked() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let token = try XCTUnwrap(t)
        expect(try await revoke(p, conn: 1, token, presenting: token, chain: a.included, rid: "k4-rev"), 200, nil, "revoke")
        let held = await p.holdsIssuanceRecord(token.hash)
        XCTAssertTrue(held, "K4: `revoke` unbinds nothing — the record stays")
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k4-a"), 403, "capability_revoked",
               "marked, record held")
        await p.store.unbind(path: p.issuanceRecordPath(token.hash))
        await p.store.bind(path: p.issuanceRecordPath(token.hash), token.entity)
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k4-b"), 403, "capability_revoked",
               "marked, record re-bound: a record never un-revokes")
    }

    /// THE TWO-CONDITION ROW (DRAFT 2's delta): a root that is BOTH revoked AND has its record
    /// dropped answers `capability_revoked`, never `capability_denied`.
    func testK4MarkedRootRecordDroppedIsStillRevoked() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let token = try XCTUnwrap(t)
        expect(try await revoke(p, conn: 1, token, presenting: token, chain: a.included, rid: "k4d-rev"), 200, nil, "revoke")
        await p.store.unbind(path: p.issuanceRecordPath(token.hash))
        let held = await p.holdsIssuanceRecord(token.hash)
        XCTAssertFalse(held, "precondition: the record is dropped")
        expect(try await present(p, conn: 1, token, chain: a.included, rid: "k4d"), 403, "capability_revoked",
               "marked AND record dropped")
        // Control: unmarked AND record dropped is capability_denied — so the answer above is the
        // marker's, not the drop's.
        let (b, t2) = try await authenticate(p, conn: 2)
        let other = try XCTUnwrap(t2)
        await p.store.unbind(path: p.issuanceRecordPath(other.hash))
        expect(try await present(p, conn: 2, other, chain: b.included, rid: "k4d-ctl"), 403, "capability_denied",
               "control: unmarked, record dropped")
    }

    /// A marker on a NON-root link of the chain pins it too ("unless a link of the chain carries
    /// a held revocation marker"): a delegated child of an off-protocol root, the child marked,
    /// the root unrecorded.
    func testK4MarkerOnAnyLinkPinsTheCode() async throws {
        let p = try await peer()
        let any: CBORValue = .textMap([("include", .array([.text("*")]))])
        let wide: CBORValue = .textMap([("handlers", any), ("operations", any),
                                       ("resources", .textMap([("include", .array([.text(lp + "*")]))])), ("peers", any)])
        let root = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([wide])), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(client.identityHash)), ("created_at", .uint(9)),
        ]))
        let child = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array([wide])), ("granter", .bytes(client.identityHash)),
            ("grantee", .bytes(client.identityHash)), ("parent", .bytes(root.hash)), ("created_at", .uint(10)),
        ]))
        let chain = [root, try local.signatureEntity(target: root.hash), try client.signatureEntity(target: child.hash)]
        _ = try await authenticate(p, conn: 1)
        expect(try await present(p, conn: 1, child, chain: chain, rid: "lk-a"), 403, "capability_denied",
               "unrecorded root, no marker")
        let marker = try Model.make(type: "system/capability/revocation",
                                    data: .textMap([("token", .bytes(child.hash)), ("revoked_at", .uint(11))]))
        await p.store.bind(path: p.revocationMarkerPath(child.hash), marker.entity)
        expect(try await present(p, conn: 1, child, chain: chain, rid: "lk-b"), 403, "capability_revoked",
               "unrecorded root, a marker on the child link")
    }

    // MARK: - K3: a failed record write fails the mint and delivers nothing

    func testK3FailedRecordWriteAtAuthenticate() async throws {
        let p = try await peer()
        await p.store.injectWriteFault(prefix: issuedPrefix)
        let (a, t) = try await authenticate(p, conn: 1)
        expect(a, 500, "storage_error", "authenticate whose record write fails")
        XCTAssertNil(t, "no token delivered")
        XCTAssertTrue(a.included.isEmpty, "nothing delivered in `included`")
        let any = await p.store.listing(prefix: issuedPrefix).count
        await p.store.clearWriteFaults()
        let (b, t2) = try await authenticate(p, conn: 2)
        expect(b, 200, nil, "control: the same authenticate with the store writing")
        XCTAssertNotNil(t2)
        let after = await p.store.listing(prefix: issuedPrefix).count
        XCTAssertEqual(after, any + 1, "the failed mint left no record; the good one left one")
    }

    func testK3FailedRecordWriteAtRequest() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let token = try XCTUnwrap(t)
        let params = try Model.make(type: "system/capability/request", fields: [("grants", .array([
            SeedGrant(handlers: ["system/tree"], resources: ["system/type/*"], operations: ["get"]).toValue()]))])
        await p.store.injectWriteFault(prefix: issuedPrefix)
        let r = try await send(p, conn: 1, uri: lp + "system/capability", op: "request", params: params,
                               cap: token, chain: a.included, rid: "k3r-fail")
        expect(r, 500, "storage_error", "request whose record write fails")
        XCTAssertFalse(r.included.contains { $0.type == "system/capability/token" }, "no token delivered")
        await p.store.clearWriteFaults()
        let ok = try await send(p, conn: 1, uri: lp + "system/capability", op: "request", params: params,
                                cap: token, chain: a.included, rid: "k3r-ok")
        expect(ok, 200, nil, "control: request with the store writing")
        XCTAssertTrue(ok.included.contains { $0.type == "system/capability/token" })
    }

    func testK3FailedRecordWriteAtRegisterWritesNothing() async throws {
        let p = try await peer()
        await p.store.injectWriteFault(prefix: issuedPrefix)
        do {
            // K9 (2026-12-07): a peer-own register of a compiled empty-scope handler writes no grant; this row needs one, so it declares a scope.
            _ = try await p.registerHandler(pattern: "app/k3f", request: k9ScopedRequest(), authority: .ownAct)
            XCTFail("register minted a handler grant whose record it could not write")
        } catch is Peer.IssuanceError {}
        let manifest = await p.store.isBound(path: lp + "app/k3f")
        let grant = await p.store.isBound(path: lp + "system/capability/grants/app/k3f")
        XCTAssertFalse(manifest || grant, "a failed record write leaves no registration behind")
    }

    // MARK: - K5: a memory-only restart under the same key honours nothing it issued before

    func testK5RestartRefusesEverythingIssuedBefore() async throws {
        let before = try await peer()
        // The revoked token is minted FIRST: §4.2 (0.8.3.38, -P) revokes the handshake token a
        // fresh mint replaces, so the later `live` mint must replace an already-revoked one.
        // BEFORE (until 2026-11-27): `live` first, which the second handshake now revokes.
        let (b, t2) = try await authenticate(before, conn: 2)
        let revoked = try XCTUnwrap(t2)
        expect(try await revoke(before, conn: 2, revoked, presenting: revoked, chain: b.included, rid: "k5-rev"), 200, nil, "revoke")
        let (a, t) = try await authenticate(before, conn: 1)
        let live = try XCTUnwrap(t)
        expect(try await present(before, conn: 1, live, chain: a.included, rid: "k5-a"), 200, nil, "before the restart: honoured")
        expect(try await present(before, conn: 2, revoked, chain: b.included, rid: "k5-b"), 403, "capability_revoked",
               "before the restart: revoked")
        // The restart: the same key (`--name`), a fresh in-memory tree. Nothing persists records
        // or markers (`Peer.init` builds a new `Store()`; the host never passes `restoring:`).
        let after = try await peer()
        let recs = await after.store.listing(prefix: issuedPrefix)
        let pre = Set([live, revoked].map { Hex.encode($0.hash) })
        XCTAssertTrue(recs.allSatisfy { !pre.contains($0.segment) }, "no record survives the restart")
        _ = try await authenticate(after, conn: 1)
        _ = try await authenticate(after, conn: 2)
        expect(try await present(after, conn: 1, live, chain: a.included, rid: "k5-c"), 403, "capability_denied",
               "after: an unrevoked token issued before the restart")
        expect(try await present(after, conn: 2, revoked, chain: b.included, rid: "k5-d"), 403, "capability_denied",
               "after: the revoked token is NOT admitted (F271)")
    }

    // MARK: - K3 sweep: records end after expires_at + S

    func testK3SweepDropsExpiredRecordsOnly() async throws {
        let p = try await peer()
        let now: UInt64 = Capability.R_DISCARD_RECORD_MS + 10_000_000
        func root(_ exp: UInt64?, _ n: UInt64) throws -> BuiltEntity {
            var f: [(String, CBORValue)] = [("grants", .array([])), ("granter", .bytes(local.identityHash)),
                                            ("grantee", .bytes(client.identityHash)), ("created_at", .uint(n))]
            if let exp { f.append(("expires_at", .uint(exp))) }
            return try Model.make(type: "system/capability/token", data: .textMap(f))
        }
        let s = Capability.SKEW_S_MS
        let gone = try root(now - s - 1, 1), skewed = try root(now - s, 2), inSkew = try root(now - s + 1, 5)
        let future = try root(now + 1, 3), never = try root(nil, 4)
        for r in [gone, skewed, inSkew, future, never] { await p.store.bind(path: p.issuanceRecordPath(r.hash), r.entity) }
        await p.sweepIssuanceRecords(now: now)
        let g = await p.holdsIssuanceRecord(gone.hash)
        let sk = await p.holdsIssuanceRecord(skewed.hash)
        let ins = await p.holdsIssuanceRecord(inSkew.hash)
        let fu = await p.holdsIssuanceRecord(future.hash)
        let nv = await p.holdsIssuanceRecord(never.hash)
        XCTAssertFalse(g, "expired past expires_at + S: dropped")
        XCTAssertFalse(sk, "at expires_at + S exactly: dropped (§5.5's predicate: expired at max(F, R) >= end + S)")
        XCTAssertTrue(ins, "within S of expires_at: kept — the root still verifies")
        XCTAssertTrue(fu, "not yet expired: kept")
        XCTAssertTrue(nv, "no expires_at: kept for as long as the peer means to honour it")
    }

    // MARK: - K7 / K8: a consumer halt is 207; a failed unbind is 500

    func testK7ConsumerHaltIs207WithTheBindingPresent() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let admin = try XCTUnwrap(t)
        let target = lp + "app/k7"
        await p.store.registerTreeConsumer(name: "k7-halter") { ev in ev.path != target }
        let e = try Model.make(type: "primitive/any", fields: [("k7", .uint(1))])
        let r = try await put(p, conn: 1, path: "app/k7", e, presenting: admin, chain: a.included, rid: "k7")
        expect(r, 207, nil, "a Phase 1 consumer halted after the commit")
        let bound = await p.store.hashAt(path: target)
        XCTAssertEqual(bound, e.hash, "the binding is present")
        let ok = try await put(p, conn: 1, path: "app/k7-other", e, presenting: admin, chain: a.included, rid: "k7-ok")
        expect(ok, 200, nil, "control: a write no consumer halts on")
    }

    func testK8FailedUnbindIs500NotAbsence() async throws {
        let p = try await peer()
        let (a, t) = try await authenticate(p, conn: 1)
        let admin = try XCTUnwrap(t)
        let e = try Model.make(type: "primitive/any", fields: [("k8", .uint(1))])
        expect(try await put(p, conn: 1, path: "app/k8", e, presenting: admin, chain: a.included, rid: "k8-put"), 200, nil, "put")
        await p.store.injectWriteFault(prefix: lp + "app/k8")
        let rm = try await put(p, conn: 1, path: "app/k8", nil, presenting: admin, chain: a.included, rid: "k8-rm")
        expect(rm, 500, "storage_error", "a removal whose unbind fails")
        let still = await p.store.isBound(path: lp + "app/k8")
        XCTAssertTrue(still, "the binding is still there")
        let w = try await put(p, conn: 1, path: "app/k8", e, presenting: admin, chain: a.included, rid: "k8-w")
        expect(w, 500, "storage_error", "a write whose bind fails")
        await p.store.clearWriteFaults()
        expect(try await put(p, conn: 1, path: "app/k8", nil, presenting: admin, chain: a.included, rid: "k8-rm2"), 200, nil,
               "control: the removal with the store writing")
    }
}
