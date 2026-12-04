// Rev15Tests.swift — landed 0.8.3.26 §6.2 / §6.8 / §4.4 / §3.6 rows. Authority: the landed
// text (`protocol-generator/shared/spec-data/v0.8.3.26/ENTITY-CORE-PROTOCOL.md`).
//
//   R1  §6.2 `configure`: an entry that is expired, or whose `parent` is expired or revoked,
//       still matches and grants nothing — it suppresses `default` (request and handshake).
//   R2  §6.8: a handler grant that fails any check — its `parent` revoked or expired
//       included — is treated as a missing grant: 403 `permission_denied`.
//   R3  §6.2 `unregister`: a path holding no `system/handler` entity answers 404
//       `not_registered`, and nothing is unbound.
//   R4  §6.2 *Mints at a caller's request* rule 2: a mint whose `expires_at` would not be
//       later than its `created_at` is refused, 403 `capability_expired`; nothing stored.
//   R5  §6.2 `delegate`: "grants are a subset of parent's" — equal is admitted.
//   R6  a token the peer persisted (as `parent`) is never a presented capability.
//   R7  §6.2 rule 3: `parent` is not a §5.5 chain link — no linkage is checked across it.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Rev15Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xE0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xE0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xE1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xE2), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xE4), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    // MARK: - fixtures

    var any: CBORValue { .textMap([("include", .array([.text("*")]))]) }

    func scope(_ v: [String]) -> CBORValue { .textMap([("include", .array(v.map { .text($0) }))]) }

    func wideGrant() -> CBORValue {
        .textMap([("handlers", any), ("operations", any), ("resources", scope([lp + "*"])), ("peers", any)])
    }

    func grant(_ handler: String, _ op: String, resources: [String]? = nil) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])),
                  ("resources", scope(resources ?? [lp + "*"]))])
    }

    var tget: CBORValue { grant("system/tree", "get") }
    var tput: CBORValue { grant("system/tree", "put") }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]? = nil, grants: [CBORValue]? = nil,
               createdAt: UInt64? = nil, expiresAt: UInt64? = nil) throws -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("granter", .bytes(granter.identityHash)), ("grantee", .bytes(grantee.identityHash)),
            ("grants", .array(grants ?? [wideGrant()])), ("created_at", .uint(createdAt ?? (now - 60_000))),
        ]
        if let p = parent { fields.append(("parent", .bytes(p))) }
        if let e = expiresAt { fields.append(("expires_at", .uint(e))) }
        return try Model.make(type: "system/capability/token", fields: fields)
    }

    /// A root token from the local peer, with what verifying it needs.
    func rootCap(_ to: Identity, grants: [CBORValue]? = nil, createdAt: UInt64? = nil,
                 expiresAt: UInt64? = nil) throws -> (BuiltEntity, [BuiltEntity]) {
        let t = try token(local, to, grants: grants, createdAt: createdAt, expiresAt: expiresAt)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue?; let included: [BuiltEntity] }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r15") async throws -> Resp {
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: Int(by.seed[0]), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result, included: d.included)
    }

    func revoke(_ peer: Peer, by: Identity, target: [UInt8], presenting cap: [UInt8],
                included: [BuiltEntity], rid: String = "r15-revoke") async throws -> Resp {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: lp + "system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             rid: String = "r15-get") async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []),
                       capability: cap, included: included, targets: [path], rid: rid)
    }

    func put(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             entity: BuiltEntity, rid: String = "r15-put") async throws -> Resp {
        let params = try Model.make(type: "system/tree/put-request", fields: [("entity", try CBOR.decode(entity.bytes))])
        return try await send(peer, by: by, uri: lp + "system/tree", op: "put", params: params,
                              capability: cap, included: included, targets: [path], rid: rid)
    }

    func register(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                  scope: [CBORValue]?, rid: String) async throws -> Resp {
        var fields: [(String, CBORValue)] = []
        if let scope { fields.append(("requested_scope", .array(scope))) }
        let params = try Model.make(type: "system/handler/register-request", fields: fields)
        return try await send(peer, by: by, uri: lp + "system/handler", op: "register",
                              params: params, capability: cap, included: included,
                              targets: ["system/handler/" + pattern], rid: rid)
    }

    func unregister(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                    rid: String) async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/handler", op: "unregister",
                       params: try Model.emptyParams(), capability: cap, included: included,
                       targets: ["system/handler/" + pattern], rid: rid)
    }

    func configure(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                   grants: [CBORValue], rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array(grants)), ("peer_pattern", .text(pattern))])
        return try await send(peer, by: by, uri: lp + "system/capability", op: "configure",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func request(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], grants: [CBORValue],
                 rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/request", fields: [("grants", .array(grants))])
        return try await send(peer, by: by, uri: lp + "system/capability", op: "request",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func delegate(_ peer: Peer, cap: [UInt8], included: [BuiltEntity], parent: [UInt8],
                  grants: [CBORValue], rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/delegate-request", fields: [
            ("parent", .bytes(parent)), ("grants", .array(grants))])
        return try await send(peer, by: local, uri: lp + "system/capability", op: "delegate",
                              params: params, capability: cap, included: included, rid: rid)
    }

    /// A dispatch to a registered handler. It has no runnable body here, so a VALID grant
    /// answers 501 (landed §6.1), and only the grant read by dispatch can refuse it first.
    func run(_ peer: Peer, _ pattern: String, rid: String) async throws -> Resp {
        let (op, oinc) = try rootCap(x)
        return try await send(peer, by: x, uri: lp + pattern, op: "run",
                              params: try Model.make(type: "primitive/any", fields: []),
                              capability: op.hash, included: oinc, rid: rid)
    }

    /// hello + authenticate as `id` on `conn`; the minted token.
    func authenticate(_ peer: Peer, as id: Identity, conn: Int) async throws -> Entity? {
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(id.peerID)), ("nonce", .bytes([UInt8](repeating: 9, count: 32))),
            ("protocols", .array([.text("entity-core/1.0")])), ("timestamp", .uint(now)),
            ("hash_formats", .array([.text("ecfv1-sha256")])), ("key_types", .array([.text("ed25519")])),
        ])
        let hx = try Wire.buildExecute(requestID: "r15-hello", uri: "system/protocol/connect", operation: "hello", params: hello)
        let hr = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: hx)), connID: conn, outbound: nil)
        guard let nonce = hr.response.entity.data.mapValue("result")?.mapValue("data")?.bytesAt("nonce") else {
            XCTFail("hello answered no nonce"); return nil
        }
        let auth = try Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(id.peerID)), ("public_key", .bytes(id.publicKey)),
            ("key_type", .text("ed25519")), ("nonce", .bytes(nonce)),
        ])
        let ax = try Wire.buildExecute(requestID: "r15-auth", uri: "system/protocol/connect", operation: "authenticate", params: auth)
        let ar = await peer.dispatch(try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: ax, included: [
            try id.signatureEntity(target: auth.hash), id.peerEntity])), connID: conn, outbound: nil)
        XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200, "precondition: the handshake")
        return ar.included.first(where: { $0.entity.type == "system/capability/token" })?.entity
    }

    func handshakeGrants(_ peer: Peer, conn: Int) async throws -> [[UInt8]] {
        let t = try await authenticate(peer, as: w, conn: conn)
        return try (t?.data.arrayAt("grants") ?? []).map { try CBOR.encode($0) }
    }

    func ownGrant(_ peer: Peer, _ pattern: String) async -> Entity? {
        await peer.store.getAt(path: Capability.grantPath(localPeerID: local.peerID, pattern: pattern))
    }

    func markerPath(_ h: [UInt8]) -> String { lp + "system/capability/revocations/" + Hex.encode(h) }
    func policyPath(_ key: String) -> String { lp + "system/capability/policy/" + key }

    /// A peer whose `default` entry is WIDE (`tree:get` + `tree:put`), written by the operator
    /// X; and W's capability that covers both plus `request`, so the only ceiling a request by
    /// W meets is the policy entry it matches.
    func r1Fixture() async throws -> (Peer, BuiltEntity, [BuiltEntity], BuiltEntity, [BuiltEntity]) {
        let peer = try await Peer(seed: localSeed)
        let (op, oinc) = try rootCap(x)
        let r = try await configure(peer, by: x, cap: op.hash, included: oinc, pattern: "default",
                                    grants: [tget, tput], rid: "r15-default")
        XCTAssertEqual(r.status, 200, "antecedent: the wide default (got \(r.code ?? ""))")
        let (wc, winc) = try rootCap(w, grants: [grant("system/capability", "request"), tget, tput])
        return (peer, op, oinc, wc, winc)
    }

    // MARK: - R1: a dead entry still matches and grants nothing

    /// BEFORE: an entry whose `parent` is revoked was read as NO entry and the lookup fell
    /// through to `default` — a restriction lapsed into the wider fallback.
    func testR1EntryWhoseParentIsRevokedStillMatchesAndGrantsNothing() async throws {
        let (peer, op, oinc, wc, winc) = try await r1Fixture()
        let (t, tinc) = try rootCap(y, grants: [grant("system/capability", "configure"), tget])
        var r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID,
                                    grants: [tget], rid: "r15-r1a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        // Admit twin: the live entry mints within it, and restricts below `default`.
        r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [tget], rid: "r15-r1b")
        XCTAssertEqual(r.status, 200, "admit: the live entry covers tree:get (got \(r.code ?? ""))")
        r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [tput], rid: "r15-r1c")
        XCTAssertEqual(r.status, 403, "antecedent: the live entry suppresses the wider default")
        let live = try await handshakeGrants(peer, conn: 911)
        XCTAssertTrue(live.contains(try CBOR.encode(tget)), "antecedent: the live entry is a union term")
        XCTAssertFalse(live.contains(try CBOR.encode(tput)), "antecedent: default is suppressed")

        r = try await revoke(peer, by: x, target: t.hash, presenting: op.hash, included: oinc)
        XCTAssertEqual(r.status, 200)
        for (g, rid) in [(tget, "r15-r1d"), (tput, "r15-r1e")] {
            r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [g], rid: rid)
            XCTAssertEqual(r.status, 403, "6.2: the dead entry grants nothing, and default is not consulted")
            XCTAssertEqual(r.code, "scope_exceeds_authority")
        }
        let dead = try await handshakeGrants(peer, conn: 912)
        XCTAssertFalse(dead.contains(try CBOR.encode(tget)), "4.4: the dead entry contributes nothing")
        XCTAssertFalse(dead.contains(try CBOR.encode(tput)), "4.4: and default is not consulted")
    }

    /// BEFORE: an expired entry was read as no entry, and `default` answered in its place.
    func testR1ExpiredEntryStillMatchesAndGrantsNothing() async throws {
        let (peer, op, oinc, wc, winc) = try await r1Fixture()
        func entry(_ exp: UInt64) throws -> BuiltEntity {
            try Model.make(type: "system/capability/policy-entry", fields: [
                ("grants", .array([tget])), ("peer_pattern", .text(w.peerID)), ("expires_at", .uint(exp))])
        }
        var r = try await put(peer, by: x, cap: op.hash, included: oinc, path: "system/capability/policy/" + w.peerID,
                              entity: try entry(now + 3_600_000), rid: "r15-r1f")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [tget], rid: "r15-r1g")
        XCTAssertEqual(r.status, 200, "admit: the live entry covers tree:get (got \(r.code ?? ""))")

        r = try await put(peer, by: x, cap: op.hash, included: oinc, path: "system/capability/policy/" + w.peerID,
                          entity: try entry(now - 120_000), rid: "r15-r1h")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        for (g, rid) in [(tget, "r15-r1i"), (tput, "r15-r1j")] {
            r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [g], rid: rid)
            XCTAssertEqual(r.status, 403, "6.2: the expired entry grants nothing, and default is not consulted")
            XCTAssertEqual(r.code, "scope_exceeds_authority")
        }
        let dead = try await handshakeGrants(peer, conn: 913)
        XCTAssertFalse(dead.contains(try CBOR.encode(tget)), "4.4: the expired entry contributes nothing")
        XCTAssertFalse(dead.contains(try CBOR.encode(tput)), "4.4: and default is not consulted")
    }

    // MARK: - R2: a handler grant whose parent fails is permission_denied

    /// BEFORE: 403 capability_revoked — the parent link's code, not §6.8's.
    func testR2HandlerGrantWhoseParentIsRevokedIsPermissionDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, tinc) = try rootCap(y, grants: [grant("system/handler", "register"), tget])
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/r2a", scope: [tget], rid: "r15-r2a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await run(peer, "app/r2a", rid: "r15-r2b")
        XCTAssertEqual(r.status, 501, "admit: the grant is valid; no runnable body (got \(r.code ?? ""))")
        let (op, oinc) = try rootCap(x)
        r = try await revoke(peer, by: x, target: t.hash, presenting: op.hash, included: oinc)
        XCTAssertEqual(r.status, 200)
        r = try await run(peer, "app/r2a", rid: "r15-r2c")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "permission_denied", "6.8: a grant that fails any check is a missing grant")
    }

    /// BEFORE: 403 capability_expired. Waits out the token's `expires_at` plus the skew S.
    func testR2HandlerGrantPastItsExpiryIsPermissionDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let exp = now + 1_000
        let (t, tinc) = try rootCap(y, grants: [grant("system/handler", "register"), tget], expiresAt: exp)
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/r2b", scope: [tget], rid: "r15-r2d")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await run(peer, "app/r2b", rid: "r15-r2e")
        XCTAssertEqual(r.status, 501, "admit: still valid (got \(r.code ?? ""))")
        while now <= exp + Capability.SKEW_S_MS + 500 { try await Task.sleep(nanoseconds: 500_000_000) }
        r = try await run(peer, "app/r2b", rid: "r15-r2f")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "permission_denied", "6.8: an expired handler grant is a missing grant")
    }

    // MARK: - R3: unregister at a path that holds no system/handler

    /// BEFORE: 403 capability_denied (the handlers handler's own grant does not reach the
    /// path) — refused, but not with the landed status and code.
    func testR3UnregisterAtANonHandlerPathIsNotRegistered() async throws {
        let peer = try await Peer(seed: localSeed)
        let (wide, winc) = try rootCap(y)
        // A marker.
        let (t, tinc) = try rootCap(w, grants: [tget])
        var r = try await revoke(peer, by: y, target: t.hash, presenting: wide.hash, included: winc)
        XCTAssertEqual(r.status, 200)
        let markerRel = String(markerPath(t.hash).dropFirst(lp.count))
        r = try await unregister(peer, by: y, cap: wide.hash, included: winc, pattern: markerRel, rid: "r15-r3a")
        XCTAssertEqual(r.status, 404, "6.2: a marker's path holds no system/handler")
        XCTAssertEqual(r.code, "not_registered")
        let kept = await peer.store.isBound(path: markerPath(t.hash))
        XCTAssertTrue(kept, "the marker is not unbound")
        r = try await get(peer, by: w, cap: t.hash, included: tinc, path: "public/x", rid: "r15-r3b")
        XCTAssertEqual(r.code, "capability_revoked", "the marker still revokes")
        // A policy entry.
        r = try await configure(peer, by: y, cap: wide.hash, included: winc, pattern: w.peerID, grants: [], rid: "r15-r3c")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await unregister(peer, by: y, cap: wide.hash, included: winc,
                                 pattern: "system/capability/policy/" + w.peerID, rid: "r15-r3d")
        XCTAssertEqual(r.status, 404, "6.2: a policy entry's path holds no system/handler")
        XCTAssertEqual(r.code, "not_registered")
        let entryKept = await peer.store.isBound(path: policyPath(w.peerID))
        XCTAssertTrue(entryKept, "the policy entry is not unbound")
        // Nothing at all.
        r = try await unregister(peer, by: y, cap: wide.hash, included: winc, pattern: "app/none", rid: "r15-r3e")
        XCTAssertEqual(r.status, 404)
        XCTAssertEqual(r.code, "not_registered")
        // Admit twin: a registered handler unregisters.
        r = try await register(peer, by: y, cap: wide.hash, included: winc, pattern: "app/r3", scope: [], rid: "r15-r3f")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await unregister(peer, by: y, cap: wide.hash, included: winc, pattern: "app/r3", rid: "r15-r3g")
        XCTAssertEqual(r.status, 200, "admit: a registered handler (got \(r.code ?? ""))")
        let gone = await peer.store.isBound(path: lp + "app/r3")
        XCTAssertFalse(gone, "the handler is unbound")
    }

    // MARK: - R4: never store an empty grant

    /// BEFORE: a token valid only by the skew S (`expires_at` ≤ now) registered (200) and
    /// configured (200), storing a grant / entry that was already empty.
    func testR4MintUnderATokenExpiringWithinTheSkewIsCapabilityExpired() async throws {
        let peer = try await Peer(seed: localSeed)
        let scopeG = [grant("system/handler", "register"), grant("system/capability", "configure"), tget]
        let (t, tinc) = try rootCap(y, grants: scopeG, createdAt: now - 120_000,
                                    expiresAt: now - Capability.SKEW_S_MS + 5_000)
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/r4a", scope: [tget], rid: "r15-r4a")
        XCTAssertEqual(r.status, 403, "6.2 rule 2: expires_at not later than created_at")
        XCTAssertEqual(r.code, "capability_expired")
        let g = await ownGrant(peer, "app/r4a")
        XCTAssertNil(g, "no grant stored")
        let h = await peer.store.isBound(path: lp + "app/r4a")
        XCTAssertFalse(h, "nothing written")
        r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID, grants: [tget], rid: "r15-r4b")
        XCTAssertEqual(r.status, 403, "6.2 rule 2 at configure")
        XCTAssertEqual(r.code, "capability_expired")
        let e = await peer.store.isBound(path: policyPath(w.peerID))
        XCTAssertFalse(e, "no entry stored")
        // Admit twin: a token expiring in the future.
        let (f, finc) = try rootCap(y, grants: scopeG, expiresAt: now + 3_600_000)
        r = try await register(peer, by: y, cap: f.hash, included: finc, pattern: "app/r4c", scope: [tget], rid: "r15-r4c")
        XCTAssertEqual(r.status, 200, "admit (got \(r.code ?? ""))")
        r = try await configure(peer, by: y, cap: f.hash, included: finc, pattern: w.peerID, grants: [tget], rid: "r15-r4d")
        XCTAssertEqual(r.status, 200, "admit (got \(r.code ?? ""))")
    }

    // MARK: - R5: delegate's subset is ⊆

    func testR5DelegateEqualToParentIsAdmittedWiderIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let (pres, pinc) = try rootCap(local, grants: [grant("system/capability", "delegate")])
        let parent = try token(local, local, grants: [tget])
        let all = pinc + [parent, try local.signatureEntity(target: parent.hash)]
        var r = try await delegate(peer, cap: pres.hash, included: all, parent: parent.hash, grants: [tget], rid: "r15-r5a")
        XCTAssertEqual(r.status, 200, "6.2: equal to the parent link is a subset (got \(r.code ?? ""))")
        r = try await delegate(peer, cap: pres.hash, included: all, parent: parent.hash, grants: [tget, tput], rid: "r15-r5b")
        XCTAssertEqual(r.status, 403, "wider than the parent link")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
    }

    // MARK: - R6: a persisted token is not a presented capability

    func testR6TokenPersistedByRegisterIsNotPresentableByHash() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, tinc) = try rootCap(y, grants: [grant("system/handler", "register"), tget])
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/r6", scope: [tget], rid: "r15-r6a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let held = await peer.store.getByHash(t.hash)
        XCTAssertNotNil(held, "antecedent: register persisted T as the grant's parent")
        r = try await get(peer, by: y, cap: t.hash, included: tinc, path: "public/x", rid: "r15-r6b")
        XCTAssertEqual(r.status, 404, "antecedent: T carried in included is honoured (got \(r.code ?? ""))")
        r = try await get(peer, by: y, cap: t.hash, included: [local.peerEntity], path: "public/x", rid: "r15-r6c")
        XCTAssertEqual(r.status, 403, "5.8: T by hash, not in included")
        XCTAssertEqual(r.code, "capability_denied")
    }

    // MARK: - R7: parent is not a §5.5 chain link

    /// The handler grant's granter is this peer; its `parent`'s grantee is the registrant.
    /// Linkage across `parent` would always fail; the grant and the entry are read live.
    func testR7ParentIsNotAChainLink() async throws {
        let peer = try await Peer(seed: localSeed)
        let (t, tinc) = try rootCap(y, grants: [grant("system/handler", "register"),
                                                grant("system/capability", "configure"), tget])
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/r7", scope: [tget], rid: "r15-r7a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let g = await ownGrant(peer, "app/r7")
        XCTAssertEqual(g?.data.bytesAt("parent"), t.hash)
        XCTAssertNotEqual(g?.data.bytesAt("granter"), t.data.bytesAt("grantee"), "no linkage holds across parent")
        r = try await run(peer, "app/r7", rid: "r15-r7b")
        XCTAssertEqual(r.status, 501, "the grant is valid: no linkage is checked across parent (got \(r.code ?? ""))")
        r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID, grants: [tget], rid: "r15-r7c")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let (wc, winc) = try rootCap(w, grants: [grant("system/capability", "request"), tget])
        r = try await request(peer, by: w, cap: wc.hash, included: winc, grants: [tget], rid: "r15-r7d")
        XCTAssertEqual(r.status, 200, "the entry is live: no linkage is checked across parent (got \(r.code ?? ""))")
    }
}
