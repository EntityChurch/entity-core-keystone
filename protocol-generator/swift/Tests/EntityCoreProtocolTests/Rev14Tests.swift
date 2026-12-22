// Rev14Tests.swift — the rev-13/14 M1 round (2026-10-12). Authority, in order: core proposal
// revision 14 (§0.4, S-7, S-8, S-10, S-13, S-15, §5's §6.3 item, §8 K-23 K-24 K-37 K-38);
// landed 0.8.3.25 where revision 14 has no edit (§6.2 `delegate`, `process_registration`
// and the grant issuance contract, `configure`, §5.6's nil-vs-finite rule, §3.6).
//
// The rule every row applies: A TOKEN GRANTS WHAT IT GRANTS, and nothing a peer creates on a
// caller's behalf grants more or lives longer.
//
//   X1  the revocation marker is the landed `{token, reason?, revoked_at}` (rev 13 §0.4) —
//       in Rev12Tests (testX2MarkerIsTheLandedShape) and TypeRegistryTests.
//   X2  landed §5.6's nil-vs-finite rule stands: no `expires_at` under a parent that has one
//       is refused.
//   X3  no default self-grant: no declared scope = an empty grant, for every handler.
//   B1  every built-in declares exactly the scope it uses, and its writes are checked
//       against it.
//   B2  S-15 at `register`: grant ⊆ caller, `expires_at` = token's, `parent` = token.
//   B3  S-15 at `configure`: the entry carries the caller's `expires_at` and `parent`.
//   B4  the readers check `parent`: dispatch on a handler's grant; a mint under an entry.
//   B5  register persists exactly what verifying the parent later needs.
//   B6  K-37's empty-grant sub-dispatch row.
//   B7  `revoke`'s resource is the marker path.
//   B8  a principal capability's resources are read in its granter's frame (confirm).
//   B9  `delegate` per landed §6.2.
//   C*  confirms: raw writes, unregister removes no signature, every link is checked.
//
// RED first: written and run against the rev-12 tree (HEAD 9a04c6a6) before any source
// change; the per-row outcome is in the round's report.

import XCTest
import Foundation
@testable import EntityCoreProtocol

final class Rev14Tests: XCTestCase {

    let localSeed = Array(repeating: UInt8(0xD0), count: 32)
    let local = try! Identity(seed: Array(repeating: UInt8(0xD0), count: 32))
    let x = try! Identity(seed: Array(repeating: UInt8(0xD1), count: 32))
    let y = try! Identity(seed: Array(repeating: UInt8(0xD2), count: 32))
    let z = try! Identity(seed: Array(repeating: UInt8(0xD3), count: 32))
    let w = try! Identity(seed: Array(repeating: UInt8(0xD4), count: 32))

    var now: UInt64 { UInt64(Date().timeIntervalSince1970 * 1000) }
    var lp: String { "/" + local.peerID + "/" }

    // MARK: - fixtures

    var any: CBORValue { .textMap([("include", .array([.text("*")]))]) }

    func scope(_ v: [String], exclude: [String] = []) -> CBORValue {
        var r: [(String, CBORValue)] = [("include", .array(v.map { .text($0) }))]
        if !exclude.isEmpty { r.append(("exclude", .array(exclude.map { .text($0) }))) }
        return .textMap(r)
    }

    func wideGrant() -> CBORValue {
        .textMap([("handlers", any), ("operations", any),
                  ("resources", scope([lp + "*"])), ("peers", any)])
    }

    func grant(_ handler: String, _ op: String, resources: [String]? = nil) -> CBORValue {
        .textMap([("handlers", scope([handler])), ("operations", scope([op])),
                  ("resources", scope(resources ?? [lp + "*"]))])
    }

    func token(_ granter: Identity, _ grantee: Identity, parent: [UInt8]?, grants: [CBORValue]? = nil,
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
        let t = try token(local, to, parent: nil, grants: grants, createdAt: createdAt, expiresAt: expiresAt)
        return (t, [local.peerEntity, to.peerEntity, t, try local.signatureEntity(target: t.hash)])
    }

    func connID(_ id: Identity) -> Int { Int(id.seed[0]) }

    struct Resp { let status: UInt64?; let code: String?; let result: CBORValue?; let included: [BuiltEntity] }

    func send(_ peer: Peer, by: Identity, uri: String, op: String, params: BuiltEntity,
              capability: [UInt8], included: [BuiltEntity], targets: [String]? = nil,
              rid: String = "r14") async throws -> Resp {
        let aud = await peer.localPeerID
        let exec = try Wire.buildExecute(requestID: rid, uri: uri, operation: op, params: params,
                                         author: by.identityHash, capability: capability, resourceTargets: targets,
                                         audience: aud)
        var seen = Set<HashKey>()
        let inc = ([try by.signatureEntity(target: exec.hash), by.peerEntity] + included)
            .filter { seen.insert(HashKey($0.hash)).inserted }
        let env = try Wire.decodeEnvelope(try Wire.encodeEnvelope(root: exec, included: inc))
        let d = try await peer.dispatchEstablished(env, connID: connID(by), as: by)
        let result = d.response.entity.data.mapValue("result")
        return Resp(status: d.response.entity.data.uintAt("status"),
                    code: result?.mapValue("data")?.textAt("code"), result: result, included: d.included)
    }

    func revoke(_ peer: Peer, by: Identity, target: [UInt8], presenting cap: [UInt8],
                included: [BuiltEntity], rid: String = "r14-revoke") async throws -> Resp {
        let params = try Model.make(type: "system/capability/revoke-request", fields: [("token", .bytes(target))])
        return try await send(peer, by: by, uri: lp + "system/capability", op: "revoke",
                              params: params, capability: cap, included: included, rid: rid)
    }

    func get(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             rid: String = "r14-get") async throws -> Resp {
        try await send(peer, by: by, uri: lp + "system/tree", op: "get",
                       params: try Model.make(type: "system/tree/get-request", fields: []),
                       capability: cap, included: included, targets: [path], rid: rid)
    }

    func put(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], path: String,
             entity: BuiltEntity, rid: String = "r14-put") async throws -> Resp {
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

    func configure(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], pattern: String,
                   grants: [CBORValue], extra: [(String, CBORValue)] = [], rid: String) async throws -> Resp {
        let params = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array(grants)), ("peer_pattern", .text(pattern))] + extra)
        return try await send(peer, by: by, uri: lp + "system/capability", op: "configure",
                              params: params, capability: cap, included: included, rid: rid)
    }

    /// A dispatch to a registered handler — `run` on `/{local}/{pattern}` by X under an
    /// operator token. The handler has no runnable body here, so a VALID grant answers 501
    /// (landed §6.1), and only the grant read by dispatch can refuse it first.
    func run(_ peer: Peer, _ pattern: String, rid: String) async throws -> Resp {
        let (op, oinc) = try rootCap(x)
        return try await send(peer, by: x, uri: lp + pattern, op: "run",
                              params: try Model.make(type: "primitive/any", fields: []),
                              capability: op.hash, included: oinc, rid: rid)
    }

    func delegate(_ peer: Peer, by: Identity, cap: [UInt8], included: [BuiltEntity], parent: [UInt8],
                  grants: [CBORValue], ttl: UInt64? = nil, rid: String) async throws -> Resp {
        var f: [(String, CBORValue)] = [("parent", .bytes(parent)), ("grants", .array(grants))]
        if let ttl { f.append(("ttl_ms", .uint(ttl))) }
        let params = try Model.make(type: "system/capability/delegate-request", fields: f)
        return try await send(peer, by: by, uri: lp + "system/capability", op: "delegate",
                              params: params, capability: cap, included: included, rid: rid)
    }

    /// The session's `authenticate` as `id` on `conn`; the minted token.
    func authenticate(_ peer: Peer, as id: Identity, conn: Int) async throws -> Entity? {
        let ar = try await peer.authenticateSession(conn, as: id)
        XCTAssertEqual(ar.response.entity.data.uintAt("status"), 200, "precondition: the handshake")
        return ar.included.first(where: { $0.entity.type == "system/capability/token" })?.entity
    }

    func ownGrant(_ peer: Peer, _ pattern: String) async -> Entity? {
        await peer.store.getAt(path: Capability.grantPath(localPeerID: local.peerID, pattern: pattern))
    }

    func enc(_ v: CBORValue?) throws -> [UInt8] { try CBOR.encode(v ?? .null) }

    func markerPath(_ h: [UInt8]) -> String { lp + "system/capability/revocations/" + Hex.encode(h) }
    func policyPath(_ key: String) -> String { lp + "system/capability/policy/" + key }

    // MARK: - X2: landed §5.6 nil-vs-finite stands

    /// BEFORE (rev-12 tree): a link with no `expires_at` under a parent that has one was
    /// ACCEPTED (rev 5's arm, `Capability.isAttenuated`). Landed §5.6 refuses it, as rev 14
    /// S-8 restates; the chain walk's refusal is 403 capability_denied.
    func testX2NoExpiryUnderAFiniteParentIsRefused() async throws {
        let peer = try await Peer(seed: localSeed)
        let parent = try token(local, y, parent: nil, expiresAt: now + 3_600_000)
        func run(_ child: BuiltEntity, _ rid: String) async throws -> Resp {
            try await get(peer, by: z, cap: child.hash, included: [
                local.peerEntity, y.peerEntity, z.peerEntity, parent, child,
                try local.signatureEntity(target: parent.hash), try y.signatureEntity(target: child.hash)],
                path: "public/x", rid: rid)
        }
        let ok = try await run(try token(y, z, parent: parent.hash, expiresAt: now + 1_800_000), "r14-x2a")
        XCTAssertNotEqual(ok.status, 403, "antecedent: a finite child within its parent (got \(ok.code ?? ""))")
        let r = try await run(try token(y, z, parent: parent.hash), "r14-x2b")
        XCTAssertEqual(r.status, 403, "landed 5.6: no expires_at under a finite parent is refused")
        XCTAssertEqual(r.code, "capability_denied")
        let later = try await run(try token(y, z, parent: parent.hash, expiresAt: now + 7_200_000), "r14-x2c")
        XCTAssertEqual(later.status, 403, "a child expiring after its parent is refused")
    }

    // MARK: - X3: no default self-grant

    /// BEFORE: the peer's own registration with no declared scope, and every built-in that
    /// declared none, took the 0.8.2.3 default `{*, *, /*/*}`.
    /// B-2 (close-out B): a compiled built-in that declares NO scope at all (`system/type`,
    /// `system/protocol/connect`, `system/validate/echo`) now receives no grant; one that
    /// declares only `max_scope` (`system/tree`) and a registration keep an EMPTY grant.
    /// M1 alignment A3 (2026-12-07): `max_scope` is not a grant scope (§6.2 0.8.3.29), so
    /// `system/tree` joins the no-grant list; only the registration keeps an EMPTY grant.
    /// K9 (2026-12-07, §6.2's register pseudocode): the peer's OWN register of a compiled handler
    /// with no grant scope (`app/own`) now writes NO grant either — REWRITTEN: this row pinned an
    /// EMPTY grant for it until 2026-12-07. A register at a caller's request still writes one
    /// (K07fTests.testK9…); a peer-own register that declares a scope still gets exactly it.
    func testX3NoDeclaredScopeIsAnEmptyGrant() async throws {
        let peer = try await Peer(seed: localSeed, conformanceHandlers: true)
        let none = try await peer.registerHandler(pattern: "app/own", authority: .ownAct)
        XCTAssertNil(none, "K9: the peer's own register of a compiled empty-scope handler mints no grant")
        for p in ["system/type", "system/protocol/connect", "system/validate/echo", "system/tree", "app/own"] {
            let g = await ownGrant(peer, p)
            XCTAssertNil(g, "\(p): a compiled no-scope handler holds no grant (B-2, K9)")
        }
        try await peer.registerHandler(pattern: "app/own-scoped", request: k9ScopedRequest(), authority: .ownAct)
        let g = await ownGrant(peer, "app/own-scoped")
        XCTAssertNotNil(g, "a peer-own register that declares a scope has a grant")
        XCTAssertNil(g?.data.mapValue("minted_under"), "the peer's own act carries no minted_under (B C-10)")
        XCTAssertNil(g?.data.mapValue("expires_at"), "and no caller bound")
    }

    // MARK: - B1: every built-in declares its scope, and its writes are checked against it

    func builtinScopes() -> [String: [CBORValue]] {
        [
            "system/capability": [grant("system/tree", "put", resources: [
                "system/capability/policy/*", "system/capability/revocations/*"])],
            "system/handler": [
                .textMap([("handlers", scope(["system/tree"])), ("operations", scope(["put"])),
                          ("resources", scope(["*"], exclude: ["system/*"]))]),
                // C DRAFT 7 item 3c: no grant over any system/signature/ path — register keeps
                // its grant's signature through keep. BEFORE (DRAFT 5): + "system/signature/*".
                grant("system/tree", "put", resources: [
                    "system/handler/*", "system/capability/grants/*"]),
            ],
        ]
    }

    /// BEFORE: every built-in but dispatch-outbound held the default self-grant, and none of
    /// their writes read it.
    func testB1BuiltinsDeclareTheirScope() async throws {
        let peer = try await Peer(seed: localSeed)
        for (p, want) in builtinScopes() {
            let g = await ownGrant(peer, p)
            XCTAssertEqual(try enc(g?.data.mapValue("grants")), try enc(.array(want)), "\(p)'s own grant is its declaration")
            let h = await peer.store.getAt(path: lp + p)
            XCTAssertEqual(try enc(h?.data.mapValue("internal_scope")), try enc(.array(want)),
                           "\(p)'s handler entity declares internal_scope")
        }
        // The tree does nothing on its own behalf and serves callers: an empty own grant and a
        // declared reach (max_scope), which confers nothing.
        let tree = await peer.store.getAt(path: lp + "system/tree")
        let reach = Capability.GrantEntry.from(try XCTUnwrap(tree?.data.arrayAt("max_scope")?.first))
        XCTAssertEqual(reach.handlers.include, ["system/tree"])
        XCTAssertEqual(reach.resources.include, ["/*/*"])
        // The narrow scaffold grant is unchanged.
        let out = Peer.ownGrants(for: "system/validate/dispatch-outbound")
        XCTAssertEqual(out.count, 1)
    }

    /// Replace `pattern`'s own grant by a valid, signed EMPTY one.
    func emptyOwnGrant(_ peer: Peer, _ pattern: String) async throws {
        let g = try Model.make(type: "system/capability/token", fields: [
            ("grants", .array([])), ("granter", .bytes(local.identityHash)),
            ("grantee", .bytes(local.identityHash)), ("created_at", .uint(now - 1_000))])
        await peer.store.bind(path: Capability.grantPath(localPeerID: local.peerID, pattern: pattern), g.entity)
        await peer.store.bind(path: lp + "system/signature/" + Hex.encode(g.hash),
                              try local.signatureEntity(target: g.hash).entity)
    }

    /// BEFORE: configure, revoke and register wrote straight to the store whatever their own
    /// grant said. A valid own grant that does not cover the write is 403 capability_denied
    /// (landed 3.3: a coverage check ran).
    func testB1BuiltinWritesAreCheckedAgainstTheirOwnGrant() async throws {
        let peer = try await Peer(seed: localSeed)
        let (op, oinc) = try rootCap(x)
        var r = try await configure(peer, by: x, cap: op.hash, included: oinc, pattern: w.peerID,
                                    grants: [], rid: "r14-b1a")
        XCTAssertEqual(r.status, 200, "antecedent: configure under the declared scope (got \(r.code ?? ""))")
        try await emptyOwnGrant(peer, "system/capability")
        r = try await configure(peer, by: x, cap: op.hash, included: oinc, pattern: y.peerID, grants: [], rid: "r14-b1b")
        XCTAssertEqual(r.status, 403, "configure's write is not covered by the capability handler's own grant")
        XCTAssertEqual(r.code, "capability_denied")
        var wrote = await peer.store.isBound(path: policyPath(y.peerID))
        XCTAssertFalse(wrote, "nothing written")
        r = try await revoke(peer, by: x, target: [0x00] + [UInt8](repeating: 0x41, count: 32),
                             presenting: op.hash, included: oinc, rid: "r14-b1c")
        XCTAssertEqual(r.status, 403, "revoke's marker write is not covered")
        XCTAssertEqual(r.code, "capability_denied")

        r = try await register(peer, by: x, cap: op.hash, included: oinc, pattern: "app/b1a", scope: [], rid: "r14-b1d")
        XCTAssertEqual(r.status, 200, "antecedent: register under the declared scope (got \(r.code ?? ""))")
        try await emptyOwnGrant(peer, "system/handler")
        r = try await register(peer, by: x, cap: op.hash, included: oinc, pattern: "app/b1b", scope: [], rid: "r14-b1e")
        XCTAssertEqual(r.status, 403, "register's writes are not covered by the handlers handler's own grant")
        XCTAssertEqual(r.code, "capability_denied")
        wrote = await peer.store.isBound(path: lp + "app/b1b")
        XCTAssertFalse(wrote, "nothing written")
    }

    // MARK: - B2 / K-37: register is bounded by the caller's token

    /// BEFORE: the grant carried neither `expires_at` nor `parent`.
    func testB2RegisterGrantIsAttenuatedFromTheToken() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register"), tget = grant("system/tree", "get")
        let exp = now + 3_600_000
        let (t, tinc) = try rootCap(y, grants: [reg, tget], expiresAt: exp)
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/k37a",
                                   scope: [wideGrant()], rid: "r14-b2a")
        XCTAssertEqual(r.status, 403, "K-37: beyond the caller's token")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/k37b",
                               scope: [tget], rid: "r14-b2b")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let g = await ownGrant(peer, "app/k37b")
        XCTAssertEqual(try enc(g?.data.mapValue("grants")), try enc(.array([tget])), "exactly that grant")
        XCTAssertEqual(g?.data.uintAt("expires_at"), exp, "expires_at = the token's")
        XCTAssertEqual(g?.data.bytesAt("minted_under"), t.hash, "minted_under = the token (B C-10)")
        XCTAssertNil(g?.data.mapValue("parent"), "and no §5.5 parent (B C-10)")
        let rr = r.result?.mapValue("data")?.mapValue("grant")
        XCTAssertEqual(rr?.bytesAt("minted_under"), t.hash, "the register-result's grant is the stored one")
        // A caller-supplied bound is never read: no expires_at on the token → none on the grant.
        let (t2, t2inc) = try rootCap(z, grants: [reg, tget])
        r = try await register(peer, by: z, cap: t2.hash, included: t2inc, pattern: "app/k37c", scope: [tget], rid: "r14-b2c")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let g2 = await ownGrant(peer, "app/k37c")
        XCTAssertNil(g2?.data.mapValue("expires_at"), "a token with no expires_at imposes none")
        XCTAssertEqual(g2?.data.bytesAt("minted_under"), t2.hash)
    }

    // MARK: - B3: configure is bounded by the caller's token

    /// BEFORE: the entry was the caller's params verbatim — no peer-set `expires_at` or
    /// `parent`, and a caller-supplied one was stored as given.
    func testB3ConfigureEntryCarriesTheTokensBound() async throws {
        let peer = try await Peer(seed: localSeed)
        let cfg = grant("system/capability", "configure"), tget = grant("system/tree", "get")
        let exp = now + 3_600_000
        let (t, tinc) = try rootCap(y, grants: [cfg, tget], expiresAt: exp)
        var r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID,
                                    grants: [wideGrant()], rid: "r14-b3a")
        XCTAssertEqual(r.status, 403, "K-37: configure beyond the caller")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID, grants: [tget],
                                extra: [("expires_at", .uint(exp + 999_999)), ("minted_under", .bytes(w.identityHash))],
                                rid: "r14-b3b")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let e = await peer.store.getAt(path: policyPath(w.peerID))
        XCTAssertEqual(e?.data.uintAt("expires_at"), exp, "the peer sets expires_at; the caller's is not read")
        XCTAssertEqual(e?.data.bytesAt("minted_under"), t.hash, "minted_under = the caller's token (B C-10)")
        // A context with NO caller capability. M1 alignment A1 (2026-12-07): §6.2 runs
        // `check_grant_covers(..., caller_capability, ...)` before `configure` writes, and §5.2
        // answers DENY for an absent capability (0.8.3.19) — 403 capability_denied, no entry.
        // BEFORE: the check was skipped and "the peer's own entry" was written, carrying neither
        // field (the peer's own policy is its seed, written at bootstrap, not through here).
        let params = try Model.make(type: "system/capability/policy-entry", fields: [
            ("grants", .array([])), ("peer_pattern", .text(z.peerID))])
        let exec = try Wire.buildExecute(requestID: "own", uri: "system/capability", operation: "configure", params: params)
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/capability", suffix: "",
                                 resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                 serveBound: nil, outbound: nil)
        let rr = try await peer.capabilityHandler(operation: "configure", requestID: "own", ctx: ctx).entity.data
        XCTAssertEqual(rr.uintAt("status"), 403, "an absent caller capability is DENY at check_grant_covers")
        XCTAssertEqual(rr.mapValue("result")?.mapValue("data")?.textAt("code"), "capability_denied")
        let own = await peer.store.getAt(path: policyPath(z.peerID))
        XCTAssertNil(own, "nothing is written on the refusal")
    }

    // MARK: - B4 + K-38: the readers check `parent`

    /// BEFORE: dispatch read the handler's grant for presence, granter, signature and its
    /// own time fields only; revoking the registrant's token left the handler running (501
    /// here, a body-less handler past the grant check).
    func testB4RevokingTheTokenRevokesTheHandler() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register"), tget = grant("system/tree", "get")
        let (t, tinc) = try rootCap(y, grants: [reg, tget])
        var r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/k38a", scope: [tget], rid: "r14-b4a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await run(peer, "app/k38a", rid: "r14-b4b")
        XCTAssertEqual(r.status, 501, "antecedent: the grant is valid; no runnable body (got \(r.code ?? ""))")
        let (op, oinc) = try rootCap(x)
        r = try await revoke(peer, by: x, target: t.hash, presenting: op.hash, included: oinc)
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        r = try await run(peer, "app/k38a", rid: "r14-b4c")
        XCTAssertEqual(r.status, 403, "K-38: revoking the token revokes what it minted")
        XCTAssertEqual(r.code, "permission_denied", "6.8 0.8.3.26: the grant fails a check")
    }

    /// BEFORE: an entry was read whatever became of the token that configured it, and the
    /// handshake / request tokens minted under it were not capped by its lifetime.
    func testB4AnEntryWhoseParentIsRevokedGrantsNothing() async throws {
        let peer = try await Peer(seed: localSeed)
        let cfg = grant("system/capability", "configure"), tget = grant("system/tree", "get")
        let exp = now + 3_600_000
        let (t, tinc) = try rootCap(y, grants: [cfg, tget], expiresAt: exp)
        var r = try await configure(peer, by: y, cap: t.hash, included: tinc, pattern: w.peerID, grants: [tget], rid: "r14-b4g")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        // The handshake: the entry is a union term, and the token lives no longer than it.
        // On `send`'s own session (`connID(w)`), so `send` runs no second handshake as w: §4.2
        // (0.8.3.38, -P) would revoke tok1 when a fresh mint replaced it. BEFORE (until
        // 2026-11-27): conn 901, and `send` authenticated w again on connID(w).
        let tok1 = try await authenticate(peer, as: w, conn: connID(w))
        let g1 = try (tok1?.data.arrayAt("grants") ?? []).map { try enc($0) }
        XCTAssertTrue(g1.contains(try enc(tget)), "antecedent: the live entry's grant is in the handshake token")
        XCTAssertEqual(tok1?.data.uintAt("expires_at"), exp, "the token's expires_at is capped at the entry's")
        // `request` under the entry: capped at the entry's lifetime.
        let tok1b = try Model.make(type: tok1!.type, data: tok1!.data)
        let rinc = [local.peerEntity, w.peerEntity, tok1b, try local.signatureEntity(target: tok1b.hash)]
        let req = try Model.make(type: "system/capability/request", fields: [("grants", .array([tget]))])
        r = try await send(peer, by: w, uri: lp + "system/capability", op: "request", params: req,
                           capability: tok1b.hash, included: rinc, rid: "r14-b4h")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let minted = r.included.first(where: { $0.type == "system/capability/token" })
        XCTAssertEqual(minted?.data.uintAt("expires_at"), exp, "request's token is capped at the entry's expires_at")

        let (op, oinc) = try rootCap(x)
        r = try await revoke(peer, by: x, target: t.hash, presenting: op.hash, included: oinc)
        XCTAssertEqual(r.status, 200)
        let tok2 = try await authenticate(peer, as: w, conn: 902)
        let g2 = try (tok2?.data.arrayAt("grants") ?? []).map { try enc($0) }
        XCTAssertFalse(g2.contains(try enc(tget)), "K-38: an entry whose parent is revoked contributes nothing")
        let tok2b = try Model.make(type: tok2!.type, data: tok2!.data)
        let rinc2 = [local.peerEntity, w.peerEntity, tok2b, try local.signatureEntity(target: tok2b.hash)]
        r = try await send(peer, by: w, uri: lp + "system/capability", op: "request", params: req,
                           capability: tok2b.hash, included: rinc2, rid: "r14-b4i")
        XCTAssertEqual(r.status, 403, "K-38: request under that entry mints nothing from it")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
    }

    // MARK: - B5: register persists what verifying the parent later needs

    /// BEFORE: nothing carried was persisted, so the grant's `parent` would not resolve
    /// later — and S-7 reads an unresolvable parent as revoked.
    func testB5RegisterPersistsTheChainAndNothingElse() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register"), tget = grant("system/tree", "get")
        let root = try token(local, x, parent: nil)
        let l1 = try token(x, y, parent: root.hash, grants: [reg, tget])
        let stray = try Model.make(type: "primitive/string", data: .text("stray"))
        let straySig = try z.signatureEntity(target: stray.hash)
        let inc = [local.peerEntity, x.peerEntity, y.peerEntity, root, l1,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash),
                   stray, straySig, z.peerEntity]
        var r = try await register(peer, by: y, cap: l1.hash, included: inc, pattern: "app/b5", scope: [tget], rid: "r14-b5a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        // Companion item 20 (DRAFT 7): each link's signature is kept WITH ITS GRANTER'S identity,
        // and keep stores that identity; nothing else carried is stored. So the granters (local,
        // x) are persisted, and the leaf grantee y, who signs no link, is not stored by this.
        // BEFORE (DRAFT 5): every granter AND grantee `system/peer` was stored as a separate step.
        for (name, h) in [("root", root.hash), ("l1", l1.hash), ("x's peer", x.identityHash)] {
            let held = await peer.store.getByHash(h)
            XCTAssertNotNil(held, "\(name) is persisted")
        }
        // The links are retained (C DRAFT 6/7's declared retention), so each is held.
        for (name, h) in [("root", root.hash), ("l1", l1.hash)] {
            let held = await peer.store.held(h)
            XCTAssertTrue(held, "\(name) is stored but not held (retained)")
        }
        let rootSig = await peer.store.isBound(path: lp + "system/signature/" + Hex.encode(root.hash))
        let l1Sig = await peer.store.isBound(path: "/" + x.peerID + "/system/signature/" + Hex.encode(l1.hash))
        XCTAssertTrue(rootSig, "the root's verified signature, at its slot")
        XCTAssertTrue(l1Sig, "l1's verified signature, at its slot")
        for (name, h) in [("a stray entity", stray.hash), ("a stray signature", straySig.hash), ("z's peer", z.identityHash)] {
            let held = await peer.store.getByHash(h)
            XCTAssertNil(held, "\(name) is not persisted: nothing else from included")
        }
        r = try await run(peer, "app/b5", rid: "r14-b5b")
        XCTAssertEqual(r.status, 501, "the parent resolves later: the grant is valid (got \(r.code ?? ""))")
        // Revoking an ANCESTOR of the token revokes the handler: is_revoked walks parent.
        let (op, oinc) = try rootCap(z)
        r = try await revoke(peer, by: z, target: root.hash, presenting: op.hash, included: oinc)
        XCTAssertEqual(r.status, 200)
        r = try await run(peer, "app/b5", rid: "r14-b5c")
        XCTAssertEqual(r.status, 403)
        XCTAssertEqual(r.code, "permission_denied", "6.8 0.8.3.26: the grant fails a check")
    }

    // MARK: - B6 / K-37: a handler that declares no scope reaches nothing

    /// The sub-dispatch gate under an empty own grant — a caller's handler and the peer's
    /// own `system/type` — answers 403 capability_denied. BEFORE: the peer's own empty-scope
    /// built-ins held the default, which covers a `tree:get`.
    func testB6EmptyGrantSubDispatchIsDenied() async throws {
        let peer = try await Peer(seed: localSeed)
        let reg = grant("system/handler", "register")
        let (t, tinc) = try rootCap(y, grants: [reg])
        let r = try await register(peer, by: y, cap: t.hash, included: tinc, pattern: "app/b6", scope: nil, rid: "r14-b6a")
        XCTAssertEqual(r.status, 200, "(got \(r.code ?? ""))")
        let params = try Model.make(type: "primitive/any", fields: [
            ("target", .text(lp + "system/tree")), ("operation", .text("get")), ("value", .textMap([]))])
        let exec = try Wire.buildExecute(requestID: "b6", uri: lp + "system/validate/dispatch-outbound",
                                         operation: "dispatch", params: params)
        func gate(_ g: Entity?) async throws -> (UInt64?, String?) {
            let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/validate/dispatch-outbound",
                                     suffix: "", resourceTarget: nil, callerIdentityHash: nil, callerCapability: nil,
                                     handlerGrant: g, serveBound: nil,
                                     outbound: { _, _ in throw SocketError.cannotConnect })
            let d = try await peer.dispatchOutboundHandler(operation: "dispatch", requestID: "b6", ctx: ctx).entity.data
            return (d.uintAt("status"), d.mapValue("result")?.mapValue("data")?.textAt("code"))
        }
        let covering = try token(local, local, parent: nil, grants: [
            grant("system/tree", "get", resources: ["system/handler/*"])]).entity
        let ok = try await gate(covering)
        XCTAssertEqual(ok.0, 503, "antecedent: a covering own grant passes the gate (then the seam is closed)")
        // B-2: `system/type` holds NO grant; its absence reaches the gate as `nil` and is
        // refused the same way — never read as "no ceiling".
        for p in ["app/b6", "system/type"] {
            let g = await ownGrant(peer, p)
            if p == "system/type" { XCTAssertNil(g, "system/type holds no grant (B-2)") }
            else { XCTAssertEqual(g?.data.arrayAt("grants")?.count, 0, "\(p) declares no scope") }
            let d = try await gate(g)
            XCTAssertEqual(d.0, 403, "\(p): an empty grant's tree:get")
            XCTAssertEqual(d.1, "capability_denied")
        }
    }

    // MARK: - B7: revoke's resource is the marker path

    /// BEFORE: a grant covering `system/capability:revoke` revoked anything, whatever its
    /// `resources` said.
    func testB7RevokeResourceIsTheMarkerPath() async throws {
        let peer = try await Peer(seed: localSeed)
        let target = try token(local, z, parent: nil)
        let other = [0x00] + [UInt8](repeating: 0x77, count: 32)
        let (narrow, ninc) = try rootCap(y, grants: [grant("system/capability", "revoke", resources: [
            "system/capability/revocations/" + Hex.encode(other)])])
        var r = try await revoke(peer, by: y, target: target.hash, presenting: narrow.hash, included: ninc, rid: "r14-b7a")
        XCTAssertEqual(r.status, 403, "resources do not cover the target's marker path")
        XCTAssertEqual(r.code, "capability_denied")
        let none = await peer.store.isBound(path: markerPath(target.hash))
        XCTAssertFalse(none, "no marker")
        let (cover, cinc) = try rootCap(w, grants: [grant("system/capability", "revoke", resources: [
            "system/capability/revocations/" + Hex.encode(target.hash)])])
        r = try await revoke(peer, by: w, target: target.hash, presenting: cover.hash, included: cinc, rid: "r14-b7b")
        XCTAssertEqual(r.status, 200, "the marker path is covered (got \(r.code ?? ""))")
        let bound = await peer.store.isBound(path: markerPath(target.hash))
        XCTAssertTrue(bound)
    }

    // MARK: - B8: a principal's resources in its GRANTER's frame (confirm)

    /// A link X granted with `app/*` names X's `app`. The listing's per-entry check must not
    /// show this peer's `app/a`, which the dispatch check refuses. Under the local-frame
    /// reading `app/*` is `/{local}/app/*` and the listing shows `a`.
    func testB8ForeignRelativePatternListingMatchesDispatch() async throws {
        let peer = try await Peer(seed: localSeed)
        func g(_ inc: [String]) -> CBORValue { grant("system/tree", "get", resources: inc) }
        let root = try token(local, x, parent: nil, grants: [g(["/*/*"])])
        let l1 = try token(x, z, parent: root.hash, grants: [g([lp + "app/"]), g(["app/*"])])
        let all = [local.peerEntity, x.peerEntity, z.peerEntity, root, l1,
                   try local.signatureEntity(target: root.hash), try x.signatureEntity(target: l1.hash)]
        let v = try Model.make(type: "primitive/string", data: .text("v"))
        await peer.store.bind(path: lp + "app/a", v.entity)
        let a = try await get(peer, by: z, cap: l1.hash, included: all, path: "app/a", rid: "r14-b8a")
        XCTAssertEqual(a.status, 403, "dispatch reads `app/*` in X's frame")
        XCTAssertEqual(a.code, "capability_denied")
        let ls = try await get(peer, by: z, cap: l1.hash, included: all, path: "app/", rid: "r14-b8b")
        XCTAssertEqual(ls.status, 200, "(got \(ls.code ?? ""))")
        XCTAssertNil(ls.result?.mapValue("data")?.mapValue("entries")?.mapValue("a"),
                     "the listing must not show what the same capability cannot get")
        // Antecedent: the same pattern granted by the LOCAL peer names the local `app`.
        let (lc, linc) = try rootCap(z, grants: [g(["app/*"]), g([lp + "app/"])])
        let ls2 = try await get(peer, by: z, cap: lc.hash, included: linc, path: "app/", rid: "r14-b8c")
        XCTAssertNotNil(ls2.result?.mapValue("data")?.mapValue("entries")?.mapValue("a"), "antecedent: local frame shows it")
    }

    // MARK: - B9: delegate per landed §6.2

    /// BEFORE: `delegate` answered 501 for every caller. Landed §6.2: the caller must be the
    /// local peer (else 501), must hold the parent directly (`parent.grantee == caller`),
    /// and the child's grants are bounded by the PARENT's, not by the presented capability.
    func testB9DelegateIsBoundedByTheParentLink() async throws {
        let peer = try await Peer(seed: localSeed)
        let dgrant = grant("system/capability", "delegate")
        let tget = grant("system/tree", "get")
        // The local peer presents a NARROW capability covering only `delegate`.
        let (pres, pinc) = try rootCap(local, grants: [dgrant])
        let pexp = now + 3_600_000
        let parent = try token(local, local, parent: nil, grants: [wideGrant()], expiresAt: pexp)
        let pall = pinc + [parent, try local.signatureEntity(target: parent.hash)]
        var r = try await delegate(peer, by: local, cap: pres.hash, included: pall, parent: parent.hash,
                                   grants: [tget], rid: "r14-b9a")
        XCTAssertEqual(r.status, 200, "within the parent, beyond the presented capability (got \(r.code ?? ""))")
        let child = r.included.first(where: { $0.type == "system/capability/token" })
        XCTAssertEqual(child?.data.bytesAt("parent"), parent.hash)
        XCTAssertEqual(child?.data.bytesAt("granter"), local.identityHash)
        XCTAssertEqual(child?.data.bytesAt("grantee"), local.identityHash)
        XCTAssertEqual(try enc(child?.data.mapValue("grants")), try enc(.array([tget])))
        XCTAssertEqual(child?.data.uintAt("expires_at"), pexp, "no longer than the parent")
        // The parent's grantee is not the caller.
        let foreign = try token(local, y, parent: nil, grants: [wideGrant()])
        r = try await delegate(peer, by: local, cap: pres.hash, included: pinc + [foreign, try local.signatureEntity(target: foreign.hash)],
                               parent: foreign.hash, grants: [tget], rid: "r14-b9b")
        XCTAssertEqual(r.status, 403, "the caller does not hold the parent directly")
        XCTAssertEqual(r.code, "capability_denied")
        // Beyond the parent, though the presented capability is wide.
        let (wide, winc) = try rootCap(local, grants: [wideGrant()], createdAt: now - 59_000)
        let np = try token(local, local, parent: nil, grants: [tget], createdAt: now - 58_000)
        r = try await delegate(peer, by: local, cap: wide.hash, included: winc + [np, try local.signatureEntity(target: np.hash)],
                               parent: np.hash, grants: [grant("system/tree", "put")], rid: "r14-b9c")
        XCTAssertEqual(r.status, 403, "beyond the parent link")
        XCTAssertEqual(r.code, "scope_exceeds_authority")
        // A remote caller.
        let (yc, yinc) = try rootCap(y, grants: [dgrant])
        r = try await delegate(peer, by: y, cap: yc.hash, included: yinc, parent: parent.hash, grants: [tget], rid: "r14-b9d")
        XCTAssertEqual(r.status, 501, "landed: a caller that is not the local peer")
        XCTAssertEqual(r.code, "unsupported_operation")
    }

    // MARK: - confirms

    /// Rev 14 S-15 *Raw writes*: no content check on `tree:put` under
    /// `system/capability/{policy,grants,revocations}/`, and unbinding a marker restores what
    /// it revoked.
    func testConfirmRawWritesAndUnbindingAMarker() async throws {
        let peer = try await Peer(seed: localSeed)
        let (wide, winc) = try rootCap(y)
        let v = try Model.make(type: "primitive/string", data: .text("not a policy entry"))
        for p in ["system/capability/policy/aa", "system/capability/grants/app/zz", "system/capability/revocations/aa"] {
            let r = try await put(peer, by: y, cap: wide.hash, included: winc, path: p, entity: v, rid: "r14-c1-" + p)
            XCTAssertEqual(r.status, 200, "\(p): an ordinary covered write (got \(r.code ?? ""))")
        }
        let (t, tinc) = try rootCap(z, grants: [grant("system/tree", "get")])
        var r = try await get(peer, by: z, cap: t.hash, included: tinc, path: "public/x", rid: "r14-c1a")
        XCTAssertEqual(r.status, 404, "antecedent (got \(r.code ?? ""))")
        r = try await revoke(peer, by: y, target: t.hash, presenting: wide.hash, included: winc)
        XCTAssertEqual(r.status, 200)
        r = try await get(peer, by: z, cap: t.hash, included: tinc, path: "public/x", rid: "r14-c1b")
        XCTAssertEqual(r.code, "capability_revoked")
        await peer.store.unbind(path: markerPath(t.hash))
        r = try await get(peer, by: z, cap: t.hash, included: tinc, path: "public/x", rid: "r14-c1c")
        XCTAssertEqual(r.status, 404, "unbinding the marker restores what it revoked (got \(r.code ?? ""))")
    }
}
