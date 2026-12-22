// Peer.swift — L1–L4 peer machinery: handlers, dispatch chain, bootstrap, §6.9a.
//
// CONCURRENCY MODEL (the Swift idiom probe). `Peer` is an `actor`: identity and
// per-session state are actor-isolated. The `Store`
// is its own actor (§7b data-race-free). `async/await` carries all I/O; the
// transport (Transport.swift) drives `dispatch` and reentry. This actor/structured-
// concurrency model is genuinely distinct from all six prior peers (C# Tasks, TS
// event loop, OCaml/Zig threads+mutex, Elixir BEAM processes, CL conditions) — the
// store-race that bit Zig/CL is structurally impossible here (Store is an actor).
//
// Derived spec-first from §3–§6 of spec-data/v7.74. The dispatch chain (§6.5),
// resolution (§6.6), verify_request (§5.2), bootstrap (§6.9/§6.9a), the four MUST
// handlers (§6.2), register/unregister (§6.13a), emit (§6.10), and the §7a
// conformance handlers all live here; the capability algebra is in Capability.swift.

import Crypto
import struct Foundation.Data
#if canImport(Glibc)
import Glibc
#endif

/// Per-session state (§4.1/§4.2, §3.13: keyed by session, not by peer — two peers MAY hold
/// more than one session). Lives on the Peer actor, keyed by the transport's session id.
final class Session: @unchecked Sendable {
    /// This end's role in the key exchange.
    var role: Connection.Role = .responder
    /// The session's binding `h` (§4.0 *Keys*); `nil` for a session no key exchange produced,
    /// which can bind no proof and therefore never establishes.
    var binding: [UInt8]?
    /// §4.2: the responder accepted `authenticate`.
    var established = false
    /// The remote's authenticated identity hash and peer-id (§4.6 / §4.7).
    var remoteIdentityHash: [UInt8]?
    var remotePeerID: String?
    /// The initiator's `grant` for this peer (§4.4: `authenticate` MAY carry it), and the
    /// entities its token rides with.
    var remoteGrantToken: [UInt8]?
    var remoteGrantIncluded: [HashKey: Entity] = [:]
    /// The transport's remote address (`host:port`; empty where the transport has none).
    var address = ""
    /// The registered binding the session runs (§4.0a), and its own suite or cipher suite
    /// (§3.13 `parameters.suite`; `nil` for `plain`, which has none).
    var channel: ChannelBinding = .ecs
    var suite: String? = SessionSuite.name
    /// §3.13: the session's `system/connection` entry once established, and when it was.
    var connectionPath: String?
    var establishedAt: UInt64 = 0
    /// The session ended (close or failure) — its entry is unbound (C-2).
    var ended = false
}

/// The outbound-dispatch closure a handler uses to originate an EXECUTE over the
/// inbound connection (§6.13b reentry seam). Returns the EXECUTE_RESPONSE entity.
/// `deadlineMs` is THIS call's per-request deadline (R-h, §6.11(c)); `nil` waits for a
/// reply or the close. Expiry throws `OutboundError.recvTimeout`.
public typealias OutboundDispatch = @Sendable (_ executeEnvelopeBytes: [UInt8], _ deadlineMs: UInt64?) async throws -> Envelope

/// The handler execution context (§6.8). Implementation-defined representation;
/// carries what the spec mandates is available: the EXECUTE, the resolved handler
/// pattern + suffix, the resource target, caller identity/capability, the handler
/// grant, and the reentry outbound seam (§6.13b). `@unchecked Sendable`: only read
/// across the await boundary; the Peer actor owns mutation.
public final class HandlerContext: @unchecked Sendable {
    public let execute: Entity
    public let included: [HashKey: Entity]
    public let pattern: String
    public let suffix: String
    public let resourceTarget: Capability.ResourceTarget?
    public let callerIdentityHash: [UInt8]?
    public let callerCapability: Entity?
    /// The handler's OWN grant as dispatch VALIDATED it (§6.8, 0.8.3.13 — R-d): a
    /// handler reads `ctx.handler_grant` from here rather than re-resolving the store,
    /// so the grant it spends is the one that was validated. `nil` on an internal
    /// context that never went through dispatch, or for a compiled no-scope handler that
    /// holds no grant (B-2) — either way it authorizes NOTHING.
    public let handlerGrant: Entity?
    /// §6.3 `serve_bound` (0.8.3.2) for the executing handler — row 1's CEILING, read by
    /// handler code as `ctx.serve_bound` beside `handler_grant` and `caller_capability`
    /// (§6.7). A bound, never an authority. `nil` = no bound, which DENIES.
    public let serveBound: [Capability.GrantEntry]?
    /// The §5.5a granter frame of `callerCapability`, as dispatch resolved it through the
    /// request's view (rev-12 M1 round, C4). A handler's re-check of a path against the
    /// caller's capability canonicalizes the capability's resources here (landed §5.5a,
    /// third surface). `nil` = no caller capability, or an internal context, which reads
    /// the local frame.
    public let callerFrame: String?
    /// §6.13b: originate an outbound EXECUTE back over the inbound session.
    public let outbound: OutboundDispatch?
    /// The peer on the other end of the session this request arrived on — the `audience` of
    /// any EXECUTE `outbound` sends (§3.2 0.8.3.26). `nil` for an internal context.
    public let sessionPeerID: String?
    /// core -G G4 (`[MUST]`): the grant entry `check_permission` MATCHED at dispatch — the first
    /// entry of `callerCapability.grants`, in order, passing every test of its loop
    /// (`Capability.matchedGrant`). A handler that applies a grant's `allowances` or
    /// `constraints` applies THIS entry's; it never re-selects one by matching grant fields.
    /// `nil` on an internal context that never passed dispatch.
    public let matchedGrant: Capability.GrantEntry?
    /// -F F17 (Amendment 5 §14.4; §6.8's table, *the executing handler's own grant* for an access
    /// a handler makes on its own behalf): the OWN GRANT of the handler that sub-dispatched this
    /// request on its own behalf — the authority the access runs under when there is no caller.
    /// Set ONLY by the in-process seat `Peer.registerOnOwnBehalf`, which validated it; `nil` on
    /// every context dispatch builds (a wire request always serves its caller). Distinct from
    /// `handlerGrant`, which is the TARGET handler's own grant.
    public let ownBehalfGrant: Entity?
    /// Whether the session this request arrived on runs a SECURE binding (§4.0: `ecs`, `tls13`;
    /// `plain` is not). An authored request this peer originates over that session carries
    /// `expires_at` when it is not (§4.2a) — the outbound sub-dispatch reads it here (K-09c-3).
    /// `true` for an internal context, which has no session and originates nothing.
    public let sessionSecure: Bool
    init(execute: Entity, included: [HashKey: Entity], pattern: String, suffix: String,
         resourceTarget: Capability.ResourceTarget?, callerIdentityHash: [UInt8]?,
         callerCapability: Entity?, handlerGrant: Entity? = nil,
         serveBound: [Capability.GrantEntry]?, callerFrame: String? = nil, outbound: OutboundDispatch?,
         sessionPeerID: String? = nil, matchedGrant: Capability.GrantEntry? = nil,
         ownBehalfGrant: Entity? = nil, sessionSecure: Bool = true) {
        self.sessionSecure = sessionSecure
        self.execute = execute; self.included = included; self.pattern = pattern
        self.suffix = suffix; self.resourceTarget = resourceTarget
        self.callerIdentityHash = callerIdentityHash; self.callerCapability = callerCapability
        self.handlerGrant = handlerGrant; self.serveBound = serveBound
        self.callerFrame = callerFrame; self.outbound = outbound
        self.sessionPeerID = sessionPeerID; self.matchedGrant = matchedGrant
        self.ownBehalfGrant = ownBehalfGrant
    }
}

public actor Peer {
    public let identity: Identity
    public let store: Store
    let seedPolicy: SeedPolicy
    let conformanceHandlers: Bool

    /// Per-session state (§3.13), keyed by the transport's session id.
    private var sessions: [Int: Session] = [:]

    /// Side-channel for a handler to attach result-side `included` entities (the
    /// minted token + granter peer + signature for authenticate/request). Set by a
    /// handler, read+cleared by `dispatch` into the DispatchResult (N5 result-side
    /// included preservation). Actor-isolated, so no race.
    var pendingIncluded: [BuiltEntity] = []

    /// Sessions `dispatch-outbound` dialed to a third peer (keystone decision, 2026-12-10). Each
    /// stays open after its answer, served by this peer (§4.1), so the peer it reached can use it
    /// (a renew down the dialed session, RENEW-DIALER-1). One per peer: a newer dial to the same
    /// peer replaces and closes the older, so holding them is bounded by the peers named.
    var dialedSessions: [String: PeerClient] = [:]

    // (Rev-11 M1 round, 2026-10-11: the case-(b) per-revoker quota, the root-grantee
    // quota, the multi-granter audience switch and the key-revocation cache are DELETED,
    // with their tests. Each bounded a write a caller could cause without a token; the
    // token-less writes are gone, so nothing is left to bound.)
    // (Rev-12 M1 round, 2026-10-11: S-9 is withdrawn (proposal rev 12 §0.4), and with it
    // the per-connection closers that let binding a key's revocation end its sessions.
    // No session ends because of who a key is.)

    public var localPeerID: String { identity.peerID }

    /// Construct a peer. `seedPolicy` drives §6.9a authority bootstrap (default:
    /// the conformant `standard()` policy). `conformanceHandlers` opt-in installs
    /// the §7a `system/validate/*` handlers (OFF by default — `dispatch-outbound`
    /// is a standing dialer never live in production).
    public init(seed: [UInt8], seedPolicy: SeedPolicy = .standard(), conformanceHandlers: Bool = false) async throws {
        try await self.init(seed: seed, seedPolicy: seedPolicy, conformanceHandlers: conformanceHandlers, restoring: nil)
    }

    init(seed: [UInt8], seedPolicy: SeedPolicy = .standard(), conformanceHandlers: Bool = false, restoring: Store?) async throws {
        self.identity = try Identity(seed: seed)
        self.store = restoring ?? Store()
        self.seedPolicy = seedPolicy
        self.conformanceHandlers = conformanceHandlers
        try await bootstrap()
    }

    // MARK: - Bootstrap (§6.9 + §6.9a)

    private func bootstrap() async throws {
        let p = identity.peerID
        // C-2: a peer holds no `system/connection` entry at boot — a restored store's entries
        // describe sessions a crash ended with no close.
        await sweepConnectionEntries()
        // §6.9 step 2/3: publish core types at system/type/* (the §9.5 floor, 54).
        try await TypeRegistry.publish(into: store, localPeerID: p)
        // Bind our own system/peer entity (identity surface).
        await store.bind(path: "/" + p + "/system/peer/" + Hex.encode(identity.identityHash), identity.peerEntity.entity)

        // §6.9 step 4-6: bootstrap handler manifests + interfaces + grants. Each
        // interface declares its §6.2 operation set (the handlers category matches
        // the required operations per pattern).
        let bootstrapHandlers: [(pattern: String, name: String, ops: [String])] = [
            ("system/tree", "Tree", ["get", "put"]),
            ("system/handler", "Handlers", ["register", "unregister"]),
            ("system/type", "Type", ["validate"]),
            ("system/capability", "Capability", ["request", "delegate", "revoke", "configure"]),
            ("system/protocol/connect", "Connect", ["authenticate", "renew"]),
            // post-0.8.3.30 C DRAFT 5 §2 item 3c: registered always; reachable only through a
            // grant naming `system/signature` and `keep`. Declares no scope (its store at the
            // pointer is the peer's own write, §6.8), so B-2 gives it no own grant.
            ("system/signature", "Signature", ["keep"]),
        ]
        for h in bootstrapHandlers {
            try await installHandler(pattern: h.pattern, name: h.name, operations: h.ops)
        }

        // §6.9a peer-authority bootstrap: materialize the self-owner cap + policy
        // entries at L0 (detached-signature shape uniformly).
        try await materializeSeedPolicy()

        // §7a conformance scaffolding (opt-in, off by default).
        if conformanceHandlers {
            try await installHandler(pattern: "system/validate/echo", name: "system/validate/echo")
            try await installHandler(pattern: "system/validate/dispatch-outbound", name: "system/validate/dispatch-outbound")
        }
    }

    /// Install a handler at its pattern path: manifest (dispatch target), interface
    /// (discovery index), grant (authority), grant-signature (§3.5 invariant
    /// pointer). The five §6.2 writes (types are published separately at bootstrap).
    private func installHandler(pattern: String, name: String, operations: [String] = []) async throws {
        let p = identity.peerID
        // 1. manifest at the pattern path — type system/handler (dispatch target). It carries
        // the built-in's DECLARATION (rev-14 M1 round, B1): `internal_scope` when the handler
        // does anything on its own behalf, `max_scope` when it serves callers beyond that.
        // Absent stays absent: a built-in that declares nothing is the pure handler.
        var fields: [(String, CBORValue)] = [("interface", .text("system/handler/" + pattern))]
        let own = Peer.ownGrants(for: pattern)
        if !own.isEmpty { fields.append(("internal_scope", .array(own))) }
        if let reach = Peer.builtinMaxScope(for: pattern) { fields.append(("max_scope", .array(reach))) }
        let manifest = try Model.make(type: "system/handler", fields: fields)
        await store.bind(path: "/" + p + "/" + pattern, manifest.entity)
        // 5. interface entity at system/handler/{pattern} (discovery index). The
        // `operations` map is the §6.2 operation set: key = op name, value = an
        // operation-spec data map (the oracle decodes the value as
        // HandlerOperationSpec, not a wrapped entity — bare empty map = no I/O types).
        let opPairs: [(key: CBORValue, value: CBORValue)] = operations.map { (.text($0), .map([])) }
        let iface = try Model.make(type: "system/handler/interface", fields: [
            ("pattern", .text(pattern)), ("name", .text(name)),
            ("operations", .map(opPairs)),
        ])
        await store.bind(path: "/" + p + "/system/handler/" + pattern, iface.entity)
        // 3. handler grant (self-issued: granter = grantee = local identity), exactly the
        // declared scope (§6.8: the grant MUST exist at `system/capability/grants/{pattern}`
        // and a handler with no valid grant does not run; an EMPTY grant is valid).
        // BEFORE (rev-12 tree): every built-in but dispatch-outbound took 0.8.2.3's default
        // self-grant `{*, *, /*/*}` — revision 14 S-15 deletes it.
        //
        // §6.2 (0.8.3.27; the grant-scope condition 0.8.3.29): *"A compiled handler the peer
        // installs itself with an empty grant scope receives no grant, so writes 3 and 4 do not
        // occur for it"* — grant scope is `requested_scope` and `internal_scope`, each absent or
        // empty; *"`max_scope` does not count, because it is the serve bound and confers
        // nothing."* Decided by `compiledNoGrantScope` on the manifest just written — the SAME
        // predicate dispatch asks (`isNoGrantScopeHandler`), so the two cannot read it apart.
        // Dispatch admits the absence for exactly these patterns and reads it as admitting
        // nothing; the serve bound is still `max_scope` where declared. A grant from a previous
        // run (a restored store) is unbound.
        // BEFORE (M1 alignment A3, 2026-12-07): install read `own.isEmpty && reach.isEmpty`
        // (`reach` = `max_scope`) while dispatch read `requested_scope`/`internal_scope` only, so
        // `system/tree` (`max_scope`, no `internal_scope`) was minted an EMPTY grant (writes 3
        // and 4, plus an issuance record) that authorized nothing.
        installedManifests[pattern] = manifest.hash   // K8 / AL1: this pattern carries a body
        if Peer.compiledNoGrantScope(manifest.entity) {
            let gp = "/" + p + "/system/capability/grants/" + pattern
            // post-0.8.3.30 C DRAFT 5 item 3a: "A peer keeps the signatures over its own handler
            // grants … at its own invariant pointers" — the stale grant goes, its signature
            // stays. BEFORE: its signature was unbound with it.
            if await store.getAt(path: gp) != nil {
                await store.unbind(path: gp)
            }
            return
        }
        // -K DRAFT 2 K3 (§3.2, §11 row 1): a handler grant the peer mints for itself is a
        // presentable root and is RECORDED before it is bound; a failed record write fails the
        // install (bootstrap throws). Distinct bytes from every root already recorded
        // (`mintDistinctSelfGrant`), so ending one grant never ends another.
        let grant = try await mintDistinctSelfGrant(grants: own)
        guard await recordIssuance(grant) else { throw IssuanceError.recordWriteFailed }
        await store.bind(path: "/" + p + "/system/capability/grants/" + pattern, grant.entity)
        // 4. grant-signature at system/signature/{grant_hash} (§3.5 / §6.2 convergence).
        let sig = try identity.signatureEntity(target: grant.hash)
        await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(grant.hash), sig.entity)
    }

    /// A built-in's OWN grant (§6.8) — its declared `internal_scope`, the authority it spends
    /// on its own behalf (row 2), and nothing else (rev-14 M1 round, B1; revision 14 S-15: "every
    /// handler, the peer's built-ins included, receives exactly the scope it declares").
    ///
    /// Every write a built-in makes reaches the tree as a `system/tree:put` under this grant
    /// (`ownGrantPermits`), so each declaration is exactly the paths its operations write:
    ///
    /// * `system/capability` — `configure` writes `system/capability/policy/{peer_pattern}`,
    ///   `revoke` writes `system/capability/revocations/{hex}` (landed §6.2 *Self-namespace
    ///   authorization*). `request` and `delegate` write nothing.
    /// * `system/handler` — `register` / `unregister` write the handler entity at `{pattern}`
    ///   (any pattern outside `system/`, which register refuses), `system/handler/{pattern}`,
    ///   `system/capability/grants/{pattern}` (landed §6.2 *Handlers handler — write
    ///   authorization*). This peer installs no `system/type/…` at register, so it declares
    ///   none. The grant's signature is kept through `keep` (C DRAFT 7 item 3c: no grant over
    ///   any `system/signature/` path, the peer's own handlers included). BEFORE (DRAFT 5):
    ///   `system/signature/*` was declared here for `system/signature/{hex(grant)}`.
    /// * `system/validate/dispatch-outbound` — the narrow scaffold grant its one sub-dispatch
    ///   spends (GUIDE-CONFORMANCE §7a.1).
    /// * everything else declares NONE — `system/tree` serves callers only (its reach is
    ///   `max_scope`), `system/type` and `system/validate/echo` are pure, and
    ///   `system/protocol/connect` writes nothing (rev 9 F3).
    ///
    /// Reads are not gated by the own grant on this peer (a built-in reads the store
    /// directly), so no `get` is declared — see the round's report.
    static func ownGrants(for pattern: String) -> [CBORValue] {
        func scope(_ v: [String], exclude: [String] = []) -> CBORValue {
            var r: [(String, CBORValue)] = [("include", .array(v.map { .text($0) }))]
            if !exclude.isEmpty { r.append(("exclude", .array(exclude.map { .text($0) }))) }
            return .textMap(r)
        }
        func put(_ resources: CBORValue) -> CBORValue {
            .textMap([("handlers", scope(["system/tree"])), ("operations", scope(["put"])),
                      ("resources", resources)])
        }
        switch pattern {
        case "system/capability":
            return [put(scope(["system/capability/policy/*", "system/capability/revocations/*"]))]
        case "system/handler":
            return [put(scope(["*"], exclude: ["system/*"])),
                    put(scope(["system/handler/*", "system/capability/grants/*"]))]
        case "system/validate/dispatch-outbound":
            return [.textMap([
                ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
                ("operations", .textMap([("include", .array([.text("echo")]))])),
                ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
            ])]
        default:
            return []
        }
    }

    /// A built-in's declared REACH (§6.3 `max_scope`): how far a caller may direct it, which
    /// confers nothing. Only `system/tree` serves caller-directed paths, and it serves the
    /// whole local store (every namespace held here, follow-mirrors included); the caller's
    /// capability is the principal of every such access (§6.8 row 1).
    static func builtinMaxScope(for pattern: String) -> [CBORValue]? {
        guard pattern == "system/tree" else { return nil }
        return [.textMap([
            ("handlers", .textMap([("include", .array([.text("system/tree")]))])),
            ("operations", .textMap([("include", .array([.text("get"), .text("put")]))])),
            ("resources", .textMap([("include", .array([.text("/*/*")]))])),
        ])]
    }

    /// §3.6's `nonce` (0.8.3.34, §5.1 *Across a restart*): 16 bytes from a cryptographically
    /// secure source (`SystemRandomNumberGenerator` — the OS CSPRNG), on EVERY token this peer
    /// mints at runtime, root or self-attenuated child, chosen here and never taken from a
    /// request `[MUST]`. This peer is memory-only, so it takes §5.1's second branch: every root
    /// it mints after a start must differ from every root it minted before, and the nonce is
    /// what makes it so. Configured authority (the seed entries) MAY omit it; this peer carries
    /// it there too. BEFORE (until 2026-11-27): no `nonce`; two mints of one grant in one
    /// millisecond were one token (the `created_at` step-back in `mintDistinctSelfGrant` and
    /// `registerHandler`, kept as a no-op guard).
    nonisolated static func mintNonce() -> CBORValue {
        var g = SystemRandomNumberGenerator()
        return .bytes((0..<16).map { _ in UInt8.random(in: 0...255, using: &g) })
    }

    /// A self-issued cap token (granter = grantee = local identity). §6.8 grant
    /// issuance contract: granter is local, signed by local key.
    private func selfGrant(grants: [CBORValue], ttlMs: UInt64? = nil, createdAt: UInt64? = nil) throws(CodecError) -> BuiltEntity {
        var fields: [(String, CBORValue)] = [
            ("grants", .array(grants)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(identity.identityHash)),
            ("created_at", .uint(createdAt ?? nowMillis())),
            ("nonce", Peer.mintNonce()),  // 0.8.3.34 §3.6
        ]
        if let t = ttlMs { fields.append(("ttl_ms", .uint(t))) }
        return try Model.make(type: "system/capability/token", data: .textMap(fields))
    }

    // MARK: - Issuance records (post-0.8.3.33 -K DRAFT 2, K2–K5)

    /// A record write failed: the mint fails and delivers nothing (K3: `500 storage_error`).
    /// BEFORE (until 2026-12-07): also `markerWriteFailed` (0.8.3.38 -P), the replaced handshake
    /// token's marker not landing, and the `handshakeLive` slot it was keyed on; core -F F1
    /// withdrew the rule (a mint revokes nothing), and both went with it.
    enum IssuanceError: Error { case recordWriteFailed }

    /// K3's record path: `system/capability/issued/{hex(h)}`, `h` the root's content hash.
    nonisolated func issuanceRecordPath(_ h: [UInt8]) -> String {
        "/" + identity.peerID + "/system/capability/issued/" + Hex.encode(h)
    }

    /// K3: bind the root's record — the bound entity IS the token, so the record is one path
    /// and its content hash is `h` — BEFORE the root leaves the peer. `false` is a failed write;
    /// every caller then fails its mint and delivers nothing. Every site that signs a root whose
    /// granter is this peer calls this (by subject: authenticate/renew and the initiator's
    /// `authenticate.grant` via `mintGrant`, `request`, the seed capability entities, and the
    /// handler grants the peer mints for itself at install and at `register`). `delegate` does
    /// not: a child's chain root carries the record.
    func recordIssuance(_ root: BuiltEntity) async -> Bool {
        guard await store.bind(path: issuanceRecordPath(root.hash), root.entity) else { return false }
        recordsSinceSweep += 1
        if recordsSinceSweep >= Peer.recordSweepEvery {
            recordsSinceSweep = 0
            await sweepIssuanceRecords(now: nowMillis())
        }
        return true
    }

    /// K2's `holds_issuance_record(h)`: a record is bound at the path AND its content hash is
    /// `h`. A record of some other entity there is no record of `h`. (The store's reads cannot
    /// fail — `Store.hashAt` is a dictionary lookup — so there is no `500` arm to take here.)
    func holdsIssuanceRecord(_ h: [UInt8]) async -> Bool {
        guard let bound = await store.hashAt(path: issuanceRecordPath(h)) else { return false }
        return bound.elementsEqual(h)
    }

    /// Mints since the last sweep, and how many mints trigger one (K3 *When a record ends*).
    private var recordsSinceSweep = 0
    static let recordSweepEvery = 64

    /// K3 (§3.2 *When a record ends*, §7 §5.1): "After `expires_at + S` a record decides
    /// nothing, and a peer SHOULD drop it. A root with no `expires_at` keeps its record."
    /// `S` is this peer's clock-skew constant (`Capability.SKEW_S_MS`), and "past `expires_at +
    /// S`" is §5.5's ONE validity predicate on the `expires_at` end (`Capability.validity`:
    /// expired iff `max(F, R) ≥ expires_at + S`) — the instant from which the root itself can
    /// no longer verify, so the record decides nothing. A record whose bound entity does not
    /// read (no entity, no uint `expires_at`) is KEPT — the sweep never drops on a read it
    /// could not make. Dropping is not revocation and writes no marker.
    func sweepIssuanceRecords(now: UInt64) async {
        let prefix = "/" + identity.peerID + "/system/capability/issued/"
        for e in await store.listing(prefix: prefix) where !e.hasChildren {
            guard let h = e.hash, let root = await store.getByHash(h),
                  let ea = root.data.uintAt("expires_at") else { continue }
            if Capability.validity(start: nil, end: ea, f: now) == .expired {
                await store.unbind(path: prefix + e.segment)
            }
        }
    }

    /// A self-issued root (`selfGrant`) whose bytes differ from every root this peer already
    /// holds a record of (K3 *Dropping a record*: "A peer that means two grants to end
    /// separately mints them distinct … by stepping `created_at`"). Two handler grants or two
    /// seed entries with equal fields minted in one millisecond would otherwise be ONE token
    /// with one record and one marker.
    func mintDistinctSelfGrant(grants: [CBORValue], ttlMs: UInt64? = nil) async throws -> BuiltEntity {
        var createdAt = nowMillis()
        while true {
            let g = try selfGrant(grants: grants, ttlMs: ttlMs, createdAt: createdAt)
            if await store.hashAt(path: issuanceRecordPath(g.hash)) == nil { return g }
            createdAt += 1
        }
    }

    /// §6.9a: write the self-owner cap (full scope over /{peer}/*) + the default
    /// (and named) policy entries at system/capability/policy/{key}, detached-sig.
    private func materializeSeedPolicy() async throws {
        let p = identity.peerID
        let selfHashHex = Hex.encode(identity.identityHash)
        // self-owner cap: root cap, full scope over the local namespace, grantee = self.
        let ownerGrant = SeedGrant(handlers: ["*"], resources: ["/" + p + "/*"], operations: ["*"]).toValue()
        // -K K3 (§6.9a item 4 as amended: "— each with its issuance record"): every seed
        // capability entity is recorded before it is bound; a failed write fails bootstrap.
        let ownerCap = try await mintDistinctSelfGrant(grants: [ownerGrant])
        guard await recordIssuance(ownerCap) else { throw IssuanceError.recordWriteFailed }
        await store.bind(path: "/" + p + "/system/capability/policy/" + selfHashHex, ownerCap.entity)
        let ownerSig = try identity.signatureEntity(target: ownerCap.hash)
        await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(ownerCap.hash), ownerSig.entity)

        // default + named entries as policy-entry caps (detached-sig token shape).
        for entry in seedPolicy.entries {
            let key = entry.grantee  // "default" | hex | base58; "self" handled above.
            if key == "self" { continue }
            let grantValues = entry.grants.map { $0.toValue() }
            // A-49 (rev-11 M1 round, B2): the seed entry's optional `ttl_ms` is written
            // into the policy entry — landed §3.6's ceiling on what is minted under it, and
            // the handshake mint's lifetime.
            let cap = try await mintDistinctSelfGrant(grants: grantValues, ttlMs: entry.ttlMs)
            guard await recordIssuance(cap) else { throw IssuanceError.recordWriteFailed }
            await store.bind(path: "/" + p + "/system/capability/policy/" + key, cap.entity)
            let sig = try identity.signatureEntity(target: cap.hash)
            await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(cap.hash), sig.entity)
        }
    }

    /// K8 (keystone drift 1, 2026-12-07): the handlers whose LANGUAGE-NATIVE BODY this peer bound,
    /// by pattern (the value, the hash of the manifest first installed, is not read — AL1). A body
    /// runs only at a pattern the peer itself installed: a handler entity written into the tree at
    /// an `app/` path, or at a pattern where this peer has a compiled body it did not install (the
    /// `system/validate/*` bodies with conformance OFF), is bound to NO body and answers §6.1's
    /// *No runnable body*, `501 unsupported_operation`.
    /// BEFORE (until 2026-12-07): `invokeHandler` chose a body by pattern alone, so a tree-written
    /// `system/handler` at `system/validate/echo` with conformance off ran the echo body.
    private var installedManifests: [String: [UInt8]] = [:]

    /// The peer's OWN (re)declaration of a handler at `pattern`: binds `manifest` there and records
    /// `pattern` as installed, so its compiled body (if any) is bound (K8 / AL1). An administrative
    /// entry, reachable from no request and no handler. A tree write over an already-installed
    /// pattern keeps its body too (AL1); this is needed only to install a pattern anew.
    func installManifest(pattern: String, _ manifest: Entity) async {
        let path = "/" + localPeerID + "/" + pattern
        await store.bind(path: path, manifest)
        if let h = await store.hashAt(path: path) { installedManifests[pattern] = h }
    }

    /// Whether `pattern` (peer-relative) is one this peer installed a compiled body at (K8 / AL1).
    /// §6.1: *"The mechanism for associating language-native code with a handler manifest is
    /// implementation-defined"*; keystone's choice is the INSTALLED PATTERN. The handler entity at
    /// that pattern, whoever last wrote it, is the manifest the body runs under (the tree is the
    /// source of truth); a pattern this peer never installed has no body → 501.
    /// BEFORE (AL1, 2026-12-07): bound to the installed manifest's HASH, so a tree write over an
    /// installed built-in unbound its body.
    func bodyBound(pattern: String) async -> Bool {
        installedManifests[pattern] != nil
    }

    /// §6.5 item 2's exception and §6.1 (K8, keystone drift 1, 2026-12-07): a missing grant is NOT
    /// `403 permission_denied` for ANY resolved handler — installed by this peer, registered, or
    /// written into the tree — that is COMPILED (no `expression_path`) with an empty grant scope
    /// (`grantScopeEmpty`: its stored `internal_scope`, and a stored `requested_scope` should an
    /// entity carry one, each absent or empty; `max_scope` never counts) and with NOTHING bound at
    /// its grant path. The test is keyed on the handler entity's own fields, never on whether the
    /// peer installed it. Such a handler holds no grant and is dispatched admitting nothing; if no
    /// body is bound to it (`bodyBound`) it answers `501 unsupported_operation`. A grant that is
    /// PRESENT and invalid, or a declared grant scope with no grant, stays `403 permission_denied`.
    /// BEFORE (M1 alignment A4 → 2026-12-07): the exception was limited to the patterns this run
    /// installed (`ownNoScopePatterns`), so a tree-written compiled empty-scope handler answered 403.
    func isNoGrantScopeHandler(pattern: String) async -> Bool {
        guard await store.getAt(path: Capability.grantPath(localPeerID: localPeerID, pattern: pattern)) == nil,
              let h = await store.getAt(path: "/" + localPeerID + "/" + pattern), h.type == "system/handler" else { return false }
        return Peer.compiledNoGrantScope(h)
    }

    /// core 0.8.4.13 -J: the content hash of what is bound at a handler's `expression_path` now —
    /// `register`'s `bound_hash(manifest.data.expression_path)` and dispatch's binding, one read.
    /// `nil` when nothing is bound, when the value is not a path (text), or when it canonicalizes
    /// to `neverMatch` (§5.4: such a path is never resolved against the tree).
    func expressionBoundHash(_ expressionPath: CBORValue?) async -> [UInt8]? {
        guard let t = expressionPath?.textValue else { return nil }
        let path = Capability.canonicalize(t, frame: localPeerID)
        guard path != Capability.neverMatch else { return nil }
        return await store.hashAt(path: path)
    }

    /// What -J's dispatch step 2 decides for the handler resolved at `pattern` (absolute).
    enum ExpressionAdmission: Equatable {
        /// Not an entity-native handler, or its `expression_path` is unbound (→ §6.1's 501), or the
        /// binding is the expression `register` recorded.
        case proceed
        /// A binding whose hash differs from the recorded `expression`, or one where `register`
        /// recorded none (absent, or not a byte string) → 403 permission_denied.
        case refuse
    }

    func expressionAdmission(pattern: String) async -> ExpressionAdmission {
        guard let h = await store.getAt(path: pattern), h.type == "system/handler",
              let ep = h.data.mapValue("expression_path") else { return .proceed }
        guard let bound = await expressionBoundHash(ep) else { return .proceed }
        guard let recorded = h.data.bytesAt("expression"), recorded.elementsEqual(bound) else { return .refuse }
        return .proceed
    }

    /// §6.5 item 1's exception and §6.2's install rule, ONE predicate (M1 alignment A3): a
    /// COMPILED handler (no `expression_path`) whose grant scope is empty (`grantScopeEmpty` —
    /// `requested_scope` and `internal_scope` only; `max_scope` never counts). Install asks it of
    /// the manifest it writes; dispatch asks it of the handler entity it resolved.
    static func compiledNoGrantScope(_ handler: Entity) -> Bool {
        handler.data.mapValue("expression_path") == nil && grantScopeEmpty(handler)
    }

    /// Part B (amendment DRAFT 2, F146): a handler's GRANT SCOPE is empty iff `requested_scope`
    /// and `internal_scope` are EACH absent or an empty list — stated without §6.2's
    /// `requested_scope or internal_scope or []`, whose answer depends on whether a language
    /// reads `[]` as false. Each is judged on its own: `requested_scope: []` beside a non-empty
    /// `internal_scope` is a grant scope. A present value that is not a list declares a scope
    /// (fail closed: it is not "empty"). `max_scope` is reach, not grant scope, and is not read.
    /// BEFORE: the same loop also read `max_scope` — narrower, and a no-op here because the one
    /// built-in that declares `max_scope` (`system/tree`) is installed with its grant.
    static func grantScopeEmpty(_ handler: Entity) -> Bool {
        for key in ["requested_scope", "internal_scope"] {
            if let v = handler.data.mapValue(key), v.arrayValue?.isEmpty != true { return false }
        }
        return true
    }

    // MARK: - Session lifecycle

    /// §3.13 + C-2 (PROPOSAL-POST-0.8.3.25-B, close-out B): `system/connection/{peer_id}/{session}`
    /// lives exactly as long as its session — written at establishment, UNBOUND at close or
    /// failure, never persisted, and no closed entry is kept. BEFORE: 0.8.3.26's text updated
    /// the entry to `status: "closed"` and kept the newest 64 closed entries
    /// (`maxClosedConnections`, deleted). The live count is bounded by §4.10 (e)'s session bounds.
    ///
    /// On establishment write the entry through the emit pathway (`Store.bind`),
    /// `status: "active"`. `{session}` is this peer's local identifier for the session: the hex
    /// of its binding `h` (§4.0), unique per session.
    func recordEstablished(_ s: Session) async {
        guard s.connectionPath == nil, let rp = s.remotePeerID, let h = s.binding else { return }
        let path = "/" + localPeerID + "/system/connection/" + rp + "/" + Hex.encode(h)
        s.connectionPath = path
        s.establishedAt = nowMillis()
        await writeConnection(s, status: "active")
        // A close that ran while the write was in flight wins: the entry goes with its session.
        if s.ended { await store.unbind(path: path) }
    }

    private func writeConnection(_ s: Session, status: String) async {
        guard let path = s.connectionPath, let rp = s.remotePeerID,
              let e = try? Model.make(type: "system/connection", fields: [
                  ("peer_id", .text(rp)),
                  ("transport", .text("tcp")),
                  ("address", .text(s.address)),
                  ("status", .text(status)),
                  ("established_at", .uint(s.establishedAt)),
                  // §3.13 (0.8.3.27): `parameters.channel` is REQUIRED on every record of a
                  // session, `ecs` included — a default would make "ran on ecs" and "the field
                  // was not written" one observable. `suite` is the binding's own suite or
                  // cipher suite, absent for `plain`, which has none.
                  ("parameters", .textMap([
                      ("protocol_version", .text("entity-core/1.0")),
                      ("hash_format", .text("ecfv1-sha256")),
                      ("channel", .text(s.channel.rawValue)),
                  ] + (s.suite.map { [("suite", CBORValue.text($0))] } ?? []))),
              ]) else { return }
        await store.bind(path: path, e.entity)
    }

    /// C-2: on close or failure the session's entry is REMOVED (unbound) — nothing outlives it.
    private func recordEnded(_ s: Session) async {
        guard !s.ended else { return }
        s.ended = true
        guard let path = s.connectionPath else { return }
        await store.unbind(path: path)
    }

    /// C-2 "a peer holds no `system/connection` entry at boot": a crash is a failure no close
    /// ran for, so a restored store is swept of every entry before the peer serves.
    private func sweepConnectionEntries() async {
        let prefix = "/" + localPeerID + "/system/connection/"
        for b in await store.allBindings() where b.path.hasPrefix(prefix) {
            await store.unbind(path: b.path)
        }
    }

    /// The session's state, created on first use. A session no key exchange opened has no
    /// binding and cannot establish.
    func session(_ id: Int) -> Session {
        if let s = sessions[id] { return s }
        let s = Session(); sessions[id] = s; return s
    }
    func dropSession(_ id: Int) async {
        guard let s = sessions.removeValue(forKey: id) else { return }
        await recordEnded(s)
    }

    /// A channel was established on session `id` with binding value `binding` (§4.0 C-0), over
    /// the registered binding `channel` (§4.0a) and a transport whose remote is `address`.
    func openSession(_ id: Int, binding: [UInt8], role: Connection.Role, address: String = "",
                     channel: ChannelBinding = .ecs, suite: String? = SessionSuite.name) {
        let s = Session()
        s.binding = binding
        s.role = role
        s.address = address
        s.channel = channel
        s.suite = suite
        sessions[id] = s
    }

    /// The registered binding session `id` runs (`ecs` for a session no channel opened).
    func sessionChannel(_ id: Int) -> ChannelBinding { sessions[id]?.channel ?? .ecs }

    func isEstablished(_ id: Int) -> Bool { sessions[id]?.established ?? false }

    /// §3a: the session's peer as its responses are verified — its identity hash (a
    /// response signature's `signer`) and its Ed25519 key. `nil` before establishment.
    func sessionRemoteKey(_ id: Int) -> (identityHash: [UInt8], publicKey: [UInt8])? {
        guard let s = sessions[id], s.established, let h = s.remoteIdentityHash, let p = s.remotePeerID,
              let pk = Peer.ed25519Key(ofPeerID: p) else { return nil }
        return (h, pk)
    }

    /// The Ed25519 public key a canonical Ed25519 peer-id carries (§1.5: identity multihash,
    /// the digest IS the key). `nil` for any other key type or form.
    static func ed25519Key(ofPeerID p: String) -> [UInt8]? {
        guard let id = try? PeerID.parse(p), id.keyType == 0x01, id.hashType == 0x00, id.digest.count == 32 else { return nil }
        return id.digest
    }

    /// The INITIATOR's half of establishment: its `authenticate` answered 200, after it had
    /// authenticated the responder from the first frame (§4.7). From here an EXECUTE the
    /// responder sends on the session is served like any other (§4.1 symmetry).
    func establishInitiatorSession(_ id: Int, remotePeerID: String, remoteIdentityHash: [UInt8]) async {
        let s = session(id)
        s.role = .initiator
        s.established = true
        s.remotePeerID = remotePeerID
        s.remoteIdentityHash = remoteIdentityHash
        await recordEstablished(s)
    }

    /// A fresh session id for an initiator session. Negative, so it can never collide with a
    /// `Server`'s accepted ids; one per dial.
    private var nextInitiatorConnID = -1
    func allocateInitiatorConnID() -> Int {
        defer { nextInitiatorConnID -= 1 }
        return nextInitiatorConnID
    }

    /// §4.10(h): handshakes begun per second (all sources), `connect:renew` included. A
    /// sliding one-second window over `SessionBounds.maxHandshakesPerSecond`.
    private var handshakeTimes: [UInt64] = []
    func admitHandshake(now: UInt64 = nowMillis()) -> Bool {
        handshakeTimes.removeAll { $0 + 1000 <= now }
        guard handshakeTimes.count < handshakeRateLimit else { return false }
        handshakeTimes.append(now)
        return true
    }
    /// The (h) bound in force (tests lower it).
    var handshakeRateLimit = SessionBounds.maxHandshakesPerSecond
    func setHandshakeRateLimit(_ n: Int) { handshakeRateLimit = n }

    /// §5.5's validity predicate on a request's `expires_at` (carried-request §3): expired at
    /// or past `expires_at + S`, the sum saturating.
    static func requestExpired(_ expiresAt: UInt64, now: UInt64) -> Bool {
        let (end, overflow) = expiresAt.addingReportingOverflow(Capability.SKEW_S_MS)
        return !overflow && now >= end
    }

    /// The responder's skew `S` (§5.5), declared in its `hello` as `skew_ms`.
    nonisolated var skewMs: UInt64 { Capability.SKEW_S_MS }

    /// The responder's first frame (§4.1, §4.4): root its `hello` (§3.8), `included` its
    /// `system/peer`, its `session-proof` (`role: "responder"`, `binding`, `channel`,
    /// `declarations`) and the signature over that proof — all under ECFv1-SHA-256 (§4.5a items
    /// 1a, 1b).
    func responderFirstFrame(binding: [UInt8], channel: ChannelBinding = .ecs) throws -> [UInt8] {
        let hello = try Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(localPeerID)),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("timestamp", .uint(nowMillis())),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
            ("skew_ms", .uint(skewMs)),
        ])
        // §4.6 (0.8.3.27): the proof names the binding it ran on and covers the declarations it
        // is sent with — the hello's content hash.
        let proof = try Peer.sessionProof(role: "responder", peerID: localPeerID, binding: binding,
                                          declarations: hello.hash, channel: channel.rawValue)
        let sig = try identity.signatureEntity(target: proof.hash)
        return try Wire.encodeEnvelope(root: hello, included: [identity.peerEntity, proof, sig])
    }

    /// A `system/protocol/connect/session-proof` (§3.8, §4.6 0.8.3.27), naming the registered
    /// binding the session runs (`channel`, §4.0a) and covering the declaration entity it is sent
    /// with (`declarations` = that entity's content hash). Both are REQUIRED at the fold; `nil`
    /// builds a proof without the field, which every verifier here refuses (tests only).
    static func sessionProof(role: String, peerID: String, binding: [UInt8],
                             declarations: [UInt8]? = nil,
                             channel: String? = ChannelBinding.ecs.rawValue) throws(CodecError) -> BuiltEntity {
        var fields: [(String, CBORValue)] = [("role", .text(role)), ("peer_id", .text(peerID))]
        if let c = channel { fields.append(("channel", .text(c))) }
        if let d = declarations { fields.append(("declarations", .bytes(d))) }
        fields.append(("binding", .bytes(binding)))
        return try Model.make(type: "system/protocol/connect/session-proof", fields: fields)
    }

    /// §4.6 step 1 / §4.7 (0.8.3.27) at a verifier: the proof's `channel` names the binding this
    /// session runs (`channel`), and its `declarations` is the content hash of the declaration it
    /// arrived with (`declared`). **A proof with no `channel` or no `declarations` fails, on
    /// every binding** — the fold ended the tolerated absence (K-1/K-2's emit-first arm, A-79,
    /// is deleted with the switch).
    static func proofBindsChannelAndDeclarations(_ proof: CBORValue, declared: [UInt8],
                                                 channel: ChannelBinding) -> Bool {
        guard let ch = proof.mapValue("channel")?.textValue, ch == channel.rawValue else { return false }
        guard let b = proof.mapValue("declarations")?.bytesValue, b.elementsEqual(declared) else { return false }
        return true
    }

    // MARK: - Dispatch chain (§6.5)

    /// The result of dispatching an inbound EXECUTE: the EXECUTE_RESPONSE entity
    /// plus any result-side `included` entities the handler attached (N5 — minted
    /// token + granter peer + signature for authenticate/request).
    public struct DispatchResult: Sendable {
        public let response: BuiltEntity
        public let included: [BuiltEntity]
        /// End the session with NO frame (§4.2 0.8.3.26: before establishment anything but
        /// `authenticate` "ends the session with no frame"). `response` is not sent.
        public var endSession: Bool = false
    }

    /// Process an inbound envelope on connection `connID`. `outbound` is the §6.13b
    /// reentry closure (the transport supplies it so handlers can originate over the
    /// same connection). EXECUTE_RESPONSE roots are routed by the transport (demux),
    /// not here — this handles EXECUTE roots.
    public func dispatch(_ env: Envelope, connID: Int, outbound: OutboundDispatch?) async -> DispatchResult {
        // §4.2 / §6.5 (0.8.3.26): on a session not established, only `authenticate` (and what
        // is pipelined behind it, which the transport reads only once it is decided) reaches
        // the connection handler; anything else ends the session with no frame.
        let sess = session(connID)
        if !sess.established, !Peer.isAuthenticate(env) {
            return DispatchResult(response: fallbackError(), included: [], endSession: true)
        }
        pendingIncluded = []
        let response = await dispatchInner(env, connID: connID, outbound: outbound)
        let included = pendingIncluded
        pendingIncluded = []
        // §3.13: a session that just established gets its `system/connection` entry, written
        // before the response goes out.
        if sess.established, sess.connectionPath == nil { await recordEstablished(sess) }
        return DispatchResult(response: response, included: included)
    }

    /// An EXECUTE naming `system/protocol/connect:authenticate`.
    static func isAuthenticate(_ env: Envelope) -> Bool {
        let d = env.root.data
        return env.root.type == Wire.executeType && isConnectURI(d.textAt("uri") ?? "")
            && d.textAt("operation") == "authenticate"
    }

    private func dispatchInner(_ env: Envelope, connID: Int, outbound: OutboundDispatch?) async -> BuiltEntity {
        let root = env.root
        guard root.type == Wire.executeType else {
            // §6.5's "Other type?" arm at 0.8.2.25 (N12/N17): 400 `invalid_request`, a
            // coded frame, and the close is optional. The transport answers this before
            // dispatch is reached, so this arm is a BACKSTOP rather than the observed
            // site — and the two are kept in step deliberately: `protocol_error` is not
            // one of §3.3's codes, so a peer that ever did reach it would answer a code
            // the table does not define. (AGENTS.md: two sites for one refusal, and only
            // the one that runs first is observable — say so at both, and name which one
            // the wire sees.)
            return (try? errorResponse(requestID: root.data.textAt("request_id") ?? "",
                                       status: 400, code: "invalid_request",
                                       message: "root entity is neither EXECUTE nor EXECUTE_RESPONSE"))
                ?? fallbackError()
        }
        let reqID = root.data.textAt("request_id") ?? ""
        let uri = root.data.textAt("uri") ?? ""
        let operation = root.data.textAt("operation") ?? ""
        // (Rev-12 M1 round: the S-9 pass that read carried `system/peer/revocation`
        // entities here — denying their keys for the request and persisting them while
        // something depended on the key — is DELETED with S-9. A carried entity of any type
        // is the request's view and decides nothing about who its author is.)
        let sess = session(connID)

        // MEMBER TYPES — §5.2's first step, and §4.7's new step 1a (D-1, D-2; amendment DRAFT 2):
        // every member of the EXECUTE's data judged against its §3.2 type in full, on EVERY path
        // the connect path included, before `501` and before the address. The transport asks
        // the same question before dispatch (`Connection.handleEstablished` /
        // `handlePreEstablishment`) and the wire sees that one first; this is the same function
        // at dispatch, so an in-process caller meets the same order. Before establishment an
        // `authenticate` refused here is refused as §4.7 refuses an `authenticate` — 400, and
        // the transport then ends the session (it is not established).
        if let code = Wire.memberTypesRefusal(root) {
            return (try? errorResponse(requestID: reqID, status: 400, code: code)) ?? fallbackError()
        }

        // The session's own operations (§4.2, §4.2a): system/protocol/connect. §4.7's refusal
        // order runs in the connection handler — 501 for an unimplemented operation (step 2),
        // the state refusals (step 3), then structure (step 4), where `author` and `capability`
        // (D-6) are refused. (D-7's `once: true` refusal was withdrawn at 0.8.3.40.)
        if isConnectPath(uri) {
            return await handleConnect(root: root, env: env, operation: operation, requestID: reqID, session: sess)
        }

        // §6.5's address gate, evaluated before session authorship and before verification
        // (§4.7 *Address is evaluated before authentication*): a path that, canonicalized,
        // fails validate_absolute_path is 400 invalid_path; a foreign namespace, or an
        // `audience` that is not the local peer, is 400 invalid_request. Nothing here reads the
        // signature, the capability or the session.
        // §1.4 dispatch_path — the same parser `extractPeer` runs (D DRAFT 2 item 1).
        guard let canonURI = Capability.dispatchPath(uri, localPeerID: localPeerID) else {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_path")) ?? fallbackError()
        }
        let targetPeer = Capability.extractPeer(canonURI, localPeerID: localPeerID)
        if targetPeer != localPeerID {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }
        // §3.2 (0.8.3.26): `audience` names the peer the request is for and is REQUIRED on every
        // EXECUTE that carries `author`. A present `audience` that is not the local peer — and,
        // where `author` is present, an absent one (it names no peer, so it is not the local
        // peer) — is refused here.
        let audience = root.data.mapValue("audience")
        if let a = audience, a.textValue != localPeerID {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }
        if audience == nil, root.data.mapValue("author") != nil {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }

        // STRUCTURE (§5.2's order, 0.8.3.27): after the address gate and before the signature —
        // it needs no signature to judge. `400 invalid_request` for:
        //   * `expires_at` present at another type (member types, refused by the transport
        //     before dispatch; this is the backstop for a direct caller);
        //   * an UNPROTECTED request with no `expires_at` (§4.2a): a CARRIED request (author ≠
        //     the session's peer) on any binding, and EVERY authored request on a binding that
        //     is not secure (`plain`) — one of the three places the core reads `secure` (§4.0).
        // 0.8.3.40 (`once` leaves the core): `once` is an unknown member, ignored (§2.10).
        // BEFORE (until 2026-12-01): a mistyped `once`, and `once: true` with no `author` or no
        // `expires_at`, were refused 400 here.
        let expiresV = root.data.mapValue("expires_at")
        if let e = expiresV, e.uintValue == nil {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }
        let authorV = root.data.mapValue("author")
        if let a = authorV?.bytesValue, expiresV == nil,
           !sess.channel.secure || !(sess.remoteIdentityHash.map { a.elementsEqual($0) } ?? false) {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }

        // A non-connect EXECUTE with NO `author` is 401 `authentication_failed` — §5.2's
        // signature step is what an absent author fails (§4.7's retirement note, 0.8.3.27).
        //
        // §4.2a (0.8.3.27): `401 not_session_author` is RETIRED (§4.7: "Implementations MUST NOT
        // emit it"). An authored EXECUTE on a session is verified on its own author, capability,
        // audience and signature (§5.2), whoever sent it. A CARRIED request (author ≠ the session's
        // peer) runs under its OWN `capability` and nothing else: this peer resolves authority
        // from the presented capability alone (`included`, §5.8), never from the session's
        // grant, the floor or the policy entry for the session's peer, and the leaf grantee
        // must be the author (B5) — so the carrier's authority is never lent. A request from
        // the session's own peer runs under the capability it presents (the session's grant,
        // minted at `authenticate`). BEFORE: an author that was present and not the session's
        // peer was 401 not_session_author, after the address gate and before the signature.
        guard authorV != nil else {
            return (try? errorResponse(requestID: reqID, status: 401, code: "authentication_failed")) ?? fallbackError()
        }

        // Any other path requires auth (§4.2): reject missing author/capability 403.
        // §5.2 verify_request.
        let routed = await verifyRequestRouted(env)
        switch routed.verdict {
        case .authDeny:
            return (try? errorResponse(requestID: reqID, status: 401, code: "authentication_failed")) ?? fallbackError()
        case .unresolvableGrantee:
            return (try? errorResponse(requestID: reqID, status: 401, code: "unresolvable_grantee")) ?? fallbackError()
        case .authzDeny(let code):
            return (try? errorResponse(requestID: reqID, status: 403, code: code)) ?? fallbackError()
        case .chainTooDeep:
            return (try? errorResponse(requestID: reqID, status: 400, code: "chain_depth_exceeded")) ?? fallbackError()
        case .unsupportedFormat:
            return (try? errorResponse(requestID: reqID, status: 400, code: "unsupported_content_hash_format")) ?? fallbackError()
        case .unsupportedKeyType:
            return (try? errorResponse(requestID: reqID, status: 400, code: "unsupported_key_type")) ?? fallbackError()
        case .allow:
            break
        }

        // D8 (rev-11 M1 round): NOTHING carried in `included` is written here. It is the
        // request's view, for this dispatch only. (BEFORE: `ingestSignatures` stored every
        // carried signature and its signer's `system/peer`, and bound the signature at its
        // slot — a durable write no token authorized.) The one exception, tree:put binding
        // the verified signatures carried over the entity it binds, is in the tree handler.

        // (The §1.4 address gate that used to sit here has moved ABOVE the verdict —
        // §4.7 0.8.2.6 orders it before authentication. Reaching this line at all means
        // canonURI/targetPeer are already computed and local.)

        // RESOURCE ADMISSION (F128 / CORE-TREE-PATH-FLEX-1, amendment DRAFT 2 Part C): after the
        // chain, before handler resolution and before scope. A resource entry that, normalized,
        // breaks §1.4's path rules or canonicalizes to `neverMatch` (`./`, `../`, `*/…`) —
        // `resourceAdmissible`, 0.8.3.29 F157 / D-15 / D-16 / F164 — is `400 invalid_path`: a fault in the
        // caller's own bytes, the same answer for every caller, whatever it holds and whether or
        // not a handler exists. BEFORE: the target reached `check_resource_scope`, which matched
        // nothing — `403 capability_denied` at a handler, `404` at no handler.
        let resourceTarget = Capability.ResourceTarget.from(root.data.mapValue("resource"))
        if let rt = resourceTarget, !Peer.resourceAdmissible(rt, localPeerID: localPeerID) {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_path")) ?? fallbackError()
        }

        // HANDLER RESOLUTION (§6.6 longest-prefix tree walk) — before scope, validity and
        // revocation (§5.2's order as amended by F128): `check_permission` takes the resolved
        // handler as input. BEFORE: an expired or revoked capability was answered 403 ahead of
        // the 404 at a path with no handler.
        guard let resolved = await resolveHandler(canonURI) else {
            return (try? errorResponse(requestID: reqID, status: 404, code: "handler_not_found")) ?? fallbackError()
        }

        // check_permission (§5.2) — handler + operation + peer + resource. The
        // handler pattern is the relative form ("system/tree") used in grants.
        //
        // THE CAPABILITY CHECKED HERE IS THE ONE verifyRequest RESOLVED — from `included`,
        // the only route (§5.8 / S-10; the store route was removed 2026-10-12). History: on
        // 2026-10-01 this line read `included` and ran the check `if let cap`, while
        // verifyRequest also accepted a store-held token, so that token SKIPPED
        // check_permission (a `public/*` capability read `private/secret`, 200). Fail closed
        // if nothing resolves. StoreHeldCapabilityTests is the gate.
        let capHash = root.data.bytesAt("capability") ?? []
        guard let cap = env.included(capHash) else {
            return (try? errorResponse(requestID: reqID, status: 403, code: "capability_denied")) ?? fallbackError()
        }
        let caller: Entity? = cap
        let handlerPatternRel = patternRelative(resolved.pattern)
        // Every request — `revoke` included — is check_permission's (landed §6.2
        // *Authorization on `revoke`*: "no carve-out, no granter-identity check"). The
        // case-(b) route that skipped this for a target-carried revoke is DELETED (rev-11
        // M1 round, D2). A holder revoking its own token with that token is authorized iff
        // the token covers `system/capability:revoke` on it — the ordinary check, here.
        //
        // The granter frame (§5.5a) is resolved through the REQUEST'S VIEW (D8), and a
        // granter that does not resolve is a REFUSAL — never the local frame by default.
        // BEFORE (2026-10-11): `granterPeerID(of:)` read the CONTENT STORE only and fell
        // back to `?? localPeerID`; with carriage no longer persisted, a delegated
        // capability's bare `*` would have read as THIS peer's namespace (fail open).
        guard let granterFrame = granterFrame(of: cap, view: routed.view) else {
            return (try? errorResponse(requestID: reqID, status: 403, code: "capability_denied")) ?? fallbackError()
        }
        // S-13 (rev 4): the target handler's declared constraint keys, read from its
        // stored `system/handler` entity (`constraint_keys`, absent = none). Built-in
        // handlers are installed without the field, so they declare none.
        let declared = Set((await store.getAt(path: resolved.pattern))?.data
            .arrayAt("constraint_keys")?.compactMap { $0.textValue } ?? [])
        // -G G4: the verdict AND the entry it matched, from one function (the first entry, in
        // `grants` order, passing every test); the entry rides in the context below.
        let matched = Capability.matchedGrant(
            operation: operation, handlerPattern: handlerPatternRel, targetPeer: targetPeer,
            resourceTarget: resourceTarget, grants: Capability.grants(of: cap),
            localPeerID: localPeerID, granterFrame: granterFrame, declaredConstraintKeys: declared)
        if matched == nil {
            return (try? errorResponse(requestID: reqID, status: 403, code: "capability_denied")) ?? fallbackError()
        }
        // S-5's pinned order, rest of it: chain (above), scope (just above), validity (S-6 /
        // S-8, 403 capability_expired / capability_not_yet_valid), then revocation of every
        // link (403 capability_revoked), then the issuance record (§5.2 step 4b, 0.8.3.34:
        // 403 capability_denied).
        if let r = routed.deferred.refusal {
            return (try? errorResponse(requestID: reqID, status: r.status, code: r.code)) ?? fallbackError()
        }

        // §6.5/§6.8 (0.8.3.13) — THE HANDLER'S OWN GRANT IS VALIDATED HERE: AFTER
        // check_permission, so a caller check_permission refuses gets one answer whatever
        // the grant's state, and BEFORE the handler step, for every handler — language-
        // native or not: "a missing grant is never passed over" (§9.1). Absent or invalid
        // (granter, signature, temporal) is 403 `permission_denied`, the code §3.3 gives
        // a failure where no coverage check ran — never a fallback to the caller's
        // capability. A request failing both the grant and the body is therefore
        // `permission_denied`, never 501. This peer did no validation at all until
        // 2026-10-01; the grant's signature was already bound by `installHandler` and
        // `registerHandler`, so landing it refused nothing that was valid.
        // A grant minted at a caller's request is read with its `parent` link's validity and
        // revocation (§6.2 0.8.3.26, *Mints at a caller's request* rule 3); that link failing
        // is a check the grant fails, so it too is `permission_denied` (§6.8 0.8.3.26).
        // B-2 / K8: a compiled handler with an empty grant scope and NOTHING at its grant path —
        // whoever wrote it (§6.5 item 2's exception is keyed on the handler's own fields) — holds
        // NO grant; that absence is accepted for it alone and admits NOTHING — an EMPTY serve bound (never nil-as-
        // unbounded) and `handlerGrant: nil`, which every sub-dispatch and own write refuses.
        let ownGrant = await validateOwnGrant(pattern: handlerPatternRel)
        let grantless = ownGrant == nil ? await isNoGrantScopeHandler(pattern: handlerPatternRel) : false
        if ownGrant == nil && !grantless {
            return (try? errorResponse(requestID: reqID, status: 403, code: "permission_denied")) ?? fallbackError()
        }
        // core 0.8.4.13 -J (§6.1 entity-native dispatch step 2, §6.8 item 1): an entity-native
        // handler runs ONLY the expression `register` recorded. After the grant check (step 1):
        // a binding at `expression_path` whose hash is not the handler's recorded `expression`,
        // or a binding where `register` recorded none, is `403 permission_denied`, and the
        // evaluator is not invoked — the code did not come through `register`, and the grant is
        // evidence only for code that did. An UNBOUND `expression_path` is §6.1's *No runnable
        // body*, `501` below, unchanged. (This peer has no evaluator, so a binding that matches
        // reaches the same `501`.)
        if case .refuse = await expressionAdmission(pattern: resolved.pattern) {
            return (try? errorResponse(requestID: reqID, status: 403, code: "permission_denied")) ?? fallbackError()
        }

        // §6.3 serve_bound (0.8.3.2), carried in the context beside the caller's
        // capability: row 1's ceiling for every caller-serving path check the handler
        // makes. The own-grant fallback is the grant just VALIDATED.
        // A grantless handler's serve bound is its `max_scope` when declared and otherwise admits
        // nothing (§6.8 item 1, 0.8.3.27): `serveBound` with no grant answers exactly that (`nil`
        // → the empty bound). BEFORE (M1 alignment A3): always `[]`, which was right only while
        // no grantless handler declared `max_scope` — `system/tree` now is one.
        let bound: [Capability.GrantEntry]? = grantless
            ? (await serveBound(pattern: resolved.pattern, handlerGrant: nil) ?? [])
            : await serveBound(pattern: resolved.pattern, handlerGrant: ownGrant)

        // OPERATION-EXISTENCE (§6.5, §6.2), the last refusal before the handler: the resolved
        // handler does not implement the operation, or has no runnable body → 501
        // unsupported_operation. (`implementsOperation` is the table; `ImplementedOperationsTests`
        // holds it to every handler's own switch.) 0.8.3.40 removed the `once` step that followed
        // it: a request carrying `once` is served as if it were absent. BEFORE (until
        // 2026-12-01): `once: true` was 501 once_unsupported here.
        // K8: a body is bound only to a handler entity this peer installed (`bodyBound`); any
        // other — tree-written at an `app/` path or at a pattern this peer has a body for — has
        // no runnable body (§6.1) → 501, here, after check_permission and grant validation.
        if !(await bodyBound(pattern: handlerPatternRel))
            || !Peer.implementsOperation(pattern: handlerPatternRel, operation: operation) {
            return (try? errorResponse(requestID: reqID, status: 501, code: "unsupported_operation")) ?? fallbackError()
        }

        // Build context + dispatch to the resolved handler body.
        let ctx = HandlerContext(
            execute: root, included: env.included, pattern: handlerPatternRel, suffix: resolved.suffix,
            resourceTarget: resourceTarget, callerIdentityHash: root.data.bytesAt("author"),
            callerCapability: caller, handlerGrant: ownGrant, serveBound: bound, callerFrame: granterFrame,
            outbound: outbound, sessionPeerID: sess.remotePeerID, matchedGrant: matched,
            sessionSecure: sess.channel.secure)
        return await invokeHandler(pattern: handlerPatternRel, operation: operation, requestID: reqID, ctx: ctx)
    }

    /// §6.8's dispatch-time handler-grant validation (0.8.3.13 order: after
    /// check_permission, before the handler step): PRESENCE at
    /// `system/capability/grants/{pattern}` · AUTHORITY (`granter` == the local identity
    /// hash) · SIGNATURE (the `system/signature/{hex(grant hash)}` binding names the grant
    /// and the local signer, and its bytes verify against the local key) · TEMPORAL
    /// validity (CAP-6a representability first, then `not_before` / `expires_at`).
    ///
    /// For a grant minted at a CALLER's request — the one that carries `parent` (§6.2
    /// 0.8.3.26, *Mints at a caller's request* rule 3) — "checks that link's validity and
    /// revocation (§5.1, §5.5)": §5.5's validity predicate over the grant and its parent
    /// link, then `is_revoked` over the grant, which walks `parent` through durable state
    /// (`register` persisted it) and reads an unresolvable link as revoked. NO §5.5 chain
    /// linkage is run across `parent` ("`parent` here is not a §5.5 chain link"): the
    /// grant's granter is this peer and the parent's grantee is the registrant.
    ///
    /// "A grant that fails any check is treated identically to a missing grant" (§6.8
    /// 0.8.3.26) — `nil`, which dispatch answers 403 `permission_denied`, the parent link's
    /// failure included.
    func validateOwnGrant(pattern: String) async -> Entity? {
        let local = identity.identityHash
        guard let g = await store.getAt(path: Capability.grantPath(localPeerID: localPeerID, pattern: pattern)),
              g.type == "system/capability/token", let gh = g.contentHash else { return nil }
        guard let granter = g.data.bytesAt("granter"), granter.elementsEqual(local) else { return nil }
        // §3.5's read recipe at the local pointer for the grant, made HERE and failing closed
        // (post-0.8.3.30 C DRAFT 5 §2 items 2 and 5a): the `signature` bytes of the entity there
        // must verify over THIS GRANT's hash under the local key — no field of the entity is
        // compared (a genuine local signature over some OTHER entity fails the math over the
        // grant; a relabel of the genuine one IS the peer's signature). Nothing guards the pointer
        // itself any more: a party granted a write there can replace the signature, and the
        // handler then fails closed here; it cannot make a grant verify that the peer did not sign.
        guard await store.signatureFoundAtPointer(signer: identity.peerEntity.entity, target: gh) else { return nil }
        guard Capability.temporalFieldsRepresentable(g) else { return nil }
        let now = nowMillis()
        switch Peer.mintedUnder(g) {  // B C-10: S-15 rule 3's link
        case .undecodable:
            return nil   // A2: present and not bytes — does not decode, refused
        case .link(let parentHash):
            // -F F6: the one stored-authority predicate `entryIsLive` also calls.
            guard await storedAuthorityHolds(g, mintedUnder: parentHash, now: now) else { return nil }
            return g
        case .absent:
            break
        }
        // §6.8 item 4 read through §5.5 *Validity*: the peer's own grant is a capability, so its
        // four tests, the `created_at` test first, with the skew S (K-08l-1, core 0.8.4.11).
        // BEFORE (until 2026-12-08): `now < not_before` or `expires_at < now` refused — no skew,
        // no empty-interval test, no `created_at` test.
        guard Capability.storedEntryValidity(g, now: now) == .valid else { return nil }
        return g
    }

    /// How a stored entry's `minted_under` reads — THE one reading every reader of it shares
    /// (`validateOwnGrant`, `entryIsLive`, `issuedRootsFor`). M1 alignment A2 (2026-12-07):
    /// `-F` §11.3 — *"An entry that does not decode, or whose chain does not resolve, still
    /// fails the naming closed"* — with F6's one predicate: a `minted_under` that is PRESENT
    /// and not a byte string (text, integer, map, `null`, …) is an entry that does not decode
    /// — the handler-grant and policy readers REFUSE it and the withdrawal naming reports it
    /// UNJUDGED (-F F14; it ERRORED until 2026-12-07). Only
    /// the key's absence is absent. BEFORE: every reader asked `bytesAt("minted_under")`,
    /// which answers `nil` for a non-bytes value, so such an entry read as the peer's OWN
    /// (no link to check): a stored grant was admitted and a policy entry lived on its own
    /// `expires_at`, and the naming skipped it.
    ///
    /// K5 (2026-12-07, §1.3: *a present `null` on an optional field is equivalent to absent*;
    /// `-F` §12.3: *"`minted_under: null` is absent, not an entry that does not decode"*): a
    /// `minted_under` of `null` reads `.absent`, at every reader of this function (both stored
    /// readers and the naming) — and `carriesMintedUnder`, the presented chain's test, agrees.
    /// Non-bytes, NON-null values still do not decode. BEFORE (A2 → 2026-12-07): `null` was
    /// `.undecodable` — a stored grant refused, a policy entry dead, the naming errored.
    enum MintedUnderRead { case absent, link([UInt8]), undecodable }

    nonisolated static func mintedUnder(_ e: Entity) -> MintedUnderRead {
        guard let v = e.data.mapValue("minted_under") else { return .absent }
        if case .null = v { return .absent }   // K5: §1.3, null is absent
        if case let .bytes(b) = v { return .link(b) }
        return .undecodable
    }

    /// §5.2 step 3's "a presented capability that carries `minted_under`" (B C-10), read as
    /// `mintedUnder` reads it: carried iff present and not `null` (K5, §1.3). A non-null value of
    /// any type is carried (and refused). BEFORE (until 2026-12-07): any present value, `null`
    /// included, was "carried", so a link with `minted_under: null` was refused 403.
    nonisolated static func carriesMintedUnder(_ e: Entity) -> Bool {
        if case .absent = mintedUnder(e) { return false }
        return true
    }

    /// -F F6 (core -F §10.1; §5.1 *A stored entry carrying `minted_under` does not read its
    /// root's record*, and §6.8 item 5 as amended): THE predicate over a piece of stored
    /// authority this peer minted at a caller's request — a handler grant `register` stored
    /// (`validateOwnGrant`) and a policy entry `configure` wrote (`entryIsLive`, read at
    /// `authenticate`, `renew` and `request`). ONE function, so the two readers cannot disagree.
    ///
    /// The entry's own validity (§5.5's four tests, `Capability.storedEntryValidity`: a token
    /// entry is a capability, `created_at` test first; a policy entry has only `expires_at`) and
    /// its own marker, then `mintedUnderHolds` over the chain it rests on.
    /// BEFORE (until 2026-12-08, K-08l-1): a token entry's start was its `not_before` only ("the
    /// START … is carried by the link it was minted under, not by the mint instant") and its
    /// `created_at` was never tested, so a future-dated entry with a past `not_before` held.
    func storedAuthorityHolds(_ e: Entity, mintedUnder head: [UInt8], now: UInt64) async -> Bool {
        guard Capability.storedEntryValidity(e, now: now) == .valid else { return false }
        // The entry's own marker, then the chain it was minted under: `minted_under` is not a
        // §5.5 link, so `is_revoked` does not walk across it on its own.
        if let h = e.contentHash, await revocationMarkerExists(h) { return false }
        return await mintedUnderHolds(head, now: now)
    }

    /// The chain a grant (or a policy entry) was minted under, as THIS peer persisted it at the
    /// mint (`persistAuthority`; -41-B G7: stored authority is what the handler kept, not a
    /// request), re-read for the facts that can change after the mint — that it is still HELD
    /// (every link resolves in the store), every link's VALIDITY interval, and every link's
    /// REVOCATION (§5.1 `is_revoked`). Signatures and linkage were verified when it was persisted
    /// and cannot change (every link is named by its content hash). Any failure: the stored
    /// authority is refused (a handler grant fails dispatch-time validation, 403
    /// permission_denied; a policy entry still matches and grants nothing).
    ///
    /// -F F6: the ROOT's issuance record is NOT read here (§5.1). A dropped record ends the root
    /// when it is presented (§5.2 step 4b, 403 capability_denied), and nothing built under it; a
    /// `revoke` of the root ends both (its marker, read by `isRevoked` below).
    /// BEFORE (2026-12-01 to 2026-12-07): -41-C F9 (§6.8 item 5's "the root's issuance record")
    /// — the root's record was re-read here, so a dropped record ended every handler built under
    /// that root, while `entryIsLive` read no record: the two readers disagreed. Before
    /// 2026-12-01 only the named link's validity and the chain's markers were read.
    ///
    /// OURS, decided 2026-12-21 (F370's reading, at rule 3): the read follows `minted_under` at
    /// EVERY hop. A link of the kept chain that itself carries `minted_under` (a handler's grant,
    /// when its handler minted on its own behalf) is read the same way, so revoking the caller's
    /// token ends every grant built under it, however many own-behalf hops down. BEFORE (until
    /// 2026-12-21): `parent` links only; a grant two own-behalf hops below a revoked C stayed
    /// live. PLANT P-V-HOP (drop the `minted_under` hop) -> M1NTests "N V" H2 and H3 rows red.
    func mintedUnderHolds(_ head: [UInt8], now: UInt64, depth: Int = 0) async -> Bool {
        guard depth <= 64, let first = await store.getByHash(head) else { return false }
        var current = first
        for _ in 0...64 {
            // core -H H1 at stored authority (§6.5, H-3): every link of the persisted chain is a
            // `system/capability/token`, or the stored authority is refused (a handler grant fails
            // dispatch-time validation, 403 permission_denied; a policy entry grants nothing) —
            // first, before any other test of the link. BEFORE (until 2026-12-07): no link's type
            // was read here.
            guard Capability.isCapabilityToken(current) else { return false }
            // §5.5's four tests at every link, the root included (`linkValidity` carries the
            // `created_at` test since K-08l-1, 2026-12-08; BEFORE: the interval only).
            guard Capability.linkValidity(current, now: now) == .valid else { return false }
            switch Peer.mintedUnder(current) {
            case .undecodable: return false
            case .link(let mu): guard await mintedUnderHolds(mu, now: now, depth: depth + 1) else { return false }
            case .absent: break
            }
            guard let ph = current.data.bytesAt("parent") else {
                return !(await isRevoked(cap: first, capHash: head, snapshot: [:]))
            }
            guard let next = await store.getByHash(ph) else { return false }
            current = next
        }
        return false   // past the depth bound: fail closed
    }

    // MARK: - -F F3: every root issued to an identity

    /// -F F14 (Amendment 5 §14.1): one entry of stored authority — or one issuance record — the
    /// naming could not judge: its path, and why.
    struct UnjudgedEntry: Equatable, CustomStringConvertible {
        let path: String
        let reason: String
        var description: String { path + ": " + reason }
    }

    /// -F F14 (Amendment 5 §14.1): WHAT THE NAMING JUDGED. `roots` is every root it could judge
    /// that is the identity's and unrevoked; `unjudged` is every stored entry or record it could
    /// not judge. It is COMPLETE iff `unjudged` is empty, and a withdrawal is not complete while it
    /// is not: *"the naming names every root it can judge and reports that it is incomplete"*.
    /// No caller reads `roots` as the whole answer without reading `complete`.
    /// BEFORE (until 2026-12-07): the naming answered `[Entity]` and THREW `IssuedRootsError` on
    /// the first entry it could not judge (F9's *"fails the naming closed"*, §11.3), naming nothing
    /// — so one undecodable entity at an authority home blocked every withdrawal at the peer.
    struct IssuedRoots {
        let roots: [Entity]
        let unjudged: [UnjudgedEntry]
        var complete: Bool { unjudged.isEmpty }
    }

    /// -F F3 (§6.2 *Withdrawal reaches live connections*, `[MUST]` to be able to, SHOULD expose),
    /// widened by Amendment 1 (§10.2), Amendment 3 (§12.1 F10, §12.2 F11) and Amendment 5 (§14.1
    /// F14, §14.2 F15): every UNREVOKED root, expired or not, whose grantee is `identityHash` and
    /// which this peer holds —
    ///
    ///  (a) through its ISSUANCE RECORD: the tokens `authenticate` and `renew` delivered and those
    ///      `request` minted alike, since every root is recorded at mint (§5.1) and a mint revokes
    ///      nothing (§4.2, F1); and
    ///  (b) as the root of a chain a piece of STORED AUTHORITY persisted (§6.2 *Mints at a caller's
    ///      request* rule 3; §6.5): every handler grant under `system/capability/grants/` and every
    ///      policy entry under `system/capability/policy/`, walked from `minted_under`, then each
    ///      link's own `parent`, to the link with neither. Under F6 such an entry outlives its
    ///      root's record, so without (b) a withdrawal could not name the root it rests on.
    ///      F14 (§14.1, F11's parenthesis as replaced: *"the authority this peer stores: an entry a
    ///      reader at this peer honors by its `minted_under` … An entity elsewhere that carries a
    ///      field of that name is not authority, and the naming does not read it"*): those two
    ///      homes, IN THIS PEER'S OWN NAMESPACE, are every home on this peer — the readers that
    ///      honor `minted_under` are `validateOwnGrant` (dispatch, §6.8 item 5) and `entryIsLive`
    ///      (the mints), and this peer hosts no extension that stores authority for later. No
    ///      `app/` path, no other namespace and no other `system/` subtree is read.
    ///
    /// Deduplicated by root hash. A complete withdrawal is the policy write, then `revoke` of
    /// every root this names, and it is complete only when `complete` is true.
    ///
    /// -F F14 (§14.1, F9's last sentence as replaced): AN ENTRY IT CANNOT JUDGE DOES NOT STOP IT. Every
    /// root it can judge is named, and each of these is listed in `unjudged` (the naming is then
    /// incomplete), never skipped silently and never a reason to name nothing:
    ///  * an issuance record whose bound entity is not held, or that binds another root than the
    ///    one its path names;
    ///  * a stored entry whose bound entity this peer does not hold (F15, §14.2);
    ///  * a stored entry that does not decode at its home — a handler grant that is not exactly a
    ///    `system/capability/token` or whose `data` is not a map (F-14 (d), 0.8.4.10), a policy
    ///    entry `policyEntryDecodes` refuses (F12) — or whose
    ///    `minted_under` is present, not `null` and not bytes (A2; `null` is absent, K5);
    ///  * a persisted chain that does not resolve, or runs past the depth bound (a cycle does);
    ///  * a root, through a record or a chain, that names no grantee.
    /// An entry that does not decode at its home but whose `minted_under` is bytes is still walked,
    /// and the root it reaches is judged (keystone's reading — see the report): naming that root
    /// ends only authority the withdrawal is meant to end.
    /// No issuer check (§5.5 *Root trust* admitted every stored root when it was persisted). No
    /// clock is read (F10, `rootNamed`).
    ///
    /// -F F9 (Amendment 2 §11.3): THE NAMING READS NO READER'S VERDICT. A stored entry counts
    /// "whatever the state of that chain's other links": it is walked to its root whether or not
    /// `storedAuthorityHolds` refuses it now (an interior link revoked, expired or not yet valid),
    /// and the only filter is on the ROOT (grantee, unrevoked — `rootNamed`; F10). A
    /// refusal is a reading against one clock; a second filter on the links between would let
    /// two peers return two lists for one store. BEFORE (2026-12-07, Amendment 1 build): an
    /// entry `storedAuthorityHolds` refused was SKIPPED.
    /// BEFORE (until 2026-12-07, F14): every entry it could not judge THREW and the naming named
    /// nothing; a policy path bound to a hash this peer does not hold threw as "unreadable".
    func issuedRootsFor(_ identityHash: [UInt8], now: UInt64) async -> IssuedRoots {
        var roots: [Entity] = []
        var seen = Set<HashKey>()
        var unjudged: [UnjudgedEntry] = []
        // (a) the issuance records.
        let issued = "/" + identity.peerID + "/system/capability/issued/"
        for e in await store.listing(prefix: issued) {
            guard let bound = e.hash else { continue }
            let path = issued + e.segment
            guard let rec = await store.getAt(path: path) else {
                unjudged.append(UnjudgedEntry(path: path, reason: "the record's bound entity is not held"))
                continue
            }
            guard Hex.encode(bound) == e.segment, rec.contentHash.map({ $0.elementsEqual(bound) }) ?? true else {
                unjudged.append(UnjudgedEntry(path: path, reason: "the record binds another root"))
                continue
            }
            switch await rootNamed(rec, bound, for: identityHash, now: now) {
            case .named: if seen.insert(HashKey(bound)).inserted { roots.append(rec) }
            case .notNamed: break
            case .unjudged(let why): unjudged.append(UnjudgedEntry(path: path, reason: why))
            }
        }
        // (b) the stored authority carrying `minted_under`, and the chains it persisted.
        let base = "/" + identity.peerID + "/system/capability/"
        // The hop the readers follow, and only it: `validateOwnGrant` and `entryIsLive` read
        // `minted_under` alone, so a root reached through a legacy `parent` is one a `revoke`
        // would not end there, and naming it would claim a withdrawal that is not.
        for (home, isPolicy) in [(base + "grants/", false), (base + "policy/", true)] {
            for at in await boundPaths(under: home) {
                guard let e = await store.getAt(path: at) else {
                    // F15 (§14.2): bound, and this peer does not hold the entity its hash names.
                    unjudged.append(UnjudgedEntry(path: at, reason: "the bound entity is not held"))
                    continue
                }
                // F-14 (d) (core 0.8.4.10 §6.2: "one that does not decode (its `data` not a map
                // included)"): a handler grant decodes iff it is a `system/capability/token` whose
                // `data` is a map (`minted_under` is judged below, by `mintedUnder`). The policy home's
                // decoder already requires `grants`, so a map.
                // BEFORE (until 2026-12-08): the grants home read the TYPE only
                // (`Capability.isCapabilityToken(e)`), so a token whose data is an integer, text or
                // array was an own-act root — not listed, and the naming reported itself complete.
                let decodes: Bool
                if isPolicy {
                    decodes = Peer.policyEntryDecodes(e)
                } else if case .map = e.data {
                    decodes = Capability.isCapabilityToken(e)
                } else {
                    decodes = false
                }
                let head: [UInt8]
                switch Peer.mintedUnder(e) {
                case .absent:
                    // Not minted at a caller's request: rests on no remote's root. One that does not
                    // decode cannot be known to be that.
                    if !decodes { unjudged.append(UnjudgedEntry(path: at, reason: "the entry does not decode")) }
                    continue
                case .undecodable:
                    unjudged.append(UnjudgedEntry(path: at, reason: "the entry's minted_under does not decode"))
                    continue
                case .link(let h):
                    if !decodes { unjudged.append(UnjudgedEntry(path: at, reason: "the entry does not decode")) }
                    head = h
                }
                // -F F9: no `storedAuthorityHolds` gate here — see the doc comment.
                var h = head
                var reached: Entity? = nil
                var why = "the chain runs past the depth bound"
                for _ in 0...64 {
                    guard let link = await store.getByHash(h) else { why = "the chain does not resolve"; break }
                    guard let ph = link.data.bytesAt("parent") else { reached = link; break }
                    h = ph
                }
                guard let root = reached else {
                    unjudged.append(UnjudgedEntry(path: at, reason: why))
                    continue
                }
                switch await rootNamed(root, h, for: identityHash, now: now) {
                case .named: if seen.insert(HashKey(h)).inserted { roots.append(root) }
                case .notNamed: break
                case .unjudged(let why): unjudged.append(UnjudgedEntry(path: at, reason: why))
                }
            }
        }
        return IssuedRoots(roots: roots, unjudged: unjudged)
    }

    /// F3's verdict on one root (F14: three-valued, so a root that cannot be judged is reported,
    /// never thrown).
    enum RootJudgement { case named, notNamed, unjudged(String) }

    /// F3's test of one root: its grantee is `identityHash` and it is unrevoked. A root that names
    /// no grantee cannot be judged (F14: `unjudged`, never a skip).
    ///
    /// -F F10 (Amendment 3 §12.1): THE NAMING READS NO CLOCK. Every UNREVOKED root is named,
    /// expired or not — an expiry read at the naming is a reading against one clock, and a clock
    /// that steps back makes an unnamed expired root valid again after a complete withdrawal. A
    /// peer does not drop a marker while anything it ends is held (§5.1, -F §13 F-13); it is the
    /// one filter. (`now` is still taken: nothing here reads it.)
    /// BEFORE (until 2026-12-07): a root at or past `expires_at + S` was not named; a root with no
    /// grantee threw.
    private func rootNamed(_ root: Entity, _ h: [UInt8], for identityHash: [UInt8], now: UInt64) async -> RootJudgement {
        guard let grantee = root.data.bytesAt("grantee") else { return .unjudged("the root names no grantee") }
        guard grantee.elementsEqual(identityHash) else { return .notNamed }
        return await revocationMarkerExists(h) ? .notNamed : .named
    }

    /// Every bound path at or below `prefix` (a directory), depth-first.
    func boundPaths(under prefix: String) async -> [String] {
        var out: [String] = []
        var pending = [prefix]
        while let dir = pending.popLast() {
            for e in await store.listing(prefix: dir) {
                if e.hash != nil { out.append(dir + e.segment) }
                if e.hasChildren { pending.append(dir + e.segment + "/") }
            }
        }
        return out
    }

    /// Row 2 (§6.8) for a built-in's OWN write: `system/tree:put` on `path` (canonical) under
    /// the executing handler's own grant (rev-14 M1 round, B1) — the grant dispatch validated,
    /// or, for an internal context that never passed dispatch, the stored grant validated
    /// here. A valid grant that does not cover the write is 403 `capability_denied` (landed
    /// §3.3: a coverage check ran); no valid grant fails closed.
    func ownGrantPermits(_ ctx: HandlerContext, paths: [String]) async -> Bool {
        var grant = ctx.handlerGrant
        if grant == nil { grant = await validateOwnGrant(pattern: ctx.pattern) }
        guard let g = grant else { return false }
        let gs = Capability.authorityGrants(g)
        return paths.allSatisfy {
            Capability.checkPathPermission(operation: "put", path: $0, handlerPattern: "system/tree",
                                           grants: gs, localPeerID: localPeerID)
        }
    }

    /// §6.3 `serve_bound` for the handler at `pattern`, given its own grant.
    ///
    /// `pattern` is accepted ABSOLUTE or PEER-RELATIVE. The tree walk answers the
    /// absolute form (`/{peer}/system/tree`) and the handler entity's key is built from
    /// the relative one; concatenating the wrong spelling misses the handler entity,
    /// the declared `max_scope` is silently skipped, and the own grant answers instead —
    /// so the bound "works" for the wrong reason. (Found by a plant on the go vanguard,
    /// carried here and gated by `ServeBoundTests`.)
    func serveBound(pattern: String, handlerGrant: Entity?) async -> [Capability.GrantEntry]? {
        let prefix = "/" + localPeerID + "/"
        let rel = pattern.hasPrefix(prefix) ? String(pattern.dropFirst(prefix.count)) : pattern
        let handler = await store.getAt(path: prefix + rel)
        return Capability.serveBound(handler: handler, handlerGrant: handlerGrant)
    }

    // MARK: - verify_request (§5.2)

    /// What `verify_request` decided but S-5's pinned order applies LATER: "chain → scope
    /// → validity → revocation of every link and key". The chain step's structural
    /// refusals are final in `verifyRequestRouted`; these wait for dispatch's scope check
    /// (`check_permission`), so an out-of-scope AND revoked capability answers
    /// `capability_denied`, and an expired AND revoked one `capability_expired`.
    struct Deferred: Sendable, Equatable {
        /// S-8 on the chain's links (S-6's two codes; G-2's future-dated link included).
        var validity: Capability.Validity = .valid
        /// S-7: a marker on any link of the chain (or a link that does not resolve).
        var revoked = false
        /// §5.2 step 4b (0.8.3.34): the chain's root is this peer's and it holds no issuance
        /// record of it (§5.1) → `403 capability_denied`, emitted after the three above.
        /// BEFORE (2026-11-19 → 11-26, -K DRAFT 2): read at root trust, answered at once.
        var noRecord = false

        /// The refusal, in S-5's order (validity, then revocation), then §5.2 step 4b.
        var refusal: (status: UInt64, code: String)? {
            if let c = validity.code { return (403, c) }
            if revoked { return (403, "capability_revoked") }
            if noRecord { return (403, "capability_denied") }
            return nil
        }
    }

    struct Routed {
        let verdict: Verdict
        let deferred: Deferred
        /// The request's VIEW (D8): `included` plus what this peer already holds for the
        /// chain it walked. Every later reader of a carried entity resolves through this.
        let view: [HashKey: Entity]
    }

    /// `verifyRequestRouted` folded to one verdict (no scope step in between).
    func verifyRequest(_ env: Envelope) async -> Verdict {
        let r = await verifyRequestRouted(env)
        guard r.verdict == .allow else { return r.verdict }
        if let (_, code) = r.deferred.refusal { return .authzDeny(code: code) }
        return .allow
    }

    func verifyRequestRouted(_ env: Envelope) async -> Routed {
        var deferred = Deferred()
        var view = env.included
        let v = await verifyRequestBody(env, deferred: &deferred, view: &view)
        return Routed(verdict: v, deferred: deferred, view: view)
    }

    private func verifyRequestBody(_ env: Envelope, deferred: inout Deferred,
                                   view: inout [HashKey: Entity]) async -> Verdict {
        let execute = env.root
        // 1. content hash check.
        guard let claimedHash = execute.contentHash,
              let recomputed = try? Entity(type: execute.type, data: execute.data).computeContentHash(),
              recomputed.elementsEqual(claimedHash) else {
            return .authzDeny(code: "capability_denied")  // tampered envelope (§5.2 step 1)
        }
        // 2. signature (authentication-class).
        guard let author = execute.data.bytesAt("author") else { return .authDeny }
        // -41-B G4 (DRAFT 5–7): `author` is an address. Under a format this peer does not run it
        // is refused NAMED here, at the signature step that resolves it — never looked up and
        // never read as a miss (§1.2). (One that does not decode is member types' 400, before
        // this.) BEFORE (until 2026-12-01): a lookup miss, 401 authentication_failed.
        if Capability.hashRead(author) == .unrun { return .unsupportedFormat }
        // §5.2 authentication: the author identity MUST travel in `included` (§3.3 —
        // the caller proves who it is on the wire, not by store reference). Absent
        // from included → authentication-class failure (401), not a store fallback.
        guard let authorEntity = env.included(author) else { return .authDeny }
        // core -L (0.8.4.14, §1.5 *Where this binds*, §5.2 step 2): an `author` whose `key_type`
        // this peer does not verify (§7.3) — Reserved and unlisted strings included — is `400
        // unsupported_key_type`, at the signature step, never `401`. BEFORE (until 2026-12-10): no
        // signature verified under it, `401 authentication_failed`.
        // core -C Am. 9 row 69: an author naming no `key_type` STRING is not refused for its key
        // type; it verifies nothing, so its signature fails below (401), never the named 400.
        // BEFORE (until 2026-12-21): an absent key_type was the named 400. PLANT P-69A: drop
        // `Capability.namesKeyType(authorEntity) &&` -> KeyTypeTests row-69 author rows red.
        if Capability.namesKeyType(authorEntity), !Capability.verifiesKeyType(authorEntity.data.textAt("key_type")) {
            return .unsupportedKeyType
        }
        // D-5 (amendment DRAFT 2): ANY signature over the root by `author` that verifies
        // suffices; every other signature over the root is ignored. BEFORE: the FIRST signature
        // over the root in `included`'s (hash-table) order was taken and then required to be the
        // author's and to verify — so one extra signature by anyone answered 401 on some runs.
        // 0.8.3.29 §5.2 step 2: `signature_verifies(execute.content_hash, author, author_entity,
        // included)` (F159/F160 — the one predicate). A candidate whose `signer` is under an
        // unrun format is only COMPARED and dropped, never refused (-41-B G4, §1.2 as amended).
        guard Capability.signatureVerifies(target: claimedHash, signerID: author, signer: authorEntity,
                                           included: env.included) else { return .authDeny }

        // THE AUTHOR'S DEADLINE (carried-request §3, §5.2's new order): `expires_at` is the
        // author's only once the signature says the author wrote it, so it is judged HERE —
        // immediately after the signature, before the chain/capability — by §5.5's one validity
        // predicate: expired at or past `expires_at + S`. `403 request_expired`.
        if let ea = execute.data.uintAt("expires_at"), Peer.requestExpired(ea, now: nowMillis()) {
            return .authzDeny(code: "request_expired")
        }

        // 3. capability (authorization-class). `revoke` takes this path like every other
        // operation (landed §6.2: no carve-out) — the case-(b) predicate is deleted (D2).
        guard let capHash = execute.data.bytesAt("capability") else { return .authzDeny(code: "capability_denied") }
        // -41-B G4: `capability` is an address; an unrun format is refused named, not looked up.
        if Capability.hashRead(capHash) == .unrun { return .unsupportedFormat }
        // The presented capability comes from `included` ONLY (landed §5.8: "the **entire
        // chain** MUST be in the envelope's `included` map"; rev 14 S-10). A failed resolution
        // is a refusal. StoreHeldCapabilityTests gates this.
        guard let cap = env.included(capHash) else { return .authzDeny(code: "capability_denied") }
        // THE LEAF `grantee`'s TESTS, which read only the leaf and run before anything is
        // resolved (-41-C G10/G11 DRAFT 5, with -41-A Z1 and -41-B G4), in this order:
        //   absent, does not decode, or ZERO_HASH (recognized by value, before any format test)
        //     → 401 unresolvable_grantee;
        //   under a format this peer does not run → 400 unsupported_content_hash_format;
        //   otherwise not well-formed (a wrong width) → 401 unresolvable_grantee;
        //   well-formed and ≠ `author` (compared by hash, B5) → 403 capability_denied.
        // BEFORE (until 2026-12-01): one `isWellFormedHash` test (which also admitted `0x01`)
        // answered 401 for every one of the first three.
        guard let leafGrantee = cap.data.bytesAt("grantee") else { return .unresolvableGrantee }
        switch Capability.hashRead(leafGrantee) {
        case .malformed, .zero: return .unresolvableGrantee
        case .unrun: return .unsupportedFormat
        case .wrongWidth: return .unresolvableGrantee
        case .ok: break
        }
        guard leafGrantee.elementsEqual(author) else { return .authzDeny(code: "capability_denied") }
        // COLLECTION, ONCE, over what the request carries (-41-B G7, -41-C G11): too deep →
        // 400 chain_depth_exceeded; a `parent` under an unrun format → 400; unreachable → 403;
        // the first failing link from the leaf decides. Every later read of the chain — the
        // `minted_under` test, the per-link walk, revocation, the root's record — reads THIS
        // collection and the request's `included`, never the store (§6.5, §6.8).
        let chain: [Entity]
        switch Capability.collectCarried(cap, included: env.included) {
        case .tooDeep: return .chainTooDeep
        case .unsupportedFormat: return .unsupportedFormat
        case .unreachable: return .authzDeny(code: "capability_denied")
        case .chain(let c): chain = c
        }
        var carried = env.included
        carried[HashKey(capHash)] = cap
        view = carried
        let resolver: Capability.Resolver = { h in carried[HashKey(h)] }
        // B C-10 (§5.2 step 3, one row in §5.2a): a presented capability that carries
        // `minted_under` — at ANY link of the presented chain — is a grant minted at a caller's
        // request, which is the minting peer's dispatch authority and never presented. Read over
        // the one collection (-41-C G11: after collection). BEFORE (until 2026-12-01): before
        // the depth test, over a snapshot that read the store.
        if chain.contains(where: { Peer.carriesMintedUnder($0) }) {
            return .authzDeny(code: "capability_denied")
        }
        // A K-of-N root counts the constituent signatures that verify (landed §5.5 M4).
        // 0.8.3.34: the issuance record is NOT read at root trust — it is §5.2 step 4b, below.
        // -41-B G7: every link, the `system/peer` of each granter, signer and grantee, and every
        // signature over a link are read from `included` alone (`resolver`, `env.included`): a
        // signature the store holds (a `keep`) and the request does not carry is not presented.
        let outcome = Capability.verifyChainDetailed(
            cap, included: env.included, localPeerID: localPeerID, now: nowMillis(),
            resolve: resolver, granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: carried) })
        // The chain's per-link unresolvable-grantee (§5.5, 401) — the leaf's is the
        // author's own, which did not resolve.
        guard outcome.verdict == .allow else { return outcome.verdict }
        deferred.validity = outcome.validity
        // §5.1 is_revoked (S-7): a marker on ANY link of the collection. The marker reads are the
        // peer's own facts about links the request carried (-41-B G7) and do not move.
        deferred.revoked = await isRevoked(cap: cap, capHash: capHash, snapshot: carried, storeFallback: false)
        // §5.2 step 4b (0.8.3.34): the issuance record of the root, after revocation. Root
        // trust made the root this peer's (a single-sig root it signed, or a K-of-N root it is a
        // signer of), so every root reaching here is one it must hold a record of. (The store's
        // reads cannot fail — in-memory lookups — so this read has no `500` arm.)
        if let rootHash = chain.last?.contentHash {
            deferred.noRecord = !(await holdsIssuanceRecord(rootHash))
        }
        return .allow
    }

    /// §5.1 `is_revoked` as proposal rev 12 S-7 states it: a chain is revoked if ANY
    /// link carries a marker at `system/capability/revocations/{hex}`. A link that does
    /// not resolve (through the request's view, then the store) is revoked — fail closed —
    /// and so is a cycle, and so is a walk that exhausts the depth guard. Markers are the
    /// sole authority: a capability's own storage path is never read. Every link is
    /// checked: there is no `supports_revocation` opt-out, no ancestor short-circuit and
    /// no cache. (Rev-12 M1 round: S-9's `any_key_revoked` term and deny entries are
    /// DELETED — nothing here is decided by whose key a link names.)
    ///
    /// -41-B G7 (DRAFT 6): `is_revoked` walks the links of the chain it is given. For a REQUEST
    /// that is the one collection over `included` (`storeFallback: false`: a link not carried
    /// is not presented, and is revoked — fail closed); for authority a handler STORED
    /// (`validateOwnGrant`, a policy entry's provenance), what the handler persisted, which the
    /// store holds (`storeFallback: true`). The marker reads move nowhere.
    func isRevoked(cap: Entity, capHash: [UInt8], snapshot: [HashKey: Entity],
                   storeFallback: Bool = true) async -> Bool {
        var current = cap
        var currentHash = capHash
        var visited = Set<HashKey>()
        for _ in 0..<256 {
            if !visited.insert(HashKey(currentHash)).inserted { return true }   // cycle
            if await revocationMarkerExists(currentHash) { return true }
            guard let parent = current.data.bytesAt("parent") else { return false }  // root, none revoked
            var parentEntity = snapshot[HashKey(parent)]
            if parentEntity == nil, storeFallback { parentEntity = await store.getByHash(parent) }
            guard let next = parentEntity else { return true }                 // unresolvable link
            current = next
            currentHash = parent
        }
        return true  // depth guard exhausted: fail closed
    }

    /// The S-7 marker path for a token hash under this peer's revocation set.
    nonisolated func revocationMarkerPath(_ h: [UInt8]) -> String {
        "/" + identity.peerID + "/system/capability/revocations/" + Hex.encode(h)
    }

    func revocationMarkerExists(_ h: [UInt8]) async -> Bool {
        await store.isBound(path: revocationMarkerPath(h))
    }

    /// granter peer_id from a snapshot dict (sync; for the §5.5 closures).
    nonisolated func granterPeerIDFrom(_ cap: Entity, snapshot: [HashKey: Entity]) -> String? {
        guard let granterHash = cap.data.bytesAt("granter") else { return nil }
        if granterHash.elementsEqual(identity.identityHash) { return identity.peerID }
        // §7.4 peer_id_of: derived through key_type, nil for a key_type we do not verify.
        if let peer = snapshot[HashKey(granterHash)] { return Capability.peerIDOf(peer) }
        return nil
    }

    // MARK: - Handler resolution (§6.6)

    struct Resolved { let pattern: String; let suffix: String }

    /// §6.6 longest-prefix tree walk: walk path segments down to 1, first
    /// system/handler entity is the longest-prefix match.
    func resolveHandler(_ path: String) async -> Resolved? {
        let segs = path.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        var i = segs.count
        while i >= 2 {  // segs[0] is "" (leading slash), segs[1] is peer
            let prefix = segs[0..<i].joined(separator: "/")
            if let e = await store.getAt(path: prefix), e.type == "system/handler" {
                let suffix = String(path.dropFirst(prefix.count))
                return Resolved(pattern: prefix, suffix: suffix)
            }
            i -= 1
        }
        return nil
    }

    // MARK: - Handler bodies

    /// Operation-existence (§6.2, §6.5): the operations each built-in handler's body implements.
    /// A pattern with no entry has no runnable body here (§6.1: no language-native body bound,
    /// or an `expression_path` this peer cannot evaluate) and implements nothing.
    static let implementedOperations: [String: Set<String>] = [
        "system/tree": ["get", "put"],
        "system/handler": ["register", "unregister"],
        "system/capability": ["request", "delegate", "revoke", "configure"],
        // §3.10 / §9.3: the core does not implement `validate` — it answers 501
        // unsupported_operation here, after check_permission and grant validation (K-08l-1,
        // 2026-12-08). BEFORE: listed, and the body answered `valid: true` checking nothing.
        "system/type": [],
        "system/validate/echo": ["echo"],
        "system/validate/dispatch-outbound": ["dispatch"],
        "system/signature": ["keep"],
    ]

    static func implementsOperation(pattern: String, operation: String) -> Bool {
        implementedOperations[pattern]?.contains(operation) ?? false
    }

    func invokeHandler(pattern: String, operation: String, requestID: String, ctx: HandlerContext) async -> BuiltEntity {
        do {
            switch pattern {
            case "system/tree": return try await treeHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/handler": return try await handlersHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/capability": return try await capabilityHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/type": return try await typeHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/validate/echo": return try await echoHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/validate/dispatch-outbound": return try await dispatchOutboundHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/signature": return try await signatureHandler(operation: operation, requestID: requestID, ctx: ctx)
            default:
                // §6.1 "No runnable body" (0.8.3.6): a handler that resolves but cannot be
                // executed here — no language-native body bound to it; an
                // `expression_path` (this peer has no entity-native evaluator, so every
                // expression is "of a kind this peer cannot evaluate", and one naming no
                // entity lands here too) — answers 501 `unsupported_operation`, after
                // check_permission and the handler-grant validation, and "never
                // `404 handler_not_found`".
                return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
            }
        } catch is IssuanceError {
            // -K K3: a mint whose issuance-record write failed fails `500 storage_error` and
            // delivers nothing (`register`'s handler grant; `request` answers it in place).
            pendingIncluded = []
            return (try? errorResponse(requestID: requestID, status: 500, code: "storage_error")) ?? fallbackError()
        } catch {
            return (try? errorResponse(requestID: requestID, status: 500, code: "internal_error")) ?? fallbackError()
        }
    }

    // MARK: helpers shared with handlers (in PeerHandlers.swift)

    func errorResponse(requestID: String, status: UInt64, code: String, message: String? = nil) throws(CodecError) -> BuiltEntity {
        let err = try Wire.errorEntity(code: code, message: message)
        return try Wire.buildResponse(requestID: requestID, status: status, result: err)
    }

    func okResponse(requestID: String, result: BuiltEntity) throws(CodecError) -> BuiltEntity {
        try Wire.buildResponse(requestID: requestID, status: 200, result: result)
    }

    /// -K K7 (§6.10 as amended): a write whose binding committed and a registered Phase 1
    /// consumer then halted answers `207` (§3.3 "Partial success — binding committed but cascade
    /// halted"), naming the consumers that halted. PROVISIONAL BODY: the envelope §3.3 points at
    /// (`system/tree/partial-result`, SYSTEM-COMPOSITION.md §2.7A) is not in this peer's vendored
    /// snapshot, so the result is a `primitive/any` `{result, halted}` — `result` the value the
    /// `200` would have carried, `halted` the consumer names (SPEC-AMBIGUITY-LOG A-K-K7-1).
    func partialResponse(requestID: String, result: BuiltEntity, halted: [String]) throws(CodecError) -> BuiltEntity {
        let body = try Model.make(type: "primitive/any", data: .textMap([
            ("result", try Wire.decodedValue(result.bytes)),
            ("halted", .array(halted.map { .text($0) })),
        ]))
        return try Wire.buildResponse(requestID: requestID, status: 207, result: body)
    }

    func fallbackError() -> BuiltEntity {
        // Only reachable if codec encoding itself fails (it does not for these
        // fixed shapes). A non-throwing last resort so dispatch always returns.
        let e = Entity(type: "system/protocol/error", data: .textMap([("code", .text("internal_error"))]), contentHash: nil)
        return BuiltEntity(entity: e, hash: [], bytes: [])
    }

    func isConnectPath(_ uri: String) -> Bool { Peer.isConnectURI(uri) }

    static func isConnectURI(_ uri: String) -> Bool {
        uri == "system/protocol/connect" || uri.hasSuffix("/system/protocol/connect")
    }

    /// F128's resource admission (§5.4, §6.5): every target, canonicalized against the local
    /// frame, is admissible — not `neverMatch`, and, when concrete, passing
    /// `validate_absolute_path`. Patterns are permitted targets (§3.2). An unreadable target
    /// is not this step's (member types refused it; `checkResourceScope` refuses it again).
    ///
    /// D-14 (amendment DRAFT 3, F155 b): admission admits EVERY path the caller writes in
    /// `resource` — each entry of `targets` AND of `exclude`, by the same test. An `exclude`
    /// yielding `NEVER_MATCH` is a fault in the caller's own bytes → `400 invalid_path`, never
    /// the in-predicate "covers everything" → `400 path_required`. That in-predicate rule
    /// (`checkResourceScope`, §5.4) stays as the second layer for a path reaching it without
    /// admission. BEFORE: excludes were not admitted here.
    ///
    /// 0.8.3.29 F157 + post-0.8.3.29 DRAFT 2 D-15/D-16/F164 — THE RULE NOW: each entry of
    /// `targets` and `exclude`, NORMALIZED (§1.4; `entity://{p}/x` → `/{p}/x`, so the scheme's
    /// `//` is not a segment) and otherwise as written, breaking §1.4's path rules
    /// (`pathRulesHold`: a control character, an empty segment) or canonicalizing to
    /// `NEVER_MATCH` → `400 invalid_path`. NOTHING ELSE: admission does not call
    /// `validate_absolute_path` and does not test the first segment (F164) — an entry may be a
    /// pattern (`/*/secret`), and a concrete entry whose first segment is not a peer-id is
    /// admitted and answered by scope (`checkResourceScope`, which does call it). BEFORE: the
    /// whole of `validate_absolute_path` ran here on the canonical form, so `/not-a-peer-id/x`
    /// was 400 here and `a\u{1}b` passed (and was answered 404 by the handler).
    static func resourceAdmissible(_ rt: Capability.ResourceTarget, localPeerID: String) -> Bool {
        (rt.targets + rt.exclude).allSatisfy { t in
            let n = Capability.normalizeURI(t)
            guard Capability.pathRulesHold(n) else { return false }
            return Capability.canonicalize(n, frame: localPeerID) != Capability.neverMatch
        }
    }

    /// Strip the /{peer}/ prefix from a canonical handler pattern to the relative
    /// form used in grants/scopes ("system/tree").
    func patternRelative(_ patternPath: String) -> String {
        // patternPath is /{peer}/rest — drop "/" + peer + "/".
        let trimmed = patternPath.hasPrefix("/") ? String(patternPath.dropFirst()) : patternPath
        if let slash = trimmed.firstIndex(of: "/") { return String(trimmed[trimmed.index(after: slash)...]) }
        return trimmed
    }

    // MARK: - Carried signatures

    // post-0.8.3.30 C DRAFT 2 §2 item 3: "an operation that binds an entity binds the verified
    // signatures `included` carries over it" is REMOVED, and *carrying persists nothing* holds
    // without exception — a caller with a fresh key per signature would otherwise choose
    // unbounded storage here. `bindCarriedSignatures` (D8's one exception, rev-11 M1 round) is
    // deleted with it. A signature persists only as the effect of a party that needs it later
    // (§6.5 *Who keeps a signature*): this peer's own grant and seed signatures, and what
    // `persistAuthority` keeps for a stored grant's chain.

    // MARK: - granter-frame resolution (§5.5a)

    /// The §5.5a granter frame of the presented capability, resolved through the
    /// REQUEST'S VIEW (`view` = included + what the chain walk found here). A K-of-N root
    /// is accepted only at a peer listed in `signers` that has signed it (landed §5.5
    /// M6), so its frame is local. A single granter
    /// that does not resolve to a `system/peer` with a peer_id answers `nil`, and the
    /// caller REFUSES — there is no default frame (D8: a failed resolution is a refusal,
    /// never a fallback to the local peer).
    func granterFrame(of cap: Entity, view: [HashKey: Entity]) -> String? {
        if Capability.isMultiSig(cap) { return localPeerID }
        return granterPeerIDFrom(cap, snapshot: view)
    }

}

/// Monotonic nanoseconds, for deadlines a wall-clock step must not move (§4.10(i)'s dial bound).
func monotonicNanos() -> UInt64 {
    var ts = timespec()
    clock_gettime(CLOCK_MONOTONIC, &ts)
    return UInt64(ts.tv_sec) * 1_000_000_000 + UInt64(ts.tv_nsec)
}

/// Wall-clock milliseconds since the Unix epoch (§6.2 timestamp convention).
func nowMillis() -> UInt64 {
    var ts = timespec()
    clock_gettime(CLOCK_REALTIME, &ts)
    return UInt64(ts.tv_sec) * 1000 + UInt64(ts.tv_nsec) / 1_000_000
}
