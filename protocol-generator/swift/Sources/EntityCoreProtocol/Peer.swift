// Peer.swift — L1–L4 peer machinery: handlers, dispatch chain, bootstrap, §6.9a.
//
// CONCURRENCY MODEL (the Swift idiom probe). `Peer` is an `actor`: identity, the
// nonce table, and per-connection session state are actor-isolated. The `Store`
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

/// Per-connection session state (§4.1/§4.2). Lives on the Peer actor.
final class Session: @unchecked Sendable {
    var helloReceived = false
    var established = false
    /// The nonce this peer issued in its hello response (§4.6 nonce-echo).
    var issuedNonce: [UInt8]?
    /// The remote's authenticated identity hash, set at authenticate.
    var remoteIdentityHash: [UInt8]?
    var remotePeerID: String?
    /// The remote's system/peer entity (ingested at authenticate).
    var remotePeerEntity: Entity?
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
    /// so the grant it spends is the one that was validated. `nil` only on an internal
    /// context that never went through dispatch.
    public let handlerGrant: Entity?
    /// §6.3 `serve_bound` (0.8.3.2) for the executing handler — row 1's CEILING, read by
    /// handler code as `ctx.serve_bound` beside `handler_grant` and `caller_capability`
    /// (§6.7). A bound, never an authority. `nil` = no bound, which DENIES.
    public let serveBound: [Capability.GrantEntry]?
    /// §6.13b: originate an outbound EXECUTE back over the inbound connection.
    public let outbound: OutboundDispatch?
    /// S-7: dispatch admitted this `revoke` as CASE (B) (`verifyRequest`'s case-(b)
    /// predicate held) — its write is a marker or a withdrawal charged to the
    /// per-revoker quota. `false` for case (a), including a target-carried revoke the
    /// predicate refused and ordinary verification then authorized (a holder revoking
    /// its own revoke-capable token).
    public let revokeCaseB: Bool

    init(execute: Entity, included: [HashKey: Entity], pattern: String, suffix: String,
         resourceTarget: Capability.ResourceTarget?, callerIdentityHash: [UInt8]?,
         callerCapability: Entity?, handlerGrant: Entity? = nil,
         serveBound: [Capability.GrantEntry]?, outbound: OutboundDispatch?, revokeCaseB: Bool = false) {
        self.execute = execute; self.included = included; self.pattern = pattern
        self.suffix = suffix; self.resourceTarget = resourceTarget
        self.callerIdentityHash = callerIdentityHash; self.callerCapability = callerCapability
        self.handlerGrant = handlerGrant; self.serveBound = serveBound
        self.outbound = outbound; self.revokeCaseB = revokeCaseB
    }
}

public actor Peer {
    public let identity: Identity
    public let store: Store
    let seedPolicy: SeedPolicy
    let conformanceHandlers: Bool

    /// per-Session nonce-and-identity state; keyed by an opaque connection id.
    private var sessions: [Int: Session] = [:]

    /// Side-channel for a handler to attach result-side `included` entities (the
    /// minted token + granter peer + signature for authenticate/request). Set by a
    /// handler, read+cleared by `dispatch` into the DispatchResult (N5 result-side
    /// included preservation). Actor-isolated, so no race.
    var pendingIncluded: [BuiltEntity] = []

    /// Post-0.8.3.25 rev 4 S-7, "How case (b) is carried": case-(b) markers and
    /// withdrawals count against a declared per-revoker quota, past which `revoke` is
    /// 429 `rate_limited` — one holder of a delegable capability can mint links offline
    /// without limit, and every marker it then wrote would otherwise be permanent.
    public static let CASE_B_QUOTA_PER_REVOKER = 1024
    var caseBQuotaPerRevoker = Peer.CASE_B_QUOTA_PER_REVOKER

    public var localPeerID: String { identity.peerID }

    /// Construct a peer. `seedPolicy` drives §6.9a authority bootstrap (default:
    /// the conformant `standard()` policy). `conformanceHandlers` opt-in installs
    /// the §7a `system/validate/*` handlers (OFF by default — `dispatch-outbound`
    /// is a standing dialer never live in production).
    public init(seed: [UInt8], seedPolicy: SeedPolicy = .standard(), conformanceHandlers: Bool = false) async throws {
        self.identity = try Identity(seed: seed)
        self.store = Store()
        self.seedPolicy = seedPolicy
        self.conformanceHandlers = conformanceHandlers
        try await bootstrap()
    }

    // MARK: - Bootstrap (§6.9 + §6.9a)

    private func bootstrap() async throws {
        let p = identity.peerID
        // §6.9 step 2/3: publish core types at system/type/* (S3 seed; S4 full 53).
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
            ("system/protocol/connect", "Connect", ["hello", "authenticate"]),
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
        // 1. manifest at the pattern path — type system/handler (dispatch target).
        let manifest = try Model.make(type: "system/handler", fields: [("interface", .text("system/handler/" + pattern))])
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
        // 3. handler grant (self-issued: granter = grantee = local identity).
        //
        // §6.8: the grant MUST exist at `system/capability/grants/{pattern}` and a
        // handler with no valid grant does not run — so this bind is the ceiling row 1
        // intersects against, not bookkeeping. A handler declaring no scope takes
        // §6.8's DEFAULT SELF-GRANT (0.8.2.3; this bound `[]` until 2026-10-01), and
        // `dispatch-outbound` gets a NARROW one: with a
        // wide grant, consulting it and skipping it give the same answer on every
        // input, so the confused-deputy discriminator cannot fire and a bypass reads as
        // conformant (GUIDE-CONFORMANCE §7a.1 makes the narrowness a scaffold-contract
        // requirement).
        let grant = try selfGrant(grants: Peer.ownGrants(for: pattern))
        await store.bind(path: "/" + p + "/system/capability/grants/" + pattern, grant.entity)
        // 4. grant-signature at system/signature/{grant_hash} (§3.5 / §6.2 convergence).
        let sig = try identity.signatureEntity(target: grant.hash)
        await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(grant.hash), sig.entity)
    }

    /// A handler's OWN grant (§6.8) — the authority it spends when it dispatches
    /// onward, as distinct from any capability a caller presents. Narrow for
    /// `dispatch-outbound`; every other bootstrap handler declares no scope and so takes
    /// §6.8's pinned DEFAULT SELF-GRANT (0.8.2.3), never `[]` — see
    /// `Capability.defaultSelfGrant`. With no `max_scope` declared, this grant is also
    /// the handler's serve bound (row 1's ceiling, 0.8.3.2), and `[]` there refused
    /// every row-1 access. No `max_scope` is declared for the tree: with the default
    /// grant its bound is `/*/*`, and EXTENSION-TREE §8.5 notes a wildcard own grant
    /// "pays no practical cost for the second check".
    static func ownGrants(for pattern: String) -> [CBORValue] {
        guard pattern == "system/validate/dispatch-outbound" else { return Capability.defaultSelfGrant }
        return [.textMap([
            ("handlers", .textMap([("include", .array([.text("system/validate/echo")]))])),
            ("operations", .textMap([("include", .array([.text("echo")]))])),
            ("resources", .textMap([("include", .array([.text("system/handler/system/validate/echo")]))])),
        ])]
    }

    /// A self-issued cap token (granter = grantee = local identity). §6.8 grant
    /// issuance contract: granter is local, signed by local key.
    private func selfGrant(grants: [CBORValue]) throws(CodecError) -> BuiltEntity {
        try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grants)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(identity.identityHash)),
            ("created_at", .uint(nowMillis())),
        ]))
    }

    /// §6.9a: write the self-owner cap (full scope over /{peer}/*) + the default
    /// (and named) policy entries at system/capability/policy/{key}, detached-sig.
    private func materializeSeedPolicy() async throws {
        let p = identity.peerID
        let selfHashHex = Hex.encode(identity.identityHash)
        // self-owner cap: root cap, full scope over the local namespace, grantee = self.
        let ownerGrant = SeedGrant(handlers: ["*"], resources: ["/" + p + "/*"], operations: ["*"]).toValue()
        let ownerCap = try selfGrant(grants: [ownerGrant])
        await store.bind(path: "/" + p + "/system/capability/policy/" + selfHashHex, ownerCap.entity)
        let ownerSig = try identity.signatureEntity(target: ownerCap.hash)
        await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(ownerCap.hash), ownerSig.entity)

        // default + named entries as policy-entry caps (detached-sig token shape).
        for entry in seedPolicy.entries {
            let key = entry.grantee  // "default" | hex | base58; "self" handled above.
            if key == "self" { continue }
            let grantValues = entry.grants.map { $0.toValue() }
            let cap = try selfGrant(grants: grantValues)
            await store.bind(path: "/" + p + "/system/capability/policy/" + key, cap.entity)
            let sig = try identity.signatureEntity(target: cap.hash)
            await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(cap.hash), sig.entity)
        }
    }

    // MARK: - Session lifecycle

    func session(_ id: Int) -> Session {
        if let s = sessions[id] { return s }
        let s = Session(); sessions[id] = s; return s
    }
    func dropSession(_ id: Int) { sessions.removeValue(forKey: id) }

    /// The INITIATOR's half of establishment (Q-R R8): `PeerClient.connect` completed §4.1
    /// legs 1–2 on `id` as the dialer, so the connection carries both identities and an
    /// EXECUTE the responder originates back on it (§6.11 reentry, the B-role) is not
    /// pre-handshake. Never called by the responder path, which establishes in
    /// `authenticate`.
    func markInitiatorEstablished(_ id: Int, remotePeerID: String) {
        let s = session(id)
        s.established = true
        s.remotePeerID = remotePeerID
    }

    /// A fresh connection id for an initiator connection. Negative, so it can never collide
    /// with a `Server`'s accepted ids; one per dial, so two clients sharing a serve peer do
    /// not share (or tear down) one session — they all used `-1` until 2026-10-03.
    private var nextInitiatorConnID = -1
    func allocateInitiatorConnID() -> Int {
        defer { nextInitiatorConnID -= 1 }
        return nextInitiatorConnID
    }

    // MARK: - Dispatch chain (§6.5)

    /// The result of dispatching an inbound EXECUTE: the EXECUTE_RESPONSE entity
    /// plus any result-side `included` entities the handler attached (N5 — minted
    /// token + granter peer + signature for authenticate/request).
    public struct DispatchResult: Sendable {
        public let response: BuiltEntity
        public let included: [BuiltEntity]
    }

    /// Process an inbound envelope on connection `connID`. `outbound` is the §6.13b
    /// reentry closure (the transport supplies it so handlers can originate over the
    /// same connection). EXECUTE_RESPONSE roots are routed by the transport (demux),
    /// not here — this handles EXECUTE roots.
    public func dispatch(_ env: Envelope, connID: Int, outbound: OutboundDispatch?) async -> DispatchResult {
        pendingIncluded = []
        let response = await dispatchInner(env, connID: connID, outbound: outbound)
        let included = pendingIncluded
        pendingIncluded = []
        return DispatchResult(response: response, included: included)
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
        let sess = session(connID)

        // Connection pre-authorization (§4.2): system/protocol/connect is the sole
        // pre-authorized path, in ANY connection state; no author/capability required.
        // Every connect EXECUTE goes to the connect handler, established or not: §4.7's
        // refusal order (R-f′) puts the unimplemented-operation 501 (step 2) BEFORE
        // the state refusals (step 3), so the established-state answers — 409 for a
        // second hello, 401 invalid_nonce for a replayed authenticate (RT-6) — are
        // the handler's step 3, not a dispatcher pre-emption that would shadow step 2.
        if isConnectPath(uri) {
            return await handleConnect(root: root, env: env, operation: operation, requestID: reqID, session: sess)
        }

        // §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate used
        // to sit below the verdict, so a pre-establishment EXECUTE naming a FOREIGN
        // namespace took the 401 an unauthenticated request takes. §4.7's own reason: "a
        // 401 directs the caller to authenticate and retry, and for a foreign-namespace
        // address that retry cannot succeed at any authentication state — so the 401 names
        // a remedy that does not exist." §6.5 step 3 calls it "a gate, not an ordering
        // preference" and §1.4 makes the downstream permission check unreachable here.
        let canonURI = Capability.canonicalize(uri, frame: localPeerID)
        let targetPeer = Capability.extractPeer(canonURI, localPeerID: localPeerID)
        // §1.4 dispatch_path: the canonical uri must pass the WHOLE validate_absolute_path.
        // A path that fails it names NO peer — not `foo` in `/foo/…`, not the `neverMatch`
        // a `./…`, `../…` or `*/…` uri canonicalizes to, not a first segment that decodes as
        // a peer-id in a form §1.5 does not admit (0.8.3.21) — so it is not a foreign
        // namespace either: it is refused 400 invalid_path just below, in every connection
        // state (X-2). Until the M1
        // reconciliation (2026-10-02) only the form arm ran here, and `extract_peer`
        // reads a non-peer-id first segment as the LOCAL peer, so `/foo/system/tree` and
        // `./system/tree` walked on to resolution and answered 404 handler_not_found.
        let pathValid = Capability.validateAbsolutePath(canonURI)
        // §6.5's address gate, IN EVERY CONNECTION STATE (post-0.8.3.24 proposal rev 1, X-2:
        // "The address precedes verification in every connection state [MUST]"; X-3: the
        // canonicalize step above sits ahead of both states, so a RELATIVE own-namespace
        // request before the handshake is 401, never invalid_path). A path failing
        // validate_absolute_path is 400 invalid_path, then a foreign namespace is 400
        // invalid_request — before the established/not-established fork, before
        // verify_request. Nothing here reads the signature, the capability or the state.
        // BEFORE (P-5 / M1 reconciliation R1): on an ESTABLISHED connection verify_request ran
        // first, so an invalid path with a bad signature, or with no authority, answered 401
        // (X2c red on this peer); the foreign-namespace row was already ahead of verification.
        if !pathValid {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_path")) ?? fallbackError()
        }
        if targetPeer != localPeerID {
            return (try? errorResponse(requestID: reqID, status: 400, code: "invalid_request")) ?? fallbackError()
        }

        // §4.2's third pre-authorization rule; §4.7's 0.8.2.5 note (Q-R R8, 2026-10-03): a
        // non-connect EXECUTE on a connection whose handshake never completed carries no
        // VERIFIED signer — the connection has no authenticated identity to bind one to — so
        // it is auth-class: 401 authentication_failed, whatever it carries. After the two
        // address rows above (Q-5's invalid path and the foreign namespace answer first),
        // before verify_request. BEFORE (driven 2026-10-03): a SIGNED request with a valid
        // capability was verified and SERVED (200) on a raw connection that never sent hello.
        // An initiator's own connection is established by `PeerClient.connect` (the B-role
        // reentry seam answers on it), never by this arm.
        if !sess.established {
            return (try? errorResponse(requestID: reqID, status: 401, code: "authentication_failed")) ?? fallbackError()
        }

        // Any other path requires auth (§4.2): reject missing author/capability 403.
        // §5.2 verify_request.
        let (verdict, revokeCaseB) = await verifyRequestRouted(env)
        switch verdict {
        case .authDeny:
            return (try? errorResponse(requestID: reqID, status: 401, code: "authentication_failed")) ?? fallbackError()
        case .unresolvableGrantee:
            return (try? errorResponse(requestID: reqID, status: 401, code: "unresolvable_grantee")) ?? fallbackError()
        case .authzDeny(let code):
            return (try? errorResponse(requestID: reqID, status: 403, code: code)) ?? fallbackError()
        case .chainTooDeep:
            return (try? errorResponse(requestID: reqID, status: 400, code: "chain_depth_exceeded")) ?? fallbackError()
        case .allow:
            break
        }

        // Ingest signatures from envelope.included (§6.5 dispatcher-level).
        await ingestSignatures(env)

        // (The §1.4 address gate that used to sit here has moved ABOVE the verdict —
        // §4.7 0.8.2.6 orders it before authentication. Reaching this line at all means
        // canonURI/targetPeer are already computed and local.)

        // Resolve handler (§6.6 longest-prefix tree walk).
        guard let resolved = await resolveHandler(canonURI) else {
            return (try? errorResponse(requestID: reqID, status: 404, code: "handler_not_found")) ?? fallbackError()
        }

        // check_permission (§5.2) — handler + operation + peer + resource. The
        // handler pattern is the relative form ("system/tree") used in grants.
        //
        // THE CAPABILITY CHECKED HERE IS THE ONE verifyRequest RESOLVED, BY EITHER ROUTE.
        // verifyRequest takes the presented capability from `included` or, failing that,
        // from the store. This line used to read `included` only and run the check
        // `if let cap`, so a store-resolved capability passed the chain walk, SKIPPED
        // check_permission, and reached the handler as `callerCapability == nil` — which
        // `pathPermitted` reads as the peer-root row. Driven 2026-10-01: a `public/*`
        // read capability, presented by hash with its signature, read `private/secret`
        // (200). StoreHeldCapabilityTests is the gate; fail closed if nothing resolves.
        let capHash = root.data.bytesAt("capability") ?? []
        var resolvedCap = env.included(capHash)
        if resolvedCap == nil, !capHash.isEmpty { resolvedCap = await store.getByHash(capHash) }
        guard let cap = resolvedCap else {
            return (try? errorResponse(requestID: reqID, status: 403, code: "capability_denied")) ?? fallbackError()
        }
        let caller: Entity? = cap
        let resourceTarget = Capability.ResourceTarget.from(root.data.mapValue("resource"))
        let handlerPatternRel = patternRelative(resolved.pattern)
        // Post-0.8.3.25 rev 4 S-7: a case-(b) revoke (its `capability` IS the target AND the
        // case-(b) predicate held) was decided by that predicate INSTEAD of capability
        // verification; the target is the link being revoked, not an authority, so no
        // check_permission runs on it. A target-carried revoke the predicate REFUSED is case
        // (a) (go 9695805, our Q-31 reading): it was verified as an ordinary chain and gets
        // check_permission here like any other request. Every other request — a revoke carrying any other
        // capability included — is check_permission's alone: the rev-3 "fall back to case
        // (b) after a deny" arm is gone (BEFORE: a narrow non-target capability refused here
        // was then accepted because its author granted the target).
        if !revokeCaseB {
            let granterFrame = (await granterPeerID(of: cap)) ?? localPeerID
            // S-13 (rev 4): the target handler's declared constraint keys, read from its
            // stored `system/handler` entity (`constraint_keys`, absent = none). Built-in
            // handlers are installed without the field, so they declare none.
            let declared = Set((await store.getAt(path: resolved.pattern))?.data
                .arrayAt("constraint_keys")?.compactMap { $0.textValue } ?? [])
            let permitted = Capability.checkPermission(
                operation: operation, handlerPattern: handlerPatternRel, targetPeer: targetPeer,
                resourceTarget: resourceTarget, grants: Capability.grants(of: cap),
                localPeerID: localPeerID, granterFrame: granterFrame, declaredConstraintKeys: declared)
            if !permitted {
                return (try? errorResponse(requestID: reqID, status: 403, code: "capability_denied")) ?? fallbackError()
            }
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
        guard let ownGrant = await validateOwnGrant(pattern: handlerPatternRel) else {
            return (try? errorResponse(requestID: reqID, status: 403, code: "permission_denied")) ?? fallbackError()
        }

        // §6.3 serve_bound (0.8.3.2), carried in the context beside the caller's
        // capability: row 1's ceiling for every caller-serving path check the handler
        // makes. The own-grant fallback is the grant just VALIDATED.
        let bound = await serveBound(pattern: resolved.pattern, handlerGrant: ownGrant)

        // Build context + dispatch to the resolved handler body.
        let ctx = HandlerContext(
            execute: root, included: env.included, pattern: handlerPatternRel, suffix: resolved.suffix,
            resourceTarget: resourceTarget, callerIdentityHash: root.data.bytesAt("author"),
            callerCapability: caller, handlerGrant: ownGrant, serveBound: bound, outbound: outbound,
            revokeCaseB: revokeCaseB)
        return await invokeHandler(pattern: handlerPatternRel, operation: operation, requestID: reqID, ctx: ctx)
    }

    /// §6.8's dispatch-time handler-grant validation (0.8.3.13 order: after
    /// check_permission, before the handler step): PRESENCE at
    /// `system/capability/grants/{pattern}` · AUTHORITY (`granter` == the local identity
    /// hash) · SIGNATURE (the `system/signature/{hex(grant hash)}` binding names the grant
    /// and the local signer, and its bytes verify against the local key) · TEMPORAL
    /// validity (CAP-6a representability first, then `not_before` / `expires_at`).
    /// "A grant that fails any check is treated identically to a missing grant" — `nil`.
    func validateOwnGrant(pattern: String) async -> Entity? {
        let local = identity.identityHash
        guard let g = await store.getAt(path: Capability.grantPath(localPeerID: localPeerID, pattern: pattern)),
              g.type == "system/capability/token", let gh = g.contentHash else { return nil }
        guard let granter = g.data.bytesAt("granter"), granter.elementsEqual(local) else { return nil }
        guard let sig = await store.getAt(path: "/" + localPeerID + "/system/signature/" + Hex.encode(gh)),
              sig.type == "system/signature" else { return nil }
        // The binding must NAME this grant: a genuine local signature over some OTHER
        // entity, bound at this grant's path, verifies cryptographically and proves
        // nothing about the grant.
        guard let target = sig.data.bytesAt("target"), target.elementsEqual(gh) else { return nil }
        guard let signer = sig.data.bytesAt("signer"), signer.elementsEqual(local) else { return nil }
        guard Capability.verifySignature(sig, by: identity.peerEntity.entity) else { return nil }
        guard Capability.temporalFieldsRepresentable(g) else { return nil }
        let now = nowMillis()
        if let nb = g.data.uintAt("not_before"), now < nb { return nil }
        if let ea = g.data.uintAt("expires_at"), ea < now { return nil }
        return g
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

    func verifyRequest(_ env: Envelope) async -> Verdict {
        await verifyRequestRouted(env).verdict
    }

    /// `verifyRequest`, also reporting whether the request was admitted as an S-7 case-(b)
    /// revoke — the route dispatch (no check_permission) and the handler (quota-charged
    /// marker / withdrawal) must follow. Decided ONCE, here.
    func verifyRequestRouted(_ env: Envelope) async -> (verdict: Verdict, revokeCaseB: Bool) {
        var caseB = false
        let v = await verifyRequestBody(env, caseB: &caseB)
        return (v, v == .allow && caseB)
    }

    private func verifyRequestBody(_ env: Envelope, caseB: inout Bool) async -> Verdict {
        let execute = env.root
        // 1. content hash check.
        guard let claimedHash = execute.contentHash,
              let recomputed = try? Entity(type: execute.type, data: execute.data).computeContentHash(),
              recomputed.elementsEqual(claimedHash) else {
            return .authzDeny(code: "capability_denied")  // tampered envelope (§5.2 step 1)
        }
        // 2. signature (authentication-class).
        guard let author = execute.data.bytesAt("author") else { return .authDeny }
        guard let sig = Wire.findSignature(target: claimedHash, in: env.included) else { return .authDeny }
        guard let sigSigner = sig.data.bytesAt("signer"), sigSigner.elementsEqual(author) else { return .authDeny }
        // §5.2 authentication: the author identity MUST travel in `included` (§3.3 —
        // the caller proves who it is on the wire, not by store reference). Absent
        // from included → authentication-class failure (401), not a store fallback.
        guard let authorEntity = env.included(author) else { return .authDeny }
        guard Capability.verifySignature(sig, by: authorEntity) else { return .authDeny }

        // 3. capability (authorization-class).
        guard let capHash = execute.data.bytesAt("capability") else { return .authzDeny(code: "capability_denied") }
        // Post-0.8.3.25 rev 4 S-7, "How case (b) is carried": a `revoke` whose
        // `capability` is the target (`params.token`) is checked by the case-(b) predicate
        // in place of the chain step — signature and root, author a granter at or above
        // the target; no expiry, no revocation.
        //
        // When the predicate does NOT hold the request is CASE (A), not a refusal: ordinary
        // chain verification below, then check_permission in dispatch, on that same
        // capability (go-the-reference 9695805; our Q-31 recommendation). That is how a
        // holder revokes its own token while presenting it: authorized iff the token's own
        // scope covers `system/capability:revoke`. BEFORE (2026-10-07): any predicate
        // failure was 403 capability_denied, so a grantee presenting its own revoke-capable
        // token to revoke it was refused (RevocationRev4Tests.testSelfHeldRevokeIsCaseA).
        // A constituent below a group root still gets 403: it is not the grantee of the
        // descendant it names, so the §5.2 grantee == author check refuses it here.
        if isCaseBRevoke(execute), await granterMayRevoke(execute: execute, included: env.included) {
            caseB = true
            return .allow
        }
        let capOpt: Entity?
        if let inc = env.included(capHash) { capOpt = inc } else { capOpt = await store.getByHash(capHash) }
        guard let cap = capOpt else { return .authzDeny(code: "capability_denied") }
        // chain verification (§5.5). Build a merged resolver snapshot: envelope
        // `included` (carries the full chain per §5.8) plus any store-held identity
        // entities (our own peer entity, ingested remote peers). Pre-resolving into
        // a sync dict lets the §5.5 closures run without re-entering the Store actor.
        var snapshot: [HashKey: Entity] = env.included
        // Walk the chain collecting parent/granter/grantee hashes, fetching from
        // the store any not already in `included`.
        var frontier: [[UInt8]] = []
        func enqueue(_ e: Entity) {
            for k in ["parent", "granter", "grantee"] { if let h = e.data.bytesAt(k) { frontier.append(h) } }
        }
        enqueue(cap)
        var guardCount = 0
        while let h = frontier.popLast(), guardCount < 256 {
            guardCount += 1
            let key = HashKey(h)
            if snapshot[key] == nil, let stored = await store.getByHash(h) {
                snapshot[key] = stored
                enqueue(stored)
            } else if let e = snapshot[key] {
                enqueue(e)
            }
        }
        // Also resolve granter peer entities (for the §5.5a granter-frame) from store.
        let resolver: Capability.Resolver = { h in snapshot[HashKey(h)] }
        // §4.10(b) resource bound: a chain exceeding max depth is rejected as 400
        // chain_depth_exceeded (structural excess) BEFORE the per-link authz walk —
        // distinct from 403 capability_denied. Arch v7.75 ruling: 400 lets the caller
        // distinguish "shorten your chain" from "you lack the capability".
        if Capability.chainExceedsDepth(cap, resolve: resolver) { return .chainTooDeep }
        // S-7 rev 4: a K-of-N root counts only UNWITHDRAWN verifying signatures. The
        // withdrawals are read from the store here, so the §5.5 walk stays synchronous.
        let withdrawnSigners = await withdrawnSigners(ofChainRootOf: cap, resolve: resolver)
        let chainVerdict = Capability.verifyChain(
            cap, included: env.included, localPeerID: localPeerID, now: nowMillis(),
            resolve: resolver, granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: snapshot) },
            withdrawn: { withdrawnSigners.contains(HashKey($0)) })
        // The chain's per-link unresolvable-grantee (§5.5, 401) MUST take precedence
        // over the §5.2 grantee==author mismatch (403, AUTHZ-GRANTEE-1) — so the chain
        // verdict is consumed BEFORE the request-level grantee==author check.
        guard chainVerdict == .allow else { return chainVerdict }
        // §5.2: the presented (leaf) cap's grantee MUST be the request author.
        guard let grantee = cap.data.bytesAt("grantee"), grantee.elementsEqual(author) else {
            return .authzDeny(code: "capability_denied")
        }
        // §5.1 is_revoked: a revocation marker at system/capability/revocations/{hash}
        // on ANY link of the presented cap's chain (S-7) → 403 capability_denied
        // (RULING-CLASS-C: the (403, capability_denied) member, our verifier has no
        // separate is_revoked sentinel string on the core floor).
        if await isRevoked(cap: cap, capHash: capHash, snapshot: snapshot) {
            return .authzDeny(code: "capability_denied")
        }
        return .allow
    }

    /// §5.1 `is_revoked` as post-0.8.3.25 rev 3 S-7 restates it: a chain is revoked if
    /// ANY link carries a marker at `system/capability/revocations/{hex}`, not only the
    /// presented token and the root (which is all this checked until K-23 measured it red
    /// on the wire). A link that does not resolve is revoked — fail closed; this used to
    /// `break` out of the walk and answer NOT revoked — and so is a cycle, and so is a walk
    /// that exhausts the depth guard. Markers are the sole authority: a capability's own
    /// storage path is never read. Parents resolve from `snapshot` (included + whatever
    /// the caller pre-fetched), then the content store.
    func isRevoked(cap: Entity, capHash: [UInt8], snapshot: [HashKey: Entity]) async -> Bool {
        var current = cap
        var currentHash = capHash
        var visited = Set<HashKey>()
        for _ in 0..<256 {
            if !visited.insert(HashKey(currentHash)).inserted { return true }   // cycle
            if await revocationMarkerExists(currentHash) { return true }
            guard let parent = current.data.bytesAt("parent") else { return false }  // root, none revoked
            var parentEntity = snapshot[HashKey(parent)]
            if parentEntity == nil { parentEntity = await store.getByHash(parent) }
            guard let next = parentEntity else { return true }                 // unresolvable link
            current = next
            currentHash = parent
        }
        return true  // depth guard exhausted: fail closed
    }

    /// The S-7 marker path for a token hash under this peer's grow-only revocation set.
    nonisolated func revocationMarkerPath(_ h: [UInt8]) -> String {
        "/" + identity.peerID + "/system/capability/revocations/" + Hex.encode(h)
    }

    func revocationMarkerExists(_ h: [UInt8]) async -> Bool {
        await store.isBound(path: revocationMarkerPath(h))
    }

    /// S-7: a canonical path lies in this peer's grow-only revocation set — the subtree
    /// itself or anything below it, never a sibling that merely shares the prefix
    /// (`revocationsX`). Only `revoke` writes there.
    nonisolated func inRevocationSubtree(_ path: String) -> Bool {
        let root = "/" + identity.peerID + "/system/capability/revocations"
        return path == root || path.hasPrefix(root + "/")
    }

    /// S-7 rev 4: the withdrawal of `signer`'s signature from the K-of-N root `root`,
    /// `system/capability/withdrawals/{hex(root)}/{hex(signer's system/peer hash)}` — the
    /// same hex convention as a marker.
    nonisolated func withdrawalPath(_ root: [UInt8], signer: [UInt8]) -> String {
        "/" + identity.peerID + "/system/capability/withdrawals/" + Hex.encode(root) + "/" + Hex.encode(signer)
    }

    /// S-7 rev 4: the withdrawal set, grow-only like the revocation set — the subtree
    /// or anything below it, never a prefix-sharing sibling (`withdrawalsX`).
    nonisolated func inWithdrawalSubtree(_ path: String) -> Bool {
        let root = "/" + identity.peerID + "/system/capability/withdrawals"
        return path == root || path.hasPrefix(root + "/")
    }

    /// "The reservation binds every write path" (S-7 rev 4): both grow-only subtrees.
    nonisolated func inGrowOnlySubtree(_ path: String) -> Bool {
        inRevocationSubtree(path) || inWithdrawalSubtree(path)
    }

    /// The signers whose signature on `cap`'s chain root is withdrawn (empty unless that
    /// root is K-of-N). Unresolvable chains read empty; `verifyChain` denies them anyway.
    func withdrawnSigners(ofChainRootOf cap: Entity, resolve: Capability.Resolver) async -> Set<HashKey> {
        guard let root = Capability.collectChain(cap, resolve: resolve)?.last,
              let mg = Capability.multiGranter(of: root), let rootHash = root.contentHash else { return [] }
        var out = Set<HashKey>()
        for signer in mg.signers where await store.isBound(path: withdrawalPath(rootHash, signer: signer)) {
            out.insert(HashKey(signer))
        }
        return out
    }

    /// Post-0.8.3.25 rev 4 S-7: a request is a case-(b) revoke when it is `revoke` on
    /// this peer's `system/capability` and its `capability` equals `params.token`.
    nonisolated func isCaseBRevoke(_ execute: Entity) -> Bool {
        guard execute.data.textAt("operation") == "revoke",
              let uri = execute.data.textAt("uri"),
              Capability.canonicalize(uri, frame: identity.peerID) == "/" + identity.peerID + "/system/capability",
              let cap = execute.data.bytesAt("capability"),
              let token = execute.data.mapValue("params")?.mapValue("data")?.bytesAt("token") else { return false }
        return cap.elementsEqual(token)
    }

    /// §6.2's second authorization on `revoke` — S-7 case (b) as revision 4 carries it:
    /// the predicate `verifyRequest` runs, in place of capability verification, on a
    /// revoke whose `capability` is the target (`params.token`, from `included` or the
    /// store). It holds when
    ///   (i) the target's chain verifies to THIS peer by signature and root only
    ///       (`Capability.verifyChainSignatureAndRoot` — no expiry, no revocation,
    ///       no withdrawals: revoking a dead link is harmless), and
    ///  (ii) the author is the single `granter` of a link at or above the target, or —
    ///       when the target IS a K-of-N root — the author is in its `signers` with a
    ///       verifying signature on it (that revoke is a withdrawal of its signature).
    /// A constituent of a group root is a granter ONLY for withdrawing its own signature:
    /// it is NOT a granter "of a link above" a descendant of the root, so its case-(b)
    /// revoke of a link below the root is refused. (Our reading of an ambiguity in rev 4,
    /// reported upstream.)
    func granterMayRevoke(execute: Entity, included: [HashKey: Entity]) async -> Bool {
        guard let author = execute.data.bytesAt("author"),
              let token = params(execute)?.bytesAt("token") else { return false }
        // Pre-resolve the target's chain (and its granters/grantees/signers) from
        // included + the store into a sync snapshot, as verifyRequest does.
        var snapshot = included
        var targetOpt = snapshot[HashKey(token)]
        if targetOpt == nil, let stored = await store.getByHash(token) {
            snapshot[HashKey(token)] = stored
            targetOpt = stored
        }
        guard let target = targetOpt else { return false }
        var frontier: [[UInt8]] = []
        func enqueue(_ e: Entity) {
            for k in ["parent", "granter", "grantee"] { if let h = e.data.bytesAt(k) { frontier.append(h) } }
            if let mg = Capability.multiGranter(of: e) { frontier.append(contentsOf: mg.signers) }
        }
        enqueue(target)
        var guardCount = 0
        while let h = frontier.popLast(), guardCount < 256 {
            guardCount += 1
            let key = HashKey(h)
            if snapshot[key] == nil, let stored = await store.getByHash(h) {
                snapshot[key] = stored
                enqueue(stored)
            } else if let e = snapshot[key] {
                enqueue(e)
            }
        }
        let resolver: Capability.Resolver = { h in snapshot[HashKey(h)] }
        guard Capability.verifyChainSignatureAndRoot(
            target, included: included, localPeerID: localPeerID, resolve: resolver,
            granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: snapshot) }),
              let chain = Capability.collectChain(target, resolve: resolver) else { return false }
        if let mg = Capability.multiGranter(of: target) {
            // The target is the group root: the author withdraws its own signature.
            guard mg.signers.contains(where: { $0.elementsEqual(author) }),
                  let authorPeer = resolver(author), let th = target.contentHash else { return false }
            return Capability.signaturesTargeting(th, in: included).contains { sig in
                (sig.data.bytesAt("signer")?.elementsEqual(author) ?? false)
                    && Capability.verifySignature(sig, by: authorPeer)
            }
        }
        // Single-granter links only: a K-of-N root's `granter` is a map, so
        // `bytesAt("granter")` is nil and its constituents never match here.
        return chain.contains { link in link.data.bytesAt("granter").map { $0.elementsEqual(author) } ?? false }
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

    func invokeHandler(pattern: String, operation: String, requestID: String, ctx: HandlerContext) async -> BuiltEntity {
        do {
            switch pattern {
            case "system/tree": return try await treeHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/handler": return try await handlersHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/capability": return try await capabilityHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/type": return try await typeHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/validate/echo": return try await echoHandler(operation: operation, requestID: requestID, ctx: ctx)
            case "system/validate/dispatch-outbound": return try await dispatchOutboundHandler(operation: operation, requestID: requestID, ctx: ctx)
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

    func fallbackError() -> BuiltEntity {
        // Only reachable if codec encoding itself fails (it does not for these
        // fixed shapes). A non-throwing last resort so dispatch always returns.
        let e = Entity(type: "system/protocol/error", data: .textMap([("code", .text("internal_error"))]), contentHash: nil)
        return BuiltEntity(entity: e, hash: [], bytes: [])
    }

    func isConnectPath(_ uri: String) -> Bool {
        uri == "system/protocol/connect" || uri.hasSuffix("/system/protocol/connect")
    }

    /// Strip the /{peer}/ prefix from a canonical handler pattern to the relative
    /// form used in grants/scopes ("system/tree").
    func patternRelative(_ patternPath: String) -> String {
        // patternPath is /{peer}/rest — drop "/" + peer + "/".
        let trimmed = patternPath.hasPrefix("/") ? String(patternPath.dropFirst()) : patternPath
        if let slash = trimmed.firstIndex(of: "/") { return String(trimmed[trimmed.index(after: slash)...]) }
        return trimmed
    }

    // MARK: - Signature ingestion (§6.5 dispatcher-level)

    ///
    /// The envelope's OWN signature is not ingested (§6.5, 0.8.3.18 — R-o): one whose
    /// `target` is the root's content_hash is consumed by verify_request and
    /// dereferenced by nothing after it, and binding it would persist one entry per
    /// request, which §4.10(b) forbids. Skipped in the content store and the tree
    /// alike; every other signature (a capability's, carried in the same envelope) is
    /// ingested as before. This is the peer's ONE ingestion path: the inbound request.
    /// Nothing is ingested from a response (the outbound client and the §7a
    /// dispatch-outbound leg read the response and store none of it).
    func ingestSignatures(_ env: Envelope) async {
        let rootHash = env.root.contentHash ?? (try? env.root.computeContentHash()) ?? []
        for (_, e) in env.included where e.type == "system/signature" {
            if let t = e.data.bytesAt("target"), !rootHash.isEmpty, t.elementsEqual(rootHash) { continue }
            await store.putEntity(e)
            guard let signerHash = e.data.bytesAt("signer"), let target = e.data.bytesAt("target") else { continue }
            // recover signer peer_id; ingest its peer entity if present.
            let signerPeer = (await store.getByHash(signerHash)) ?? env.included(signerHash)
            guard let sp = signerPeer, sp.data.bytesAt("public_key") != nil else { continue }
            await store.putEntity(sp)
            // §7.4 peer_id_of: a signer whose key_type has no peer_id is NOT bound.
            guard let peerID = Capability.peerIDOf(sp) else { continue }
            // S-10 (post-0.8.3.25 rev 4): no first-come guard here. `Store.bind` binds
            // only a signature that verifies at its slot, reclaims a slot holding one
            // that does not, and never displaces a verified one — a first-come check
            // let a junk signature carried first suppress the genuine one for good.
            let path = "/" + peerID + "/system/signature/" + Hex.encode(target)
            await store.bind(path: path, e)
        }
    }

    // MARK: - granter-frame resolution (§5.5a)

    /// The granter peer_id of a cap, by resolving granter → system/peer → peer_id.
    /// Async path (uses the store).
    func granterPeerID(of cap: Entity) async -> String? {
        guard let granterHash = cap.data.bytesAt("granter") else { return nil }
        let peer = await store.getByHash(granterHash)
        guard let peer, peer.data.bytesAt("public_key") != nil else {
            // self-cap: granter is our own identity.
            if granterHash.elementsEqual(identity.identityHash) { return localPeerID }
            return nil
        }
        return Capability.peerIDOf(peer)   // §7.4: nil for a key_type we do not verify
    }

}

/// Wall-clock milliseconds since the Unix epoch (§6.2 timestamp convention).
func nowMillis() -> UInt64 {
    var ts = timespec()
    clock_gettime(CLOCK_REALTIME, &ts)
    return UInt64(ts.tv_sec) * 1000 + UInt64(ts.tv_nsec) / 1_000_000
}
