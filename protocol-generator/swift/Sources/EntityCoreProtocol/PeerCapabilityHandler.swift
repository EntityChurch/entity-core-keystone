// PeerCapabilityHandler.swift — capability + handlers handlers, §7a handlers.
//
// §6.2 capability handler (request/delegate/revoke/configure), §6.13a handlers
// handler (register/unregister — the FIVE normative writes; a 501-stub is
// NON-CONFORMANT), and GUIDE-CONFORMANCE §7a (echo / dispatch-outbound). Extension
// of `Peer`.

import Crypto

extension Peer {

    // MARK: - Handlers handler (§6.2 / §6.13a) — register / unregister

    func handlersHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        switch operation {
        case "register":
            // §6.2: pattern from effective_targets(EXECUTE.resource, local_peer_id)[0]
            // (system/handler/{pattern}), canonicalized (`handlerPattern`).
            let pattern: String
            switch handlerPattern(ctx.execute) {
            case let .pattern(pt): pattern = pt
            case let .refused(status, code): return try errorResponse(requestID: requestID, status: status, code: code)
            }
            // -41-C F4 (DRAFT 2/3): the pattern is the RESOURCE's (above); `manifest.pattern` is an
            // optional descriptive copy of it (§3.7, §3.12 "MUST match"). Present and differing
            // from the derived pattern BY BYTES → 400 manifest_pattern_mismatch, nothing installed.
            // BEFORE (until 2026-12-01): the field was never compared (and never stored), so a
            // manifest naming another pattern installed silently at the resource's.
            if let mp = manifestData(params(ctx.execute))?.mapValue("pattern"), mp != .null {
                guard let s = mp.textValue, Array(s.utf8) == Array(pattern.utf8) else {
                    return try errorResponse(requestID: requestID, status: 400, code: "manifest_pattern_mismatch")
                }
            }
            // §6.2: user-installed handlers MUST NOT register at system/* paths.
            if isReservedSystemPattern(pattern) {
                // ASCII-ONLY IN A WIRE-VISIBLE STRING (AGENTS.md, ratified on two
                // independent crashes). A `§` in an error `message` is CBOR-text-encoded
                // and sent; Oz's compiled string constant was corrupted by one and Io's
                // own UTF-8 validator rejected byte-correct UTF-8, killing the process
                // and cascading 104 FAILs. The citation stays, spelled "section", and
                // `§` stays in comments, which are never encoded.
                return try errorResponse(requestID: requestID, status: 403, code: "forbidden_pattern",
                    message: "section 6.2: user-installed handlers MUST NOT register at system/* paths: " + pattern)
            }
            // -F F17 (Amendment 5 §14.4, §6.2 `register` as replaced: `presented =
            // authority_of_this_access(request, ctx)`; `if not own_act and presented is null:
            // return error(403, "capability_denied")`): the authority this register's access runs
            // under — the principal's capability when it serves a caller's request (every request
            // dispatch delivers here), or the executing handler's own grant when a handler
            // registers on its own behalf (`ctx.ownBehalfGrant`, set only by the in-process seat
            // `registerOnOwnBehalf`). The peer's own act never reaches this handler: it is the
            // explicit `RegisterAuthority.ownAct` of a direct `registerHandler` call. So neither
            // present is a mint at no authority → 403 capability_denied, nothing written.
            // BEFORE (until 2026-12-07): a null caller capability was read as no bound — an empty
            // requested scope installed, with an empty grant carrying no `minted_under`, as if it
            // were the peer's own act; a non-empty one answered 403 scope_exceeds_authority.
            guard let presented = ctx.callerCapability ?? ctx.ownBehalfGrant else {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            let mintAt = nowMillis()
            // core 0.8.4.18 register (rule 4, -N): carried = mint_caveats(chain_of(presented),
            // now()). chain_of is the request's chain for a caller's capability; for a handler
            // registering on its own behalf, its grant followed by the chain its `minted_under`
            // names (a hop is a holder). A presented capability never carries `minted_under` (§5.2
            // step 3 refuses it), so the field tells the two apart. A denying chain refuses a
            // non-empty grant scope, 403 capability_denied, before rule 1 and before the first
            // write; the grant is clamped within the carried ttl (rules 2 and 4) and carries no
            // depth caveat: the text's grant has none.
            // PLANT P-N-REGD: drop the refusal -> M1NTests' "N G" deny rows red (no oracle row
            // drives it). PLANT P-N-REG: drop the ttl term -> the oracle's
            // caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry red.
            let carried: Capability.MintCarry
            if case .link = Peer.mintedUnder(presented) {
                // `storedMintChain`: the grant, then every hop, `minted_under` at each. A chain
                // that cannot be read bounds as a denial.
                if let chain = await storedMintChain(presented) {
                    carried = Capability.mintCaveats(chain, now: mintAt, createdAt: mintAt)
                } else {
                    carried = Capability.MintCarry(denied: true, ttl: nil, depth: 0)
                }
            } else {
                carried = await presentedCarry(presented, view: ctx.included, createdAt: mintAt)
            }
            if carried.denied && !callerRegisteredGrantScope(params(ctx.execute)).isEmpty {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            // S-15 (B1): a handler a CALLER registers gets a grant ⊆ the caller's presented
            // capability, by `request`'s subset test — beyond it, 403
            // scope_exceeds_authority, before anything is written. F17: the same bound for a
            // handler registering on its own behalf, against its own grant.
            // Each side in its own frame (§5.5a surface 4, 0.8.3.32): `presentedFrame` for a
            // caller's capability; a handler's own grant is granted by THIS peer
            // (`validateOwnGrant` checks its granter), so its frame is local.
            let frame: String? = ctx.callerCapability != nil ? await presentedFrame(ctx) : localPeerID
            if !scopeWithinCaller(callerRegisteredGrantScope(params(ctx.execute)), Capability.grants(of: presented),
                                  presentedFrame: frame) {
                return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
            }
            // §6.2 *Mints at a caller's request* rule 2 (0.8.3.26): the grant's `expires_at`
            // is the presented capability's and its `created_at` is the mint time; one that
            // would not be later is refused, 403 capability_expired — a peer never stores a
            // grant that is already empty. Nothing is written.
            // core 0.8.4.18: MIN_DEFINED(presented.expires_at, now + carried.ttl) (rules 2 and 4).
            let carryExpiry = carried.ttlTerm(mintAt)
            if let e = Capability.minDefined([presented.data.uintAt("expires_at"), carryExpiry]), e <= mintAt {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_expired")
            }
            // B1 (rev-14 M1 round): every write register makes is a `system/tree:put` under
            // the handlers handler's OWN grant — checked before any of them. A valid grant
            // that does not cover one is 403 capability_denied, and nothing is written.
            guard await ownGrantPermits(ctx, paths: registrationPaths(pattern: pattern)) else {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            // The five §6.13a writes (manifest, types, grant, grant-sig, interface), the grant
            // attenuated from the caller's presented capability (S-15 rules 2–3), and what
            // verifying that capability later needs persisted (S-10, B5).
            // K9: a register reaching this handler is never the peer's own act (F17: it runs
            // under `presented`), and so performs all five writes, an empty grant scope included.
            guard let grant = try await registerHandler(pattern: pattern, request: params(ctx.execute),
                                                        authority: .presented(presented), view: ctx.included,
                                                        createdAt: mintAt, carryExpiry: carryExpiry) else {
                return try errorResponse(requestID: requestID, status: 500, code: "internal_error")
            }
            // register-result (§3.12): `{pattern, grant}`, the grant the handler now holds,
            // inline. BEFORE (2026-10-11): `{pattern, registered: true}` — `grant` is
            // required and `registered` is no field of the type; go's K-37 row
            // (`s15_register_within_caller_is_that_grant`) read an empty grant.
            let result = try Model.make(type: "system/handler/register-result", fields: [
                ("pattern", .text(pattern)), ("grant", grant.data),
            ])
            return try okResponse(requestID: requestID, result: result)

        case "unregister":
            let pattern: String
            switch handlerPattern(ctx.execute) {
            case let .pattern(pt): pattern = pt
            case let .refused(status, code): return try errorResponse(requestID: requestID, status: status, code: code)
            }
            // §6.2 `unregister` (0.8.3.26): "A path that holds no `system/handler` entity
            // answers `404 not_registered` and nothing is unbound" — so a revocation marker or
            // a policy entry is never removed through it. Checked first: nothing is written.
            guard let h = await store.getAt(path: "/" + localPeerID + "/" + pattern), h.type == "system/handler" else {
                return try errorResponse(requestID: requestID, status: 404, code: "not_registered")
            }
            // D6 (rev-11 M1 round): the grow-only guard that stood here is deleted with the
            // reservation — unregister is authorized by the ordinary capability check. B1
            // (rev-14 M1 round): its unbinds are the handlers handler's own writes, checked
            // against its declared scope before any of them — so a `system/…` pattern, which
            // register can never have written, is out of its reach (403 capability_denied).
            guard await ownGrantPermits(ctx, paths: registrationPaths(pattern: pattern)) else {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            try await unregisterHandler(pattern: pattern)
            let ok = try Model.emptyParams()
            return try okResponse(requestID: requestID, result: ok)

        default:
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
    }

    /// The canonical paths `register` writes for `pattern` under its own grant (and `unregister`
    /// unbinds). The grant's signature is NOT among them: it is kept through `keep` once the grant
    /// is bound (C DRAFT 7 item 3c — the peer's own handlers keep through keep, and none holds a
    /// grant over any `system/signature/` path). BEFORE (DRAFT 5): `p + "system/signature/00"`
    /// stood for the grant-signature pointer, covered by a `system/signature/*` own grant.
    func registrationPaths(pattern: String) -> [String] {
        let p = "/" + localPeerID + "/"
        return [p + pattern, p + "system/handler/" + pattern, p + "system/capability/grants/" + pattern]
    }

    /// The five §6.13a/§6.2 normative writes for `register`. `request` is the
    /// `system/handler/register-request` data (`manifest`, `requested_scope`, ...);
    /// `nil` is a register with no request body, which declares nothing.
    ///
    /// `grant_scope = requested_scope or internal_scope or []` (revision 14 S-15) — for every
    /// handler, the peer's own included. BEFORE (rev-12 tree): a handler the PEER registered
    /// with no declared scope took 0.8.2.3's default self-grant `{*, *, /*/*}`.
    ///
    /// `authority` (-F F17, Amendment 5 §14.4): the authority this register's access runs under,
    /// stated explicitly (`RegisterAuthority`) so that a null is never read as the peer's own act.
    /// `.presented(cap)` — a caller's presented capability (S-15) or, for a handler registering on
    /// its own behalf, that handler's own grant: the grant then carries `expires_at` = `cap`'s
    /// (none if it has none) and `minted_under` = its content hash, both set here and never read
    /// from the request; and `cap`'s chain is persisted (`persistAuthority`). The caller bounds
    /// the requested scope by `cap` BEFORE calling (`handlersHandler`). `.ownAct` — the peer's own
    /// act: no `minted_under`, no `expires_at`, no bound.
    /// BEFORE (until 2026-12-07): `presented: Entity?` with `nil` read as the peer's own act, and
    /// an `atCallerRequest` flag beside it; the handlers handler passed a null caller capability
    /// through as `nil`, so a register at no authority minted an unbounded grant.
    ///
    /// K9 (keystone drift 3, 2026-12-07; §6.2's register pseudocode, `no_grant_scope` → grant
    /// absent, *"writes 3 and 4 do not occur"*): the PEER'S OWN `register` (`.ownAct` — the
    /// administrative entry; F17: keyed on the own act, never on the absence of a capability) of a COMPILED
    /// handler (no `expression_path`) with an EMPTY grant scope (the request's `requested_scope`
    /// and the manifest's `internal_scope` each absent or empty — `grantScopeEmpty`'s reading;
    /// `max_scope` never counts) mints NO grant: no issuance record, no grant (write 3), no grant
    /// signature (write 4); the manifest and interface are written, and `nil` is returned.
    /// Dispatch then takes §6.5 item 2's no-grant-scope exception for it (K8). A register AT A
    /// CALLER'S REQUEST performs all five writes whatever its scope, an empty grant included.
    /// BEFORE (until 2026-12-07): the peer's own register wrote an EMPTY grant (and its record).
    @discardableResult
    func registerHandler(pattern: String, request: CBORValue? = nil, authority: RegisterAuthority,
                         view: [HashKey: Entity] = [:], createdAt: UInt64? = nil,
                         carryExpiry: UInt64? = nil) async throws -> BuiltEntity? {
        // F17: `own_act` / `presented`, read once from the explicit authority.
        let presented: Entity?
        switch authority {
        case .ownAct: presented = nil
        case .presented(let cap): presented = cap
        }
        let p = identity.peerID
        // The manifest arrives as a plain map (§3.12 `manifest: system/handler/manifest`);
        // a materialized `{type, data}` wrapper is tolerated and unwrapped.
        var manifest = request?.mapValue("manifest")
        if let m = manifest, m.mapValue("type")?.textValue != nil, let d = m.mapValue("data") { manifest = d }
        // 1. manifest at pattern path. §6.13 process_registration carries `max_scope`,
        // `internal_scope` and `expression_path` onto the handler entity. `max_scope`
        // is the handler's SERVE BOUND (§6.3, 0.8.3.2): dropped here, `serveBound` can
        // never see it. It was declared in the type floor and carried nowhere until
        // 2026-10-01. Each is carried only when present — absent stays absent.
        var handlerFields: [(String, CBORValue)] = [("interface", .text("system/handler/" + pattern))]
        for key in ["max_scope", "internal_scope", "expression_path"] {
            if let v = manifest?.mapValue(key) { handlerFields.append((key, v)) }
        }
        // core 0.8.4.13 -J (§6.2 `process_registration`): `expression: bound_hash(expression_path)`
        // — the content hash of the expression bound there NOW, absent when none is bound (and
        // when `expression_path` is absent). Dispatch runs only this expression (`expressionAdmission`).
        if let ep = manifest?.mapValue("expression_path"), let bound = await expressionBoundHash(ep) {
            handlerFields.append(("expression", .bytes(bound)))
        }
        let handlerEntity = try Model.make(type: "system/handler", fields: handlerFields)
        // K9: the peer's own register of a compiled handler with no grant scope — writes 1 and 5.
        if case .ownAct = authority, manifest?.mapValue("expression_path") == nil,
           [request?.mapValue("requested_scope"), manifest?.mapValue("internal_scope")].allSatisfy({
               $0 == nil || $0?.arrayValue?.isEmpty == true }) {
            await store.bind(path: "/" + p + "/" + pattern, handlerEntity.entity)
            // A grant left by an earlier registration at this pattern goes (its signature stays),
            // as `installHandler` does for a built-in: the handler now holds none.
            let stale = "/" + p + "/system/capability/grants/" + pattern
            if await store.getAt(path: stale) != nil { await store.unbind(path: stale) }
            let iface = try Model.make(type: "system/handler/interface", fields: [
                ("pattern", .text(pattern)), ("name", .text(pattern)),
            ])
            await store.bind(path: "/" + p + "/system/handler/" + pattern, iface.entity)
            return nil
        }
        // 3 (built first). grant at system/capability/grants/{pattern}. An ABSENT scope falls
        // through; an explicit `[]` is KEPT ("MAY be empty").
        let grantScope = declaredGrantScope(request) ?? []
        func buildGrant(_ at: UInt64) throws -> BuiltEntity {
            var grantFields: [(String, CBORValue)] = [
                ("grants", .array(grantScope)),
                ("granter", .bytes(identity.identityHash)),
                ("grantee", .bytes(identity.identityHash)),
                ("created_at", .uint(at)),
                ("nonce", Peer.mintNonce()),  // 0.8.3.34 §3.6
            ]
            if let cap = presented {
                // core 0.8.4.18 rules 2 and 4: no later than the presented authority's, nor than
                // the mint time plus the carried max_delegation_ttl (`carryExpiry`).
                if let e = Capability.minDefined([cap.data.uintAt("expires_at"), carryExpiry]) {
                    grantFields.append(("expires_at", .uint(e)))
                }
                // B C-10: S-15 rule 3's link is `minted_under`, never §5.5's `parent`.
                if let h = cap.contentHash { grantFields.append(("minted_under", .bytes(h))) }
            }
            return try Model.make(type: "system/capability/token", data: .textMap(grantFields))
        }
        // -K DRAFT 2 K3 (§11 row 1): the handler grant the peer mints is a presentable root
        // ("the handler grants the peer mints for itself (§6.8) are roots of this kind"), so it
        // is RECORDED — FIRST, before any of the five writes, so a failed record write fails the
        // registration with nothing written (`IssuanceError`, answered `500 storage_error`).
        // Distinct bytes from any root already recorded (two equal grants minted in one
        // millisecond would be one token, ended together).
        var at = createdAt ?? nowMillis()
        var grant = try buildGrant(at)
        while await store.hashAt(path: issuanceRecordPath(grant.hash)) != nil {
            at += 1
            grant = try buildGrant(at)
        }
        guard await recordIssuance(grant) else { throw IssuanceError.recordWriteFailed }
        // 1. manifest at pattern path.
        await store.bind(path: "/" + p + "/" + pattern, handlerEntity.entity)
        // 2. (types installed per register-request.types — none in the minimal core path.)
        let grantPath = "/" + p + "/system/capability/grants/" + pattern
        // S-10 (B5): what verifying `minted_under` later needs, persisted as the grant binds —
        // each link retained against this grant (C DRAFT 10 item 3c), then the grant bound, then
        // each link's signature kept (`persistAuthority`'s order). BEFORE (until 2026-11-03): the
        // chain was persisted ahead of the manifest write and retained with no owner.
        if let cap = presented {
            await persistAuthority(cap, view: view, owner: grant.entity, at: grantPath)
        } else {
            await store.bind(path: grantPath, grant.entity)
        }
        // 4. grant-signature at system/signature/{grant_hash} (§3.5 invariant pointer), kept
        // through `keep` with the peer's own identity now that the grant is bound (held).
        // BEFORE (DRAFT 5): bound directly at the pointer under the handler's own grant.
        let sig = try identity.signatureEntity(target: grant.hash)
        await keep(signature: sig.entity, identity: identity.peerEntity.entity)
        // 5. interface at system/handler/{pattern}.
        let iface = try Model.make(type: "system/handler/interface", fields: [
            ("pattern", .text(pattern)), ("name", .text(pattern)),
        ])
        await store.bind(path: "/" + p + "/system/handler/" + pattern, iface.entity)
        return grant
    }

    /// -F F17 (Amendment 5 §14.4): THE AUTHORITY A `register`'S ACCESS RUNS UNDER — §6.2's
    /// `presented = authority_of_this_access(request, ctx)` and `own_act = ctx.peer_own_act` as ONE
    /// explicit value, so no null is ever read as the peer's own act (§5.2's three-valued
    /// authority; F13's shape at `register`).
    enum RegisterAuthority {
        /// The peer's own act (startup, local configuration): no bound, no `minted_under`, no
        /// `expires_at`, and K9's no-grant-scope rule applies. An explicit state, set only by a
        /// direct in-process call of `registerHandler` — the administrative entry — and reachable
        /// from no request and from no handler's sub-dispatch. (Bootstrap does not reach
        /// `register`: `installHandler` is the peer's own write of its built-ins.)
        case ownAct
        /// An authority that bounds the mint and that the grant is minted under: the principal's
        /// capability for a register serving a caller's request, or the executing handler's own
        /// grant for one a handler makes on its own behalf (§6.8's table).
        case presented(Entity)
    }

    /// -F F17 (Amendment 5 §14.4) — THE IN-PROCESS SEAT for a handler registering ON ITS OWN BEHALF
    /// (§6.8: *"For autonomous operations (no external caller) … The handler grant is the sole
    /// authority"*). Shaped like the own-act seat (a direct call, unreachable from the wire and
    /// from every handler; no handler on this peer registers on its own behalf, so this is the one
    /// road). The executing handler at `handler` (peer-relative pattern) must hold a valid own
    /// grant (`validateOwnGrant`, as dispatch validates it) that covers `system/handler`
    /// `register` at `resource` (`check_grant_covers`, in this peer's frame — the grant's granter
    /// is this peer), else 403 capability_denied and nothing is written. Then `register` runs in
    /// the handlers handler with NO caller capability and that grant as `ctx.ownBehalfGrant`: the
    /// requested scope must be within it (403 scope_exceeds_authority), and the grant minted
    /// carries `minted_under` = its content hash and its `expires_at`, exactly as under a caller's
    /// capability. `request` is the `system/handler/register-request` data.
    func registerOnOwnBehalf(handler: String, resource: String, request: CBORValue,
                             requestID: String = "own-behalf-register") async throws -> BuiltEntity {
        let rt = Capability.ResourceTarget(targets: [resource], exclude: [])
        guard let own = await validateOwnGrant(pattern: handler),
              Capability.checkGrantCovers(handlerPath: "system/handler", operation: "register",
                                          resourceTarget: rt, capability: own,
                                          localPeerID: localPeerID, frame: localPeerID) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        let params = try Model.make(type: "system/handler/register-request", data: request)
        let exec = try Wire.buildExecute(requestID: requestID, uri: "system/handler", operation: "register",
                                         params: params, author: identity.identityHash, resourceTargets: [resource])
        let ctx = HandlerContext(execute: exec.entity, included: [:], pattern: "system/handler", suffix: "",
                                 resourceTarget: rt, callerIdentityHash: identity.identityHash,
                                 callerCapability: nil, handlerGrant: await validateOwnGrant(pattern: "system/handler"),
                                 serveBound: nil, outbound: nil, ownBehalfGrant: own)
        return try await handlersHandler(operation: "register", requestID: requestID, ctx: ctx)
    }

    /// Revision 14 S-10, *a handler that stores authority for later* (rev-14 M1 round, B5):
    /// `register` and `configure` store a `parent` naming the caller's presented capability;
    /// S-7's `is_revoked` resolves that link and every ancestor later, from the store, and reads
    /// one that does not resolve as revoked.
    ///
    /// Companion item 20 (DRAFT 7): "A handler that stores a capability to wield or present after
    /// the request stores, as its own effect, every link, and then keeps each link's signature
    /// with its granter's identity (system/signature:keep, which stores the identity). The links
    /// are held for as long as the authority is." So, walked from the presented capability to its
    /// root (each entity resolved through the request's view, `included`, then the store): each
    /// LINK goes to the content store and is RETAINED (`Store.retain` — the declared retention
    /// C DRAFT 6's *held* reads); then each candidate signature over it by an EXPECTED signer (its
    /// granter, each signer for a K-of-N root — never a party the link does not name, which would
    /// let the caller choose what is stored) is kept through `keep` (steps b–f) with that
    /// signer's `system/peer`. No `system/peer` is stored as a separate step: keep stores the
    /// identity of each signature it keeps, and a carried identity that signs no link (the leaf
    /// grantee's) is not stored.
    ///
    /// BEFORE (2026-10-25, DRAFT 5): every granter AND grantee `system/peer` was stored as a
    /// separate step, the math was checked here, and each signature was bound at its pointer
    /// directly — under a `system/signature/*` grant in the handlers handler's own scope. C DRAFT
    /// 7 item 3c: no grant over any `system/signature/` path, the peer's own handlers included.
    ///
    /// C DRAFT 10 item 3c (post-0.8.3.30, core @ eed0a1d): each link is retained against `owner`,
    /// the entity whose binding the chain serves — the handler grant `register` binds at
    /// `system/capability/grants/{pattern}`, the policy entry `configure` binds — and is held only
    /// while that owner is bound somewhere (`Store.held`). So this binds `owner` at `ownerPath`
    /// itself, in the one order that works: RETAIN every link → BIND the owner → KEEP each link's
    /// signature. `keep` refuses a target that is not held, and a link retained for an owner not
    /// yet bound is not held, so the signatures are kept only once the owner is bound.
    /// BEFORE (until 2026-11-03): one pass retained with no owner and kept as it walked, and the
    /// caller bound its grant or entry afterwards.
    /// core 0.8.4.18 §6.2 *Mints at a caller's request* rule 4 (-N): what the PRESENTED
    /// capability's chain carries to a mint made at `createdAt` (`Capability.mintCaveats`, the
    /// minted authority in the leaf's child's place). The chain resolves through the request's view
    /// (`included`, then the store); it was verified there, so a link that does not resolve cannot
    /// occur, and reads as a denial.
    func presentedCarry(_ cap: Entity, view: [HashKey: Entity], createdAt: UInt64) async -> Capability.MintCarry {
        guard let chain = await collectChainThrough(cap, view: view) else {
            return Capability.MintCarry(denied: true, ttl: nil, depth: 0)
        }
        return Capability.mintCaveats(chain, now: createdAt, createdAt: createdAt)
    }

    /// §5.5's collection (`Capability.collectChain`) through `view`, then the store, which is
    /// async here. `nil` on a link that does not resolve or past the depth bound.
    func collectChainThrough(_ cap: Entity, view: [HashKey: Entity]) async -> [Entity]? {
        var chain: [Entity] = []
        var current = cap
        for _ in 0...64 {
            chain.append(current)
            guard let ph = current.data.bytesAt("parent") else { return chain }
            if let e = view[HashKey(ph)] { current = e } else if let e = await store.getByHash(ph) { current = e } else { return nil }
        }
        return nil
    }

    /// The chain rule 4 reads for STORED authority (core 0.8.4.18 §6.2 *Mints at a caller's
    /// request* rule 4, "a hop is a holder"): `head`, then each hop — `minted_under` where the
    /// link carries it, else §5.5's `parent` — resolved from durable state (rule 3 persisted it),
    /// to the link with neither. For a policy entry, `head` is the token its `minted_under` names;
    /// for a handler's own-behalf mint, the handler's grant. `nil` where a hop does not decode or
    /// resolve, or past the depth bound.
    /// OURS, decided 2026-12-21 (routed to arch): the walk follows `minted_under` at EVERY hop.
    /// The text: "the chain this rule reads is the grant followed by the chain its minted_under
    /// names", and "every mint a handler makes on its own behalf, is bounded by the caveats of the
    /// caller whose request created that authority"; a grant "carries no delegation_caveats of its
    /// own: a later mint by the handler reads them through its minted_under". Read as §5.5's chain
    /// of the named token alone, a handler two own-behalf hops down reads [G2, G1] and the
    /// caller's caveats drop out. BEFORE (2026-12-21, first build): `collectChainThrough` over the
    /// named token (parent links only).
    /// PLANT P-N-HOP (follow `parent` only) -> M1NTests' testNHOwnBehalfHops deny row red.
    func storedMintChain(_ head: Entity) async -> [Entity]? {
        var chain: [Entity] = []
        var current = head
        for _ in 0...64 {
            chain.append(current)
            let hop: [UInt8]
            switch Peer.mintedUnder(current) {
            case .undecodable: return nil
            case .link(let h): hop = h
            case .absent:
                guard let ph = current.data.bytesAt("parent") else { return chain }
                hop = ph
            }
            guard let next = await store.getByHash(hop) else { return nil }
            current = next
        }
        return nil
    }

    /// The `delegation_caveats` a token minted under rule 4 carries (core 0.8.4.18, -N): the
    /// depth `mintCaveats` gives, and nothing else.
    nonisolated static func carriedDepthField(_ d: UInt64) -> (String, CBORValue) {
        ("delegation_caveats", CBORValue.textMap([("max_delegation_depth", .uint(d))]))
    }

    func persistAuthority(_ cap: Entity, view: [HashKey: Entity], owner: Entity, at ownerPath: String) async {
        func resolve(_ h: [UInt8]) async -> Entity? {
            if let e = await store.getByHash(h) { return e }
            return view[HashKey(h)]
        }
        let ownerHash = owner.contentHash ?? []
        var toKeep: [(sig: Entity, identity: Entity)] = []
        var current: Entity? = cap
        var seen = Set<HashKey>()
        for _ in 0..<256 {
            guard let link = current, let lh = link.contentHash, seen.insert(HashKey(lh)).inserted else { break }
            if await store.getByHash(lh) == nil { await store.putEntity(link) }
            await store.retain(lh, owner: ownerHash)
            let signers = Capability.multiGranter(of: link)?.signers ?? (link.data.bytesAt("granter").map { [$0] } ?? [])
            for sig in Capability.signaturesTargeting(lh, in: view) {
                guard let sh = sig.data.bytesAt("signer"), signers.contains(where: { $0.elementsEqual(sh) }),
                      let sp = await resolve(sh), sp.type == "system/peer" else { continue }
                toKeep.append((sig, sp))
            }
            guard let ph = link.data.bytesAt("parent") else { break }
            current = await resolve(ph)
        }
        await store.bind(path: ownerPath, owner)
        for k in toKeep {
            await keep(signature: k.sig, identity: k.identity)  // keep judges; a refusal stores nothing
        }
    }

    /// `unregister` (post-0.8.3.25 rev 5, §6.2 / §6.13(a)): unbinds the manifest, the
    /// interface and the grant at `system/capability/grants/{pattern}`. **It removes no
    /// signature** (§6.2 as amended by post-0.8.3.30 C DRAFT 2 §2 item 5 — the clause "a
    /// verified signature binding is never displaced" is struck with the rule it cited): a
    /// signature is not authority (markers are, S-7); an orphaned one is harmless. BEFORE
    /// (2026-10-08): it unbound `system/signature/{hex(grant)}` for whatever token the
    /// grant path named at the time — a path anyone with a capability on it can rebind
    /// to another token this peer signed, deleting that token's verified signature.
    func unregisterHandler(pattern: String) async throws {
        let p = identity.peerID
        await store.unbind(path: "/" + p + "/" + pattern)
        await store.unbind(path: "/" + p + "/system/capability/grants/" + pattern)
        await store.unbind(path: "/" + p + "/system/handler/" + pattern)
    }

    /// §6.2 *Mints at a caller's request* rule 2 (0.8.3.26): a mint carries the presented
    /// capability's `expires_at`; "A mint whose `expires_at` would not be later than its
    /// `created_at` (the mint time) is refused". A presented capability with no `expires_at`
    /// imposes none; the peer's own act (`nil`) imposes none.
    func mintWouldBeEmpty(presented: Entity?, createdAt: UInt64) -> Bool {
        guard let e = presented?.data.uintAt("expires_at") else { return false }
        return e <= createdAt
    }

    /// The grant scope a register request DECLARES: `requested_scope` READ FROM THE REQUEST
    /// (§3.12: a member of `register-request`), else the manifest's `internal_scope`; `nil` =
    /// declares none. -41-C F3 (DRAFT 3): never from the manifest, which has no such member.
    /// BEFORE (until 2026-12-01): a `manifest.requested_scope` was read when the request had none.
    func declaredGrantScope(_ request: CBORValue?) -> [CBORValue]? {
        if let rs = request?.mapValue("requested_scope")?.arrayValue { return rs }
        return manifestData(request)?.mapValue("internal_scope")?.arrayValue
    }

    /// The register request's manifest as a plain map: `manifest` arrives as a map, or as an
    /// entity wrapper `{type, data}` whose `data` is the map.
    func manifestData(_ request: CBORValue?) -> CBORValue? {
        var manifest = request?.mapValue("manifest")
        if let m = manifest, m.mapValue("type")?.textValue != nil, let d = m.mapValue("data") { manifest = d }
        return manifest
    }

    /// The grant a CALLER's register mints (S-15): what it declares, else empty.
    func callerRegisteredGrantScope(_ request: CBORValue?) -> [CBORValue] {
        declaredGrantScope(request) ?? []
    }

    /// S-15: every grant in `scope` ⊆ the caller's presented capability, by the subset
    /// test `capability:request` applies (§6.2). An empty scope is within anything.
    ///
    /// FRAMES (§5.5a surface 4, 0.8.3.32): what is minted is read in THIS peer's frame — this
    /// peer signs it — and the presented capability in ITS granter's frame
    /// (`presentedFrame`), resources dimension only (`grantSubset` keeps handlers, operations
    /// and the `peers` default local). A `nil` frame — a granter that does not resolve in the
    /// request's view — admits nothing; there is no fallback to the local frame (§6.5).
    /// BEFORE (until 2026-11-09, X-12): both sides were read in the LOCAL frame, which is
    /// true of the minted grant and false of a presented leaf another peer granted. A chain
    /// X→C holding /{X}/data/* minted /{P}/data/* from an ask of `data/*`, and refused the
    /// in-scope ask /{X}/data/sub/*.
    func scopeWithinCaller(_ scope: [CBORValue], _ callerGrants: [Capability.GrantEntry],
                           presentedFrame: String?) -> Bool {
        if scope.isEmpty { return true }
        guard let frame = presentedFrame else { return false }
        return scope.allSatisfy { g in
            Capability.grantCoveredBy(Capability.GrantEntry.from(g), callerGrants,
                                      childFrame: localPeerID, parentFrame: frame, localPeerID: localPeerID)
        }
    }

    /// The §5.5a frame the PRESENTED capability's resources are read in at a mint (surface 4):
    /// its granter's peer_id through the request's view — the frame dispatch already resolved
    /// (`ctx.callerFrame`), else resolved here through `included` and the store; a multi-sig
    /// root's is this peer's (`granterFrame`). No capability: this peer's own act, local.
    /// `nil` = the granter does not resolve, which the caller refuses.
    func presentedFrame(_ ctx: HandlerContext) async -> String? {
        if let f = ctx.callerFrame { return f }
        guard let cap = ctx.callerCapability else { return localPeerID }
        var view = ctx.included
        if let gh = cap.data.bytesAt("granter"), view[HashKey(gh)] == nil, let gp = await store.getByHash(gh) {
            view[HashKey(gh)] = gp
        }
        return granterFrame(of: cap, view: view)
    }

    /// §5.2 `check_grant_covers(handler_path, operation, resource_target, capability,
    /// local_peer_id)` with the two inputs the static transcription cannot resolve for itself:
    /// `frame_of(capability, local_peer_id, ctx)` — the capability's granter through the
    /// request's view (`ctx.callerFrame` when it is the capability dispatch resolved, else
    /// `included` and the store; a multi-sig root reads local; `nil` → DENY, no local
    /// fallback) — and `constraints_declared`'s set: the `constraint_keys` of the handler
    /// `handler_path` resolves to on this peer (§6.6), `[]` for another peer or no handler.
    func checkGrantCovers(handlerPath: String, operation: String,
                          resourceTarget: Capability.ResourceTarget?, capability: Entity?,
                          ctx: HandlerContext) async -> Bool {
        guard let cap = capability, cap.type == "system/capability/token" else { return false }
        var frame: String?
        if let f = ctx.callerFrame, let cc = ctx.callerCapability, cc.contentHash == cap.contentHash {
            frame = f
        } else if Capability.isMultiSig(cap) {
            frame = localPeerID
        } else {
            var view = ctx.included
            if let gh = cap.data.bytesAt("granter"), view[HashKey(gh)] == nil, let gp = await store.getByHash(gh) {
                view[HashKey(gh)] = gp
            }
            frame = granterFrame(of: cap, view: view)
        }
        var declared: Set<String> = []
        if Capability.extractPeer(handlerPath, localPeerID: localPeerID) == localPeerID,
           let canon = Capability.dispatchPath(handlerPath, localPeerID: localPeerID),
           let resolved = await resolveHandler(canon),
           let h = await store.getAt(path: resolved.pattern) {
            declared = Set(h.data.arrayAt("constraint_keys")?.compactMap { $0.textValue } ?? [])
        }
        return Capability.checkGrantCovers(
            handlerPath: handlerPath, operation: operation, resourceTarget: resourceTarget,
            capability: cap, localPeerID: localPeerID, frame: frame, declaredConstraintKeys: declared)
    }

    enum HandlerPatternDerivation { case pattern(String), refused(UInt64, String) }

    /// The install pattern `register` and `unregister` act on: §6.2 "read as
    /// `effective_targets(EXECUTE.resource, local_peer_id)[0]`", canonicalized in the local frame
    /// (as `put` does), so `system/handler/x`, `/{local}/system/handler/x` and
    /// `entity://{local}/system/handler/x` name one pattern `x`. A target in another peer's
    /// namespace, or outside `system/handler/`, installs nothing here: 400 invalid_resource.
    /// §6.2's cardinality, from the effective list: zero → 400 path_required, more than one →
    /// 400 ambiguous_resource, a single pattern target → 400 malformed_resource. BEFORE (until
    /// 2026-11-05): zero and many both answered ambiguous_resource and a pattern target
    /// installed at 200 (go b66e7eb's register_cardinality rows, outside --profile core).
    ///
    /// BEFORE (until 2026-11-03): `patternFromHandlerResource` took `resource.targets[0]` as sent
    /// — never the effective list — and cut it after the first `system/handler/` it found
    /// anywhere, so `/{other}/system/handler/x` installed `x` HERE, and a target with no
    /// `system/handler/` segment was installed as a pattern verbatim.
    func handlerPattern(_ execute: Entity) -> HandlerPatternDerivation {
        guard let eff = Capability.effectiveTargets(execute, localPeerID: localPeerID), !eff.isEmpty else {
            return .refused(400, "path_required")
        }
        guard eff.count == 1 else { return .refused(400, "ambiguous_resource") }
        // -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
        // BEFORE (until 2026-12-07): only the pattern case was refused.
        if isPatternPath(eff[0]) || eff[0].hasSuffix("/") { return .refused(400, "malformed_resource") }
        let prefix = "/" + localPeerID + "/system/handler/"
        let target = Capability.canonicalize(eff[0], frame: localPeerID)
        guard target.hasPrefix(prefix), target.count > prefix.count else {
            return .refused(400, "invalid_resource")
        }
        return .pattern(String(target.dropFirst(prefix.count)))
    }

    /// §6.2: user-installed handlers MUST NOT register at system/* paths.
    func isReservedSystemPattern(_ pattern: String) -> Bool {
        pattern == "system" || pattern.hasPrefix("system/")
    }

    // MARK: - Capability handler (§6.2)

    func capabilityHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        switch operation {
        case "request":
            return try await capabilityRequest(requestID: requestID, ctx: ctx)
        case "delegate":
            return try await capabilityDelegate(requestID: requestID, ctx: ctx)
        case "revoke":
            return try await capabilityRevoke(requestID: requestID, ctx: ctx)
        case "configure":
            return try await capabilityConfigure(requestID: requestID, ctx: ctx)
        default:
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
    }

    /// §6.2 request: mint a token bounded by the caller's authenticated cap (and
    /// the matched policy entry, if any). Subset-validation, not intersection.
    func capabilityRequest(requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        // §6.2 `system/capability/request`: `grants` is a REQUIRED array of grant-entries.
        // Absent or not an array is a malformed request — 400 invalid_request (Q-R R3,
        // 2026-10-03). Until then this answered `bad_request`, a code in no spec's §3.3 list.
        guard let p = params(ctx.execute), let requested = p.arrayAt("grants") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_request")
        }
        // §3.6 rule 1 (post-0.8.3.23 P-2): an unreadable requested grant is 400
        // invalid_request, BEFORE the subset bound — 403 is reserved for real excess.
        // Then (0.8.3.21) a minted capability carries only peer-ids — a `peers` value
        // that decodes in a form §1.5 does not admit is 400 unsupported_key_type.
        if let r = Capability.mintReadabilityRefusal(requested) ?? Capability.mintPeersRefusal(requested)
            ?? Capability.mintUnmatchablePatternRefusal(requested, localPeerID: localPeerID) {
            return try errorResponse(requestID: requestID, status: r.status, code: r.code)
        }
        guard let callerCap = ctx.callerCapability else {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        let createdAt = nowMillis()
        // core 0.8.4.18 §6.2 request step 2a, *Mints at a caller's request* rule 4 (-N): `request`
        // is judged as a delegation from the presented capability (`Capability.mintCaveats` over
        // its chain, the token in the child's place). A denial is 403 capability_denied BEFORE step
        // 3's scope bound — unless the ask's grants are empty, which pass nothing on (the token then
        // carries depth 0). `delegate` is §5.5's link, bounded by its parent, and not a mint under
        // this rule. BEFORE (until 2026-12-21): the caveats bound only a delegation link, so a
        // holder under no_delegation minted a fresh root through `request`.
        // PLANT P-N-REQ: drop the refusal -> M1NTests' "N R" deny + ORDER rows red, and the
        // oracle's caveat_mint_request_under_no_delegation_refused.
        let carry = await presentedCarry(callerCap, view: ctx.included, createdAt: createdAt)
        if carry.denied && !requested.isEmpty {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        // Validate each requested grant is a subset of the caller's authenticated cap.
        let callerGrants = Capability.grants(of: callerCap)
        // §6.2 MINT-TIME subset check — the capability-handler surface, NOT the §5.5 dispatch
        // chain walk. §5.5a surface 4 (0.8.3.32): the ask in THIS peer's frame, the presented
        // capability in its granter's (`scopeWithinCaller`, which carries the rule and its
        // BEFORE). "Both single-frame readings are non-conformant."
        //
        // BEFORE (until 2026-11-09, X-12): both sides on the LOCAL frame, "matching go and
        // ocaml". The reason given for it — a delegated cap's bare `*` read as `/<callerPeer>/*`
        // could not cover the identical child `*` read as `/<thisPeer>/*` — is the rule
        // working, not a trap: that ask names this peer's namespace, which the delegated cap
        // never granted. (The shape it reverted — the granter frame as `parentFrame` — is
        // this one; it failed then because `grantSubset` also framed handlers and `peers`.)
        let requestedGrants = requested.map { Capability.GrantEntry.from($0) }
        if !scopeWithinCaller(requested, callerGrants, presentedFrame: await presentedFrame(ctx)) {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        // Mint the token with the requested grants, granted to the caller.
        guard let grantee = ctx.callerIdentityHash else {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        // Landed §6.2 request steps 2–3: the MATCHED POLICY ENTRY for the caller's identity
        // (exact, else `default` — the one matching function the handshake uses) is the
        // second ceiling. No entry matched → that bound does not exist ("step 3 only
        // enforces bounds that exist"); an EMPTY entry covers nothing, so every non-empty
        // request fails (CAP-2's ceiling reading); an entry whose grants do not read bounds
        // as empty (fail closed). The caller's peer-id comes from its `system/peer` in the
        // request's view; one that does not resolve still matches by hex and `default`.
        // BEFORE (2026-10-11, fix-up F1): only the caller's presented capability bounded
        // the mint, and the entry's `ttl_ms` never reached `expires_at`.
        let callerPeerID = ctx.included[HashKey(grantee)].flatMap { Capability.peerIDOf($0) }
        // A matched entry that is dead (expired, or its `parent` expired or revoked) still
        // matches and is the ceiling of nothing (§6.2 `configure`, 0.8.3.26).
        let matched = await matchedPolicyEntry(identityHashHex: Hex.encode(grantee), peerID: callerPeerID)
        if let entryValues = policyGrants(matched) {
            let entryGrants = entryValues.map { Capability.GrantEntry.from($0) }
            for rg in requestedGrants {
                if !Capability.grantCoveredBy(rg, entryGrants, childFrame: localPeerID, parentFrame: localPeerID, localPeerID: localPeerID) {
                    return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
                }
            }
        }
        // §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). created_at is sampled
        // ONCE and the duration term converted against that same instant.
        //
        // Not an authorization decision: an over-long ttl_ms from a bounded caller
        // MINTS a clamped token at 200 -- "rejecting it is non-conformant" (§5.6).
        //
        // The previous line had no ceiling at all AND would TRAP on overflow --
        // Swift's `+` on UInt64 is checked, so an over-2^64 ttl_ms crashed the peer
        // instead of dropping the term as §5.6 rule 3 requires.
        let expiresAt = Capability.minDefined([
            callerCap.data.uintAt("expires_at"),               // absolute
            Capability.addTTL(createdAt, p.uintAt("ttl_ms")),  // duration -> absolute
            carry.ttlTerm(createdAt),                          // core 0.8.4.18 step 4's fourth term
        ] + policyLifetimeTerms(matched, createdAt: createdAt))  // the entry's ttl_ms and own expires_at
        var tokenFields: [(String, CBORValue)] = [
            ("grants", .array(requested)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(grantee)),
            ("created_at", .uint(createdAt)),
            ("nonce", Peer.mintNonce()),  // 0.8.3.34 §3.6
        ]
        // -A R8 (§6.2 *Mints at a caller's request* rule 2, which binds `request` too): a root
        // whose `expires_at` would not be later than its `created_at` — an entry's `ttl_ms: 0`, a
        // request's, or a presented capability already past — is refused 403 capability_expired,
        // and nothing is recorded: a peer never stores a grant that is already empty. `delegate`
        // is §5.5's attenuation of an unrecorded child and is not named by the rule.
        // BEFORE (until 2026-12-07): `request` minted and recorded the empty root, 200.
        if let e = expiresAt, e <= createdAt {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_expired")
        }
        if let e = expiresAt { tokenFields.append(("expires_at", .uint(e))) }
        // core 0.8.4.18 rule 4: the token carries the depth that remains; never a ttl caveat.
        if let d = carry.depth { tokenFields.append(Peer.carriedDepthField(d)) }
        let token = try Model.make(type: "system/capability/token", data: .textMap(tokenFields))
        let tokenSig = try identity.signatureEntity(target: token.hash)
        // -K K3 (§6.2 `request` step 4 as amended): "The handler writes the token's issuance
        // record (§5.1) before it returns it." A failed write fails the mint, `500
        // storage_error`, and nothing is delivered. BEFORE (0.8.3.33): `request` wrote nothing
        // ("returns tokens inline — no tree writes").
        guard await recordIssuance(token) else {
            pendingIncluded = []
            return try errorResponse(requestID: requestID, status: 500, code: "storage_error")
        }
        let grant = try Model.make(type: "system/capability/grant", fields: [("token", .bytes(token.hash))])
        pendingIncluded = [token, identity.peerEntity, tokenSig]
        return try okResponse(requestID: requestID, result: grant)
    }

    /// §6.2 revoke: write a revocation marker — the sole revocation authority (S-7); a
    /// capability's storage path is never touched.
    ///
    /// AUTHORIZATION (landed §6.2: a capability covering `system/capability:revoke` on the
    /// target, "no carve-out, no granter-identity check"): dispatch's ordinary check, then —
    /// revision 13/14 S-7, "`revoke`'s resource is the marker it writes" (rev-14 M1 round, B7)
    /// — the caller's capability must cover `revoke` on
    /// `system/capability/revocations/{hex(target)}`, its resources read in its granter's
    /// frame (§5.5a), else 403 `capability_denied`, the dispatch check's code. A context with
    /// no caller capability is the peer's own decision (§6.8's peer-root row).
    ///
    /// THE MARKER (rev 13 §0.4, X1): the landed `{token, reason?, revoked_at}`. "A marker is
    /// a write `revoke`'s authority caused, and it is kept, as landed." BEFORE (rev-12 tree):
    /// it also carried the earliest `expires_at` on the target's chain (rev 12 S-7), written
    /// by `earliestExpiry`, which is deleted with it. A marker already bound is never
    /// overwritten (a repeat revoke is idempotent). The write is the capability handler's own
    /// (`ownGrantPermits`, B1).
    ///
    /// THE RESPONSE IS THE EMPTY PARAMS ENTITY (`primitive/any`), as before: no
    /// `revoke-result`, no `404`.
    func capabilityRevoke(requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard let p = params(ctx.execute), let token = p.bytesAt("token") else {
            return try errorResponse(requestID: requestID, status: 400, code: "unexpected_params")
        }
        // `ZERO_HASH` ITSELF — the 33 bytes, recognized by value (§1.2) — is never a content hash,
        // so it names no token: `400 invalid_params` (`-C` Am. 5 row 59, ruled 2026-12-09, built
        // ahead of its fold). BEFORE (until 2026-12-09): `400 unexpected_params`.
        if token == Capability.zeroHash {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
        }
        // core 0.8.4.13 §1.2 / §5.2 / §6.2 `revoke`: no other byte string is the zero hash; each
        // is judged as any other `system/hash` at this site, and one that does not decode — empty,
        // a code with no digest (`h'00'`), the floor code at a width other than 33 (32 or 34 zero
        // bytes) — fails the operation's input type. `params.data` is the handler's to judge:
        // `400 invalid_params`. (A well-formed hash naming no token is still a marker write, 200.)
        // BEFORE (until 2026-12-09): `token.allSatisfy { $0 == 0 }` read `h''`, `h'00'` and every
        // all-zero width as the zero hash, `400 unexpected_params`; a non-zero malformed token
        // was written as a marker, 200.
        switch Capability.hashRead(token) {
        case .malformed, .wrongWidth:
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
        case .ok, .unrun, .zero:
            break
        }
        let path = revocationMarkerPath(token)
        // §6.2 *`revoke` and `configure` are authorized on the path they write* (0.8.3.42):
        // `check_grant_covers("system/capability", "revoke", {targets: [P]}, caller_capability,
        // local_peer_id)`, P = `system/capability/revocations/{hex(params.token)}`, whatever
        // `EXECUTE.resource` carries; DENY → 403 capability_denied, nothing written.
        // BEFORE (M1 alignment A1, 2026-12-07): the near-twin `check_path_permission` on the
        // caller's grants, run only `if let` a caller capability — an ABSENT one (an in-process
        // context; dispatch always carries one) skipped the check and wrote the marker, where
        // §5.2 answers DENY (0.8.3.19) — and in `callerFrame ?? localPeerID`, a local fallback
        // `frame_of` never takes.
        guard await checkGrantCovers(
            handlerPath: "system/capability", operation: "revoke",
            resourceTarget: Capability.ResourceTarget(targets: ["system/capability/revocations/" + Hex.encode(token)], exclude: []),
            capability: ctx.callerCapability, ctx: ctx) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        guard await ownGrantPermits(ctx, paths: [path]) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        var fields: [(String, CBORValue)] = [("token", .bytes(token)), ("revoked_at", .uint(nowMillis()))]
        if let r = p.textAt("reason") { fields.append(("reason", .text(r))) }
        let marker = try Model.make(type: "system/capability/revocation", data: .textMap(fields))
        // Never overwrites: one actor step (`bindIfAbsent`). A store refusal of the marker write
        // is `500 storage_error` (§3.3), never a success. -K K4: `revoke` unbinds NOTHING — not
        // the target's binding and not its issuance record (DRAFT 2 deletes DRAFT 1's optional
        // unbind-the-record-first, which turned every revocation into `capability_denied`).
        if case .failed = await store.bindIfAbsentReporting(path: path, marker.entity) {
            return try errorResponse(requestID: requestID, status: 500, code: "storage_error")
        }
        return try okResponse(requestID: requestID, result: try Model.emptyParams())
    }

    /// §6.2 `delegate` (landed 0.8.3.25; rev-14 M1 round, B9). Delegate v1 is same-peer
    /// self-attenuation: "the handler validates that the caller is the local peer (else
    /// returns `501 unsupported_operation`), that the caller holds the parent directly
    /// (`parent.grantee == caller's authenticated identity`), and that grants are a subset
    /// of parent's; mints a self-attenuated child token signed with the local peer's
    /// keypair … and returns it" — inline, like `request`, writing nothing (§6.2
    /// *Self-namespace authorization*).
    ///
    /// The child's bound is the PARENT LINK, not the presented capability (which authorized
    /// calling `delegate` at all). Codes, in order:
    /// * caller not the local peer → 501 `unsupported_operation` (the sentence above);
    /// * `grants` absent, not an array, or unreadable → 400 `invalid_request`; a `peers`
    ///   form §1.5 does not admit → 400 `unsupported_key_type` (landed §3.6 rule 1, "At mint —
    ///   `configure`, `request` and `delegate` MUST refuse …"); `parent` absent → 400
    ///   `invalid_request`;
    /// * `parent` not resolvable (request's view, then the store), or its `grantee` is not the
    ///   caller → 403 `capability_denied` (⚠ the text names no code; §3.3's default
    ///   authorization code, the one for "grantee ≠ EXECUTE author");
    /// * a child grant the parent's do not cover → 403 `scope_exceeds_authority` (§3.3: "the
    ///   capability handler['s] … subset-validation", the code for a mint exceeding its bound).
    /// The subset is ⊆ (§5.6's `grant_subset`, the relation the delegate-request type names,
    /// "MUST be subset of parent's via matches_scope"): a child equal to its parent is
    /// admitted (§6.2 0.8.3.26).
    /// The child's resources are compared in the frames §5.5a gives each link: the child's
    /// granter is this peer, the parent's its own granter.
    ///
    /// `expires_at` = MIN_DEFINED(parent's, created_at + `ttl_ms`) (§5.6; "MUST NOT exceed
    /// parent's remaining TTL" — clamped, as `request` clamps, never refused).
    func capabilityDelegate(requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard let caller = ctx.callerIdentityHash, caller.elementsEqual(identity.identityHash) else {
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
        guard let p = params(ctx.execute), let requested = p.arrayAt("grants") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_request")
        }
        if let r = Capability.mintReadabilityRefusal(requested) ?? Capability.mintPeersRefusal(requested)
            ?? Capability.mintUnmatchablePatternRefusal(requested, localPeerID: localPeerID) {
            return try errorResponse(requestID: requestID, status: r.status, code: r.code)
        }
        guard let parentHash = p.bytesAt("parent") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_request")
        }
        var parentOpt = ctx.included[HashKey(parentHash)]
        if parentOpt == nil { parentOpt = await store.getByHash(parentHash) }
        guard let parent = parentOpt, parent.type == "system/capability/token",
              let pg = parent.data.bytesAt("grantee"), pg.elementsEqual(caller) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        let parentFrame: String?
        if Capability.isMultiSig(parent) { parentFrame = localPeerID } else {
            var view = ctx.included
            if let gh = parent.data.bytesAt("granter"), view[HashKey(gh)] == nil, let gp = await store.getByHash(gh) {
                view[HashKey(gh)] = gp
            }
            parentFrame = granterPeerIDFrom(parent, snapshot: view)
        }
        guard let pf = parentFrame else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        let parentGrants = Capability.grants(of: parent)
        for g in requested where !Capability.grantCoveredBy(Capability.GrantEntry.from(g), parentGrants,
                                                             childFrame: localPeerID, parentFrame: pf,
                                                             localPeerID: localPeerID) {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        let createdAt = nowMillis()
        var fields: [(String, CBORValue)] = [
            ("grants", .array(requested)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(caller)),
            ("parent", .bytes(parentHash)),
            ("created_at", .uint(createdAt)),
            ("nonce", Peer.mintNonce()),  // 0.8.3.34 §3.6: a self-attenuated child is a runtime mint too
        ]
        if let e = Capability.minDefined([parent.data.uintAt("expires_at"), Capability.addTTL(createdAt, p.uintAt("ttl_ms"))]) {
            fields.append(("expires_at", .uint(e)))
        }
        let token = try Model.make(type: "system/capability/token", data: .textMap(fields))
        let tokenSig = try identity.signatureEntity(target: token.hash)
        let grant = try Model.make(type: "system/capability/grant", fields: [("token", .bytes(token.hash))])
        pendingIncluded = [token, identity.peerEntity, tokenSig]
        return try okResponse(requestID: requestID, result: grant)
    }

    /// §6.2 configure: write a policy entry at system/capability/policy/{peer_pattern}.
    func capabilityConfigure(requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard let p = params(ctx.execute), let peerPattern = p.textAt("peer_pattern") else {
            return try errorResponse(requestID: requestID, status: 400, code: "unexpected_params")
        }
        // §6.2's three forms — `default`, the floor identity-hash hex (`00` + 64 lowercase
        // hex, X-1), a canonical peer-id — classified in the proposal's ONE order (post-0.8.3.24
        // rev 1, X-7; `Capability.policyPeerPatternRefusal` carries the steps and the BEFORE).
        // A partial prefix (`00abc*`), a `/`, the empty string, `*` → 400 invalid_request; a
        // decoding non-canonical Base58 value → 400 unsupported_key_type. `invalid_peer_pattern`
        // is defined in no spec and is never emitted.
        if let r = Capability.policyPeerPatternRefusal(peerPattern) {
            return try errorResponse(requestID: requestID, status: r.status, code: r.code)
        }
        // `system/capability/policy-entry.grants` is a REQUIRED array (it MAY be empty —
        // the withdrawal form). Absent or not an array is 400 invalid_request (Q-R R3,
        // 2026-10-03); until then it was STORED (200) as a policy entry with no grants.
        guard let g = p.arrayAt("grants") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_request")
        }
        // §3.6 rule 1 (0.8.3.21): the entry's grants are stored policy, and stored policy
        // carries only peer-ids — `*`, or the one form §1.5 admits.
        // Readability first (post-0.8.3.23 P-2): configure runs no subset bound, so before
        // this an ill-typed grant was STORED as policy (200).
        if let r = Capability.mintReadabilityRefusal(g) ?? Capability.mintPeersRefusal(g) {
            return try errorResponse(requestID: requestID, status: r.status, code: r.code)
        }
        // S-15 (B1): the entry's `grants` ⊆ the caller's presented capability, by
        // `request`'s subset test — else 403 scope_exceeds_authority. An empty `grants`
        // is within anything and stays valid (landed CAP-2, the withdrawal form).
        // Each side in its own frame (§5.5a surface 4, 0.8.3.32) — the consequence is largest
        // here: an entry admitted wider than the presented capability mints at every later
        // handshake and renew.
        //
        // -41-C F2 (DRAFT 3, a new MUST): `configure` is authorized ON THE PATH IT WRITES,
        // P = `system/capability/policy/{params.peer_pattern}` as written (classification has
        // decided its form above), whatever `EXECUTE.resource` carries — by the same path
        // predicate `revoke` applies to its marker. DENY → 403 capability_denied, after
        // classification's (and the entry's other) 400s and before scope_exceeds_authority. The
        // dispatcher's check still ran; this one is not replaced by it, and the write stays under
        // the handler's own grant. BEFORE (until 2026-12-01): only the dispatcher's check, on
        // `resource`, so a caller authorized for one entry could write any peer's.
        //
        // M1 alignment A1 (2026-12-07): the check is §5.2's `check_grant_covers` as §6.2 names
        // it — `check_grant_covers("system/capability", "configure", {targets: [P]},
        // caller_capability, local_peer_id)`. BEFORE: `check_path_permission` on the caller's
        // grants, skipped when no caller capability was present (§5.2: DENY) and read in
        // `callerFrame ?? localPeerID` (§5.2 `frame_of`: no local fallback).
        let path = "/" + localPeerID + "/system/capability/policy/" + peerPattern
        guard await checkGrantCovers(
            handlerPath: "system/capability", operation: "configure",
            resourceTarget: Capability.ResourceTarget(targets: ["system/capability/policy/" + peerPattern], exclude: []),
            capability: ctx.callerCapability, ctx: ctx) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        // core 0.8.4.18 §6.2 configure *Order* and rule 4 (-N): after the path check, before
        // scope_exceeds_authority, a configure whose presented chain denies the mint is 403
        // capability_denied, nothing written — unless its grants are empty (the withdrawal form
        // passes nothing on). The entry is NOT clamped: it is held by no one; each token minted
        // from it is, at the handshake (`handshakeCarry`).
        // PLANT P-N-CFG: drop this arm -> the oracle's
        // caveat_mint_configure_under_no_delegation_refused red.
        if let cap = ctx.callerCapability, !g.isEmpty,
           await presentedCarry(cap, view: ctx.included, createdAt: nowMillis()).denied {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        let callerGrants = ctx.callerCapability.map(Capability.grants(of:)) ?? []
        if !scopeWithinCaller(g, callerGrants, presentedFrame: await presentedFrame(ctx)) {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        // §6.2 rule 2 (0.8.3.26): an entry whose `expires_at` would not be later than the
        // mint time is refused, 403 capability_expired, and nothing is written.
        if mintWouldBeEmpty(presented: ctx.callerCapability, createdAt: nowMillis()) {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_expired")
        }
        // S-15 rules 2–3 (rev-14 M1 round, B3): the entry carries the presented capability's
        // `expires_at` (none if it has none) and its content hash as `minted_under` (B C-10;
        // was `parent`), both set HERE — a caller-supplied value of either is dropped. (The
        // no-caller-capability arms below are unreachable since M1 alignment A1: `check_grant_covers`
        // above refuses an absent capability, so every entry written here carries `minted_under`.)
        var fields: [(String, CBORValue)] = []
        if case let .map(pairs) = p {
            for (k, v) in pairs {
                guard let key = k.textValue, key != "expires_at", key != "parent", key != "minted_under" else { continue }
                fields.append((key, v))
            }
        }
        if let cap = ctx.callerCapability {
            if let e = cap.data.uintAt("expires_at") { fields.append(("expires_at", .uint(e))) }
            if let h = cap.contentHash { fields.append(("minted_under", .bytes(h))) }  // B C-10
        }
        guard await ownGrantPermits(ctx, paths: [path]) else {
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }
        let entry = try Model.make(type: "system/capability/policy-entry", data: .textMap(fields))
        // S-10 (B5): what verifying `minted_under` later needs, each link retained against this
        // entry (C DRAFT 10 item 3c) — retain, bind the entry, then keep (`persistAuthority`).
        // BEFORE (until 2026-11-03): persisted with no owner, before the entry was built.
        if let cap = ctx.callerCapability {
            await persistAuthority(cap, view: ctx.included, owner: entry.entity, at: path)
        } else {
            await store.bind(path: path, entry.entity)
        }
        let ok = try Model.emptyParams()
        return try okResponse(requestID: requestID, result: ok)
    }

    // MARK: - §7a conformance handlers (GUIDE-CONFORMANCE §7a)

    /// `system/validate/echo` — proves §6.13a resolve→dispatch. Returns the params
    /// entity VERBATIM (`result.value == params.value`). NOTE the cohort bug: do
    /// NOT re-wrap the value as `{value: value}` — pass it THROUGH unchanged.
    func echoHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard operation == "echo" else {
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
        // Return the params entity verbatim (the {value: X} entity, not a bare scalar).
        guard let pType = paramsType(ctx.execute), let pData = params(ctx.execute) else {
            let empty = try Model.emptyParams()
            return try okResponse(requestID: requestID, result: empty)
        }
        let result = try Model.make(type: pType, data: pData)
        return try okResponse(requestID: requestID, result: result)
    }

    /// `system/validate/dispatch-outbound` — proves §6.13b/§6.11: this peer
    /// ORIGINATES exactly one outbound EXECUTE back to the caller over the same
    /// inbound connection (reentry), awaits the response, and relays it VERBATIM.
    /// The relay MUST NOT re-wrap `value` (the §7b matrix pin). Cap-passing
    /// convention: in-band params (Go ruling (a)).
    /// The largest `deadline_ms` this peer honours: 10 minutes. §7a.1b requires
    /// REFUSING what cannot be honoured, not any particular ceiling.
    static let maxDeadlineMs: UInt64 = 600_000

    func dispatchOutboundHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard operation == "dispatch" else {
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
        guard let outbound = ctx.outbound, let p = params(ctx.execute),
              let target = p.textAt("target"), let op = p.textAt("operation") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
        }
        // §7a.2a in-band reentry authority (Go ruling (a)): the caller nested the
        // reentry cap + its granter peer + the cap signature as FULL materialized
        // entities directly under params (NOT hash references). The `value` field IS
        // the outbound params entity data — pass it THROUGH unchanged (re-wrapping as
        // `{value: value}` double-wraps → the echo's result.value returns a map; the
        // §7b t1_2 pin).
        // GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
        // single-granter case is an array of ONE. They were singular, which made
        // §1.4's multi-signature-root rule ungateable on the wire: driving it needs
        // two granter identities and two signatures, and a single-credential carrier
        // cannot express that input.
        //
        // TRANSITIONAL: the SINGULAR spellings are still accepted, as a list of one,
        // because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned oracle
        // is what all 46 tracked reports are measured against and it sends the
        // SINGULAR names; a plural-only peer reads the triple as absent there, takes
        // the ambient arm and refuses — measured on the `go` vanguard as 2 of 778
        // severities moving PASS -> FAIL. Accepting both keeps the cohort 0-FAIL at
        // BOTH check sets. REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before:
        // the exit condition is that `tools/oracle-pin.env`'s `ref` names an oracle
        // whose dispatch-outbound probe sends the plural carriers.
        func entityList(_ key: String) -> [Entity]? {
            guard let arr = p.arrayAt(key) else { return nil }
            // An array whose members do not all decode is a MALFORMED carrier and is
            // nil, never a silently shorter list — the all-or-none test below would
            // otherwise read a partial credential as a complete one.
            var out: [Entity] = []
            for v in arr {
                guard let e = decodeEntity(v) else { return nil }
                out.append(e)
            }
            return out
        }
        let capEnt = decodeEntity(p.mapValue("reentry_capability"))
        let granterEnts = entityList("reentry_granters")
            ?? decodeEntity(p.mapValue("reentry_granter")).map { [$0] }
        let capSigEnts = entityList("reentry_cap_signatures")
            ?? decodeEntity(p.mapValue("reentry_cap_signature")).map { [$0] }
        guard let value = p.mapValue("value") else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
        }
        // GUIDE-CONFORMANCE §7a.1b (R-h): an optional per-request deadline for THIS
        // invocation's outbound reentry EXECUTE, independent of the triple's
        // all-or-none rule below. `0` or a non-integer is 400 invalid_params; a value
        // this peer cannot honour is 400 invalid_params too — "It MUST NOT apply a
        // different value" — so a value above the ceiling is REFUSED, never clamped.
        // Absent is today's behaviour. Validated before anything is sent: a refused
        // deadline never dispatches.
        var deadlineMs: UInt64?
        if let dv = p.mapValue("deadline_ms") {
            guard case let .uint(ms) = dv, ms > 0, ms <= Peer.maxDeadlineMs else {
                return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
            }
            deadlineMs = ms
        }
        // The triple is ALL-OR-NONE (§7a.1): all three present selects the PRESENTED
        // arm, all three absent selects the AMBIENT arm, and a PARTIAL set is 400
        // invalid_params — a partial credential is malformed, not ambient. An empty
        // array is partial, not present: it carries no credential.
        let nPresent = [capEnt != nil, !(granterEnts ?? []).isEmpty, !(capSigEnts ?? []).isEmpty]
            .filter { $0 }.count
        guard nPresent == 0 || nPresent == 3 else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
        }
        let hasCred = nPresent == 3
        // GUIDE-CONFORMANCE §7a.1 `reentry_ancestors` (built with -37-A's wire rows, 0.8.3.39):
        // the credential's parent links, the leaf's parent first, up to and including the root.
        // Absent, the leaf is a root. Present and not an array of entities is `400
        // invalid_params`, and so is supplying it without the triple (it belongs to the presented
        // arm) — both before anything is sent. The links ride in params like the rest of the
        // credential (§7a.2a), join the verification bundle, and are forwarded in the outbound
        // envelope's `included` so the target can walk the chain whose root it minted.
        // BEFORE (until 2026-11-27): not read; a delegated credential's parent resolved nowhere.
        var ancestors: [Entity] = []
        if p.mapValue("reentry_ancestors") != nil {
            guard let a = entityList("reentry_ancestors") else {
                return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
            }
            guard hasCred else {
                return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
            }
            ancestors = a
        }
        let cred = hasCred ? capEnt : nil
        let granters = hasCred ? (granterEnts ?? []) : []
        let capSigs = hasCred ? (capSigEnts ?? []) : []
        let outParams = try Model.primitiveAny(value)

        // §1.4 dispatch_path on the sub-dispatch's target (post-0.8.3.30 D DRAFT 2 item 1):
        // a target it refuses — `entity://X/...`, X not a peer_id — names NO peer, so it is
        // 400 invalid_path and nothing is dispatched. It is never read as local and so never
        // rewritten to the caller below. BEFORE (K-C-13): `extractPeer` read it as LOCAL, the
        // §6.11 fallback replaced local with the caller, and the reentry was sent.
        guard Capability.dispatchPath(target, localPeerID: identity.peerID) != nil else {
            return try errorResponse(requestID: requestID, status: 400, code: "invalid_path")
        }

        // §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer,
        // all four dimensions, on THIS handler's own grant — with a target-minted
        // credential relaxing Dimension 4 and nothing else. Consulting only the
        // presented credential here is the §6.8 confused-deputy bypass.
        guard try await authorizeOutboundSubDispatch(target: target, operation: op,
                                                     cred: cred, granters: granters,
                                                     capSigs: capSigs, ancestors: ancestors, ctx: ctx) else {
            // §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
            // transport- or gateway-class code would launder an authorization verdict
            // into a route fault, and the ambient and presented branches would then
            // disagree about what the same gate decided.
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }

        // THE ROUTE (keystone decision 2026-12-10; GUIDE-CONFORMANCE §7a.1 names only the first).
        //   * `target` peer-relative, or naming the peer at the other end of the session this
        //     request arrived on (the caller, §6.13b), or this peer → the §6.11 reentry seam, the
        //     inbound session, as before.
        //   * `target` naming another peer P → this peer DIALS P with its own dialer, at P's
        //     transport profile read from the LOCAL tree (`system/peer/transport/{h}/`, core §4;
        //     EXTENSION-NETWORK §6.5.1 / §6.5.1a), expecting P: §4.7's initiator checks hold on
        //     the responder's first frame or the session ends with no byte. One EXECUTE goes out,
        //     exactly as the reentry would, and the dialed session stays open after the answer.
        //     No profile, and an establishment that fails for any reason, are `503
        //     service_unavailable` (the text names no code for either), the message saying which.
        // BEFORE (until 2026-12-10; core -I's dispatch mark, built at 0.8.4.13, rode here until -O
        // removed it at 0.8.4.15): every target went out over the inbound session, so a target
        // naming a third peer was sent to the caller, addressed to the third peer.
        var route = outbound
        var routeAudience = ctx.sessionPeerID
        var routeSecure = ctx.sessionSecure
        var dialed: PeerClient?
        let outRequestID = Wire.freshRequestID()
        let peerRelative = Capability.extractPeer(target, localPeerID: identity.peerID) == identity.peerID
        if !peerRelative, let p = await outboundTargetPeer(target, ctx: ctx), p != ctx.sessionPeerID {
            let profiles = await transportProfiles(for: p)
            guard !profiles.isEmpty else {
                return try errorResponse(requestID: requestID, status: 503, code: "service_unavailable",
                                         message: "no transport profile for \(p) under system/peer/transport/")
            }
            var failures: [String] = []
            for prof in profiles {
                do {
                    dialed = try await outboundDial(prof, expecting: p)
                    routeSecure = prof.binding.secure
                    break
                } catch {
                    failures.append("\(prof.id): \(error)")
                }
            }
            guard let client = dialed else {
                return try errorResponse(requestID: requestID, status: 503, code: "service_unavailable",
                                         message: "establishment with \(p) failed: " + failures.joined(separator: "; "))
            }
            route = { bytes, deadline in try await client.send(bytes, requestID: outRequestID, deadlineMs: deadline) }
            routeAudience = p
            if let old = dialedSessions[p], old !== client { Task { await old.close() } }
            dialedSessions[p] = client
        }
        // The dialed session stays open after the answer (lead, 2026-12-10), held above as this
        // peer's session with P and served by it; closing it left the peer it reached unable to
        // renew down it (security.renew_served_by_the_dialing_end). It is not reused for the next
        // dispatch: a newer dial to P replaces it, and the older is closed.

        // We AUTHOR the reentry EXECUTE with our own key (author = us == grantee), sign
        // it, and bundle the reentry cap + its granter peers + our author identity + the
        // cap signatures + our exec signature into `included` (self-contained chain).
        //
        // The AMBIENT arm carries no credential, so the EXECUTE carries no `capability`
        // field and the bundle carries no cap, granter or cap-signature. An empty hash
        // would NOT do — that is a present field resolving to nothing, which §5.2 reads
        // as an unresolvable capability rather than as its absence.
        // F108 (carried-request DRAFT 3 §4.2a): the outbound request_id is FRESH — 16 random
        // bytes, hex — never derived from the inbound one. BEFORE: `requestID + "-reentry"`,
        // so a caller that re-sent its dispatch under the same id had this peer originate the
        // same request_id again, and a kept answer to the first would name the second.
        // K-09c-3 (core §4.2a): an AUTHORED request sent over a binding that is not secure
        // (`plain`) carries `expires_at` — the author's deadline, since nothing about the channel
        // binds the request to it. 60 s past now. BEFORE (until 2026-12-10): never written, so the
        // receiving end refused every reentry over `plain` 400 invalid_request.
        let outExec = try Wire.buildExecute(
            requestID: outRequestID, uri: target, operation: op, params: outParams,
            author: identity.identityHash, capability: hasCred ? capEnt?.contentHash : nil,
            resourceTargets: nil, audience: routeAudience,
            expiresAt: routeSecure ? nil : nowMillis() + Peer.unprotectedRequestLifetimeMs)
        let execSig = try identity.signatureEntity(target: outExec.hash)
        var execIncluded: [BuiltEntity] = []
        if hasCred, let c = capEnt {
            // Every granter and every signature goes into `included` because §5.5's
            // chain walk resolves them BY HASH out of that map — a granter left out is
            // a link the verifier cannot reach, which fails closed and reads as the
            // peer refusing the credential form rather than as a carrier we truncated.
            execIncluded.append(rebuild(c))
            // §7a.1 `reentry_ancestors` (0.8.3.39): the chain's parent links travel too.
            execIncluded.append(contentsOf: ancestors.map { rebuild($0) })
            execIncluded.append(contentsOf: granters.map { rebuild($0) })
            execIncluded.append(contentsOf: capSigs.map { rebuild($0) })
        }
        execIncluded.append(identity.peerEntity)
        execIncluded.append(execSig)

        // Originate over the inbound connection (§6.11 reentry). The transport
        // demuxes the EXECUTE_RESPONSE back to us by request_id.
        let outEnvBytes = try Wire.encodeEnvelope(root: outExec, included: execIncluded)
        let respEnv: Envelope
        do {
            respEnv = try await route(outEnvBytes, deadlineMs)
        } catch OutboundError.recvTimeout {
            // §6.11(c) expiry surfaces as `recv_timeout` (§7a.1b), 503 — the deadline
            // the caller set, not a fault of this peer's.
            return try errorResponse(requestID: requestID, status: 503, code: "recv_timeout")
        } catch OutboundError.notAdmitted {
            // §4.0 *What a caller learns*: outstanding at the other end's CLOSE, so NOT admitted.
            return try errorResponse(requestID: requestID, status: 503, code: "session_closing")
        } catch OutboundError.sessionClosing {
            return try errorResponse(requestID: requestID, status: 503, code: "session_closing")
        } catch SocketError.cannotConnect {
            // §6.12: the transport closed before the response — `503 connection_broken`,
            // not the dispatcher's generic `500 internal_error` (2026-10-05, beside X-10).
            return try errorResponse(requestID: requestID, status: 503, code: "connection_broken")
        }
        // §6.12 `protocol_error` (502, core 0.8.3.27): a response "received, accepted by §3.3's
        // tests, and malformed" — a member §3.3 requires (`request_id`, `status`, `result`)
        // absent or mistyped, or an error status (>= 400) whose `result` carries no text
        // `code`. One that FAILS §3.3's tests never reaches here: the transport discarded it and
        // the deadline ran on (recv_timeout, above). BEFORE (K-30 reconciliation): a missing
        // status read as 0, a missing result as null, and an error with no `code` was relayed
        // as a 200 carrying it.
        guard Self.responseWellFormed(respEnv.root),
              let downStatus = respEnv.root.data.uintAt("status"),
              let downResult = respEnv.root.data.mapValue("result") else {
            return try errorResponse(requestID: requestID, status: 502, code: "protocol_error")
        }
        // Relay the downstream result entity VERBATIM under `result` (no unwrapping).
        let relay = try Model.make(type: "primitive/any", data: .textMap([
            ("status", .uint(downStatus)),
            ("result", downResult),
        ]))
        return try okResponse(requestID: requestID, result: relay)
    }

    /// §6.12's `protocol_error` test on a response the caller ACCEPTED (§3.3's tests already
    /// passed): §3.3's required members present and of their type — `request_id` text,
    /// `status` uint, `result` an entity map — and, for an error status (>= 400), a `result`
    /// whose `data` carries a non-empty text `code` (§3.3's error shape).
    static func responseWellFormed(_ root: Entity) -> Bool {
        let d = root.data
        guard d.textAt("request_id") != nil, let status = d.uintAt("status"),
              let result = d.mapValue("result"), case .map = result else { return false }
        if status >= 400 {
            guard let code = result.mapValue("data")?.textAt("code"), !code.isEmpty else { return false }
        }
        return true
    }

    /// §1.4's PD-2 gate, wired to this peer's store: resolve the executing handler's
    /// OWN grant, assemble the §7a.2a bundle, and run `checkOutboundSubDispatch`.
    ///
    /// The credential, its granters and its signatures arrive NESTED IN PARAMS
    /// (ratified shape (a), in-band), so they are NOT in `ctx.included` and a verifier
    /// handed that alone cannot resolve a single link — every credential then reads as
    /// invalid and the legitimate reentry is refused. The bundle merges them in, plus
    /// whatever the store already holds for the chain.
    /// §1.4 `target_peer` of a sub-dispatch's `target`, ONE reading for the authorization gate
    /// (`authorizeOutboundSubDispatch`) and the route (a third peer is dialed, 2026-12-10):
    /// `extract_peer(uri, local_peer_id)`, and where that is the local peer (a peer-relative
    /// target), the CALLER — the destination of the §6.11 seam. The caller's `system/peer`
    /// resolves through the REQUEST'S VIEW (D8); one that does not resolve is `nil`, a refusal —
    /// never the local peer as the destination (BEFORE, 2026-10-11: it stayed `localPeerID`, and
    /// Dimension 4 then passed vacuously on the default `{include: [local]}`).
    func outboundTargetPeer(_ target: String, ctx: HandlerContext) async -> String? {
        let localPeerID = identity.peerID
        let targetPeerID = Capability.extractPeer(target, localPeerID: localPeerID)
        guard targetPeerID == localPeerID, let callerHash = ctx.callerIdentityHash else { return targetPeerID }
        var callerPeer = ctx.included[HashKey(callerHash)]
        if callerPeer == nil { callerPeer = await store.getByHash(callerHash) }
        guard let cp = callerPeer else { return nil }
        return Capability.peerIDOf(cp)
    }

    /// The lifetime of an authored request this peer originates over a binding that is not
    /// secure: its `expires_at` is now + this (core §4.2a; K-09c-3). Generous against skew, short
    /// enough that a captured request is not replayable for long.
    static let unprotectedRequestLifetimeMs: UInt64 = 60_000

    /// One dialable `system/peer/transport/tcp` profile (EXTENSION-NETWORK §6.5.2a).
    struct TransportProfile: Sendable, Equatable {
        let id: String
        let priority: UInt64
        let host: String
        let port: UInt16
        let binding: ChannelBinding
    }

    /// The content hash of the `system/peer` identity entity a peer-id names — the `{h}` of
    /// `system/peer/transport/{h}/` (core §4, EXTENSION-NETWORK §6.5.1). Derived from the id: an
    /// Ed25519 id in its declared form (identity multihash) carries its public key, and the
    /// identity entity is `{public_key, key_type: "ed25519"}` (§3.5). `nil` for any other id.
    static func identityHash(ofPeerID peerID: String) -> [UInt8]? {
        guard let id = try? PeerID.parse(peerID), id.keyType == 0x01, id.hashType == 0x00,
              id.digest.count == 32 else { return nil }
        return try? Model.make(type: "system/peer", fields: [
            ("public_key", .bytes(id.digest)), ("key_type", .text("ed25519")),
        ]).hash
    }

    /// The `tcp` profiles this peer holds for `peerID` under its OWN tree, at
    /// `system/peer/transport/{h}/{profile-id}` (position is the authority, EXTENSION-NETWORK
    /// §6.5.1a D7; the inner `peer_id` is self-description and is not read as evidence), in
    /// §6.5.1a's order: `(priority asc, profile-id lex)`, `priority` default 100 and `primary`'s
    /// unset priority 0. A profile is a candidate only when it is a `system/peer/transport/tcp`
    /// carrying §6.5.1's required fields at their types, a `transport_type` equal to the type's
    /// suffix (D5: a mismatch is rejected), an `endpoint.url` of the form `tcp://host:port` (D4),
    /// and a `channel` this peer dials (absent = `ecs`). Anything else is skipped, never repaired.
    func transportProfiles(for peerID: String) async -> [TransportProfile] {
        guard let h = Peer.identityHash(ofPeerID: peerID) else { return [] }
        let dir = "/" + identity.peerID + "/system/peer/transport/" + Hex.encode(h)
        var out: [TransportProfile] = []
        for entry in await store.listing(prefix: dir) where entry.hash != nil {
            guard let e = await store.getAt(path: dir + "/" + entry.segment),
                  let prof = Peer.tcpProfile(e, id: entry.segment) else { continue }
            out.append(prof)
        }
        return out.sorted { a, b in
            a.priority != b.priority ? a.priority < b.priority
                : Array(a.id.utf8).lexicographicallyPrecedes(Array(b.id.utf8))
        }
    }

    /// EXTENSION-NETWORK §6.5.1 / §6.5.1a / §6.5.2a on one entity: a dialable `tcp` profile, or nil.
    static func tcpProfile(_ e: Entity, id: String) -> TransportProfile? {
        let d = e.data
        guard e.type == "system/peer/transport/tcp",
              d.textAt("peer_id") != nil,
              d.textAt("transport_type") == "tcp",
              let url = d.mapValue("endpoint")?.textAt("url"),
              let ops = d.arrayAt("supported_ops"), ops.allSatisfy({ $0.textValue != nil }),
              d.textAt("freshness") != nil,
              case .bool = d.mapValue("nonce_required") ?? .null,
              d.textAt("cap_flow") != nil else { return nil }
        let priority: UInt64
        if let pv = d.mapValue("priority") {
            guard let p = pv.uintValue else { return nil }
            priority = p
        } else {
            priority = id == "primary" ? 0 : 100
        }
        let binding: ChannelBinding
        if let cv = d.mapValue("channel") {
            guard let c = cv.textValue, let b = ChannelBinding(rawValue: c) else { return nil }
            binding = b
        } else {
            binding = .ecs
        }
        guard url.hasPrefix("tcp://") else { return nil }
        let hostPort = url.dropFirst("tcp://".count)
        guard let colon = hostPort.lastIndex(of: ":"),
              let port = UInt16(hostPort[hostPort.index(after: colon)...]), port != 0 else { return nil }
        let host = String(hostPort[..<colon])
        guard !host.isEmpty, !host.contains("/") else { return nil }
        return TransportProfile(id: id, priority: priority, host: host, port: port, binding: binding)
    }

    /// Dial `prof` with this peer's own dialer, EXPECTING `peerID` (§4.7 *A dial names a peer*):
    /// the responder is authenticated from its first frame before this peer identifies itself,
    /// and any failure ends the session with no frame (`PeerClient.establish`). This peer serves
    /// on the session, so it sends `grant` (§4.4).
    func outboundDial(_ prof: TransportProfile, expecting peerID: String) async throws -> PeerClient {
        try await PeerClient.connect(to: prof.port, host: prof.host, binding: prof.binding,
                                     expecting: peerID, identity: identity, servePeer: self)
    }

    func authorizeOutboundSubDispatch(
        target: String, operation: String, cred: Entity?, granters: [Entity],
        capSigs: [Entity], ancestors: [Entity] = [], ctx: HandlerContext
    ) async throws -> Bool {
        let localPeerID = identity.peerID
        // R-d (0.8.3.13) SUPERSEDES the in-body absent-grant arm that stood here (it
        // re-read the store and folded "no grant" into this gate's `false`, i.e. 403
        // `capability_denied` — the .31 recipe's R5). Dispatch now VALIDATES the grant
        // before any handler runs and answers 403 `permission_denied`, so that input
        // never reaches this line. The grant spent here is the one dispatch validated,
        // read from the context — which also discharges .31's C7(b), "carry it rather
        // than re-read it". R13 stands: a VALID grant that does not cover the onward
        // dispatch is still `capability_denied` (§3.3, 0.8.3.13), below. `nil` is only
        // an internal context that never passed dispatch; it fails closed.
        guard let ownGrant = ctx.handlerGrant else { return false }

        // §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends the
        // absolute form, so the URI names the target. Where the uri is PEER-RELATIVE
        // there is no peer in it and the §6.11 seam's destination is the CALLER — the
        // peer on the other end of the connection we reenter — so that is the fallback.
        // Without it Dimension 4 passes vacuously on the default {include: [local]} and
        // the exemption is never exercised.
        // NO_PEER (a target dispatch_path refuses) is never equal to `localPeerID`, so it never
        // takes the caller-fallback below, and `peersMatch` refuses it in every grant. The
        // handler answers it 400 invalid_path before this gate is reached (D DRAFT 2 item 1).
        guard let targetPeerID = await outboundTargetPeer(target, ctx: ctx) else { return false }

        var bundle = ctx.included
        // `ancestors` (§7a.1 `reentry_ancestors`, 0.8.3.39): the credential's parent links.
        for e in ([cred].compactMap { $0 } + ancestors + granters + capSigs) {
            if let h = e.contentHash { bundle[HashKey(h)] = e }
        }
        // Pull the chain's parents/granters/grantees out of the store too — the
        // credential may delegate from a token only the store holds.
        var frontier: [[UInt8]] = []
        if let c = cred { for k in ["parent", "granter", "grantee"] {
            if let h = c.data.bytesAt(k) { frontier.append(h) } } }
        var guardCount = 0
        while let h = frontier.popLast(), guardCount < 256 {
            guardCount += 1
            let key = HashKey(h)
            if bundle[key] == nil, let stored = await store.getByHash(h) {
                bundle[key] = stored
                for k in ["parent", "granter", "grantee"] {
                    if let nh = stored.data.bytesAt(k) { frontier.append(nh) }
                }
            }
        }
        let snapshot = bundle
        let resolver: Capability.Resolver = { h in snapshot[HashKey(h)] }
        // `target` arrives as any of §1.4's three spellings and the validator sends the
        // SCHEMED ABSOLUTE form. Both the handler-pattern dimension and the resource
        // target want the PEER-RELATIVE path — §1.4's PD-2 block says so for Dimension
        // 1, and a resource target carrying a scheme is not a path at all.
        let relTarget = Capability.peerRelativeOf(target)
        let resource = Capability.ResourceTarget(
            targets: ["system/handler/" + relTarget], exclude: [])
        // -I DRAFT 1 (I1): the credential's revocation is the TARGET's to judge on arrival, so
        // this peer reads no marker for it. BEFORE (0.8.3.33): `isRevoked` over the credential,
        // resolved here and handed in, refused a credential this peer held a marker for.
        return Capability.checkOutboundSubDispatch(
            localPeerID: localPeerID, targetPeerID: targetPeerID, handlerPattern: relTarget,
            operation: operation, handlerGrant: ownGrant, resource: resource, cred: cred,
            included: snapshot, now: nowMillis(), resolve: resolver,
            granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: snapshot) })
    }

    /// Rebuild a `BuiltEntity` (with wire bytes + content_hash) from an `Entity`
    /// decoded off the wire — re-renders through the codec so it can ride in
    /// `included`. The content_hash is recomputed (§7.1), not trusted from the wire.
    func rebuild(_ e: Entity) -> BuiltEntity {
        (try? Model.make(type: e.type, data: e.data)) ??
            BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? [])
    }
}
