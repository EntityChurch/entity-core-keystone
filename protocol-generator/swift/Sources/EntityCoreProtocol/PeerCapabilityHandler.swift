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
            // §6.2: pattern from EXECUTE.resource.targets[0] (system/handler/{pattern}).
            guard let targets = ctx.resourceTarget?.targets, targets.count == 1, let first = targets.first else {
                return try errorResponse(requestID: requestID, status: 400, code: "ambiguous_resource")
            }
            // resource is "system/handler/{pattern}" → derive {pattern}.
            let pattern = patternFromHandlerResource(first)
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
            // S-15 (B1): a handler a CALLER registers gets a grant ⊆ the caller's presented
            // capability, by `request`'s subset test — beyond it, 403
            // scope_exceeds_authority, before anything is written.
            let callerGrants = ctx.callerCapability.map(Capability.grants(of:)) ?? []
            if !scopeWithinCaller(callerRegisteredGrantScope(params(ctx.execute)), callerGrants) {
                return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
            }
            // The five §6.13a writes (manifest, types, grant, grant-sig, interface).
            let grant = try await registerHandler(pattern: pattern, request: params(ctx.execute), byCaller: true)
            // register-result (§3.12): `{pattern, grant}`, the grant the handler now holds,
            // inline. BEFORE (2026-10-11): `{pattern, registered: true}` — `grant` is
            // required and `registered` is no field of the type; go's K-37 row
            // (`s15_register_within_caller_is_that_grant`) read an empty grant.
            let result = try Model.make(type: "system/handler/register-result", fields: [
                ("pattern", .text(pattern)), ("grant", grant.data),
            ])
            return try okResponse(requestID: requestID, result: result)

        case "unregister":
            guard let targets = ctx.resourceTarget?.targets, targets.count == 1, let first = targets.first else {
                return try errorResponse(requestID: requestID, status: 400, code: "ambiguous_resource")
            }
            let pattern = patternFromHandlerResource(first)
            // D6 (rev-11 M1 round): the grow-only guard that stood here is deleted with the
            // reservation — unregister is authorized by the ordinary capability check.
            try await unregisterHandler(pattern: pattern)
            let ok = try Model.emptyParams()
            return try okResponse(requestID: requestID, result: ok)

        default:
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
    }

    /// The five §6.13a/§6.2 normative writes for `register`. `request` is the
    /// `system/handler/register-request` data (`manifest`, `requested_scope`, ...);
    /// `nil` is a register with no request body, which declares nothing.
    /// `byCaller`: the registration is at a CALLER's request (S-15) — a handler that
    /// declares no scope then gets an EMPTY grant; the §6.8 default self-grant is only for
    /// handlers the peer registers itself (`byCaller: false`).
    @discardableResult
    func registerHandler(pattern: String, request: CBORValue? = nil, byCaller: Bool = false) async throws -> BuiltEntity {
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
        let handlerEntity = try Model.make(type: "system/handler", fields: handlerFields)
        await store.bind(path: "/" + p + "/" + pattern, handlerEntity.entity)
        // 2. (types installed per register-request.types — none in the minimal core path.)
        // 3. grant at system/capability/grants/{pattern}. §6.13:
        //      grant_scope = requested_scope or internal_scope or <default self-grant>
        // An ABSENT scope falls through; an explicit `[]` is KEPT ("MAY be empty — a
        // valid scoping indicating the handler has no impure authority"). The last arm is
        // §6.8's pinned default (0.8.2.3), not `[]` — this bound `[]` unconditionally
        // until 2026-10-01. `requested_scope` is read off the request (§3.12's type) or
        // the manifest (§6.13's pseudocode spells it there).
        let grantScope = declaredGrantScope(request) ?? (byCaller ? [] : Capability.defaultSelfGrant)
        let grant = try Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grantScope)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(identity.identityHash)),
            ("created_at", .uint(nowMillis())),
        ]))
        await store.bind(path: "/" + p + "/system/capability/grants/" + pattern, grant.entity)
        // 4. grant-signature at system/signature/{grant_hash} (§3.5 invariant pointer).
        let sig = try identity.signatureEntity(target: grant.hash)
        await store.bind(path: "/" + p + "/system/signature/" + Hex.encode(grant.hash), sig.entity)
        // 5. interface at system/handler/{pattern}.
        let iface = try Model.make(type: "system/handler/interface", fields: [
            ("pattern", .text(pattern)), ("name", .text(pattern)),
        ])
        await store.bind(path: "/" + p + "/system/handler/" + pattern, iface.entity)
        return grant
    }

    /// `unregister` (post-0.8.3.25 rev 5, §6.2 / §6.13(a)): unbinds the manifest, the
    /// interface and the grant at `system/capability/grants/{pattern}`. **It removes no
    /// signature**: a signature is not authority (markers are, S-7) and a verified
    /// signature binding is never displaced (S-10); an orphaned one is harmless. BEFORE
    /// (2026-10-08): it unbound `system/signature/{hex(grant)}` for whatever token the
    /// grant path named at the time — a path anyone with a capability on it can rebind
    /// to another token this peer signed, deleting that token's verified signature.
    func unregisterHandler(pattern: String) async throws {
        let p = identity.peerID
        await store.unbind(path: "/" + p + "/" + pattern)
        await store.unbind(path: "/" + p + "/system/capability/grants/" + pattern)
        await store.unbind(path: "/" + p + "/system/handler/" + pattern)
    }

    /// The grant scope a register request DECLARES: `requested_scope` (on the request or
    /// its manifest), else the manifest's `internal_scope`; `nil` = declares none.
    func declaredGrantScope(_ request: CBORValue?) -> [CBORValue]? {
        var manifest = request?.mapValue("manifest")
        if let m = manifest, m.mapValue("type")?.textValue != nil, let d = m.mapValue("data") { manifest = d }
        if let rs = request?.mapValue("requested_scope")?.arrayValue ?? manifest?.mapValue("requested_scope")?.arrayValue {
            return rs
        }
        return manifest?.mapValue("internal_scope")?.arrayValue
    }

    /// The grant a CALLER's register mints (S-15): what it declares, else empty.
    func callerRegisteredGrantScope(_ request: CBORValue?) -> [CBORValue] {
        declaredGrantScope(request) ?? []
    }

    /// S-15: every grant in `scope` ⊆ the caller's presented capability, by the subset
    /// test `capability:request` applies (§6.2; both sides in the LOCAL frame). An empty
    /// scope is within anything.
    func scopeWithinCaller(_ scope: [CBORValue], _ callerGrants: [Capability.GrantEntry]) -> Bool {
        scope.allSatisfy { g in
            Capability.grantCoveredBy(Capability.GrantEntry.from(g), callerGrants,
                                      childFrame: localPeerID, parentFrame: localPeerID, localPeerID: localPeerID)
        }
    }

    func patternFromHandlerResource(_ resource: String) -> String {
        // "system/handler/{pattern}" → "{pattern}"; tolerate a leading peer prefix.
        var s = resource
        if let r = s.range(of: "system/handler/") { s = String(s[r.upperBound...]) }
        return s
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
            // Delegate v1 is same-peer self-attenuation only; a remote caller → 501.
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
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
        if let r = Capability.mintReadabilityRefusal(requested) ?? Capability.mintPeersRefusal(requested) {
            return try errorResponse(requestID: requestID, status: r.status, code: r.code)
        }
        guard let callerCap = ctx.callerCapability else {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        // Validate each requested grant is a subset of the caller's authenticated cap.
        let callerGrants = Capability.grants(of: callerCap)
        // §6.2 MINT-TIME subset check — the capability-handler surface, NOT the
        // §5.5 dispatch chain walk. Both sides stay on the LOCAL frame, matching
        // go and ocaml.
        //
        // This used to pass the caller cap's granter as `parentFrame`. For a
        // DELEGATED caller cap that frame is the caller's peer, and §5.5a
        // canonicalization makes a bare `*` granter-LOCAL — so the child's `["*"]`
        // became `/<thisPeer>/*` while the parent's identical `["*"]` became
        // `/<callerPeer>/*`, and a grant could not be a subset of ITSELF. Same
        // bare-star trap as A-PD-017, reached from the frame side rather than the
        // seed side.
        let requestedGrants = requested.map { Capability.GrantEntry.from($0) }
        for rg in requestedGrants {
            if !Capability.grantCoveredBy(rg, callerGrants, childFrame: localPeerID, parentFrame: localPeerID, localPeerID: localPeerID) {
                return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
            }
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
        let entry = await matchedPolicyEntry(identityHashHex: Hex.encode(grantee), peerID: callerPeerID)
        if let entry {
            var entryGrants: [Capability.GrantEntry] = []
            if let g = entry.data.arrayAt("grants"), Capability.mintReadabilityRefusal(g) == nil {
                entryGrants = g.map { Capability.GrantEntry.from($0) }
            }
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
        let createdAt = nowMillis()
        let expiresAt = Capability.minDefined([
            callerCap.data.uintAt("expires_at"),               // absolute
            Capability.addTTL(createdAt, entry?.data.uintAt("ttl_ms")),  // the entry's (F1)
            Capability.addTTL(createdAt, p.uintAt("ttl_ms")),  // duration -> absolute
        ])
        var tokenFields: [(String, CBORValue)] = [
            ("grants", .array(requested)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(grantee)),
            ("created_at", .uint(createdAt)),
        ]
        if let e = expiresAt { tokenFields.append(("expires_at", .uint(e))) }
        let token = try Model.make(type: "system/capability/token", data: .textMap(tokenFields))
        let tokenSig = try identity.signatureEntity(target: token.hash)
        let grant = try Model.make(type: "system/capability/grant", fields: [("token", .bytes(token.hash))])
        pendingIncluded = [token, identity.peerEntity, tokenSig]
        return try okResponse(requestID: requestID, result: grant)
    }

    /// §6.2 revoke: write a revocation marker — the sole revocation authority (S-7); a
    /// capability's storage path is never touched.
    ///
    /// AUTHORIZATION is dispatch's ordinary check and nothing else (landed §6.2: a
    /// capability covering `system/capability:revoke` on the target, "no carve-out, no
    /// granter-identity check"). DELETED (rev-11 M1 round, D1/D2/D3): case (b), the
    /// withdrawal record, `charged_to` and the 429 quota arm.
    ///
    /// THE MARKER (rev 12 S-7): `token`, `revoked_at`, and `expires_at` — the EARLIEST on
    /// the target's chain when that chain resolves here (through the request's view), else
    /// absent: permanent. A marker already bound is never overwritten (a repeat revoke is
    /// idempotent). (Rev-12 M1 round: `revoked_by` is WITHDRAWN by revision 12 and no
    /// longer written.)
    ///
    /// A caller whose presented capability does not cover `system/capability:revoke` is
    /// refused by dispatch's check_permission, 403 `capability_denied` (rev 12 S-7); this
    /// handler has no `scope_exceeds_authority` arm, which is the code for a MINT only.
    ///
    /// THE RESPONSE IS THE EMPTY PARAMS ENTITY (`primitive/any`), as before: no
    /// `revoke-result`, no `404`.
    func capabilityRevoke(requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard let p = params(ctx.execute), let token = p.bytesAt("token") else {
            return try errorResponse(requestID: requestID, status: 400, code: "unexpected_params")
        }
        // v7.62 §10: revoke-request.token MUST be non-zero (an all-zero hash is the
        // null/create-only sentinel, never a real cap hash).
        if token.allSatisfy({ $0 == 0 }) {
            return try errorResponse(requestID: requestID, status: 400, code: "unexpected_params")
        }
        var revokedToken = ctx.included[HashKey(token)]
        if revokedToken == nil { revokedToken = await store.getByHash(token) }
        var fields: [(String, CBORValue)] = [("token", .bytes(token)), ("revoked_at", .uint(nowMillis()))]
        if let target = revokedToken, let exp = await earliestExpiry(onChainOf: target, included: ctx.included) {
            fields.append(("expires_at", .uint(exp)))
        }
        let marker = try Model.make(type: "system/capability/revocation", data: .textMap(fields))
        // Never overwrites: one actor step (`bindIfAbsent`).
        _ = await store.bindIfAbsent(path: revocationMarkerPath(token), marker.entity)
        return try okResponse(requestID: requestID, result: try Model.emptyParams())
    }

    /// The earliest `expires_at` over `target` and its ancestors, resolved through the
    /// request's view (`included`, then the store) — `nil` when no link has one OR when
    /// the chain does not resolve to its root here (B4: then the marker is permanent).
    func earliestExpiry(onChainOf target: Entity, included: [HashKey: Entity]) async -> UInt64? {
        var current = target
        var out: UInt64?
        for _ in 0..<256 {
            if let e = current.data.uintAt("expires_at") { out = min(out ?? e, e) }
            guard let parent = current.data.bytesAt("parent") else { return out }   // root reached
            var next = included[HashKey(parent)]
            if next == nil { next = await store.getByHash(parent) }
            guard let n = next else { return nil }                                  // does not resolve here
            current = n
        }
        return nil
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
        let callerGrants = ctx.callerCapability.map(Capability.grants(of:)) ?? []
        if !scopeWithinCaller(g, callerGrants) {
            return try errorResponse(requestID: requestID, status: 403, code: "scope_exceeds_authority")
        }
        let entity = Entity(type: "system/capability/policy-entry", data: p,
                            contentHash: try? ContentHash.contentHash(type: "system/capability/policy-entry", data: p))
        await store.bind(path: "/" + localPeerID + "/system/capability/policy/" + peerPattern, entity)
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
        let cred = hasCred ? capEnt : nil
        let granters = hasCred ? (granterEnts ?? []) : []
        let capSigs = hasCred ? (capSigEnts ?? []) : []
        let outParams = try Model.primitiveAny(value)

        // §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer,
        // all four dimensions, on THIS handler's own grant — with a target-minted
        // credential relaxing Dimension 4 and nothing else. Consulting only the
        // presented credential here is the §6.8 confused-deputy bypass.
        guard try await authorizeOutboundSubDispatch(target: target, operation: op,
                                                     cred: cred, granters: granters,
                                                     capSigs: capSigs, ctx: ctx) else {
            // §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
            // transport- or gateway-class code would launder an authorization verdict
            // into a route fault, and the ambient and presented branches would then
            // disagree about what the same gate decided.
            return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
        }

        // We AUTHOR the reentry EXECUTE with our own key (author = us == grantee), sign
        // it, and bundle the reentry cap + its granter peers + our author identity + the
        // cap signatures + our exec signature into `included` (self-contained chain).
        //
        // The AMBIENT arm carries no credential, so the EXECUTE carries no `capability`
        // field and the bundle carries no cap, granter or cap-signature. An empty hash
        // would NOT do — that is a present field resolving to nothing, which §5.2 reads
        // as an unresolvable capability rather than as its absence.
        let outExec = try Wire.buildExecute(
            requestID: requestID + "-reentry", uri: target, operation: op, params: outParams,
            author: identity.identityHash, capability: hasCred ? capEnt?.contentHash : nil,
            resourceTargets: nil)
        let execSig = try identity.signatureEntity(target: outExec.hash)
        var execIncluded: [BuiltEntity] = []
        if hasCred, let c = capEnt {
            // Every granter and every signature goes into `included` because §5.5's
            // chain walk resolves them BY HASH out of that map — a granter left out is
            // a link the verifier cannot reach, which fails closed and reads as the
            // peer refusing the credential form rather than as a carrier we truncated.
            execIncluded.append(rebuild(c))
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
            respEnv = try await outbound(outEnvBytes, deadlineMs)
        } catch OutboundError.recvTimeout {
            // §6.11(c) expiry surfaces as `recv_timeout` (§7a.1b), 503 — the deadline
            // the caller set, not a fault of this peer's.
            return try errorResponse(requestID: requestID, status: 503, code: "recv_timeout")
        } catch SocketError.cannotConnect {
            // §6.12: the transport closed before the response — `503 connection_broken`,
            // not the dispatcher's generic `500 internal_error` (2026-10-05, beside X-10).
            return try errorResponse(requestID: requestID, status: 503, code: "connection_broken")
        }
        // Relay the downstream result entity VERBATIM under `result` (no unwrapping).
        let downStatus = respEnv.root.data.uintAt("status") ?? 0
        let downResult = respEnv.root.data.mapValue("result") ?? .null
        let relay = try Model.make(type: "primitive/any", data: .textMap([
            ("status", .uint(downStatus)),
            ("result", downResult),
        ]))
        return try okResponse(requestID: requestID, result: relay)
    }

    /// §1.4's PD-2 gate, wired to this peer's store: resolve the executing handler's
    /// OWN grant, assemble the §7a.2a bundle, and run `checkOutboundSubDispatch`.
    ///
    /// The credential, its granters and its signatures arrive NESTED IN PARAMS
    /// (ratified shape (a), in-band), so they are NOT in `ctx.included` and a verifier
    /// handed that alone cannot resolve a single link — every credential then reads as
    /// invalid and the legitimate reentry is refused. The bundle merges them in, plus
    /// whatever the store already holds for the chain.
    func authorizeOutboundSubDispatch(
        target: String, operation: String, cred: Entity?, granters: [Entity],
        capSigs: [Entity], ctx: HandlerContext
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
        var targetPeerID = Capability.extractPeer(target, localPeerID: localPeerID)
        if targetPeerID == localPeerID, let callerHash = ctx.callerIdentityHash {
            // The caller's `system/peer` resolves through the REQUEST'S VIEW (D8). One that
            // does not resolve is a REFUSAL — never the local peer as the destination
            // (BEFORE, 2026-10-11: it stayed `localPeerID`, and Dimension 4 then passed
            // vacuously on the default `{include: [local]}`).
            var callerPeer = ctx.included[HashKey(callerHash)]
            if callerPeer == nil { callerPeer = await store.getByHash(callerHash) }
            guard let cp = callerPeer, let pid = Capability.peerIDOf(cp) else { return false }
            targetPeerID = pid
        }

        var bundle = ctx.included
        for e in ([cred].compactMap { $0 } + granters + capSigs) {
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
        // Revocation is an async store read and the gate is sync, so it is resolved
        // HERE and handed in as an already-decided fact.
        var credRevoked = false
        if let c = cred, let ch = c.contentHash {
            credRevoked = await isRevoked(cap: c, capHash: ch, snapshot: snapshot)
        }
        return Capability.checkOutboundSubDispatch(
            localPeerID: localPeerID, targetPeerID: targetPeerID, handlerPattern: relTarget,
            operation: operation, handlerGrant: ownGrant, resource: resource, cred: cred,
            included: snapshot, now: nowMillis(), resolve: resolver,
            granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: snapshot) },
            isRevoked: { _ in credRevoked })
    }

    /// Rebuild a `BuiltEntity` (with wire bytes + content_hash) from an `Entity`
    /// decoded off the wire — re-renders through the codec so it can ride in
    /// `included`. The content_hash is recomputed (§7.1), not trusted from the wire.
    func rebuild(_ e: Entity) -> BuiltEntity {
        (try? Model.make(type: e.type, data: e.data)) ??
            BuiltEntity(entity: e, hash: e.contentHash ?? [], bytes: (try? e.encode()) ?? [])
    }
}
