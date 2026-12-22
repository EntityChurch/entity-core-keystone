// PeerHandlers.swift — the handler bodies (§6.2/§6.3): connect, tree, handlers,
// capability, type, and the §7a conformance handlers. Extension of `Peer`.
//
// Each handler is a method on the Peer actor (so it has isolated access to the
// store + identity). Bodies are derived spec-first from §4.1/§4.4/§4.6 (connect),
// §6.3 (tree), §6.2/§6.13a (handlers register/unregister), §6.2 (capability),
// and GUIDE-CONFORMANCE §7a (echo / dispatch-outbound).

import Crypto

extension Peer {

    // MARK: - Connection handler (§4.1/§4.4/§4.6)

    /// §4.7's refusal order (0.8.3.5; 0.8.3.26). Step 1 (pre-admission) belongs to the
    /// transport; step 2 is this switch — a well-formed connect operation this peer does not
    /// implement is 501 `unsupported_operation` in any state; step 3 is each operation's state
    /// refusal; `connectAuthenticate` then runs 4 → 5 → 6 → 7 → §4.6 steps 1–3.
    ///
    /// Implemented: `authenticate` (§4.6) and `renew` (§4.4). There is no `hello` operation: the
    /// responder's `hello` is the root of its first frame (§4.1), never a request.
    func handleConnect(root: Entity, env: Envelope, operation: String, requestID: String,
                       session: Session) async -> BuiltEntity {
        switch operation {
        case "authenticate":
            return await connectAuthenticate(root: root, env: env, requestID: requestID, session: session)
        case "renew":
            return await connectRenew(root: root, requestID: requestID, session: session)
        case "":
            // §4.7 step 4: an operation name absent or not a text string is STRUCTURE.
            return connectRefusal(requestID, 400, "invalid_request")
        default:
            // §4.7 step 2 (§3.3's 501 row; §4.2: `ping` is not a core operation).
            return connectRefusal(requestID, 501, "unsupported_operation")
        }
    }

    private func connectRefusal(_ requestID: String, _ status: UInt64, _ code: String) -> BuiltEntity {
        (try? errorResponse(requestID: requestID, status: status, code: code)) ?? fallbackError()
    }

    /// §4.7 step 4, the EXECUTE's own half (amendment DRAFT 2), asked of every IMPLEMENTED
    /// connect operation after its state refusal (step 3) and before its parameters:
    ///
    /// * **D-6** — a connect EXECUTE carrying `author` or `capability` → `400 invalid_request`.
    ///   Ignoring it would serve an authored, possibly carried `renew` as the carrier's own
    ///   session operation (the seam §4.2a's partition exists to prevent).
    /// * **D-7** — WITHDRAWN at 0.8.3.40 (`once` leaves the core): `once` is an unknown member
    ///   and is ignored (§2.10), so a connect operation carrying it is served. BEFORE (until
    ///   2026-12-01): `once: true` on a connect operation was `400 invalid_request` here.
    ///
    /// BEFORE: `author`/`capability` were ignored on the connect path (`renew` + author → 200),
    /// and `once: true` was refused `400` ahead of the connection handler, so an unimplemented
    /// operation answered 400 instead of 501 and a second `authenticate` 400 instead of 409.
    ///
    /// * **D-13** (amendment DRAFT 3, F155 a) — the same for `audience` and `expires_at`: each of
    ///   the four binds a request to an author, and a connect operation has no author and no
    ///   signature, so on one they are claims nobody signed. Still step 4, so `501` and `409`
    ///   come first whatever these members hold. BEFORE: an unauthored `audience` or
    ///   `expires_at` on `renew` was served (200), or an elapsed one refused 403.
    private func connectStructureRefusal(_ root: Entity, _ requestID: String) -> BuiltEntity? {
        let d = root.data
        if ["author", "capability", "audience", "expires_at"].contains(where: { d.mapValue($0) != nil }) {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        return nil
    }

    /// `params[key]` present AND an array of text. Returns (present, typed).
    private func textArrayField(_ p: CBORValue, _ key: String) -> (present: Bool, typed: Bool) {
        guard let v = p.mapValue(key) else { return (false, true) }
        guard let a = v.arrayValue else { return (true, false) }
        return (true, a.allSatisfy { $0.textValue != nil })
    }

    /// §4.7 step 4's "a peer_id that does not decode": §7.4 `decode_peer_id` and nothing more.
    /// A value that decodes in a form §1.5 does not admit, a wrong digest length included, is
    /// step 7 (`400 unsupported_key_type`).
    static func peerIDDecodes(_ s: String) -> PeerID? {
        try? PeerID.parse(s)
    }

    /// The key types this peer can VERIFY an identity under — Ed25519 only.
    static func implementsKeyType(_ keyType: UInt64) -> Bool { keyType == 0x01 }

    /// The protocol versions (§8.4), hash formats and key types this peer declares.
    static let supportedProtocols = ["entity-core/1.0"]
    static let supportedHashFormats = ["ecfv1-sha256"]
    static let supportedKeyTypes = ["ed25519"]

    /// `authenticate` (§4.6) in §4.7's refusal order: step 3 state, then §4.6 step 0 (§4.7 steps
    /// 4–7), then §4.6 steps 1–3. Success establishes the session and returns the grant (§4.4).
    private func connectAuthenticate(root: Entity, env: Envelope, requestID: String,
                                     session: Session) async -> BuiltEntity {
        // (3) STATE: a second `authenticate` on an established session — parameters not
        // evaluated.
        if session.established {
            return connectRefusal(requestID, 409, "connection_already_established")
        }
        // (4) STRUCTURE, the EXECUTE's own members: no `author`, no `capability` (D-6, D-13).
        if let r = connectStructureRefusal(root, requestID) { return r }
        // (4) STRUCTURE — every member §3.8 declares without `optional: true` present and of its
        // declared type, every optional member present only at its type, and a `peer_id` that
        // decodes. `timestamp` is required and informational: its value is never refused.
        guard let p = params(root), case .map = p else { return connectRefusal(requestID, 400, "invalid_request") }
        let protosField = textArrayField(p, "protocols")
        let protos = p.arrayAt("protocols")?.compactMap({ $0.textValue }) ?? []
        guard protosField.present, protosField.typed, !protos.isEmpty else {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        for k in ["hash_formats", "key_types"] where !textArrayField(p, k).typed {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        guard let peerIDClaim = p.textAt("peer_id"), let pubkey = p.bytesAt("public_key"),
              let keyType = p.textAt("key_type"), p.uintAt("timestamp") != nil,
              let parsed = Self.peerIDDecodes(peerIDClaim) else {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        // `grant` (optional) is a `system/capability/grant`: `{token: system/hash}`.
        var offeredGrant: [UInt8]?
        // -41-A Z-h / Z-i (DRAFT 6): §4.7 step 4 asks only that `token` is OF ITS DECLARED TYPE, a
        // `system/hash` that decodes — nothing at `authenticate` resolves it (§4.4). So
        // `ZERO_HASH` (and a hash under a format this peer does not run) establishes, the grant
        // conferring nothing; `h''` (does not decode) or `0x00` at the wrong width is 400
        // invalid_request. BEFORE (until 2026-12-01): `isWellFormedHash`, which refused every
        // all-zero value and every format but `0x00`/`0x01`.
        if let g = p.mapValue("grant") {
            guard case .map = g, let t = g.bytesAt("token") else {
                return connectRefusal(requestID, 400, "invalid_request")
            }
            switch Capability.hashRead(t) {
            case .malformed, .wrongWidth: return connectRefusal(requestID, 400, "invalid_request")
            case .zero, .unrun: break        // well-typed, names nothing this peer can use
            case .ok: offeredGrant = t
            }
        }
        // (5) `protocols`: a non-empty set that does not intersect ours.
        if !protos.contains(where: { Self.supportedProtocols.contains($0) }) {
            return connectRefusal(requestID, 400, "incompatible_protocol")
        }
        // (6) `hash_formats` — absent defaults to the floor (§4.5).
        let fmts = p.arrayAt("hash_formats")?.compactMap({ $0.textValue }) ?? ["ecfv1-sha256"]
        if !fmts.contains(where: { Self.supportedHashFormats.contains($0) }) {
            return connectRefusal(requestID, 400, "incompatible_hash_format")
        }
        // (7) key types: the key type `peer_id` encodes (in its canonical form, §1.5),
        // `authenticate.key_type` itself and its public-key length (§4.6 Hardening), and the
        // `key_types` accept-set, which must hold ours (§4.5 mutual verifiability).
        if keyType != "ed25519" || pubkey.count != 32 || !Self.implementsKeyType(parsed.keyType)
            || !Capability.isCanonicalPeerID(peerIDClaim) {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        let kts = p.arrayAt("key_types")?.compactMap({ $0.textValue }) ?? ["ed25519"]
        if !kts.contains("ed25519") {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        // §4.6 step 1 — SESSION BINDING (0.8.3.27): EXACTLY ONE included proof whose role is
        // "initiator", whose peer_id is `authenticate.peer_id`, whose binding is this end's own
        // binding value, whose `channel` names the binding this session runs and whose
        // `declarations` is the content hash of the `authenticate` it arrived with. A proof with
        // no `channel` or no `declarations` fails this step on every binding. Zero or two-plus
        // proofs fail closed (a verifier that picks one has let the sender choose). Each hash is
        // recomputed from `{type, data}`, never read off the wire (§4.6 Hardening).
        guard let h = session.binding else { return connectRefusal(requestID, 401, "authentication_failed") }
        let proofs = env.included.values.filter { $0.type == "system/protocol/connect/session-proof" }
        guard proofs.count == 1, let e = proofs.first,
              e.data.textAt("role") == "initiator", e.data.textAt("peer_id") == peerIDClaim,
              let b = e.data.bytesAt("binding"), b.elementsEqual(h),
              let pt = paramsType(root),
              let declared = try? Entity(type: pt, data: p).computeContentHash(),
              Peer.proofBindsChannelAndDeclarations(e.data, declared: declared, channel: session.channel),
              let ph = try? Entity(type: e.type, data: e.data).computeContentHash() else {
            return connectRefusal(requestID, 401, "authentication_failed")
        }
        let proofHashes: [[UInt8]] = [ph]
        // §4.6 step 2 — PROOF OF POSSESSION: a signature in `included` over the proof's hash, whose
        // signer is the identity built from {public_key, key_type}, verifying under public_key.
        // Absent and invalid are both 401 authentication_failed.
        guard let remotePeer = try? Model.make(type: "system/peer", fields: [
            ("public_key", .bytes(pubkey)), ("key_type", .text(keyType)),
        ]) else { return fallbackError() }
        // F160 item 2 (post-0.8.3.29 DRAFT 2): `signature_verifies` (§5.2) — any such signature
        // that verifies satisfies the step. The identity is `authenticate`'s own one value; nothing
        // is selected from `included` (§4.6 is unaffected by item 3). The candidate's `algorithm` is
        // not tested (post-0.8.3.30 C DRAFT 2 §2 item 7, F174; BEFORE: it had to equal `key_type`).
        // The verifier is Ed25519 because step 0 admitted no other `key_type` (§7.3: dispatched
        // from `key_type`, never from `algorithm`).
        let possessed = proofHashes.contains { ph in
            Capability.signatureVerifies(target: ph, signerID: remotePeer.hash, publicKey: pubkey,
                                         included: env.included)
        }
        guard possessed else { return connectRefusal(requestID, 401, "authentication_failed") }
        // §4.6 step 3 — IDENTITY BINDING, derived and compared in the one form.
        guard Capability.bindsPeerID(peerIDClaim, publicKey: pubkey) else {
            return connectRefusal(requestID, 401, "identity_mismatch")
        }
        session.remoteIdentityHash = remotePeer.hash
        session.remotePeerID = peerIDClaim
        if let t = offeredGrant {
            session.remoteGrantToken = t
            session.remoteGrantIncluded = env.included
        }
        session.established = true
        // Connection-time state is private: the handler binds nothing in the tree. (The §3.13
        // session entry is written by the session layer in `dispatch`, not under this handler.)
        return await mintAuthenticateGrant(requestID: requestID, remoteIdentityHash: remotePeer.hash, remotePeerID: peerIDClaim)
    }

    /// `system/protocol/connect:renew` (§4.4 0.8.3.26): on an established session only, the
    /// session's own operation; it returns what `authenticate` would deliver now and counts
    /// against §4.10(h) — `429 rate_limited` past it. (Before establishment nothing but
    /// `authenticate` reaches this handler: the transport ends the session.)
    private func connectRenew(root: Entity, requestID: String, session: Session) async -> BuiltEntity {
        guard session.established, let rh = session.remoteIdentityHash, let rp = session.remotePeerID else {
            return connectRefusal(requestID, 401, "authentication_failed")
        }
        // §4.7 step 4 (D-6, D-13): `renew` carries no `author`, no `capability`. (D-7 withdrawn, 0.8.3.40.)
        if let r = connectStructureRefusal(root, requestID) { return r }
        guard admitHandshake() else { return connectRefusal(requestID, 429, "rate_limited") }
        return await mintAuthenticateGrant(requestID: requestID, remoteIdentityHash: rh, remotePeerID: rp)
    }

    /// §4.4 authenticate response: a system/capability/grant whose token + granter
    /// peer + signature ride in `included`. The grant scope = the §4.4 floor ∪ the
    /// MATCHED policy entry's grants (landed §4.4: "consults the
    /// `system/capability/policy/*` table … exact-match-or-`default`-fallback").
    ///
    /// B2 (rev-11 M1 round): the token's lifetime is the matched entry's `ttl_ms` —
    /// `expires_at = created_at + ttl_ms` when the entry sets it (`0` → `expires_at =
    /// created_at`, landed §5.6 rule 2; an overflowing sum is dropped, rule 3); absent → no
    /// `expires_at`. No entry matched (floor only) → no `expires_at`: no forced floor
    /// expiry is built. This peer mints a FRESH token at every handshake, so a handshake
    /// never returns a token that was revoked or is not valid now.
    ///
    /// BEFORE (2026-10-11): the scope came from the in-memory `SeedPolicy` (so an entry
    /// written by `configure` was never consulted at the handshake) and no token carried
    /// `expires_at`.
    func mintAuthenticateGrant(requestID: String, remoteIdentityHash: [UInt8], remotePeerID: String) async -> BuiltEntity {
        // -K K3: the token is recorded before the response is sent; a failed record write fails
        // the mint, `500 storage_error`, and NOTHING is delivered (no token in `included`).
        let minted: (token: BuiltEntity, granter: BuiltEntity, signature: BuiltEntity)?
        do {
            minted = try await mintGrant(remoteIdentityHash: remoteIdentityHash, remotePeerID: remotePeerID)
        } catch {
            pendingIncluded = []
            return (try? errorResponse(requestID: requestID, status: 500, code: "storage_error")) ?? fallbackError()
        }
        guard let m = minted,
              let grant = try? Model.make(type: "system/capability/grant", fields: [("token", .bytes(m.token.hash))]),
              let resp = try? Wire.buildResponse(requestID: requestID, status: 200, result: grant) else {
            return fallbackError()
        }
        // The token, the granter's `system/peer` and the token's signature ride in `included`.
        pendingIncluded = [m.token, m.granter, m.signature]
        return resp
    }

    /// The grant this peer delivers to `remoteIdentityHash` now (§4.4: both ends grant by one
    /// rule, floor ∪ the granter's policy entry for that identity). Used by `authenticate`,
    /// `renew`, and an initiator that serves (its `authenticate.grant`).
    ///
    /// -K DRAFT 2 K3: the token is a presentable root whose granter is this peer, so its
    /// issuance record is written HERE, before any caller can deliver it; a failed write throws
    /// `IssuanceError.recordWriteFailed` and the token is returned to no one. This peer never
    /// hands back a previously minted token (every handshake mints fresh), so there is no reuse
    /// path to gate on a held record.
    ///
    /// -F F1 (§4.2, `[MUST]`): a mint revokes nothing. A token minted for an identity, at
    /// `authenticate` or `renew`, at either end (the dialer's `authenticate.grant` in `PeerClient`
    /// comes through here too), leaves every earlier token of that identity as it was: no marker
    /// is written and no record is dropped because this mint happened. An earlier token ends when
    /// it expires, is revoked, or its record is dropped for the peer's own bound (the sweep); a
    /// withdrawal names every one (`issuedRootsFor`, -F F3).
    /// BEFORE (until 2026-12-07): -P (0.8.3.38) and B1 (0.8.3.41) — a fresh mint wrote a marker
    /// on the token the last handshake delivered to the same remote (a per-identity
    /// `handshakeLive` slot), a marker that did not land failed the mint and unbound the fresh
    /// record, so a `renew` on one session revoked the token in use on every other and what was
    /// registered or configured under it ended with it (-F §1 C1–C3). Withdrawn by core -F.
    func mintGrant(remoteIdentityHash: [UInt8], remotePeerID: String) async throws(IssuanceError)
        -> (token: BuiltEntity, granter: BuiltEntity, signature: BuiltEntity)? {
        let matched = await matchedPolicyEntry(identityHashHex: Hex.encode(remoteIdentityHash), peerID: remotePeerID)
        var grantValues = SeedPolicy.discoveryFloor.map { $0.toValue() }
        grantValues += policyGrants(matched) ?? []
        let createdAt = nowMillis()
        var fields: [(String, CBORValue)] = [
            ("grants", .array(grantValues)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(remoteIdentityHash)),
            ("created_at", .uint(createdAt)),
            ("nonce", Peer.mintNonce()),  // 0.8.3.34 §3.6
        ]
        // The entry's `ttl_ms` and, for a live entry `configure` wrote at a caller's request,
        // the entry's own `expires_at` (§4.4 0.8.3.26) — the earlier of the two.
        // core 0.8.4.18 §4.4 (-N, Am. 5): and within the least max_delegation_ttl of the chain a
        // live matched entry was minted under, the token carrying the depth it gives.
        let carry = await handshakeCarry(matched, createdAt: createdAt)
        if let exp = Capability.minDefined(policyLifetimeTerms(matched, createdAt: createdAt) + [carry?.ttlTerm(createdAt)]) {
            fields.append(("expires_at", .uint(exp)))
        }
        if let d = carry?.depth { fields.append(Peer.carriedDepthField(d)) }
        guard let token = try? Model.make(type: "system/capability/token", data: .textMap(fields)),
              let tokenSig = try? identity.signatureEntity(target: token.hash) else { return nil }
        guard await recordIssuance(token) else { throw .recordWriteFailed }
        return (token, identity.peerEntity, tokenSig)
    }

    /// core 0.8.4.18 §4.4 (-N, Am. 5): *"A handshake mint is bounded by the caveats of the chain
    /// its live policy entry was minted under [MUST]"*, `renew` included — what
    /// `Capability.mintCaveats` gives the chain the LIVE matched entry's `minted_under` names,
    /// read from durable state (the chain configure persisted), with the token in the child's
    /// place. Where it denies (reachable only for an entry whose grants are empty, which configure
    /// does not refuse), the handshake does not refuse: depth 0. An entry with no `minted_under`
    /// (the peer's own configuration) imposes none; a dead entry bounds nothing it no longer grants.
    /// PLANTS P-N-HS (no carry) / P-N-HS0 (a denial carries no depth) -> the oracle's
    /// caveat_mint_handshake_* rows red.
    func handshakeCarry(_ m: (entry: Entity?, live: Bool)?, createdAt: UInt64) async -> Capability.MintCarry? {
        guard let m, m.live, let e = m.entry, case .link(let mu) = Peer.mintedUnder(e),
              let tok = await store.getByHash(mu),
              let chain = await storedMintChain(tok) else { return nil }
        return Capability.mintCaveats(chain, now: createdAt, createdAt: createdAt)
    }

    /// The policy entry a mint consults (§4.4 / §6.2 *Resolution*, the dual-form lookup):
    /// exact by identity-hash hex, then by Base58 peer-id, then `default`. `nil` = none (the
    /// floor only). Also `request`'s step 2; there a caller whose peer-id is not derivable
    /// here (`nil`) matches by hex, then `default`.
    ///
    /// `live` is `entryIsLive`. An entry MATCHES by existing, live or not: "An entry that is
    /// expired, or whose `parent` is expired or revoked, still matches and grants nothing: it
    /// suppresses the fallback … exactly as an entry with empty `grants` does" (§6.2
    /// `configure`, 0.8.3.26). The lookup never skips a bound entry to reach `default`.
    ///
    /// -F F15 (Amendment 5 §14.2, `configure`'s clause: *"… or whose bound entity this peer does
    /// not hold"*): a policy path that is BOUND — the tree maps it to a hash — while the content
    /// store does not hold that hash's entity MATCHES (the binding is at the path, so it suppresses
    /// `default`) and is DEAD: `entry` is `nil`, `live` false, so it grants nothing
    /// (`policyGrants`) and puts no lifetime term on the mint (`policyLifetimeTerms`: it has no
    /// `ttl_ms` to read). One test, `hashAt`, at the one lookup every reader goes through — the
    /// handshake mint (`authenticate`, `renew`, the dialer's grant: `mintGrant`) and `request`'s
    /// ceiling. BEFORE (until 2026-12-07): the lookup read `getAt`, which answers `nil` for a
    /// bound, unheld path, so the lookup fell through to `default` — losing an entry's bytes
    /// widened what the identity was granted (§1.12 P-12).
    func matchedPolicyEntry(identityHashHex: String, peerID: String?) async -> (entry: Entity?, live: Bool)? {
        let prefix = "/" + localPeerID + "/system/capability/policy/"
        for key in [identityHashHex, peerID, "default"].compactMap({ $0 }) {
            guard await store.hashAt(path: prefix + key) != nil else { continue }
            guard let e = await store.getAt(path: prefix + key) else { return (nil, false) }   // F15: bound, not held → dead
            return (e, await entryIsLive(e))
        }
        return nil
    }

    /// The grants a matched entry contributes to a mint (§6.2 0.8.3.26): its `grants` when
    /// live and readable; NONE when dead ("still matches and grants nothing"), unreadable
    /// (fail closed) or not held (F15).
    func policyGrants(_ m: (entry: Entity?, live: Bool)?) -> [CBORValue]? {
        guard let m else { return nil }
        guard m.live, let e = m.entry, let g = e.data.arrayAt("grants"), Capability.mintReadabilityRefusal(g) == nil else { return [] }
        return g
    }

    /// The lifetime terms a matched entry puts on a mint (§4.4 *A handshake mint's lifetime
    /// is its policy entry's*, §6.2 `configure`, 0.8.3.26): `created_at + ttl_ms`, and the
    /// entry's own `expires_at`. A DEAD entry grants nothing, and its `expires_at` is not
    /// applied: it lies in the past (or bounds a parent that no longer holds), and applying
    /// it would mint the floor already expired — CAP-2: an entry "does not revoke the SHOULD
    /// floor". Its `ttl_ms` still applies (the text is silent; see the report).
    ///
    /// F15: an entry bound and not held has no field to read — no term (`entry` is `nil`).
    func policyLifetimeTerms(_ m: (entry: Entity?, live: Bool)?, createdAt: UInt64) -> [UInt64?] {
        guard let m, let entry = m.entry else { return [] }
        // AL2 (-F F12 with §4.4): an entry that does not decode is dead as an expired one is, and
        // §4.4's "A dead entry keeps its restrictions — … its `ttl_ms` sets the token's lifetime"
        // holds for it too: a `ttl_ms` that reads as a uint applies; one that does not reads as
        // absent (`uintAt` → nil). BEFORE (K4 first build): nothing from it applied.
        var t: [UInt64?] = [Capability.addTTL(createdAt, entry.data.uintAt("ttl_ms"))]
        if m.live && Peer.policyEntryDecodes(entry) { t.append(entry.data.uintAt("expires_at")) }
        return t
    }

    /// An entry is live unless it is not valid now (§5.5's four tests on a token-shaped entry; a
    /// policy entry's own `expires_at`, no start — `Capability.storedEntryValidity`),
    /// or its `minted_under` — the token of the caller whose `configure` wrote it — does not
    /// resolve in durable state, or a link of its persisted chain is not valid now (S-8) or is
    /// revoked (S-7's `is_revoked`): `storedAuthorityHolds`, the predicate the handler-grant
    /// reader shares (-F F6). S-15 rule 3 checks the link's validity and revocation; no §5.5
    /// linkage is run across it, and the root's issuance record is not read (§5.1). An entry
    /// the peer wrote itself carries neither field.
    ///
    /// §6.9a.1 *Seed-cap signatures*: an entry in the detached-signature shape — a
    /// `system/capability/token`, which is how this peer materializes its seed policy — is
    /// authoritative only when "the seed cap's signature at `system/signature/{cap_hash}`"
    /// verifies, and this reader checks it itself by §3.5's read recipe at the LOCAL pointer
    /// (target is the entry's hash, signer is the local identity, the math under the local key;
    /// `algorithm` not read). It FAILS CLOSED: an entry whose signature is not found there still
    /// matches and grants nothing, as a dead entry does — never a fallback to `default`. A
    /// `system/capability/policy-entry` is §6.9a.0's tree-as-trust-root shape and has no
    /// signature to check. (post-0.8.3.30 C DRAFT 2 §2 item 5a: "The same holds for the seed
    /// capability"; BEFORE: no reader here verified a seed entry's signature at all.)
    func entryIsLive(_ e: Entity) async -> Bool {
        // K4 (-F F12): an entry that does not decode as a policy entry is DEAD — it matched
        // (found by its path, `matchedPolicyEntry`), it grants nothing, and it suppresses
        // `default`: never read as absent, never as live.
        guard Peer.policyEntryDecodes(e) else { return false }
        if e.type == "system/capability/token" {
            guard let h = e.contentHash,
                  await store.signatureFoundAtPointer(signer: identity.peerEntity.entity, target: h) else { return false }
        }
        let now = nowMillis()
        let ph: [UInt8]
        switch Peer.mintedUnder(e) {  // B C-10
        case .absent:
            // §5.5's four tests on a token entry (§6.9a.1's seed shape), `expires_at` alone on a
            // policy entry (`storedEntryValidity`). BEFORE (until 2026-12-08, K-08l-1): `expires_at`
            // alone on both, so a future-dated seed entry was live.
            return Capability.storedEntryValidity(e, now: now) == .valid
        case .undecodable:
            return false   // A2: present and not bytes — does not decode; matches, grants nothing
        case .link(let h):
            ph = h
        }
        // -F F6: the one stored-authority predicate `validateOwnGrant` also calls — every link's
        // validity and revocation, the chain still held, and NOT the root's issuance record.
        // BEFORE (until 2026-12-07): this reader walked its own way (the first link's validity
        // and `is_revoked`), apart from the handler-grant reader, which also read the record.
        return await storedAuthorityHolds(e, mintedUnder: ph, now: now)
    }

    /// K4 — core -F F12 (Amendment 3 §12.3): whether a stored entry at a policy path DECODES as a
    /// policy entry. One that does not is DEAD at every reader (`entryIsLive` answers false, so
    /// `policyGrants` grants nothing; `policyLifetimeTerms` applies nothing): it MATCHES — it is
    /// found by its path and suppresses `default` — and it is never read as absent and never as
    /// live. Readers: the handshake mint (`authenticate`, `renew`, the dialer's grant —
    /// `mintGrant`) and `request`'s ceiling, all through `matchedPolicyEntry`. (`configure` reads
    /// no stored entry; the withdrawal naming reports an entry this refuses as UNJUDGED and the
    /// naming incomplete, -F F14 §14.1 — BEFORE (until 2026-12-07): it read `minted_under` alone
    /// and threw on one that did not decode, §11.3.)
    ///
    /// Decodes iff, against the entry's declared type:
    ///  * its type is `system/capability/policy-entry` (§6.9a.0, what `configure` writes) or
    ///    `system/capability/token` (§6.9a.1's detached-signature shape, how this peer
    ///    materializes its seed policy, whose signature `entryIsLive` then checks);
    ///  * `grants` is present and an array (REQUIRED on both types; its entries' readability is
    ///    `policyGrants`' own test, unchanged);
    ///  * for a `policy-entry`, `peer_pattern` (REQUIRED) is a text string;
    ///  * `ttl_ms` and `expires_at` are each absent, `null`, or an unsigned integer;
    ///  * `minted_under` is absent, `null` (§1.3: absent, K5), or a byte string (A2: a non-bytes
    ///    value does not decode).
    /// BEFORE (until 2026-12-07): only a non-bytes `minted_under` was dead; an entry of another
    /// type, or a non-uint `expires_at`, read through `uintAt` as ABSENT and the entry LIVED, its
    /// grants applied; a non-uint `ttl_ms` was dropped and the rest of the entry applied.
    nonisolated static func policyEntryDecodes(_ e: Entity) -> Bool {
        let isEntry = e.type == "system/capability/policy-entry"
        guard isEntry || e.type == "system/capability/token" else { return false }
        guard let g = e.data.mapValue("grants"), g.arrayValue != nil else { return false }
        if isEntry {
            guard e.data.mapValue("peer_pattern")?.textValue != nil else { return false }
        }
        for key in ["ttl_ms", "expires_at"] {
            if let v = e.data.mapValue(key) {
                if case .null = v { continue }
                guard v.uintValue != nil else { return false }
            }
        }
        if case .undecodable = Peer.mintedUnder(e) { return false }
        return true
    }

    // MARK: - Tree handler (§6.3)

    /// Whether a resource target is a §5.4 PATTERN rather than a concrete path. A
    /// resource-requiring operation takes a concrete path (0.8.2.20), and a trailing
    /// `/` is a LISTING request rather than a pattern — only a `*` makes it one.
    func isPatternPath(_ target: String) -> Bool { target.contains("*") }

    /// §6.3: the handler MUST verify the CALLER's capability covers the path it is about
    /// to touch. NOT a secondary check — the dispatch-level check never saw this path if
    /// the caller excluded it. An unauthenticated context (bootstrap / internal) has no
    /// caller to narrow and is not filtered.
    ///
    /// `ctx.pattern` is the OWNING handler's pattern (§6.3, 0.8.2.23), and both it and
    /// the capability are CARRIED from the dispatch check rather than recomputed: the
    /// handler-level check MUST run against the same authority the dispatch check
    /// resolved, and recomputing invites the two to drift (§6.8 — the authority is
    /// selected by who named the path). For the tree handler owner and runner coincide,
    /// so the distinction is not observable here.
    ///
    /// ROW 1 IS TWO AUTHORITIES (0.8.3.1; ceiling 0.8.3.2): this is `check_caller_path`
    /// — the caller's verified capability AND the handler's SERVE BOUND, both with the
    /// same owning-handler pattern. It was one `check_path_permission` call on the
    /// caller's capability until 2026-10-01, which omits the ceiling; the defect is
    /// wire-invisible whenever both allow, which is why `CallerPathTests` is its gate.
    ///
    /// The no-capability arm is §6.8's PEER-ROOT row ("no check"), not row 1. Since the
    /// S-1 fix `dispatchInner` never builds a context without a capability, so the arm
    /// is reached only by internal callers. A context with no serve bound DENIES:
    /// "never absent" is a refusal, not "unbounded".
    func pathPermitted(_ operation: String, _ path: String, _ ctx: HandlerContext) -> Bool {
        guard let cap = ctx.callerCapability else { return true }
        guard let bound = ctx.serveBound else { return false }
        return Capability.checkCallerPath(
            operation: operation, path: path, principal: Capability.authorityGrants(cap),
            ceiling: bound, handlerPattern: ctx.pattern, localPeerID: localPeerID,
            principalFrame: ctx.callerFrame ?? localPeerID)
    }

    func treeHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        // §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
        // `resource.targets`: a handler that counts the effective list and then takes
        // `targets[0]` has implemented the arithmetic completely and is still reading a
        // path no authorization covered.
        let eff = Capability.effectiveTargets(ctx.execute, localPeerID: localPeerID)
        switch operation {
        case "get":
            guard let eff else {
                // THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN
                // SPECIFICATION IS WHAT SAYS SO. §3.3's "an empty effective list IS the
                // absent case" is scoped "for an operation that REQUIRES a resource"
                // (0.8.2.24, N7); `get` does not. For a resource-OPTIONAL operation
                // 0.8.2.25 (N10) decides the present-but-empty case by whether the absent
                // case is WIDER than the request — BROAD-RESULT refuses it,
                // OPTIONAL-FILTER answers it empty — and requires the operation to
                // declare which it is.
                //
                // EXTENSION-TREE §2.2a (v4.11) is that declaration: `get` is
                // resource-OPTIONAL and BROAD-RESULT, absent-case answer "the root
                // listing", self-excluded case "400 path_required". Both arms are pinned
                // by text and neither is this peer's choice.
                //
                // D-10 (amendment DRAFT 3, F151): with `resource` ABSENT the handler's
                // `check_path_permission` is the sole enforcement (§6.3 item 2), and it checks
                // the subject the request ranges over AS DISPATCH WOULD HAVE HAD IT BEEN NAMED —
                // for a listing its prefix, here the root. Denied → `403 capability_denied`; the
                // listing filter then judges each entry as before. A grant covering the root as
                // a named target (`targets: [""]`) covers it absent. BEFORE: no prefix check,
                // so leaving out `resource` turned a dispatch `403` into `200` with `count: 0`.
                let root = "/" + localPeerID + "/"
                guard pathPermitted("get", root, ctx) else {
                    return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
                }
                return try await buildListing(requestID: requestID, path: root, ctx: ctx)
            }
            if eff.isEmpty {
                // The self-excluded request: `resource` PRESENT, every target carved out
                // by the caller's own exclude. Serving it the absent case "answers a
                // request for one excluded path with a listing of the tree"
                // (EXTENSION-TREE §2.2a) — the root listing is wider than what was asked
                // for, which is what BROAD-RESULT means.
                return try errorResponse(requestID: requestID, status: 400, code: "path_required",
                                         message: "tree: effective target list is empty")
            }
            if eff.count > 1 {
                return try errorResponse(requestID: requestID, status: 400, code: "ambiguous_resource",
                                         message: "tree: more than one effective target")
            }
            let target = eff[0]
            // §1.4 / CORE-TREE-PATH-FLEX-1: reject malformed caller paths.
            guard pathFlexOK(target) else {
                return try errorResponse(requestID: requestID, status: 400, code: "invalid_path")
            }
            let canon = Capability.canonicalize(target, frame: localPeerID)
            if target.isEmpty || canon.hasSuffix("/") {
                // listing (§3.9).
                return try await buildListing(requestID: requestID, path: canon, ctx: ctx)
            }
            if isPatternPath(target) {
                return try errorResponse(requestID: requestID, status: 400, code: "malformed_resource")
            }
            guard pathPermitted("get", canon, ctx) else {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            // -41-A Z6 (DRAFT 5): `mode` enumerates its values ("entity", the absent default, and
            // "hash"); a present value outside that set, `""` included, is a value the field does
            // not define → 400 invalid_params (§5.2: `params.data` is the handler's), never the
            // absent default. (A listing ignores `mode`, §6.3.) BEFORE (until 2026-12-01): any mode
            // but "hash" was read as "entity".
            let modeV = params(ctx.execute)?.mapValue("mode")
            var hashMode = false
            if let m = modeV, m != .null {
                switch m.textValue {
                case "entity": hashMode = false
                case "hash": hashMode = true
                default:
                    return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
                }
            }
            guard let entity = await store.getAt(path: canon) else {
                return try errorResponse(requestID: requestID, status: 404, code: "not_found")
            }
            // §6.3 mode=hash → return the bare system/hash, not the entity: an entity of type
            // `system/hash` whose `data` is the bound hash, a byte string (-41-B R28).
            if hashMode, let h = entity.contentHash {
                let hashEntity = try Model.make(type: "system/hash", data: .bytes(h))
                return try okResponse(requestID: requestID, result: hashEntity)
            }
            let result = BuiltEntity(entity: entity, hash: entity.contentHash ?? [], bytes: (try? entity.encode()) ?? [])
            return try okResponse(requestID: requestID, result: result)

        case "put":
            // Same ladder as `get`, with the two empties COLLAPSED rather than split:
            // EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so §3.3's
            // "an empty effective list IS the absent case" applies in its unscoped form
            // and both empties answer `path_required`. That is the same table `get`'s
            // branch cites, read one row down — the field is per-operation and neither
            // answer is derivable from the handler's source.
            //
            // NOTE THE CODE CHANGE 0.8.2.20 FORCED: this arm answered
            // `ambiguous_resource` for a MISSING target, which 0.8.2.20 names as the
            // exact inversion it forbids ("answering ambiguous_resource for an absent
            // resource inverts them"). The remedies differ — *supply a resource* is not
            // *disambiguate your request* — and the code is what selects between them.
            // Measured on the wire before the change: put with no resource answered
            // 400 ambiguous_resource.
            guard let eff, !eff.isEmpty else {
                return try errorResponse(requestID: requestID, status: 400, code: "path_required",
                                         message: "tree: put requires a resource target")
            }
            if eff.count > 1 {
                return try errorResponse(requestID: requestID, status: 400, code: "ambiguous_resource",
                                         message: "tree: more than one effective target")
            }
            let target = eff[0]
            guard pathFlexOK(target) else {
                return try errorResponse(requestID: requestID, status: 400, code: "invalid_path")
            }
            // §3.3's concrete-path clause, -E E7: a single target that is a pattern, or ends in `/`
            // (which names a listing, never a binding, §1.4), is 400 malformed_resource.
            // BEFORE (until 2026-12-07): a trailing `/` was written as if it named a binding.
            if isPatternPath(target) || target.hasSuffix("/") {
                return try errorResponse(requestID: requestID, status: 400, code: "malformed_resource")
            }
            let canon = Capability.canonicalize(target, frame: localPeerID)
            guard pathPermitted("put", canon, ctx) else {
                return try errorResponse(requestID: requestID, status: 403, code: "capability_denied")
            }
            // D6 (rev-11 M1 round): no path is reserved. Writes under
            // `system/capability/revocations/`, `withdrawals/` and every `system/peer/…` path
            // are governed by the ordinary capability check (`pathPermitted`, above), like
            // every path — landed §6.2: "capabilities govern all writes; there is no
            // mechanism to forbid raw `tree:put`, and there should not be." BEFORE
            // (2026-10-11): 403 permission_denied for every caller.
            //
            // Rev-12 M1 round: S-9 is withdrawn, so a put under `system/peer/…` is an
            // ordinary authorized write of an entity with no type-specific meaning. BEFORE
            // (rev-11 round): `system/peer/revocations/` was verify-before-bind for the key's
            // own revocation (else 403 permission_denied), and binding it — or a
            // `system/peer/deny` without `before` — ended the key's live sessions.
            // params is a system/tree/put-request: the entity to bind lives at
            // params.data.entity (§6.3); expected_hash drives §3.9 CAS.
            guard let p = params(ctx.execute) else {
                return try errorResponse(requestID: requestID, status: 400, code: "bad_request")
            }
            // §6.3: "When `entity` is absent or null: removes the binding at the path. The entity
            // remains in the content store." Decided here; the binding test runs after the CAS.
            // BEFORE (v0.8.0 → 2026-10-26): an absent `entity` was 400 bad_request and a null
            // one was refused by admitPut — every removal refused.
            //
            // D DRAFT 3 item 2 (post-0.8.3.30, core @ eed0a1d): the path check (above), then, for
            // a write, `put` admission (structure, then hash), then the expected_hash precondition
            // (409), then, for a removal, the binding test (404). A submission that is not an
            // entity fails on every retry, so it answers 400 ahead of a 409 the caller could win
            // by retrying; and admission reads `params.data`, which no authority step reads, so
            // it follows the path check. This peer already ran this order (admission after the
            // path check, before the CAS); DRAFT 3 rules it and KC15Tests pins it. BEFORE (this
            // comment, until 2026-11-03): "admitted after CAS (below)" — wrong about the code.
            let rawEntity = p.mapValue("entity")
            let removing: Bool
            if let r = rawEntity, r != .null { removing = false } else { removing = true }
            var admitted: Entity? = nil
            if !removing, let raw = rawEntity {
                switch admitPut(raw) {
                case let .refused(code, message):
                    return try errorResponse(requestID: requestID, status: 400, code: code, message: message)
                case let .admitted(e):
                    admitted = e
                }
            }
            // §3.9 CAS: expected_hash present → must match current binding (zero =
            // create-only). Mismatch → 409 `hash_mismatch`.
            //
            // THE CODE IS `hash_mismatch`, NOT `cas_mismatch`. §9's conformance
            // requirements pin it twice and name no synonym — CORE-TREE-PUT-CAS-1
            // ("on a bound path → 409 `hash_mismatch`") and CORE-TREE-PUT-CAS-2
            // ("non-matching → 409 `hash_mismatch`"). `cas_mismatch` was a minted
            // spelling on the `incompatible_key_type` / `invalid_signature` /
            // `unknown_operation` precedent: a plausible name for a code slot that
            // already had one, and clients key error handling off the code.
            //
            // -41-A Z1–Z3 (DRAFT 6): the KEY'S PRESENCE decides whether the put is conditional.
            // Absent → unconditional. Present and `ZERO_HASH` (the one spelling, recognized by
            // value) OR present and null → CAS-create: a present null is never read as absent
            // (§1.3 as amended). Present and any other well-formed hash → replace-if-equal. Present
            // and not a well-formed `system/hash` — not a byte string, does not decode, or `0x00`
            // at the wrong width — → 400 invalid_params (`params.data` is the handler's, §5.2);
            // under a format this peer does not run → 400 unsupported_content_hash_format, whatever
            // its length. Judged here: after the path check and admission (§6.3).
            // BEFORE (until 2026-12-01): read with `bytesAt`, so a null was ABSENT (an unconditional
            // overwrite: the lost update), and every all-zero byte string of any length or format
            // (`h''`, `h'00'`, `0x1f ‖ 0×32`) was CAS-create.
            if let expectedV = p.mapValue("expected_hash") {
                let current = await store.hashAt(path: canon)
                let createOnly: Bool
                let expected: [UInt8]
                if case .null = expectedV {
                    createOnly = true; expected = []
                } else if let h = expectedV.bytesValue {
                    switch Capability.hashRead(h) {
                    case .zero: createOnly = true
                    case .ok: createOnly = false
                    case .unrun:
                        return try errorResponse(requestID: requestID, status: 400, code: "unsupported_content_hash_format")
                    case .malformed, .wrongWidth:
                        return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
                    }
                    expected = h
                } else {
                    return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
                }
                if createOnly {
                    if current != nil {
                        return try errorResponse(requestID: requestID, status: 409, code: "hash_mismatch")
                    }
                } else if !(current?.elementsEqual(expected) ?? false) {
                    return try errorResponse(requestID: requestID, status: 409, code: "hash_mismatch")
                }
            }
            // The removal (§6.3): an unbound path is `404 not_found`; the result is core 0.8.4.20
            // §6.3's *put's result* (-M), the hash now bound there, ZERO_HASH (§1.2), as a
            // `system/hash`. BEFORE (until 2026-12-22): the reference's `system/tree/put-result
            // {removed: true}`, logged (SPEC-AMBIGUITY-LOG, A-K41-1) while core did not state it.
            // `unbind` fires the tree "deleted" event.
            guard let entity = admitted else {
                guard await store.isBound(path: canon) else {
                    return try errorResponse(requestID: requestID, status: 404, code: "not_found")
                }
                // -K K8 (§3.3's `500` row as amended: "a content-store or tree bind, unbind or
                // read failed … never an answer of absence (`404`)"): a failed unbind is `500
                // storage_error`, and the binding stays. K7: a Phase 1 consumer that halts after
                // the commit makes it `207`, the binding removed.
                let removedResult = try Model.make(type: "system/hash", data: .bytes([UInt8](repeating: 0, count: 33)))
                switch await store.unbind(path: canon) {
                case .failed:
                    return try errorResponse(requestID: requestID, status: 500, code: "storage_error")
                case let .committed(halted) where !halted.isEmpty:
                    return try partialResponse(requestID: requestID, result: removedResult, halted: halted)
                case .committed:
                    return try okResponse(requestID: requestID, result: removedResult)
                }
            }
            // post-0.8.3.30 C DRAFT 2 §2 items 1, 3, 6: a put under `system/signature/` is an
            // ordinary write, governed by the caller's capability (checked above, before this
            // point) like any other path — there is no write rule at a signature pointer, no held
            // pointer, and no `400 signature_path_conflict` (removed from §3.3's code set). And
            // carrying persists nothing, without exception: the signatures `included` carries
            // over the entity this put binds were the request's view and are written nowhere.
            // BEFORE (0.8.3.26 S-10 / 0.8.3.30 D-17): a signature slot bound only a signature
            // that verified there and never displaced a verified one (else 400
            // signature_path_conflict), and the put then bound every verified carried signature
            // over its entity at that signature's slot (`bindCarriedSignatures`, deleted).
            // -K: a store refusal of the bind is `500 storage_error` (§3.3), never a 200; a
            // Phase 1 consumer's halt after the commit is `207`, the binding present (K7).
            // A put to `system/capability/issued/{hex(h)}` is an ordinary write here (-K §3.2,
            // *Who may write it*): it re-admits an unrevoked root this peer signed outside any of
            // its operations, under whatever authority covers the path.
            let outcome = await store.bindReporting(path: canon, entity)
            // §6.3 put result: the bound entity's hash.
            let result = try Model.make(type: "system/hash", data: .bytes(entity.contentHash ?? []))
            switch outcome {
            case .failed:
                return try errorResponse(requestID: requestID, status: 500, code: "storage_error")
            case let .committed(halted) where !halted.isEmpty:
                return try partialResponse(requestID: requestID, result: result, halted: halted)
            case .committed:
                return try okResponse(requestID: requestID, result: result)
            }

        default:
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
    }

    /// Build a `system/tree/listing` (§3.9) over `path` (ending in "/"): entries
    /// keyed by child segment as a map of `system/tree/listing-entry`, with the
    /// `count`/`offset`/`path` carriers. Deletion-marker-bound leaves are omitted
    /// (§6.3 / CORE-TREE-DELETE-1).
    ///
    /// FILTERED PER-ENTRY against the caller's own capability (§6.3, 0.8.2.21/.22):
    ///
    /// > "When any handler returns a multi-entry result whose entries are tree paths,
    /// > each entry MUST be individually checked using `check_path_permission`. Entries
    /// > for which `check_path_permission` returns DENY MUST be omitted. The result's
    /// > `count` field MUST reflect the filtered entry count, not the source tree's
    /// > total count."
    ///
    /// This is the read path at its highest volume and it is the reason 0.8.2.21 refused
    /// to carve reads out of the caller-specified-path rule: an unfiltered listing
    /// discloses the EXISTENCE of every binding under a prefix to a caller whose
    /// capability covers none of them. `count` follows the FILTERED total below — a count
    /// that still reports the source total is the disclosure the rule exists to prevent.
    ///
    /// THE DIRECTORY ITSELF IS DELIBERATELY NOT CHECKED. §6.3 makes each ENTRY the
    /// subject, and testing the prefix would deny a listing to a caller whose grant covers
    /// children but not the node above them, which is the ordinary shape of a narrowed
    /// grant.
    ///
    /// `ctx` is optional because the bootstrap/internal path has no caller to narrow —
    /// "the caller's verified capability" is the filter's subject, and where there is
    /// none there is nothing to filter against.
    ///
    /// PAGING (-41-A Z6, DRAFT 5; §3.9 `get-request`): entries are ordered lexicographically by
    /// path segment (its UTF-8 bytes); `offset` (default 0) skips that many of the FILTERED
    /// entries and `limit` (absent: no limit) caps what is returned — `limit: 0` is a value and
    /// returns no entries. `count` stays the filtered total and `offset` the first returned
    /// entry's. A present `limit` or `offset` that is not a uint (null is absent) is 400
    /// invalid_params. BEFORE (until 2026-12-01): neither was read, so `limit: 0` returned all.
    func buildListing(requestID: String, path: String, ctx: HandlerContext? = nil) async throws -> BuiltEntity {
        var limit: UInt64? = nil
        var offset: UInt64 = 0
        if let ctx, let p = params(ctx.execute) {
            for k in ["limit", "offset"] {
                guard let v = p.mapValue(k), v != .null else { continue }
                guard let n = v.uintValue else {
                    return try errorResponse(requestID: requestID, status: 400, code: "invalid_params")
                }
                if k == "limit" { limit = n } else { offset = n }
            }
        }
        let raw = await store.listing(prefix: path)
            .sorted { $0.segment.utf8.lexicographicallyPrecedes($1.segment.utf8) }
        let dir = path.hasSuffix("/") ? path : path + "/"
        var entryPairs: [(key: CBORValue, value: CBORValue)] = []
        var count: UInt64 = 0
        for e in raw {
            // -E E3: the live tree is type-blind — a `system/deletion-marker` put at a path is an
            // ordinary binding, listed like any other (live deletion is put with entity null).
            // BEFORE (until 2026-12-07): a leaf bound to a deletion marker was omitted, so get and
            // the listing disagreed about the same path.
            // §6.3's per-entry check. The subject is `dir + segment`, never the
            // directory. Two filters, both 0.8.3.1:
            //  * §5.4 — a listing EXPANDS a prefix, so a child the request's OWN
            //    `resource.exclude` covers is omitted (no code added);
            //  * §6.3 — the entry check is `check_caller_path`: the caller's capability
            //    AND the serve bound (`pathPermitted`), never the caller alone.
            if let ctx {
                let child = dir + e.segment
                if Capability.coveredByCallerExclude(child, execute: ctx.execute, localPeerID: localPeerID) { continue }
                if !pathPermitted("get", child, ctx) { continue }
            }
            count += 1
            // Paging over the filtered, ordered entries: the `count`-th one is index count-1.
            let index = count - 1
            if index < offset { continue }
            if let limit, index - offset >= limit { continue }
            var fields: [(String, CBORValue)] = [("has_children", .bool(e.hasChildren))]
            if let h = e.hash { fields.append(("hash", .bytes(h))) }
            entryPairs.append((.text(e.segment), .textMap(fields)))
        }
        let listing = try Model.make(type: "system/tree/listing", data: .textMap([
            ("path", .text(path)),
            ("entries", .map(entryPairs)),
            ("count", .uint(count)),
            ("offset", .uint(offset)),
        ]))
        return try okResponse(requestID: requestID, result: listing)
    }

    /// §1.4 / §5.4 / CORE-TREE-PATH-FLEX-1: validate a caller-supplied resource
    /// target before canonicalize. Reject null byte, a leading slash whose first
    /// segment is not a peer_id, and `.`/`..`/interior-empty (`//`) segments. A
    /// single trailing "/" is the listing marker (allowed).
    ///
    /// post-0.8.3.29 DRAFT 2: the target is NORMALIZED first (D-15 — `entity://{p}/x` is `/{p}/x`;
    /// BEFORE, the raw scheme's `//` read as an empty segment and the read answered 400), and
    /// §1.4's rules are `pathRulesHold` (D-16 — U+0000…U+001F and U+007F refused at a tree write
    /// and read; BEFORE, only NUL was).
    func pathFlexOK(_ rawTarget: String) -> Bool {
        let target = Capability.normalizeURI(rawTarget)
        guard Capability.pathRulesHold(target) else { return false }
        var segs = target.split(separator: "/", omittingEmptySubsequences: false).map(String.init)
        if target.hasPrefix("/") {
            // segs[0] == "" (leading slash); segs[1] must be a peer_id.
            // validate_absolute_path (§5.4): a peer_id first segment, in the one form §1.5
            // admits (0.8.3.21 — a SHA-256-form spelling names no peer).
            guard segs.count >= 2, Capability.isPeerID(segs[1]),
                  !Capability.nonCanonicalPeerSegment(target) else { return false }
            segs = Array(segs.dropFirst(2))
        }
        // A single trailing "/" leaves a trailing empty segment — drop it.
        if segs.last == "" { segs.removeLast() }
        for s in segs where s.isEmpty || s == "." || s == ".." { return false }
        return true
    }

    /// Decode a `core/entity` materialized `{type, data, content_hash?}` map into
    /// an `Entity`, recomputing the content_hash (§7.1; do not trust the wire hash).
    /// The outcome of §6.3's `put` admission ladder — an admitted entity, or the
    /// 400-row the submission fell on.
    enum PutAdmission {
        case admitted(Entity)
        case refused(code: String, message: String)
    }

    /// Digest byte length for a `content_hash_format` code per the §1.2 seed
    /// table, or nil when this peer cannot VERIFY that code. The total wire
    /// length is this plus the varint prefix, which is not a constant of the
    /// code (§7.3): codes ≥ 0x80 occupy more than one byte.
    ///
    /// **0x00 and 0x01 only.** `0x02` (ECFv1-SHA-512) is ALLOCATED by §1.5 with a
    /// defined 64-byte digest, and this peer used to verify it — CryptoKit ships
    /// SHA-512, so an allocated code with a known algorithm looked computable and
    /// therefore verifiable. That reading is withdrawn. §1.5 marks `0x02`
    /// *Reserved*, and all three ground-up implementations (go, rust, py) read
    /// *Reserved* as not-implemented and refuse it.
    ///
    /// **The justification is the three-way convergence, NOT the wire vector that
    /// surfaced it.** Aligning a peer to a vector is authoring against the oracle;
    /// aligning it to three independently written implementations is not, and those
    /// three ARE independent convergence in a way 46 peers from one generator are
    /// not. §1.5's `Status` column never states what it obliges — routed as F55.
    ///
    /// `0x01` STAYS: the crypto-agility corpus exercises SHA-384 and S2 goes red
    /// without it. And the asymmetry is deliberate — **name the codes a peer can
    /// VERIFY, not the codes its construction path will serialise**: `ContentHash`
    /// still computes SHA-512 for a caller that asks, and this is the ingest
    /// surface, which is the one that decides interop.
    func hashDigestLen(_ formatCode: UInt64) -> Int? {
        switch formatCode {
        case 0x00: return 32
        case 0x01: return 48
        default: return nil
        }
    }

    /// §6.3's `put` admission ladder (normative, 0.8.2.11).
    ///
    /// `put` is a RECEIPT path: the submitter authors the entity, the peer
    /// validates what it received (§1.8 item 1) and MUST NOT author a submitted
    /// entity's `content_hash` on the submitter's behalf. Two ordered steps:
    ///
    /// 1. STRUCTURE — a map carrying a non-empty text `type`, a PRESENT `data`
    ///    (any CBOR value; null is a legal payload), and a `content_hash` that is
    ///    a well-formed `system/hash` whose total byte length matches its format
    ///    code (§1.2). Any failure → 400 `invalid_request`. A well-formed hash
    ///    naming a format code this peer cannot verify is the separate §1.2
    ///    ingest-dispatch case → 400 `unsupported_content_hash_format`.
    /// 2. HASH — carried `content_hash` vs `content_hash({type, data})`.
    ///    Disagreement → 400 `hash_mismatch`.
    ///
    /// Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step
    /// 2's inputs are exactly what step 1 establishes, so a submission that is
    /// both malformed and mis-hashed is step 1's and answers `invalid_request`.
    ///
    /// Structural admission is not semantic validation: `data` is never checked
    /// against the type named by `type`.
    func admitPut(_ v: CBORValue) -> PutAdmission {
        guard case .map = v else {
            return .refused(code: "invalid_request", message: "put: entity is not a map")
        }
        guard let type = v.mapValue("type")?.textValue, !type.isEmpty else {
            return .refused(code: "invalid_request",
                            message: "put: entity.type absent, empty or not a text string")
        }
        guard let data = v.mapValue("data") else {
            return .refused(code: "invalid_request", message: "put: entity.data absent")
        }
        guard let carried = v.mapValue("content_hash")?.bytesValue, !carried.isEmpty else {
            return .refused(code: "invalid_request",
                            message: "put: entity.content_hash absent or not a byte string")
        }
        // -41-C G9 (DRAFT 3): a hash that does not decode — a truncated varint, or a format code
        // with an EMPTY digest (`h'02'`, the code alone) — is 400 invalid_request WHATEVER its
        // code: malformed wins, as at the receive boundary (§4.11). BEFORE (until 2026-12-01):
        // only the varint was tested here, so `h'02'` reached the format test, 400
        // unsupported_content_hash_format.
        guard let (formatCode, next) = try? Varint.decode(carried, at: 0), next < carried.count else {
            return .refused(code: "invalid_request",
                            message: "put: entity.content_hash is not a well-formed system/hash")
        }
        guard let digestLen = hashDigestLen(formatCode) else {
            // §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret it.
            // NOT invalid_request: the shape is fine, the algorithm is what we lack.
            return .refused(code: "unsupported_content_hash_format",
                            message: "put: unsupported content_hash_format")
        }
        guard carried.count == next + digestLen else {
            return .refused(code: "invalid_request",
                            message: "put: content_hash length does not match its format code")
        }
        guard let computed = try? ContentHash.contentHash(formatCode: formatCode, type: type, data: data),
              computed.elementsEqual(carried) else {
            return .refused(code: "hash_mismatch",
                            message: "put: content_hash does not match content_hash({type, data})")
        }
        // The carried hash IS the entity's address; recomputing it into the store
        // would be the authoring arm §6.3 forbids.
        return .admitted(Entity(type: type, data: data, contentHash: carried))
    }

    func decodeEntity(_ v: CBORValue?) -> Entity? {
        guard let v, let type = v.textAt("type") else { return nil }
        let data = v.mapValue("data") ?? .map([])
        let hash = try? ContentHash.contentHash(type: type, data: data)
        return Entity(type: type, data: data, contentHash: hash)
    }

    // MARK: - Type handler (§6.2)

    func typeHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        // §3.10 / §9.3 Level 2: `validate` is not implemented here — 501 unsupported_operation,
        // reached after check_permission (`Peer.implementedOperations` lists nothing for
        // `system/type`, so dispatch answers before this body runs). BEFORE (until 2026-12-08,
        // K-08l-1): `validate` answered 200 `valid: true` without checking anything, which §3.10's
        // "Two validators agree on `valid` for every check both evaluate" forbids.
        _ = (operation, ctx)
        return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
    }

    // MARK: - small helpers

    /// Extract the params entity's data map from an EXECUTE (params is a
    /// materialized `{type, data, content_hash}` entity per §3.4).
    func params(_ execute: Entity) -> CBORValue? {
        execute.data.mapValue("params")?.mapValue("data")
    }
    func paramsType(_ execute: Entity) -> String? {
        execute.data.mapValue("params")?.textAt("type")
    }
}
