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

    /// §4.7's refusal order (0.8.3.5, total at 0.8.3.14 — R-f′). Step 1 (pre-admission)
    /// belongs to the transport; step 2 is this switch; `connectHello` and
    /// `connectAuthenticate` run 3 → 4 → (5 → 6 → 7 | §4.6 steps 0–3). An input failing
    /// several rows is answered by the FIRST. Reached in EVERY connection state:
    /// the established state is step 3's business, not the dispatcher's.
    func handleConnect(root: Entity, env: Envelope, operation: String, requestID: String,
                       session: Session) async -> BuiltEntity {
        switch operation {
        case "hello":
            return connectHello(root: root, requestID: requestID, session: session)
        case "authenticate":
            return await connectAuthenticate(root: root, env: env, requestID: requestID, session: session)
        case "":
            // §4.7 step 4: an operation name absent or not a text string (the
            // dispatcher reads both as "") is STRUCTURE. It cannot be step 2 — there
            // is no well-formed name to be unimplemented.
            return connectRefusal(requestID, 400, "invalid_request")
        default:
            // §4.7 step 2 (0.8.3.10, §3.3's 501 row): a well-formed connect operation
            // this peer does not implement is 501 unsupported_operation IN ANY STATE,
            // before state is consulted. It exists in no state, so it is not out of
            // order, and it is not malformed, so 400 named a remedy it does not have.
            // That includes `ping`: this peer implements no keepalive, and a 501 to a
            // ping is an answer, not a miss (NETWORK 1.14, register F90). (This arm
            // answered 400 invalid_request under 0.8.2.4's row 10 until R-f′.)
            return connectRefusal(requestID, 501, "unsupported_operation")
        }
    }

    private func connectRefusal(_ requestID: String, _ status: UInt64, _ code: String) -> BuiltEntity {
        (try? errorResponse(requestID: requestID, status: status, code: code)) ?? fallbackError()
    }

    /// `params[key]` present AND an array of text — the declared type of every
    /// negotiated hello list (§4.7 step 4: "not of its declared type" is structure).
    /// Returns (present, typed).
    private func textArrayField(_ p: CBORValue, _ key: String) -> (present: Bool, typed: Bool) {
        guard let v = p.mapValue(key) else { return (false, true) }
        guard let a = v.arrayValue else { return (true, false) }
        return (true, a.allSatisfy { $0.textValue != nil })
    }

    /// §4.7 step 4's "a peer_id that does not decode": §7.4 `decode_peer_id` and nothing
    /// more — not Base58, a malformed or truncated varint, an empty digest. It does NOT
    /// check the form: a value that decodes in a form §1.5 does not admit, a wrong digest
    /// length included, is step 7 (`400 unsupported_key_type`) at `hello` and §4.6 step 3's
    /// place at `authenticate` (post-0.8.3.24 proposal rev 1, X-6: "a value that decodes in
    /// a form §1.5 does not admit, including a wrong digest length, is step 7").
    ///
    /// ⚠ TEXT GAP, reported, not chosen: `0.8.3.24` §1.2's Status paragraph still says
    /// "`400 invalid_request` is kept for a `peer_id` that does not decode — … a digest of
    /// the wrong length for its declared types", and the proposal does not edit §1.2. This
    /// builds the proposal's ruling. Until this sweep an Ed25519 id with a non-32-byte
    /// digest failed HERE (400 invalid_request) — the §1.2 reading.
    static func peerIDDecodes(_ s: String) -> PeerID? {
        try? PeerID.parse(s)
    }

    /// The key types this peer can VERIFY an identity under — Ed25519 only. §1.5 "Where
    /// this binds" (post-0.8.3.24 proposal rev 1, X-5): an unsupported `key_type` is
    /// refused where the peer must verify the identity — a `peer_id` field at `hello`
    /// (§4.7 step 7) or `authenticate` (§4.6 step 0) — and nowhere else. This is NOT
    /// `isCanonicalPeerID`, which is a function of §1.5's tables and answers `true` for a
    /// declared-form `0xFE` id; asking only that at step 7 would open `hello` to a `0xFE`
    /// peer this peer cannot verify.
    static func implementsKeyType(_ keyType: UInt64) -> Bool { keyType == 0x01 }

    private func connectHello(root: Entity, requestID: String, session: Session) -> BuiltEntity {
        // (3) STATE. Parameters are not evaluated: no value of them makes a second
        // hello runnable. Established → already_established; not established but a
        // hello was already answered (half-open, or the nonce consumed by a refused
        // authenticate) → sequence_error. Both 409. `helloReceived`, not the live
        // nonce, is the half-open test: a consumed nonce must not reopen the hello.
        if session.established {
            return connectRefusal(requestID, 409, "connection_already_established")
        }
        if session.helloReceived {
            return connectRefusal(requestID, 409, "connection_sequence_error")
        }
        // (4) STRUCTURE — 400 invalid_request. §3.8's hello declaration defines the
        // membership, at every §2.11 level (0.8.3.22 — R-v): `params` absent;
        // `protocols` absent, empty or not a text array; `peer_id`, `nonce` or
        // `timestamp` absent or not of its type (`timestamp` is a REQUIRED
        // primitive/uint); an optional list (`hash_formats`, `key_types`,
        // `compression`, `encryption`) present and not a text array; a `peer_id` that
        // does not decode as a peer-id. A peer_id that DECODES and names an unallocated
        // key type is NOT structure: it is step 7. This peer authors and accepts only
        // the floor format, so a supported non-floor hello cannot arise here (§4.5a).
        //
        // The timestamp's VALUE is never refused — 0, far-future, any skew (§4.6,
        // 0.8.3.22): only its presence and type are structure. (Until R-v this peer had
        // no timestamp check at all: absent → 200.)
        guard let p = params(root) else { return connectRefusal(requestID, 400, "invalid_request") }
        let protosField = textArrayField(p, "protocols")
        let protos = p.arrayAt("protocols")?.compactMap({ $0.textValue }) ?? []
        guard protosField.present, protosField.typed, !protos.isEmpty else {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        for k in ["hash_formats", "key_types", "compression", "encryption"] where !textArrayField(p, k).typed {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        guard let claimed = p.textAt("peer_id"), p.bytesAt("nonce") != nil,
              p.uintAt("timestamp") != nil,
              let parsed = Self.peerIDDecodes(claimed) else {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        // (5) `protocols` — §8.4's identifiers (today the single entity-core/1.0, NOT
        // this document's section numbering). Every other hello field is defined by
        // the protocol version, so it is evaluated only once a version is shared.
        // (Before R-f′ this ran LAST among the negotiated fields to match the
        // reference peer; §4.7 now fixes the order, so AGILITY-UNKNOWN-1's probe —
        // protocols ["entity-core/v7"] — answers incompatible_protocol. F56.)
        if !protos.contains("entity-core/1.0") {
            return connectRefusal(requestID, 400, "incompatible_protocol")
        }
        // (6) `hash_formats` — absent defaults to the floor (§4.5).
        if let fmts = p.arrayAt("hash_formats")?.compactMap({ $0.textValue }), !fmts.contains("ecfv1-sha256") {
            return connectRefusal(requestID, 400, "incompatible_hash_format")
        }
        // (7) key types: the key type the hello's peer_id encodes (§4.5 mutual
        // verifiability — the initiator's own key type rides in its peer_id, not in
        // the accept-set), and the key_types accept-set (ours must be in it). A
        // peer_id's code is its key_type AND its hash_type (0.8.3.16, R-m), and a
        // peer_id in a form §1.5 does not admit — the SHA-256 form of an Ed25519 key —
        // is a key-type fact refused here with the same code (§1.5 one form, 0.8.3.21).
        // Both halves are needed (post-0.8.3.24 rev 1, X-5): `isCanonicalPeerID` is true for
        // a declared-form `0xFE` id on every peer now, so the implemented set must refuse it.
        // A decoding Ed25519 id with a wrong digest length reaches here too (X-6).
        if !Self.implementsKeyType(parsed.keyType) || !Capability.isCanonicalPeerID(claimed) {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        if let kts = p.arrayAt("key_types")?.compactMap({ $0.textValue }), !kts.contains("ed25519") {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        // §4.2 ordering: hello establishes the connection's claimed identity.
        session.helloReceived = true
        // Issue a fresh ≥32-byte nonce (§4.6 hardening) — single-use per conn.
        var nonce = [UInt8](repeating: 0, count: 32)
        for i in 0..<32 { nonce[i] = UInt8.random(in: 0...255) }
        session.issuedNonce = nonce
        session.remotePeerID = claimed
        // §4.4/§4.5 hello response: carry our hello data + the negotiation
        // accept-sets (hash_formats / key_types MUST be non-empty — the
        // NEGOTIATE-*-1 a advertisement gate). Authored at the floor (0x00).
        let hello = (try? Model.make(type: "system/protocol/connect/hello", fields: [
            ("peer_id", .text(localPeerID)),
            ("nonce", .bytes(nonce)),
            ("protocols", .array([.text("entity-core/1.0")])),
            ("hash_formats", .array([.text("ecfv1-sha256")])),
            ("key_types", .array([.text("ed25519")])),
            ("timestamp", .uint(nowMillis())),
        ]))
        guard let hello else { return fallbackError() }
        return (try? okResponse(requestID: requestID, result: hello)) ?? fallbackError()
    }

    /// §4.7 steps 3 and 4, then §4.6's proof-of-possession steps 0–3 in §4.6's order.
    private func connectAuthenticate(root: Entity, env: Envelope, requestID: String,
                                     session: Session) async -> BuiltEntity {
        // (3) STATE: authenticate's state is its nonce. Established (RT-6, a replay),
        // pre-hello (FM-1, a captured authenticate replayed onto a fresh connection),
        // or the nonce already consumed → 401 invalid_nonce, before §4.6 step 0,
        // whatever the params carry.
        guard !session.established, let issued = session.issuedNonce else {
            return connectRefusal(requestID, 401, "invalid_nonce")
        }
        // Every admitted authenticate holding a live nonce CONSUMES it, accepted or
        // refused at any later step (§4.6 Hardening, 0.8.3.14): one proof attempt per
        // issued challenge. A connection whose nonce is consumed without establishing
        // is dead to the handshake.
        session.issuedNonce = nil
        // (4) STRUCTURE — every declared field of the authenticate entity present and
        // of its type; a peer_id that does not decode. (Before R-f′ an absent field
        // was 401 authentication_failed and an undecodable peer_id reached step 3.)
        guard let p = params(root),
              let peerIDClaim = p.textAt("peer_id"), let nonce = p.bytesAt("nonce"),
              let pubkey = p.bytesAt("public_key"), let keyType = p.textAt("key_type"),
              let parsed = Self.peerIDDecodes(peerIDClaim) else {
            return connectRefusal(requestID, 400, "invalid_request")
        }
        // §4.6 step 0: key-type support, before identity binding. The unsupported
        // code can ride in THREE places: the key_type field, a non-32-byte public_key
        // (the Hardening block's one rejection path for a malformed key), or the
        // claimed peer_id's leading key_type byte (the 0xfd case — the field still
        // reads "ed25519").
        if keyType != "ed25519" || pubkey.count != 32 || !Self.implementsKeyType(parsed.keyType) {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        // §4.6 step 1: nonce-echo (the mismatch arm; the no-live-nonce arm was state).
        guard issued.elementsEqual(nonce) else {
            return connectRefusal(requestID, 401, "invalid_nonce")
        }
        // Recompute authenticate entity hash (§4.6 hardening — don't trust wire hash).
        guard let authEntity = try? Model.make(type: "system/protocol/connect/authenticate", fields: [
            ("peer_id", .text(peerIDClaim)), ("public_key", .bytes(pubkey)),
            ("key_type", .text(keyType)), ("nonce", .bytes(nonce)),
        ]) else { return fallbackError() }
        // §4.6 step 2: proof-of-possession — find signature over the authenticate hash.
        guard let sig = Wire.findSignature(target: authEntity.hash, in: env.included),
              let sigBytes = sig.data.bytesAt("signature"),
              Signing.verify(publicKey: pubkey, message: authEntity.hash, signature: sigBytes) else {
            return connectRefusal(requestID, 401, "authentication_failed")
        }
        // §4.6 step 3's place: a peer_id whose hash_type is unallocated (0.8.3.16, R-m),
        // or allocated but not its key_type's canonical one (§1.5 one form, 0.8.3.21 —
        // R-u), is a key-type fact refused 400 unsupported_key_type AFTER the signature
        // — never 401 identity_mismatch, never 200. An unsigned authenticate carrying it
        // is 401 authentication_failed (step 2).
        if !Capability.isCanonicalPeerID(peerIDClaim) {
            return connectRefusal(requestID, 400, "unsupported_key_type")
        }
        // §4.6 step 3: identity binding, derived and compared in the one form. Different
        // key material is identity_mismatch.
        guard Capability.bindsPeerID(peerIDClaim, publicKey: pubkey) else {
            return connectRefusal(requestID, 401, "identity_mismatch")
        }
        // Step 3, SECOND HALF: the authenticate's peer_id must also be the one the hello
        // claimed (§4.7's identity_mismatch row names both inputs). One form per
        // identity, so this is byte equality (it compared by binding both to the key
        // under R-i, withdrawn at 0.8.3.21).
        if let greeted = session.remotePeerID, greeted != peerIDClaim {
            return connectRefusal(requestID, 401, "identity_mismatch")
        }
        let canonical = peerIDClaim
        // Build the remote's system/peer entity; its hash is the identity hash.
        guard let remotePeer = try? Model.make(type: "system/peer", fields: [
            ("public_key", .bytes(pubkey)), ("key_type", .text(keyType)),
        ]) else { return fallbackError() }
        // (Rev-12 M1 round: S-9's authenticate refusal for a revoked or denied key is
        // DELETED with S-9, proposal rev 12 §0.4. A stolen key is that identity; what it
        // holds beyond the floor is what policy entries and tokens grant it, both
        // withdrawn by `configure` and `revoke`.)
        // The stored remote id is the PRESENTED one, which is canonical by construction
        // (step 7 / step 3's place refused every other form) — there is no
        // canonicalize-on-acceptance any more (0.8.3.21).
        session.remoteIdentityHash = remotePeer.hash
        session.remotePeerID = canonical
        session.established = true
        // Connection-time state is PRIVATE (rev 9, kept by keystone; fix-up F3): a
        // connection binds nothing in the tree and persists nothing — the remote's
        // `system/peer` is the session's identity hash above and nowhere else; its readers
        // take the entity from the request's view (the author's travels in `included`).
        // BEFORE (2026-10-11): `store.putEntity(remotePeer)` and a bind at
        // `/{remote}/system/peer/{hex}` — every connecting identity left a durable record.

        // §4.4 / §6.9a.2: mint the initial capability from the seed policy
        // (UNION discovery floor + matched policy entry per v7.62 §8).
        return await mintAuthenticateGrant(requestID: requestID, remoteIdentityHash: remotePeer.hash, remotePeerID: canonical)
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
        let matched = await matchedPolicyEntry(identityHashHex: Hex.encode(remoteIdentityHash), peerID: remotePeerID)
        var grantValues = SeedPolicy.discoveryFloor.map { $0.toValue() }
        grantValues += policyGrants(matched) ?? []
        let createdAt = nowMillis()
        var fields: [(String, CBORValue)] = [
            ("grants", .array(grantValues)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(remoteIdentityHash)),
            ("created_at", .uint(createdAt)),
        ]
        // The entry's `ttl_ms` and, for a live entry `configure` wrote at a caller's request,
        // the entry's own `expires_at` (§4.4 0.8.3.26) — the earlier of the two.
        if let exp = Capability.minDefined(policyLifetimeTerms(matched, createdAt: createdAt)) {
            fields.append(("expires_at", .uint(exp)))
        }
        // Mint a token granted TO the remote identity, rooted at our authority.
        guard let token = try? Model.make(type: "system/capability/token", data: .textMap(fields)) else {
            return fallbackError()
        }
        guard let tokenSig = try? identity.signatureEntity(target: token.hash) else { return fallbackError() }
        guard let grant = try? Model.make(type: "system/capability/grant", fields: [("token", .bytes(token.hash))]) else {
            return fallbackError()
        }
        // included: token, granter identity (our peer entity), signature.
        guard let resp = try? Wire.buildResponse(requestID: requestID, status: 200, result: grant) else { return fallbackError() }
        // Carry the token/peer/sig in the response envelope's included — the
        // transport encodes via encodeResponseEnvelope below.
        pendingIncluded = [token, identity.peerEntity, tokenSig]
        return resp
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
    func matchedPolicyEntry(identityHashHex: String, peerID: String?) async -> (entry: Entity, live: Bool)? {
        let prefix = "/" + localPeerID + "/system/capability/policy/"
        for key in [identityHashHex, peerID, "default"].compactMap({ $0 }) {
            if let e = await store.getAt(path: prefix + key) { return (e, await entryIsLive(e)) }
        }
        return nil
    }

    /// The grants a matched entry contributes to a mint (§6.2 0.8.3.26): its `grants` when
    /// live and readable; NONE when dead ("still matches and grants nothing") or unreadable
    /// (fail closed).
    func policyGrants(_ m: (entry: Entity, live: Bool)?) -> [CBORValue]? {
        guard let m else { return nil }
        guard m.live, let g = m.entry.data.arrayAt("grants"), Capability.mintReadabilityRefusal(g) == nil else { return [] }
        return g
    }

    /// The lifetime terms a matched entry puts on a mint (§4.4 *A handshake mint's lifetime
    /// is its policy entry's*, §6.2 `configure`, 0.8.3.26): `created_at + ttl_ms`, and the
    /// entry's own `expires_at`. A DEAD entry grants nothing, and its `expires_at` is not
    /// applied: it lies in the past (or bounds a parent that no longer holds), and applying
    /// it would mint the floor already expired — CAP-2: an entry "does not revoke the SHOULD
    /// floor". Its `ttl_ms` still applies (the text is silent; see the report).
    func policyLifetimeTerms(_ m: (entry: Entity, live: Bool)?, createdAt: UInt64) -> [UInt64?] {
        guard let m else { return [] }
        var t: [UInt64?] = [Capability.addTTL(createdAt, m.entry.data.uintAt("ttl_ms"))]
        if m.live { t.append(m.entry.data.uintAt("expires_at")) }
        return t
    }

    /// An entry is live unless its own `expires_at` has passed (S-8's predicate, no start),
    /// or its `parent` — the token of the caller whose `configure` wrote it — does not resolve
    /// in durable state, is not valid now (S-8), or is revoked (S-7's `is_revoked`, which walks
    /// the parent's own chain). S-15 rule 3 checks the link's validity and revocation; no §5.5
    /// linkage is run across it. An entry the peer wrote itself carries neither field.
    func entryIsLive(_ e: Entity) async -> Bool {
        let now = nowMillis()
        if Capability.validity(start: nil, end: e.data.uintAt("expires_at"), f: now) != .valid { return false }
        guard let ph = e.data.bytesAt("parent") else { return true }
        guard let parent = await store.getByHash(ph) else { return false }
        if Capability.linkValidity(parent, now: now) != .valid { return false }
        return !(await isRevoked(cap: parent, capHash: ph, snapshot: [:]))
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
                return try await buildListing(requestID: requestID, path: "/" + localPeerID + "/", ctx: ctx)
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
            guard let entity = await store.getAt(path: canon) else {
                return try errorResponse(requestID: requestID, status: 404, code: "not_found")
            }
            // §6.3 mode=hash → return the bare system/hash, not the entity.
            if params(ctx.execute)?.textAt("mode") == "hash", let h = entity.contentHash {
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
            if isPatternPath(target) {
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
            guard let rawEntity = p.mapValue("entity") else {
                return try errorResponse(requestID: requestID, status: 400, code: "bad_request")
            }
            let entity: Entity
            switch admitPut(rawEntity) {
            case let .refused(code, message):
                return try errorResponse(requestID: requestID, status: 400, code: code, message: message)
            case let .admitted(e):
                entity = e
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
            if let expected = p.bytesAt("expected_hash") {
                let current = await store.hashAt(path: canon)
                let isZero = expected.allSatisfy { $0 == 0 }
                if isZero {
                    if current != nil {
                        return try errorResponse(requestID: requestID, status: 409, code: "hash_mismatch")
                    }
                } else if !(current?.elementsEqual(expected) ?? false) {
                    return try errorResponse(requestID: requestID, status: 409, code: "hash_mismatch")
                }
            }
            // S-10 (post-0.8.3.25 rev 4): a signature slot binds only a signature that
            // verifies there and never displaces a verified one — refused in the store's
            // bind step itself (the one choke point), answered 403 `permission_denied`. The
            // signer resolves through the request's view.
            guard await store.bind(path: canon, entity, view: ctx.included) else {
                return try errorResponse(requestID: requestID, status: 403, code: "permission_denied",
                                         message: "tree: a signature slot binds only a signature that verifies for that signer and target, and never displaces a verified one")
            }
            // D8's one exception: the verified signatures `included` carries over THE ENTITY
            // JUST BOUND are bound at their slots too (each through S-10). Nothing else
            // carried is written.
            if let h = entity.contentHash {
                await bindCarriedSignatures(over: h, included: ctx.included)
            }
            // §6.3 put result: the bound entity's hash.
            let result = try Model.make(type: "system/hash", data: .bytes(entity.contentHash ?? []))
            return try okResponse(requestID: requestID, result: result)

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
    func buildListing(requestID: String, path: String, ctx: HandlerContext? = nil) async throws -> BuiltEntity {
        let raw = await store.listing(prefix: path)
        let dir = path.hasSuffix("/") ? path : path + "/"
        var entryPairs: [(key: CBORValue, value: CBORValue)] = []
        var count: UInt64 = 0
        for e in raw {
            // omit a leaf bound to a deletion marker.
            if !e.hasChildren, let h = e.hash, let bound = await store.getByHash(h),
               bound.type == "system/deletion-marker" { continue }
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
            var fields: [(String, CBORValue)] = [("has_children", .bool(e.hasChildren))]
            if let h = e.hash { fields.append(("hash", .bytes(h))) }
            entryPairs.append((.text(e.segment), .textMap(fields)))
            count += 1
        }
        let listing = try Model.make(type: "system/tree/listing", data: .textMap([
            ("path", .text(path)),
            ("entries", .map(entryPairs)),
            ("count", .uint(count)),
            ("offset", .uint(0)),
        ]))
        return try okResponse(requestID: requestID, result: listing)
    }

    /// §1.4 / §5.4 / CORE-TREE-PATH-FLEX-1: validate a caller-supplied resource
    /// target before canonicalize. Reject null byte, a leading slash whose first
    /// segment is not a peer_id, and `.`/`..`/interior-empty (`//`) segments. A
    /// single trailing "/" is the listing marker (allowed).
    func pathFlexOK(_ target: String) -> Bool {
        if target.utf8.contains(0) { return false }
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
        guard let (formatCode, next) = try? Varint.decode(carried, at: 0) else {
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
        switch operation {
        case "validate":
            // Minimal core: accept (the full §7.6 validation is REFERENCE; S4 land).
            let ok = try Model.make(type: "system/type/validate-result", fields: [("valid", .bool(true))])
            return try okResponse(requestID: requestID, result: ok)
        default:
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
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
