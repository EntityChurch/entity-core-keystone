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

    func handleConnect(root: Entity, env: Envelope, operation: String, requestID: String, session: Session) async -> BuiltEntity {
        switch operation {
        case "hello":
            // §4.7 out-of-order row + the 0.8.2.8 half-open note: a second hello on a
            // HALF-OPEN connection (hello done, authenticate not yet) is an operation
            // we implement arriving in a state that forbids it — the same class as
            // connection_already_established, and it takes the same 409. A half-open
            // connection is NOT established, so the already-established guard cannot
            // reach it; §4.7 names this gap explicitly because two adjacent rules each
            // look like they cover it and neither does.
            if session.issuedNonce != nil {
                return (try? errorResponse(requestID: requestID, status: 409, code: "connection_sequence_error")) ?? fallbackError()
            }
            // §4.5 negotiation: a hello advertising hash_formats / key_types with no
            // overlap with our accept-set MUST be rejected up front (NEGOTIATE-*-1 b).
            if let p = params(root) {
                if let fmts = p.arrayAt("hash_formats")?.compactMap({ $0.textValue }),
                   !fmts.contains("ecfv1-sha256") {
                    return (try? errorResponse(requestID: requestID, status: 400, code: "incompatible_hash_format")) ?? fallbackError()
                }
                if let kts = p.arrayAt("key_types")?.compactMap({ $0.textValue }),
                   !kts.contains("ed25519") {
                    return (try? errorResponse(requestID: requestID, status: 400, code: "unsupported_key_type")) ?? fallbackError()
                }
                // §4.5 mutual verifiability, the direction that is NOT the array.
                // key_types is an ACCEPT-SET; the initiator's OWN key_type is not in
                // it — it rides in its peer_id — so a hello may advertise a perfectly
                // good accept-set and still name an identity we cannot verify.
                // We already reject this at `authenticate` (three surfaces, below),
                // which §4.5 calls conformant but non-canonical; hello is the
                // canonical earliest reject point and the "symmetric earliest-reject
                // guarantee" is stated there. An UNPARSEABLE peer_id stays untouched:
                // that is a malformed field, not a key_type we lack.
                if let claimed = p.textAt("peer_id"),
                   let kt = try? PeerID.parse(claimed).keyType, kt != 0x01 {
                    return (try? errorResponse(requestID: requestID, status: 400, code: "unsupported_key_type")) ?? fallbackError()
                }
                // §4.5 `protocols` — the one negotiated field Required with NO
                // default, so there is no floor to fall back to, and its two failure
                // modes carry different codes on purpose (§4.5 table row / §4.7 row 1):
                //
                //   absent or empty     -> 400 invalid_request       (a malformed hello)
                //   non-empty, disjoint -> 400 incompatible_protocol (we compared)
                //
                // "a caller that named no version cannot be told the comparison
                // failed" — the remedies differ (send the field vs change the version)
                // and §4.7 exists so the code selects the remedy. The vocabulary is
                // §8.4's protocol version identifiers, today the single
                // entity-core/1.0 — NOT this document's section numbering, which §4.5
                // names as the plausible wrong value.
                //
                // ORDERED LAST AMONG THE NEGOTIATED FIELDS, DELIBERATELY. §4.5 states
                // no precedence between the three, so a hello disjoint in more than
                // one dimension may be refused on any of them — but the choice is
                // OBSERVABLE, and the reference peer refuses key_types first. Checking
                // protocols first is equally spec-legal and makes AGILITY-UNKNOWN-1
                // answer incompatible_protocol, because that probe's own hello carries
                // protocols ["entity-core/v7"] — a spec-line name, not a §8.4
                // identifier. Matching the reference's precedence is the interoperable
                // choice; the probe's identifier is routed as F56.
                let protos = p.arrayAt("protocols")?.compactMap({ $0.textValue })
                guard let protos, !protos.isEmpty else {
                    return (try? errorResponse(requestID: requestID, status: 400, code: "invalid_request")) ?? fallbackError()
                }
                if !protos.contains("entity-core/1.0") {
                    return (try? errorResponse(requestID: requestID, status: 400, code: "incompatible_protocol")) ?? fallbackError()
                }
            } else {
                // No params at all is also a hello with no `protocols` field.
                return (try? errorResponse(requestID: requestID, status: 400, code: "invalid_request")) ?? fallbackError()
            }
            // §4.2 ordering: hello establishes the connection's claimed identity.
            session.helloReceived = true
            // Issue a fresh ≥32-byte nonce (§4.6 hardening) — single-use per conn.
            var nonce = [UInt8](repeating: 0, count: 32)
            for i in 0..<32 { nonce[i] = UInt8.random(in: 0...255) }
            session.issuedNonce = nonce
            session.remotePeerID = params(root)?.textAt("peer_id")
            // §4.4/§4.5 hello response: carry our hello data + the negotiation
            // accept-sets (hash_formats / key_types MUST be non-empty — the
            // NEGOTIATE-*-1 a advertisement gate).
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

        case "authenticate":
            guard session.helloReceived else {
                // FM-1 (§4.2, §4.7 row 6, 0.8.2.1): a pre-hello authenticate is a
                // captured authenticate replayed onto a fresh connection — an
                // authentication failure, not a malformed request.
                return (try? errorResponse(requestID: requestID, status: 401, code: "invalid_nonce")) ?? fallbackError()
            }
            guard let p = params(root) else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "authentication_failed")) ?? fallbackError()
            }
            // Reconstruct the authenticate entity from params; compute its hash.
            guard let peerIDClaim = p.textAt("peer_id"), let pubkey = p.bytesAt("public_key"),
                  let keyType = p.textAt("key_type"), let nonce = p.bytesAt("nonce") else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "authentication_failed")) ?? fallbackError()
            }
            // §4.4 / v7.66 surface-6 / AGILITY-UNKNOWN-1: reject an unsupported
            // key_type at authenticate with 400 unsupported_key_type (the core floor
            // is ed25519 only; Ed448 is the deferred agility higher bar, A-SW-001).
            // The unsupported code can ride in THREE places: the key_type field, a
            // non-32-byte public_key, OR the claimed peer_id's leading key_type byte
            // (the 0xfd case — the field still reads "ed25519"). Reject all three —
            // BEFORE the 401 identity-mismatch path.
            let peerIDKeyType = (try? PeerID.parse(peerIDClaim).keyType)
            if keyType != "ed25519" || pubkey.count != 32 || (peerIDKeyType != nil && peerIDKeyType != 0x01) {
                return (try? errorResponse(requestID: requestID, status: 400, code: "unsupported_key_type")) ?? fallbackError()
            }
            // Step 1: nonce-echo.
            guard let issued = session.issuedNonce, issued.elementsEqual(nonce) else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "invalid_nonce")) ?? fallbackError()
            }
            // Recompute authenticate entity hash (§4.6 hardening — don't trust wire hash).
            guard let authEntity = try? Model.make(type: "system/protocol/connect/authenticate", fields: [
                ("peer_id", .text(peerIDClaim)), ("public_key", .bytes(pubkey)),
                ("key_type", .text(keyType)), ("nonce", .bytes(nonce)),
            ]) else { return fallbackError() }
            // Step 2: proof-of-possession — find signature over the authenticate hash.
            guard let sig = Wire.findSignature(target: authEntity.hash, in: env.included) else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "authentication_failed")) ?? fallbackError()
            }
            guard let sigBytes = sig.data.bytesAt("signature"),
                  Signing.verify(publicKey: pubkey, message: authEntity.hash, signature: sigBytes) else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "authentication_failed")) ?? fallbackError()
            }
            // Step 3: identity binding — the BINDING, not the FORM (§4.6, 0.8.2.29 — R-i).
            // The derivation runs in the hash_type the presented peer_id DECLARES, so a
            // well-formed SHA-256-form id for this key binds; `canonical` is what every
            // later comparison, lookup and stored id uses ("canonicalize on acceptance").
            // An unparseable id or different key material stays identity_mismatch.
            guard let canonical = Capability.bindsPeerID(peerIDClaim, publicKey: pubkey) else {
                return (try? errorResponse(requestID: requestID, status: 401, code: "identity_mismatch")) ?? fallbackError()
            }
            // Step 3, SECOND HALF: the authenticate's peer_id must also be the one
            // the hello claimed. §4.7 row 8 names both inputs on one row —
            // "`peer_id` not derived from `public_key`, OR `hello`/`authenticate`
            // peer_id mismatch (§4.6 step 3)" -> 401 `identity_mismatch` — and only
            // the first half was implemented. The check above proves the identity is
            // SELF-CONSISTENT; it says nothing about whether it is the identity this
            // connection has been negotiating with, so a caller could greet as one
            // peer and authenticate as another, and every seed-policy lookup after it
            // resolves against the second. `session.remotePeerID` is set by hello.
            //
            // COMPARED CANONICALLY (R-i): a hello in one well-formed spelling and an
            // authenticate in another, for the same key, are one identity. The hello id is
            // canonicalized by binding it to the SAME presented key — it binds iff it names
            // this identity in some form.
            if let greeted = session.remotePeerID,
               Capability.bindsPeerID(greeted, publicKey: pubkey) != canonical {
                return (try? errorResponse(requestID: requestID, status: 401, code: "identity_mismatch")) ?? fallbackError()
            }
            // Build the remote's system/peer entity; its hash is the identity hash.
            guard let remotePeer = try? Model.make(type: "system/peer", fields: [
                ("public_key", .bytes(pubkey)), ("key_type", .text(keyType)),
            ]) else { return fallbackError() }
            // Canonicalize on acceptance (§1.5): the session's remote id, the tree path
            // the remote's system/peer is bound at, and the seed-policy lookup all take
            // the CANONICAL form, never the presented spelling.
            session.remoteIdentityHash = remotePeer.hash
            session.remotePeerID = canonical
            session.remotePeerEntity = remotePeer.entity
            session.established = true
            await store.putEntity(remotePeer.entity)
            await store.bind(path: "/" + canonical + "/system/peer/" + Hex.encode(remotePeer.hash), remotePeer.entity)

            // §4.4 / §6.9a.2: mint the initial capability from the seed policy
            // (UNION discovery floor + matched policy entry per v7.62 §8).
            return await mintAuthenticateGrant(requestID: requestID, remoteIdentityHash: remotePeer.hash, remotePeerID: canonical)

        default:
            // §4.7 row 10 (0.8.2.4): on the CONNECT handler an unknown operation is
            // 400 invalid_request, not the 501 every other handler answers. The table
            // separates a STATE conflict from an UNKNOWN operation because they select
            // different remedies — "an unknown connect operation is not out of order at
            // all; it exists in no state", so connection_sequence_error would point the
            // caller at its ORDERING when the defect is its OPERATION NAME. Row 10 is
            // scoped "in any state", so this arm covers pre-handshake AND established;
            // the genuine sequence cases are refused above, with 409.
            //
            // SCOPED TO THIS HANDLER DELIBERATELY. The generic registered-handler rule
            // (§3.3's 501 row, §6.2 — unknown op on a registered handler -> 501
            // unsupported_operation) is a different contract and is separately gated;
            // moving the shared 501 would trade one green check for another.
            return (try? errorResponse(requestID: requestID, status: 400, code: "invalid_request")) ?? fallbackError()
        }
    }

    /// §4.4 authenticate response: a system/capability/grant whose token + granter
    /// peer + signature ride in `included`. The grant scope = discovery floor ∪
    /// matched seed-policy entry (v7.62 §8 union / §6.9a.2).
    func mintAuthenticateGrant(requestID: String, remoteIdentityHash: [UInt8], remotePeerID: String) async -> BuiltEntity {
        let hex = Hex.encode(remoteIdentityHash)
        let matched = seedPolicy.grantsFor(identityHashHex: hex, peerIDBase58: remotePeerID)
        // UNION discovery floor with the matched policy grants.
        let floor = SeedPolicy.discoveryFloor
        let unioned = floor + matched
        let grantValues = unioned.map { $0.toValue() }
        // Mint a token granted TO the remote identity, rooted at our authority.
        guard let token = try? Model.make(type: "system/capability/token", data: .textMap([
            ("grants", .array(grantValues)),
            ("granter", .bytes(identity.identityHash)),
            ("grantee", .bytes(remoteIdentityHash)),
            ("created_at", .uint(nowMillis())),
        ])) else { return fallbackError() }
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
            operation: operation, path: path, principal: Capability.grants(of: cap),
            ceiling: bound, handlerPattern: ctx.pattern, localPeerID: localPeerID)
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
            await store.bind(path: canon, entity)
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
            guard segs.count >= 2, Capability.isPeerID(segs[1]) else { return false }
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
