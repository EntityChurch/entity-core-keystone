// SignatureHandler.swift — `system/signature:keep` (post-0.8.3.30 C DRAFT 7 §2 item 3c; built at
// DRAFT 5, brought to DRAFTs 6 and 7 on 2026-10-26), ahead of its fold.
//
//   Signature Handler:
//     pattern:    "system/signature"
//     operations: { keep: {input_type:  "system/signature/keep-request",
//                          output_type: "system/signature/keep-result"} }
//
// "`keep` stores a signature at its invariant pointer, and stores nothing that does not verify
// `[MUST]`." Authority is a grant naming `system/signature` and `keep` on the path P the request
// names (dispatch's ordinary check_permission), and — for a REMOTE caller since 0.8.3.32 — that
// the caller may `system/tree:get` P. The store at the pointer is the peer's own write (§6.8),
// not gated by any path capability, so the handler is installed with no scope (B-2: no own
// grant) and writes the store directly.
//
// TWO ROADS (§6.2 "The peer's own `keep` and a remote caller's differ `[MUST]`", 0.8.3.32): the
// wire operation is a REMOTE caller's keep (`remoteKeep`); the peer's own handlers keep through
// `keep(signature:identity:)` / `keepVerified` (any signer, held = bound anywhere or retained).
//
// Wire shape (the reference's type-registry shape): params `system/signature/keep-request`, data
// `{signature: <system/signature DATA map>, identity: <system/peer DATA map>}`; result
// `system/signature/keep-result`, data `{path: text, stored: bool}`.

extension Peer {

    func signatureHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard operation == "keep" else {
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
        let outcome = await remoteKeep(ctx)
        switch outcome {
        case let .refused(status, code):
            return try errorResponse(requestID: requestID, status: status, code: code)
        case let .kept(path, stored):
            let result = try Model.make(type: "system/signature/keep-result", fields: [
                ("path", .text(path)), ("stored", .bool(stored)),
            ])
            return try okResponse(requestID: requestID, result: result)
        }
    }

    /// Step a, the keep-request shape: `signature` a map carrying `signer`, `target`
    /// (system/hash) and `signature` (bytes); `identity` PRESENT, a map, carrying `public_key`
    /// (bytes) and `key_type` (text). `nil` → 400 invalid_params.
    func keepRequestShaped(_ p: CBORValue?) -> (sigData: CBORValue, identity: CBORValue)? {
        guard let p, case .map = p,
              let sigData = p.mapValue("signature"), Peer.keepSignatureShaped(sigData),
              let identity = p.mapValue("identity"), Peer.keepIdentityShaped(identity)
        else { return nil }
        return (sigData, identity)
    }

    /// A REMOTE CALLER's keep (§6.2, 0.8.3.32: "When a remote caller asks"). Dispatch's scope
    /// check has already applied the caller's `keep` grant to `resource`, so its 403 precedes
    /// everything here. Then, first failure answers:
    ///
    ///   a. params not a keep-request                                  → 400 invalid_params
    ///   b. the EFFECTIVE targets of `resource` (after the caller's excludes) are not exactly one
    ///      concrete path P → 400 path_required (absent, or all excluded) / ambiguous_resource
    ///      (more than one) / malformed_resource (a pattern, or a trailing-slash listing), as
    ///      tree:put assigns them; a path pathFlexOK refuses is invalid_path, as at put
    ///   c. `signature.signer` is not the request's `author`, or P is /{any}/system/signature or
    ///      under it                                                    → 400 invalid_params
    ///   d–f. identity · key_type · the bytes (`keepAdmit`, shared with the peer's own road)
    ///   g. a system/tree:get of P by this caller would fail check_caller_path — the presented
    ///      capability in its granter's frame (§5.5a surface 3), and system/tree's serve bound
    ///                                                                  → 403 capability_denied
    ///   h. the entity bound AT P is not the one `target` names         → 404 target_not_held
    ///
    /// Every check before h reads the request, the capability and the serve bound, never the
    /// peer's state, so h is exactly the answer `get P` already gives this caller. A retention is
    /// never *held* for a remote caller, and neither is the content store or the request's
    /// `included` (nothing here reads `ctx.included` but the capability's granter). The pointer
    /// is the author's (= the signer's, by c).
    /// BEFORE (until 2026-11-09, X-2): the wire keep took the peer's own road — any signer, no
    /// resource, held = bound anywhere or retained — so it answered whether this peer held an
    /// entity the caller could not read, at any path, and stored any third party's signature.
    func remoteKeep(_ ctx: HandlerContext) async -> KeepOutcome {
        let execute = ctx.execute
        // a.
        guard paramsType(execute) == "system/signature/keep-request",
              let shaped = keepRequestShaped(params(execute))
        else { return .refused(400, "invalid_params") }
        let (sigData, identity) = shaped
        // b. §3.3's ladder on the EFFECTIVE list, as `put` runs it.
        guard let eff = Capability.effectiveTargets(execute, localPeerID: localPeerID), !eff.isEmpty else {
            return .refused(400, "path_required")
        }
        if eff.count > 1 { return .refused(400, "ambiguous_resource") }
        let target = eff[0]
        guard pathFlexOK(target) else { return .refused(400, "invalid_path") }
        let canon = Capability.canonicalize(target, frame: localPeerID)
        if isPatternPath(target) || target.isEmpty || canon.hasSuffix("/") {
            return .refused(400, "malformed_resource")
        }
        // c. the signer is the author, and P is not a signature pointer.
        guard let author = execute.data.bytesAt("author"), let signer = sigData.bytesAt("signer"),
              author.elementsEqual(signer) else { return .refused(400, "invalid_params") }
        if Peer.underSignaturePath(canon) { return .refused(400, "invalid_params") }
        // d–f.
        let admitted: KeepAdmitted
        switch keepAdmit(sigData: sigData, identity: identity) {
        case let .refused(r): return r
        case let .admitted(a): admitted = a
        }
        // g. get P before held, so an unreadable P answers 403 whether or not T is bound there.
        guard await callerMayGet(ctx, path: canon) else { return .refused(403, "capability_denied") }
        // h. held = T bound AT P, nothing else.
        guard let bound = await store.hashAt(path: canon), bound.elementsEqual(admitted.target) else {
            return .refused(404, "target_not_held")
        }
        return await keepStore(admitted)
    }

    /// /{peer}/system/signature or anything under it, canonical form.
    static func underSignaturePath(_ canonical: String) -> Bool {
        guard canonical.hasPrefix("/") else { return false }
        let rest = canonical.dropFirst()
        guard let slash = rest.firstIndex(of: "/") else { return false }
        let tail = rest[rest.index(after: slash)...]
        return tail == "system/signature" || tail.hasPrefix("system/signature/")
    }

    /// check_caller_path (§6.3) for a `system/tree:get` of `path` by this request's caller: the
    /// presented capability, its resources in its granter's frame (a multi-signature root, and a
    /// capability this peer granted, in this peer's — `presentedFrame`), then system/tree's serve
    /// bound, both under handler pattern `system/tree`. No capability is §6.8's peer-root row, as
    /// at the tree handler.
    func callerMayGet(_ ctx: HandlerContext, path: String) async -> Bool {
        guard let cap = ctx.callerCapability else { return true }
        guard let frame = await presentedFrame(ctx),
              let bound = await serveBound(pattern: "system/tree",
                                           handlerGrant: await validateOwnGrant(pattern: "system/tree"))
        else { return false }
        return Capability.checkCallerPath(
            operation: "get", path: path, principal: Capability.authorityGrants(cap), ceiling: bound,
            handlerPattern: "system/tree", localPeerID: localPeerID, principalFrame: frame)
    }

    /// Step a's `signature` member: a map with `signer`, `target` and `signature` as bytes.
    static func keepSignatureShaped(_ v: CBORValue) -> Bool {
        guard case .map = v else { return false }
        return v.bytesAt("signer") != nil && v.bytesAt("target") != nil && v.bytesAt("signature") != nil
    }

    /// Step a's `identity` member: a map with `public_key` (bytes) and `key_type` (text).
    static func keepIdentityShaped(_ v: CBORValue) -> Bool {
        guard case .map = v else { return false }
        return v.bytesAt("public_key") != nil && v.textAt("key_type") != nil
    }

    enum KeepOutcome: Equatable {
        case refused(UInt64, String)
        case kept(path: String, stored: Bool)
    }

    /// The peer's own handlers keep through keep too (C DRAFT 7 item 3c: "a handler of the peer's
    /// own keeps one through keep as well"); none holds a `system/signature/` grant. `signature`
    /// and `identity` are the signature entity and the `system/peer` that signed it.
    @discardableResult
    func keep(signature: Entity, identity: Entity) async -> KeepOutcome {
        guard Peer.keepSignatureShaped(signature.data), Peer.keepIdentityShaped(identity.data) else {
            return .refused(400, "invalid_params")
        }
        return await keepVerified(sigData: signature.data, identity: identity.data)
    }

    /// The PEER'S OWN keep with a raw keep-request data map (step a, then `keepVerified`) — the
    /// road its handlers take, and the one the identity, key-type and bytes rows exercise
    /// ("For a remote caller the identity and key_type checks cannot fail once the session is
    /// accepted … they are exercised by the peer's own keep", §6.2 0.8.3.32).
    func keepOwn(_ data: CBORValue) async -> KeepOutcome {
        guard let shaped = keepRequestShaped(data) else { return .refused(400, "invalid_params") }
        return await keepVerified(sigData: shaped.sigData, identity: shaped.identity)
    }

    /// The PEER'S OWN keep, steps b–f (`persistAuthority`, `registerHandler`): any signer, and
    /// held = bound at a path or retained as a declared effect, apart from this request. Never
    /// reached from the wire since X-2 (0.8.3.32). `sigData` / `identity` are the DATA maps AS
    /// CARRIED (C DRAFT 7), already past step a.
    func keepVerified(sigData: CBORValue, identity: CBORValue) async -> KeepOutcome {
        let a: KeepAdmitted
        switch keepAdmit(sigData: sigData, identity: identity) {
        case let .refused(r): return r
        case let .admitted(x): a = x
        }
        // e. the peer HOLDS `target` — bound at a path or retained (`Store.held`), never mere
        //    content-store presence (C DRAFT 6), apart from this request. BEFORE (DRAFT 5):
        //    `getByHash`, content-store presence.
        guard await store.held(a.target) else { return .refused(404, "target_not_held") }
        return await keepStore(a)
    }

    /// What steps b–d admitted: the signature and identity entities, the signer's peer_id, T.
    struct KeepAdmitted { let sigEntity: Entity; let peerEntity: Entity; let signerPeerID: String; let target: [UInt8] }
    enum KeepAdmission { case refused(KeepOutcome), admitted(KeepAdmitted) }

    /// Steps b–d — identity, key_type, the bytes, in that order — shared by both roads.
    func keepAdmit(sigData: CBORValue, identity: CBORValue) -> KeepAdmission {
        guard let signer = sigData.bytesAt("signer"), let target = sigData.bytesAt("target"),
              let sigBytes = sigData.bytesAt("signature"), case let .map(idPairs) = identity,
              let keyType = identity.textAt("key_type")
        else { return .refused(.refused(400, "invalid_params")) }

        // b. `identity` is the identity `signer` names only when its RAW map has EXACTLY the two
        //    members {public_key, key_type} (read off the decoded pairs — nothing is re-encoded
        //    from a struct that could drop a member) AND the content_hash of the `system/peer`
        //    entity over that map equals `signer` (ECF, §4.5a item 1a) → else 400
        //    signature_unverified.
        let names = Set(idPairs.compactMap { $0.key.textValue })
        guard idPairs.count == 2, names == ["public_key", "key_type"],
              let peerEntity = try? Model.make(type: "system/peer", data: identity),
              peerEntity.hash.elementsEqual(signer)
        else { return .refused(.refused(400, "signature_unverified")) }

        // c. a key_type this peer cannot verify → 400 unsupported_key_type (C DRAFT 6, §1.5). This
        //    peer verifies Ed25519 only; Ed448, ML-DSA-65, SLH-DSA and every unknown code are not
        //    verifiable here. BEFORE (DRAFT 5): signature_unverified, as that draft's text read.
        guard Capability.keyTypeCode(keyType) != nil,
              let signerPeerID = Capability.peerIDOf(peerEntity.entity)
        else { return .refused(.refused(400, "unsupported_key_type")) }

        // d. strict verification (§7.3) of the bytes over `target` under the identity's key. The
        //    fields locate: the pointer and the key are the ones `signer` and `target` name, so a
        //    relabel verifies against the signer and target it names and fails here.
        guard Capability.verifySignatureBytes(sigBytes, over: target, by: peerEntity.entity),
              let sigEntity = try? Model.make(type: "system/signature", data: sigData)
        else { return .refused(.refused(400, "signature_unverified")) }
        return .admitted(KeepAdmitted(sigEntity: sigEntity.entity, peerEntity: peerEntity.entity,
                                      signerPeerID: signerPeerID, target: target))
    }

    /// f. the invariant pointer, derived from the identity (§7.4). An entity already there whose
    /// bytes verify (no field compared) → change nothing, `stored: false`. Otherwise store the
    /// signature entity — the peer's own write (§6.8). Either way the identity is stored, since
    /// for a SHA-256-form key type it is a later reader's only key.
    func keepStore(_ a: KeepAdmitted) async -> KeepOutcome {
        let path = "/" + a.signerPeerID + "/system/signature/" + Hex.encode(a.target)
        let stored: Bool
        if await store.signatureFoundAtPointer(signer: a.peerEntity, target: a.target) {
            stored = false
        } else {
            await store.bind(path: path, a.sigEntity)
            stored = true
        }
        await store.putEntity(a.peerEntity)
        return .kept(path: path, stored: stored)
    }
}
