// SignatureHandler.swift — `system/signature:keep` (post-0.8.3.30 C DRAFT 7 §2 item 3c; built at
// DRAFT 5, brought to DRAFTs 6 and 7 on 2026-10-26), ahead of its fold.
//
//   Signature Handler:
//     pattern:    "system/signature"
//     operations: { keep: {input_type:  "system/signature/keep-request",
//                          output_type: "system/signature/keep-result"} }
//
// "`keep` stores a signature at its invariant pointer, and stores nothing that does not verify
// `[MUST]`." Authority is on the OPERATION (a grant naming `system/signature` and `keep`, checked
// by dispatch's ordinary check_permission); the store at the pointer is the peer's own write
// (§6.8), not gated by any path capability, so the handler is installed with no scope (B-2:
// no own grant) and writes the store directly.
//
// Wire shape (the reference's type-registry shape): params `system/signature/keep-request`, data
// `{signature: <system/signature DATA map>, identity: <system/peer DATA map>}`; result
// `system/signature/keep-result`, data `{path: text, stored: bool}`.

extension Peer {

    func signatureHandler(operation: String, requestID: String, ctx: HandlerContext) async throws -> BuiltEntity {
        guard operation == "keep" else {
            return try errorResponse(requestID: requestID, status: 501, code: "unsupported_operation")
        }
        return try await keepSignature(requestID: requestID, execute: ctx.execute)
    }

    /// The admission, in THIS order — RULED (C DRAFT 6 item 3c, "It checks in this order, and
    /// answers the first that fails"); it is the order this peer built provisionally at DRAFT 5:
    /// a. shape, b. identity, c. key_type, d. the math, and e. held, the one that reads the peer's
    /// state, last.
    ///
    /// NOTHING here reads the envelope's `included` — `ctx.included` is never consulted: "a
    /// target or an identity carried only by the `keep` request is not held, and nothing the
    /// request carries is consulted in place of `identity`."
    func keepSignature(requestID: String, execute: Entity) async throws -> BuiltEntity {
        // a. the keep-request shape: `signature` a map carrying `signer`, `target` (system/hash)
        //    and `signature` (bytes); `identity` PRESENT, a map, carrying `public_key` (bytes) and
        //    `key_type` (text) → else 400 invalid_params.
        guard paramsType(execute) == "system/signature/keep-request",
              let p = params(execute), case .map = p,
              let sigData = p.mapValue("signature"), Peer.keepSignatureShaped(sigData),
              let identity = p.mapValue("identity"), Peer.keepIdentityShaped(identity)
        else { return try errorResponse(requestID: requestID, status: 400, code: "invalid_params") }

        switch await keepVerified(sigData: sigData, identity: identity) {
        case let .refused(status, code):
            return try errorResponse(requestID: requestID, status: status, code: code)
        case let .kept(path, stored):
            let result = try Model.make(type: "system/signature/keep-result", fields: [
                ("path", .text(path)), ("stored", .bool(stored)),
            ])
            return try okResponse(requestID: requestID, result: result)
        }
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

    /// Steps b–f, shared by the keep operation and the peer's own handlers (`persistAuthority`,
    /// `registerHandler`). `sigData` / `identity` are the DATA maps AS CARRIED (C DRAFT 7), already
    /// past step a.
    func keepVerified(sigData: CBORValue, identity: CBORValue) async -> KeepOutcome {
        guard let signer = sigData.bytesAt("signer"), let target = sigData.bytesAt("target"),
              let sigBytes = sigData.bytesAt("signature"), case let .map(idPairs) = identity,
              let keyType = identity.textAt("key_type")
        else { return .refused(400, "invalid_params") }

        // b. `identity` is the identity `signer` names only when its RAW map has EXACTLY the two
        //    members {public_key, key_type} (read off the decoded pairs — nothing is re-encoded
        //    from a struct that could drop a member) AND the content_hash of the `system/peer`
        //    entity over that map equals `signer` (ECF, §4.5a item 1a) → else 400
        //    signature_unverified.
        let names = Set(idPairs.compactMap { $0.key.textValue })
        guard idPairs.count == 2, names == ["public_key", "key_type"],
              let peerEntity = try? Model.make(type: "system/peer", data: identity),
              peerEntity.hash.elementsEqual(signer)
        else { return .refused(400, "signature_unverified") }

        // c. a key_type this peer cannot verify → 400 unsupported_key_type (C DRAFT 6, §1.5). This
        //    peer verifies Ed25519 only; Ed448, ML-DSA-65, SLH-DSA and every unknown code are not
        //    verifiable here. BEFORE (DRAFT 5): signature_unverified, as that draft's text read.
        guard Capability.keyTypeCode(keyType) != nil,
              let signerPeerID = Capability.peerIDOf(peerEntity.entity)
        else { return .refused(400, "unsupported_key_type") }

        // d. strict verification (§7.3) of the bytes over `target` under the identity's key. The
        //    fields locate: the pointer and the key are the ones `signer` and `target` name, so a
        //    relabel verifies against the signer and target it names and fails here.
        guard Capability.verifySignatureBytes(sigBytes, over: target, by: peerEntity.entity),
              let sigEntity = try? Model.make(type: "system/signature", data: sigData)
        else { return .refused(400, "signature_unverified") }

        // e. the peer HOLDS `target` — bound at a path or retained (`Store.held`), never mere
        //    content-store presence (C DRAFT 6), apart from this request. BEFORE (DRAFT 5):
        //    `getByHash`, content-store presence.
        guard await store.held(target) else { return .refused(404, "target_not_held") }

        // f. the invariant pointer, derived from the identity (§7.4). An entity already there
        //    whose bytes verify (no field compared) → change nothing, `stored: false`. Otherwise
        //    store the signature entity — the peer's own write (§6.8). Either way the identity is
        //    stored, since for a SHA-256-form key type it is a later reader's only key.
        let path = "/" + signerPeerID + "/system/signature/" + Hex.encode(target)
        let stored: Bool
        if await store.signatureFoundAtPointer(signer: peerEntity.entity, target: target) {
            stored = false
        } else {
            await store.bind(path: path, sigEntity.entity)
            stored = true
        }
        await store.putEntity(peerEntity.entity)
        return .kept(path: path, stored: stored)
    }
}
