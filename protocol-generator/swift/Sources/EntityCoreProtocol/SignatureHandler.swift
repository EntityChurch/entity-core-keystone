// SignatureHandler.swift — `system/signature:keep` (post-0.8.3.30 C DRAFT 5 §2 item 3c), built
// ahead of its fold.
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

    /// The admission, in THIS order. The text does not order the refusals; the request-only
    /// checks run first (a. shape, b. identity, c. key_type, d. the math) and the one that reads
    /// the peer's state (e. held) last. PROVISIONAL: keystone has asked arch to rule this order.
    ///
    /// NOTHING here reads the envelope's `included` — `ctx.included` is never consulted: "a
    /// target or an identity carried only by the `keep` request is not held, and nothing the
    /// request carries is consulted in place of `identity`."
    func keepSignature(requestID: String, execute: Entity) async throws -> BuiltEntity {
        func refuse(_ status: UInt64, _ code: String) throws -> BuiltEntity {
            try errorResponse(requestID: requestID, status: status, code: code)
        }
        // a. the keep-request shape: `signature` a map carrying `signer`, `target` (system/hash)
        //    and `signature` (bytes); `identity` PRESENT, a map, carrying `public_key` (bytes) and
        //    `key_type` (text) → else 400 invalid_params.
        guard paramsType(execute) == "system/signature/keep-request",
              let p = params(execute), case .map = p,
              let sigData = p.mapValue("signature"), case .map = sigData,
              let signer = sigData.bytesAt("signer"), let target = sigData.bytesAt("target"),
              let sigBytes = sigData.bytesAt("signature"),
              let identity = p.mapValue("identity"), case let .map(idPairs) = identity,
              identity.bytesAt("public_key") != nil, let keyType = identity.textAt("key_type")
        else { return try refuse(400, "invalid_params") }

        // b. `identity` is the identity `signer` names only when its RAW map has EXACTLY the two
        //    members {public_key, key_type} (read off the decoded pairs — nothing is re-encoded
        //    from a struct that could drop a member) AND the content_hash of the `system/peer`
        //    entity over that map equals `signer` (ECF, §4.5a item 1a) → else 400
        //    signature_unverified.
        let names = Set(idPairs.compactMap { $0.key.textValue })
        guard idPairs.count == 2, names == ["public_key", "key_type"],
              let peerEntity = try? Model.make(type: "system/peer", data: identity),
              peerEntity.hash.elementsEqual(signer)
        else { return try refuse(400, "signature_unverified") }

        // c. a key_type this peer cannot verify → 400 signature_unverified. PROVISIONAL: the text
        //    says `signature_unverified`; keystone has filed that §1.5 requires
        //    `unsupported_key_type` here. Built as the text reads.
        guard Capability.keyTypeCode(keyType) != nil,
              let signerPeerID = Capability.peerIDOf(peerEntity.entity)
        else { return try refuse(400, "signature_unverified") }

        // d. strict verification (§7.3) of the bytes over `target` under the identity's key. The
        //    fields locate: the pointer and the key are the ones `signer` and `target` name, so a
        //    relabel verifies against the signer and target it names and fails here.
        guard Capability.verifySignatureBytes(sigBytes, over: target, by: peerEntity.entity)
        else { return try refuse(400, "signature_unverified") }

        // e. the peer holds `target` — in its content store, apart from this request.
        guard await store.getByHash(target) != nil else { return try refuse(404, "target_not_held") }

        // f. the invariant pointer, derived from the identity (§7.4). An entity already there
        //    whose bytes verify (no field compared) → change nothing, `stored: false`. Otherwise
        //    store the signature entity — the peer's own write (§6.8). Either way the identity is
        //    stored, since for a SHA-256-form key type it is a later reader's only key.
        let path = "/" + signerPeerID + "/system/signature/" + Hex.encode(target)
        let stored: Bool
        if await store.signatureFoundAtPointer(signer: peerEntity.entity, target: target) {
            stored = false
        } else {
            let sigEntity = try Model.make(type: "system/signature", data: sigData)
            await store.bind(path: path, sigEntity.entity)
            stored = true
        }
        await store.putEntity(peerEntity.entity)
        let result = try Model.make(type: "system/signature/keep-result", fields: [
            ("path", .text(path)), ("stored", .bool(stored)),
        ])
        return try okResponse(requestID: requestID, result: result)
    }
}
