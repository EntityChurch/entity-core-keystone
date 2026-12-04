// PeerRevocation.swift — post-0.8.3.25 S-9: a peer key can be revoked, as the rev-11 M1
// round keeps it (keystone's revision-11 analysis §2, "S-9's tiers: restate as one
// sentence").
//
// A `system/peer/revocation {peer, revoked_at, reason?}` signed by the revoked key ITSELF:
//
//   ENFORCEMENT — a verified self-revocation carried in a request's `included` denies that
//   key FOR THAT REQUEST: its authenticate is 401 peer_revoked; a request it authors is
//   403 peer_revoked; a chain link it granted or holds is revoked (capability_revoked),
//   except a K-of-N root, where its signature stops counting toward threshold.
//
//   RETENTION — "a peer keeps a key's revocation as long as anything here depends on that
//   key: a policy or deny entry naming it, a bound statement it signed, a STORED chain
//   naming it, or a LIVE SESSION with it. One that cancels nothing here is not kept."
//   (The live-session term was missing until the 2026-10-11 fix-up, F2.) A lookup by key, not a
//   judgement about who anyone is. Kept = bound at `system/peer/revocations/{hex(peer)}`,
//   and binding it ends every live session of that key.
//
// DELETED (rev-11 M1 round): the three tiers, "accepted from anywhere" as a persistence
// rule, the chain-named tier and its root-grantee charge, the bounded FIFO cache and its
// promotion on configure / tree:put. A `tree:put` at `system/peer/revocations/` is an
// ordinary authorized write with verify-before-bind (the tree handler).
//
// `system/peer/deny/{hex}` `{peer, before?}` — unchanged: without `before` it is a
// revocation; with it, it covers links created at or before `before`.

extension Peer {

    /// A sync view of which keys are dead, for the §5.5 closures.
    struct KeyView: Sendable {
        let dead: Set<HashKey>
        let denyBefore: [HashKey: UInt64]
        /// Dead outright, or denied with `before` and the statement created at or before it
        /// (a statement with no `created_at` is covered — fail closed).
        func isDead(_ h: [UInt8], createdAt: UInt64?) -> Bool {
            let k = HashKey(h)
            if dead.contains(k) { return true }
            if let b = denyBefore[k] { return (createdAt ?? 0) <= b }
            return false
        }
    }

    nonisolated func peerRevocationPath(_ peer: [UInt8]) -> String {
        "/" + identity.peerID + "/system/peer/revocations/" + Hex.encode(peer)
    }
    nonisolated func peerDenyPath(_ peer: [UInt8]) -> String {
        "/" + identity.peerID + "/system/peer/deny/" + Hex.encode(peer)
    }

    /// The deny entry for `peer`: `nil` = none; `.some(nil)` = without `before`.
    func denyEntry(_ peer: [UInt8]) async -> UInt64?? {
        guard let e = await store.getAt(path: peerDenyPath(peer)), e.type == "system/peer/deny" else { return nil }
        if let named = e.data.bytesAt("peer"), !named.elementsEqual(peer) { return nil }
        return .some(e.data.uintAt("before"))
    }

    /// S-9: `peer` is revoked — its revocation is bound here, or THIS request carried a
    /// verified one (`carried`) — or denied without `before`.
    func isKeyRevoked(_ peer: [UInt8], carried: Set<HashKey> = []) async -> Bool {
        if carried.contains(HashKey(peer)) { return true }
        if let e = await store.getAt(path: peerRevocationPath(peer)), e.type == "system/peer/revocation",
           e.data.bytesAt("peer")?.elementsEqual(peer) ?? false { return true }
        if case .some(.none) = await denyEntry(peer) { return true }
        return false
    }

    /// The key view over every `system/peer` entity in `snapshot`.
    func keyView(_ snapshot: [HashKey: Entity], carried: Set<HashKey> = []) async -> KeyView {
        var dead = Set<HashKey>()
        var before: [HashKey: UInt64] = [:]
        for (k, e) in snapshot where e.type == "system/peer" {
            if await isKeyRevoked(k.bytes, carried: carried) { dead.insert(k); continue }
            if case .some(.some(let b)) = await denyEntry(k.bytes) { before[k] = b }
        }
        return KeyView(dead: dead, denyBefore: before)
    }

    /// A revocation is `peer`'s own statement: a signature in `included` names `peer` as
    /// signer and verifies against that key (resolved from `included`, then the store).
    func verifiedRevocation(_ rev: Entity, included: [HashKey: Entity]) async -> (peer: [UInt8], sig: Entity, key: Entity)? {
        guard rev.type == "system/peer/revocation", let peer = rev.data.bytesAt("peer"),
              let rh = try? Entity(type: rev.type, data: rev.data).computeContentHash() else { return nil }
        var keyEntity = included[HashKey(peer)]
        if keyEntity == nil { keyEntity = sessionPeerEntity(peer) }
        if keyEntity == nil { keyEntity = await store.getByHash(peer) }
        guard let key = keyEntity, key.type == "system/peer",
              let kh = try? Entity(type: key.type, data: key.data).computeContentHash(), kh.elementsEqual(peer)
        else { return nil }
        let candidates = Capability.signaturesTargeting(rh, in: included)
        for sig in candidates where (sig.data.bytesAt("signer")?.elementsEqual(peer) ?? false)
            && Capability.verifySignature(sig, by: key) {
            return (peer, sig, key)
        }
        return nil
    }

    /// The keys whose verified self-revocation `env` carries (no side effect).
    func carriedRevokedKeys(_ env: Envelope) async -> Set<HashKey> {
        var out = Set<HashKey>()
        for rev in env.included.values where rev.type == "system/peer/revocation" {
            if let v = await verifiedRevocation(rev, included: env.included) { out.insert(HashKey(v.peer)) }
        }
        return out
    }

    /// B3: the carried revocations of `env` — denied for this request (the returned set),
    /// and each PERSISTED only while something here depends on its key (`dependsOnKey`).
    /// One that cancels nothing here is not kept.
    func takeCarriedRevocations(_ env: Envelope) async -> Set<HashKey> {
        var out = Set<HashKey>()
        for rev in env.included.values where rev.type == "system/peer/revocation" {
            guard let (peer, sig, key) = await verifiedRevocation(rev, included: env.included) else { continue }
            out.insert(HashKey(peer))
            if await dependsOnKey(peer, key: key) {
                await bindRevocation(rev, sig: sig, key: key, at: peerRevocationPath(peer))
            }
        }
        return out
    }

    /// S-9 retention, one sentence: something HERE depends on `peer` — a live session with
    /// it (F2; binding then ends that session), a policy entry
    /// naming it (by identity-hash hex or by peer-id), a deny entry naming it, a statement
    /// it signed BOUND here (a signature at its §3.5 slot), or a STORED chain naming it (a
    /// `system/capability/token` bound in this peer's tree whose granter, grantee or
    /// K-of-N signer is the key). Presence in the content store is not "stored".
    func dependsOnKey(_ peer: [UInt8], key: Entity) async -> Bool {
        // F2 (P-11): a live session with the key is a dependency.
        if hasLiveSession(with: peer) { return true }
        if await denyEntry(peer) != nil { return true }
        let policy = "/" + localPeerID + "/system/capability/policy/"
        if await store.isBound(path: policy + Hex.encode(peer)) { return true }
        let pid = Capability.peerIDOf(key)
        if let pid, await store.isBound(path: policy + pid) { return true }
        let bindings = await store.allBindings()
        if let pid {
            let sigPrefix = "/" + pid + "/system/signature/"
            if bindings.contains(where: { $0.path.hasPrefix(sigPrefix) && $0.entity.type == "system/signature"
                && ($0.entity.data.bytesAt("signer")?.elementsEqual(peer) ?? false) }) { return true }
        }
        for (_, e) in bindings where e.type == "system/capability/token" {
            for k in ["granter", "grantee"] where e.data.bytesAt(k)?.elementsEqual(peer) ?? false { return true }
            if let mg = Capability.multiGranter(of: e), mg.signers.contains(where: { $0.elementsEqual(peer) }) {
                return true
            }
        }
        return false
    }

    /// Keep a verified revocation: store the key (what verifying it needs), bind its
    /// signature at the key's slot, bind the revocation at its path, end the key's live
    /// sessions. An existing revocation binding is not overwritten.
    @discardableResult
    func bindRevocation(_ rev: Entity, sig: Entity, key: Entity, at path: String) async -> Bool {
        await store.putEntity(key)
        if let pid = Capability.peerIDOf(key), let t = sig.data.bytesAt("target") {
            await store.bind(path: "/" + pid + "/system/signature/" + Hex.encode(t), sig)
        }
        _ = await store.bindIfAbsent(path: path, rev)
        let bound = await store.isBound(path: path)
        if bound, let peer = rev.data.bytesAt("peer") { endSessions(of: peer) }
        return bound
    }
}
