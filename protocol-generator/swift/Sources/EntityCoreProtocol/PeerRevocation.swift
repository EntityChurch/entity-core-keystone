// PeerRevocation.swift — post-0.8.3.25 S-9 (revisions 4–6): a peer key can be revoked.
//
// A `system/peer/revocation {peer, revoked_at, reason?}` signed by the revoked key ITSELF
// is accepted from the `included` of any envelope — including one whose request is then
// refused — and kept by the authority the key holds HERE:
//   durable   — named in a policy or deny entry, or holds/granted a STORED capability link
//               with no `expires_at`: bound at `system/peer/revocations/{hex(peer)}`;
//   expiring  — holds/granted a stored link with `expires_at`, or the revocation arrives
//               beside a chain rooted here that verifies and names the key: bound (M1
//               discards nothing, so permanent in practice); a chain-named one is charged
//               to that chain's root grantee (private state, no `charged_to` — the key's
//               own statement carries no field it did not sign);
//   floor     — anything else: a BOUNDED CACHE (`PEER_REVOCATION_CACHE_SIZE`), consulted
//               wherever the subtree is, and bound if the key gains authority meanwhile.
// "A stored capability link" (rev 6) is one bound in THIS peer's tree — never presence in
// the content store, where every envelope's `included` lands.
//
// Enforcement: authenticate → 401 peer_revoked; a request it authors → 403 peer_revoked;
// a chain link it granted or holds → revoked (capability_revoked), except a K-of-N root,
// where its signature stops counting toward threshold; binding a revocation (or a deny
// entry without `before`) ends every session with that key. `system/peer/deny/{hex}`
// `{peer, before?}` is the operator's local refusal: without `before` it is a revocation;
// with it, it covers links created at or before `before`. (This peer's EXECUTE carries no
// `issued_at`, so `before` reaches no request.)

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

    /// S-9: `peer` is revoked (bound or cached) or denied without `before`.
    func isKeyRevoked(_ peer: [UInt8]) async -> Bool {
        if revocationCache.contains(HashKey(peer)) { return true }
        if let e = await store.getAt(path: peerRevocationPath(peer)), e.type == "system/peer/revocation",
           e.data.bytesAt("peer")?.elementsEqual(peer) ?? false { return true }
        if case .some(.none) = await denyEntry(peer) { return true }
        return false
    }

    /// The key view over every `system/peer` entity in `snapshot`.
    func keyView(_ snapshot: [HashKey: Entity]) async -> KeyView {
        var dead = Set<HashKey>()
        var before: [HashKey: UInt64] = [:]
        for (k, e) in snapshot where e.type == "system/peer" {
            if await isKeyRevoked(k.bytes) { dead.insert(k); continue }
            if case .some(.some(let b)) = await denyEntry(k.bytes) { before[k] = b }
        }
        return KeyView(dead: dead, denyBefore: before)
    }

    /// A revocation is `peer`'s own statement: its signature in `included` (or bound at
    /// the key's §3.5 slot) names `peer` as signer and verifies against that key.
    func verifiedRevocation(_ rev: Entity, included: [HashKey: Entity]) async -> (peer: [UInt8], sig: Entity, key: Entity)? {
        guard rev.type == "system/peer/revocation", let peer = rev.data.bytesAt("peer"),
              let rh = try? Entity(type: rev.type, data: rev.data).computeContentHash() else { return nil }
        var keyEntity = included[HashKey(peer)]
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

    /// The authority `peer` holds here, by S-9's tiers: `.durable`, `.expiring`, or `nil`
    /// (floor only). Stored links are the `system/capability/token`s BOUND in this peer's
    /// tree (`capability_path_for`'s referent), never content-store presence.
    enum Authority { case durable, expiring }
    func authority(of peer: [UInt8], key: Entity? = nil, links: [HashKey: Bool]? = nil) async -> Authority? {
        if await denyEntry(peer) != nil { return .durable }
        let policy = "/" + localPeerID + "/system/capability/policy/"
        if await store.isBound(path: policy + Hex.encode(peer)) { return .durable }
        var keyEntity = key
        if keyEntity == nil { keyEntity = await store.getByHash(peer) }
        if let key = keyEntity, let pid = Capability.peerIDOf(key),
           await store.isBound(path: policy + pid) { return .durable }
        let index: [HashKey: Bool]
        if let links { index = links } else { index = await storedLinkIndex() }
        guard let unbounded = index[HashKey(peer)] else { return nil }
        return unbounded ? .durable : .expiring
    }

    /// Every key that granted or holds a capability link BOUND in this peer's tree, mapped
    /// to whether any such link has no `expires_at` (durable) — one scan of the tree.
    func storedLinkIndex() async -> [HashKey: Bool] {
        var out: [HashKey: Bool] = [:]
        for (_, e) in await store.allBindings() where e.type == "system/capability/token" {
            var named: [[UInt8]] = []
            for k in ["granter", "grantee"] { if let h = e.data.bytesAt(k) { named.append(h) } }
            if let mg = Capability.multiGranter(of: e) { named.append(contentsOf: mg.signers) }
            let unbounded = e.data.uintAt("expires_at") == nil
            for h in named { out[HashKey(h), default: false] = out[HashKey(h), default: false] || unbounded }
        }
        return out
    }

    /// S-9 intake: every verified `system/peer/revocation` in the envelope's `included`.
    func ingestPeerRevocations(_ env: Envelope) async {
        let revs = env.included.values.filter { $0.type == "system/peer/revocation" }
        guard !revs.isEmpty else { return }
        // The chain the envelope presents, if it verifies here by signature and root:
        // the keys it names, and its root grantee (who a chain-named binding is charged to).
        var chainKeys = Set<HashKey>()
        var rootGrantee: [UInt8]?
        if let capHash = env.root.data.bytesAt("capability") {
            var capOpt = env.included(capHash)
            if capOpt == nil { capOpt = await store.getByHash(capHash) }
            if let cap = capOpt {
                let snapshot = await chainSnapshot(of: cap, included: env.included)
                let resolve: Capability.Resolver = { h in snapshot[HashKey(h)] }
                if Capability.verifyChainSignatureAndRoot(
                    cap, included: env.included, localPeerID: localPeerID, resolve: resolve,
                    granterPeerID: { [self] c in granterPeerIDFrom(c, snapshot: snapshot) },
                    audienceRule: multiGranterAudienceRev6),
                   let chain = Capability.collectChain(cap, resolve: resolve) {
                    rootGrantee = chain.last?.data.bytesAt("grantee")
                    for link in chain {
                        for k in ["granter", "grantee"] { if let h = link.data.bytesAt(k) { chainKeys.insert(HashKey(h)) } }
                        if let mg = Capability.multiGranter(of: link) { mg.signers.forEach { chainKeys.insert(HashKey($0)) } }
                    }
                }
            }
        }
        for rev in revs {
            guard let (peer, sig, key) = await verifiedRevocation(rev, included: env.included) else { continue }
            await admitRevocation(rev, sig: sig, key: key, peer: peer,
                                  chargedTo: chainKeys.contains(HashKey(peer)) ? rootGrantee : nil)
        }
    }

    /// Keep a verified revocation by its tier, then end the key's sessions.
    func admitRevocation(_ rev: Entity, sig: Entity, key: Entity, peer: [UInt8], chargedTo: [UInt8]?) async {
        let path = peerRevocationPath(peer)
        if await store.isBound(path: path) { endSessions(of: peer); return }
        var bound = false
        if await authority(of: peer, key: key) != nil {
            bound = await bindRevocation(rev, sig: sig, key: key, at: path)
        } else if let charged = chargedTo,
                  await store.charge(Store.chargedAccount(charged), limit: chainQuotaPerRootGrantee) {
            bound = await bindRevocation(rev, sig: sig, key: key, at: path)
        }
        if !bound { cacheRevocation(rev, sig: sig, key: key, peer: peer) }
        endSessions(of: peer)
    }

    func bindRevocation(_ rev: Entity, sig: Entity, key: Entity, at path: String) async -> Bool {
        await store.putEntity(key)
        if let pid = Capability.peerIDOf(key), let t = sig.data.bytesAt("target") {
            await store.bind(path: "/" + pid + "/system/signature/" + Hex.encode(t), sig)
        }
        let ok = await store.bindIfAbsent(path: path, rev)
        if ok { dropFromCache(HashKey(rev.data.bytesAt("peer") ?? [])) }
        if ok { return true }
        return await store.isBound(path: path)
    }

    func cacheRevocation(_ rev: Entity, sig: Entity, key: Entity, peer: [UInt8]) {
        let k = HashKey(peer)
        if revocationCache.contains(k) { return }
        while revocationCacheOrder.count >= max(peerRevocationCacheSize, 1) {
            let old = revocationCacheOrder.removeFirst()
            revocationCache.remove(old)
            revocationCacheEntries.removeValue(forKey: old)
        }
        revocationCache.insert(k)
        revocationCacheOrder.append(k)
        revocationCacheEntries[k] = (rev, sig, key)
    }

    func dropFromCache(_ k: HashKey) {
        guard revocationCache.remove(k) != nil else { return }
        revocationCacheOrder.removeAll { $0 == k }
        revocationCacheEntries.removeValue(forKey: k)
    }

    /// S-9: a cached revocation is "bound if the key gains authority while cached". Run
    /// after a write that can confer it (a policy entry, a deny entry, a tree put).
    func promoteCachedRevocations() async {
        guard !revocationCacheEntries.isEmpty else { return }
        let links = await storedLinkIndex()
        for (k, entry) in revocationCacheEntries where await authority(of: k.bytes, key: entry.peer, links: links) != nil {
            _ = await bindRevocation(entry.revocation, sig: entry.signature, key: entry.peer,
                                     at: peerRevocationPath(k.bytes))
        }
    }
}
