// Store.swift — content store + entity tree + emit pathway (foundation, §1.7/§6.10).
//
// THE SWIFT CONCURRENCY ADVANTAGE (§7b). The store is an `actor`: all mutable
// state (content map, tree map, consumer lists) is actor-isolated, so concurrent
// per-request dispatch CANNOT race it — the compiler enforces serialized access
// via Swift 6 strict concurrency. The store-race that bit Zig (HashMap double-free)
// and Common Lisp (gethash 500s) under §7b's T2.1/T2.2 is *structurally impossible*
// here: there is no path to touch the maps except `await`-ing an actor method,
// which the runtime serializes onto the actor's executor. No mutex, no lock — the
// type system is the proof. (PROPOSAL-V7-V7.75 made store data-race-safety a §4.8
// floor MUST; an actor is the cleanest conformant shape.)
//
// Two layers of §1.7:
//   Content Store:  hash → entity   (immutable, content-addressed, dedup)
//   Entity Tree:    path → hash      (mutable location index)
// A path may be both bound to an entity AND a prefix for child paths (§1.7);
// listing (§3.9) reports the two dimensions independently. Paths are canonical
// absolute "/{peer_id}/rest" (§1.4) — the peer canonicalizes before calling in.

/// Content-store event (§6.10 Store step): carries `(hash, entity)` ONLY — no
/// execution context (that is a tree-change-event concept).
public struct ContentStoreEvent: Sendable {
    public let hash: [UInt8]
    public let entity: Entity
    /// MAY field: first-store-of-hash. Impl-private; informational.
    public let isNew: Bool
}

/// Tree-change event (§6.10 Bind step / v7.74 §6.13(c) field inventory). `context`
/// is impl-defined (§6.8a) and inert on a core peer; omitted here.
public struct TreeChangeEvent: Sendable {
    /// "created" | "modified" | "deleted" — derived per the null-hash rule below.
    public let eventType: String
    public let path: String
    /// nil ⇒ operational unbind (delete).
    public let newHash: [UInt8]?
    /// nil ⇒ path was previously unbound.
    public let previousHash: [UInt8]?
}

/// `event_type` derivation (§6.10, normative): created if no previous, deleted if
/// no new (operational unbind), modified otherwise. A bind to a
/// `system/deletion-marker` entity fires "modified" — classification keys ONLY on
/// a null `new_hash` (a bind always has a new_hash), NEVER on entity type.
func deriveEventType(previous: [UInt8]?, new: [UInt8]?) -> String {
    if previous == nil { return "created" }
    if new == nil { return "deleted" }
    return "modified"
}

public actor Store {
    private var content: [HashKey: Entity] = [:]
    private var tree: [String: [UInt8]] = [:]
    // Emit consumers (§6.10 consumer-registration primitive). The hook is LIVE even
    // with zero consumers — events are produced and discarded — so a future
    // extension can register without the peer being rebuilt (§6.13(c) MUST). A
    // core-only peer registers zero. Consumers are `@Sendable` closures.
    private var contentConsumers: [@Sendable (ContentStoreEvent) -> Void] = []
    private var treeConsumers: [@Sendable (TreeChangeEvent) -> Void] = []

    public init() {}

    // MARK: emit registration (§6.10) — reachable any time, incl. post-bootstrap.

    public func registerContentConsumer(_ f: @escaping @Sendable (ContentStoreEvent) -> Void) {
        contentConsumers.append(f)
    }
    public func registerTreeConsumer(_ f: @escaping @Sendable (TreeChangeEvent) -> Void) {
        treeConsumers.append(f)
    }

    // MARK: content store (§6.10 Store step)

    /// Store an entity. Fires a content-store event only when the entity is new to
    /// the store (a re-put of an existing hash fires nothing). A direct put runs
    /// only the Store step.
    public func putEntity(_ e: Entity) {
        guard let h = e.contentHash else { return }
        let key = HashKey(h)
        let isNew = content[key] == nil
        content[key] = e
        if isNew {
            let ev = ContentStoreEvent(hash: h, entity: e, isNew: true)
            for f in contentConsumers { f(ev) }
        }
    }

    public func getByHash(_ h: [UInt8]) -> Entity? { content[HashKey(h)] }

    // MARK: entity tree (location index, §6.10 Bind step)

    /// Bind `path → entity` (runs Store then Bind). A tree-change event fires when
    /// the binding at the path changes; no event on a re-bind to the current hash.
    ///
    /// THE ONE CHOKE POINT for S-10 (post-0.8.3.25 rev 4): every tree write in this
    /// peer — tree:put (and the signatures it carries over the entity it binds),
    /// register, bootstrap, revoke — reaches the tree through here, so verify-before-bind
    /// at a §3.5 invariant-pointer signature slot is enforced once, in the same actor
    /// step as the write. Answers `false` (nothing bound, nothing stored) when
    /// `slotRefusal` refuses; tree:put maps that to 400 `signature_path_conflict` (post-0.8.3.29
    /// DRAFT 2 D-17; was 403 `permission_denied`). Ingestion of a carried signature
    /// (`bindCarriedSignatures`, `persistAuthority`) treats the same refusal as "not bound" and
    /// refuses nothing (§3.5 "never displaced"; keystone F167 — DRAFT 2's last D-17 sentence is
    /// under query, so the skip is what is built).
    ///
    /// `view` is the request's view (its `included`), consulted to resolve a slot
    /// signature's SIGNER when the content store does not hold it. When a signature binds
    /// on a signer resolved there, that `system/peer` is stored with it — exactly what
    /// verifying the binding needs (S-10), so the slot's "never displaced" test can run
    /// on it later. Nothing else from the view is written.
    ///
    /// No path is reserved here any more (rev-11 M1 round, D6): the grow-only reservation
    /// over revocations/, withdrawals/, peer/revocations/ and peer/successions/ is deleted
    /// — those writes are governed by the ordinary capability check, like every path.
    @discardableResult
    public func bind(path: String, _ e: Entity, view: [HashKey: Entity] = [:]) -> Bool {
        if slotRefusal(path: path, e, view: view) { return false }
        guard let h = e.contentHash else { return false }
        if let (_, _) = Store.signatureSlot(path), let signer = e.data.bytesAt("signer"),
           content[HashKey(signer)] == nil, let sp = view[HashKey(signer)], sp.type == "system/peer" {
            putEntity(sp)
        }
        putEntity(e)
        let previous = tree[path]
        let changed = previous.map { !$0.elementsEqual(h) } ?? true
        tree[path] = h
        if changed {
            let ev = TreeChangeEvent(
                eventType: deriveEventType(previous: previous, new: h),
                path: path, newHash: h, previousHash: previous)
            for f in treeConsumers { f(ev) }
        }
        return true
    }

    // MARK: S-10 — a signed statement counts only when its signature does

    /// Parse a §3.5 invariant-pointer signature path
    /// `/{signer_peer_id}/system/signature/{hex(target)}` into the slot's signer
    /// peer_id and target bytes; `nil` for any other path (including a final segment
    /// that is not hex, which names no target).
    nonisolated static func signatureSlot(_ path: String) -> (signer: String, target: [UInt8])? {
        guard path.hasPrefix("/") else { return nil }
        let rest = path.dropFirst()
        guard let slash = rest.firstIndex(of: "/") else { return nil }
        let signer = String(rest[rest.startIndex..<slash])
        let rel = rest[rest.index(after: slash)...]
        let prefix = "system/signature/"
        guard !signer.isEmpty, rel.hasPrefix(prefix) else { return nil }
        let hex = rel.dropFirst(prefix.count)
        guard !hex.isEmpty, hex.count % 2 == 0, !hex.contains("/") else { return nil }
        var out: [UInt8] = []
        out.reserveCapacity(hex.count / 2)
        var i = hex.startIndex
        while i < hex.endIndex {
            let j = hex.index(i, offsetBy: 2)
            guard let b = UInt8(hex[i..<j], radix: 16) else { return nil }
            out.append(b)
            i = j
        }
        return (signer, out)
    }

    /// Whether `sig` is a `system/signature` over `target` whose `signer` resolves IN
    /// THIS STORE to a `system/peer` deriving `signerPeerID` (§7.4 peer_id_of, so a
    /// key_type this peer does not verify has none), whose `algorithm` — when present —
    /// is that peer's key_type (never an entity type name), and whose signature
    /// verifies over `target` under that key.
    func signatureVerifiesAtSlot(_ sig: Entity, signer signerPeerID: String, target: [UInt8],
                                 view: [HashKey: Entity] = [:]) -> Bool {
        guard sig.type == "system/signature",
              let t = sig.data.bytesAt("target"), t.elementsEqual(target),
              let signerHash = sig.data.bytesAt("signer"),
              let peer = content[HashKey(signerHash)] ?? view[HashKey(signerHash)], peer.type == "system/peer",
              let rehash = try? Entity(type: peer.type, data: peer.data).computeContentHash(),
              rehash.elementsEqual(signerHash),
              let pid = Capability.peerIDOf(peer), pid == signerPeerID else { return false }
        if let alg = sig.data.textAt("algorithm"), alg != peer.data.textAt("key_type") { return false }
        return Capability.verifySignature(sig, by: peer)
    }

    /// S-10's rule at a signature slot: "A signature is bound at its invariant pointer
    /// only after it verifies. A slot holding a signature that does not verify is
    /// reclaimed by one that does; a verified binding is never displaced." `true` =
    /// refuse. A re-bind of the hash already bound is never refused (a no-op).
    func slotRefusal(path: String, _ e: Entity, view: [HashKey: Entity] = [:]) -> Bool {
        guard let (signer, target) = Store.signatureSlot(path) else { return false }
        let current = tree[path]
        if let c = current, let h = e.contentHash, c.elementsEqual(h) { return false }
        guard signatureVerifiesAtSlot(e, signer: signer, target: target, view: view) else { return true }
        if let c = current, let held = content[HashKey(c)],
           signatureVerifiesAtSlot(held, signer: signer, target: target) { return true }
        return false
    }

    /// TEST SEAM, internal (reachable only through `@testable import`, never exported):
    /// bind WITHOUT the S-10 slot rule, as a store populated before S-10 — or by a
    /// writer that bypassed it — would hold. It exists so the dispatch-time grant
    /// validation's own clauses (`Peer.validateOwnGrant`: signer, target, verify) stay
    /// individually observable now that `bind` refuses every input they refuse.
    /// Nothing in Sources calls it.
    func bindBypassingSlotRuleForTesting(path: String, _ e: Entity) {
        putEntity(e)
        guard let h = e.contentHash else { return }
        tree[path] = h
    }

    /// Bind `path → entity` only if nothing is bound at `path`, and report whether it
    /// bound. One actor-isolated step with no suspension point between the check and
    /// the write, so two concurrent callers cannot both pass the check — `revoke` never
    /// overwrites an existing marker (a repeat revoke is idempotent), which needs exactly
    /// that. When it binds, it is `bind` (same Store step, same tree-change event).
    @discardableResult
    public func bindIfAbsent(path: String, _ e: Entity) -> Bool {
        if tree[path] != nil { return false }
        return bind(path: path, e)
    }

    /// Every binding, as (path, entity) — what a persisted tree would hand back at a
    /// restart. Read by the restart test.
    func allBindings() -> [(path: String, entity: Entity)] {
        tree.compactMap { (p, h) in content[HashKey(h)].map { (path: p, entity: $0) } }
    }

    /// Operational unbind (§6.10 deleted). Fires a "deleted" tree-change event.
    public func unbind(path: String) {
        let previous = tree[path]
        tree.removeValue(forKey: path)
        if previous != nil {
            let ev = TreeChangeEvent(eventType: "deleted", path: path, newHash: nil, previousHash: previous)
            for f in treeConsumers { f(ev) }
        }
    }

    public func hashAt(path: String) -> [UInt8]? { tree[path] }

    public func getAt(path: String) -> Entity? {
        guard let h = tree[path] else { return nil }
        return content[HashKey(h)]
    }

    public func isBound(path: String) -> Bool { tree[path] != nil }

    // MARK: listing (§3.9) — one level under a prefix path

    /// One-level listing under `prefix` (a path ending in "/"). Returns
    /// `(segment, hash?, hasChildren)` per `system/tree/listing-entry` (§3.9). A
    /// bound direct child contributes a hash; a path that is also a prefix of
    /// deeper paths contributes hasChildren.
    public func listing(prefix rawPrefix: String) -> [(segment: String, hash: [UInt8]?, hasChildren: Bool)] {
        let prefix = rawPrefix.hasSuffix("/") ? rawPrefix : rawPrefix + "/"
        var acc: [String: (hash: [UInt8]?, deeper: Bool)] = [:]
        for (path, hash) in tree where path.hasPrefix(prefix) && path.count > prefix.count {
            let rest = String(path.dropFirst(prefix.count))
            if let slash = rest.firstIndex(of: "/") {
                let seg = String(rest[rest.startIndex..<slash])
                var e = acc[seg] ?? (hash: nil, deeper: false)
                e.deeper = true
                acc[seg] = e
            } else {
                var e = acc[rest] ?? (hash: nil, deeper: false)
                e.hash = hash
                acc[rest] = e
            }
        }
        return acc.map { (segment: $0.key, hash: $0.value.hash, hasChildren: $0.value.deeper) }
            .sorted { $0.segment < $1.segment }
    }
}

/// A `[UInt8]` content-hash usable as a `Dictionary` key. `[UInt8]` is not
/// `Hashable` as a key in a way that's stable for our use without this wrapper
/// being explicit about byte-wise identity. `Sendable` value type.
public struct HashKey: Hashable, Sendable {
    public let bytes: [UInt8]
    public init(_ bytes: [UInt8]) { self.bytes = bytes }
    public static func == (l: HashKey, r: HashKey) -> Bool { l.bytes == r.bytes }
    public func hash(into h: inout Hasher) { h.combine(bytes) }
}
