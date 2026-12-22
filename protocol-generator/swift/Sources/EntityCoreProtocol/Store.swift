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
    /// Content hashes held by an effect a specification declares (C DRAFT 6/7 item 3c: "retained
    /// as an effect a specification declares (an extension's stored authority …)"). Here: the
    /// links of a chain a built-in handler stores for later (`persistAuthority`), each recorded
    /// against the OWNER it serves — the handler grant `register` binds, the policy entry
    /// `configure` binds: target → its owners. C DRAFT 10 item 3c: "A retention ends when the
    /// authority it serves is no longer bound", decided per target, so a target is retained
    /// while ANY of its owners is bound at some path.
    /// BEFORE (until 2026-11-03, C DRAFT 6–9): a flat `Set<HashKey>` with no release (F199).
    private var retained: [HashKey: Set<HashKey>] = [:]
    // Emit consumers (§6.10 consumer-registration primitive). The hook is LIVE even
    // with zero consumers — events are produced and discarded — so a future
    // extension can register without the peer being rebuilt (§6.13(c) MUST). A
    // core-only peer registers zero. Consumers are `@Sendable` closures.
    private var contentConsumers: [@Sendable (ContentStoreEvent) -> Void] = []
    /// Phase 1 tree consumers, each with the name a halt reports (-K DRAFT 2 K7, §6.10: "A
    /// registered Phase 1 consumer can signal a halt. The registration primitive carries the
    /// consumer's failure back to the write"). A consumer answers `true` when it processed the
    /// event and `false` when it halted. BEFORE (until 2026-11-19): `@Sendable (TreeChangeEvent)
    /// -> Void`, so a consumer had no way to report a failure and the write could not learn of
    /// one.
    private var treeConsumers: [(name: String, f: @Sendable (TreeChangeEvent) -> Bool)] = []

    /// TEST-ONLY FAULT INJECTION (-K DRAFT 2 §8: "Write these rows from the contract against an
    /// injected failure"). This store is an in-memory map whose writes cannot fail on their own,
    /// so a write under any prefix listed here is REFUSED — nothing is written and the write
    /// reports the failure — exactly as a store whose medium refused it would. Empty in every
    /// peer the host builds; set only through `injectWriteFault` from the test target.
    private var writeFaultPrefixes: [String] = []

    public init() {}

    func injectWriteFault(prefix: String) { writeFaultPrefixes.append(prefix) }
    func clearWriteFaults() { writeFaultPrefixes.removeAll() }
    private func writeFaulted(_ path: String) -> Bool { writeFaultPrefixes.contains { path.hasPrefix($0) } }

    // MARK: emit registration (§6.10) — reachable any time, incl. post-bootstrap.

    public func registerContentConsumer(_ f: @escaping @Sendable (ContentStoreEvent) -> Void) {
        contentConsumers.append(f)
    }
    /// A consumer that cannot fail (it never halts).
    public func registerTreeConsumer(_ f: @escaping @Sendable (TreeChangeEvent) -> Void) {
        treeConsumers.append((name: "", f: { f($0); return true }))
    }
    /// A named Phase 1 consumer that can halt (K7): it answers `false` to halt, and the write
    /// that fired the event then reports `name` among the consumers that halted.
    public func registerTreeConsumer(name: String, _ f: @escaping @Sendable (TreeChangeEvent) -> Bool) {
        treeConsumers.append((name: name, f: f))
    }

    /// What a write did (K7/K8, §3.3's `500` row as -K amends it): `failed` — the store refused
    /// the write and nothing changed; `committed` — the binding update is in place, and
    /// `halted` names every Phase 1 consumer that signalled a halt AFTER the commit. A halt
    /// never reverses the binding (§6.10: "a Phase 1 consumer's error signal does not reverse
    /// the binding update").
    public enum WriteOutcome: Sendable, Equatable {
        case failed
        case committed(halted: [String])
    }

    private func fire(_ ev: TreeChangeEvent) -> [String] {
        var halted: [String] = []
        for c in treeConsumers where !c.f(ev) { halted.append(c.name) }
        return halted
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
    /// No path is special here — `system/signature/` included (post-0.8.3.30 C DRAFT 2 §2
    /// items 1, 4, 6, 8): "What sits there is governed like any other path: a peer decides
    /// what its own tree holds, and a write by another party is a write under the capability
    /// it was granted. … Nothing is permanent at a pointer." A write is authorized BEFORE it
    /// reaches the store (the caller's capability, or the handler's own grant); the store
    /// only writes. BEFORE (0.8.3.26 S-10 / 0.8.3.30 D-17): this was the choke point of a
    /// write rule at a "signature slot" — bind only a signature that verified at the slot,
    /// never displace a verified one, and tree:put answered a refusal `400
    /// signature_path_conflict`. The rule, the held slot, the reclaim arm and the code are
    /// deleted, and so is the `view` parameter that resolved a slot signature's signer
    /// (and stored that `system/peer` beside it).
    ///
    /// Answers `false` only for an entity with no content hash (nothing is written).
    ///
    /// No path is reserved here any more (rev-11 M1 round, D6): the grow-only reservation
    /// over revocations/, withdrawals/, peer/revocations/ and peer/successions/ is deleted
    /// — those writes are governed by the ordinary capability check, like every path.
    ///
    /// Answers `false` also when the store refuses the write (`writeFaultPrefixes`); a caller
    /// that must not deliver on a failed write (an issuance record, -K K3) reads it.
    @discardableResult
    public func bind(path: String, _ e: Entity) -> Bool {
        if case .committed = bindReporting(path: path, e) { return true }
        return false
    }

    /// `bind`, reporting the outcome (K7: the consumers that halted after the commit).
    public func bindReporting(path: String, _ e: Entity) -> WriteOutcome {
        guard let h = e.contentHash, !writeFaulted(path) else { return .failed }
        putEntity(e)
        let previous = tree[path]
        let changed = previous.map { !$0.elementsEqual(h) } ?? true
        tree[path] = h
        var halted: [String] = []
        if changed {
            let ev = TreeChangeEvent(
                eventType: deriveEventType(previous: previous, new: h),
                path: path, newHash: h, previousHash: previous)
            halted = fire(ev)
        }
        return .committed(halted: halted)
    }

    // MARK: §3.5's read recipe — "did B sign H", answered at the invariant pointer

    /// §3.5's invariant pointer for a signature by `signer` over `target`:
    /// `/{peer_id_of(signer)}/system/signature/{hex(target)}` (§6.5 *Signature storage*:
    /// `signer_peer_id` derived from the signer's `(public_key, key_type)`, §7.4). `nil` when
    /// the signer's key_type has no peer_id here — there is no pointer to look at.
    nonisolated static func signaturePointer(signer: Entity, target: [UInt8]) -> String? {
        guard let pid = Capability.peerIDOf(signer) else { return nil }
        return "/" + pid + "/system/signature/" + Hex.encode(target)
    }

    /// §3.5's READ RECIPE as amended by post-0.8.3.30 C DRAFT 5 §2 item 2: "construct path
    /// `bob_id/system/signature/{hex(H)}`, get the entity at the path, and verify its `signature`
    /// bytes over H under B's key, dispatched from B's `key_type` (§7.3). **The fields locate; the
    /// math judges.** At a pointer no field of the entity is compared … If the path is empty, or
    /// the bytes do not verify, B's signature was not found there. That is not a finding that B
    /// did not sign."
    ///
    /// `signer` is the EXPECTED signer's `system/peer` (item 2a: the key is the expected
    /// signer's; nothing is taken from the entity at the pointer but its `signature` bytes).
    /// BEFORE (DRAFT 2): the entity's `target` had to equal H and its `signer` B's identity hash
    /// — comparisons against fields a third party controls, which could only refuse a genuine
    /// signature (F173's relabel). Both are deleted, and so is the `system/signature` type test.
    func signatureFoundAtPointer(signer: Entity, target: [UInt8]) -> Bool {
        guard let path = Store.signaturePointer(signer: signer, target: target),
              let at = getAt(path: path) else { return false }
        return Store.verifiesOver(at, signer: signer, target: target)
    }

    /// The identity hash of a `system/peer`: the hash of `{public_key, key_type}` and nothing
    /// else (§4.5a item 1a) — computable from the key, so no lookup is needed.
    nonisolated static func identityHash(of peer: Entity) -> [UInt8]? {
        guard peer.type == "system/peer", let pk = peer.data.bytesAt("public_key"),
              let kt = peer.data.textAt("key_type") else { return nil }
        return try? Model.make(type: "system/peer", fields: [("public_key", .bytes(pk)), ("key_type", .text(kt))]).hash
    }

    /// The math over one candidate (no lookup, no field compared): its `signature` bytes verify
    /// over `target` — the hash being ASKED ABOUT, never the entity's own `target` field — under
    /// the expected signer's key, verifier from `key_type`, strict (§7.3).
    nonisolated static func verifiesOver(_ sig: Entity, signer: Entity, target: [UInt8]) -> Bool {
        guard let sb = sig.data.bytesAt("signature") else { return false }
        return Capability.verifySignatureBytes(sb, over: target, by: signer)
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

    /// `bindIfAbsent` that tells a store refusal (`.failed`) apart from a path already bound
    /// (`.committed(halted: [])`, nothing written) — `revoke` answers the first `500
    /// storage_error` and the second as an idempotent success.
    public func bindIfAbsentReporting(path: String, _ e: Entity) -> WriteOutcome {
        if tree[path] != nil { return .committed(halted: []) }
        return bindReporting(path: path, e)
    }

    /// Every binding, as (path, entity) — what a persisted tree would hand back at a
    /// restart. Read by the restart test.
    func allBindings() -> [(path: String, entity: Entity)] {
        tree.compactMap { (p, h) in content[HashKey(h)].map { (path: p, entity: $0) } }
    }

    /// Operational unbind (§6.10 deleted). Fires a "deleted" tree-change event.
    @discardableResult
    public func unbind(path: String) -> WriteOutcome {
        // K8 (§3.3 as -K amends it): a store failure on unbind is `storage_error`, never an
        // answer of absence. The caller sees `.failed` and the binding stays.
        if writeFaulted(path) { return .failed }
        let previous = tree[path]
        tree.removeValue(forKey: path)
        var halted: [String] = []
        if previous != nil {
            let ev = TreeChangeEvent(eventType: "deleted", path: path, newHash: nil, previousHash: previous)
            halted = fire(ev)
        }
        return .committed(halted: halted)
    }

    /// Record `h` as held by a declared effect (see `retained`) on behalf of `owner`, the entity
    /// whose binding is the authority the retention serves. The retention ends when `owner` is
    /// bound at no path: `unregister`, a policy entry's removal, a replacing `register` or
    /// `configure` (a new grant or entry, so a new owner) — all without a hook, because `held`
    /// reads the tree: the release follows the write that unbinds the owner, never precedes it.
    /// A replacement whose chain holds the same link retains it again under the new owner, so
    /// it releases nothing of it (per target).
    ///
    /// Owners no longer bound are dropped here, so the record does not grow with
    /// re-registrations — never `owner` itself, which its handler binds only AFTER every link
    /// is retained.
    ///
    /// BEFORE (until 2026-11-03, C DRAFT 6–9): `retain(_ h:)` inserted into a flat set and
    /// nothing released, so every re-registration grew what the peer held and what `keep`
    /// accepted over it (F199).
    public func retain(_ h: [UInt8], owner: [UInt8]) {
        let ok = HashKey(owner)
        let bound = boundSet()
        for (t, owners) in retained {
            let live = owners.filter { bound.contains($0) || $0 == ok }
            retained[t] = live.isEmpty ? nil : live
        }
        retained[HashKey(h), default: []].insert(ok)
    }

    private func boundSet() -> Set<HashKey> { Set(tree.values.map(HashKey.init)) }

    /// C DRAFT 6/7's *held*: `h` is bound at some path in the tree, or retained by a declared
    /// effect whose owner is still bound (C DRAFT 10 item 3c). Content-store presence alone is
    /// NOT held — "Content in the content store for no declared reason is not held … keep never
    /// reads it."
    ///
    /// BEFORE (2026-10-25, DRAFT 5): keep read `getByHash`, content-store presence, which DRAFT 6
    /// removes because collection is implementation-defined (§6.3) and two peers split after a
    /// delete. BEFORE (until 2026-11-03, DRAFT 6–9): any retention held, with no owner read.
    public func held(_ h: [UInt8]) -> Bool {
        let bound = boundSet()
        if bound.contains(HashKey(h)) { return true }
        return retained[HashKey(h)]?.contains { bound.contains($0) } ?? false
    }

    public func hashAt(path: String) -> [UInt8]? { tree[path] }

    public func getAt(path: String) -> Entity? {
        guard let h = tree[path] else { return nil }
        return content[HashKey(h)]
    }

    public func isBound(path: String) -> Bool { tree[path] != nil }

    /// -F F15 TEST SEAM (in process only; no road from the wire or from any handler): drop `h`'s
    /// ENTITY from the content store and leave every binding of it — the BOUND, NOT HELD state
    /// Amendment 5 §14.2 names (*"the tree maps a path to a hash (§1.4), and the content store may
    /// not hold that hash's bytes"*). Nothing in this peer evicts content on its own; the state
    /// arrives by sync ahead of the bytes or by storage loss, neither of which this peer runs, so
    /// a row produces it here. Not internal state any reader may rely on.
    func evictContent(_ h: [UInt8]) { content.removeValue(forKey: HashKey(h)) }

    // MARK: listing (§3.9) — one level under a prefix path

    /// §11.1 of -K DRAFT 2 ("a listing whose store read fails partway answers `500
    /// storage_error`, never a shorter `200`") has no input here: the listing is ONE
    /// actor-isolated, synchronous pass over the in-memory `tree` dictionary, with no I/O, no
    /// paging and no suspension point, so it reads every binding under the prefix or does not
    /// run. There is no partial read to report.
    ///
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
