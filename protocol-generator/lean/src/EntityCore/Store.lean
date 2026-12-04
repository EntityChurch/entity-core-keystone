/-
  Storage — the two layers of §1.7 (Content Store: hash→entity, immutable;
  Entity Tree: path→hash, mutable), plus the §6.10 emit hooks.

  Concurrency (§7b): Lean's `IO.asTask .dedicated` gives TRUE OS-thread
  parallelism (no GIL), so the shared store MUST be guarded — `Std.Mutex` is the
  store-safety primitive (the OCaml-threads posture, 1a finding #3; actor/STM
  alternatives don't exist in Lean). Every op runs under the mutex. Emit
  consumers are snapshotted under the lock and fired AFTER unlock so a consumer
  that touches the store can't deadlock (core registers zero consumers, but the
  §6.10 hook is LIVE — reachable post-bootstrap, the §6.13(c) MUST).

  In-memory assoc-list impl (zero deps; conformance-scale ~100 entries). Paths
  are canonical absolute "/{peer_id}/rest" (§1.4); the peer canonicalizes first.
-/
import EntityCore.Model
import EntityCore.Identity
import Std.Sync.Mutex
import Std.Data.HashMap

namespace EntityCore.Store

open EntityCore.Model

/-- Content-store event (§6.10 Store step): (hash, entity) only — no context. -/
structure ContentStoreEvent where
  hash : ByteArray
  entity : Entity

/-- Tree-change event (§6.10 Bind step). `eventType` ∈ {created,modified,deleted}
keys on a null `newHash` only (a bind to a deletion-marker is "modified"). -/
structure TreeChangeEvent where
  eventType : String
  path : String
  newHash : Option ByteArray
  previousHash : Option ByteArray

structure Data where
  content : Std.HashMap String Entity   -- hex(hash) → entity
  tree : Std.HashMap String ByteArray   -- path → bound hash bytes
  /-- hex(hash) of content held by an effect a specification declares (C DRAFT 6/7 item 3c:
  *"retained as an effect a specification declares (an extension's stored authority …)"*).
  Here: the links of a chain a built-in handler stores for later (`Peer.retainAuthority`),
  each recorded against the OWNER it serves — the policy entry `configure` binds, the handler
  grant `register` binds: target hex → owner hexes. C DRAFT 10 item 3c: *"A retention ends when
  the authority it serves is no longer bound"*, decided per target, so a target is retained
  while ANY of its owners is bound at some path.
  BEFORE (until 2026-11-03, C DRAFT 6–9): `Std.HashMap String Unit`, a flat set with no owner
  and no release. -/
  retained : Std.HashMap String (List String)
  contentConsumers : List (ContentStoreEvent → IO Unit)
  treeConsumers : List (TreeChangeEvent → IO Unit)

structure Store where
  mutex : Std.Mutex Data

def create : IO Store := do
  let m ← Std.Mutex.new
    { content := (∅ : Std.HashMap String Entity), tree := (∅ : Std.HashMap String ByteArray),
      retained := (∅ : Std.HashMap String (List String)), contentConsumers := [], treeConsumers := [] }
  pure { mutex := m }

-- ── emit consumer registration (§6.10) — reachable any time, incl. post-bootstrap ──
def registerContentConsumer (s : Store) (f : ContentStoreEvent → IO Unit) : IO Unit :=
  s.mutex.atomically (modify fun d => { d with contentConsumers := f :: d.contentConsumers })
def registerTreeConsumer (s : Store) (f : TreeChangeEvent → IO Unit) : IO Unit :=
  s.mutex.atomically (modify fun d => { d with treeConsumers := f :: d.treeConsumers })

def deriveEventType (previous new : Option ByteArray) : String :=
  match previous, new with
  | none, _ => "created"
  | _, none => "deleted"
  | _, _ => "modified"

-- ── content store ────────────────────────────────────────────────────────────

/-- §6.10 Store step: fires a content event only when the entity is new.
Uses `modifyGet` (not get-then-set) so the `HashMap` is uniquely referenced and
the insert is in-place O(1) — get-then-set keeps the old map shared, forcing an
O(n) copy per insert and an O(n²) sustained-load latency runaway (§6.11). -/
def putEntity (s : Store) (e : Entity) : IO Unit := do
  let toFire ← s.mutex.atomically (modifyGet fun d =>
    let key := hex e.hash
    if d.content.contains key then ([], d)
    else (d.contentConsumers.map (fun f => f { hash := e.hash, entity := e }),
          { d with content := d.content.insert key e }))
  for act in toFire do act

def getByHash (s : Store) (h : ByteArray) : IO (Option Entity) :=
  s.mutex.atomically do pure ((← get).content.get? (hex h))

-- ── entity tree (location index) ─────────────────────────────────────────────

-- ── §3.5 invariant pointers: no write rule (post-0.8.3.30 C DRAFT 2) ───────────
--
-- *"What a signature means is decided by verifying it, never by where it is stored
-- `[MUST]` (0.8.3.31)."* The store has NO signature-slot predicate, no held slot, no
-- reclaim and no never-displaced rule: a bind under `system/signature/` is an ordinary
-- bind, governed (at the wire) by the caller's capability like any other path. A reader
-- of an invariant pointer applies §3.5's read recipe itself
-- (`Identity.verifiesOver`, `Peer.signatureFoundAt`), and a failure there is *not found
-- here*. Until 2026-10-25 this section held `signatureSlot`, `verifiesAtSlot` and
-- `admitAtPath` (S-10, 0.8.3.26; D-17, 0.8.3.30), all deleted with the rules.

/-- THE ONE BIND (§6.10 Store then Bind): every `bind` and `bindIfAbsent` passes through
here. `onlyIfAbsent` refuses any LIVE bound path (S-7: `revoke` never overwrites an
existing marker). The absence check, the Store step and the Bind step are ONE `modifyGet`
under the mutex, so two racing writers cannot both pass the check. Reports whether it
bound. Events: a content event when the entity is new, then a tree event when the binding
changed. -/
def bindCore (s : Store) (path : String) (e : Entity) (onlyIfAbsent : Bool) : IO Bool := do
  let r : Option (List (IO Unit)) ← s.mutex.atomically (modifyGet fun d =>
    -- `onlyIfAbsent`: a path bound to a DELETION MARKER is absent (a delete is how a
    -- holder whose token covers the path unbinds it; revision 11 round, D6).
    let boundLive := match d.tree.get? path with
      | none => false
      | some h => match d.content.get? (hex h) with
        | some c => c.typ != "system/deletion-marker"
        | none => true
    if onlyIfAbsent && boundLive then (none, d)
    else
      let key := hex e.hash
      let (cActs, content) :=
        if d.content.contains key then ([], d.content)
        else (d.contentConsumers.map (fun f => f { hash := e.hash, entity := e }),
              d.content.insert key e)
      let previous := d.tree.get? path
      let changed := match previous with | none => true | some h => !(baEq h e.hash)
      let tActs : List (IO Unit) :=
        if changed then
          let ev : TreeChangeEvent :=
            { eventType := deriveEventType previous (some e.hash), path,
              newHash := some e.hash, previousHash := previous }
          d.treeConsumers.map (fun f => f ev)
        else []
      (some (cActs ++ tActs), { d with content, tree := d.tree.insert path e.hash }))
  match r with
  | none => pure false
  | some acts => do
      for act in acts do act
      pure true

/-- §6.10 Bind step: Store then Bind; fires a tree event when the binding changes. Always
binds — at a §3.5 invariant pointer too (post-0.8.3.30 C: nothing is permanent there). -/
def bind (s : Store) (path : String) (e : Entity) : IO Unit := do
  let _ ← bindCore s path e false

/-- Bind `path → e` only if nothing is bound at `path`, and report whether it bound.
The absence check, the Store step and the Bind step are ONE `modifyGet` under the store
mutex, so two concurrent callers cannot both pass the check — `revoke`'s never-overwrite
rule (S-7) needs exactly that (a separate check-then-`bind` lets two racing revokes each
overwrite the other's marker). -/
def bindIfAbsent (s : Store) (path : String) (e : Entity) : IO Bool :=
  bindCore s path e true

def unbind (s : Store) (path : String) : IO Unit := do
  let toFire ← s.mutex.atomically (modifyGet fun d =>
    let previous := d.tree.get? path
    let d' := { d with tree := d.tree.erase path }
    match previous with
    | none => ([], d')
    | some _ =>
        let ev : TreeChangeEvent := { eventType := "deleted", path, newHash := none, previousHash := previous }
        (d.treeConsumers.map (fun f => f ev), d'))
  for act in toFire do act

def hashAt (s : Store) (path : String) : IO (Option ByteArray) :=
  s.mutex.atomically do pure ((← get).tree.get? path)

def getAt (s : Store) (path : String) : IO (Option Entity) := do
  match ← hashAt s path with
  | some h => getByHash s h
  | none => pure none

/-- The set of hex hashes bound at some path (the tree's values). -/
def boundSet (d : Data) : Std.HashMap String Unit :=
  d.tree.fold (fun acc _ v => acc.insert (hex v) ()) ∅

/-- Record `h` as held by a declared effect (`Data.retained`) on behalf of `owner`, the entity
whose binding is the authority the retention serves. The retention ends when `owner` is bound at
no path: `unregister`, a policy entry's removal, a replacing `register`/`configure` (a new grant
or entry, so a new owner) — all without a hook: the release follows the write that unbinds the
owner, never precedes it. A replacement whose chain contains the same link retains it again under
the new owner, so it releases nothing of it (per target). C DRAFT 10 item 3c.

Owners no longer bound are pruned here, so the record does not grow with re-registrations —
NEVER `owner` itself, which its handler binds only after every link is retained.

BEFORE (until 2026-11-03, C DRAFT 6–9): `retain (h)` inserted into a flat set with no release,
so every re-registration grew what the peer held and what `keep` accepted over it (F199). -/
def retain (s : Store) (h owner : ByteArray) : IO Unit :=
  s.mutex.atomically (modify fun d =>
    let ok := hex owner
    let bound := boundSet d
    let pruned : Std.HashMap String (List String) := d.retained.fold (fun acc t owners =>
      match owners.filter (fun o => bound.contains o || o == ok) with
      | [] => acc
      | os => acc.insert t os) ∅
    let k := hex h
    let cur := (pruned.get? k).getD []
    { d with retained := pruned.insert k (if cur.contains ok then cur else ok :: cur) })

/-- C DRAFT 6/7's *held*: `h` is bound at some path in the tree, or retained by a declared
effect whose owner is still bound (C DRAFT 10 item 3c). Content-store presence alone is NOT
held — *"Content in the content store for no declared reason is not held … `keep` never reads
it."*
BEFORE (2026-10-25, DRAFT 5): `keep` read `getByHash`, content-store presence, which DRAFT 6
removes because collection is implementation-defined (§6.3) and two peers split after a
delete. BEFORE (until 2026-11-03, DRAFT 6–9): any retention held, its owner unconsulted. -/
def held (s : Store) (h : ByteArray) : IO Bool :=
  s.mutex.atomically do
    let d ← get
    let bound := boundSet d
    pure (bound.contains (hex h) || ((d.retained.get? (hex h)).getD []).any bound.contains)

/-- Every content-store entity of type `typ` (a scan: no type index; the caller is
§1.5 resolution of a SHA-256-form peer-id, which is rare). -/
def entitiesOfType (s : Store) (typ : String) : IO (List Entity) :=
  s.mutex.atomically do
    pure ((← get).content.toList.filterMap (fun kv => if kv.2.typ == typ then some kv.2 else none))

/-- Snapshot of the full tree (path × hash) for one-level listing (§3.9). -/
def treeSnapshot (s : Store) : IO (List (String × ByteArray)) :=
  s.mutex.atomically do pure (← get).tree.toList

end EntityCore.Store
