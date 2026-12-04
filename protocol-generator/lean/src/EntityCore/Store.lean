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
  contentConsumers : List (ContentStoreEvent → IO Unit)
  treeConsumers : List (TreeChangeEvent → IO Unit)

structure Store where
  mutex : Std.Mutex Data

def create : IO Store := do
  let m ← Std.Mutex.new
    { content := (∅ : Std.HashMap String Entity), tree := (∅ : Std.HashMap String ByteArray),
      contentConsumers := [], treeConsumers := [] }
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

-- ── §3.5 signature slots (post-0.8.3.25 rev 4, S-10) ─────────────────────────

/-- A §3.5 invariant-pointer signature slot `/{signer_peer_id}/system/signature/{hex(target)}`
→ `(signer_peer_id, lowercase hex target)`. Any other path — a deeper one, a non-hex or
odd-length last segment — is not a slot (go's `capability.SignatureSlot` reading). -/
def signatureSlot (path : String) : Option (String × String) :=
  if !path.startsWith "/" then none
  else match (path.drop 1).toString.splitOn "/" with
    | [signer, "system", "signature", hx] =>
        let isHex (c : Char) : Bool :=
          c.isDigit || ('a' ≤ c && c ≤ 'f') || ('A' ≤ c && c ≤ 'F')
        if signer != "" && hx != "" && hx.length % 2 == 0 && hx.all isHex
        then some (signer, hx.toLower) else none
    | _ => none

/-- S-10's test, for ONE slot: `sig` is a `system/signature` over the slot's target whose
`signer` resolves (via `lookup`, by content hash) to a `system/peer` DERIVING the slot's
peer_id (§7.4 `peer_id_of`), whose `algorithm`, when present, is that peer's `key_type`,
and whose signature verifies against that key. `some signer` when it does. -/
def verifiesAtSlot (lookup : ByteArray → Option Entity) (sig : Entity)
    (signerPid hexTarget : String) : Option Entity :=
  if sig.typ != "system/signature" then none
  else match bytesField sig "target", bytesField sig "signer" with
    | some t, some sh =>
      if hex t != hexTarget then none
      else match lookup sh with
        | some sp =>
          let algOk := match field sig "algorithm" with
            | none => true
            | some (.text a) => some a == textField sp "key_type"
            | some _ => false
          if sp.typ == "system/peer" && baEq sp.hash sh
              && EntityCore.Identity.peerIdOf sp == some signerPid && algOk
              && EntityCore.Identity.verifySignature sig sp
          then some sp else none
        | none => none
    | _, _ => none

/-- The S-10 admission decision, read under the store mutex. `none` = refused;
`some none` = admitted, not a slot (or the same hash re-bound); `some (some signer)` =
admitted at a slot, and `signer` (the `system/peer` it verified against) is stored with
it, so a later write can still see that the bound signature verifies. -/
def admitAtPath (d : Data) (extra : List Entity) (path : String) (e : Entity) : Option (Option Entity) :=
  match signatureSlot path with
  | none => some none
  | some (pid, hx) =>
    let lookup (h : ByteArray) : Option Entity :=
      (d.content.get? (hex h)).orElse (fun _ => extra.find? (fun x => baEq x.hash h))
    let current := d.tree.get? path
    match current with
    | some cur =>
      if baEq cur e.hash then some none
      else
        -- a verified binding is never displaced; an unverified one is reclaimed
        let curVerifies := match d.content.get? (hex cur) with
          | some c => (verifiesAtSlot lookup c pid hx).isSome
          | none => false
        if curVerifies then none
        else (verifiesAtSlot lookup e pid hx).map some
    | none => (verifiesAtSlot lookup e pid hx).map some

/-- THE ONE BIND (§6.10 Store then Bind), and S-10's choke point: every `bind` and
`bindIfAbsent` passes through here. At a §3.5 signature slot it binds only a signature
that verifies for that slot's signer and target, reclaims a slot whose bound signature
does not verify, and never displaces one that does (post-0.8.3.25 rev 4, S-10). `extra`
is where a signer's `system/peer` may be found besides the content store (the request's
`included`). `onlyIfAbsent` refuses any LIVE bound path (S-7: `revoke` never overwrites an
existing marker).
The admission check, the Store step and the Bind step are ONE `modifyGet` under the
mutex, so two racing writers cannot both pass the check. Reports whether it bound.
Events: a content event per new entity (the bound one, then the signer), then a tree
event when the binding changed. -/
def bindCore (s : Store) (path : String) (e : Entity) (extra : List Entity)
    (onlyIfAbsent : Bool) : IO Bool := do
  let r : Option (List (IO Unit)) ← s.mutex.atomically (modifyGet fun d =>
    -- `onlyIfAbsent`: a path bound to a DELETION MARKER is absent (a delete is how a
    -- holder whose token covers the path unbinds it; revision 11 round, D6).
    let boundLive := match d.tree.get? path with
      | none => false
      | some h => match d.content.get? (hex h) with
        | some c => c.typ != "system/deletion-marker"
        | none => true
    let admitted := if onlyIfAbsent && boundLive then none
                    else admitAtPath d extra path e
    match admitted with
    | none => (none, d)
    | some signer? =>
      let addOne (acc : List (IO Unit) × Std.HashMap String Entity) (x : Entity) :=
        let key := hex x.hash
        if acc.2.contains key then acc
        else (acc.1 ++ d.contentConsumers.map (fun f => f { hash := x.hash, entity := x }),
              acc.2.insert key x)
      let (cActs, content) := addOne ([], d.content) e
      let (cActs, content) := match signer? with
        | some sp => addOne (cActs, content) sp
        | none => (cActs, content)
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

/-- `bind`, reporting whether it bound: `false` only for an S-10 refusal at a signature
slot. A wire handler answers that refusal (tree:put: `400 signature_path_conflict`,
post-0.8.3.29 DRAFT 2 D-17; it was 403 `permission_denied`). -/
def bindChecked (s : Store) (path : String) (e : Entity) (extra : List Entity := []) : IO Bool :=
  bindCore s path e extra false

/-- §6.10 Bind step: Store then Bind; fires a tree event when the binding changes. An
internal bind whose S-10 check refuses is a no-op — every internal caller binds a
signature the local key made at the local slot, and tree:put's carried-signature bind
skips a junk one silently. -/
def bind (s : Store) (path : String) (e : Entity) : IO Unit := do
  let _ ← bindCore s path e [] false

/-- Bind `path → e` only if nothing is bound at `path`, and report whether it bound.
The absence check, the Store step and the Bind step are ONE `modifyGet` under the store
mutex, so two concurrent callers cannot both pass the check — `revoke`'s never-overwrite
rule (S-7) needs exactly that (a separate check-then-`bind` lets two racing revokes each
overwrite the other's marker). A signature slot asks S-10's question too. -/
def bindIfAbsent (s : Store) (path : String) (e : Entity) : IO Bool :=
  bindCore s path e [] true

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

/-- Every content-store entity of type `typ` (a scan: no type index; the caller is
§1.5 resolution of a SHA-256-form peer-id, which is rare). -/
def entitiesOfType (s : Store) (typ : String) : IO (List Entity) :=
  s.mutex.atomically do
    pure ((← get).content.toList.filterMap (fun kv => if kv.2.typ == typ then some kv.2 else none))

/-- Snapshot of the full tree (path × hash) for one-level listing (§3.9). -/
def treeSnapshot (s : Store) : IO (List (String × ByteArray)) :=
  s.mutex.atomically do pure (← get).tree.toList

end EntityCore.Store
