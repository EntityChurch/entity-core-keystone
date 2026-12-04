/-
  Peer assembly — bootstrap (§6.9), the system handlers (§6.2: connect, tree,
  handler, capability), the dispatch chain (§6.5), and per-connection state. The
  unproven IO shell; the §5 verdict it consults is the PURE `Capability` core.

  ── The resolve layer (the pure/shell boundary) ──────────────────────────────
  `verifyRequest` is where the factoring lands: the shell resolves the chain
  (parent walk via store∪included), resolves each link's §5.5a granter frame,
  verifies each signature over the FFI, and checks grantee resolvability — turning
  the wire envelope into a `Capability.ResolvedChain`. It samples `now` ONCE
  (Net.nowMs — A-LEAN-1 realized: a single time, not per-link), then calls the
  pure total `Capability.verifyChain`. Revocation (store read) + the §5.2 author
  authn (crypto) stay in this shell (A-LEAN-2). The pure core decides ALLOW/DENY/
  unresolvable; the shell maps to 403/401/400.
-/
import EntityCore.Capability
import EntityCore.Identity
import EntityCore.Store
import EntityCore.Wire
import EntityCore.Net
import EntityCore.TypeDefs
import Std.Sync.Mutex
import Std.Data.HashMap

namespace EntityCore.Peer

open EntityCore (Value)
open EntityCore.Model
open EntityCore.Store (Store)

structure Peer where
  identity : EntityCore.Identity.Self
  store : Store
  localPeer : String
  openGrants : Bool
  conformance : Bool
  /-- S-7 rev 4: case-(b) writes (markers + withdrawals) per revoker, keyed by
  hex(author). Reserved and released under the mutex (`reserveCaseB`). -/
  caseBQuota : Std.Mutex (Std.HashMap String Nat)

/-- How ONE outbound request on the §6.11 seam ended. `timedOut` is its OWN
per-request deadline expiring (§6.11(c), GUIDE-CONFORMANCE §7a.1b) — a different fact
from the connection closing, and it surfaces as a different code. -/
inductive OutboundResult where
  | reply (env : Envelope)
  | closed
  | timedOut

instance : Nonempty OutboundResult := ⟨.closed⟩

/-- Per-connection state (§4.2). -/
structure Conn where
  established : IO.Ref Bool
  issuedNonce : IO.Ref (Option ByteArray)
  helloPeerId : IO.Ref (Option String)
  /-- A hello was ANSWERED on this connection (§4.7 step 3): a second one is out of
  order even after a refused `authenticate` consumed the nonce (0.8.3.14). -/
  helloDone : IO.Ref Bool
  /-- The §6.11 seam: send one request and await ITS answer, under an optional
  per-request deadline in milliseconds — owned by the call, never by the connection. -/
  outbound : IO.Ref (Option (Envelope → Option Nat → IO OutboundResult))
  outCounter : IO.Ref Nat

def Conn.new : IO Conn := do
  pure { established := ← IO.mkRef false, issuedNonce := ← IO.mkRef none,
         helloPeerId := ← IO.mkRef none, helloDone := ← IO.mkRef false, outbound := ← IO.mkRef none,
         outCounter := ← IO.mkRef 0 }

/-- A fresh outbound request_id for this connection, taken ATOMICALLY (`modifyGet`). It
was `modify` then a separate `get`: two concurrent sub-dispatches could read the same value
and send the same request_id, so one reply reached the wrong caller (§6.11(b) cross-talk;
observed on the haskell peer, which had the same shape, 2026-10-01). -/
def Conn.nextOutRequestId (conn : Conn) : IO String := do
  let n ← conn.outCounter.modifyGet (fun c => (c + 1, c + 1))
  pure s!"out-{n}"

/-- A handler outcome: status, result entity, and bundled protocol entities. -/
structure Outcome where
  status : Nat
  result : Entity
  included : List (ByteArray × Entity)

def ok (result : Entity) (included : List (ByteArray × Entity) := []) : Outcome :=
  { status := 200, result, included }
def err (status : Nat) (code : String) (message : Option String := none) : Outcome :=
  { status, result := EntityCore.Wire.errorResult code message, included := [] }

-- ── small helpers ─────────────────────────────────────────────────────────────

/-- Parse an entity-valued field (a nested CBOR entity). -/
def entityField (e : Entity) (key : String) : Option Entity := (field e key).bind ofCbor

/-- String path canonicalization for store keys (§1.4): relative → /{local}/path. -/
def canonPath (localPeer path : String) : String :=
  if path.startsWith "/" then path else "/" ++ localPeer ++ "/" ++ path

def textListV (v : Value) : List String :=
  match v with
  | .array xs => xs.filterMap (fun x => match x with | .text s => some s | _ => none)
  | _ => []

-- ── grant construction (§4.4 / §5.4) ──────────────────────────────────────────

def scopeV (incl : List String) (excl : List String) : Value :=
  .map ((.text "include", .array (incl.map (.text ·))) ::
        (match excl with | [] => [] | _ => [(.text "exclude", .array (excl.map (.text ·)))]))

def grantV (handlers resources operations : List String) (peers : Option (List String) := none) : Value :=
  .map ([(.text "handlers", scopeV handlers []),
         (.text "resources", scopeV resources []),
         (.text "operations", scopeV operations [])]
        ++ (match peers with | some p => [(.text "peers", scopeV p [])] | none => []))

/-- The §4.4 discovery floor: every authenticated identity gets at least this. -/
def discoveryFloor : List Value :=
  [ grantV ["system/tree"] ["system/type/*", "system/handler/*"] ["get"],
    grantV ["system/capability"] [] ["request"] ]

/-- Wide-open admin scope — the degenerate `default → *` (= retired --debug-open-grants). -/
def openGrantsScope : List Value :=
  [ grantV ["*"] ["*", "/*/*"] ["*"] (some ["*"]) ]

/-- Full owner authority over the local namespace `/{peer_id}/*` (§6.9a). -/
def ownerGrants (peer : Peer) : List Value :=
  [ grantV ["*"] ["*"] ["*"] (some [peer.localPeer]) ]

/-- §6.8's pinned DEFAULT SELF-GRANT for a handler that declares neither
`requested_scope` nor `internal_scope` (ENTITY-CORE-PROTOCOL 0.8.2.3):

```
[ { handlers: {include: ["*"]}, operations: {include: ["*"]},
    resources: {include: ["/*/*"]} } ]   ; peers OMITTED -> local peer only (§3.6)
```

`resources` spans every namespace of the LOCAL store; `peers` is what keeps it local,
and it is deliberately ABSENT, not `["*"]`. An explicit `[]` scope is kept (it "MAY
be empty"); this is the default for ABSENT only. -/
def defaultSelfGrant : List Value := [ grantV ["*"] ["/*/*"] ["*"] ]

-- ── token minting (§6.9 / §6.2) ───────────────────────────────────────────────

/-- Mint a root capability token granted by us to `granteeHash`; sign it. -/
def mintTokenAt (peer : Peer) (createdAt : UInt64) (granteeHash : ByteArray)
    (parent : Option ByteArray) (expiresAt : Option UInt64)
    (grants : List Value) : Entity × Entity :=
  let data := [(.text "granter", .bytes peer.identity.identityHash),
               (.text "grantee", .bytes granteeHash),
               (.text "grants", .array grants),
               (.text "created_at", .uint createdAt)]
              ++ (match expiresAt with | some e => [(.text "expires_at", .uint e)] | none => [])
              ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])
  let token := make "system/capability/token" (.map data)
  (token, EntityCore.Identity.signEntity peer.identity token)

def mintToken (peer : Peer) (granteeHash : ByteArray) (parent : Option ByteArray)
    (grants : List Value) : IO (Entity × Entity) := do
  let now ← EntityCore.Net.nowMs ()
  pure (mintTokenAt peer now granteeHash parent none grants)

-- ── §6.9a seed policy ─────────────────────────────────────────────────────────

/-- Raw grants from a seed-policy entry (§6.9a.0 detached-sig token: verify the
sig at the §3.5 pointer; or a policy-entry scope template). -/
def seedEntryGrants (peer : Peer) (e : Entity) : IO (List Value) := do
  let grantsOf : List Value := match field e "grants" with | some (.array l) => l | _ => []
  if e.typ == "system/capability/token" then
    let sigPath := "/" ++ peer.localPeer ++ "/system/signature/" ++ hex e.hash
    match ← EntityCore.Store.getAt peer.store sigPath with
    | some sgn => if EntityCore.Identity.verifySignature sgn peer.identity.peerEntity then pure grantsOf else pure []
    | none => pure []
  else if e.typ == "system/capability/policy-entry" then pure grantsOf
  else pure []

/-- §6.9a authenticate-time derivation: dual-form lookup (hex → Base58 → default),
then UNION the matched scope with the §4.4 discovery floor (v7.62 §8). -/
def deriveSeedGrants (peer : Peer) (remotePeer : Entity) (remotePeerId : String) : IO (List Value) := do
  let base := "/" ++ peer.localPeer ++ "/system/capability/policy/"
  let entry ← do
    match ← EntityCore.Store.getAt peer.store (base ++ hex remotePeer.hash) with
    | some e => pure (some e)
    | none => match ← EntityCore.Store.getAt peer.store (base ++ remotePeerId) with
              | some e => pure (some e)
              | none => EntityCore.Store.getAt peer.store (base ++ "default")
  let policyGrants ← match entry with | none => pure [] | some e => seedEntryGrants peer e
  if policyGrants.isEmpty then pure discoveryFloor else pure (discoveryFloor ++ policyGrants)

-- ── resolution (included ∪ store) ─────────────────────────────────────────────

def resolveHash (peer : Peer) (env : Envelope) (h : ByteArray) : IO (Option Entity) := do
  match includedGet env h with
  | some e => pure (some e)
  | none => EntityCore.Store.getByHash peer.store h

/-- Find a `system/signature` in `included` targeting `target`. -/
def findSignature (env : Envelope) (target : ByteArray) : Option Entity :=
  (env.included.find? (fun ke =>
    ke.2.typ == "system/signature"
    && (match bytesField ke.2 "target" with | some t => baEq t target | none => false))).map (·.2)

/-- Find ALL `system/signature` entities in `included` targeting `target` (the
§3.6 quorum needs every signature, not the first). -/
def findSignatures (env : Envelope) (target : ByteArray) : List Entity :=
  (env.included.filter (fun ke =>
    ke.2.typ == "system/signature"
    && (match bytesField ke.2 "target" with | some t => baEq t target | none => false))).map (·.2)

-- ── §5.5 resolve layer: build the ResolvedChain for the pure verdict ──────────

inductive ChainErr | unreachable | tooDeep

/-- Collect the authority chain leaf→root (§5.5), resolving parents via store∪
included; structural only (no sig work). `tooDeep` past 64, `unreachable` on a
missing parent. -/
partial def collectChain (peer : Peer) (env : Envelope) (cap : Entity) :
    IO (Except ChainErr (List Entity)) := do
  let rec go (current : Entity) (depth : Nat) (acc : List Entity) :
      IO (Except ChainErr (List Entity)) := do
    if depth > 64 then pure (.error .tooDeep)
    else
      let acc := current :: acc
      match bytesField current "parent" with
      | none => pure (.ok acc.reverse)
      | some ph => match ← resolveHash peer env ph with
                   | some parent => go parent (depth + 1) acc
                   | none => pure (.error .unreachable)
  go cap 0 []

/-- §5.5a per-link granter frame: no granter field → local (multisig M3 root);
single-sig granter resolves to its identity's peer_id; unresolvable / no pubkey
→ none (hard-fail). -/
def linkGranterPeer (peer : Peer) (env : Envelope) (cap : Entity) : IO (Option String) := do
  match bytesField cap "granter" with
  | none => pure (some peer.localPeer)
  | some gh => match ← resolveHash peer env gh with
               | some g => pure (EntityCore.Identity.peerIdOf g)   -- §7.4 peer_id_of
               | none => pure none

/-- Resolve one chain entity into a `Capability.ResolvedLink` (granter frame, sig
validity over the FFI, grantee resolvability). -/
def resolveLink (peer : Peer) (env : Envelope) (cap : Entity) : IO EntityCore.Capability.ResolvedLink := do
  let granterPeer ← linkGranterPeer peer env cap
  -- §5.5 signature: signer == granter, verify against the granter identity
  let sigValid ← do
    match bytesField cap "granter" with
    | some gh => match findSignature env cap.hash, ← resolveHash peer env gh with
                 | some sgn, some granter =>
                     let signerOk := match bytesField sgn "signer" with | some s => baEq s gh | none => false
                     pure (signerOk && EntityCore.Identity.verifySignature sgn granter)
                 | _, _ => pure false
    | none => pure false
  let granteeResolvable ← do
    match bytesField cap "grantee" with
    | some gh => pure (← resolveHash peer env gh).isSome
    | none => pure false
  let isMultiSig := match field cap "granter" with | some (.map _) => true | _ => false
  pure { entity := cap, granterPeer, sigValid, granteeResolvable, isMultiSig }

/-- S-7 rev 4: a constituent's withdrawal of its own signature from a multi-granter
root: `/{local}/system/capability/withdrawals/{hex(root)}/{hex(signer's system/peer)}` —
the same hex convention as revocation markers. -/
def withdrawalPath (localPeer : String) (root signer : ByteArray) : String :=
  "/" ++ localPeer ++ "/system/capability/withdrawals/" ++ hex root ++ "/" ++ hex signer

def withdrawalExists (peer : Peer) (root signer : ByteArray) : IO Bool := do
  pure (← EntityCore.Store.getAt peer.store (withdrawalPath peer.localPeer root signer)).isSome

/-- Build the §5.5 / §3.6 root authority for the chain root: a single-granter root
resolves the granter identity → its peer_id == localPeer (single-sig); a §3.6
multi-granter root parses {signers, threshold} + resolves each signer's peer_id
(M6 local-in-quorum) and counts valid signatures over the cap content hash (M4),
with M3 structure carried as fields for the pure `multiSigRootOk` gate.

`rootPeer` is the peer the ROOT granter must derive. It defaults to the local peer;
§1.4's PD-2 presented-authority arm passes the TARGET, because the credential it
evaluates was minted there. The quorum arm is UNCHANGED and still resolves M6
against the LOCAL peer — §1.4 refuses a multi-signature root in a foreign frame
outright, and `Capability.verifyChainRootedAt` is where that lands. -/
def rootAuthorityOf (peer : Peer) (env : Envelope) (root : Entity)
    (rootPeer : String := peer.localPeer) (countWithdrawals : Bool := true) :
    IO EntityCore.Capability.RootAuthority := do
  match field root "granter" with
  | some (.map _) => do
      -- §3.6 multi-granter: parse signers + threshold, resolve each signer.
      let mg := field root "granter"
      let signersHashes : List ByteArray :=
        match mg.bind (fun g => mapGet g "signers") with
        | some (.array xs) => xs.filterMap (fun x => match x with | .bytes b => some b | _ => none)
        | _ => []
      let threshold : Nat :=
        match mg.bind (fun g => mapGet g "threshold") with | some (.uint t) => t.toNat | _ => 0
      let parentNull := (bytesField root "parent").isNone
      let sigs := findSignatures env root.hash
      let signers ← signersHashes.mapM (fun sh => do
        let p ← resolveHash peer env sh
        let isLocal := match p with
          | some pe => EntityCore.Identity.peerIdOf pe == some peer.localPeer   -- §7.4
          | none => false
        let verified := match p with
          | some pe => sigs.any (fun sgn =>
              (match bytesField sgn "signer" with | some s => baEq s sh | none => false)
              && EntityCore.Identity.verifySignature sgn pe)
          | none => false
        -- S-7 rev 4: the M4 count is over signatures that verify AND are not withdrawn
        -- (`system/capability/withdrawals/{hex(root)}/{hex(signer)}`). Case (b) asks
        -- with `countWithdrawals := false`: revoking or withdrawing from a dead root is
        -- harmless. (S-9 is not built here yet: a revoked constituent key will also not
        -- count, S-9.)
        let withdrawn ← if countWithdrawals && verified then
            withdrawalExists peer root.hash sh else pure false
        let signed := verified && !withdrawn
        pure ({ key := hex sh, isLocal, signed, verified } : EntityCore.Capability.ResolvedSigner))
      pure (.multi signers threshold parentNull)
  | _ => do
      -- single-sig: existing behavior
      let isLocal ← (do
        match bytesField root "granter" with
        | some gh => match ← resolveHash peer env gh with
                     | some g => pure (EntityCore.Identity.peerIdOf g == some rootPeer)   -- §7.4
                     | none => pure false
        | none => pure false)
      pure (.single isLocal)

/-- The marker path for a revoked hash: `/{local}/system/capability/revocations/{hex}`. -/
def revocationMarkerPath (localPeer : String) (h : ByteArray) : String :=
  "/" ++ localPeer ++ "/system/capability/revocations/" ++ hex h

def revocationMarkerExists (peer : Peer) (h : ByteArray) : IO Bool := do
  pure (← EntityCore.Store.getAt peer.store (revocationMarkerPath peer.localPeer h)).isSome

/-- Whether a canonical path lies in this peer's grow-only revocation set (S-7): the
subtree itself or anything below it — NOT a sibling that merely shares the prefix
(`…/revocationsX`). Only `revoke` writes there. -/
def inRevocationSubtree (localPeer path : String) : Bool :=
  let dir := "/" ++ localPeer ++ "/system/capability/revocations"
  path == dir || path.startsWith (dir ++ "/")

/-- The same predicate for the withdrawal set (S-7 rev 4): `…/withdrawals` and below,
never `…/withdrawalsX`. -/
def inWithdrawalSubtree (localPeer path : String) : Bool :=
  let dir := "/" ++ localPeer ++ "/system/capability/withdrawals"
  path == dir || path.startsWith (dir ++ "/")

/-- Every grow-only subtree a tree write is refused under (S-7, rev 4: "the reservation
binds every write path … and it covers `system/capability/withdrawals/`"). -/
def inGrowOnlySubtree (localPeer path : String) : Bool :=
  inRevocationSubtree localPeer path || inWithdrawalSubtree localPeer path

/-- §5.1 `is_revoked` as post-0.8.3.25 rev 3 S-7 restates it: a chain is revoked if ANY
link carries a marker — not only the presented token and the root, which is all this
checked until K-23 measured it red. A link that does not resolve is revoked (fail
closed), and so is a cycle. Markers are the sole authority; a capability's own storage
path is never read. Store read — the A-LEAN-2 boundary, kept OUT of the pure core.

Termination is by FUEL, not `partial`: `collectChain` admits at most 65 links (depth
0‥64), so 64 + 1 steps reach any root it accepts, and running out reads as revoked. -/
def isRevoked (peer : Peer) (env : Envelope) (cap : Entity) : IO Bool :=
  go (64 + 1) cap []
where
  go : Nat → Entity → List ByteArray → IO Bool
  | 0, _, _ => pure true
  | fuel + 1, current, visited => do
    if visited.any (baEq · current.hash) then return true            -- cycle
    if ← revocationMarkerExists peer current.hash then return true
    match bytesField current "parent" with
    | none => pure false                                             -- root reached
    | some ph => match ← resolveHash peer env ph with
                 | none => pure true                                 -- unresolvable link
                 | some parent => go fuel parent (current.hash :: visited)

/-- The §5.5 verdict on a collected chain, rooted at THIS peer: resolve every link
(granter frame, signature, grantee), build the root authority, sample `now` once, and
ask the pure `Capability.verifyChain`. -/
def chainVerdictOf (peer : Peer) (env : Envelope) (chain : List Entity) :
    IO EntityCore.Capability.ChainVerdict := do
  let links ← chain.mapM (resolveLink peer env)
  let auth ← match chain.getLast? with
    | some root => rootAuthorityOf peer env root
    | none => pure (.single false)
  let now ← EntityCore.Net.nowMs ()
  pure (EntityCore.Capability.verifyChain { links, rootAuthority := auth } peer.localPeer now)

/-- §5.2 request verdict (the §4.6/F20 401-vs-403 split + 400 depth + the §5.5
401 unresolvable-grantee carve-out). -/
inductive ReqVerdict | allow | authnFail | authzDeny | chainTooDeep | unresolvableGrantee
  deriving BEq

/-- §5.2 step 2, author authentication (signature over the exec) — the 401 class.
`some author-hash` when the EXECUTE's signature is the author's and verifies. Shared by
the ordinary path and §6.2's case-(b) revoke, which differ only in the chain step. -/
def authenticateExec (env : Envelope) : Option ByteArray :=
  let exec := env.root
  match findSignature env exec.hash with
  | none => none
  | some sgn =>
    let authorH := bytesField exec "author"
    let signerOk := match bytesField sgn "signer", authorH with
      | some s, some a => baEq s a | _, _ => false
    if !signerOk then none
    else match authorH, authorH.bind (includedGet env) with
    | some a, some author => if EntityCore.Identity.verifySignature sgn author then some a else none
    | _, _ => none

/-- The resolve layer: envelope → ResolvedChain → pure `Capability.verifyChain`,
plus §5.2 author authn (crypto, shell) + revocation (store, shell). -/
def verifyRequest (peer : Peer) (env : Envelope) : IO ReqVerdict := do
  let exec := env.root
  match authenticateExec env with
  | none => pure .authnFail
  | some _ =>
        let authorH := bytesField exec "author"
        -- §5.2 step 3: capability / chain — 403 class.
        match (bytesField exec "capability").bind (includedGet env) with
        | none => pure .authzDeny
        | some cap =>
          match ← collectChain peer env cap with
          | .error .tooDeep => pure .chainTooDeep         -- §4.10(b) → 400
          | .error .unreachable => pure .authzDeny        -- broken chain → 403
          | .ok chain =>
            match ← chainVerdictOf peer env chain with
            | .unresolvableGrantee => pure .unresolvableGrantee   -- §5.5 401 carve-out
            | .deny => pure .authzDeny
            | .allow =>
              -- §5.2: grantee == author, then revocation (store).
              let granteeOk := match bytesField cap "grantee", authorH with
                | some g, some a => baEq g a | _, _ => false
              if !granteeOk then pure .authzDeny
              else if ← isRevoked peer env cap then pure .authzDeny
              else pure .allow

/-- §6.2 case (b), the chain step for a `revoke` whose `capability` IS its target
(post-0.8.3.25 rev 4 S-7, "How case (b) is carried"): the target's chain verifies to
this peer by signature and root only — `Capability.verifyChainForRevoke`, with the
multi-granter count taken WITHOUT withdrawals; expiry and revocation are not checked —
and `author` is a granter of a link at or above the target: the single `granter` of the
target or of any upstream link (compared as bytes). When the target IS a multi-granter
root, `author` qualifies by being in its `signers` with a verifying signature on it —
that revoke is a WITHDRAWAL of its own signature (the handler writes it).

OUR READING (reported upstream): a constituent of a multi-granter root is a granter ONLY
for withdrawing its own signature from that root, never "a granter of a link above" a
descendant of it — a multi-granter's `granter` is a map, `bytesField` reads none, and a
root's constituents are consulted only when the target is the root itself.

`chainTooDeep` keeps §4.10(b)'s 400 (go does the same); every other failure is the 403. -/
def caseBVerdict (peer : Peer) (env : Envelope) (target : Entity) (author : ByteArray) :
    IO ReqVerdict := do
  match ← collectChain peer env target with
  | .error .tooDeep => pure .chainTooDeep
  | .error .unreachable => pure .authzDeny
  | .ok chain =>
    let links ← chain.mapM (resolveLink peer env)
    let auth ← match chain.getLast? with
      | some root => rootAuthorityOf peer env root (countWithdrawals := false)
      | none => pure (.single false)
    if !EntityCore.Capability.verifyChainForRevoke { links, rootAuthority := auth } peer.localPeer then
      return .authzDeny
    let singleGranter := chain.any (fun link => match bytesField link "granter" with
      | some g => baEq g author
      | none => false)
    -- The target is the root of a one-link chain exactly when it is a multi-granter
    -- root (M3: multi-granter is root-only).
    let constituent := match chain, auth with
      | [_], .multi signers _ _ => signers.any (fun sg => sg.key == hex author && sg.signed)
      | _, _ => false
    pure (if singleGranter || constituent then .allow else .authzDeny)

/-- Case (b)'s predicate on the target named by `params.token` (resolved from `included`,
then the store) for the EXECUTE's author. `verifyRevokeByGranter` is the wire path; this
form is what the in-process S7d table asks. -/
def granterMayRevoke (peer : Peer) (env : Envelope) (exec : Entity) : IO Bool := do
  let some author := bytesField exec "author" | return false
  let some tokenH := (entityField exec "params").bind (fun p => bytesField p "token") | return false
  let some target ← resolveHash peer env tokenH | return false
  return (← caseBVerdict peer env target author) == .allow

/-- `verify_request` for a case-(b) revoke (rev 4 S-7): authentication as the ordinary
path, then `caseBVerdict` on the presented capability — which IS the target — read from
`included` only ("shown by the chain in `included`"). -/
def verifyRevokeByGranter (peer : Peer) (env : Envelope) : IO ReqVerdict := do
  match authenticateExec env with
  | none => pure .authnFail
  | some author =>
    match (bytesField env.root "capability").bind (includedGet env) with
    | none => pure .authzDeny
    | some target => caseBVerdict peer env target author

/-- S-7 rev 4: "Case-(b) markers count against a declared per-revoker quota (past it,
429 `rate_limited`)". One holder of a delegable capability can mint links offline without
limit, and every marker it writes is permanent. Withdrawals count too, per author, across
both kinds. -/
def CASE_B_QUOTA_PER_REVOKER : Nat := 1024

/-- Take one unit of `author`'s case-(b) quota, atomically (check and increment under one
mutex step, so concurrent revokes cannot overshoot). `false` = exhausted. -/
def reserveCaseB (peer : Peer) (author : ByteArray) : IO Bool :=
  peer.caseBQuota.atomically (modifyGet fun m =>
    let k := hex author
    let n := m.getD k 0
    if n ≥ CASE_B_QUOTA_PER_REVOKER then (false, m) else (true, m.insert k (n + 1)))

/-- Give back a unit reserved for a write that did not happen (the slot was already
bound: grow-only, nothing written, nothing counted). -/
def releaseCaseB (peer : Peer) (author : ByteArray) : IO Unit :=
  peer.caseBQuota.atomically (modify fun m =>
    let k := hex author
    m.insert k ((m.getD k 0) - 1))

-- ── §6.13(b) handler-facing outbound dispatch ─────────────────────────────────

/-- Send an outbound EXECUTE through the §6.11 reentry seam.

`granterPeers` and `capabilitySignatures` are PLURAL (GUIDE-CONFORMANCE §7a.1,
0.8.2.19) so a K-of-N root can present every granter identity and every link
signature; the ordinary single-granter case is a list of one. Every member goes into
`included` because §5.5's chain walk resolves granters and signers BY HASH out of that
map — a granter left out is a link the verifier cannot reach, which fails closed and
reads as the peer refusing the credential form rather than as a carrier we truncated.

The AMBIENT arm carries no credential (`capability = none` selects it), so the EXECUTE
carries no `capability` field and the bundle carries no cap, granter or cap-signature.
It still authenticates as this peer — §5.2a's auth class is a separate question from
whether any capability covers the request. -/
def outboundDispatch (peer : Peer) (conn : Conn) (uri operation : String) (params : Entity)
    (resource : Option Value) (capability : Option Entity)
    (granterPeers capabilitySignatures : List Entity) (deadlineMs : Option Nat := none) :
    IO (Option OutboundResult) := do
  match ← conn.outbound.get with
  | none => pure none
  | some send =>
    let requestId ← conn.nextOutRequestId
    let exec := EntityCore.Wire.makeExecute requestId uri operation params
                  peer.identity.identityHash (capability.map (·.hash)) resource
    let execSig := EntityCore.Identity.signEntity peer.identity exec
    let credCarried : List (ByteArray × Entity) :=
      match capability with
      | none => []
      | some cap => (cap.hash, cap) :: (granterPeers ++ capabilitySignatures).map (fun e => (e.hash, e))
    let included := credCarried ++
                    [ (peer.identity.identityHash, peer.identity.peerEntity),
                      (execSig.hash, execSig) ]
    some <$> send { root := exec, included } deadlineMs

-- ── connect: per-operation bodies (§4.6, §4.7) ─────────────────────────────────

/-- `params[key]` as declared by the type definition: `none` when absent; `some none`
when present and NOT an array of text (structure, §4.7 step 4); else the list. -/
def textArrayField (params : Entity) (key : String) : Option (Option (List String)) :=
  match field params key with
  | none => none
  | some (.array l) =>
    some (l.foldr (fun x acc => match x, acc with
      | .text s, some r => some (s :: r)
      | _, _ => none) (some []))
  | some _ => some none

/-- §4.7 steps 3–7 for `hello` (0.8.3.5, total at 0.8.3.14). Step 1 is the
pre-admission layer's and step 2 is `connectHandler`'s; an input failing several rows
is answered by the FIRST. -/
def connectHello (peer : Peer) (conn : Conn) (exec : Entity) : IO Outcome := do
  -- (3) STATE. Parameters are NOT evaluated: no value of them makes a second hello
  -- runnable. Established → already_established; not established but a hello was
  -- already answered (half-open, or the nonce consumed by a refused authenticate)
  -- → sequence_error. Both 409.
  if ← conn.established.get then return err 409 "connection_already_established"
  if ← conn.helloDone.get then return err 409 "connection_sequence_error"
  -- (4) STRUCTURE — 400 invalid_request. §3.8's hello declaration defines the
  -- membership, at every §2.11 level (0.8.3.22): `params` absent; `protocols` absent,
  -- empty or not a text array; `peer_id`, `nonce` or `timestamp` absent or not of its
  -- type (`timestamp` is a REQUIRED primitive/uint); an optional list
  -- (`hash_formats`, `key_types`, `compression`, `encryption`) present and not a text
  -- array; a `peer_id` that does not decode as a peer-id. A peer_id that DECODES and
  -- names an unallocated key type, or a form §1.5 does not admit, is NOT structure: it
  -- is step 7. This peer authors and accepts only the floor format, so a supported
  -- non-floor hello cannot arise here (§4.5a).
  --
  -- The timestamp's VALUE is never refused — 0, far-future, any skew (§4.6, 0.8.3.22):
  -- only its presence and type are structure. Until 2026-10-02 this peer did not
  -- check it at all (absent → 200).
  let some params := entityField exec "params"
    | return err 400 "invalid_request" (some "hello: params absent")
  let protos := match textArrayField params "protocols" with | some (some l) => l | _ => []
  if protos.isEmpty then
    return err 400 "invalid_request" (some "hello: protocols absent, empty or not a text array")
  let some hashFormats := (textArrayField params "hash_formats").getD (some [])
    | return err 400 "invalid_request" (some "hello: hash_formats not a text array")
  let hashPresent := (field params "hash_formats").isSome
  let some keyTypes := (textArrayField params "key_types").getD (some [])
    | return err 400 "invalid_request" (some "hello: key_types not a text array")
  let keyPresent := (field params "key_types").isSome
  for k in ["compression", "encryption"] do
    if let some none := textArrayField params k then
      return err 400 "invalid_request" (some s!"hello: {k} not a text array")
  let some initiatorPeer := textField params "peer_id"
    | return err 400 "invalid_request" (some "hello: peer_id absent")
  if (bytesField params "nonce").isNone then
    return err 400 "invalid_request" (some "hello: nonce absent")
  if (uintField params "timestamp").isNone then
    return err 400 "invalid_request" (some "hello: timestamp absent or not an unsigned integer")
  -- "Does not decode" is §7.4 decode_peer_id only — not Base58, a malformed varint, an
  -- empty digest. A wrong digest length DECODES and is step 7 (post-0.8.3.24 rev 1, X-6;
  -- until 2026-10-05 it was refused here, invalid_request), as is an unallocated hash_type.
  let some (initiatorKeyType, _, _) := EntityCore.Identity.peerIdDecodes initiatorPeer
    | return err 400 "invalid_request" (some "hello: peer_id does not decode")
  -- (5) `protocols` — §8.4's identifiers; every other hello field is defined by the
  -- protocol version, so it is evaluated only once a version is shared.
  if !protos.contains "entity-core/1.0" then return err 400 "incompatible_protocol"
  -- (6) `hash_formats` — absent defaults to the floor (§4.5). An unknown identifier
  -- in the offer is not a refusal; only an empty intersection is.
  if hashPresent && !hashFormats.contains "ecfv1-sha256" then return err 400 "incompatible_hash_format"
  -- (7) key types: the key type the hello's peer_id encodes (§4.5 mutual
  -- verifiability, the direction that is NOT the array), and the `key_types`
  -- accept-set, which must hold our own. A peer_id's code is its key_type AND its
  -- hash_type (0.8.3.16): an unallocated hash_type is refused here, not at step 4. And
  -- a peer_id in a form §1.5 does not admit — the SHA-256 form of an Ed25519 key — is a
  -- key-type fact refused here with the same code (§1.5 one form, 0.8.3.21) — a wrong
  -- digest length included (X-6). TWO tests, and the first is the IMPLEMENTED set, not
  -- `is_canonical_peer_id`: a declared-form `0xFE` id IS canonical (X-5, §1.5 *Where this
  -- binds*), and this peer, which implements Ed25519 only, must still refuse it here.
  if initiatorKeyType != 1 || !EntityCore.PeerId.isCanonicalPeerId initiatorPeer then
    return err 400 "unsupported_key_type"
  if keyPresent && !keyTypes.contains "ed25519" then return err 400 "unsupported_key_type"
  conn.helloPeerId.set (some initiatorPeer)
  let nonce ← EntityCore.Net.randomBytes 32
  conn.issuedNonce.set (some nonce)
  conn.helloDone.set true
  let now ← EntityCore.Net.nowMs ()
  -- Authored at the floor format `0x00` (§4.7, 0.8.3.14): `make` hashes ECFv1-SHA-256.
  pure (ok (make "system/protocol/connect/hello"
    (.map [(.text "peer_id", .text peer.localPeer),
           (.text "nonce", .bytes nonce),
           (.text "protocols", .array [.text "entity-core/1.0"]),
           (.text "timestamp", .uint now),
           (.text "hash_formats", .array [.text "ecfv1-sha256"]),
           (.text "key_types", .array [.text "ed25519"])])))

/-- §4.7 steps 3 and 4 for `authenticate`, then §4.6's proof-of-possession steps 0–3
in §4.6's order (0.8.3.14). -/
def connectAuthenticate (peer : Peer) (conn : Conn) (exec : Entity)
    (included : List (ByteArray × Entity)) : IO Outcome := do
  -- (3) STATE: authenticate's state is its nonce. Established (a replay — RT-6, §4.6
  -- 0.8.1), pre-hello, or the nonce already consumed → 401 invalid_nonce, before §4.6
  -- step 0, whatever the params carry.
  if ← conn.established.get then return err 401 "invalid_nonce"
  let some issued ← conn.issuedNonce.get | return err 401 "invalid_nonce"
  -- Every admitted authenticate holding a live nonce CONSUMES it, accepted or refused
  -- at any later step (§4.6 Hardening, 0.8.3.14): one proof attempt per issued
  -- challenge. A connection whose nonce is consumed without establishing is dead to
  -- the handshake (a later hello is 409 sequence_error: `helloDone` stays set).
  conn.issuedNonce.set none
  -- (4) STRUCTURE — every declared field of the authenticate type definition present
  -- and of its type; a peer_id that does not decode.
  let some auth := entityField exec "params"
    | return err 400 "invalid_request" (some "authenticate: params absent")
  let some claimedPeer := textField auth "peer_id"
    | return err 400 "invalid_request" (some "authenticate: peer_id absent")
  let some echoed := bytesField auth "nonce"
    | return err 400 "invalid_request" (some "authenticate: nonce absent")
  let some publicKey := bytesField auth "public_key"
    | return err 400 "invalid_request" (some "authenticate: public_key absent")
  let some keyType := textField auth "key_type"
    | return err 400 "invalid_request" (some "authenticate: key_type absent")
  let some (pidKeyType, _, _) := EntityCore.Identity.peerIdDecodes claimedPeer
    | return err 400 "invalid_request" (some "authenticate: peer_id does not decode")
  -- §4.6 step 0: key-type support, before identity binding — the field, a non-32-byte
  -- key (the Hardening block's one rejection path for a malformed key), and the
  -- claimed peer_id's leading key_type varint (AGILITY-UNKNOWN-1's 0xFD case).
  if keyType != "ed25519" || publicKey.size != 32 || pidKeyType != 1 then
    return err 400 "unsupported_key_type"
  -- §4.6 step 1: nonce-echo (the mismatch arm; the no-live-nonce arm was state).
  if !baEq echoed issued then return err 401 "invalid_nonce"
  -- §4.6 step 2: proof of possession.
  let sigOk := match findSignature { root := auth, included } auth.hash with
    | some sgn => match bytesField sgn "signature" with
                  | some sb => EntityCore.Crypto.ed25519Verify publicKey auth.hash sb
                  | none => false
    | none => false
  if !sigOk then return err 401 "authentication_failed"
  -- §4.6 step 3's place: a peer_id whose hash_type is unallocated (0.8.3.16), or
  -- allocated but not its key_type's canonical one (§1.5 one form, 0.8.3.21), or of the
  -- wrong digest length (it decodes since post-0.8.3.24 rev 1 X-6; until 2026-10-05 it was
  -- step 4's invalid_request), is a
  -- key-type fact refused 400 unsupported_key_type AFTER the signature — so an unsigned
  -- authenticate carrying it is 401 authentication_failed above — never 401
  -- identity_mismatch, never 200.
  if !EntityCore.PeerId.isCanonicalPeerId claimedPeer then return err 400 "unsupported_key_type"
  -- §4.6 step 3: identity binding, derived and compared in the one form.
  if !EntityCore.Identity.bindsPeerId claimedPeer publicKey then return err 401 "identity_mismatch"
  -- hello vs authenticate: one form per identity, so this is byte equality. The stored
  -- remote id is the presented one, which is canonical by construction — there is no
  -- canonicalize-on-acceptance any more (0.8.3.21).
  let helloOk := match ← conn.helloPeerId.get with
    | none => true
    | some h => h == claimedPeer
  if !helloOk then return err 401 "identity_mismatch"
  let remotePeer := EntityCore.Identity.peerEntityOfPubkey publicKey
  let grants ← deriveSeedGrants peer remotePeer claimedPeer
  let (token, sgn) ← mintToken peer remotePeer.hash none grants
  conn.established.set true
  let grantResult := make "system/capability/grant" (.map [(.text "token", .bytes token.hash)])
  pure (ok grantResult [ (token.hash, token),
                         (peer.identity.identityHash, peer.identity.peerEntity),
                         (sgn.hash, sgn) ])

-- ── connect handler (§4.1, §4.6, §4.7) ──────────────────────────────────────────

def connectHandler (peer : Peer) (conn : Conn) (exec : Entity)
    (included : List (ByteArray × Entity)) : IO Outcome := do
  match textField exec "operation" with
  | some "hello" => connectHello peer conn exec
  | some "authenticate" => connectAuthenticate peer conn exec included
  -- §4.7 step 4: an operation name absent or not a text string is STRUCTURE. It
  -- cannot be step 2 — there is no well-formed name to be unimplemented.
  | none | some "" => pure (err 400 "invalid_request" (some "connect: operation absent or not text"))
  -- §4.7 step 2 (0.8.3.10, §3.3's 501 row): a well-formed connect operation this peer
  -- does not implement is 501 unsupported_operation IN ANY STATE, before state is
  -- consulted. It exists in no state, so it is not out of order; and it is not
  -- malformed, so the 400 this arm answered until 0.8.3.14 named a remedy a
  -- well-formed call does not have. That includes `ping`: this peer implements no
  -- keepalive, and a 501 to a ping is an answer, not a miss (NETWORK 1.14, F90).
  | some other => pure (err 501 "unsupported_operation" (some s!"connect: {other}"))

-- ── tree handler (§6.3) ───────────────────────────────────────────────────────

def resourceTarget (exec : Entity) : Option String :=
  match field exec "resource" with
  | some r => match mapGet r "targets" with
              | some (.array (.text t :: _)) => some t | _ => none
  | none => none

/-- §1.4/§5.4 path validation before canonicalize. -/
def pathFlexOk (target : String) : Bool :=
  if target.toList.contains (Char.ofNat 0) then false
  else
    let segs0 := target.splitOn "/"
    let res : Bool × List String :=
      if target.startsWith "/" then
        match segs0 with
        | "" :: first :: _ => (EntityCore.Capability.isPeerId first
                                 && !EntityCore.Capability.nonCanonicalPeerSegment target, segs0.drop 1)
        | _ => (false, segs0)
      else (true, segs0)
    if !res.1 then false
    else
      let body := match res.2.reverse with | "" :: rest => rest.reverse | _ => res.2
      body.all (fun s => s != "" && s != "." && s != "..")

def isDeletionMarker (peer : Peer) (h : ByteArray) : IO Bool := do
  match ← EntityCore.Store.getByHash peer.store h with
  | some e => pure (e.typ == "system/deletion-marker")
  | none => pure false

/-- One-level listing under `pfx` (§3.9): (segment, bound hash?, hasChildren). -/
def treeListing (snapshot : List (String × ByteArray)) (pfx0 : String) :
    List (String × Option ByteArray × Bool) :=
  let pfx := if pfx0.endsWith "/" then pfx0 else pfx0 ++ "/"
  let plen := pfx.length
  -- accumulate per child-segment: (boundHash?, deeper)
  let upd (acc : List (String × Option ByteArray × Bool)) (seg : String)
      (h : Option ByteArray) (deeper : Bool) : List (String × Option ByteArray × Bool) :=
    match acc.find? (·.1 == seg) with
    | some (_, h0, d0) =>
        let h' := match h with | some _ => h | none => h0
        (seg, h', d0 || deeper) :: acc.filter (·.1 != seg)
    | none => (seg, h, deeper) :: acc
  let folded := snapshot.foldl (fun acc (path, hash) =>
    if path.length > plen && path.startsWith pfx then
      let rest := (path.drop plen).toString
      match rest.splitOn "/" with
      | [seg] => upd acc seg (some hash) false           -- direct child, bound
      | seg :: _ => upd acc seg none true                -- deeper child path
      | [] => acc
    else acc) []
  folded.toArray.qsort (fun a b => a.1 < b.1) |>.toList

/-- What the handler needs from the dispatch chain, CARRIED rather than recomputed
(§6.3, 0.8.2.23). The dispatch-level check already resolved both; recomputing invites
the two to drift, and §6.8 is explicit that the authority is selected by who named
the path. `pattern` is the OWNING handler's pattern — for the tree handler owner and
runner coincide, so the distinction is not observable on the wire here, but the field
is named for the owner because that is the reading. -/
structure DispatchCtx where
  exec : Entity
  /-- The caller's verified capability; `none` on an internal/bootstrap call. -/
  callerCap : Option Entity
  pattern : String
  /-- The request's `included` bundle — where a signature's `signer` may be resolved
  when a `tree:put` binds at a §3.5 signature slot (S-10). Empty on an internal call. -/
  included : List (ByteArray × Entity) := []

/-- §6.3's `serve_bound` (0.8.3.2): the CEILING of §6.8 row 1 — how far a caller may
DIRECT this handler. The handler entity's `max_scope` when declared, otherwise the
handler's own grant's `grants`. A BOUND, never an authority: it is only ever the
ceiling half of `check_caller_path`, and nothing authorizes on it alone.

`none` means the handler has NO own grant — §6.8 makes that a refusal (R-d), never
"no ceiling". The pattern may arrive ABSOLUTE (§6.6's tree walk answers store keys)
and is stripped first: without the strip a declared `max_scope` is silently skipped
and the own grant answers instead, so the bound "works" for the wrong reason (go
vanguard, plant A3). -/
def serveBound (peer : Peer) (pattern : String) : IO (Option (List Value)) := do
  let pfx := "/" ++ peer.localPeer ++ "/"
  let rel := if pattern.startsWith pfx then (pattern.drop pfx.length).toString else pattern
  let declared ← do
    match ← EntityCore.Store.getAt peer.store (pfx ++ rel) with
    | some h => match field h "max_scope" with
                | some (.array l) => pure (some l)
                | _ => pure none
    | none => pure none
  match declared with
  | some l => pure (some l)
  | none =>
    match ← EntityCore.Store.getAt peer.store (EntityCore.Capability.grantPathFor peer.localPeer rel) with
    | some g => match field g "grants" with
                | some (.array l) => pure (some l)
                | _ => pure none
    | none => pure none

/-- §6.8 ROW 1 at a tree access: `check_caller_path` (§6.3, 0.8.3.1/.2) against the
verified caller capability AND this handler's serve bound (R-a of
SWEEP-RECIPE-0.8.2.31-to-0.8.3.13). Every tree `get`, `put` and listing entry goes
through here; no single-authority `checkPathPermission` call remains at a row-1 site.

A context with NO capability is §6.8's peer-root row ("A peer-root dispatch → no
check") — the bootstrap/internal path — and stays unchecked: that is not row 1. A
handler with no serve bound (no own grant) answers DENY: "never absent" is a refusal,
never "unbounded". -/
def callerPathAllowed (peer : Peer) (ctx : DispatchCtx) (operation path : String) : IO Bool := do
  match ctx.callerCap with
  | none => pure true
  | some cap =>
    match ← serveBound peer ctx.pattern with
    | none => pure false
    | some bound =>
      pure (EntityCore.Capability.checkCallerPath peer.localPeer operation path cap bound ctx.pattern)

/-- The request's OWN `resource.exclude` (§5.4, 0.8.3.1), read raw from the EXECUTE. -/
def callerExcludes (exec : Entity) : List String :=
  match field exec "resource" with
  | some r => match mapGet r "exclude" with
              | some a => EntityCore.Capability.textList a
              | none => []
  | none => []

/-- `is_covered_by` against the request's own excludes, local frame. The caller arm is
fail-OPEN on an unmatchable pattern (0.8.2.21): `canonSegs` answers the sentinel,
`matchesSegNM` answers false, and the path survives — the same primitives
`effectiveTargets` uses, so the asymmetry is inherited rather than restated. -/
def coveredByCallerExclude (localPeer path : String) (excl : List String) : Bool :=
  let cp := EntityCore.Capability.canonSegs localPeer path
  excl.any (fun x => EntityCore.Capability.matchesSegNM cp (EntityCore.Capability.canonSegs localPeer x))

/-- §6.3's per-entry listing check for one child segment (0.8.2.21/.22; 0.8.3.1).

A listing is an EXPANSION of a prefix, so §5.4 (0.8.3.1) binds it: "a path the
request's own `resource.exclude` covers (`is_covered_by`) MUST NOT be acted on" — the
entry is OMITTED, no code added, whether or not there is a capability. Then the entry
is checked under row 1, `check_caller_path`, never one `check_path_permission`. -/
def entryVisible (peer : Peer) (ctx : DispatchCtx) (dir segment : String) : IO Bool := do
  let child := (if dir.isEmpty || dir.endsWith "/" then dir else dir ++ "/") ++ segment
  if coveredByCallerExclude peer.localPeer child (callerExcludes ctx.exec) then pure false
  else callerPathAllowed peer ctx "get" child

/-- Render a directory listing, FILTERED per §6.3 (0.8.2.21/.22).

"When any handler returns a multi-entry result whose entries are tree paths, each
entry MUST be individually checked using `check_path_permission`. Entries for which
`check_path_permission` returns DENY MUST be omitted. The result's `count` field MUST
reflect the filtered entry count, not the source tree's total count."

This is the read path at its highest volume and it is why 0.8.2.21 refused to carve
reads out of the caller-specified-path rule: an unfiltered listing discloses the
EXISTENCE of every binding under a prefix to a caller whose capability covers none of
them, and a `count` still reporting the source total is that same disclosure in one
field.

The DIRECTORY itself is deliberately NOT checked — §6.3 makes each ENTRY the subject,
and testing the prefix would deny a listing to a caller whose grant covers children
but not the node above them, which is the ordinary shape of a narrowed grant. -/
def buildListing (peer : Peer) (ctx : DispatchCtx) (path : String) : IO Outcome := do
  let snap ← EntityCore.Store.treeSnapshot peer.store
  let entries0 := treeListing snap path
  -- filter deletion-marker-bound leaves (CORE-TREE-DELETE-1)
  let entries1 ← entries0.filterM (fun (_, hash, hasChildren) => do
    match hash with
    | some h => if !hasChildren && (← isDeletionMarker peer h) then pure false else pure true
    | none => pure true)
  let entries ← entries1.filterM (fun (seg, _, _) => entryVisible peer ctx path seg)
  let entryMap := entries.map (fun (seg, hash, hasChildren) =>
    (Value.text seg,
     toCbor (make "system/tree/listing-entry"
       (.map ((.text "has_children", .bool hasChildren) ::
              (match hash with | some h => [(.text "hash", .bytes h)] | none => []))))))
  pure (ok (make "system/tree/listing"
    (.map [(.text "path", .text path),
           (.text "entries", .map entryMap),
           (.text "count", .uint (UInt64.ofNat entries.length)),
           (.text "offset", .uint 0)])))

/-- Digest byte length for a `content_hash_format` code per the §1.2 seed table,
or `none` when this peer cannot VERIFY that code. The total wire length is this
plus the varint prefix, which is not a constant of the code (§7.3): codes ≥ 0x80
occupy more than one byte. This peer computes SHA-256 only. -/
def hashDigestLen : Nat → Option Nat
  | 0x00 => some 32
  | _    => none

/-- §6.3's `put` admission ladder (normative, 0.8.2.11).

`put` is a RECEIPT path: the submitter authors the entity, the peer validates
what it received (§1.8 item 1) and MUST NOT author a submitted entity's
`content_hash` on the submitter's behalf. Two ordered steps:

1. STRUCTURE — a map carrying a non-empty text `type`, a PRESENT `data` (any
   CBOR value; null is a legal payload), and a `content_hash` that is a
   well-formed `system/hash` whose total byte length matches its format code
   (§1.2). Any failure → 400 `invalid_request`. A well-formed hash naming a
   format code this peer cannot verify is the separate §1.2 ingest-dispatch case
   → 400 `unsupported_content_hash_format`.
2. HASH — carried `content_hash` vs `content_hash({type, data})`. Disagreement →
   400 `hash_mismatch`.

Step 1 strictly precedes step 2 as a DATA DEPENDENCY, not a choice: step 2's
inputs are exactly what step 1 establishes, so a submission that is both
malformed and mis-hashed is step 1's and answers `invalid_request`.

Structural admission is not semantic validation: `data` is never checked against
the type named by `type`. -/
def admitPut (v : Value) : Except Outcome Entity :=
  let refuse (code msg : String) : Except Outcome Entity :=
    .error (err 400 code (some msg))
  match v with
  | .map _ =>
    match mapGet v "type" with
    | some (.text typ) =>
      if typ.isEmpty then
        refuse "invalid_request" "put: entity.type absent, empty or not a text string"
      else match mapGet v "data" with
      | none => refuse "invalid_request" "put: entity.data absent"
      | some dataV => match mapGet v "content_hash" with
        | some (.bytes carried) =>
          match EntityCore.Codec.Varint.varintDecode carried with
          | none => refuse "invalid_request" "put: entity.content_hash is not a well-formed system/hash"
          | some (code, n) => match hashDigestLen code with
            -- §1.2 / §4.7 row 5 — well-formed, but this peer cannot interpret
            -- it. NOT invalid_request: the shape is fine, the algorithm is what
            -- we lack.
            | none => .error (err 400 "unsupported_content_hash_format"
                                (some "put: unsupported content_hash_format"))
            | some digestLen =>
              if carried.size != n + digestLen then
                refuse "invalid_request" "put: content_hash length does not match its format code"
              else if baEq carried (EntityCore.ContentHash.contentHash code typ dataV) then
                -- The carried hash IS the entity's address; recomputing it into
                -- the store would be the authoring arm §6.3 forbids.
                .ok { typ, data := dataV, hash := carried }
              else
                refuse "hash_mismatch" "put: content_hash does not match content_hash({type, data})"
        | _ => refuse "invalid_request" "put: entity.content_hash absent or not a byte string"
    | _ => refuse "invalid_request" "put: entity.type absent, empty or not a text string"
  | _ => refuse "invalid_request" "put: entity is not a map"

/-- Is a resource target a §5.4 PATTERN rather than a concrete path? A
resource-requiring operation takes a concrete path (0.8.2.20); a trailing `/` is a
LISTING request rather than a pattern, so only a `*` makes it one. -/
def isPatternPath (t : String) : Bool := t.toList.contains '*'

/-- `get` (§6.3). §3.3's ladder runs on the EFFECTIVE list (0.8.2.20), never on
`resource.targets`: a handler that counts the effective list and then indexes
`targets[0]` has implemented the arithmetic completely and is still reading a path no
authorization covered. -/
def treeGet (peer : Peer) (ctx : DispatchCtx) : IO Outcome := do
  let (eff, hadResource) := EntityCore.Capability.effectiveTargets peer.localPeer ctx.exec
  match eff with
  | [] =>
    if !hadResource then
      -- THE TWO EMPTIES ARE DISTINCT HERE, AND THE OPERATION'S OWN SPECIFICATION IS
      -- WHAT SAYS SO. §3.3's "an empty effective list IS the absent case" is scoped
      -- "for an operation that REQUIRES a resource" (0.8.2.24, N7); `get` does not.
      -- For a resource-OPTIONAL operation 0.8.2.25 (N10) decides the
      -- present-but-empty case by whether the absent case is WIDER than the request
      -- — BROAD-RESULT refuses it, OPTIONAL-FILTER answers it empty — and requires
      -- the operation to declare which it is. EXTENSION-TREE §2.2a (v4.11) is that
      -- declaration: `get` is resource-OPTIONAL and BROAD-RESULT, absent-case answer
      -- "the root listing", self-excluded case "400 path_required". Both arms are
      -- pinned by text and neither is this peer's choice.
      buildListing peer ctx ("/" ++ peer.localPeer ++ "/")
    else
      -- The self-excluded request: `resource` PRESENT, every target carved out by
      -- the caller's OWN exclude. Serving it the absent case "answers a request for
      -- one excluded path with a listing of the tree" (EXTENSION-TREE §2.2a) — the
      -- root listing is wider than what was asked for, which is what BROAD-RESULT
      -- means.
      pure (err 400 "path_required" (some "tree: effective target list is empty"))
  | [target] =>
    if !pathFlexOk target then pure (err 400 "invalid_path" (some target))
    else if target == "" || target.endsWith "/" then
      buildListing peer ctx (canonPath peer.localPeer target)
    else if isPatternPath target then
      pure (err 400 "malformed_resource" (some target))
    else do
      let path := canonPath peer.localPeer target
      -- §6.3: the handler MUST verify the CALLER's capability covers the path it is
      -- about to read. Not a secondary check — the dispatch-level check never saw
      -- this path if the caller excluded it.
      if !(← callerPathAllowed peer ctx "get" path) then
        pure (err 403 "capability_denied" (some path))
      else
      match ← EntityCore.Store.getAt peer.store path with
      | some e =>
        let mode := (entityField ctx.exec "params").bind (fun p => textField p "mode")
        if mode == some "hash" then pure (ok (make "system/hash" (.bytes e.hash)))
        else pure (ok e)
      | none => pure (err 404 "not_found" (some path))
  | _ => pure (err 400 "ambiguous_resource" (some "tree: more than one effective target"))

/-- `put` (§6.3). The same ladder as `treeGet`, with the two empties COLLAPSED rather
than split: EXTENSION-TREE §2.2a (v4.11) declares `put` resource-REQUIRED, so §3.3's
"an empty effective list IS the absent case" applies in its unscoped form and both
empties answer `path_required`. Same table `get`'s branch cites, read one row down —
the field is per-operation and neither answer is derivable from the handler's source.

NOTE THE CODE CHANGE 0.8.2.20 FORCED: this answered `ambiguous_resource` for a MISSING
target, which 0.8.2.20 names as the exact inversion it forbids. The remedies differ —
*supply a resource* is not *disambiguate your request* — and the code is what selects
between them. -/
def treePut (peer : Peer) (ctx : DispatchCtx) : IO Outcome := do
  -- `hadResource` is deliberately not consulted: both empties collapse here.
  let (eff, _) := EntityCore.Capability.effectiveTargets peer.localPeer ctx.exec
  match eff with
  | [] => pure (err 400 "path_required" (some "tree: put requires a resource target"))
  | [target] =>
    if !pathFlexOk target then pure (err 400 "invalid_path" (some target))
    else if isPatternPath target then
      pure (err 400 "malformed_resource" (some target))
    else do
      let path := canonPath peer.localPeer target
      if !(← callerPathAllowed peer ctx "put" path) then
        pure (err 403 "capability_denied" (some path))
      -- S-7: the revocation set is grow-only and written only by `revoke`, so a tree
      -- put there — bind, overwrite or delete — is refused for every caller. Rev 4: the
      -- reservation covers `system/capability/withdrawals/` too.
      else if inGrowOnlySubtree peer.localPeer path then
        pure (err 403 "permission_denied" (some "tree: the revocation and withdrawal sets are written only by revoke"))
      else do
      let params := entityField ctx.exec "params"
      let entity := params.bind (fun p => field p "entity")
      let expected := params.bind (fun p => bytesField p "expected_hash")
      let current ← EntityCore.Store.hashAt peer.store path
      let zero33 := ByteArray.mk (List.replicate 33 (0 : UInt8)).toArray
      let casOk := match expected with
        | none => true
        | some h => if baEq h zero33 then current.isNone
                    else match current with | some c => baEq c h | none => false
      if !casOk then pure (err 409 "hash_mismatch" (some path))
      else match entity with
           | some raw => match admitPut raw with
             | .error refusal => pure refusal
             -- post-0.8.3.25 rev 4, S-10: at a §3.5 signature slot the store binds only a
             -- signature that verifies for that slot's signer and target, and never
             -- displaces a verified one. The refusal is 403 permission_denied (arch).
             | .ok e => do
               if ← EntityCore.Store.bindChecked peer.store path e (ctx.included.map (·.2)) then
                 pure (ok (make "system/hash" (.bytes e.hash)))
               else
                 pure (err 403 "permission_denied"
                   (some "tree: a signature slot binds only a signature that verifies for its signer and target, and never displaces a verified one"))
           | none => pure (err 400 "unexpected_params" (some "put: missing entity"))
  | _ => pure (err 400 "ambiguous_resource" (some "tree: more than one effective target"))

/-- RESOLVE THE OPERATION FIRST; only then run the §3.3 ladder. A peer that validates
the resource first answers a RESOURCE fault for every unknown operation. This handler
already keyed its no-resource arms to a specific operation rather than to `_`, so the
ordering was correct before this change and is now structural: the ladder lives inside
the per-operation functions and is unreachable from the unknown-operation arm. -/
def treeHandler (peer : Peer) (ctx : DispatchCtx) : IO Outcome := do
  match (textField ctx.exec "operation").getD "" with
  | "get" => treeGet peer ctx
  | "put" => treePut peer ctx
  | other => pure (err 501 "unsupported_operation" (some s!"tree: {other}"))

-- ── capability handler (§6.2) ─────────────────────────────────────────────────

def isZeroHash (h : ByteArray) : Bool := h.data.all (· == 0)

def reqGrantsOf (params : Option Entity) : List Value :=
  match params.bind (fun p => field p "grants") with | some (.array l) => l | _ => []

/-- Q-R R3 (2026-10-03): `configure`, `request` and `delegate` carry a `grants` ARRAY.
Absent, or present and not an array, is `400 invalid_request` — `reqGrantsOf` read
either as `[]` and an EMPTY token was minted (or an empty policy stored) until today.
`none` = the member is an array. -/
def grantsArrayRefusal (params : Option Entity) : Option Outcome :=
  match params.bind (fun p => field p "grants") with
  | some (.array _) => none
  | none => some (err 400 "invalid_request" (some "grants: absent"))
  | some _ => some (err 400 "invalid_request" (some "grants: not an array"))

/-- §5.6: `request.ttl_ms` is a DURATION term. Absent (or non-uint) => no term. -/
def reqTtlOf (params : Option Entity) : Option UInt64 :=
  params.bind (fun p => uintField p "ttl_ms")

/-- §3.6 rule 1 at mint — `configure`, `request` and `delegate` (0.8.3.21): a `peers`
value, in `include` or `exclude`, that is neither `*` nor a peer-id is refused — `400
invalid_request` when it does not decode as a peer-id (or is not a text string at all),
`400 unsupported_key_type` when it decodes in a form §1.5 does not admit. Stored policy
and minted capabilities therefore carry only peer-ids. `none` = nothing to refuse. -/
def mintPeersRefusal (grants : List Value) : Option Outcome :=
  grants.findSome? (fun g =>
    -- Q-R R1: a present null `peers` is ABSENT (§1, optional field) — nothing to refuse.
    match EntityCore.Capability.optField (mapGet g "peers") with
    | none => none
    | some pv@(.map _) => ["include", "exclude"].findSome? (fun side =>
      match mapGet pv side with
      | some (.array vs) => vs.findSome? (fun v =>
        match v with
        | .text "*" => none
        | .text t =>
          if EntityCore.PeerId.isCanonicalPeerId t then none
          else if (EntityCore.PeerId.parsePeerId t).isSome then
            some (err 400 "unsupported_key_type" (some s!"peers: {t}"))
          else some (err 400 "invalid_request" (some s!"peers: {t}"))
        | _ => some (err 400 "invalid_request" (some "peers: not a text value")))
      -- A side present and NOT an array (cohort reconciliation R3, 2026-10-02): it was
      -- accepted, and the minted grant then read unreadable at every dispatch.
      | some .null => if side == "exclude" then none
                      else some (err 400 "invalid_request" (some s!"peers.{side}: not an array"))
      | some _ => some (err 400 "invalid_request" (some s!"peers.{side}: not an array"))
      | none => none)
    -- `peers` present and not a map: no side of it can be read (R3's neighbour).
    | some _ => some (err 400 "invalid_request" (some "peers: not a map")))

/-- P-2 of the post-0.8.3.23 proposal (rev 1), §3.6 rule 1 as drafted: `configure`,
`request` and `delegate` refuse a requested grant ANY of whose dimensions is unreadable
(§5.2 `scope_readable` — not a map · `include` not an array · `exclude` present, not
null, not an array · a non-text element · a `peers` element neither `*` nor a DECODING
peer-id), or whose `constraints`/`allowances` is present, not null and not a map:
`400 invalid_request`, BEFORE the subset bound, so `403 scope_exceeds_authority` is only
real excess. A `peers` element that decodes but is not canonical is NOT this refusal; it
is `mintPeersRefusal`'s `400 unsupported_key_type`, asked next. An ABSENT (or null)
`peers` takes its default and is readable; an absent or null REQUIRED dimension
(`handlers`/`resources`/`operations`) is unreadable (Q-R R1/R2, 2026-10-03 — it was read
as an empty scope and minted). `none` = nothing to refuse. -/
def mintReadabilityRefusal (grants : List Value) : Option Outcome :=
  grants.findSome? (fun g =>
    -- Q-R R3: a grant element that is not a map has no readable dimension.
    if !(match g with | .map _ => true | _ => false) then
      some (err 400 "invalid_request" (some "grant: not a map"))
    else
    -- Q-R R1/R2 (2026-10-03): `dimReadable` — a REQUIRED dimension missing or null is
    -- unreadable (a missing one was read as an empty scope and MINTED until today); the
    -- optional `peers` absent or null is absent and takes its default.
    let dimBad := ["handlers", "resources", "operations", "peers"].findSome? (fun d =>
      if !EntityCore.Capability.dimReadable g d then some d
      else match EntityCore.Capability.optField (mapGet g d) with
      | none => none
      | some sv =>
        if d == "peers" then
          let elems : List Value := (match mapGet sv "include" with | some (.array xs) => xs | _ => [])
            ++ (match mapGet sv "exclude" with | some (.array xs) => xs | _ => [])
          if elems.all (fun e => match e with
              | .text "*" => true
              | .text t => (EntityCore.PeerId.parsePeerId t).isSome
              | _ => false) then none else some d
        else none)
    match dimBad with
    | some d => some (err 400 "invalid_request" (some s!"grant: {d} scope is unreadable"))
    | none => ["constraints", "allowances"].findSome? (fun k =>
        match mapGet g k with
        | none => none
        | some .null => none
        | some (.map _) => none
        | some _ => some (err 400 "invalid_request" (some s!"grant: {k} is not a map"))))

/-- The one mint path of `request` and `delegate`. §3.6 rule 1's `peers` refusal sits
here, BEFORE the subset check: a minted capability carries only peer-ids (0.8.3.21). -/
def mintBounded (peer : Peer) (callerCap : Option Entity) (reqGrants : List Value)
    (reqTtlMs : Option UInt64) (granteeHash : ByteArray) (parent : Option ByteArray) : IO Outcome := do
  if let some refusal := mintReadabilityRefusal reqGrants then return refusal
  if let some refusal := mintPeersRefusal reqGrants then return refusal
  let bounded := match callerCap with
    | none => false
    | some cap =>
        let parentGrants := EntityCore.Capability.grantsOfToken cap
        reqGrants.all (fun cg =>
          let c := EntityCore.Capability.parseGrant cg
          parentGrants.any (fun pg =>
            EntityCore.Capability.grantSubset peer.localPeer peer.localPeer peer.localPeer c pg))
  if !bounded then pure (err 403 "scope_exceeds_authority")
  else do
    -- §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE
    -- and convert the duration terms against that same instant.
    --
    -- Not an authorization decision: an over-long ttl_ms from a bounded caller
    -- MINTS a clamped token at 200 -- "rejecting it is non-conformant" (§5.6).
    let createdAt ← EntityCore.Net.nowMs ()
    let parentExpiry ← (match parent with
      | none => pure none
      | some ph => do
          match ← EntityCore.Store.getByHash peer.store ph with
          | some pe => pure (uintField pe "expires_at")
          | none => pure none)
    let callerExpiry := callerCap.bind (fun c => uintField c "expires_at")
    let reqExpiry := (reqTtlMs.bind (fun t => EntityCore.Capability.addTtl createdAt t))
    let expiresAt := EntityCore.Capability.minDefined [parentExpiry, callerExpiry, reqExpiry]
    let (token, sgn) := mintTokenAt peer createdAt granteeHash parent expiresAt reqGrants
    pure (ok (make "system/capability/grant" (.map [(.text "token", .bytes token.hash)]))
             [(token.hash, token), (peer.identity.identityHash, peer.identity.peerEntity), (sgn.hash, sgn)])

/-- `configure`'s `peer_pattern`, classified in §6.2's ONE ORDER (post-0.8.3.24 proposal
rev 1, X-7 — the first that applies decides):
  1. the literal `default` → the default entry;
  2. `is_canonical_peer_id(p)` → the Base58 form (a declared-form `0xFE` id included, X-5);
  3. non-empty and every character a lowercase hex digit → the hex form if it is `00`
     followed by 64 hex digits (X-1: the identity hash is a FLOOR hash on every home,
     §4.5a item 1a — 66 characters whatever the active format), else `400 invalid_request`;
  4. `decode_peer_id(p)` (§7.4) decodes → `400 unsupported_key_type`;
  5. anything else → `400 invalid_request`.
`is_peer_id`'s 46-character path-segment floor is NOT asked (it was, ahead of step 4, until
2026-10-05: a 44-character `Base58(01 00 ‖ 31 B)` answered `invalid_request` here and
`unsupported_key_type` in `peers`). Until 2026-10-05 the hex test was "66 lowercase hex"
with no `00`, and it came first, so a 98-char hex string with no `0` fell to the Base58 arm.
`invalid_peer_pattern` is defined in no spec and is never emitted. `none` = ok. -/
def isLowerHex (c : Char) : Bool := (c ≥ '0' && c ≤ '9') || (c ≥ 'a' && c ≤ 'f')

def peerPatternRefusal (pp : String) : Option Outcome :=
  let refuse := some (err 400 "invalid_request" (some s!"peer_pattern: not one of the three forms: {pp}"))
  if pp == "default" then none                                              -- (1)
  else if EntityCore.PeerId.isCanonicalPeerId pp then none                  -- (2)
  else if !pp.isEmpty && pp.toList.all isLowerHex then                      -- (3)
    if pp.length == 66 && pp.startsWith "00" then none else refuse
  else if (EntityCore.PeerId.parsePeerId pp).isSome then                    -- (4)
    some (err 400 "unsupported_key_type" (some s!"peer_pattern: {pp}"))
  else refuse                                                               -- (5)

/-- `included` is the request's bundle: `revoke` resolves the revoked token through it
(then the store) to copy the token's `expires_at` into the marker (S-7). `caseB` says
the dispatcher authorized this `revoke` under §6.2 case (b) (rev 4: `capability` is the
target, `verifyRevokeByGranter`): its write counts against the revoker's quota, and a
multi-granter target is a WITHDRAWAL of the author's signature, never a marker. -/
def capabilityHandler (peer : Peer) (exec : Entity) (callerCap : Option Entity)
    (included : List (ByteArray × Entity) := []) (caseB : Bool := false) : IO Outcome := do
  let op := (textField exec "operation").getD ""
  let params := entityField exec "params"
  let author := bytesField exec "author"
  match op with
  | "request" =>
    (match author with
     | none => pure (err 403 "capability_denied")
     | some granteeHash =>
       if let some refusal := grantsArrayRefusal params then pure refusal
       else mintBounded peer callerCap (reqGrantsOf params) (reqTtlOf params) granteeHash none)
  | "delegate" =>
    (match params.bind (fun p => bytesField p "parent") with
     | none => pure (err 400 "unexpected_params" (some "delegate: parent required"))
     | some ph =>
       if isZeroHash ph then pure (err 400 "unexpected_params" (some "delegate: zero parent"))
       else if author != some peer.identity.identityHash then
         pure (err 501 "unsupported_operation" (some "delegate: same-peer-only in v1"))
       else match author with
            | none => pure (err 403 "capability_denied")
            | some granteeHash =>
              if let some refusal := grantsArrayRefusal params then pure refusal
              else mintBounded peer callerCap (reqGrantsOf params) (reqTtlOf params) granteeHash (some ph))
  | "revoke" =>
    (match params.bind (fun p => bytesField p "token") with
     | none => pure (err 400 "unexpected_params" (some "revoke: missing token"))
     | some tokenH =>
       if isZeroHash tokenH then pure (err 400 "unexpected_params" (some "revoke: zero token"))
       else do
         -- S-7: grow-only — a marker already bound is never overwritten. The check and
         -- the write are ONE store step (`Store.bindIfAbsent`): a separate
         -- exists-then-bind lets two racing revokes both pass the check.
         let now ← EntityCore.Net.nowMs ()
         let target ← resolveHash peer { root := exec, included } tokenH
         -- The marker records who revoked (`revoked_by`, the EXECUTE's author) and, when
         -- the token resolves, its `expires_at` (§3.6's revocation type as S-7 amends it).
         let expiresAt := target.bind (fun t => uintField t "expires_at")
         let isMultiRoot := match target.bind (fun t => field t "granter") with
           | some (.map _) => true | _ => false
         -- Rev 4: a case-(b) revoke of a multi-granter root withdraws the author's own
         -- signature (`verifyRevokeByGranter` admitted it as a signer that signed);
         -- everything else binds a marker.
         let (path, record) :=
           if caseB && isMultiRoot then
             (withdrawalPath peer.localPeer tokenH (author.getD ByteArray.empty),
              make "system/capability/withdrawal"
                (Value.map ([(.text "token", .bytes tokenH)]
                  ++ (match author with | some a => [(.text "signer", .bytes a)] | none => [])
                  ++ [(.text "revoked_at", .uint now)])))
           else
             (revocationMarkerPath peer.localPeer tokenH,
              make "system/capability/revocation"
                (Value.map ([(.text "token", .bytes tokenH), (.text "revoked_at", .uint now)]
                  ++ (match author with | some a => [(.text "revoked_by", .bytes a)] | none => [])
                  ++ (match expiresAt with | some e => [(.text "expires_at", .uint e)] | none => []))))
         if !caseB then
           let _ ← EntityCore.Store.bindIfAbsent peer.store path record
           return ok EntityCore.Wire.emptyParams
         -- Case (b): reserve a unit of the author's quota first (429 and nothing written
         -- past it), then the grow-only bind; a slot already bound writes nothing and
         -- gives the unit back.
         let a := author.getD ByteArray.empty
         if !(← reserveCaseB peer a) then
           return err 429 "rate_limited" (some "revoke: per-revoker case-(b) quota exhausted")
         if !(← EntityCore.Store.bindIfAbsent peer.store path record) then releaseCaseB peer a
         pure (ok EntityCore.Wire.emptyParams))
  | "configure" =>
    (match params.bind (fun p => textField p "peer_pattern") with
     | none => pure (err 400 "unexpected_params" (some "configure: missing peer_pattern"))
     | some pp =>
       if let some refusal := peerPatternRefusal pp then pure refusal
       else if let some refusal := grantsArrayRefusal params then pure refusal
       -- §3.6 rule 1 (0.8.3.21): the entry's grants are stored policy, and stored
       -- policy carries only peer-ids — `*`, or the one form §1.5 admits.
       else if let some refusal := mintReadabilityRefusal (reqGrantsOf params) then pure refusal
       else if let some refusal := mintPeersRefusal (reqGrantsOf params) then pure refusal
       else match params with
            | some p => do
                EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/capability/policy/" ++ pp) p
                pure (ok EntityCore.Wire.emptyParams)
            | none => pure (err 400 "unexpected_params"))
  | other => pure (err 501 "unsupported_operation" (some s!"capability: {other}"))

-- ── handlers handler (§6.13(a)) — register/unregister ─────────────────────────

def registerPattern (exec : Entity) : Except Outcome String :=
  match resourceTarget exec with
  | none => .error (err 400 "ambiguous_resource" (some "register/unregister require exactly one resource target"))
  | some target =>
    let pfx := "system/handler/"
    if !target.startsWith pfx || target.length == pfx.length then
      .error (err 400 "invalid_resource" (some "resource target MUST be system/handler/{pattern}"))
    else .ok (target.drop pfx.length).toString

-- §6.2: user-installed handlers MUST NOT register at reserved system/* patterns.
def isReservedSystemPattern (pattern : String) : Bool :=
  pattern == "system" || pattern.startsWith "system/"

def register (peer : Peer) (exec : Entity) : IO Outcome := do
  match registerPattern exec with
  | .error e => pure e
  | .ok pattern =>
    if isReservedSystemPattern pattern then
      -- ASCII-ONLY WIRE STRING. The `§` that used to open this message is a
      -- wire-VISIBLE literal — the codec CBOR-text-encodes it and sends it — and
      -- that is the class AGENTS.md ratifies on two independent crashes (Oz's
      -- compiled string constant corrupted by a `§`; Io's own UTF-8 validator
      -- rejecting byte-correct UTF-8, killing the process and cascading 104 FAILs).
      -- `§` stays in COMMENTS, which are never encoded.
      pure (err 403 "forbidden_pattern"
        (some s!"section 6.2: user-installed handlers MUST NOT register at system/* paths: {pattern}"))
    else match entityField exec "params" with
    | none => pure (err 400 "unexpected_params" (some "register: missing params"))
    | some req =>
      if req.typ != "system/handler/register-request" then
        pure (err 400 "unexpected_params" (some s!"register expects register-request, got {req.typ}"))
      else do
        let manifest := (field req "manifest").getD (.map [])
        let name := match mapGet manifest "name" with | some (.text s) => s | _ => pattern
        let operations := (mapGet manifest "operations").getD (.map [])
        let expressionPath := match mapGet manifest "expression_path" with | some (.text s) => some s | _ => none
        let internalScope := mapGet manifest "internal_scope"
        -- max_scope is the handler's SERVE BOUND (§6.3, 0.8.3.2): it must survive onto
        -- the handler entity or `serveBound` cannot see it. Declared in the type floor
        -- and carried nowhere until 2026-10-01.
        let maxScope := match mapGet manifest "max_scope" with
          | some v@(.array _) => some v | _ => none
        -- S-13 rev 4: the constraint keys the handler enforces (§3.6 `constraint_keys`
        -- on the manifest and on `system/handler`); the dispatcher reads them from the
        -- STORED handler. Carried only when it is an array of strings.
        let constraintKeys := match mapGet manifest "constraint_keys" with
          | some v@(.array xs) => if xs.all (fun x => match x with | .text _ => true | _ => false)
                                  then some v else none
          | _ => none
        -- §6.13 `grant_scope = requested_scope or internal_scope or <default>`: absent
        -- falls through, an explicit `[]` is KEPT ("MAY be empty — a valid scoping").
        -- The final arm is §6.8's pinned default self-grant (0.8.2.3), not `[]`.
        let grantScope : List Value := match field req "requested_scope", internalScope with
          | some (.array l), _ => l
          | _, some (.array l) => l
          | _, _ => defaultSelfGrant
        let interfaceRel := "system/handler/" ++ pattern
        let abs (rel : String) : String := "/" ++ peer.localPeer ++ "/" ++ rel
        -- (1) handler manifest at the pattern path
        let handlerE := make "system/handler"
          (.map ((.text "interface", .text interfaceRel) ::
                 (match expressionPath with | some p => [(.text "expression_path", .text p)] | none => [])
                 ++ (match internalScope with | some s => [(.text "internal_scope", s)] | none => [])
                 ++ (match maxScope with | some s => [(.text "max_scope", s)] | none => [])
                 ++ (match constraintKeys with | some k => [(.text "constraint_keys", k)] | none => [])))
        EntityCore.Store.bind peer.store (abs pattern) handlerE
        -- (2) associated types
        (match field req "types" with
         | some (.map kvs) => kvs.forM (fun kv =>
             match kv.1 with
             | .text tn => EntityCore.Store.bind peer.store (abs ("system/type/" ++ tn)) (make "system/type" kv.2)
             | _ => pure ())
         | _ => pure ())
        -- (3) self-issued signed grant + (4) grant-signature at the §3.5 pointer
        let (token, sgn) ← mintToken peer peer.identity.identityHash none grantScope
        EntityCore.Store.bind peer.store (abs ("system/capability/grants/" ++ pattern)) token
        EntityCore.Store.bind peer.store (abs ("system/signature/" ++ hex token.hash)) sgn
        -- (5) handler interface entity (discovery index)
        let ifaceE := make "system/handler/interface"
          (.map [(.text "pattern", .text pattern), (.text "name", .text name), (.text "operations", operations)])
        EntityCore.Store.bind peer.store (abs interfaceRel) ifaceE
        pure (ok (make "system/handler/register-result"
          (.map [(.text "pattern", .text pattern), (.text "grant", token.data)])))

def unregister (peer : Peer) (exec : Entity) : IO Outcome := do
  match registerPattern exec with
  | .error e => pure e
  | .ok pattern => do
    let abs (rel : String) : String := "/" ++ peer.localPeer ++ "/" ++ rel
    -- S-7 (rev 4): "the reservation binds every write path". `unregister` unbinds paths
    -- DERIVED FROM THE REQUEST'S PATTERN, so a pattern under `system/capability/
    -- revocations/` or `withdrawals/` deleted a marker and revived a revoked chain
    -- (go's TestS7r4UnregisterCannotUnbindGrowOnly, the F-1 class). Refused before
    -- anything is unbound, for every path this operation would unbind.
    let targets := [abs pattern, abs ("system/handler/" ++ pattern),
                    abs ("system/capability/grants/" ++ pattern)]
    if targets.any (inGrowOnlySubtree peer.localPeer) then
      return err 403 "permission_denied" (some "unregister: the revocation and withdrawal sets are written only by revoke")
    match ← EntityCore.Store.getAt peer.store (abs ("system/capability/grants/" ++ pattern)) with
    | some g => do
        EntityCore.Store.unbind peer.store (abs ("system/signature/" ++ hex g.hash))
        EntityCore.Store.unbind peer.store (abs ("system/capability/grants/" ++ pattern))
    | none => pure ()
    EntityCore.Store.unbind peer.store (abs pattern)
    EntityCore.Store.unbind peer.store (abs ("system/handler/" ++ pattern))
    pure (ok EntityCore.Wire.emptyParams)

def handlersHandler (peer : Peer) (exec : Entity) : IO Outcome := do
  match (textField exec "operation").getD "" with
  | "register" => register peer exec
  | "unregister" => unregister peer exec
  | other => pure (err 501 "unsupported_operation" (some s!"handler: {other}"))

/-- Entity-native dispatch (§6.13(a)): a registered handler's body at its
expression_path; the minimal compute/literal seam (A-OC-010).

§6.1 (0.8.3.6) "No runnable body": a handler that resolves but cannot be executed
here — no body bound and no `expression_path`; an `expression_path` that names
nothing; an expression this peer cannot evaluate — answers 501
`unsupported_operation`, after `check_permission` and the grant validation, and
"never 404". These were three private spellings (`no_handler_body`, 404
`expression_not_found`, `unsupported_expression`) until 2026-10-01. -/
def entityNativeDispatch (peer : Peer) (handlerPath : String) : IO Outcome := do
  match ← EntityCore.Store.getAt peer.store handlerPath with
  | none => pure (err 404 "handler_not_found" (some handlerPath))
  | some he => match textField he "expression_path" with
    | none => pure (err 501 "unsupported_operation" (some ("no runnable body: " ++ handlerPath)))
    | some exprPath => do
        let abs := canonPath peer.localPeer exprPath
        match ← EntityCore.Store.getAt peer.store abs with
        | none => pure (err 501 "unsupported_operation" (some ("expression_path names nothing: " ++ abs)))
        | some expr =>
          if expr.typ == "compute/literal" then
            match field expr "value" with
            | some value => pure (ok (make "compute/result"
                (.map [(.text "value", value), (.text "expression", .bytes expr.hash)])))
            | none => pure (err 400 "unexpected_params" (some "compute/literal missing value"))
          else pure (err 501 "unsupported_operation" (some ("unsupported expression kind: " ++ expr.typ)))

def typesHandler (_peer : Peer) (exec : Entity) : IO Outcome := do
  let op := (textField exec "operation").getD ""
  pure (err 501 "unsupported_operation" (some s!"type: {op}"))

-- ── §6.5 dispatcher-level signature ingestion ─────────────────────────────────

def ingestSignatures (peer : Peer) (env : Envelope) : IO Unit := do
  for ke in env.included do
    let e := ke.2
    -- §6.5 (0.8.3.18): a signature whose `target` is the envelope's ROOT is the
    -- envelope's own signature, and it is neither stored nor bound — in the content
    -- store and the tree alike. (It was skipped here before the rule as a leak fix:
    -- unique per request, never re-read, so persisting it grew the store without
    -- bound — the §6.11 sustained-load runaway.) Every other signature — a chain or
    -- capability signature in the same envelope — still ingests. This is the ONE
    -- ingestion path: `dispatch` calls it for a non-connect inbound EXECUTE; nothing
    -- is ingested from a response.
    let isEphemeral := match bytesField e "target" with | some t => baEq t env.root.hash | none => false
    if e.typ == "system/signature" && !isEphemeral then do
      EntityCore.Store.putEntity peer.store e
      match bytesField e "signer" with
      | some signerH => match includedGet env signerH with
        | some signerPeer => do
            EntityCore.Store.putEntity peer.store signerPeer
            -- §7.4 peer_id_of: a signer whose key_type has no peer_id is NOT bound.
            match bytesField e "target", EntityCore.Identity.peerIdOf signerPeer with
            -- S-10 (post-0.8.3.25 rev 4): the bind verifies first (at the store's
            -- one choke point); a junk signature is skipped, and never displaces a
            -- verified one.
            | some target, some pid => do
                let _ ← EntityCore.Store.bindChecked peer.store
                  ("/" ++ pid ++ "/system/signature/" ++ hex target) e [signerPeer]
            | _, _ => pure ()
        | none => pure ()
      | none => pure ()

-- ── §6.6 handler resolution (backward tree-walk) ──────────────────────────────

partial def resolveHandlerGo (peer : Peer) (path : String) (segs : List String) :
    Nat → IO (Option (String × String))
  | 0 => pure none
  | i+1 => do
    let pfx := String.intercalate "/" (segs.take (i+1))
    match ← EntityCore.Store.getAt peer.store pfx with
    | some e => if e.typ == "system/handler" then pure (some (pfx, (path.drop pfx.length).toString))
                else resolveHandlerGo peer path segs i
    | none => resolveHandlerGo peer path segs i

def resolveHandler (peer : Peer) (path : String) : IO (Option (String × String)) :=
  let segs := path.splitOn "/"
  resolveHandlerGo peer path segs segs.length

def stripLocal (peer : Peer) (pattern : String) : String :=
  let pfx := "/" ++ peer.localPeer ++ "/"
  if pattern.startsWith pfx then (pattern.drop pfx.length).toString else pattern

/-- The §PR-8 dispatch frame: the leaf cap's granter peer_id, or local on failure. -/
def dispatchGranterPeer (peer : Peer) (env : Envelope) (cap : Entity) : IO String := do
  match bytesField cap "granter" with
  | some gh => match ← resolveHash peer env gh with
    -- §7.4 peer_id_of. A `none` keeps this function's existing fallback; the chain
    -- verifier (`linkGranterPeer`) has already hard-failed such a leaf before here.
    | some g => pure ((EntityCore.Identity.peerIdOf g).getD peer.localPeer)
    | none => pure peer.localPeer
  | none => pure peer.localPeer

-- ── §7a conformance handlers (the system/validate namespace) ──────────────────

def echoHandler (_peer : Peer) (exec : Entity) : IO Outcome := do
  match entityField exec "params" with
  | some p => pure (ok p)
  | none => pure (err 400 "invalid_params" (some "echo requires a params entity"))

/-- §1.4's PD-2 presented-authority arm: verify the reentry credential the caller
nested in params and answer the `peers` scope Dimension 4 relaxes to.

Every clause is required and failing any relaxes NOTHING:
* the chain ROOT `granter` resolves to the TARGET peer, and is NOT a multi-signature
  root — a K-of-N root is a GROUP's authority and never relaxes Dimension 4
  (`verifyChainRootedAt` refuses the quorum arm in a foreign frame);
* the LEAF `grantee` is the local peer;
* valid (per-link signatures, temporal, attenuation, caveats) and not revoked. -/
def targetMintedPeersRelaxation (peer : Peer) (env : Envelope) (targetPeer : String)
    (cred : Entity) : IO (Option EntityCore.Capability.Scope) := do
  -- Nothing to relax — the default already covers this peer. Treating a
  -- self-targeted credential as a relaxation would make the exemption reachable with
  -- no foreign mint at all.
  if targetPeer == peer.localPeer then pure none
  else match ← collectChain peer env cred with
  | .error _ => pure none
  | .ok chain => do
      let links ← chain.mapM (resolveLink peer env)
      let auth ← match chain.getLast? with
        | some root => rootAuthorityOf peer env root targetPeer
        | none => pure (.single false)
      let now ← EntityCore.Net.nowMs ()
      match EntityCore.Capability.verifyChainRootedAt { links, rootAuthority := auth }
              peer.localPeer now (frameIsLocal := false) with
      | .allow =>
          if ← isRevoked peer env cred then pure none
          else
            -- The LEAF grantee must be this peer.
            let granteeLocal ← match bytesField cred "grantee" with
              | some gh => match ← resolveHash peer env gh with
                           | some ge => pure (EntityCore.Identity.peerIdOf ge == some peer.localPeer)   -- §7.4
                           | none => pure false
              | none => pure false
            if !granteeLocal then pure none
            else
              -- The credential's own `peers` scope is what Dimension 4 relaxes TO.
              -- Absent means the granter -- the target peer -- which is the ordinary
              -- reentry shape: "you may dispatch back to me".
              -- An UNREADABLE credential grant (§5.2 `grant_readable`, 0.8.3.24: any
              -- dimension, a `peers` value, `constraints`/`allowances`) relaxes nothing.
              match EntityCore.Capability.grantsOfToken cred with
              | g :: _ => pure (if g.wellTyped then some (g.peers.getD { incl := [targetPeer], excl := [] })
                                else none)
              | []     => pure none
      | _ => pure none

/-- The largest `deadline_ms` this peer honours: 10 minutes. Above it the invocation
is refused 400 invalid_params (§7a.1b), never clamped. -/
def maxDeadlineMs : Nat := 600000

def dispatchOutboundHandler (peer : Peer) (conn : Conn) (exec : Entity)
    (_handlerPattern : String) (env : Envelope) (ownGrant : Entity) : IO Outcome := do
  match entityField exec "params" with
  | none => pure (err 400 "invalid_params" (some "dispatch-outbound requires a params entity"))
  | some p =>
    let target := (textField p "target").getD ""
    let operation := (textField p "operation").getD ""
    -- GUIDE-CONFORMANCE §7a.1: PLURAL carriers [0.8.2.19]. Arrays, and the
    -- single-granter case is an array of ONE. They were singular, which made §1.4's
    -- multi-signature-root rule ungateable on the wire: driving it needs two granter
    -- identities and two signatures, and a single-credential carrier cannot express
    -- that input.
    --
    -- TRANSITIONAL: the SINGULAR spellings are still accepted, as a list of one,
    -- because THE RENAME IS NOT INDEPENDENT OF THE ORACLE PIN. The pinned oracle is
    -- what all 46 tracked reports are measured against and it sends the SINGULAR
    -- names; a plural-only peer reads the triple as absent there, takes the ambient
    -- arm and refuses -- measured on the `go` vanguard as 2 of 778 severities moving
    -- PASS -> FAIL. Accepting both keeps the cohort 0-FAIL at BOTH check sets.
    -- REMOVE THIS FALLBACK AT THE ORACLE RE-PIN, and not before: the exit condition
    -- is that `tools/oracle-pin.env`'s `ref` names an oracle whose dispatch-outbound
    -- probe sends the plural carriers.
    let entityList (key : String) : Option (List Entity) :=
      match field p key with
      | some (.array xs) =>
          -- An array whose members do not all decode is a MALFORMED carrier and is
          -- `none`, never a silently shorter list -- the all-or-none test below would
          -- otherwise read a partial credential as a complete one.
          xs.foldr (fun x acc => match acc, ofCbor x with
                                 | some rest, some e => some (e :: rest)
                                 | _, _ => none) (some [])
      | _ => none
    let capability := entityField p "reentry_capability"
    let granterPeers := (entityList "reentry_granters").orElse (fun _ =>
      (entityField p "reentry_granter").map (fun g => [g]))
    let capSignatures := (entityList "reentry_cap_signatures").orElse (fun _ =>
      (entityField p "reentry_cap_signature").map (fun c => [c]))
    -- The triple is ALL-OR-NONE (§7a.1): all three present selects the PRESENTED arm,
    -- all three absent selects the AMBIENT arm, and a PARTIAL set is 400
    -- invalid_params -- a partial credential is malformed, not ambient. An empty array
    -- is partial, not present: it carries no credential.
    let nonEmpty (o : Option (List Entity)) : Bool :=
      match o with | some (_ :: _) => true | _ => false
    let nPresent := ([capability.isSome, nonEmpty granterPeers, nonEmpty capSignatures].filter id).length
    -- GUIDE-CONFORMANCE §7a.1b: an optional `deadline_ms` (uint), INDEPENDENT of the
    -- reentry triple's all-or-none rule. Absent → unchanged (no per-request timer).
    -- `0` or a non-uint → 400 invalid_params. Above what this peer can honour →
    -- 400 invalid_params too, and NEVER a silently substituted value [MUST]: a clamp
    -- would apply a deadline the caller did not ask for.
    let deadline : Except String (Option Nat) := match field p "deadline_ms" with
      | none => .ok none
      | some (.uint n) =>
        if n == 0 then .error "dispatch-outbound deadline_ms must be a positive integer"
        else if n.toNat > maxDeadlineMs then .error "dispatch-outbound deadline_ms exceeds what this peer can honour"
        else .ok (some n.toNat)
      | some _ => .error "dispatch-outbound deadline_ms must be an unsigned integer"
    match deadline with
    | .error msg => pure (err 400 "invalid_params" (some msg))
    | .ok deadlineMs =>
    match field p "value" with
    | none => pure (err 400 "invalid_params" (some "dispatch-outbound requires value"))
    | some value =>
      if nPresent != 0 && nPresent != 3 then
        pure (err 400 "invalid_params" (some "dispatch-outbound reentry authority is all-or-none"))
      else do
        let hasCred := nPresent == 3
        let cred := if hasCred then capability else none
        let granters := if hasCred then granterPeers.getD [] else []
        let capSigs := if hasCred then capSignatures.getD [] else []
        let inner := make "primitive/any" value
        -- `target` arrives as any of §1.4's three spellings and the validator sends
        -- the SCHEMED ABSOLUTE form. Both the handler-pattern dimension and the
        -- resource target want the PEER-RELATIVE path -- §1.4's PD-2 block says so for
        -- Dimension 1, and a resource target carrying a scheme is not a path at all.
        let relTarget := EntityCore.Capability.peerRelativeOf target
        let resource : Value := .map [(.text "targets", .array [.text ("system/handler/" ++ relTarget)])]
        -- §7a.2a: the credential, its granters and its signatures arrive NESTED IN
        -- PARAMS (ratified shape (a), in-band), so they are not in the parent
        -- envelope's `included` and a verifier handed that alone cannot resolve a
        -- single link. The bundle merges them in.
        let credEntities := (match cred with | some c => [c] | none => []) ++ granters ++ capSigs
        let bundle : Envelope :=
          { root := env.root, included := credEntities.map (fun e => (e.hash, e)) ++ env.included }
        -- §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends the
        -- absolute form, so the URI names the target. Where the uri is PEER-RELATIVE
        -- there is no peer in it and the §6.11 seam's destination is the connection's
        -- remote, so that is the fallback -- without it Dimension 4 passes vacuously.
        let uriPeer := EntityCore.Capability.extractPeer peer.localPeer target
        let targetPeer ← if uriPeer == peer.localPeer then
                            pure ((← conn.helloPeerId.get).getD uriPeer)
                          else pure uriPeer
        -- §1.4 PD-2: check_permission runs BEFORE the sub-dispatch leaves the peer,
        -- all four dimensions, on THIS handler's own grant -- with a target-minted
        -- credential relaxing Dimension 4 and nothing else. Consulting only the
        -- presented credential here is the §6.8 confused-deputy bypass.
        let relaxTo ← match cred with
          | some c => targetMintedPeersRelaxation peer bundle targetPeer c
          | none => pure none
        --
        -- R-d (0.8.3.13) SUPERSEDES the in-body absent-grant branch that stood here
        -- (`403 capability_denied`, .31 recipe R5): dispatch now validates the grant
        -- BEFORE this handler runs and answers 403 permission_denied, so the branch
        -- was unreachable. `ownGrant` is the grant dispatch VALIDATED, carried rather
        -- than re-read (which is also what .31's C7(b) asked for). A VALID grant that
        -- does not cover the onward dispatch stays capability_denied (R13; §3.3).
        do
          if !EntityCore.Capability.checkOutboundSubDispatch peer.localPeer targetPeer
               relTarget operation ownGrant resource relaxTo then
            -- §7a.1a: the surfaced code is the AUTHORIZATION domain's code. A generic
            -- transport- or gateway-class code would launder an authorization verdict
            -- into a route fault, and the ambient and presented branches would then
            -- disagree about what the same gate decided.
            pure (err 403 "capability_denied"
                   (some "outbound sub-dispatch not authorized by the handler grant"))
          else
            match ← outboundDispatch peer conn target operation inner (some resource)
                     cred granters capSigs deadlineMs with
            -- ASCII-ONLY WIRE STRING (see the forbidden_pattern note above): the
            -- `§6.11` this message used to carry is encoded and sent.
            -- §3.3's 503 default (post-0.8.3.24 rev 1, X-10): no reentry seam is a GENERIC
            -- unavailability, so `service_unavailable`; a seam whose transport closed before
            -- the response is §6.12's more-specific `connection_broken`. Until 2026-10-05
            -- both were `no_outbound_seam`, a code no spec defines (shared/findings/
            -- unspecified-disposition-codes-cohort-vocabulary.md).
            | none =>
                pure (err 503 "service_unavailable" (some "no live section 6.11 reentry connection"))
            | some .closed =>
                pure (err 503 "connection_broken" (some "reentry transport closed before the response"))
            -- §7a.1b: expiry of THIS request's deadline surfaces as recv_timeout.
            | some .timedOut =>
                pure (err 503 "recv_timeout" (some "dispatch-outbound deadline_ms expired"))
            | some (.reply renv) =>
                let status := (uintField renv.root "status").getD 0
                let resultCbor := (field renv.root "result").getD (.map [])
                pure (ok (make "primitive/any"
                  (.map [(.text "status", .uint status), (.text "result", resultCbor)])))

-- ── §6.8 dispatch-time handler-grant validation (R-d, 0.8.3.13) ───────────────

/-- §6.8's validation of the handler's OWN grant, run at dispatch AFTER
`check_permission` and BEFORE the handler step, for every handler — language-native
or entity-native (§6.5, 0.8.3.13; §9.1 "a missing grant is never passed over"):

1. presence at `system/capability/grants/{pattern}`;
2. authority — `granter` equals the local identity hash;
3. signature — the `system/signature` at `system/signature/{hex(grant hash)}` names
   the grant as `target` and the local identity as `signer`, AND its bytes verify
   against the local public key;
4. temporal validity — CAP-6a representability first, then `not_before`/`expires_at`.

Any failure is treated as a missing grant: `none`, which dispatch answers 403
`permission_denied` — never a fallback to the caller's capability. -/
def validateOwnGrant (peer : Peer) (pattern : String) : IO (Option Entity) := do
  match ← EntityCore.Store.getAt peer.store (EntityCore.Capability.grantPathFor peer.localPeer pattern) with
  | none => pure none
  | some g =>
    let localId := peer.identity.identityHash
    let granterOk := g.typ == "system/capability/token"
      && (match bytesField g "granter" with | some gr => baEq gr localId | none => false)
    if !granterOk then pure none
    else match ← EntityCore.Store.getAt peer.store ("/" ++ peer.localPeer ++ "/system/signature/" ++ hex g.hash) with
    | none => pure none
    | some sgn =>
      let named := (match bytesField sgn "target" with | some t => baEq t g.hash | none => false)
        && (match bytesField sgn "signer" with | some sr => baEq sr localId | none => false)
      if !named then pure none
      else if !EntityCore.Identity.verifySignature sgn peer.identity.peerEntity then pure none
      else
        let now ← EntityCore.Net.nowMs ()
        if EntityCore.Capability.temporalOk g now then pure (some g) else pure none

-- ── dispatch chain (§6.5) ─────────────────────────────────────────────────────

/-- S-13 rev 4: the target handler's declared constraint keys, read from the STORED
`system/handler` at `pattern` (`constraint_keys`, an array of strings; absent = none).
Built-in handlers (`system/*`) declare none. -/
def handlerConstraintKeys (peer : Peer) (pattern : String) : IO (List String) := do
  if isReservedSystemPattern (stripLocal peer pattern) then return []
  match (← EntityCore.Store.getAt peer.store pattern).bind (fun h => field h "constraint_keys") with
  | some (.array xs) => pure (xs.filterMap (fun x => match x with | .text t => some t | _ => none))
  | _ => pure []

/-- §6.2 case (b)'s FORM (rev 4 S-7): a `revoke` at the capability handler whose
`capability` equals its `params.token`. The form alone does not make it case (b): it is
case (b) when `verifyRevokeByGranter` ALLOWS it (the author granted at or above the
target), and otherwise it is case (a) — ordinary `verifyRequest` + `check_permission` on
that same token, so a holder whose own token covers `revoke` on itself may revoke it
(go `9695805`; our Q-31 reading). Until 2026-10-07 the form routed every such request to
case (b) and a self-held revoke-capable token was refused 403. Any other `revoke` is
case (a). -/
def isCaseBRevoke (peer : Peer) (addr : Option String) (exec : Entity) : IO Bool := do
  if textField exec "operation" != some "revoke" then return false
  let some cap := bytesField exec "capability" | return false
  let some tok := (entityField exec "params").bind (fun p => bytesField p "token") | return false
  if !baEq cap tok then return false
  let some path := addr | return false
  match ← resolveHandler peer path with
  | some (pattern, _) => pure (stripLocal peer pattern == "system/capability")
  | none => pure false

def internalErrorResponse (env : Envelope) : Option Envelope :=
  let requestId := (textField env.root "request_id").getD ""
  some { root := EntityCore.Wire.makeResponse requestId 500 (EntityCore.Wire.errorResult "internal_error"),
         included := [] }

def dispatch (peer : Peer) (conn : Conn) (env : Envelope) : IO (Option Envelope) := do
  let exec := env.root
  if exec.typ != "system/protocol/execute" then
    -- §6.5's "Other type?" arm, as REWRITTEN at 0.8.2.25 (N12/N17): "400
    -- invalid_request, coded frame; MAY then close (§3.3, §4.11). NOT a bare close —
    -- that is indistinguishable from a network fault."
    --
    -- §3.3 used to read "the connection MUST be closed", assigning no code and
    -- requiring no frame, and that row was REPLACED at .25 (N18 — §9.1's floor row
    -- went with it). This peer did something weaker still: it returned `none`, the
    -- transport wrote NOTHING and kept the connection open, which is §4.11's other
    -- non-conformant behaviour — the SILENT DROP, "the weaker of the two precisely
    -- because nothing surfaces it".
    --
    -- This is a PRE-ADMISSION refusal: the root is not an EXECUTE, so nothing was
    -- ever admitted and §4.9(c) does not reach it. `request_id` is read best-effort
    -- — an arbitrary root type is under no obligation to carry one, and §4.11
    -- licenses the uncorrelated frame exactly there. We do NOT close: on a
    -- multiplexed connection that would cost every ADMITTED in-flight request its
    -- response, and §4.11 leaves the close to us.
    pure (some {
      root := EntityCore.Wire.makeResponse ((textField exec "request_id").getD "") 400
                (EntityCore.Wire.errorResult "invalid_request"
                  (some "root entity is neither EXECUTE nor EXECUTE_RESPONSE")),
      included := [] })
  else do
    let requestId := (textField exec "request_id").getD ""
    let uri := (textField exec "uri").getD ""
    let outcome ← do
      if uri == "system/protocol/connect" then connectHandler peer conn exec env.included
      else do
        ingestSignatures peer env
        -- §4.7 (0.8.2.6) — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION. This gate used
        -- to sit inside the .allow arm, so a pre-establishment EXECUTE naming a FOREIGN
        -- namespace took the 401 an unauthenticated request takes. §4.7's own reason: "a
        -- 401 directs the caller to authenticate and retry, and for a foreign-namespace
        -- address that retry cannot succeed at any authentication state — so the 401 names
        -- a remedy that does not exist." §6.5 step 3 calls it "a gate, not an ordering
        -- preference" and §1.4 makes the downstream permission check unreachable here.
        -- §1.4 dispatch_path: canonicalize + the FULL validate_absolute_path. `none` is
        -- a path that names no peer — not a foreign namespace — answered 400 invalid_path
        -- by the first row below, in every state (X-2).
        let addr := EntityCore.Capability.dispatchPath peer.localPeer uri
        -- P-5 of the post-0.8.3.23 proposal (rev 1; operator-accepted 2026-10-03): §4.7's
        -- address-before-authentication table gains a row — a PRE-ESTABLISHMENT EXECUTE
        -- whose canonicalized path fails `validate_absolute_path` is `400 invalid_path`,
        -- ordered before the foreign-namespace row. A 401 would name a remedy (authenticate
        -- and retry) that cannot succeed at any authentication state. (Until X-2 below, an
        -- ESTABLISHED connection ran verify_request first; superseded 2026-10-05.) This
        -- answered 401 (unsigned) / 400 invalid_path after the verdict (signed) until 2026-10-03.
        --
        -- post-0.8.3.24 proposal rev 1, X-2: the address is evaluated before
        -- `verify_request` IN EVERY CONNECTION STATE — §6.5's chain moves canonicalize,
        -- validate_absolute_path and the local-peer test above the state fork. Until
        -- 2026-10-05 this row was pre-establishment only, so on an ESTABLISHED connection
        -- an invalid path with a bad (or no) signature answered 401 from verify_request.
        if addr.isNone then
          pure (err 400 "invalid_path" (some uri))
        else
        if (match addr with
            | some a => EntityCore.Capability.extractPeer peer.localPeer a != peer.localPeer
            | none => false) then
          pure (err 400 "invalid_request" (some "not local peer"))
        else
        -- §4.2's third pre-authorization rule (and §4.7's 0.8.2.5 note, `.23` text): a
        -- non-connect EXECUTE on a connection whose handshake has NOT COMPLETED carries no
        -- verified signer — the connection authenticated no one — so it is auth-class,
        -- `401 authentication_failed`, signed or not. The two address rows above still
        -- answer first. Until 2026-10-03 (Q-R R8) a SIGNED, covered EXECUTE was served
        -- 200 here before any hello: the per-frame signature was read as the session's
        -- authentication. An established connection (the §6.11 reentry seam included —
        -- dispatch-outbound runs only on an accepted, handshaken connection) is untouched.
        if !(← conn.established.get) then
          pure (err 401 "authentication_failed" (some "connection not established"))
        else
        -- Case (b) iff the form holds AND its predicate allows; otherwise case (a), the
        -- ordinary verification on the same capability (a self-held revoke, Q-31).
        let caseB ← if ← isCaseBRevoke peer addr exec then
            pure ((← verifyRevokeByGranter peer env) == .allow)
          else pure false
        match ← (if caseB then pure .allow else verifyRequest peer env) with
        | .unresolvableGrantee => pure (err 401 "unresolvable_grantee")
        | .authnFail => pure (err 401 "authentication_failed")
        | .authzDeny => pure (err 403 "capability_denied")
        | .chainTooDeep => pure (err 400 "chain_depth_exceeded")
        | .allow => do
          -- (The §1.4 address gate that used to sit here has moved ABOVE the verdict —
          -- §4.7 0.8.2.6 orders it before authentication. Reaching this arm at all now
          -- means the path is local, or names no peer.)
          -- §6.5 "Canonicalize URI path" → §1.4 dispatch_path → validate_absolute_path,
          -- EVERY arm (cohort reconciliation R1, 2026-10-02): after the verdict (an
          -- unauthenticated request keeps its 401) and before handler resolution. A
          -- first segment that is not a peer-id (`/foo/…`, `/system/…`, short Base58), a
          -- reserved relative form (`./`, `../`, `*/` → NEVER_MATCH), or a peer-id in a
          -- form §1.5 does not admit → 400 invalid_path. This answered 404
          -- handler_not_found for all but the last until 2026-10-02.
          -- `none` is unreachable since X-2 (answered above, in every state); kept total.
          match addr with
          | none => pure (err 400 "invalid_path" (some uri))
          | some path =>
          match ← resolveHandler peer path with
          | none => pure (err 404 "handler_not_found" (some path))
          | some (pattern, _suffix) =>
            let callerCap := (bytesField exec "capability").bind (includedGet env)
            match callerCap with
            | none => pure (err 403 "capability_denied")
            | some cap => do
              let granterPeer ← dispatchGranterPeer peer env cap
              -- S-7 rev 4: a case-(b) revoke was authorized by `verifyRevokeByGranter`
              -- (its `capability` is the TARGET, not authority), so check_permission is
              -- not asked. Every other request — a `revoke` presenting anything but its
              -- target, and a target-presenting `revoke` whose case-(b) predicate failed
              -- (a holder revoking its own token) — is check_permission's (case (a)), not
              -- quota-charged; rev 3's fallback to case (b) after a Deny is gone.
              let declared ← handlerConstraintKeys peer pattern
              let permitted := caseB ||
                EntityCore.Capability.checkPermission peer.localPeer granterPeer exec cap
                  (stripLocal peer pattern) declared == .allow
              if !permitted then pure (err 403 "capability_denied") else do
              -- §6.5 (0.8.3.13): the handler grant is validated AFTER
              -- check_permission — so a caller check_permission refuses sees one
              -- answer whatever the grant's state — and BEFORE the handler step, for
              -- every handler. A request failing both the grant and the body is
              -- permission_denied, never 501.
              match ← validateOwnGrant peer pattern with
              | none => pure (err 403 "permission_denied")
              -- §6.3 needs the OWNING handler's pattern and the caller's
              -- capability; both were just computed here, so they are CARRIED
              -- rather than recomputed (0.8.2.23).
              | some ownGrant => match stripLocal peer pattern with
               | "system/tree" =>
                 treeHandler peer { exec, callerCap, pattern := stripLocal peer pattern, included := env.included }
               | "system/capability" => capabilityHandler peer exec callerCap env.included caseB
               | "system/handler" => handlersHandler peer exec
               | "system/type" => typesHandler peer exec
               | "system/validate/echo" => echoHandler peer exec
               -- §1.4 PD-2 needs the OWNING handler's peer-relative pattern (Dimension
               -- 1 is matched peer-relative) and the parent envelope (the §7a.2a
               -- bundle base). Both were computed above, so they are CARRIED.
               | "system/validate/dispatch-outbound" =>
                   dispatchOutboundHandler peer conn exec (stripLocal peer pattern) env ownGrant
               | _ => entityNativeDispatch peer pattern
    let response := EntityCore.Wire.makeResponse requestId outcome.status outcome.result
    pure (some { root := response, included := outcome.included })

-- ── bootstrap (§6.9) ──────────────────────────────────────────────────────────

def opSpec (input output : Option String) : Value :=
  .map ((match input with | some s => [(.text "input_type", .text s)] | none => [])
        ++ (match output with | some s => [(.text "output_type", .text s)] | none => []))

/-- (pattern, name, [(op, (input?, output?))]). -/
def bootstrapHandlers : List (String × String × List (String × Option String × Option String)) :=
  [ ("system/tree", "Tree", [("get", none, none), ("put", none, none)]),
    ("system/handler", "Handlers",
     [("register", some "system/handler/register-request", some "system/handler/register-result"),
      ("unregister", some "system/handler/unregister-request", none)]),
    ("system/type", "Types",
     [("validate", some "system/type/validate-request", some "system/type/validate-result")]),
    ("system/capability", "Capability",
     [("request", some "system/capability/request", some "system/capability/grant"),
      ("revoke", some "system/capability/revoke-request", none),
      ("configure", some "system/capability/policy-entry", none),
      ("delegate", some "system/capability/delegate-request", some "system/capability/grant")]),
    ("system/protocol/connect", "Connect", [("hello", none, none), ("authenticate", none, none)]) ]

/-- A handler's OWN grant (§6.8) — the authority it spends when it dispatches onward,
as distinct from any capability a caller presents. §6.8 row 1: an access in service of
a caller's request needs the caller's verified capability AND this grant, and BOTH must
pass.

NARROW BY DESIGN for `dispatch-outbound`, and the narrowness is what makes the
intersection MEASURABLE. GUIDE-CONFORMANCE §7a.1 makes it a scaffold-contract
requirement: with a wide grant, consulting it and skipping it give the same answer on
every input, so the confused-deputy discriminator cannot fire and a bypass reads as
conformant.

EVERY OTHER HANDLER TAKES §6.8's DEFAULT SELF-GRANT (0.8.2.3), never `[]`. This
bound `[]` until 2026-10-01 on the reasoning that an empty grant suits a handler that
never dispatches onward — harmless while nothing read the grant as a ceiling, and
wrong by the text throughout ("an implementation that reads `[]` literally produces
handlers that cannot function"). Under 0.8.3.2 the own grant IS the serve bound of
every handler that declares no `max_scope`, so `[]` on `system/tree` would refuse
every row-1 tree access (R-c of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13). -/
def ownGrantsFor (pattern : String) : List Value :=
  if pattern == "system/validate/dispatch-outbound" then
    [ .map [ (.text "handlers", .map [(.text "include", .array [.text "system/validate/echo"])]),
             (.text "operations", .map [(.text "include", .array [.text "echo"])]),
             (.text "resources", .map [(.text "include", .array [.text "system/handler/system/validate/echo"])]) ] ]
  else defaultSelfGrant

/-- Bootstrap one handler's tree entities (manifest at pattern, interface at index,
own grant) — shared by the core handlers and the §7a conformance handlers. -/
def bootstrapHandler (peer : Peer)
    (entry : String × String × List (String × Option String × Option String)) : IO Unit := do
  let (pattern, name, ops) := entry
  let operations : Value := .map (ops.map (fun (o, i, ou) => (.text o, opSpec i ou)))
  let handlerE := make "system/handler" (.map [(.text "interface", .text ("system/handler/" ++ pattern))])
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/" ++ pattern) handlerE
  let interfaceE := make "system/handler/interface"
    (.map [(.text "pattern", .text pattern), (.text "name", .text name), (.text "operations", operations)])
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/handler/" ++ pattern) interfaceE
  -- The SIGNATURE is bound too (R-d, 0.8.3.13): §6.8's dispatch-time validation
  -- verifies the grant against the local key, and this discarded it (`let (token, _)`)
  -- until 2026-10-01 — harmless while nothing validated, and the moment dispatch did,
  -- every bootstrap handler would answer 403 permission_denied.
  let (token, sgn) ← mintToken peer peer.identity.identityHash none (ownGrantsFor pattern)
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/capability/grants/" ++ pattern) token
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/signature/" ++ hex token.hash) sgn

def create (openGrants : Bool) (conformance : Bool) (seed : Option ByteArray := none) : IO Peer := do
  -- A `--name` seed gives a *persistent* identity (deterministic peer_id);
  -- otherwise mint a fresh per-boot keypair.
  let identity ← match seed with
    | some s => pure (EntityCore.Identity.ofSeed s)
    | none => EntityCore.Identity.generate
  let store ← EntityCore.Store.create
  let caseBQuota ← Std.Mutex.new (∅ : Std.HashMap String Nat)
  let peer : Peer := { identity, store, localPeer := identity.peerId, openGrants, conformance, caseBQuota }
  -- local identity entity in the store (root-granter resolution)
  EntityCore.Store.putEntity store identity.peerEntity
  -- publish the 53 core types (§9.5)
  for (name, data) in EntityCore.TypeDefs.coreTypes do
    EntityCore.Store.bind store ("/" ++ peer.localPeer ++ "/system/type/" ++ name) (make "system/type" data)
  -- bootstrap the core handlers
  for entry in bootstrapHandlers do bootstrapHandler peer entry
  -- §6.9a Peer Authority Bootstrap (L0): self-owner cap (detached-sig shape) + default policy
  let policyBase := "/" ++ peer.localPeer ++ "/system/capability/policy/"
  let (ownerToken, ownerSig) ← mintToken peer identity.identityHash none (ownerGrants peer)
  EntityCore.Store.bind store (policyBase ++ hex identity.identityHash) ownerToken
  EntityCore.Store.bind store ("/" ++ peer.localPeer ++ "/system/signature/" ++ hex ownerToken.hash) ownerSig
  let defaultGrants := if openGrants then openGrantsScope else discoveryFloor
  let defaultEntry := make "system/capability/policy-entry"
    (.map [(.text "peer_pattern", .text "default"), (.text "grants", .array defaultGrants)])
  EntityCore.Store.bind store (policyBase ++ "default") defaultEntry
  -- §7a conformance handlers — bootstrap ONLY under --validate
  if conformance then
    for entry in [ ("system/validate/echo", "validate-echo", [("echo", none, none)]),
                   ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [("dispatch", none, none)]) ] do
      bootstrapHandler peer entry
  pure peer

end EntityCore.Peer
