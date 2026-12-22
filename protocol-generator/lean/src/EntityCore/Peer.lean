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
import EntityCore.Channel
import EntityCore.TypeDefs
import Std.Sync.Mutex
import Std.Data.HashMap

namespace EntityCore.Peer

open EntityCore (Value)
open EntityCore.Model
open EntityCore.Store (Store)

/-- §4.10 (e)–(h) pre-authentication bounds (0.8.3.26): each finite and declared; past
each the session closes with no byte. Declared values: (e) 128 sessions whose initiator
is not yet authenticated; (f) 10 s from accept to a verified `authenticate`; (g) 64 KiB
received before establishment; (h) 500 handshakes begun per second, `connect:renew`
included. -/
structure Limits where
  /-- (h): (the current one-second window, handshakes begun in it). -/
  hsWindow : Std.Mutex (Nat × Nat)
  /-- (e): sessions accepted and not yet established. -/
  preAuth : Std.Mutex Nat
  /-- (f): the deadline in ms from accept to a verified `authenticate` (declared 10 s). -/
  authDeadlineMs : IO.Ref Nat

def maxPreAuthSessions : Nat := 128
def preAuthDeadlineMs : Nat := 10000
def maxPreAuthBytes : Nat := 65536
def maxHandshakesPerSecond : Nat := 500

def Limits.new : IO Limits := do
  pure { hsWindow := ← Std.Mutex.new (0, 0), preAuth := ← Std.Mutex.new 0,
         authDeadlineMs := ← IO.mkRef preAuthDeadlineMs }

/-- Take one handshake from §4.10(h)'s per-second budget; `false` past it. -/
def Limits.takeHandshake (l : Limits) (now : UInt64) : IO Bool :=
  l.hsWindow.atomically do
    let (w, n) ← get
    let sec := now.toNat / 1000
    if sec != w then set (sec, 1); return true
    if n ≥ maxHandshakesPerSecond then return false
    set (w, n + 1); return true

/-- Admit one more not-yet-authenticated session under §4.10(e); `false` past it. -/
def Limits.enterPreAuth (l : Limits) : IO Bool :=
  l.preAuth.atomically do
    let n ← get
    if n ≥ maxPreAuthSessions then return false
    set (n + 1); return true

def Limits.leavePreAuth (l : Limits) : IO Unit :=
  l.preAuth.atomically (modify (fun n => n - 1))

structure Peer where
  identity : EntityCore.Identity.Self
  store : Store
  localPeer : String
  openGrants : Bool
  conformance : Bool
  limits : Limits
  -- (Until 2026-12-07 a `handshakeLive` mutex-guarded map held -P's "at most one live
  -- handshake token per remote identity" (0.8.3.38): the last token a handshake mint delivered
  -- to each remote, revoked by the next mint. Core -F F1 withdrew the rule; the slot is gone.)

/-- How ONE outbound request on the §6.11 seam ended. `timedOut` is its OWN
per-request deadline expiring (§6.11(c), GUIDE-CONFORMANCE §7a.1b) — a different fact
from the connection closing, and it surfaces as a different code. -/
inductive OutboundResult where
  | reply (env : Envelope)
  /-- The transport ended without both `CLOSE`s: truncated, outcome unknown (§4.0 (4),
  §6.12 `connection_broken`). -/
  | closed
  | timedOut
  /-- Outstanding at the other end's `CLOSE`: it was not admitted (§4.0 (3)). -/
  | notAdmitted
  /-- §6.12 `protocol_error` (502): a response that passed §3.3's caller tests (closed
  wrapper, signed over its root by the peer asked, naming the envelope sent) and is
  malformed — a required field missing, or an error status with no `code` (the reason). -/
  | protocolError (why : String)
  -- (`noOpenConnection`, -I's caller-side 503, stood here 0.8.4.12 → 0.8.4.13. Core -O removed
  -- -I's mode and its code from the text at 0.8.4.15; removed here.)

instance : Nonempty OutboundResult := ⟨.closed⟩

/-- §6.12's `protocol_error` test, asked of a response ONLY after §3.3 accepted it (a
response that fails §3.3 is discarded and never reaches this). `some why` when it is
malformed: a field §3.3 requires is missing or mistyped (`request_id` text, `status` uint,
`result` an entity), or the status is an error (≥ 400) and its result carries no text
`code` — "a protocol violation by the responding handler [that] surfaces here at the
transport layer because the consumer has no other code to record". -/
def responseMalformed (env : Envelope) : Option String :=
  match field env.root "request_id", uintField env.root "status", (field env.root "result").bind ofCbor with
  | some (.text _), some st, some r =>
    if st.toNat ≥ 400 && (textField r "code").isNone then some s!"status {st} with no code"
    else none
  | some (.text _), some _, none => some "no result entity"
  | some (.text _), none, _ => some "no status"
  | _, _, _ => some "no request_id"

/-- Per-session state (§4.2: session state is per-session). -/
structure Conn where
  /-- The responder accepted `authenticate` (or, at an initiator, the responder's grant
  arrived): the session is established. -/
  established : IO.Ref Bool
  /-- The session's binding `h` (§4.0), the value both proofs sign. -/
  binding : IO.Ref ByteArray
  /-- The session's authenticated peer: its `system/peer` entity (§4.2a compares an
  EXECUTE's `author` with its hash) and its peer_id. -/
  remotePeer : IO.Ref (Option Entity)
  remotePeerId : IO.Ref (Option String)
  /-- The initiator's capability for this peer, if its `authenticate` carried one (§4.4). -/
  remoteGrant : IO.Ref (Option Entity)
  /-- This end intends to close: a later EXECUTE is refused `503 session_closing` (§4.0). -/
  closing : IO.Ref Bool
  /-- The §6.11 seam: send one request and await ITS answer, under an optional
  per-request deadline in milliseconds — owned by the call, never by the connection. -/
  outbound : IO.Ref (Option (Envelope → Option Nat → IO OutboundResult))
  outCounter : IO.Ref Nat
  /-- The registered binding this session runs on (§4.0a): what each session proof names
  (§4.6), whether an authored request is unprotected (§4.2a), and what a received `CLOSE`
  proves (§4.0). Set by the transport when the channel is established. -/
  channel : IO.Ref EntityCore.Channel.Binding

def Conn.new (channel : EntityCore.Channel.Binding := .ecs) : IO Conn := do
  pure { established := ← IO.mkRef false, binding := ← IO.mkRef ByteArray.empty,
         remotePeer := ← IO.mkRef none, remotePeerId := ← IO.mkRef none,
         remoteGrant := ← IO.mkRef none, closing := ← IO.mkRef false,
         outbound := ← IO.mkRef none, outCounter := ← IO.mkRef 0,
         channel := ← IO.mkRef channel }

/-- A fresh request_id: 16 random bytes, lowercase hex (F108, carried-request §4.2a: a
resend is a new request, so an id never repeats). EVERY allocator in this peer takes it —
the §6.11 outbound seam and the initiator's `authenticate`. -/
def freshRequestId : IO String := do
  pure (hex (← IO.getRandomBytes 16))

/-- A fresh outbound request_id (`freshRequestId`). It was a per-connection counter
(`out-N`, made atomic after a cross-talk race, 2026-10-01); a counter that restarts with
each connection gives a resend after a reconnect its first send's id, so a kept answer to
the first verifies on the second (F108). `conn` is kept for the call sites. -/
def Conn.nextOutRequestId (_conn : Conn) : IO String := freshRequestId

-- ── a session this peer DIALS for a handler (dispatch-outbound's third-peer arm) ────

/-- A session this peer dialed and established (§4.7's initiator checks held), as the handler
layer sees it: its per-session state (`conn.outbound` is the seam; `conn.remotePeerId` is the
peer it authenticated as) and how to close it (§4.0 Close). -/
structure DialedSession where
  conn : Conn
  close : IO Unit
  /-- The grant the responder answered `authenticate` with (§4.4): its token, and every other
  entity that response's `included` carried to verify it (the granter's `system/peer`, its
  signature). `none` when the response carried no token. -/
  grant : Option (Entity × List Entity) := none
  /-- Whether the session still runs (its reader has not ended). -/
  alive : IO Bool := pure false

/-- The dialer: `(peer, binding, host, port, expected peer_id)` → an established session, or
why there is none (nothing was sent). It is `Transport.dial`, which imports this module, so it is
installed into `dialerRef` by `Transport`'s initializer rather than called by name. -/
abbrev Dialer := Peer → EntityCore.Channel.Binding → String → Nat → String →
  IO (Except String DialedSession)

initialize dialerRef : IO.Ref (Option Dialer) ← IO.mkRef none

/-- The sessions this peer dialed for a handler and keeps (served, never reused), so that
shutdown can close them (§4.0 Close). Ended ones are dropped as each new one is kept. -/
initialize dialedSessions : IO.Ref (List DialedSession) ← IO.mkRef []

/-- Keep `d` (dropping every kept session that has ended). -/
def keepDialed (d : DialedSession) : IO Unit := do
  let old ← dialedSessions.modifyGet (fun l => (l, []))
  let live ← old.filterM (·.alive)
  dialedSessions.modify (fun l => d :: live ++ l)

/-- Close every kept dialed session (§4.0 Close) — the peer's shutdown. -/
def closeDialedSessions : IO Unit := do
  let ds ← dialedSessions.modifyGet (fun l => (l, []))
  for d in ds do
    try d.close catch _ => pure ()

/-- One dialable transport profile (EXTENSION-NETWORK §6.5.1, §6.5.2a). -/
structure TransportCandidate where
  profileId : String
  priority : Nat
  binding : EntityCore.Channel.Binding
  host : String
  port : Nat
  deriving Repr, BEq

/-- EXTENSION-NETWORK §6.5.1 / §6.5.1a / §6.5.2a: read one profile entity filed at
`system/peer/transport/{h}/{profileId}`. The type is `system/peer/transport/<X>` and
`transport_type` MUST equal `<X>` (D5: a mismatch is rejected, fail closed); the seven §6.5.1
required members must be present; this peer dials `tcp` alone (another `<X>` is not one it can
use); `endpoint.url` is `tcp://host:port` (D4); `channel` absent is `ecs`, otherwise one of the
three registered names (§6.5.1, v1.18); `priority` absent is 100, or 0 for the reserved id
`primary` (D1, Q1). `.error why` = not a candidate. -/
def tcpCandidateOf (profileId : String) (e : Entity) : Except String TransportCandidate := do
  let pfx := "system/peer/transport/"
  if !e.typ.startsWith pfx then throw s!"{profileId}: not a transport profile ({e.typ})"
  let suffix := (e.typ.drop pfx.length).toString
  match textField e "transport_type" with
  | some t => if t != suffix then throw s!"{profileId}: transport_type {t} does not match the type suffix {suffix}"
  | none => throw s!"{profileId}: transport_type absent or not text"
  for k in ["peer_id", "transport_type", "endpoint", "supported_ops", "freshness", "nonce_required", "cap_flow"] do
    if (field e k).isNone then throw s!"{profileId}: required member {k} absent"
  if suffix != "tcp" then throw s!"{profileId}: a {suffix} profile, and this peer dials tcp only"
  let url ← match (field e "endpoint").bind (mapGet · "url") with
    | some (.text u) => pure u
    | _ => throw s!"{profileId}: endpoint.url absent or not text"
  if !url.startsWith "tcp://" then throw s!"{profileId}: endpoint.url is not tcp://host:port"
  let hp := (url.drop 6).toString
  let (host, port) ← match hp.splitOn ":" with
    | [h, p] => match p.toNat? with
      | some n => if h.isEmpty || n == 0 || n > 65535 then throw s!"{profileId}: endpoint.url {url} is not host:port"
                  else pure (h, n)
      | none => throw s!"{profileId}: endpoint.url {url} has no port"
    | _ => throw s!"{profileId}: endpoint.url {url} is not host:port"
  let binding ← match field e "channel" with
    | none => pure EntityCore.Channel.Binding.ecs
    | some (.text c) => match EntityCore.Channel.Binding.ofName? c with
      | some b => pure b
      | none => throw s!"{profileId}: channel {c} is not a registered binding"
    | some _ => throw s!"{profileId}: channel not text"
  let priority ← match field e "priority" with
    | none => pure (if profileId == "primary" then 0 else 100)
    | some (.uint n) => pure n.toNat
    | some _ => throw s!"{profileId}: priority not a uint"
  pure { profileId, priority, binding, host, port }

/-- §6.5.1a D1's order: `(priority asc, profile-id lex)`. -/
def candidateBefore (a b : TransportCandidate) : Bool :=
  a.priority < b.priority || (a.priority == b.priority && decide (a.profileId < b.profileId))

/-- `{h}` for peer `pid`: the lowercase hex of its `system/peer` identity entity's content hash
(core §4 *Operational state*, EXTENSION-NETWORK §6.5.1). Derivable only from an identity-form
Ed25519 id (§3.5's derivation note); `none` otherwise. -/
def identityHexOf (pid : String) : Option String :=
  match EntityCore.PeerId.parsePeerId pid with
  | some (0x01, 0x00, pk) =>
    if pk.size == 32 then some (hex (EntityCore.Identity.peerEntityOfPubkey pk).hash) else none
  | _ => none

/-- Every profile this peer holds for `pid`, read from its OWN tree at
`/{local}/system/peer/transport/{h}/{profile-id}` (positional authority, §6.5.1a D7), each
judged by `tcpCandidateOf`: the usable ones in D1's order, and why each other was not. -/
def transportCandidatesFor (peer : Peer) (pid : String) :
    IO (List TransportCandidate × List String) := do
  let some h := identityHexOf pid | return ([], [s!"no identity-form peer_id, so no profile path for {pid}"])
  let pfx := "/" ++ peer.localPeer ++ "/system/peer/transport/" ++ h ++ "/"
  let mut good : List TransportCandidate := []
  let mut bad : List String := []
  for (path, eh) in ← EntityCore.Store.treeSnapshot peer.store do
    if path.startsWith pfx then
      let profileId := (path.drop pfx.length).toString
      if profileId.isEmpty || profileId.contains '/' then continue
      match ← EntityCore.Store.getByHash peer.store eh with
      | none => bad := bad ++ [s!"{profileId}: bound entity not held"]
      | some e => match tcpCandidateOf profileId e with
        | .ok c => good := good ++ [c]
        | .error why => bad := bad ++ [why]
  pure (good.mergeSort candidateBefore, bad)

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

-- (Post-0.8.3.25 rev 14 S-15, 2026-10-12: §6.8's DEFAULT SELF-GRANT — `[{handlers *,
-- operations *, resources /*/*}]` for a handler declaring no scope — is DELETED, and
-- `defaultSelfGrant` with it. `grant_scope = requested_scope or internal_scope or []`;
-- every built-in declares its own scope, `ownGrantsFor` below.)

/-- A grant entry naming the tree handler and `ops` over `incl` minus `excl` — the shape
a handler's OWN reads and writes take (an impure op is a tree operation, §6.8). -/
def treeScope (ops incl : List String) (excl : List String := []) : Value :=
  .map [(.text "handlers", scopeV ["system/tree"] []),
        (.text "resources", scopeV incl excl),
        (.text "operations", scopeV ops [])]

/-- A built-in handler's OWN grant (§6.8) — the authority it spends on its own impure
operations, as distinct from any capability a caller presents. Post-0.8.3.25 rev 14 S-15:
"Every handler, the peer's built-ins included, receives exactly the scope it declares"; a
handler declaring none is pure-functional and its serve bound admits nothing. So each
built-in declares exactly what it touches, and `ownWriteOk` holds the capability and
handlers handlers' tree WRITES to it:

* `system/tree` — impure on nobody's behalf but its caller's: its OWN grant scope is `[]`
  (rev 14 S-15 deletes whole-store authority in its own name), so it receives NO grant
  (§6.2 0.8.3.27/.29: `max_scope` does not count; until 2026-12-07 it received an empty one).
  Its reach over the whole local store, foreign-namespace regions included, is its
  `max_scope` (`maxScopeFor`) — landed §6.8 row 1's SERVE BOUND, a ceiling on what a caller
  may direct, never an authority.
* `system/capability` — `configure` writes `system/capability/policy/…`, `revoke`
  `system/capability/revocations/…`; `request` reads policy and revocations. B5's link
  signatures go through `keep` (`keepCore`), never a path grant.
* `system/handler` — `register` writes the pattern path, `system/handler/…`, `system/type/…`,
  `system/capability/grants/…`; its grant signature and B5's go through `keep` (`keepCore`);
  BEFORE (C DRAFT 5) both held `/*/system/signature/*` and bound signatures directly. C DRAFT 7
  item 3c: no grant over any `system/signature/` path, the peer's own handlers included.
  (Residue: `*` is local and still covers the local `system/signature/…`; nothing writes there
  through it.)
  `unregister` unbinds at ANY pattern the caller names, `system/*` included (landed §6.13(a)
  reserves `system/*` for `register` only), so its reach is the whole local namespace.
* `system/protocol/connect` — the handshake mint READS `system/capability/policy/…` and
  `system/capability/revocations/…` (declared; reads are not gated in this peer).
* `system/type`, `system/validate/echo` — pure: none.
* `system/signature` — `keep` stores at a §3.5 invariant pointer in the signer's namespace (any
  signer for the peer's own keep; the AUTHOR's for a remote caller's, 0.8.3.32), but
  as the PEER'S OWN write under `keep`'s contract (§6.8 peer-level writes; post-0.8.3.30 C
  DRAFT 5 §2 item 3c: *"no grant over any `system/signature/` path is issued for it"*): none.
* `system/validate/dispatch-outbound` — NARROW BY DESIGN (GUIDE-CONFORMANCE §7a.1): with a
  wide grant, consulting it and skipping it give the same answer and the confused-deputy
  discriminator cannot fire. -/
def ownGrantsFor (pattern : String) : List Value :=
  match pattern with
  | "system/capability" =>
    [ treeScope ["get", "put"]
        ["system/capability/policy/*", "system/capability/revocations/*"] ]
  | "system/handler" => [ treeScope ["get", "put"] ["*"] ]
  | "system/protocol/connect" =>
    [ treeScope ["get"] ["system/capability/policy/*", "system/capability/revocations/*"] ]
  | "system/validate/dispatch-outbound" =>
    [ .map [ (.text "handlers", .map [(.text "include", .array [.text "system/validate/echo"])]),
             (.text "operations", .map [(.text "include", .array [.text "echo"])]),
             (.text "resources", .map [(.text "include", .array [.text "system/handler/system/validate/echo"])]) ] ]
  | _ => []

/-- A built-in handler's declared `max_scope` (§6.3 `serve_bound`, landed §6.8 row 1) —
carried on its `system/handler` entity, where `serveBound` reads it. Only the tree declares
one: `{system/tree, get put, /*/*}`, the go/haskell/swift shape. Every other built-in's
serve bound is its own grant. -/
def maxScopeFor (pattern : String) : Option (List Value) :=
  match pattern with
  | "system/tree" => some [ treeScope ["get", "put"] ["/*/*"] ]
  | _ => none

/-- (pattern, name, [(op, (input?, output?))]). -/
def bootstrapHandlers : List (String × String × List (String × Option String × Option String)) :=
  [ ("system/tree", "Tree", [("get", none, none), ("put", none, none)]),
    ("system/handler", "Handlers",
     [("register", some "system/handler/register-request", some "system/handler/register-result"),
      -- -E E2b (§6.2's manifest, matching §3.12): unregister's params are primitive/any.
      -- BEFORE (until 2026-12-07): system/handler/unregister-request, a type no home defines.
      ("unregister", some "primitive/any", none)]),
    ("system/type", "Types",
     [("validate", some "system/type/validate-request", some "system/type/validate-result")]),
    ("system/capability", "Capability",
     [("request", some "system/capability/request", some "system/capability/grant"),
      ("revoke", some "system/capability/revoke-request", none),
      ("configure", some "system/capability/policy-entry", none),
      ("delegate", some "system/capability/delegate-request", some "system/capability/grant")]),
    ("system/protocol/connect", "Connect", [("authenticate", none, none), ("renew", none, none)]),
    -- §6.2 Signature Handler (post-0.8.3.30 C DRAFT 5 §2 item 3c), registered ALWAYS. It
    -- declares no scope (its store at a pointer is the peer's own write, §6.8), so B-2 gives
    -- it no grant; a caller reaches it only through a grant naming the handler and `keep`.
    ("system/signature", "Signature",
     [("keep", some "system/signature/keep-request", some "system/signature/keep-result")]) ]

/-- The §7a conformance handlers, installed ONLY under `--validate`. -/
def conformanceHandlers : List (String × String × List (String × Option String × Option String)) :=
  [ ("system/validate/echo", "validate-echo", [("echo", none, none)]),
    ("system/validate/dispatch-outbound", "validate-dispatch-outbound", [("dispatch", none, none)]) ]

/-- Amendment DRAFT 2, Part B (F142 item 2, F146): **the grant scope is empty when
`requested_scope` and `internal_scope` are each absent or empty** — stated WITHOUT §6.2's
`requested_scope or internal_scope or []`, which is truthiness-dependent (a language whose
`[]` is truthy reads `requested_scope: []` as the scope and drops a non-empty
`internal_scope`). §6.2's `no_grant_scope`, and nothing else: **`max_scope` is not an
argument**, because it *"does not count, because it is the serve bound and confers nothing"*
(§6.2, 0.8.3.27/0.8.3.29). -/
def grantScopeEmpty (requested internal : Option (List Value)) : Bool :=
  (requested.getD []).isEmpty && (internal.getD []).isEmpty

/-- The compiled handlers THIS PEER INSTALLS ITSELF, given whether conformance (`--validate`)
is on: the bootstrap handlers always, the §7a conformance handlers only when they are
installed (`create`). The no-scope test consults exactly this set. -/
def installedBuiltins (conformance : Bool) : List (String × String × List (String × Option String × Option String)) :=
  bootstrapHandlers ++ (if conformance then conformanceHandlers else [])

/-- §6.2 (0.8.3.27; the grant-scope condition 0.8.3.29): a compiled handler THE PEER INSTALLS
ITSELF whose grant scope is empty — `requested_scope` and `internal_scope` each absent or empty
— "receives no grant": none is minted or written. ONE predicate, asked at install
(`bootstrapHandler`) and at dispatch (`validateOwnGrantAt`, §6.5 item 2's exception; `serveBound`
answers the EMPTY bound for it when it declares no `max_scope`). A built-in carries no
`requested_scope` (it is a `register` request's field; the peer's own install is no request),
and its `internal_scope` is `ownGrantsFor`. **`max_scope` does not count**: it is the serve
bound and confers nothing (§6.2, §6.8). The pattern must be one this peer actually installs
(`installedBuiltins`): with conformance off the `system/validate/*` handlers are not installed,
so they are not consulted — an entity written at one of those patterns is not the peer's own
compiled handler, and its missing grant is a refusal.
BEFORE (until 2026-12-07): (a) `grantScopeEmpty (maxScopeFor pattern) (ownGrantsFor pattern)` —
`max_scope` passed in the `requested_scope` slot, so it counted and `system/tree` received an
EMPTY grant (writes 3 and 4) where §6.2 says none; (b) `bootstrapHandlers ++
conformanceHandlers` whatever the configuration. -/
def ownDeclaresNoScope (conformance : Bool) (pattern : String) : Bool :=
  (installedBuiltins conformance).any (·.1 == pattern)
    && grantScopeEmpty none (some (ownGrantsFor pattern))

/-- The `system/handler` entity the peer binds at a built-in's pattern when it installs it
(`bootstrapHandler`): its `interface`, and its `max_scope` when it declares one. -/
def installedHandlerEntity (pattern : String) : Entity :=
  make "system/handler" (.map ((.text "interface", .text ("system/handler/" ++ pattern)) ::
    (match maxScopeFor pattern with | some l => [(.text "max_scope", .array l)] | none => [])))

/-- `pattern` relative to this peer (an absolute `/{local}/…` key stripped). -/
def relPattern (peer : Peer) (pattern : String) : String :=
  let pfx := "/" ++ peer.localPeer ++ "/"
  if pattern.startsWith pfx then (pattern.drop pfx.length).toString else pattern

/-- Our drift 1 (§6.1 *No runnable body*, §6.8 item 1): **a language-native body is bound only
to a handler the peer itself installed.** True when `pattern` is one of `installedBuiltins`
for this peer's configuration (the `system/validate/*` bodies only when `--validate` installed
them) AND the `system/handler` entity bound there is the one the peer bound at install
(`installedHandlerEntity`, by content hash). A handler entity written into the tree — at an
`app/` path, at a conformance pattern this peer did not install, or over a built-in's own
entity — has no body bound to it, whatever its pattern: dispatch answers it as entity-native
(`operationImplemented`, `entityNativeDispatch`), so with no `expression_path` it is `501`.
BEFORE (until 2026-12-07): bodies were bound by PATTERN (`dispatch`'s match on the pattern
string), so a tree-written handler entity at `system/validate/echo` was the echo body once its
grant check passed. -/
def bodyBound (peer : Peer) (pattern : String) : IO Bool := do
  let rel := relPattern peer pattern
  if !(installedBuiltins peer.conformance).any (·.1 == rel) then return false
  match ← EntityCore.Store.getAt peer.store ("/" ++ peer.localPeer ++ "/" ++ rel) with
  -- AL1 (§6.1: "The mechanism for associating language-native code with a handler manifest is
  -- implementation-defined"; keystone's choice is the INSTALLED PATTERN): the handler entity at
  -- an installed pattern, whoever last wrote it, is the manifest the body runs under — a tree
  -- write over a built-in keeps its body — unless it names an `expression_path`, which makes it
  -- entity-native (§6.1 *One handler per path*). BEFORE (AL1): bound by the installed hash.
  | some he => pure (he.typ == "system/handler" && (field he "expression_path").isNone)
  | none => pure false

/-- Our drift 1 (§6.5 item 2's exception, §6.8 *Presence*; §6.1 *No runnable body*): does the
handler resolved at `pattern` take the no-grant-scope exception — *"a compiled handler — one with
no `expression_path` — whose `requested_scope` and `internal_scope` are each absent or empty: its
absent grant admits nothing"* — keyed on the HANDLER'S OWN FIELDS, not on whether the peer
installed it. Asked only where the grant is absent.

* A handler whose body the peer bound (`bodyBound`): its declared scope (`ownDeclaresNoScope`;
  the built-ins' `internal_scope` is `ownGrantsFor`, not stored on their entity).
* Any other resolved `system/handler`: no `expression_path` member (one present in any form
  counts as present), and its stored `internal_scope` absent, `null` or an empty array. This
  peer does not store `requested_scope` on the handler entity (§6.2's step 2 writes
  `internal_scope` only), so it cannot be read here; a caller's `register` always writes a
  grant, so a handler reaching here with none was written into the tree (or lost its grant).

Such a handler has no body bound (`bodyBound` is false), so dispatch answers `501
unsupported_operation`, after `check_permission` (order unchanged). A non-empty
`internal_scope` (or one that is not an array) with no grant stays `403 permission_denied`.
BEFORE (until 2026-12-07): the exception applied only to the peer's own installed built-ins
(`ownDeclaresNoScope`), so a tree-written compiled empty-scope handler answered 403. -/
def handlerHasNoGrantScope (peer : Peer) (pattern : String) : IO Bool := do
  let rel := relPattern peer pattern
  if ← bodyBound peer pattern then return ownDeclaresNoScope peer.conformance rel
  match ← EntityCore.Store.getAt peer.store ("/" ++ peer.localPeer ++ "/" ++ rel) with
  | some he =>
    if he.typ != "system/handler" then return false
    let noExpr := (field he "expression_path").isNone
    let noInternal := match field he "internal_scope" with
      | none | some .null => true
      | some (.array l) => l.isEmpty
      | some _ => false
    pure (noExpr && noInternal)
  | none => pure false

-- ── token minting (§6.9 / §6.2) ───────────────────────────────────────────────

/-- Mint a capability token granted by us to `granteeHash`; sign it. PURE: `nonce` is the
caller's (`mintNonce`); every RUNTIME mint passes one, and an off-protocol test fixture that
signs with a peer's key may pass none. -/
def mintTokenAt (peer : Peer) (createdAt : UInt64) (granteeHash : ByteArray)
    (parent : Option ByteArray) (expiresAt : Option UInt64)
    (grants : List Value) (mintedUnder : Option ByteArray := none)
    (nonce : Option ByteArray := none) (maxDelegationDepth : Option UInt64 := none) : Entity × Entity :=
  let data := [(.text "granter", .bytes peer.identity.identityHash),
               (.text "grantee", .bytes granteeHash),
               (.text "grants", .array grants),
               (.text "created_at", .uint createdAt)]
              ++ (match expiresAt with | some e => [(.text "expires_at", .uint e)] | none => [])
              ++ (match parent with | some p => [(.text "parent", .bytes p)] | none => [])
              ++ (match mintedUnder with | some m => [(.text "minted_under", .bytes m)] | none => [])
              ++ (match nonce with | some n => [(.text "nonce", .bytes n)] | none => [])
              -- core 0.8.4.18 rule 4 (-N): what a mint at a caller's request (or a handshake
              -- under a live entry's chain) carries of the chain's depth; never a ttl caveat.
              ++ (match maxDelegationDepth with
                  | some d => [(.text "delegation_caveats", .map [(.text "max_delegation_depth", .uint d)])]
                  | none => [])
  let token := make "system/capability/token" (.map data)
  (token, EntityCore.Identity.signEntity peer.identity token)

/-- 0.8.3.34 §3.6 / §5.1 *Across a restart*: `nonce`, 16 bytes from a cryptographically secure
source (`IO.getRandomBytes`), on EVERY token this peer mints at runtime — root or self-delegated
child — chosen here and never taken from a request [MUST]. This peer is memory-only, so it takes
§5.1's second branch: every root it mints after a start must differ from every root it minted
before. Configured authority MAY omit it; this peer carries it there too.
BEFORE (until 2026-11-27): no `nonce`; two mints of the same grant at the same millisecond were
one root. -/
def mintNonce : IO ByteArray := IO.getRandomBytes 16

def mintToken (peer : Peer) (granteeHash : ByteArray) (parent : Option ByteArray)
    (grants : List Value) : IO (Entity × Entity) := do
  let now ← EntityCore.Net.nowMs ()
  pure (mintTokenAt peer now granteeHash parent none grants (nonce := some (← mintNonce)))

/-- A ROOT minted DISTINCT from every root this peer already holds a record of (-K §3.2: equal
fields are one token with one record, so *"a peer that means two grants to end separately mints
them distinct"*): `created_at` steps forward one millisecond past a hash already recorded. Used
where two grants of equal scope are distinct authorities (handler grants: one per pattern). -/
def mintDistinctRootAt (peer : Peer) (now : UInt64) (granteeHash : ByteArray)
    (expiresAt : Option UInt64) (grants : List Value) (mintedUnder : Option ByteArray := none) :
    IO (Entity × Entity) := do
  -- Since 0.8.3.34 every runtime mint carries a fresh `nonce` (`mintNonce`), so the step below
  -- can no longer find a recorded byte-identical root; it is kept as a no-op guard.
  let nonce ← mintNonce
  let mut createdAt := now
  for _ in [0:64] do
    let (token, sgn) := mintTokenAt peer createdAt granteeHash none expiresAt grants mintedUnder (some nonce)
    let path := "/" ++ peer.localPeer ++ "/system/capability/issued/" ++ hex token.hash
    if (← EntityCore.Store.hashAt peer.store path).isNone then return (token, sgn)
    createdAt := createdAt + 1
  pure (mintTokenAt peer createdAt granteeHash none expiresAt grants mintedUnder (some nonce))

-- ── §6.9a seed policy ─────────────────────────────────────────────────────────

/-- §3.5's read recipe at an invariant pointer (post-0.8.3.30 C DRAFT 5, §2 item 2): did
`signer` sign the entity with content hash `target`? Construct
`/{peer_id_of(signer)}/system/signature/{hex(target)}`, get the entity there, and verify its
`signature` bytes over `target` under `signer`'s key, the verifier dispatched from `key_type`
(`Identity.verifiesOver`). **The fields locate; the math judges: NO field of the entity is
compared** — not `target`, not `signer`, not its type (the path already names the signer and
the hash). A relabel (F173) at the pointer IS the signer's signature. **An empty path or
bytes that do not verify are *not found here*, never *did not sign*** — and every caller
here is a check of the PEER'S OWN signature (§6.2's grant, §6.9a's seed capability), which
fails closed. A signer with no peer_id (`peerIdOf` none) has no pointer: not found.
(DRAFT 2 compared `target == H` and `signer`; DRAFT 3 withdrew both comparisons.) -/
def signatureFoundAt (peer : Peer) (signer : Entity) (target : ByteArray) : IO Bool := do
  match EntityCore.Identity.peerIdOf signer with
  | none => pure false
  | some pid =>
    match ← EntityCore.Store.getAt peer.store ("/" ++ pid ++ "/system/signature/" ++ hex target) with
    | some sgn => pure (EntityCore.Identity.verifiesOver sgn target signer)
    | none => pure false

/-- Raw grants from a seed-policy entry (§6.9a.0 detached-sig token; or a policy-entry
scope template). §6.9a: "The dispatcher MUST verify the seed cap's signature at
`system/signature/{cap_hash}` before treating the cap as authoritative" — through §3.5's
read recipe (`signatureFoundAt`, post-0.8.3.30 C DRAFT 5): the entity at the local pointer's
bytes must verify over the TOKEN'S hash under the local key; no field of it is compared.
Fails closed: no grants. -/
def seedEntryGrants (peer : Peer) (e : Entity) : IO (List Value) := do
  let grantsOf : List Value := match field e "grants" with | some (.array l) => l | _ => []
  if e.typ == "system/capability/token" then
    if ← signatureFoundAt peer peer.identity.peerEntity e.hash then pure grantsOf else pure []
  else if e.typ == "system/capability/policy-entry" then pure grantsOf
  else pure []

-- ── resolution (included ∪ store) ─────────────────────────────────────────────

/-- `carried := true` is the REQUEST PATH's resolver (-41-B G7, DRAFT 5): a request's chain —
its links, the `system/peer` of each granter, signer and grantee, the signatures over its links
— is read from the request's `included` and from NOWHERE ELSE (§6.5: *"A capability that is not
carried and is named only by hash is not presented"*; §6.8: *"that the content store holds it
admits it for no one"*). The default (`included`, then the store) stays for the readers that are
not a request's chain verification: a mint's frame of an already-verified capability, a stored
authority read through `durableEnv`, persistence. BEFORE (until 2026-12-01): `verifyRequest`
collected and walked the chain through the store too, so a caller's unsigned leaf with `parent`
= any P answered `400 chain_depth_exceeded` exactly when the store held a chain 64 or more deep
under P (G7-b) — one bit about the store, from a name. -/
def resolveHash (peer : Peer) (env : Envelope) (h : ByteArray) (carried : Bool := false) :
    IO (Option Entity) := do
  match includedGet env h with
  | some e => pure (some e)
  | none => if carried then pure none else EntityCore.Store.getByHash peer.store h

/-- ALL `system/signature` entities in `included` targeting `target`. A LIST, never a pick: it
locates, it decides nothing — every check that a named signer signed is `signatureVerifies`
below. (Its one other reader is `keepAuthoritySigs`, which keeps a link's signature only after
§3.5's read-recipe checks — target, the expected granter, the math.) -/
def findSignatures (env : Envelope) (target : ByteArray) : List Entity :=
  (env.included.filter (fun ke =>
    ke.2.typ == "system/signature"
    && (match bytesField ke.2 "target" with | some t => baEq t target | none => false))).map (·.2)

/-- §5.2 `signature_verifies(target, signer_id, signer, included)` (0.8.3.29, F159; the class
rule of post-0.8.3.29 DRAFT 2, F160 item 1) `[MUST]`: true when ANY `system/signature` in
`included` whose `target` is `target` AND whose `signer` is `signerId` verifies against
`signer`'s key. Signatures by other signers, and ones by this signer that do not verify, are
ignored; no verifying one is false (fail-closed). Order-independent by construction.

**Every check in this peer that a named signer signed a target with candidates drawn from an
envelope's `included` IS this predicate** — the request's own signature (`authenticateExec`),
each single-sig chain link (`resolveLink`), each multi-sig constituent and its count
(`rootAuthorityOf`), the session proof in both directions (`connectAuthenticate`,
`authenticateResponderFrame`) and a response's signature (`Transport.signedBy`). There is no
helper that returns ONE candidate by target or by signer: `find_signature` and
`find_signature_by_signer` are gone, because a first match is a selection anyone who can add
to `included` chooses (DRAFT 2 removes the latter from the text).

Post-0.8.3.30 C DRAFT 5 §2 items 2/2a: `target` and `signer` LOCATE candidates in `included`;
each candidate is verified over `target` — the hash ASKED about — under `signer`, the key of
the identity the caller EXPECTS (`Identity.verifiesOver`), never a key the candidate names. -/
def signatureVerifies (env : Envelope) (target signerId : ByteArray) (signer : Entity) : Bool :=
  env.included.any (fun ke =>
    ke.2.typ == "system/signature"
    && (match bytesField ke.2 "target" with | some t => baEq t target | none => false)
    && (match bytesField ke.2 "signer" with | some sr => baEq sr signerId | none => false)
    && EntityCore.Identity.verifiesOver ke.2 target signer)

-- ── §5.5 resolve layer: build the ResolvedChain for the pure verdict ──────────

inductive ChainErr | unreachable | tooDeep
  /-- -41-B G4 / -41-C G11: a `parent` under a hash format this peer does not run — `400
  unsupported_content_hash_format`, named, never looked up or read as a miss. -/
  | unrun

/-- Collect the authority chain leaf→root (§5.5); structural only (no sig work). Walked
from the leaf, the FIRST failing link deciding (-41-C G11): past the depth bound `tooDeep`
(`400 chain_depth_exceeded`, `depth` counting delegations, a root alone being 0); a `parent`
under a format this peer does not run `unrun` (G4); one that does not decode, has a wrong
width, is `ZERO_HASH` or does not resolve `unreachable` (`403`). With `carried := true` the
parents are resolved from the request's `included` alone (G7). -/
partial def collectChain (peer : Peer) (env : Envelope) (cap : Entity) (carried : Bool := false) :
    IO (Except ChainErr (List Entity)) := do
  let rec go (current : Entity) (depth : Nat) (acc : List Entity) :
      IO (Except ChainErr (List Entity)) := do
    if depth > 64 then pure (.error .tooDeep)
    else
      let acc := current :: acc
      match bytesField current "parent" with
      | none => pure (.ok acc.reverse)
      | some ph =>
        match classifyHash ph with
        | .unrun => pure (.error .unrun)
        | .ok => match ← resolveHash peer env ph carried with
                 | some parent => go parent (depth + 1) acc
                 | none => pure (.error .unreachable)
        | _ => pure (.error .unreachable)
  go cap 0 []

/-- core 0.8.4.18 §6.2 *Mints at a caller's request* rule 4 (-N): what the PRESENTED
capability's chain carries to a mint made at `createdAt` (`Capability.mintCaveats`, the minted
authority in the leaf's child's place). The chain resolves through the request's view; it was
verified there, so a link that does not resolve cannot occur, and reads as a denial. -/
def presentedCarry (peer : Peer) (env : Envelope) (cap : Entity) (createdAt : UInt64) :
    IO EntityCore.Capability.MintCarry := do
  match ← collectChain peer env cap with
  | .ok chain => pure (EntityCore.Capability.mintCaveats createdAt chain)
  | .error _ => pure { denied := true, ttl := none, depth := some 0 }

/-- §5.5a per-link granter frame: no granter field → local (multisig M3 root);
single-sig granter resolves to its identity's peer_id; unresolvable / no pubkey
→ none (hard-fail). -/
def linkGranterPeer (peer : Peer) (env : Envelope) (cap : Entity) (carried : Bool := false) :
    IO (Option String) := do
  match bytesField cap "granter" with
  | none => pure (some peer.localPeer)
  | some gh => match ← resolveHash peer env gh carried with
               | some g => pure (EntityCore.Identity.peerIdOf g)   -- §7.4 peer_id_of
               | none => pure none

/-- Resolve one chain entity into a `Capability.ResolvedLink` (granter frame, sig
validity over the FFI, grantee resolvability). -/
def resolveLink (peer : Peer) (env : Envelope) (cap : Entity) (carried : Bool := false) :
    IO EntityCore.Capability.ResolvedLink := do
  let granterPeer ← linkGranterPeer peer env cap carried
  -- §5.5 signature, 0.8.3.29 F159: ANY signature over the link by its granter that verifies
  -- against the granter identity suffices (`signatureVerifies`). This took the FIRST signature
  -- over the link (`findSignature`) and then judged its signer and its bytes, so one extra
  -- signature over the link — a forgery claiming the granter, sorting first — denied an honest
  -- chain (measured: `session_amend_f159_any_link_signature_suffices`, 403).
  let sigValid ← do
    match bytesField cap "granter" with
    | some gh => match ← resolveHash peer env gh carried with
                 | some granter => pure (signatureVerifies env cap.hash gh granter)
                 | none => pure false
    | none => pure false
  let granteeResolvable ← do
    match bytesField cap "grantee" with
    | some gh => pure (← resolveHash peer env gh carried).isSome
    | none => pure false
  let isMultiSig := match field cap "granter" with | some (.map _) => true | _ => false
  pure { entity := cap, granterPeer, sigValid, granteeResolvable, isMultiSig }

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
    (rootPeer : String := peer.localPeer) (carried : Bool := false) :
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
      -- Landed §5.5 M6 (revision 12 withdraws the multi-granter `audience`, 2026-10-11): the
      -- root is accepted only where the LOCAL peer is in `signers` AND its signature over the
      -- root verifies — `isLocal` (derived peer_id, §7.4) and `verified` below; the pure
      -- `multiSigRootOk` asks for a signer that is both. No other field of the granter is read.
      let signers ← signersHashes.mapM (fun sh => do
        let p ← resolveHash peer env sh carried
        let isLocal := match p with
          | some pe => EntityCore.Identity.peerIdOf pe == some peer.localPeer   -- §7.4
          | none => false
        -- `signature_verifies` per constituent (0.8.3.29; DRAFT 2 F160 item 1): any verifying
        -- signature by THIS signer over the root counts it once (M4 counts signers, distinct
        -- by M3, never signatures, so a duplicate cannot inflate the quorum).
        let verified := match p with
          | some pe => signatureVerifies env root.hash sh pe
          | none => false
        -- §5.5 M4 counts the constituent signatures that VERIFY for this request, found in
        -- `included` (never only those already bound). Nothing else enters the count
        -- (revision 12: S-9's "belongs to an unrevoked key" term is withdrawn).
        pure ({ key := hex sh, isLocal, signed := verified, verified } : EntityCore.Capability.ResolvedSigner))
      pure (.multi signers threshold parentNull)
  | _ => do
      -- single-sig: existing behavior
      let isLocal ← (do
        match bytesField root "granter" with
        | some gh => match ← resolveHash peer env gh carried with
                     | some g => pure (EntityCore.Identity.peerIdOf g == some rootPeer)   -- §7.4
                     | none => pure false
        | none => pure false)
      pure (.single isLocal)

/-- The marker path for a revoked hash: `/{local}/system/capability/revocations/{hex}`. -/
def revocationMarkerPath (localPeer : String) (h : ByteArray) : String :=
  "/" ++ localPeer ++ "/system/capability/revocations/" ++ hex h

/-- A marker read that can fail (-K DRAFT 2 §7: *"A store failure on either read is `500
storage_error`, never an absent record or an absent marker"*). `.error` = the read did not
happen. -/
def revocationMarkerExistsE (peer : Peer) (h : ByteArray) : IO (Except String Bool) := do
  match ← EntityCore.Store.tryGetAt peer.store (revocationMarkerPath peer.localPeer h) with
  | .error c => pure (.error c)
  | .ok (some e) => pure (.ok (e.typ != "system/deletion-marker"))
  | .ok none => pure (.ok false)

/-- `revocationMarkerExistsE`, a failed read fail-CLOSED (read as a marker) for the callers
that only decide whether to refuse. -/
def revocationMarkerExists (peer : Peer) (h : ByteArray) : IO Bool := do
  match ← revocationMarkerExistsE peer h with
  | .ok b => pure b
  | .error _ => pure true

/-- §5.1 `is_revoked` as post-0.8.3.25 rev 3 S-7 restates it: a chain is revoked if ANY
link carries a marker — not only the presented token and the root, which is all this
checked until K-23 measured it red. A link that does not resolve is revoked (fail
closed), and so is a cycle. Markers are the sole authority; a capability's own storage
path is never read. Store read — the A-LEAN-2 boundary, kept OUT of the pure core.
`.error` = a marker read failed (-K: `500 storage_error`, never "no marker").

Termination is by FUEL, not `partial`: `collectChain` admits at most 65 links (depth
0‥64), so 64 + 1 steps reach any root it accepts, and running out reads as revoked. -/
def isRevokedE (peer : Peer) (env : Envelope) (cap : Entity) (carried : Bool := false) :
    IO (Except String Bool) := do
  go (64 + 1) cap []
where
  go : Nat → Entity → List ByteArray → IO (Except String Bool)
  | 0, _, _ => pure (.ok true)
  | fuel + 1, current, visited => do
    if visited.any (baEq · current.hash) then return .ok true        -- cycle
    -- Revision 12 S-7: markers are the ONLY revocation authority. Every link is read (no
    -- ancestor short-circuit, no cache); S-9's key-revocation term is withdrawn.
    match ← revocationMarkerExistsE peer current.hash with
    | .error c => return .error c
    | .ok true => return .ok true
    | .ok false => pure ()
    match bytesField current "parent" with
    | none => pure (.ok false)                                       -- root reached
    | some ph => match ← resolveHash peer env ph carried with
                 | none => pure (.ok true)                           -- unresolvable link
                 | some parent => go fuel parent (current.hash :: visited)

/-- `isRevokedE`, a failed marker read fail-closed (revoked). -/
def isRevoked (peer : Peer) (env : Envelope) (cap : Entity) : IO Bool := do
  match ← isRevokedE peer env cap with
  | .ok b => pure b
  | .error _ => pure true

-- ── -K DRAFT 2: the issuance record (§5.1, §5.5 root trust; post-0.8.3.33) ──────────────

/-- K3's record path: `/{local}/system/capability/issued/{hex(h)}`, `h` the root's content
hash. The bound entity IS the token, so the record is one path in the tree. -/
def issuanceRecordPath (localPeer : String) (h : ByteArray) : String :=
  "/" ++ localPeer ++ "/system/capability/issued/" ++ hex h

/-- K3 (post-0.8.3.33 -K DRAFT 2 §5.1): *"Every root whose granter is the local peer … and
which the peer would honor if presented to it, is recorded by binding
`system/capability/issued/{hex(h)}` to its content hash `h`. The operation that signs the root
writes the record BEFORE the root leaves the peer. If the write fails, the operation fails
(`500 storage_error`, `507 storage_full`) and delivers nothing."* The ONE writer of a record by
a peer operation; every K3 site calls it and returns its refusal unchanged. A peer-level write
(like `keep`'s store at a pointer, §6.8), not a write under the minting handler's own grant:
the record is the act of signing, not something a handler does on a caller's behalf. -/
def recordIssuance (peer : Peer) (token : Entity) : IO (Except Outcome Unit) := do
  match ← EntityCore.Store.tryBind peer.store (issuanceRecordPath peer.localPeer token.hash) token with
  | .ok () => pure (.ok ())
  | .error "storage_full" =>
    pure (.error (err 507 "storage_full" (some "the issuance record could not be written: nothing was minted")))
  | .error c =>
    pure (.error (err 500 c (some "the issuance record could not be written: nothing was minted")))

/-- `recordIssuance` where no request is being answered (bootstrap, §6.9a's L0 write-set): a
failed write fails the act itself. -/
def recordIssuanceOrThrow (peer : Peer) (token : Entity) : IO Unit := do
  match ← recordIssuance peer token with
  | .ok () => pure ()
  | .error _ => throw (IO.userError "storage_error: issuance record write failed at bootstrap")

/-- K2's `holds_issuance_record(h)`: the record path is bound and its content hash is `h`.
`.error` = the read failed — `500 storage_error`, never "no record". -/
def holdsIssuanceRecord (peer : Peer) (h : ByteArray) : IO (Except String Bool) := do
  match ← EntityCore.Store.tryHashAt peer.store (issuanceRecordPath peer.localPeer h) with
  | .error c => pure (.error c)
  | .ok (some bound) => pure (.ok (baEq bound h))
  | .ok none => pure (.ok false)

/-- The record sweep (§5.1, SHOULD): drop each record whose root's `expires_at + S` has passed
(`S` = `Capability.SKEW_S_MS`, this peer's declared skew — at that point the record decides
nothing, since the root is EXPIRED at every `F ≥ end + S`). A root with no `expires_at` keeps its
record. A record whose entity cannot be read is KEPT: a failed read never drops one. Dropping
only narrows (an absent record refuses), so it raises no discard record `R`. -/
def sweepIssuanceRecords (peer : Peer) (now : UInt64) : IO Nat := do
  let pfx := "/" ++ peer.localPeer ++ "/system/capability/issued/"
  let mut dropped := 0
  for (path, _) in (← EntityCore.Store.treeSnapshot peer.store) do
    if path.startsWith pfx then
      match ← EntityCore.Store.tryGetAt peer.store path with
      | .ok (some tok) =>
        match uintField tok "expires_at" with
        | some x =>
          if decide (x.toNat + EntityCore.Capability.SKEW_S_MS ≤ now.toNat) then
            if let .ok _ ← EntityCore.Store.tryUnbindReport peer.store path then dropped := dropped + 1
        | none => pure ()
      | _ => pure ()
  pure dropped

/-- The request-free view: DURABLE state only (the store), no `included`. What a reader of
stored authority resolves through (S-10: "decided against durable state, not the request's
view") — a handler grant's or a policy entry's `parent`, read at a later dispatch. -/
def durableEnv : Envelope :=
  { root := make "primitive/any" (.map []), included := [] }

/-- B1 (post-0.8.3.25 rev 14 S-15): a built-in's OWN impure op — a tree write at `path`
(absolute) — must be covered by the handler's own grant at
`system/capability/grants/{pattern}`, read in the local frame (the local peer granted it).
"Every handler, the peer's built-ins included, receives exactly the scope it declares": this
is what makes `ownGrantsFor`'s declarations load-bearing rather than descriptive. A missing
grant covers nothing. -/
def ownWriteOk (peer : Peer) (pattern path : String) : IO Bool := do
  match ← EntityCore.Store.getAt peer.store (EntityCore.Capability.grantPathFor peer.localPeer pattern) with
  | none => pure false
  | some g => pure (EntityCore.Capability.checkPathPermission peer.localPeer "put" path g "system/tree")

/-- A refusal of a built-in's own write: a coverage check RAN and denied (§3.3's split), so
`capability_denied`, not `permission_denied`. -/
def ownWriteRefusal (path : String) : Outcome :=
  err 403 "capability_denied" (some s!"the handler's own grant does not cover {path}")

/-- What a stored entry's `minted_under` IS, read ONCE for every reader (-F F6's one predicate;
§11.3 F9): absent (or `null`, which §1.3 makes absent — -F Amendment 3 §12.3), a byte string (the
presented capability's content hash), or PRESENT, NOT NULL AND NOT A BYTE STRING — text, an
integer, a map. The third is an entry that DOES NOT DECODE (*"An
entry that does not decode, or whose chain does not resolve, still fails the naming closed"*,
-F §11.3) and it is NEVER read as absent: absent means a grant the peer made for itself, so
reading a malformed field as absent would admit the entry as peer-own authority with no chain
to check. Every reader refuses it — handler-grant validation (`validateOwnGrantAt`: a missing
grant, 403 `permission_denied`), policy resolution (`policyEntryLive`: matches and grants
nothing) — and the withdrawal's naming (`issuedRootsFor`) cannot judge it: it names the roots it
can and reports itself incomplete (-F Amendment 5 F14; BEFORE until 2026-12-07 it ERRORED on it,
naming nothing; and `null` was malformed).
BEFORE (until 2026-12-07): every reader called `bytesField`, which answers `none` for a
non-bytes value, so such an entry was read as carrying no `minted_under`. -/
inductive MintedUnder
  | absent
  | hash (ph : ByteArray)
  | malformed

def mintedUnderOf (e : Entity) : MintedUnder :=
  match field e "minted_under" with
  | none => .absent
  -- -F Amendment 3 §12.3 (and §1.3: null is equivalent to absent): `minted_under: null` is
  -- ABSENT at every reader, never an entry that does not decode. BEFORE (2026-12-07, A2):
  -- `.malformed`, so a null-carrying grant was a missing grant and a null-carrying policy entry
  -- was dead.
  | some .null => .absent
  | some (.bytes b) => .hash b
  | some _ => .malformed

/-- The chain rule 4 reads for STORED authority (core 0.8.4.18 §6.2 *Mints at a caller's request*
rule 4, "a hop is a holder"): `head`, then each hop — `minted_under` where the link carries it,
else §5.5's `parent` — resolved from durable state (rule 3 persisted it), to the link with
neither. For a policy entry, `head` is the token its `minted_under` names; for a handler's
own-behalf mint, the handler's grant. `none` where a hop does not decode or resolve, or past the
depth bound.
OURS, decided 2026-12-21 (routed to arch): the walk follows `minted_under` at EVERY hop. The text:
*"the chain this rule reads is the grant followed by the chain its minted_under names"*, and
*"every mint a handler makes on its own behalf, is bounded by the caveats of the caller whose
request created that authority"*; a grant *"carries no delegation_caveats of its own: a later
mint by the handler reads them through its minted_under"*. Read as §5.5's chain of the named
token alone, a handler two own-behalf hops down reads [G2, G1] and the caller's caveats drop out.
BEFORE (2026-12-21, first build): `collectChain` over the named token (parent links only).
PLANT P-N-HOP (follow `parent` only) -> Selftest's "N H" deny row red. -/
def storedMintChain (peer : Peer) (head : Entity) : IO (Option (List Entity)) := do
  let mut acc : List Entity := []
  let mut cur := head
  for _ in [0:65] do
    acc := cur :: acc
    let hop : Option ByteArray ← match mintedUnderOf cur with
      | .malformed => return none
      | .hash h => pure (some h)
      | .absent => pure (bytesField cur "parent")
    match hop with
    | none => return some acc.reverse
    | some h =>
      match ← EntityCore.Store.getByHash peer.store h with
      | some nx => cur := nx
      | none => return none
  pure none

/-- The ONE stored-authority predicate: what every reader of a stored entry carrying
`minted_under` asks (§6.2 0.8.3.26 *Mints at a caller's request* rule 3) — a handler grant at
dispatch (`validateOwnGrantAt`) and a policy entry wherever it is resolved (`policyEntryLive`:
`authenticate`, `renew`, `request`). One function, so the readers cannot split (-F F6), and it
judges validity and revocation at EVERY link of the chain (-F Amendment 2 F8). The withdrawal's
naming (`issuedRootsFor`) does NOT ask it (Amendment 2 F9; until 2026-12-07 it did, to skip what
both readers refuse).

`ph` (the entry's `minted_under`: the presented capability's content hash, recorded by
`register` or `configure`) is resolved through DURABLE state, then the chain the minting peer
KEPT (`retainAuthority`) is walked by `parent` to its root, and every link of it that carries its
own `minted_under` is read the same way (2026-12-21, below). What is re-read after the mint: that
the chain is still held (a link no longer held → `refused`), every link's validity interval, and
every link's revocation (`isRevokedE`). Signatures and linkage were verified when the chain was
persisted and cannot change. `parent` here is not a §5.5 chain link: no linkage is checked across
the `minted_under` hop.

§5.1 (*"A stored entry carrying `minted_under` does not read its root's record"*), as core -F
Amendment 1 F6 rules it (§6.8 item 5 now says so and points at §5.1): the ROOT's issuance record
is NOT re-read. A dropped record ends the root's presentation at this peer (§5.2 step 4b,
`issuanceRecordStep`), and nothing built under it; a `revoke` ends both.
BEFORE (2026-12-01 to 2026-12-07): -41-C F9 (§6.8 item 5's *"and the root's issuance record"*) —
the root's record was re-read here, so a dropped record ended every handler and policy entry
built under that root.

`live chain` (leaf first, root last) = valid; `refused` = expired, revoked, or a link that does
not resolve; `readError` = a marker read failed (a reader that only decides whether to refuse
fails closed on it). -/
inductive StoredAuthority
  | live (chain : List Entity)
  | refused
  | readError (why : String)

def storedAuthorityVerdictF : Nat → Peer → ByteArray → UInt64 → IO StoredAuthority
  | 0, _, _, _ => pure .refused
  | fuel + 1, peer, ph, now => do
  match ← EntityCore.Store.getByHash peer.store ph with
  | none => pure .refused
  | some p =>
    match ← collectChain peer durableEnv p with
    | .error _ => pure .refused
    | .ok chain =>
      -- -H H1 + §5.5's NEVER_MATCH pass (`chainStructurallyValid`): every link of the persisted
      -- chain (the `minted_under` hop included) is a `system/capability/token` carrying no
      -- unmatchable `handlers`/`resources` pattern, or the stored authority is refused (§6.5's
      -- dispatch-time grant validation answers a missing grant, 403 permission_denied).
      if !EntityCore.Capability.chainStructurallyValid peer.localPeer chain then return .refused
      let linkOk (l : Entity) : Bool :=
        EntityCore.Capability.temporalFieldsRepresentable l
        && (match EntityCore.Capability.linkValidity l now with | .valid => true | _ => false)
      if !chain.all linkOk then return .refused
      match ← isRevokedE peer durableEnv p with
      | .error c => pure (.readError c)
      | .ok true => pure .refused
      | .ok false =>
        -- OURS, decided 2026-12-21 (F370's reading, at rule 3): the read follows `minted_under`
        -- at EVERY hop. A link of the kept chain that itself carries `minted_under` (a handler's
        -- grant, when its handler minted on its own behalf) is read the same way, so revoking
        -- the caller's token ends every grant built under it, however many own-behalf hops down.
        -- BEFORE (until 2026-12-21): `parent` links only; a grant two own-behalf hops below a
        -- revoked C stayed live. PLANT P-V-HOP (drop this loop) -> mnV's H2 and H3 rows red.
        for l in chain do
          match mintedUnderOf l with
          | .malformed => return .refused
          | .absent => pure ()
          | .hash h =>
            match ← storedAuthorityVerdictF fuel peer h now with
            | .live _ => pure ()
            | other => return other
        pure (.live chain)

/-- `storedAuthorityVerdictF` with the walk's depth bound (fail closed past it). -/
def storedAuthorityVerdict (peer : Peer) (ph : ByteArray) (now : UInt64) : IO StoredAuthority :=
  storedAuthorityVerdictF 65 peer ph now

/-- `storedAuthorityVerdict` as a reader that only decides whether to refuse asks it: `true` =
the link is valid and unrevoked. A failed read is `false` (fail closed). The reader decides what
a failure means: dispatch treats the grant as missing (§6.8, 403 `permission_denied`); a mint
treats the entry as matching and granting nothing (§6.2 `configure`). -/
def parentValid (peer : Peer) (ph : ByteArray) (now : UInt64) : IO Bool := do
  match ← storedAuthorityVerdict peer ph now with
  | .live _ => pure true
  | _ => pure false

/-- -F Amendment 3 F12 (§12.3; §6.2 `configure`'s *"…still matches and grants nothing, as does an
entry stored at a policy path that does not decode as a policy entry, its `minted_under`
included"*): does a `system/capability/policy-entry` DECODE, by its type's members as this peer
reads them — `peer_pattern` text (the type's one required member besides `grants`); `grants` an
array every element of which is a readable grant entry (`grant_readable`: `configure` refuses an
unreadable one, so only a corrupted store holds it, and the whole entry is then dead rather than
its readable siblings applying); `expires_at` and `ttl_ms` absent, `null` or a uint;
`minted_under` absent, `null` or a byte string (A2: a non-bytes value does not decode); `notes`
absent, `null` or text. Where the text does not say what "does not decode" covers, the
fail-closed reading is taken: every member the type declares, at its declared type. An entry
that does not decode is DEAD: it matches (it is found by its path), grants
nothing, and suppresses `default` — never read as absent (which would fall back to `default`)
and never as live (`policyEntryLive`, every resolution: authenticate, renew, request). Another
type at a policy path (a token: the §6.9a owner seed) is judged by `seedEntryGrants`.
BEFORE (until 2026-12-07): only a non-bytes `minted_under` killed an entry; a non-uint
`expires_at` read as absent and the entry was LIVE with no end, a non-uint `ttl_ms` was ignored. -/
def policyEntryDecodes (e : Entity) : Bool :=
  let opt (k : String) (ok : Value → Bool) : Bool :=
    match field e k with
    | none | some .null => true
    | some v => ok v
  -- AL3: the token-shaped seed (§6.9a's owner cap) is decoded as that shape, only its
  -- `minted_under` tested; any other type at a policy path is dead (BEFORE: decoded as live).
  if e.typ == "system/capability/token" then
    opt "minted_under" (fun v => match v with | .bytes _ => true | _ => false) else
  if e.typ != "system/capability/policy-entry" then false else
  let isUint (v : Value) : Bool := match v with | .uint _ => true | _ => false
  let isText (v : Value) : Bool := match v with | .text _ => true | _ => false
  (match field e "peer_pattern" with | some (.text _) => true | _ => false)
  && (match field e "grants" with
      -- AL3: grant members are NOT judged here (§3.6: an unreadable grant grants nothing
      -- where it is read). BEFORE: one unreadable member killed the whole entry.
      | some (.array _) => true
      | _ => false)
  && opt "expires_at" isUint && opt "ttl_ms" isUint
  && opt "minted_under" (fun v => match v with | .bytes _ => true | _ => false)
  && opt "notes" isText

/-- -F Amendment 5 F14 (§14.1): what the withdrawal's naming (`issuedRootsFor`) returns — the
roots it judged AND the entries it could not, so it cannot be read as complete when it is not
(*"the naming names every root it can judge and reports that it is incomplete"*). The shape is
ours (§14.1: *"The shape of "reports" is not fixed by this text"*).
BEFORE (until 2026-12-07): `Except String (List Entity)` — an error and no roots. -/
structure IssuedRoots where
  /-- Every unrevoked root naming the identity as grantee that the naming could judge,
  deduplicated by root hash. -/
  roots : List Entity
  /-- Each stored entry the naming could not judge: (its path, why). -/
  unjudged : List (String × String)

/-- F14: the naming is complete iff it judged every entry of the authority it reads. -/
def IssuedRoots.complete (n : IssuedRoots) : Bool := n.unjudged.isEmpty

/-- -F F3 (§6.2 *Withdrawal reaches live connections through `revoke`*, [MUST] to be able to,
SHOULD expose), as Amendment 1 §10.2 widens it and Amendment 3 F10 unfilters it: every UNREVOKED
root, EXPIRED OR NOT, whose grantee is `identityHash` and which this peer holds —

  (a) through its issuance record (`system/capability/issued/{hex(h)}`): the tokens
      `authenticate` and `renew` delivered and those `request` minted alike, since every root is
      recorded at mint (§5.1) and a mint revokes nothing (§4.2, F1); and
  (b) as a link of a chain a stored entry carrying `minted_under` persisted (*Mints at a caller's
      request* rule 3; §6.5): every handler grant at `system/capability/grants/…` and every
      policy entry at `system/capability/policy/…` that carries `minted_under` (or, on a stored
      grant, a legacy `parent`) is walked — the `minted_under` hop, then each token's `parent` —
      to its root, the link with neither, and that root is named if its grantee is the identity.
      This is what reaches a root whose record was dropped (§5.1) while what was built under it
      stays live (F6): without it a complete withdrawal leaves that authority standing.

the union, deduplicated by root hash. A complete withdrawal is the policy write, then `revoke` of
every root this names. No issuer check: root trust admitted every stored root when it was
persisted (§5.5 *Root trust*).

-F Amendment 5 F14 (§14.1), WHAT IT READS: the authority this peer stores, in its OWN namespace —
`/{local}/system/capability/grants/…` (a handler's grant, §6.8 item 5), `…/policy/…` (a policy
entry) — and the issuance records at `…/issued/…`. These are this peer's only homes of stored
authority (no extension here stores authority for later, §6.5). An entity anywhere else that
carries a field named `minted_under` — an `app/` path, a copy under another peer's namespace — is
data no reader honors, and the naming neither reads it nor fails on it.

-F Amendment 5 F14, WHAT IT CANNOT JUDGE: an entry of that authority whose root cannot be known —
a record or stored entry that cannot be read (the read fails, or its path is bound to an entity
this peer does not hold, F15 §14.2), a record that binds another root or names no grantee, a
stored entry that does not decode as the authority stored at its home (its `data` not a map,
at either home — 0.8.4.10 §6.2; a policy entry failing F12's `policyEntryDecodes`; at a grant
path, anything but a `system/capability/token`) or whose
`minted_under` is present and not a byte string, whose
`minted_under` link or chain does not resolve (a cycle or an over-deep chain included), whose root
names no grantee, or a marker read that fails — does NOT stop the naming: it names every root it
CAN judge and lists that entry's path in `unjudged`. The naming is complete iff `unjudged` is
empty, and a withdrawal is not complete while it is not (`IssuedRoots.complete`). A stored entry
is walked to its root WHATEVER THE STATE OF ITS CHAIN'S OTHER LINKS (-F Amendment 2 F9, §11.3):
an entry its readers refuse because an interior link is expired or revoked still names its root.
The only filter is the root's (grantee, unrevoked): the naming reads NO CLOCK (-F Amendment 3
F10, §12.1). `now` is kept in the signature and unread. `minted_under` absent or `null` (§1.3)
rests on no root: judged, names nothing.
BEFORE (until 2026-12-07, Amendment 5): it FAILED CLOSED — `IO (Except String (List Entity))`,
and any entry it could not judge (F9's *"still fails the naming closed"*) answered `.error` and
NO roots, so one undecodable entry blocked every withdrawal at the peer.
BEFORE (until 2026-12-07, Amendment 1): an entry the shared predicate (`storedAuthorityVerdict`)
refused — expired, revoked, a link that does not resolve — was skipped.
BEFORE (until 2026-12-07, Amendment 3): a root at or past `expires_at + S` was not named. -/
def issuedRootsFor (peer : Peer) (identityHash : ByteArray) (_now : UInt64) : IO IssuedRoots := do
  let base := "/" ++ peer.localPeer ++ "/system/capability/"
  let issuedPfx := base ++ "issued/"
  let grantsPfx := base ++ "grants/"
  let policyPfx := base ++ "policy/"
  let mut roots : List Entity := []
  let mut unjudged : List (String × String) := []
  let add (acc : List Entity) (r : Entity) : List Entity :=
    if acc.any (fun x => baEq x.hash r.hash) then acc else acc ++ [r]
  -- F14: the tree is snapshotted once, and only the three prefixes under THIS peer's
  -- `system/capability/` are read; every other path is skipped unread.
  for (path, h) in (← EntityCore.Store.treeSnapshot peer.store) do
    -- (a) the issuance records
    if path.startsWith issuedPfx then
      let seg := (path.drop issuedPfx.length).toString
      match ← EntityCore.Store.tryEntryAt peer.store path h with
      | .error c => unjudged := unjudged ++ [(path, s!"record unreadable ({c})")]
      -- F15 (§14.2): bound to an entity this peer does not hold.
      | .ok none => unjudged := unjudged ++ [(path, "record bound to an entity this peer does not hold")]
      | .ok (some e) =>
        if hex e.hash != seg then unjudged := unjudged ++ [(path, "record binds another root")] else
        match bytesField e "grantee" with
        | none => unjudged := unjudged ++ [(path, "record names no grantee")]
        | some grantee =>
          if baEq grantee identityHash then
            match ← revocationMarkerExistsE peer e.hash with
            | .error c => unjudged := unjudged ++ [(path, s!"marker read failed ({c})")]
            | .ok true => pure ()
            | .ok false => roots := add roots e
    -- (b) the stored entries carrying `minted_under` (§10.2)
    else if path.startsWith grantsPfx || path.startsWith policyPfx then
      match ← EntityCore.Store.tryEntryAt peer.store path h with
      | .error c => unjudged := unjudged ++ [(path, s!"stored entry unreadable ({c})")]
      -- F15 (§14.2, its last paragraph): an entry whose bound entity this peer does not hold
      -- cannot be judged.
      | .ok none => unjudged := unjudged ++ [(path, "bound to an entity this peer does not hold")]
      | .ok (some e) =>
        -- F14 (§14.1: *"one that does not decode … does not stop it"*): an entry at an authority
        -- home that does not decode as what is stored there — at a policy path, F12's test
        -- (`policyEntryDecodes`); at a grant path, a `system/capability/token` (-H H2: decoding
        -- as a capability includes the type) — is listed as unjudged, and its `minted_under` is
        -- STILL walked below, so a root it names is named. A bound deletion marker is no entry.
        -- Fail-closed reading (the text does not say whether an entry whose `minted_under`
        -- reads but whose other members do not is judged): it is not, so the withdrawal is
        -- not reported complete while it is stored.
        -- 0.8.4.10 §6.2 *Withdrawal* (*"one that does not decode (its `data` not a map
        -- included)"*): an entry whose `data` is not a map does not decode, at either home.
        -- BEFORE (until 2026-12-08): only the TYPE was tested at a grant path, and a token at a
        -- policy path only its `minted_under` (`policyEntryDecodes`' token arm); a
        -- `system/capability/token` whose `data` was a CBOR integer, text or array read as an
        -- own-act root (no `minted_under`), was not listed, and the naming reported COMPLETE.
        -- The test is here, not in `policyEntryDecodes`, whose other reader (`policyEntryLive`)
        -- is unchanged.
        if e.typ != "system/deletion-marker" then
          let isMap := match e.data with | .map _ => true | _ => false
          let decodes := isMap && (if path.startsWith policyPfx then policyEntryDecodes e
                                   else e.typ == "system/capability/token")
          if !decodes then unjudged := unjudged ++ [(path, "does not decode as the authority stored there")]
        -- The hop the readers follow, and only it: `validateOwnGrantAt` and `policyEntryLive`
        -- read `minted_under` alone, so a root reached through a legacy `parent` is one a
        -- `revoke` would not end there, and naming it would claim a withdrawal that is not.
        match mintedUnderOf e with
        | .absent => pure ()   -- rests on no root (`null` is absent, §1.3)
        -- F12/F14: present, not null, not a byte string — the entry does not decode.
        | .malformed =>
          if !unjudged.any (·.1 == path) then unjudged := unjudged ++ [(path, "minted_under does not decode")]
        | .hash ph =>
          -- -F Amendment 2 F9 (§11.3): the chain is walked to its root WHATEVER THE STATE OF
          -- ITS OTHER LINKS; the only filter is the root's own (grantee, unrevoked; no clock).
          match ← EntityCore.Store.getByHash peer.store ph with
          | none => unjudged := unjudged ++ [(path, "the minted_under link does not resolve")]
          | some p =>
            match ← collectChain peer durableEnv p with
            | .error _ => unjudged := unjudged ++ [(path, "the chain does not resolve")]
            | .ok chain =>
              match chain.getLast? with
              | none => unjudged := unjudged ++ [(path, "the chain has no root")]
              | some root =>
                match bytesField root "grantee" with
                | none => unjudged := unjudged ++ [(path, "the root names no grantee")]
                | some grantee =>
                  if baEq grantee identityHash then
                    match ← revocationMarkerExistsE peer root.hash with
                    | .error c => unjudged := unjudged ++ [(path, s!"marker read failed for the root ({c})")]
                    | .ok true => pure ()
                    | .ok false => roots := add roots root
  pure { roots, unjudged }

/-- `keep`'s identity, key-type and bytes checks (b–d below), in that order, shared by the
peer's own keep (`keepCore`) and a remote caller's (`signatureHandler`, 0.8.3.32). Answers the
signature and identity entities as carried, the target, and the signer's peer_id. -/
def keepAdmit (sigKvs idKvs : List (Value × Value)) :
    Except Outcome (Entity × Entity × ByteArray × String) :=
  let unverified (m : String) : Except Outcome (Entity × Entity × ByteArray × String) :=
    .error (err 400 "signature_unverified" (some m))
  let unsupported : Except Outcome (Entity × Entity × ByteArray × String) :=
    .error (err 400 "unsupported_key_type" (some "keep: a key_type this peer cannot verify"))
  let sig := make "system/signature" (.map sigKvs)
  let identity := make "system/peer" (.map idKvs)
  let keyOf (k : Value) : Option String := match k with | .text t => some t | _ => none
  let names := idKvs.map (fun kv => keyOf kv.1)
  let exactlyTwo := idKvs.length == 2 && names.contains (some "public_key") && names.contains (some "key_type")
  let signerOk := match bytesField sig "signer" with | some sh => baEq sh identity.hash | none => false
  if !(exactlyTwo && signerOk) then
    unverified "keep: identity is not the identity the signature's signer names"
  else if textField identity "key_type" != some "ed25519" then unsupported
  else match bytesField sig "target" with
  | none => unverified "keep: the signature names no target"
  | some target =>
    if !EntityCore.Identity.verifiesOver sig target identity then
      unverified "keep: the signature does not verify over its target under its signer's key"
    else match EntityCore.Identity.peerIdOf identity with
    | none => unsupported
    | some pid => .ok (sig, identity, target, pid)

/-- `keep`'s step f, the PEER'S OWN write at the signer's invariant pointer, unless what is
there already verifies; the identity goes to the content store either way. -/
def keepStore (peer : Peer) (sig identity : Entity) (target : ByteArray) (pid : String) : IO Outcome := do
  let ptr := "/" ++ pid ++ "/system/signature/" ++ hex target
  let already ← match ← EntityCore.Store.getAt peer.store ptr with
    | some cur => pure (EntityCore.Identity.verifiesOver cur target identity)
    | none => pure false
  EntityCore.Store.putEntity peer.store identity
  if !already then EntityCore.Store.bind peer.store ptr sig
  pure (ok (make "system/signature/keep-result"
    (.map [(.text "path", .text ptr), (.text "stored", .bool !already)])))

/-- The PEER'S OWN `system/signature:keep`, steps b–f (post-0.8.3.30 C §2 item 3c; the ORDER is
ruled at DRAFT 6: *"It checks in this order, and answers the first that fails"*), used by the
peer's own handlers (`keepAuthoritySigs`, `register` — C DRAFT 7 item 3c: *"a handler of the
peer's own keeps one through `keep` as well"*): any signer, and held = bound anywhere or
retained. `sigKvs` / `idKvs` are the two maps AS CARRIED. b–d are `keepAdmit` and f is
`keepStore`, which a remote caller's keep (`signatureHandler`) shares; e is this road's alone.
BEFORE (until 2026-11-09, X-2): the keep OPERATION (`signatureHandler`) took this road too, so a
remote caller learned whether the peer held an entity at a path it could not read.

b. `identity` is the identity `signer` names only when its RAW map has EXACTLY the two members
   `{public_key, key_type}` (read off the decoded CBOR map, never re-encoded from a struct
   that would drop a third) AND the content_hash of `{type: "system/peer", data: <that map>}`
   (ECF, §4.5a item 1a) equals the signature's `signer` → else `400 signature_unverified`.
c. a `key_type` this peer cannot verify (anything but `"ed25519"`: Ed448, ML-DSA-65, SLH-DSA,
   every Reserved code) → `400 unsupported_key_type` (C DRAFT 6, §1.5).
   BEFORE (DRAFT 5): `400 signature_unverified`, the text's code then.
d. the `signature` bytes do not verify, strictly (§7.3), over `target` under `identity`'s key
   → `400 signature_unverified`. The fields locate (pointer and key are those `signer` and
   `target` name), so a relabel is refused here.
e. `target` is not HELD — bound at a path or retained (`Store.held`), never mere content-store
   presence (C DRAFT 6) → `404 target_not_held`. BEFORE (DRAFT 5): `getByHash`.
f. if the pointer already holds an entity whose bytes verify over `target` under the
   identity's key (§2 item 2: no field compared) nothing changes and the answer is `stored:
   false`; otherwise the signature entity is stored there, `stored: true`. In both cases the
   identity is stored in the content store. Result `system/signature/keep-result {path,
   stored}`. -/
def keepCore (peer : Peer) (sigKvs idKvs : List (Value × Value)) : IO Outcome := do
  match keepAdmit sigKvs idKvs with
  | .error o => pure o
  | .ok (sig, identity, target, pid) =>
    if !(← EntityCore.Store.held peer.store target) then
      return err 404 "target_not_held" (some "keep: this peer does not hold the signed entity")
    keepStore peer sig identity target pid

/-- The in-process form of a keep-request: a signature entity and the identity that signed it,
through `keepCore` (steps b–f). Used by the peer's own handlers. -/
def keepEntity (peer : Peer) (sig identity : Entity) : IO Outcome :=
  match sig.data, identity.data with
  | .map s, .map i => keepCore peer s i
  | _, _ => pure (err 400 "invalid_params" (some "keep: signature and identity are DATA maps"))

/-- B5 (rev 14 S-15 + S-10; companion item 20, DRAFT 7): *"A handler that stores a capability
to wield or present after the request stores, as its own effect, every link, and then keeps
each link's signature with its granter's identity (system/signature:keep, which stores the
identity). The links are held for as long as the authority is."* `register` and `configure`
call these on the caller's PRESENTED capability before recording its hash as `parent`, in
THREE steps (C DRAFT 10 item 3c):
1. `retainAuthority`: every link of its chain (leaf → root) into the content store, RETAINED
   against `owner` (`Store.retain` — the declared retention C DRAFT 6's *held* reads), where
   `owner` is the entity whose binding is the authority the chain serves: the policy entry
   `configure` binds, or the handler grant `register` binds;
2. the handler binds `owner`;
3. `keepAuthoritySigs`: each `system/signature` over a link, LOCATED in `included` by `target`
   (the link) and `signer` (one of THAT LINK's granters, resolved through the request's view to
   a `system/peer`), kept through `keepEntity` with that granter's identity — `keep` re-judges
   it (b–f) and stores the identity. A carried signature by anyone else is never offered.
THE ORDER IS LOAD-BEARING: `keep` refuses a target that is not held (step e), and a link
retained for an owner not yet bound is not held — keeping before step 2 answers every link
`404 target_not_held` and stores no signature.
No `system/peer` is stored as a separate step: a carried identity that signs no link (the leaf
grantee) is not stored.
BEFORE (until 2026-11-03): one `persistAuthority` retained with no owner and kept in the same
pass (C DRAFT 6–9: a retention never ended).
BEFORE (2026-10-25, DRAFT 5): every granter AND grantee `system/peer` was stored as its own
step, and each verified signature was bound at its pointer directly, under a
`/*/system/signature/*` grant in the writing handler's own scope (`ownWriteOk`). C DRAFT 7
item 3c: no grant over any `system/signature/` path, the peer's own handlers included.
Returns the chain (empty when it does not collect), for `keepAuthoritySigs`. -/
def retainAuthority (peer : Peer) (env : Envelope) (cap owner : Entity) : IO (List Entity) := do
  match ← collectChain peer env cap with
  | .error _ => pure []
  | .ok chain =>
    for link in chain do
      EntityCore.Store.putEntity peer.store link
      EntityCore.Store.retain peer.store link.hash owner.hash
    pure chain

/-- Step 3 of the B5 persistence (see `retainAuthority`): keep each link's signature, located
in `included`, with its granter's identity — only once the owner is bound. -/
def keepAuthoritySigs (peer : Peer) (env : Envelope) (chain : List Entity) : IO Unit := do
    for link in chain do
      let granterHashes : List ByteArray := match field link "granter" with
        | some (.bytes g) => [g]
        | some (.map _) => match (field link "granter").bind (fun g => mapGet g "signers") with
          | some (.array xs) => xs.filterMap (fun x => match x with | .bytes b => some b | _ => none)
          | _ => []
        | _ => []
      for sg in findSignatures env link.hash do
        if let some sh := bytesField sg "signer" then
          -- the EXPECTED signer: one of this link's granters, never whoever the field names
          if granterHashes.any (baEq · sh) then
            if let some sp := ← resolveHash peer env sh then
              if sp.typ == "system/peer" then
                let _ ← keepEntity peer sg sp

/-- §6.2 0.8.3.26 `configure`: an entry is live iff the entry itself passes §5.5's four tests
(`linkValidity`, created_at first, at this peer's `now` and skew) — for a
`system/capability/policy-entry` that is its `expires_at` (set by `configure` from the caller's
token), for the §6.9a token-shaped seed its whole interval and its `created_at` — and its
`parent` (the caller's token) passes `parentValid`, through durable state. An entry the peer
wrote itself carries neither and is live. A dead entry still MATCHES
(`matchedPolicyEntryOf`); liveness decides only what it grants.
K-08l-1 (core 0.8.4.11 §5.5 *Validity*, arch -08-l §3 item 1): the entry is judged by the same
four-test predicate as every link of its `minted_under` chain (`storedAuthorityVerdict`).
BEFORE (until 2026-12-08): `intervalValidity none (some expires_at)` — no start and no
`created_at` test, so a seed token created an hour ahead (with a past `not_before`) was live. -/
def policyEntryLive (peer : Peer) (e : Entity) (now : UInt64) : IO Bool := do
  -- -F Amendment 3 F12: an entry that does not decode as a policy entry is DEAD.
  if !policyEntryDecodes e then return false
  if EntityCore.Capability.linkValidity e now != .valid then return false
  match mintedUnderOf e with
  | .absent => pure true
  | .hash ph => parentValid peer ph now
  | .malformed => pure false   -- does not decode: refused, never read as absent

/-- §6.2 0.8.3.26 `configure`: "An entry that is expired, or whose `parent` is expired or
revoked, still matches and grants nothing: it suppresses the fallback exactly as an entry with
empty `grants` does." This is that entry as a mint reads it: `grants` empty, and no
`expires_at` bound ("A mint under a LIVE entry ... gives its token an `expires_at` no later than
the entry's"). Its `ttl_ms` is kept, as an empty entry's is (§4.4 *A handshake mint's lifetime
is its policy entry's*). -/
def deadEntryView (e : Entity) : Entity :=
  make "system/capability/policy-entry" (.map
    ([(.text "grants", .array [])]
     ++ (match uintField e "ttl_ms" with | some t => [(.text "ttl_ms", .uint t)] | none => [])))

/-- §6.2's resolution, exact-match-or-`default`-fallback: hex, then Base58, then
`default`. `none` = no entry matches (the §4.4 floor alone). A bound deletion marker is no
entry (removal restores fallback, CAP-3). An entry that is expired, or whose `parent` is
expired or revoked (`policyEntryLive`), still MATCHES and grants nothing (§6.2 0.8.3.26
`configure`): it is answered as `deadEntryView`, and the lookup does NOT fall through to
`default` — a restriction never lapses into `default`.

-F Amendment 5 F15 (§14.2; §6.2 `configure`, *"…or whose bound entity this peer does not hold"*):
a policy path BOUND to a hash whose entity this peer does not hold MATCHES (the binding is at the
path) and is DEAD (what it holds cannot be read): it is answered as `unheldEntryView` — no
grants, no `ttl_ms`, no `expires_at` — so every reader of the matched entry (the handshake's seed,
`deriveSeedGrantsTtl`, at `authenticate` and `renew`; `request`'s ceiling, `mintBounded`) gives
the floor alone and never `default`. If the bytes return (sync, a fetch by hash), the entry is
read as written. A bound deletion marker is no entry (CAP-3), as before.
BEFORE (until 2026-12-07): resolution read the path through `Store.getAt`, which answers `none`
for a bound hash not held, so the entry read as ABSENT and the lookup fell through to `default`. -/
def unheldEntryView : Entity :=
  make "system/capability/policy-entry" (.map [(.text "grants", .array [])])

def matchedPolicyEntryOf (peer : Peer) (keyHash : ByteArray) (peerId : Option String) : IO (Option Entity) := do
  let base := "/" ++ peer.localPeer ++ "/system/capability/policy/"
  let now ← EntityCore.Net.nowMs ()
  let live (path : String) : IO (Option Entity) := do
    match ← EntityCore.Store.hashAt peer.store path with
    | none => pure none
    | some h =>
      match ← EntityCore.Store.getByHash peer.store h with
      | none => pure (some unheldEntryView)   -- F15: bound, not held: matches, dead
      | some e =>
        if e.typ == "system/deletion-marker" then pure none
        else if ← policyEntryLive peer e now then pure (some e) else pure (some (deadEntryView e))
  match ← live (base ++ hex keyHash) with
  | some e => pure (some e)
  | none =>
    let byId ← match peerId with
      | some pid => live (base ++ pid)
      | none => pure none
    match byId with
    | some e => pure (some e)
    | none => live (base ++ "default")

def matchedPolicyEntry (peer : Peer) (remotePeer : Entity) (remotePeerId : String) : IO (Option Entity) :=
  matchedPolicyEntryOf peer remotePeer.hash (some remotePeerId)

/-- §6.9a authenticate-time derivation: dual-form lookup (hex → Base58 → default),
then UNION the matched scope with the §4.4 discovery floor (v7.62 §8). Also answers the
MATCHED entry's `ttl_ms` — revision 11 (A-49): the handshake mint's lifetime is the matched
entry's landed §3.6 `ttl_ms`, `default` included; absent → no lifetime; no entry matched (the
floor alone) → none, and no forced floor expiry is built. -/
def deriveSeedGrantsTtl (peer : Peer) (remotePeer : Entity) (remotePeerId : String) :
    IO (List Value × Option UInt64 × Option UInt64) := do
  let entry ← matchedPolicyEntry peer remotePeer remotePeerId
  let policyGrants ← match entry with | none => pure [] | some e => seedEntryGrants peer e
  let grants := if policyGrants.isEmpty then discoveryFloor else discoveryFloor ++ policyGrants
  -- (grants, the entry's ttl_ms, the entry's expires_at — rev 14 S-15: the token's
  -- `expires_at` is no later than the entry's).
  pure (grants, entry.bind (fun e => uintField e "ttl_ms"), entry.bind (fun e => uintField e "expires_at"))

def deriveSeedGrants (peer : Peer) (remotePeer : Entity) (remotePeerId : String) : IO (List Value) := do
  pure (← deriveSeedGrantsTtl peer remotePeer remotePeerId).1

/-- The §5.5 verdict on a collected chain, rooted at THIS peer: resolve every link
(granter frame, signature, grantee), build the root authority, sample `now` once, and
ask the pure `Capability.verifyChain`. -/
def chainVerdictOf (peer : Peer) (env : Envelope) (chain : List Entity) :
    IO EntityCore.Capability.ChainVerdict := do
  if !EntityCore.Capability.chainStructurallyValid peer.localPeer chain then return .deny   -- -H H1 + NEVER_MATCH
  let links ← chain.mapM (resolveLink peer env)
  let auth ← match chain.getLast? with
    | some root => rootAuthorityOf peer env root
    | none => pure (.single false)
  let now ← EntityCore.Net.nowMs ()
  pure (EntityCore.Capability.verifyChain { links, rootAuthority := auth } peer.localPeer now)

/-- §5.2 request verdict (the §4.6/F20 401-vs-403 split + 400 depth + the §5.5
401 unresolvable-grantee carve-out). `expired`, `notYetValid` (S-6/S-8) and `revoked`
(L-18) are 403s DECIDED here and ANSWERED by `dispatch` after `check_permission`, so the
pinned order holds: chain, scope and expiry (403), then revocation of every link and key
(403) — an out-of-scope capability answers `capability_denied` whatever else is wrong. -/
inductive ReqVerdict | allow | authnFail | authzDeny | chainTooDeep | unresolvableGrantee
  | expired | notYetValid | revoked
  /-- A record or marker read failed — `500 storage_error`, never an absence. -/
  | storageError
  /-- §5.2 step 4b (0.8.3.34): a root this peer signed whose issuance record it does not hold
  — `403 capability_denied`, DEFERRED like `expired`/`notYetValid`/`revoked` and decided after
  them: its own step after revocation, so no earlier step's code depends on whether a record is
  held.
  BEFORE (2026-11-19 → 11-27, -K DRAFT 2): `revokedUnrecorded` — the record was read at root
  trust (the chain step, `rootTrustRecord`) and answered at once, `capability_revoked` when a
  link carried a marker, else `capability_denied`, ahead of scope and validity. -/
  | noRecord
  /-- -41-B G4: an address the request path resolves — `author`, `capability`, the leaf
  `grantee`, a `parent`, a single-sig `granter`, an interior `grantee`, any listed multisig
  signer — is under a hash format this peer does not run: `400
  unsupported_content_hash_format`, NAMED by `request`, at the step that resolves it. -/
  | unsupportedFormat
  /-- Core -L (0.8.4.14, §1.5 *Where this binds*, §5.2 steps 2 and 3): the `author`, or a
  single-sig `granter` the chain walk reaches before any other link test fails, resolves to an
  identity whose `key_type` this peer does not verify (§7.3) — `400 unsupported_key_type`,
  never `401` / `403`. -/
  | unsupportedKeyType
  deriving BEq

/-- §5.2 step 2, author authentication (signature over the exec) — the 401 class.
`some author-hash` when SOME signature over the root, by the author, verifies.

**Amendment DRAFT 2, D-5 (F136) — a security ruling.** This took the FIRST signature over
the root (`findSignature`) and refused when its signer was not the author, so a third party
on a `plain` path denied an honest request by adding ANY signature over its root, by any
signer, that sorted first in `included` (measured: `session_amend_d5_…`, `401`). Now any
author signature that verifies suffices, the others are ignored, and the verdict is
order-independent; a request with no verifying author signature is `401` as before. Since
0.8.3.29 it is `signatureVerifies` itself (the D-5 filter-then-any helper is removed with
`find_signature_by_signer`, post-0.8.3.29 DRAFT 2 F160 item 5). -/
def authenticateExec (env : Envelope) : Option ByteArray :=
  let exec := env.root
  match bytesField exec "author" with
  | none => none
  | some a =>
    match includedGet env a with
    | none => none
    | some author =>
      if signatureVerifies env exec.hash a author then some a else none

/-- The §5.5 verdict with S-6's validity codes, on a collected chain rooted at THIS peer. -/
def chainOutcomeOf (peer : Peer) (env : Envelope) (chain : List Entity) (carried : Bool := false) :
    IO EntityCore.Capability.ChainOutcome := do
  if !EntityCore.Capability.chainStructurallyValid peer.localPeer chain then return .deny   -- -H H1 + NEVER_MATCH
  let links ← chain.mapM (resolveLink peer env · carried)
  let auth ← match chain.getLast? with
    | some root => rootAuthorityOf peer env root (carried := carried)
    | none => pure (.single false)
  let now ← EntityCore.Net.nowMs ()
  pure (EntityCore.Capability.classifyChain { links, rootAuthority := auth } peer.localPeer now)

/-- Core -L (0.8.4.14; §1.5 *Where this binds*, §5.5 `verify_capability_chain`): is the chain
step's verdict `400 unsupported_key_type`? Root trust runs first — a root whose granter's
`key_type` this peer does not verify has no `peer_id_of`, so root trust denies (`403`, §1.5's
"a chain root is the exception"). Then the per-level loop, leaf first: the first link that fails
a structural test decides, and the key-type test opens a link's signature step, so a link whose
single-sig `granter` resolves under a `key_type` this peer does not verify answers `400` unless a
link nearer the leaf failed first. A multi-granter's signer of such a type is not counted and
refuses nothing (§5.5's M4 loop, `rootAuthorityOf` — `verifiesOver` verifies no other type).
Validity is not judged here (it is §5.2 step 4's, after scope): the prefix is walked untimed. -/
def chainKeyTypeRefused (peer : Peer) (env : Envelope) (chain : List Entity) (carried : Bool := false) :
    IO Bool := do
  let unverified ← chain.mapM (fun l => do
    match bytesField l "granter" with
    | some gh => match ← resolveHash peer env gh carried with
      -- core -C Am. 9 row 69: a granter naming no key_type string is not refused for its key
      -- type; its signature verifies nothing (403). PLANT P-69G: drop `namesKeyType g &&`.
      | some g => pure (EntityCore.Identity.namesKeyType g && !EntityCore.Identity.verifiesKeyType g)
      | none => pure false
    | none => pure false)
  if !unverified.any id then return false
  let links ← chain.mapM (resolveLink peer env · carried)
  let auth ← match chain.getLast? with
    | some root => rootAuthorityOf peer env root (carried := carried)
    | none => pure (.single false)
  pure (EntityCore.Capability.rootAuthorityOk auth
        && EntityCore.Capability.firstFailIsUnverifiedKey peer.localPeer unverified 0 links)

/-- A well-formed, non-zero `system/hash` (§1.2): a format-code varint this peer can
read followed by a digest of that code's length. Only SHA-256 (`0x00`, 32 bytes) here. -/
def wellFormedHash (h : ByteArray) : Bool :=
  match EntityCore.Codec.Varint.varintDecode h with
  | some (0, n) => h.size == n + 32 && !h.data.all (· == 0)
  | _ => false

/-- §5.2 step 4b (0.8.3.34), `holds_issuance_record` of the chain's ROOT, for a chain checked
against THIS peer — its own step, AFTER scope, validity and revocation (`verifyRequest` reaches
it only on a chain that verified and is unrevoked, so root trust has already made the root this
peer's: a single-signature root it signed, or a quorum root it co-signed). `none` = the record is
held; `noRecord` = it is not (`403 capability_denied`, deferred past scope); `storageError` = the
read failed (`500 storage_error`, never an absence). A multi-signature root's record is the local
peer's record of having signed it (the same path, keyed by the root's hash).

Only THIS site reads a record. The §1.4 PD-2 presented-authority arm
(`targetMintedPeersRelaxation`) verifies a root the TARGET signed and cannot hold its record; a
stored entry carrying `minted_under` (`storedAuthorityVerdict`) reads its chain's links, not
the root's record (§5.1, -F F6); a handler's own grant is §6.8's validation, not this walk.

BEFORE (2026-11-19 → 11-27, -K DRAFT 2 K2): `rootTrustRecord`, read in root trust's branch
after the granter test and AHEAD of scope, validity and revocation; with no record it answered
`capability_revoked` when a link carried a held marker (the marker pin), else
`capability_denied`, at once. Since 0.8.3.34 a revoked root answers `capability_revoked` at the
revocation step whether or not its record is held, and an unrecorded root that is also out of
scope or expired answers scope's or validity's code first. -/
def issuanceRecordStep (peer : Peer) (chain : List Entity) : IO (Option ReqVerdict) := do
  let some root := chain.getLast? | return some .authzDeny
  match ← holdsIssuanceRecord peer root.hash with
  | .error _ => pure (some .storageError)
  | .ok true => pure none
  | .ok false => pure (some .noRecord)

/-- -41-B G4 at the chain step, over the COLLECTED chain (leaf first): every address inside
it that the walk resolves — each single-sig `granter`, each INTERIOR `grantee` (the leaf's was
tested before collection), and EVERY entry of a multi-granter's `signers`, whatever count the
threshold would reach (DRAFT 7: §5.5's M4 loop and root check stop early, so a test made only
where a signer happens to be looked up would answer one root two ways by its place in the
list). A candidate signature's `signer` is only COMPARED (§5.2 `signature_verifies`), never
resolved, so it is never tested here (G4 arm (d)): refusing it would let anyone who can add to
`included` deny an honest request. `minted_under` is a presence test, not a resolution. -/
def chainHasUnrunAddress (chain : List Entity) : Bool :=
  let unrun (h : ByteArray) : Bool := classifyHash h == .unrun
  (chain.zipIdx).any (fun (l, i) =>
    (match field l "granter" with
     | some (.bytes g) => unrun g
     | some (.map _) =>
       match (field l "granter").bind (fun g => mapGet g "signers") with
       | some (.array xs) => xs.any (fun x => match x with | .bytes b => unrun b | _ => false)
       | _ => false
     | _ => false)
    || (i > 0 && (match bytesField l "grantee" with | some g => unrun g | none => false)))

/-- §5.2 request verification → the verdict. The order, as 0.8.3.41 states it and -41-B
G4/G7 and -41-C G10/G11 settle it (the drafts at protocol 51ce6d6):

1. the `author`: under a format this peer does not run → `400
   unsupported_content_hash_format`, named (G4: §1.2 refuses an address *"at the point anything
   resolves it"*, never as a miss); not carried, or no signature by it over the root verifies
   → `401` (any verifying author signature suffices, D-5).
2. the `capability`: under an unrun format → the named `400`; not carried → `403`.
3. the leaf's `grantee`, which reads only the leaf, BEFORE anything is resolved (G10, G11):
   absent, not decoding, or `ZERO_HASH` (recognized by value before any format test, -41-A Z1)
   → `401 unresolvable_grantee`; under an unrun format → the named `400`; any other not
   well-formed (a wrong width) → `401`; not the `author` → `403`. (The author it equals was
   resolved from `included` at step 1, so no lookup follows.)
4. the chain, collected ONCE over what the request CARRIES (G7, `collectChain (carried :=
   true)`), the first failing link from the leaf deciding: too deep `400
   chain_depth_exceeded`; a `parent` under an unrun format the named `400`; one that does not
   decode or is not carried `403`.
5. the `minted_under` test over that collection (B C-10); `null` is absent.
5a. §5.5's pass (1), over every link, the STRUCTURAL tests: a `system/capability/token` (-H
   H1), M3 (`m3Valid`, -K K2, 0.8.4.13), and no `handlers`/`resources` pattern that
   canonicalizes to `NEVER_MATCH` (0.8.4.11) — `chainStructurallyValid` → `403`.
6. pass (2), every address that collection reached, format-tested (G4, `chainHasUnrunAddress`).
7. passes (3) root trust and (4) link by link (`chainOutcomeOf`), then validity, revocation
   (`isRevokedE` walks the same carried links; its marker reads stay store reads) and the
   issuance record — the last three DECIDED here and ANSWERED by `dispatch` after scope.

BEFORE (until 2026-12-01): the chain was collected and walked through `included` ∪ the
store (G7's disclosure); the leaf grantee also had to resolve through the store; and an
address under an unrun format was read as a miss (`401` / `403`) rather than named. -/
def verifyRequest (peer : Peer) (env : Envelope) : IO ReqVerdict := do
  let exec := env.root
  let authorH := bytesField exec "author"
  -- 1. the author's format (G4), then its key type (-L), then authentication.
  if let some a := authorH then
    if classifyHash a == .unrun then return .unsupportedFormat
    -- core -L (0.8.4.14, `verify_request` step 2): an author that resolves under a `key_type`
    -- this peer does not verify is `400 unsupported_key_type`, before the signature test.
    if let some author := includedGet env a then
      -- core -C Am. 9 row 69: an author naming no key_type string is not the named 400; its
      -- signature verifies nothing (401, below). On the dispatch road the admission arm (the
      -- `err 400 "unsupported_key_type"` below `verifyRequest`'s caller) answers first, so this
      -- arm is shadowed there and kept identical to it; P-69A plants THAT arm (measured
      -- 2026-12-21: dropping this conjunct alone turned nothing red).
      if EntityCore.Identity.namesKeyType author && !EntityCore.Identity.verifiesKeyType author then
        return .unsupportedKeyType
  match authenticateExec env with
  | none => pure .authnFail
  | some a =>
    -- 2. the capability's format (G4), then whether it is carried.
    let capH := bytesField exec "capability"
    if let some c := capH then
      if classifyHash c == .unrun then return .unsupportedFormat
    match capH.bind (includedGet env) with
    | none => pure .authzDeny
    | some cap =>
      -- 3. the leaf grantee (G10 / G11 / G4), by value and by hash, before any resolution.
      match bytesField cap "grantee" with
      | none => return .unresolvableGrantee
      | some g =>
        match classifyHash g with
        | .zero | .malformed | .wrongWidth => return .unresolvableGrantee
        | .unrun => return .unsupportedFormat
        | .ok => if !baEq g a then return .authzDeny
      -- 4. one collection, over what the request carries (G7).
      match ← collectChain peer env cap (carried := true) with
      | .error .tooDeep => pure .chainTooDeep         -- §4.10(b) → 400
      | .error .unrun => pure .unsupportedFormat      -- G4 → 400, named
      | .error .unreachable => pure .authzDeny        -- broken chain → 403
      | .ok chain =>
        -- 5. B C-10 (ruled): a presented capability that carries `minted_under` — on any
        -- link of the presented chain — is refused 403 capability_denied. S-15's
        -- `minted_under` marks a grant minted at a caller's request (the handler's own
        -- dispatch authority, grantee = this peer); it is never a bearer credential.
        -- PRESENCE, whatever the value's type: a link carrying a `minted_under` that is not a
        -- byte string carries `minted_under` (BEFORE until 2026-12-07: `bytesField`, so a text
        -- one was read as absent and the link presented). `null` is ABSENT (§1.3; -F
        -- Amendment 3 §12.3): a link with `minted_under: null` does not carry it (BEFORE until
        -- 2026-12-07: refused).
        if chain.any (fun l => match field l "minted_under" with
            | none | some .null => false
            | some _ => true) then return .authzDeny
        -- 5a. -H H1: every collected link is a `system/capability/token`, and §5.5's NEVER_MATCH
        -- pass: none carries a `handlers`/`resources` pattern that canonicalizes to the sentinel
        -- — the M3 loop in `verify_capability_chain`, before the address-format test and before
        -- any signature; 403 capability_denied.
        if !EntityCore.Capability.chainStructurallyValid peer.localPeer chain then return .authzDeny
        -- 6. G4: every address inside the collection.
        if chainHasUnrunAddress chain then return .unsupportedFormat
        -- 6a. core -L (0.8.4.14, `verify_capability_chain`'s per-level loop): a single-sig
        -- `granter` under a `key_type` this peer does not verify, at the first link from the
        -- leaf that fails, after root trust → `400 unsupported_key_type`, named.
        if ← chainKeyTypeRefused peer env chain (carried := true) then return .unsupportedKeyType
        -- 7. The issuance record is NOT read here (0.8.3.34 §5.2 step 4b): it is its own step
        -- after revocation, below.
        match ← chainOutcomeOf peer env chain (carried := true) with
        | .unresolvableGrantee => pure .unresolvableGrantee   -- §5.5 401 carve-out
        | .deny => pure .authzDeny
        | o =>
          if o == .expired then pure .expired
          else if o == .notYetValid then pure .notYetValid
          else match ← isRevokedE peer env cap (carried := true) with
            | .error _ => pure .storageError
            | .ok true => pure .revoked
            | .ok false =>
              -- §5.2 step 4b (0.8.3.34): the issuance record of the root, after revocation.
              match ← issuanceRecordStep peer chain with
              | some v => pure v
              | none => pure .allow

-- ── §6.13(b) handler-facing outbound dispatch ─────────────────────────────────

/-- How far ahead an unprotected outbound EXECUTE's `expires_at` is set (§4.2a): 60 s. -/
def outboundExpiryMs : Nat := 60000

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
  -- (-I's `openConnectionOnly` gate stood here 0.8.4.12 → 0.8.4.13; core -O removed the mode at
  -- 0.8.4.15. The seam itself — `conn.outbound`, a session tracked in either direction — is the
  -- general road every handler-made outbound EXECUTE takes, and stays.)
  match ← conn.outbound.get with
  | none => pure none
  | some send =>
    let requestId ← conn.nextOutRequestId
    -- Amendment DRAFT 2, D-6 (F137) — THE SENDER'S HALF, on the GENERAL execute path: "a
    -- connect EXECUTE is SENT with no `author` and no `capability`" (§4.2a). A connection
    -- path is the session's own operation: no author, no capability, no audience, no
    -- signature, nothing carried. (`Transport.writeFramed` refuses one that slips anyway.)
    if EntityCore.Wire.isConnectionUri uri then
      let exec := make "system/protocol/execute"
        (.map ([(.text "request_id", .text requestId), (.text "uri", .text uri),
                (.text "operation", .text operation), (.text "params", toCbor params)]
               ++ (match resource with | some r => [(.text "resource", r)] | none => [])))
      return some (← send { root := exec, included := [] } deadlineMs)
    -- `audience` names the peer the request is for (§3.2, 0.8.3.26): this seam sends on
    -- the session, so that is the session's authenticated peer.
    let exec0 := EntityCore.Wire.makeExecute requestId uri operation params
                  peer.identity.identityHash (capability.map (·.hash)) resource
                  (← conn.remotePeerId.get)
    -- §4.2a (K-09c-3): an authored request sent over a binding that is NOT secure (`plain`) is
    -- unprotected, so it carries `expires_at` or the receiver refuses it `400 invalid_request`.
    -- 60 s ahead, or the request's own deadline when that is longer. Over a secure binding the
    -- request is the session peer's own and needs none (unchanged). BEFORE (until 2026-12-10):
    -- never set, so every authored outbound EXECUTE over `plain` was refused at its target.
    let exec ← if (← conn.channel.get).secure then pure exec0 else do
      let now ← EntityCore.Net.nowMs ()
      let ttl := max outboundExpiryMs (deadlineMs.getD 0)
      pure (EntityCore.Model.make exec0.typ (match exec0.data with
        | .map kvs => .map (kvs ++ [(.text "expires_at", .uint (now + UInt64.ofNat ttl))])
        | d => d))
    let execSig := EntityCore.Identity.signEntity peer.identity exec
    let credCarried : List (ByteArray × Entity) :=
      match capability with
      | none => []
      | some cap => (cap.hash, cap) :: (granterPeers ++ capabilitySignatures).map (fun e => (e.hash, e))
    let included := credCarried ++
                    [ (peer.identity.identityHash, peer.identity.peerEntity),
                      (execSig.hash, execSig) ]
    some <$> send { root := exec, included } deadlineMs

-- ── connect: the session's own operations (§4.1, §4.4, §4.6, §4.7) ─────────────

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

/-- The responder's declaration (§3.8 `hello`, §4.5): authored at the floor format
(§4.5a item 1b — `make` hashes ECFv1-SHA-256), with this peer's declared skew `S`
(§5.5) as `skew_ms`. -/
def helloEntity (peer : Peer) (now : UInt64) : Entity :=
  make "system/protocol/connect/hello"
    (.map [(.text "peer_id", .text peer.localPeer),
           (.text "protocols", .array [.text "entity-core/1.0"]),
           (.text "timestamp", .uint now),
           (.text "hash_formats", .array [.text "ecfv1-sha256"]),
           (.text "key_types", .array [.text "ed25519"]),
           (.text "skew_ms", .uint (UInt64.ofNat EntityCore.Capability.SKEW_S_MS))])

/-- An entity's content hash recomputed at the floor format, as every connect frame is
authored (§4.5a item 1b) — never the wire-supplied `content_hash` (§4.6 hardening). -/
def floorHash (e : Entity) : ByteArray := EntityCore.ContentHash.contentHash 0 e.typ e.data

/-- This peer's session proof for `role` over binding value `h`, and its signature (§4.6,
0.8.3.27): it names the binding the session runs on (`channel`, §4.0a's registered name)
and covers the declaration it is sent with (`declarations`, that entity's content hash: the
`hello` root for the responder, the `authenticate` params for the initiator). -/
def sessionProof (peer : Peer) (role : String) (h : ByteArray) (declarations : ByteArray)
    (channel : EntityCore.Channel.Binding := .ecs) : Entity × Entity :=
  let proof := make "system/protocol/connect/session-proof"
    (.map [(.text "role", .text role), (.text "peer_id", .text peer.localPeer),
           (.text "channel", .text channel.name),
           (.text "declarations", .bytes declarations),
           (.text "binding", .bytes h)])
  (proof, EntityCore.Identity.signEntity peer.identity proof)

/-- §4.6 step 1's `channel` and `declarations` (and §4.7's same check at the initiator),
on every binding (0.8.3.27): the proof's `channel` names the binding this session runs on,
and its `declarations` is the content hash of the declaration it arrived with. **A proof
with no `channel` or no `declarations` fails** — the fold retired the arm that accepted
their absence. `none` = holds. -/
def proofChannelDeclarationsFault (proof declared : Entity)
    (channel : EntityCore.Channel.Binding := .ecs) : Option String :=
  match field proof "channel" with
  | none => some "proof carries no channel"
  | some (.text c) =>
    if c != channel.name then some "proof names another binding" else
    match field proof "declarations" with
    | none => some "proof carries no declarations"
    | some (.bytes d) => if !baEq d (floorHash declared) then some "proof covers other declarations" else none
    | some _ => some "proof declarations is not a hash"
  | some _ => some "proof channel is not text"

/-- The responder's first frame (§4.1, §4.4) at `now`: root its `hello`; `included` its
`system/peer`, its `session-proof` (`role: "responder"`, `binding: h`, `channel`) and the
signature. It answers no request and receives no response. -/
def responderFirstFrameAt (peer : Peer) (h : ByteArray) (channel : EntityCore.Channel.Binding)
    (now : UInt64) : Envelope :=
  let hello := helloEntity peer now
  let (proof, sig) := sessionProof peer "responder" h hello.hash channel
  { root := hello,
    included := [ (peer.identity.identityHash, peer.identity.peerEntity),
                  (proof.hash, proof), (sig.hash, sig) ] }

def responderFirstFrame (peer : Peer) (h : ByteArray) (channel : EntityCore.Channel.Binding := .ecs) :
    IO Envelope := do
  pure (responderFirstFrameAt peer h channel (← EntityCore.Net.nowMs ()))

/-- The included entities of one type. -/
def includedOfType (env : Envelope) (typ : String) : List Entity :=
  (env.included.filter (fun ke => ke.2.typ == typ)).map (·.2)

/-- The one `session-proof` an envelope carries. Two or more is no proof: "the included
proof" is singular (§4.6 step 1, §4.7), and choosing among several is a choice the text
does not license, so it fails closed. -/
def theSessionProof (env : Envelope) : Option Entity :=
  match includedOfType env "system/protocol/connect/session-proof" with
  | [p] => some p
  | _ => none

/-- The members §3.8 declares on `hello` without `optional: true`, each present and of
its declared type, plus the optional ones' types when present. -/
def helloWellFormed (hello : Entity) : Bool :=
  let protosOk := match textArrayField hello "protocols" with | some (some (_ :: _)) => true | _ => false
  let optList (k : String) := match textArrayField hello k with | some none => false | _ => true
  (textField hello "peer_id").isSome && protosOk && (uintField hello "timestamp").isSome
    && optList "hash_formats" && optList "key_types"
    && (match field hello "skew_ms" with | none | some (.uint _) => true | _ => false)

/-- The initiator authenticates the responder before it identifies itself `[MUST]`
(§4.7, 0.8.3.26): the checks on the responder's first frame, in order. `.ok sysPeer` =
authenticated, and `sysPeer` is THE candidate that satisfied the identity check — the caller
records it and never selects again (post-0.8.3.29 DRAFT 2, F160 item 6); `.error reason` = end
the session with no frame. `dialed` is the peer the dial named, `h` the initiator's own binding.

**F160 item 3 (DRAFT 2) — one condition over one candidate.** *"Some `system/peer` in
`included` has `peer_id_of` equal to [the dialed peer] and a `key_type` the initiator can verify,
and a signature in `included` over the proof, whose `signer` is that entity's content hash,
verifies against that entity's key. The three hold of one candidate; the frame passes if any
candidate satisfies all three."* This took the FIRST `system/peer` deriving the dialed peer and
then judged its `key_type` and its signature, so a decoy — the same key with an extra data
member, so the same `peer_id` under another content hash — examined first ended the handshake.
Two `system/peer` entities in one frame are not refused (§4.4's "exactly one" is the proof).

**DRAFT 3 (F170) — the candidate is THE identity entity.** *"some `system/peer` in `included`
whose content hash is the floor hash of its own `{public_key, key_type}` (§4.5a item 1a), with
`peer_id_of` …"*: the floor-hash condition is a FOURTH conjunct of the one condition, not a
tie-break among satisfying candidates. A `system/peer` with any further data member derives the
same `peer_id` under another hash and is NOT the identity entity, even when its own signature
over the proof verifies — so at most one candidate per key satisfies, and item 6's reader has one
entity to take. Until DRAFT 3 this kept the floor-hash candidate when one satisfied, **otherwise
the first satisfying one** — so a frame carrying only a same-key decoy with its own verifying
signature passed, and the session recorded the decoy (every later response, signed under the
honest hash, then discarded). That fallback is gone: no floor identity, no pass. -/
def authenticateResponderFrame (env : Envelope) (dialed : String) (h : ByteArray)
    (channel : EntityCore.Channel.Binding := .ecs) : Except String Entity := Id.run do
  -- (1) the root is a hello
  if env.root.typ != "system/protocol/connect/hello" then return .error "root is not a hello"
  let some proof := theSessionProof env | return .error "no single session-proof"
  -- (2) the proof's peer_id is the peer it dialed
  if textField proof "peer_id" != some dialed then return .error "proof names another peer"
  -- (5) role "responder", binding our own h
  if textField proof "role" != some "responder" then return .error "proof role is not responder"
  match bytesField proof "binding" with
  | some b => if !baEq b h then return .error "proof binds another session"
  | none => return .error "proof carries no binding"
  -- (5′) its `channel` names the binding the initiator dialed, and its `declarations` is
  -- the content hash of the `hello` it arrived with (0.8.3.27)
  if let some fault := proofChannelDeclarationsFault proof env.root channel then return .error fault
  -- (3)+(4)+(6), ONE condition over ONE candidate (F160 item 3, DRAFT 3 F170): the candidate
  -- IS the identity entity — its content hash is the floor hash of its own `{public_key,
  -- key_type}` (§4.5a item 1a; `peerEntityOfPubkey` is that entity for the one key_type this
  -- initiator verifies) — its peer_id_of is the dialed peer, its key_type is one this initiator
  -- can verify, and a signature over the proof by THAT entity's content hash verifies against
  -- THAT entity's key. No fallback: a candidate that is not the floor identity never satisfies.
  let isFloorIdentity (p : Entity) : Bool := match bytesField p "public_key" with
    | some k => baEq (EntityCore.Identity.peerEntityOfPubkey k).hash p.hash
    | none => false
  let chosen := (includedOfType env "system/peer").find? (fun p =>
    textField p "key_type" == some "ed25519"
    && isFloorIdentity p
    && EntityCore.Identity.peerIdOf p == some dialed
    && signatureVerifies env proof.hash p.hash p)
  let some sysPeer := chosen
    | return .error "no system/peer that is the floor identity entity, derives the dialed peer, has a verifiable key_type and verifies the proof's signature"
  -- (7) the hello's peer_id equals the proof's and is canonical
  if textField env.root "peer_id" != some dialed then return .error "hello names another peer"
  if !EntityCore.PeerId.isCanonicalPeerId dialed then return .error "hello peer_id not canonical"
  -- (8) every member §3.8 declares without optional: true
  if !helloWellFormed env.root then return .error "hello lacks a required member"
  return .ok sysPeer

/-- `authenticateResponderFrame`'s verdict alone: `none` = authenticated. -/
def checkResponderFrame (env : Envelope) (dialed : String) (h : ByteArray)
    (channel : EntityCore.Channel.Binding := .ecs) : Option String :=
  match authenticateResponderFrame env dialed h channel with
  | .ok _ => none
  | .error why => some why

/-- The initiator's `authenticate` (§4.6): an EXECUTE on `system/protocol/connect` with no
`author` and no `capability`, params the `authenticate` entity, `included` its
`system/peer`, its `session-proof` (`role: "initiator"`) and the signature. `grant`, when
given, is this peer's capability for the responder (§4.4) and its bundle rides in
`included`. -/
def authenticateEnvelope (peer : Peer) (requestId : String) (h : ByteArray)
    (grant : Option (Entity × List Entity) := none) (channel : EntityCore.Channel.Binding := .ecs) :
    IO Envelope := do
  let now ← EntityCore.Net.nowMs ()
  let params := make "system/protocol/connect/authenticate"
    (.map ([(.text "peer_id", .text peer.localPeer),
            (.text "public_key", .bytes peer.identity.publicKey),
            (.text "key_type", .text "ed25519"),
            (.text "protocols", .array [.text "entity-core/1.0"]),
            (.text "timestamp", .uint now),
            (.text "hash_formats", .array [.text "ecfv1-sha256"]),
            (.text "key_types", .array [.text "ed25519"])]
           ++ (match grant with | some (g, _) => [(.text "grant", g.data)] | none => [])))  -- a bare record (NTS §2.8)
  let exec := make "system/protocol/execute"
    (.map [(.text "request_id", .text requestId), (.text "uri", .text "system/protocol/connect"),
           (.text "operation", .text "authenticate"), (.text "params", toCbor params)])
  let (proof, sig) := sessionProof peer "initiator" h params.hash channel
  let base : List (ByteArray × Entity) :=
    [ (peer.identity.identityHash, peer.identity.peerEntity), (proof.hash, proof), (sig.hash, sig) ]
  -- `included` is a map: an entity the grant's bundle shares with the proof's (this
  -- peer's own `system/peer`) is carried once.
  let carried : List Entity := match grant with | some (_, es) => es | none => []
  let extra := carried.filter (fun (e : Entity) => !base.any (fun kv => baEq kv.1 e.hash))
  pure { root := exec, included := base ++ extra.map (fun e => (e.hash, e)) }

/-- The handshake's mint (§4.4, revision 11 B2): `expires_at = created_at + ttl_ms` of the
matched policy entry when it has one (`ttl_ms 0` → `expires_at = created_at`, landed §5.6
rule 2; an unrepresentable sum drops the term, rule 3), else none. *"A handshake never
returns a capability that is revoked"*: this peer mints fresh at every handshake and reuses
nothing, so the one way to hand back a dead token is a mint byte-identical to a revoked one
(same grantee, grants and millisecond); `created_at` then steps BACK one millisecond, past
the collision. (A `ttl_ms 0` entry's token is never valid; that is what the entry says.) -/
def handshakeMintAt (peer : Peer) (now : UInt64) (granteeHash : ByteArray) (grants : List Value)
    (ttl : Option UInt64) (entryExpiry : Option UInt64 := none)
    (carry : Option EntityCore.Capability.MintCarry := none) : IO (Entity × Entity) := do
  -- rev 14 S-15: `expires_at` = MIN_DEFINED(created_at + ttl_ms, the entry's expires_at).
  -- core 0.8.4.18 §4.4 (-N, Am. 5): and within the chain's least max_delegation_ttl (`carry`,
  -- `handshakeCarry`), the token carrying the depth it gives.
  let expOf (c : UInt64) : Option UInt64 :=
    EntityCore.Capability.minDefined [ttl.bind (fun t => EntityCore.Capability.addTtl c t), entryExpiry,
      carry.bind (·.ttlTerm c)]
  let depth := carry.bind (·.depth)
  -- Since 0.8.3.34 every runtime mint carries a fresh `nonce` (`mintNonce`), so the step-back
  -- below can no longer find a byte-identical revoked mint; it is kept as a no-op guard.
  let nonce ← mintNonce
  let mut createdAt := now
  for _ in [0:64] do
    let (token, sgn) := mintTokenAt peer createdAt granteeHash none (expOf createdAt) grants (nonce := some nonce)
                          (maxDelegationDepth := depth)
    if !(← revocationMarkerExists peer token.hash) then return (token, sgn)
    createdAt := createdAt - 1
  pure (mintTokenAt peer createdAt granteeHash none (expOf createdAt) grants (nonce := some nonce)
          (maxDelegationDepth := depth))

def handshakeMint (peer : Peer) (granteeHash : ByteArray) (grants : List Value)
    (ttl : Option UInt64) (entryExpiry : Option UInt64 := none)
    (carry : Option EntityCore.Capability.MintCarry := none) : IO (Entity × Entity) := do
  handshakeMintAt peer (← EntityCore.Net.nowMs ()) granteeHash grants ttl entryExpiry carry

/-- core 0.8.4.18 §4.4 (-N, Am. 5): *"A handshake mint is bounded by the caveats of the chain its
live policy entry was minted under [MUST]"*, `renew` included — what `Capability.mintCaveats`
gives the chain the LIVE matched entry's `minted_under` names, read from durable state (the chain
configure persisted), with the token in the child's place. Where it denies (reachable only for an
entry whose grants are empty, which configure does not refuse), the handshake does not refuse:
depth 0. An entry with no `minted_under` (the peer's own configuration) imposes none; a dead
entry (answered as `deadEntryView`, which carries none) bounds nothing it no longer grants.
PLANTS P-N-HS (no carry) / P-N-HS0 (a denial carries no depth) -> the oracle's
caveat_mint_handshake_* rows red. -/
def handshakeCarry (peer : Peer) (remotePeer : Entity) (remotePeerId : String) (now : UInt64) :
    IO (Option EntityCore.Capability.MintCarry) := do
  match ← matchedPolicyEntry peer remotePeer remotePeerId with
  | some e => match mintedUnderOf e with
    | .hash mu => match ← EntityCore.Store.getByHash peer.store mu with
      | some tok => match ← storedMintChain peer tok with
        | some chain => pure (some (EntityCore.Capability.mintCaveats now chain))
        | none => pure none
      | none => pure none
    | _ => pure none
  | none => pure none

/-- The grant the granter delivers to `remotePeer` now (§4.2, §4.4): floor ∪ the matched
policy entry, minted with that entry's lifetime — one function for `authenticate`, `renew`
and the dialer's reciprocal grant (`Transport`), so the three cannot drift.

-F F1 (§4.2, [MUST]): a mint revokes nothing. A token minted for an identity, at
`authenticate` or `renew`, at either end (the dialer's reciprocal grant comes through here
too), leaves every earlier token of that identity as it was: no marker is written and no record
is dropped because this mint happened. An earlier token ends when it expires, is revoked, or its
record is dropped for the peer's own bound (`sweepIssuanceRecords`, below); a withdrawal names
every one (`issuedRootsFor`, -F F3).
BEFORE (until 2026-12-07): -P (0.8.3.38) and B1 (0.8.3.41) — a fresh mint wrote a marker on the
live handshake token last recorded for the identity (`Peer.handshakeLive`, under its mutex), a
marker that did not land failed the mint and unbound the fresh record, so a renew on one session
revoked the token in use on every other, and what was registered or configured under it ended
with it (-F §1 C1–C3). Withdrawn by core -F with -E E1. -/
def currentGrant (peer : Peer) (remotePeer : Entity) (remotePeerId : String) : IO Outcome := do
  let (grants, ttl, entryExp) ← deriveSeedGrantsTtl peer remotePeer remotePeerId
  -- §5.1's record sweep (SHOULD) rides the handshake: each authenticate/renew may add a record,
  -- so this is where expired ones are dropped. It drops only records past their root's end —
  -- the peer's own bound, never a drop *because this mint happened* (F1).
  let _ ← sweepIssuanceRecords peer (← EntityCore.Net.nowMs ())
  let now ← EntityCore.Net.nowMs ()
  let carry ← handshakeCarry peer remotePeer remotePeerId now
  let (token, sgn) ← handshakeMintAt peer now remotePeer.hash grants ttl entryExp carry
  -- -K K3 (§4.2): *"The token it mints, at `authenticate` or `renew`, is recorded before the
  -- response is sent."* A failed record write fails the mint: `500 storage_error` / `507`, no
  -- token delivered. This peer reuses no token (`handshakeMintAt` mints fresh every time), so
  -- §4.2's reuse clause — *"its issuance record is held"* — has no road here.
  if let .error refusal ← recordIssuance peer token then return refusal
  let grantResult := make "system/capability/grant" (.map [(.text "token", .bytes token.hash)])
  pure (ok grantResult [ (token.hash, token),
                         (peer.identity.identityHash, peer.identity.peerEntity),
                         (sgn.hash, sgn) ])

/-- `authenticate` at the responder (§4.6, §4.7, 0.8.3.26): §4.7's refusal order steps
3–7 (step 1 is the pre-admission layer's, step 2 `connectHandler`'s), then §4.6 steps
1–3. Success returns the grant (§4.4) and establishes the session. An input failing
several steps is answered by the FIRST. -/
def connectAuthenticate (peer : Peer) (conn : Conn) (exec : Entity)
    (included : List (ByteArray × Entity)) : IO Outcome := do
  -- (3) STATE: a second authenticate. Its parameters are not evaluated.
  if ← conn.established.get then return err 409 "connection_already_established"
  -- (4) STRUCTURE — §3.8's declaration defines the membership, at every §2.11 level.
  let some auth := entityField exec "params"
    | return err 400 "invalid_request" (some "authenticate: params absent")
  let some claimedPeer := textField auth "peer_id"
    | return err 400 "invalid_request" (some "authenticate: peer_id absent or not text")
  let some publicKey := bytesField auth "public_key"
    | return err 400 "invalid_request" (some "authenticate: public_key absent or not bytes")
  let some keyType := textField auth "key_type"
    | return err 400 "invalid_request" (some "authenticate: key_type absent or not text")
  let protos := match textArrayField auth "protocols" with | some (some l) => l | _ => []
  if protos.isEmpty then
    return err 400 "invalid_request" (some "authenticate: protocols absent, empty or not a text array")
  if (uintField auth "timestamp").isNone then
    return err 400 "invalid_request" (some "authenticate: timestamp absent or not an unsigned integer")
  let some hashFormats := (textArrayField auth "hash_formats").getD (some [])
    | return err 400 "invalid_request" (some "authenticate: hash_formats not a text array")
  let hashPresent := (field auth "hash_formats").isSome
  let some keyTypes := (textArrayField auth "key_types").getD (some [])
    | return err 400 "invalid_request" (some "authenticate: key_types not a text array")
  let keyPresent := (field auth "key_types").isSome
  -- `grant: {type_ref: "system/capability/grant"}` names a type, not `core/entity`: on the
  -- wire it is a BARE VALUE RECORD `{token}` (NTS §2.8 — implementations MUST NOT wrap a
  -- named-type value as an entity envelope). An envelope has no `token` member, so it is
  -- not of its declared type (§4.7 step 4).
  let grantE ← match field auth "grant" with
    | none => pure none
    | some v@(.map _) =>
      let g := make "system/capability/grant" v
      match bytesField g "token" with
      -- -41-A Z-h / Z-i (CSF-14): nothing at authenticate resolves `token`, so a
      -- `system/hash` that decodes is of its declared type, `ZERO_HASH` (Z1) included: it
      -- establishes, and the grant confers nothing. Only one that does not decode (`h''`,
      -- Z-i) or has a wrong width under the one format this peer runs is not of its type
      -- (§4.7 step 4). BEFORE (until 2026-12-01): `wellFormedHash`, which refused the zero
      -- hash (and every all-zero spelling) 400.
      | some t => if ![HashClass.malformed, .wrongWidth].contains (classifyHash t) then pure (some g)
                  else return err 400 "invalid_request" (some "authenticate: grant.token is not a system/hash")
      | none => return err 400 "invalid_request" (some "authenticate: grant is not a system/capability/grant record {token}")
    | some _ => return err 400 "invalid_request" (some "authenticate: grant is not a map")
  -- "Does not decode" is §7.4 decode_peer_id only; a wrong digest length or an
  -- unallocated hash_type DECODES and is step 7.
  let some (pidKeyType, _, _) := EntityCore.Identity.peerIdDecodes claimedPeer
    | return err 400 "invalid_request" (some "authenticate: peer_id does not decode")
  -- (5) protocols
  if !protos.contains "entity-core/1.0" then return err 400 "incompatible_protocol"
  -- (6) hash_formats — absent defaults to the floor (§4.5)
  if hashPresent && !hashFormats.contains "ecfv1-sha256" then return err 400 "incompatible_hash_format"
  -- (7) key types: `key_type` itself, a key not of its length (§4.6 Hardening), the key
  -- type the peer_id encodes, a peer_id in a form §1.5 does not admit, and the
  -- `key_types` accept-set, which must hold our own (§4.5 mutual verifiability).
  if keyType != "ed25519" || publicKey.size != 32 || pidKeyType != 1 then
    return err 400 "unsupported_key_type"
  if !EntityCore.PeerId.isCanonicalPeerId claimedPeer then return err 400 "unsupported_key_type"
  if keyPresent && !keyTypes.contains "ed25519" then return err 400 "unsupported_key_type"
  -- §4.6 step 1 — session binding: the proof's role, peer_id and binding.
  let env : Envelope := { root := exec, included }
  let h ← conn.binding.get
  let some proof := theSessionProof env
    | return err 401 "authentication_failed" (some "authenticate: no single session-proof")
  let bindOk := textField proof "role" == some "initiator"
    && textField proof "peer_id" == some claimedPeer
    && (match bytesField proof "binding" with | some b => h.size == 32 && baEq b h | none => false)
  if !bindOk then return err 401 "authentication_failed" (some "authenticate: proof does not bind this session")
  -- §4.6 step 1 (0.8.3.27): the proof's `channel` names the binding this session runs on and
  -- its `declarations` is the content hash of the `authenticate` it arrived with.
  if let some fault := proofChannelDeclarationsFault proof auth (← conn.channel.get) then
    return err 401 "authentication_failed" (some s!"authenticate: {fault}")
  -- §4.6 step 2 — proof of possession: a signature over the proof, by the identity
  -- built from {public_key, key_type}, verifying against public_key. Absent and invalid
  -- are one answer.
  -- `signature_verifies` (§5.2; post-0.8.3.29 DRAFT 2 F160 item 2): any such signature that
  -- verifies satisfies the step. The identity is ONE value built from `authenticate`'s own
  -- `{public_key, key_type}` — nothing is selected from `included` (F160 item 3's last line).
  let identity := EntityCore.Identity.peerEntityOfPubkey publicKey
  if !signatureVerifies env proof.hash identity.hash identity then return err 401 "authentication_failed"
  -- §4.6 step 3 — identity binding, derived and compared in the one form.
  if !EntityCore.Identity.bindsPeerId claimedPeer publicKey then return err 401 "identity_mismatch"
  let out ← currentGrant peer identity claimedPeer
  -- -K K3: a mint whose record could not be written delivered nothing, and the session is
  -- NOT established on it.
  if out.status != 200 then return out
  conn.remotePeer.set (some identity)
  conn.remotePeerId.set (some claimedPeer)
  conn.remoteGrant.set grantE
  conn.established.set true
  pure out

/-- `connect:renew` (§4.4, 0.8.3.26): on an established session only, with no `author`
and no `capability`; returns what the `authenticate` exchange would deliver now, and
counts against §4.10(h) — `429 rate_limited` past it. -/
def connectRenew (peer : Peer) (conn : Conn) : IO Outcome := do
  let some remotePeerId ← conn.remotePeerId.get
    | return err 400 "invalid_request" (some "renew: the session is not established")
  let some identity ← conn.remotePeer.get
    | return err 400 "invalid_request" (some "renew: the session is not established")
  if !(← peer.limits.takeHandshake (← EntityCore.Net.nowMs ())) then
    return err 429 "rate_limited" (some "renew: handshake rate bound (section 4.10(h))")
  currentGrant peer identity remotePeerId

-- ── connect handler (§4.1, §4.6, §4.7) ──────────────────────────────────────────

/-- §4.7 step 4's connect STRUCTURE, beyond the operation's own params (amendment DRAFT 2):
- **D-6 (F137)**: a connect EXECUTE carrying `author` or `capability` → `400 invalid_request`.
  Ignoring them would serve an authored, possibly carried `renew` as the carrier's own
  session operation — the seam collapse §4.2a's partition exists to prevent.
- **D-13 (F155 a, DRAFT 3)**: and `audience` or `expires_at` the same — each of the four
  (`Wire.connectAuthoringMembers`) binds a request to an author, and a connect operation has
  none, so on one they are claims nobody signed. Until DRAFT 3 a `renew` carrying `audience`
  alone was served `200`.
Step 4 follows steps 2 and 3, so an unimplemented operation is still `501` and a second
`authenticate` still `409` whatever these members hold.
0.8.3.40 (`once` leaves the core): §4.7 step 4 no longer refuses `once: true` (D-7 is withdrawn).
`once` is an unknown member, ignored (§2.10), so a `renew` carrying it is served. -/
def connectStructureFault (exec : Entity) : Option Outcome :=
  if EntityCore.Wire.connectAuthoringMembers.any (fun k => (field exec k).isSome) then
    some (err 400 "invalid_request"
      (some "connect: a connect EXECUTE carries none of author, capability, audience, expires_at"))
  else none

/-- The session's own operations. The transport hands this handler only `authenticate`
before establishment (§4.2); on an established session every connect operation arrives
here, and is ordered by §4.7: member types (step 1a, already judged by `dispatch`), an
unimplemented operation (501, any state — step 2), the state (409 — step 3, which does not
evaluate the parameters), then STRUCTURE (step 4: `connectStructureFault`, then the
operation's own params) and the operation's own steps. -/
def connectHandler (peer : Peer) (conn : Conn) (exec : Entity)
    (included : List (ByteArray × Entity)) : IO Outcome := do
  match textField exec "operation" with
  | some "authenticate" =>
    -- (3) STATE: a second authenticate is 409 whatever else it carries.
    if ← conn.established.get then return err 409 "connection_already_established"
    if let some f := connectStructureFault exec then return f
    connectAuthenticate peer conn exec included
  | some "renew" =>
    if let some f := connectStructureFault exec then return f
    if ← conn.established.get then connectRenew peer conn
    else pure (err 400 "invalid_request" (some "renew: the session is not established"))
  -- An operation name absent or not a text string is a member-types fault (§4.7 step 1a
  -- since DRAFT 2, D-1); kept total. It cannot be step 2 — there is no well-formed name to
  -- be unimplemented.
  | none | some "" => pure (err 400 "invalid_request" (some "connect: operation absent or not text"))
  -- §4.7 step 2 (§3.3's 501 row): a well-formed connect operation this peer does not
  -- implement is 501 unsupported_operation IN ANY STATE, before state is consulted and
  -- before step 4 — `hello` included (it is the
  -- responder's declaration, not an operation), and `ping` (no keepalive here).
  | some other => pure (err 501 "unsupported_operation" (some s!"connect: {other}"))

-- ── tree handler (§6.3) ───────────────────────────────────────────────────────

def resourceTarget (exec : Entity) : Option String :=
  match field exec "resource" with
  | some r => match mapGet r "targets" with
              | some (.array (.text t :: _)) => some t | _ => none
  | none => none

/-- §1.4/§5.4 path validation before canonicalize, at the tree handler's storage boundary.
§1.4's path rules first (`pathRulesHold`: no control character U+0000–U+001F or U+007F, no
empty segment — post-0.8.3.29 DRAFT 2, D-16, which widened this from the null byte alone), then
the absolute form's first segment, then no `.`/`..` segment. The caller has already normalized
the `entity://` scheme away (D-15).

`write` (default) is the STORAGE check — `validate_absolute_path`'s first-segment test applies to
a path that will be stored. A READ (`treeGet`, `write := false`) skips that one test: DRAFT 2
F164 — *"a concrete entry whose first segment is not a peer-id is admitted and is answered by
scope"*, never `400 invalid_path`. Nothing can be stored under such a path, so a read of it that
scope allows finds nothing (`404`). -/
def pathFlexOk (target : String) (write : Bool := true) : Bool :=
  if !EntityCore.Capability.pathRulesHold target then false
  else
    let segs0 := target.splitOn "/"
    let res : Bool × List String :=
      if target.startsWith "/" then
        match segs0 with
        | "" :: first :: _ => (!write || (EntityCore.Capability.isPeerId first
                                 && !EntityCore.Capability.nonCanonicalPeerSegment target), segs0.drop 1)
        | _ => (false, segs0)
      else (true, segs0)
    if !res.1 then false
    else
      let body := match res.2.reverse with | "" :: rest => rest.reverse | _ => res.2
      body.all (fun s => s != "" && s != "." && s != "..")

/-- ONE `resource` entry, admitted (§6.5, 0.8.3.29 F157; post-0.8.3.29 DRAFT 2 D-15, D-16,
F164): the entry NORMALIZED (§1.4 — `entity://{p}/x` is `/{p}/x`; the scheme's `//` is not an
empty segment) and otherwise as written, holds §1.4's path rules (`pathRulesHold`: no control
character, no empty segment) and does not canonicalize to `NEVER_MATCH` (`./`, `../`, `*/`
leading). EXACTLY those causes, for a target and an exclude alike:

* **F164** — admission does NOT call `validate_absolute_path` and does not test the first
  segment: an entry may be a pattern (`/*/secret`), and a concrete entry whose first segment is
  not a peer-id (`/not-a-peer-id/x`) is admitted and answered by scope. Until DRAFT 2 targets ran
  `pathFlexOk` here, which tests the first segment, and refused it `400`.
* `.`/`..` INTERIOR segments are not one of §1.4's path rules, so admission no longer refuses
  them (DRAFT 3's `excludeEntryAdmissible` did); the tree handler still does, at its storage
  boundary (`pathFlexOk`). A leading `./`/`../` is `NEVER_MATCH` and is refused here. -/
def resourceEntryAdmissible (localPeer p : String) : Bool :=
  EntityCore.Capability.pathRulesHold (EntityCore.Capability.normalizeUri p)
    && EntityCore.Capability.canonSegs localPeer p != EntityCore.Capability.neverMatch

/-- §6.5 resource admission over EVERY path the caller writes in `resource` (0.8.3.29 F157,
both members; DRAFT 3 D-14): each entry of `targets` AND of `exclude` is a
`resourceEntryAdmissible` path, else `400 invalid_path`, at one step — after the chain, before
handler resolution (`404`) and scope (`403`): an inadmissible path is a fault in the caller's own
bytes, the same for every caller. Member types has already typed both as lists of text (a
non-text entry cannot reach here; it is refused as one anyway). An absent `resource` admits. -/
def resourceAdmissible (localPeer : String) (exec : Entity) : Bool :=
  let entriesOk (k : String) : Bool :=
    match (field exec "resource").bind (fun r => mapGet r k) with
    | some (.array xs) => xs.all (fun x => match x with
        | .text p => resourceEntryAdmissible localPeer p
        | _ => false)
    | _ => true
  entriesOk "targets" && entriesOk "exclude"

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
  /-- The principal capability's GRANTER `peer_id` — the frame its `grants.resources` are
  read in at every path check (post-0.8.3.25 rev 14 §5, F93). `none` = the local frame
  (an internal call, or a capability the local peer granted). -/
  granterPeer : Option String := none
  /-- -G Amendment 1 G4: the grant entry dispatch MATCHED — the first entry of the presented
  capability's `grants`, in order, that passes every test of `check_permission`'s loop
  (`Capability.matchedGrantEntry`). A handler that applies a grant's `allowances` or
  `constraints` applies THIS entry's. `none` on an internal call. -/
  matchedGrant : Option Value := none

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
    -- B-2: a compiled no-scope handler's absent grant is the EMPTY bound — admits nothing.
    -- Any other absence stays `none` (a refusal). Neither is ever "no ceiling". Keyed on the
    -- handler's own fields (our drift 1, `handlerHasNoGrantScope`), not on installation.
    | none => pure (if ← handlerHasNoGrantScope peer (pfx ++ rel) then some [] else none)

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
      pure (EntityCore.Capability.checkCallerPath peer.localPeer operation path cap bound ctx.pattern ctx.granterPeer)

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
  -- -E E3: the live tree is type-blind — a `system/deletion-marker` put at a path is an
  -- ordinary binding, listed like any other (live deletion is put with entity null).
  -- BEFORE (until 2026-12-07): a leaf bound to a deletion marker was omitted (CORE-TREE-DELETE-1),
  -- so get and the listing disagreed about the same path. -K §11.1 (§3.3's `500` row,
  -- *"never a listing missing what the store could not read"*): the snapshot is ONE atomic read
  -- of an in-memory map (`Store.treeSnapshot`) and cannot fail partway in production; each
  -- entry's own read goes through the fault seam (`Store.tryEntryAt`), and a failure there
  -- answers the WHOLE listing `500 storage_error` — never a shorter `200`.
  let dir := if path.endsWith "/" then path else path ++ "/"
  let mut entries1 : List (String × Option ByteArray × Bool) := []
  for ent in entries0 do
    let (seg, hash, _) := ent
    match hash with
    | some h =>
      match ← EntityCore.Store.tryEntryAt peer.store (dir ++ seg) h with
      | .error c => return err 500 c (some (dir ++ seg))
      | .ok _ => entries1 := entries1 ++ [ent]
    | none => entries1 := entries1 ++ [ent]
  let visible ← entries1.filterM (fun (seg, _, _) => entryVisible peer ctx path seg)
  -- §6.3 pagination, applied to the FILTERED set (`treeListing` orders it by segment):
  -- `offset` entries skipped, at most `limit` returned. -41-A Z6: `limit: 0` is a present
  -- value and returns NO entries; absent is the default (all). Not a `primitive/uint` →
  -- `400 invalid_params`. `count` stays the in-scope filtered total (listing's own comment).
  -- BEFORE (until 2026-12-01): neither was read, so `limit: 0` listed everything.
  let params := entityField ctx.exec "params"
  let uintParam (k : String) : Except String (Option Nat) :=
    match params.bind (fun p => field p k) with
    | none => .ok none
    | some (.uint n) => .ok (some n.toNat)
    | some _ => .error k
  let (limit, offset) ← match uintParam "limit", uintParam "offset" with
    | .ok l, .ok o => pure (l, o.getD 0)
    | .error k, _ | _, .error k =>
      return err 400 "invalid_params" (some s!"get: {k} is not an unsigned integer")
  let paged := visible.drop offset
  let entries := match limit with | some l => paged.take l | none => paged
  -- §3.9: `entries: {map_of: {type_ref: "system/tree/listing-entry"}}` — each value IS the bare
  -- `{hash?, has_children}` map, never wrapped as an entity (type system §2.8). BEFORE (until
  -- 2026-12-08, K-08r-1): each was `toCbor (make "system/tree/listing-entry" …)`, a
  -- `{type, data, content_hash}` wrapper around the map.
  let entryMap := entries.map (fun (seg, hash, hasChildren) =>
    (Value.text seg,
     Value.map ((.text "has_children", .bool hasChildren) ::
                (match hash with | some h => [(.text "hash", .bytes h)] | none => []))))
  pure (ok (make "system/tree/listing"
    (.map [(.text "path", .text path),
           (.text "entries", .map entryMap),
           (.text "count", .uint (UInt64.ofNat visible.length)),
           (.text "offset", .uint (UInt64.ofNat offset))])))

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
          | some (code, n) =>
            -- §6.3 step 1 (0.8.3.27): an EMPTY digest does not decode -> invalid_request,
            -- judged before whether the code is one we run (A-LEAN-K32-2; the receive
            -- boundary's `Model.wireHashForm` already reads it so).
            if carried.size == n then
              refuse "invalid_request" "put: entity.content_hash has an empty digest"
            else match hashDigestLen code with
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
      --
      -- Amendment DRAFT 3, D-10 (F151): the ABSENT case is checked ON ITS PREFIX. With no
      -- `resource` dispatch checked no path, so this handler's check is "the sole enforcement"
      -- (§6.3 item 2), and the path it checks is the subject the request ranges over, as
      -- dispatch would have checked it had it been named — for a listing, its prefix; for the
      -- empty target, the root. A denial is `403 capability_denied`; the listing filter then
      -- judges each entry as before. Until DRAFT 3 a narrowed child answered `200` with an
      -- empty listing here while `targets: [""]` was `403` at dispatch: one intent, two
      -- answers. A grant that covers the root as a named target covers it absent (row 1,
      -- `check_caller_path`, the same canonical root `["{local}", ""]` dispatch matches), so
      -- under a catch-all grant `CORE-RESOURCE-TWO-EMPTIES-1` arm (a) is unchanged.
      let root := "/" ++ peer.localPeer ++ "/"
      if !(← callerPathAllowed peer ctx "get" root) then
        pure (err 403 "capability_denied" (some root))
      else
      buildListing peer ctx root
    else
      -- The self-excluded request: `resource` PRESENT, every target carved out by
      -- the caller's OWN exclude. Serving it the absent case "answers a request for
      -- one excluded path with a listing of the tree" (EXTENSION-TREE §2.2a) — the
      -- root listing is wider than what was asked for, which is what BROAD-RESULT
      -- means.
      pure (err 400 "path_required" (some "tree: effective target list is empty"))
  | [target0] =>
    -- D-15: the scheme is not a segment — `entity://{p}/x` is answered exactly as `/{p}/x`.
    let target := EntityCore.Capability.normalizeUri target0
    if !pathFlexOk target (write := false) then pure (err 400 "invalid_path" (some target))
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
      -- §3.3's `500` row (-K K8): a failed read is `storage_error`, never `404`.
      -- §6.3 `mode`: "entity" (default) | "hash". -41-A Z6: a PRESENT value is never the
      -- absent default, and one outside that set (`""` included, or not text) holds a value
      -- the field does not define: `400 invalid_params` (§5.2, the handler's to judge).
      -- Judged after the caller's path check, before the read. (`mode` is ignored on a
      -- listing, as get-request's comment says.) BEFORE (until 2026-12-01): anything but
      -- "hash" read as the default.
      let mode := (entityField ctx.exec "params").bind (fun p => field p "mode")
      match mode with
      | some (.text m) =>
        if m != "entity" && m != "hash" then
          return err 400 "invalid_params" (some "get: mode is \"entity\" or \"hash\"")
      | some _ => return err 400 "invalid_params" (some "get: mode is not a text string")
      | none => pure ()
      match ← EntityCore.Store.tryGetAt peer.store path with
      | .error c => pure (err 500 c (some path))
      | .ok (some e) =>
        -- -41-B R28: a `system/hash` entity whose `data` IS the bound hash, a byte string
        -- (NTS §4.5), never a map that carries it.
        if (match mode with | some (.text "hash") => true | _ => false) then pure (ok (make "system/hash" (.bytes e.hash)))
        else pure (ok e)
      | .ok none => pure (err 404 "not_found" (some path))
  | _ => pure (err 400 "ambiguous_resource" (some "tree: more than one effective target"))

-- (post-0.8.3.30 C DRAFT 2, §2 item 3, 2026-10-25) `bindCarriedSignatures` is DELETED:
-- §6.5's bullet *"an operation that binds an entity binds the verified signatures
-- `included` carries over it"* is removed, and *carrying persists nothing* holds without
-- exception — a caller with a fresh key per signature made that storage unbounded. A
-- `tree:put` stores the one entity it names, at the one path it names, and nothing from
-- `included`.

/-- -K K7 (§6.10, §3.3's `207` row): the write COMMITTED and a registered Phase 1 consumer
halted after it — `207`, naming the consumers that halted. §3.3 points to SYSTEM-COMPOSITION
§2.7A for the `system/tree/partial-result` envelope, which is not vendored with the core
snapshot; this peer's render is `{halted: [names], hash?}` (the bound hash on a write; absent on
a removal) — logged as an ambiguity (A-LEAN-K-3). -/
def partialResult (bound : Option ByteArray) (halted : List String) : Outcome :=
  { status := 207, included := [],
    result := make "system/tree/partial-result" (.map
      ([(.text "halted", .array (halted.map (.text ·)))]
       ++ (match bound with | some h => [(.text "hash", .bytes h)] | none => []))) }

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
  | [target0] =>
    let target := EntityCore.Capability.normalizeUri target0   -- D-15
    if !pathFlexOk target then pure (err 400 "invalid_path" (some target))
    -- §3.3's concrete-path clause, -E E7: a single target that is a pattern, or ends in `/`
    -- (which names a listing, never a binding, §1.4), is 400 malformed_resource.
    -- BEFORE (until 2026-12-07): a trailing `/` was written as if it named a binding.
    else if isPatternPath target || target.endsWith "/" then
      pure (err 400 "malformed_resource" (some target))
    else do
      let path := canonPath peer.localPeer target
      if !(← callerPathAllowed peer ctx "put" path) then
        pure (err 403 "capability_denied" (some path))
      else do
      let params := entityField ctx.exec "params"
      let entity := params.bind (fun p => field p "entity")
      let expected := params.bind (fun p => field p "expected_hash")
      -- D DRAFT 3 item 2 (post-0.8.3.30): path check (above), then, for a WRITE, `put`
      -- admission (structure, then hash), then the expected_hash precondition, then, for a
      -- removal, the binding test. A submission that is not an entity fails on every retry,
      -- so it answers 400 ahead of a 409 the caller could win by retrying.
      -- BEFORE (until 2026-11-03): admission ran last, after the precondition, so a tampered
      -- entity with a stale expected_hash answered 409 (F200).
      let admitted : Except Outcome (Option Entity) := match entity with
        | none | some .null => .ok none
        | some raw => (admitPut raw).map some
      if let .error refusal := admitted then return refusal
      let write : Option Entity := match admitted with | .ok w => w | .error _ => none
      -- -41-A Z2/Z3 (§3.9 as drafted): the key's PRESENCE decides whether the put is
      -- conditional. Absent: unconditional. `ZERO_HASH` (Z1, by value) or a present null (a
      -- field whose definition says what null means, §1.3 as amended): CAS-create. Any other
      -- well-formed `system/hash` under a format this peer runs: replace. One that does not
      -- decode, has a wrong width, or is not a byte string: `400 invalid_params` (§5.2:
      -- `params.data` is the handler's to judge); one under a format this peer does not run:
      -- `400 unsupported_content_hash_format` (§1.2) — malformed wins (§4.11). Judged here,
      -- after the path check and admission (§6.3's order), before the binding test.
      -- BEFORE (until 2026-12-01): read with `bytesField`, so a present null (or any
      -- non-bytes value) was the ABSENT case — an unconditional overwrite, the lost update
      -- -41-A closes — and `h''` / `h'00'` were read as non-zero hashes (409).
      let cond : Except Outcome (Option (Option ByteArray)) := match expected with
        | none => .ok none                                   -- unconditional
        | some .null => .ok (some none)                      -- CAS-create
        | some (.bytes h) => match classifyHash h with
          | .zero => .ok (some none)                         -- CAS-create
          | .ok => .ok (some (some h))                       -- replace
          | .unrun => .error (err 400 "unsupported_content_hash_format"
              (some "put: expected_hash names a format this peer does not run"))
          | _ => .error (err 400 "invalid_params"
              (some "put: expected_hash is not a well-formed system/hash"))
        | some _ => .error (err 400 "invalid_params" (some "put: expected_hash is not a system/hash"))
      let cond ← match cond with | .ok c => pure c | .error o => return o
      -- -K K8 / §3.3's `500` row: a failed read is `storage_error`, never an absence.
      let current ← match ← EntityCore.Store.tryHashAt peer.store path with
        | .ok c => pure c
        | .error c => return err 500 c (some path)
      let casOk := match cond with
        | none => true
        | some none => current.isNone
        | some (some h) => match current with | some c => baEq c h | none => false
      if !casOk then pure (err 409 "hash_mismatch" (some path))
      else match write with
           -- §6.3: "When `entity` is absent or null: removes the binding at the path. The
           -- entity remains in the content store." The result shape and an unbound path are
           -- stated in core since 0.8.4.20 (§6.3: 404 not_found; a system/hash ZERO_HASH);
           -- it was not before, and was logged (SPEC-AMBIGUITY-LOG, A-K41-1). `Store.unbind` emits the tree `deleted` event.
           -- BEFORE (v0.8.0 → 2026-10-26): 400 unexpected_params "put: missing entity" —
           -- every removal refused.
           -- -K K8: a FAILED unbind is `500 storage_error` (the binding stays), never `404`;
           -- K7: a Phase 1 consumer that halts after the commit is `207`, the removal done.
           | none =>
             if current.isNone then pure (err 404 "not_found" (some path))
             else match ← EntityCore.Store.tryUnbindReport peer.store path with
               | .error c => pure (err 500 c (some path))
               -- core 0.8.4.20 §6.3 *put's result* (-M): a removal answers the hash now bound
               -- there, ZERO_HASH (§1.2), as a system/hash. BEFORE (until 2026-12-22):
               -- system/tree/put-result {removed: true}.
               | .ok [] => pure (ok (make "system/hash" (.bytes zeroHash)))
               | .ok halted => pure (partialResult none halted)
           -- post-0.8.3.30 C DRAFT 2 (§2 items 1, 3, 6): a write under `system/signature/`
           -- is an ordinary write, governed by the caller's capability (checked above,
           -- `callerPathAllowed`) like any other path — no signature-slot predicate, no
           -- held slot, no `400 signature_path_conflict` (removed from §3.3's code set).
           -- The write is never relocated, and NOTHING carried in `included` is stored.
           -- (Revision 12: S-9 withdrawn — a `system/peer/…` entity bound here is an
           -- ordinary authorized write with no type-specific meaning.)
           -- (-K item 4: a put at `system/capability/issued/{hex(h)}` is this ordinary write —
           -- the off-protocol road's record, under whatever authority covers the path.)
           | some e => do
             match ← EntityCore.Store.tryBindReport peer.store path e with
             | .error "storage_full" => pure (err 507 "storage_full" (some path))
             | .error c => pure (err 500 c (some path))
             | .ok [] => pure (ok (make "system/hash" (.bytes e.hash)))
             | .ok halted => pure (partialResult (some e.hash) halted)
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

/-- `request`'s subset-validation (landed §6.2), the ONE subset test every mint at a
caller's request uses (revision 11, S-15: `register`, `configure`): every requested grant
is a `grantSubset` of some grant of the caller's PRESENTED capability. No capability (an
internal call) bounds nothing here — `none` is never "the caller holds everything".

FRAMES (§5.5a surface 4, 0.8.3.32): what is minted is read in THIS peer's frame — this peer
signs it — and the presented capability in ITS granter's frame (`presentedFrame`), resources
dimension only (`grantSubset` keeps handlers, operations and the `peers` default local, and
reads each side's excludes in that side's frame). `parentFrame = none` is a granter that does
not resolve in the request's view, and admits nothing — no fallback to the local frame (§6.5).
BEFORE (until 2026-11-09, X-12): both sides were read locally, which is true of the minted
token and false of a foreign-granted presented link: a chain X→C holding `data/*` (X's
`/{X}/data/*`) minted `/{P}/data/*` from an ask of `data/*`, and refused the in-scope ask
`/{X}/data/sub/*`. -/
def withinCaller (peer : Peer) (callerCap : Option Entity) (parentFrame : Option String)
    (reqGrants : List Value) : Bool :=
  match callerCap, parentFrame with
  | some cap, some frame =>
      let parentGrants := EntityCore.Capability.grantsOfToken cap
      reqGrants.all (fun cg =>
        let c := EntityCore.Capability.parseGrant cg
        parentGrants.any (fun pg =>
          EntityCore.Capability.grantSubset peer.localPeer peer.localPeer frame c pg))
  | _, _ => false

/-- §5.5a `frame_of` for a capability presented at a mint (0.8.3.32): its single granter's
peer_id, resolved through the request's view (`included`, then the store) and derived (§7.4);
a multi-signature root's is this peer's; `none` when the granter does not resolve. -/
def presentedFrame (peer : Peer) (exec : Entity) (included : List (ByteArray × Entity))
    (callerCap : Option Entity) : IO (Option String) :=
  match callerCap with
  | none => pure none
  | some cap => linkGranterPeer peer { root := exec, included } cap

/-- The one mint path of `request` and `delegate`. §3.6 rule 1's `peers` refusal sits
here, BEFORE the subset check: a minted capability carries only peer-ids (0.8.3.21). -/
def mintBounded (peer : Peer) (callerCap : Option Entity) (reqGrants : List Value)
    (reqTtlMs : Option UInt64) (granteeHash : ByteArray) (parent : Option ByteArray)
    (env : Option Envelope := none) (policy : Option Entity := none) : IO Outcome := do
  if let some refusal := mintReadabilityRefusal reqGrants then return refusal
  if let some refusal := mintPeersRefusal reqGrants then return refusal
  -- §5.4 (*"a capability carrying an unmatchable PATH-SCOPE pattern is INVALID [MUST]. At mint, at
  -- delegation ... `400 invalid_path` at an authoring surface (§6.2 `request` / `delegate`)"*),
  -- §1.4: a requested grant any of whose `handlers` or `resources` patterns, include or exclude,
  -- canonicalizes to `NEVER_MATCH` (`*/x`) is refused before the subset bound, so `403
  -- scope_exceeds_authority` is only real excess; `operations` and `peers` are not reached. The
  -- one scan `verify_capability_chain` runs (`grantsCarryUnmatchablePattern`), over the asked
  -- grants. Oracle row `request_never_match_pattern_400_invalid_path`. BEFORE (until
  -- 2026-12-09): `*/x` in an include fell to the subset bound (`403 scope_exceeds_authority`),
  -- and in an exclude it was minted — a token every verifier then refuses.
  if EntityCore.Capability.grantsCarryUnmatchablePattern peer.localPeer
      (make "system/capability/token" (.map [(.text "grants", .array reqGrants)])) then
    return err 400 "invalid_path" (some "a requested handlers or resources pattern canonicalizes to NEVER_MATCH")
  -- Landed §6.2 request step 3: the MATCHED policy entry is a second ceiling when one
  -- matched ("step 3 only enforces bounds that exist"). Read through `seedEntryGrants`, the
  -- same reading the handshake gives it; an EMPTY entry bounds every non-empty ask (CAP-2).
  let entryGrants ← match policy with
    | some e => pure (some (← seedEntryGrants peer e))
    | none => pure none
  let withinEntry := match entryGrants with
    | none => true
    | some eg => reqGrants.all (fun cg =>
        let c := EntityCore.Capability.parseGrant cg
        eg.any (fun pg => EntityCore.Capability.grantSubset peer.localPeer peer.localPeer peer.localPeer c (EntityCore.Capability.parseGrant pg)))
  -- §5.5a surface 4 (request) / surface 2 (delegate): the bound — the presented capability,
  -- or delegate's PARENT LINK — is read in its own granter's frame, the child in this peer's.
  let boundFrame ← match callerCap with
    | none => pure none
    | some c => linkGranterPeer peer (env.getD { root := c, included := [] }) c
  -- §5.6 MIN_DEFINED temporal ceiling (CAP-5 / CAP-6). Sample created_at ONCE and convert the
  -- duration terms against that same instant.
  let createdAt ← EntityCore.Net.nowMs ()
  -- core 0.8.4.18 §6.2 request step 2a, *Mints at a caller's request* rule 4 (-N): `request` is
  -- judged as a delegation from the presented capability (`Capability.mintCaveats` over its
  -- chain, the token in the child's place). A denial is 403 capability_denied BEFORE step 3's
  -- scope bound — unless the ask's grants are empty, which pass nothing on (the token then
  -- carries depth 0). `delegate` (`parent` set) is §5.5's link, bounded by its parent, and not a
  -- mint under this rule. BEFORE (until 2026-12-21): the caveats bound only a delegation link,
  -- so a holder under no_delegation minted a fresh root through `request`.
  -- PLANT P-N-REQ: drop the refusal -> tests/M1N.lean "N R" deny + ORDER rows red, and the
  -- oracle's caveat_mint_request_under_no_delegation_refused.
  let carry ← match parent, callerCap with
    | none, some c => pure (some (← presentedCarry peer (env.getD { root := c, included := [] }) c createdAt))
    | _, _ => pure none
  if (carry.map (·.denied)).getD false && !reqGrants.isEmpty then
    return err 403 "capability_denied" (some "request: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
  let bounded := withinCaller peer callerCap boundFrame reqGrants && withinEntry
  if !bounded then pure (err 403 "scope_exceeds_authority")
  else do
    -- Not an authorization decision: an over-long ttl_ms from a bounded caller
    -- MINTS a clamped token at 200 -- "rejecting it is non-conformant" (§5.6).
    let parentExpiry ← (match parent with
      | none => pure none
      | some ph => do
          -- through the request's view (D8: `included`, then the store)
          let found ← match env with
            | some en => resolveHash peer en ph
            | none => EntityCore.Store.getByHash peer.store ph
          match found with
          | some pe => pure (uintField pe "expires_at")
          | none => pure none)
    let callerExpiry := callerCap.bind (fun c => uintField c "expires_at")
    let reqExpiry := (reqTtlMs.bind (fun t => EntityCore.Capability.addTtl createdAt t))
    -- Landed §6.2 request step 4: `created_at + policy_entry.ttl_ms`, a duration term
    -- (0 = expire immediately; an overflowing sum drops the term, §5.6).
    let entryExpiry := (policy.bind (fun e => uintField e "ttl_ms")).bind
      (fun t => EntityCore.Capability.addTtl createdAt t)
    -- rev 14 S-15: a mint under a policy entry is no later than the entry's `expires_at`
    -- (set by `configure` from its caller's token; absent on an entry the peer wrote).
    let entryEnd := policy.bind (fun e => uintField e "expires_at")
    -- core 0.8.4.18 request step 4's fourth term: created_at + rule 4's ttl.
    let caveatExpiry := carry.bind (·.ttlTerm createdAt)
    let expiresAt := EntityCore.Capability.minDefined [parentExpiry, callerExpiry, reqExpiry, entryExpiry, entryEnd, caveatExpiry]
    -- -A R8 (§6.2 *Mints at a caller's request* rule 2, which binds `request` too): a root
    -- whose expires_at would not be later than its created_at — ttl_ms: 0, or a presented
    -- capability already past — is refused 403 capability_expired, and nothing is stored;
    -- a peer never stores a grant that is already empty. `delegate` (parent set) is §5.5's
    -- attenuation of an unrecorded child and is not named by the rule.
    -- BEFORE (until 2026-12-07): `request` minted and recorded the empty root, 200.
    if parent.isNone then
      if let some x := expiresAt then
        if x ≤ createdAt then
          return err 403 "capability_expired" (some "request: the minted interval is empty")
    let (token, sgn) := mintTokenAt peer createdAt granteeHash parent expiresAt reqGrants
                          (nonce := some (← mintNonce)) (maxDelegationDepth := carry.bind (·.depth))
    -- -K K3 (§6.2 `request` step 4): a ROOT (`parent` none — `request`) is recorded before it
    -- is returned; a failed write is `500`/`507` and no token. A CHILD (`delegate`, `parent`
    -- set) is not recorded: its chain's root carries the record.
    if parent.isNone then
      if let .error refusal ← recordIssuance peer token then return refusal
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

/-- §6.2 *`revoke` and `configure` are authorized on the path they write* `[MUST]` (0.8.3.42):
`check_grant_covers("system/capability", operation, {targets: [P]}, caller_capability,
local_peer_id)` — §5.2's function (`checkGrantCovers`), not the dispatch check on a probe. The
frame is the presented capability's granter's (§5.5a), the one dispatch resolved when it is
carried, else resolved here through the request's view; one that does not resolve DENIES. The
target handler is the built-in `system/capability`, which declares no `constraint_keys`. -/
def authorizedOnWrittenPath (peer : Peer) (exec : Entity) (included : List (ByteArray × Entity))
    (callerCap : Option Entity) (granterPeer : Option String) (operation P : String) : IO Bool := do
  let frame ← match granterPeer with
    | some g => pure (some g)
    | none => presentedFrame peer exec included callerCap
  pure (EntityCore.Capability.checkGrantCovers peer.localPeer "system/capability" operation
          (some (.map [(.text "targets", .array [.text P])])) callerCap frame == .allow)

/-- `included` is the request's bundle: `revoke` resolves the revoked token through it
(then the store) to copy its chain's earliest `expires_at` into the marker (S-7). Every
`revoke` reaching here was authorized by the ordinary check — a token covering
`system/capability:revoke` on the target (landed §6.2: "no carve-out, no granter-identity
check"); case (b), withdrawals and the quota are deleted (revision 11 round). -/
def capabilityHandler (peer : Peer) (exec : Entity) (callerCap : Option Entity)
    (included : List (ByteArray × Entity) := []) (granterPeer : Option String := none) : IO Outcome := do
  let op := (textField exec "operation").getD ""
  let params := entityField exec "params"
  let author := bytesField exec "author"
  match op with
  | "request" =>
    (match author with
     | none => pure (err 403 "capability_denied")
     | some granteeHash =>
       if let some refusal := grantsArrayRefusal params then pure refusal
       else do
         -- Landed §6.2 request step 2: the caller's entry, exact (hex, then Base58) else
         -- `default` — the handshake's own matching function. The author is resolved
         -- through the request's view (§5.2 step 2 already verified it).
         let authorEnt ← (match included.find? (fun kv => baEq kv.1 granteeHash) with
           | some kv => pure (some kv.2)
           | none => EntityCore.Store.getByHash peer.store granteeHash)
         let pid := authorEnt.bind EntityCore.Identity.peerIdOf
         let entry ← matchedPolicyEntryOf peer granteeHash pid
         -- The request's view, for the presented capability's granter frame (X-12).
         mintBounded peer callerCap (reqGrantsOf params) (reqTtlOf params) granteeHash none
           (some { root := exec, included }) entry)
  | "delegate" =>
    (match params.bind (fun p => bytesField p "parent") with
     | none => pure (err 400 "unexpected_params" (some "delegate: parent required"))
     | some ph =>
       if isZeroHash ph then pure (err 400 "unexpected_params" (some "delegate: zero parent"))
       else if author != some peer.identity.identityHash then
         pure (err 501 "unsupported_operation" (some "delegate: same-peer-only in v1"))
       else match author with
            | none => pure (err 403 "capability_denied")
            | some granteeHash => do
              -- B9, landed §6.2 `delegate`: "the caller holds the parent directly
              -- (`parent.grantee == caller's authenticated identity`), and grants are a ...
              -- subset of parent's". The parent is resolved through the request's view —
              -- `included`, the presented capability, then the store — and a resolution that
              -- fails there is a refusal (S-10), never "no parent bound": until 2026-10-12 an
              -- unresolvable parent minted a child bounded only by the PRESENTED capability.
              let env : Envelope := { root := exec, included }
              let parent ← match includedGet env ph with
                | some e => pure (some e)
                | none => match callerCap with
                  | some c => if baEq c.hash ph then pure (some c) else EntityCore.Store.getByHash peer.store ph
                  | none => EntityCore.Store.getByHash peer.store ph
              match parent with
              | none => pure (err 403 "capability_denied" (some "delegate: the parent does not resolve"))
              | some pe =>
                if !((bytesField pe "grantee").any (baEq · granteeHash)) then
                  pure (err 403 "capability_denied" (some "delegate: the caller does not hold the parent"))
                else if let some refusal := grantsArrayRefusal params then pure refusal
                -- The child's bound is the PARENT LINK's grants (and expiry), not the
                -- presented capability's.
                else mintBounded peer (some pe) (reqGrantsOf params) (reqTtlOf params) granteeHash (some ph)
                       (some env))
  | "revoke" =>
    (match params.bind (fun p => bytesField p "token") with
     | none => pure (err 400 "unexpected_params" (some "revoke: missing token"))
     | some tokenH =>
       -- `ZERO_HASH` itself (the 33 bytes `0x00 ‖ 0x00×32`, recognized by value, §1.2) is never a
       -- content hash, so it names no token: `400 invalid_params` (`-C` Am. 5 row 59, ruled
       -- 2026-12-09, built ahead of its fold; BEFORE: `400 unexpected_params`). Recognized by value (`classifyHash`'s `.zero`),
       -- never as "every byte zero" (`isZeroHash`, which `delegate` still uses).
       if classifyHash tokenH == .zero then pure (err 400 "invalid_params" (some "revoke: zero token"))
       -- Core 0.8.4.13 §1.2 (*"no other byte string is the zero hash ... judged as any other
       -- system/hash at that site"*), §5.2 (`params.data` is the handler's to judge): a `token`
       -- that does not decode as a `system/hash` (empty, a truncated or non-minimal or over-long
       -- varint, a code with an empty digest, a `0x00` digest that is not 32 bytes) fails
       -- `revoke-request`'s input type, `400 invalid_params`, and nothing is written. Oracle row
       -- `revoke_token_other_zero_spellings_400_invalid_params` (`h''`, `h'00'`, `0x00 ‖ 0x00×31`,
       -- `0x00 ‖ 0x00×33`). A well-formed hash no token has is revoked as before (`200`).
       -- BEFORE (until 2026-12-09): every all-zero byte string was the zero token (`400
       -- unexpected_params`), and a non-zero one that does not decode wrote a marker (`200`).
       else if (match classifyHash tokenH with | .malformed | .wrongWidth => true | _ => false) then
         pure (err 400 "invalid_params" (some "revoke: params.token is not a system/hash"))
       else do
         let markerPath := revocationMarkerPath peer.localPeer tokenH
         -- §6.2 *`revoke` and `configure` are authorized on the path they write* [MUST]
         -- (0.8.3.42): `check_grant_covers("system/capability", "revoke", {targets: [P]},
         -- caller_capability, local_peer_id)` with P = `system/capability/revocations/
         -- {hex(params.token)}`, whatever `EXECUTE.resource` carries; DENY is 403
         -- capability_denied, nothing written. An absent capability DENIES (§5.2).
         -- BEFORE (until 2026-12-07): `checkPermission` on a synthetic probe, and an absent
         -- capability was "the peer's own decision" and allowed (`authorizedOnWrittenPath`).
         if !(← authorizedOnWrittenPath peer exec included callerCap granterPeer "revoke"
                 ("system/capability/revocations/" ++ hex tokenH)) then
           return err 403 "capability_denied" (some "revoke: the capability does not cover the marker path")
         if !(← ownWriteOk peer "system/capability" markerPath) then return ownWriteRefusal markerPath
         -- S-7: a marker already bound is never overwritten — a repeat revoke is
         -- idempotent. The check and the write are ONE store step (`Store.bindIfAbsent`;
         -- a bound deletion marker is no marker).
         -- X1 (rev 13 §0.4): the marker is landed `{token, revoked_at}` and is KEPT — "A
         -- marker is a write `revoke`'s authority caused". Its `expires_at` (revisions 11-12:
         -- the earliest on the target's chain) is deleted with its writer; nothing discards or
         -- ignores a marker by expiry.
         let now ← EntityCore.Net.nowMs ()
         let record := make "system/capability/revocation"
           (Value.map [(.text "token", .bytes tokenH), (.text "revoked_at", .uint now)])
         -- 0.8.3.34 §5.1: a marker that did not land is `500 storage_error` (`507
         -- storage_full`), and the token is then not counted as revoked. A bound marker is
         -- never overwritten (no write is attempted, so none can fail).
         -- BEFORE (until 2026-11-27): `bindIfAbsent`, whose write could not report a failure.
         match ← EntityCore.Store.tryBindIfAbsent peer.store markerPath record with
         | .error "storage_full" => pure (err 507 "storage_full" (some "revoke: the marker could not be written"))
         | .error _ => pure (err 500 "storage_error" (some "revoke: the marker could not be written"))
         | .ok _ => pure (ok EntityCore.Wire.emptyParams))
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
       -- S-15 (revision 11, B1): the entry's grants ⊆ the caller's PRESENTED capability, by
       -- `request`'s subset test; beyond it, 403 scope_exceeds_authority and nothing is
       -- written. An empty `grants` is trivially within (landed CAP-2). An internal call
       -- (no capability) is the peer's own configuration and is not a caller's request.
       -- §5.5a surface 4 (0.8.3.32, X-12): the entry's grants in this peer's frame, the
       -- presented capability in its granter's (`withinCaller`).
       else match params with
            | some p => do
                -- -41-C F2 (DRAFT 3, a new MUST): `configure` is authorized on the path it
                -- writes, `system/capability/policy/{peer_pattern}` AS WRITTEN (classification
                -- above has decided its form), whatever `EXECUTE.resource` carries — the same
                -- predicate `revoke` runs for its marker (the dispatch check on a probe whose
                -- one target is that path, the grant read in its granter's frame); DENY is
                -- `403 capability_denied`. After classification's 400s (the caller's own
                -- bytes), before `scope_exceeds_authority`. An internal call (no capability) is
                -- the peer's own configuration. BEFORE (until 2026-12-01): only the operation
                -- was checked, so a grant meant for one entry wrote any peer's, `default`
                -- included.
                -- 0.8.3.42: `check_grant_covers` (`authorizedOnWrittenPath`); an absent
                -- capability DENIES. BEFORE (until 2026-12-07): `checkPermission` on a probe,
                -- and an absent capability was the peer's own configuration and allowed.
                if !(← authorizedOnWrittenPath peer exec included callerCap granterPeer "configure"
                        ("system/capability/policy/" ++ pp)) then
                  return err 403 "capability_denied" (some "configure: the capability does not cover the policy entry it writes")
                -- core 0.8.4.18 §6.2 configure *Order* and rule 4 (-N): after the path check,
                -- before scope_exceeds_authority, a configure whose presented chain denies the
                -- mint is 403 capability_denied, nothing written — unless its grants are empty
                -- (the withdrawal form passes nothing on). The entry is NOT clamped: it is held
                -- by no one; each token minted from it is, at the handshake (`handshakeCarry`).
                -- PLANT P-N-CFG: drop this arm -> the oracle's
                -- caveat_mint_configure_under_no_delegation_refused red.
                if let some cap := callerCap then
                  if !(reqGrantsOf params).isEmpty
                      && (← presentedCarry peer { root := exec, included } cap (← EntityCore.Net.nowMs ())).denied then
                    return err 403 "capability_denied" (some "configure: a delegation caveat of the presented chain forbids the mint (section 6.2 rule 4)")
                if callerCap.isSome
                    && !withinCaller peer callerCap (← presentedFrame peer exec included callerCap) (reqGrantsOf params) then
                  return err 403 "scope_exceeds_authority" (some "configure: grants exceed the caller's capability")
                -- §6.2 0.8.3.26 rule 2: the entry's `expires_at` (the presented capability's)
                -- must be later than the mint time; else 403 capability_expired, nothing written.
                if let some x := callerCap.bind (fun c => uintField c "expires_at") then
                  if x ≤ (← EntityCore.Net.nowMs ()) then
                    return err 403 "capability_expired" (some "configure: the presented capability's expires_at is not later than now")
                let path := "/" ++ peer.localPeer ++ "/system/capability/policy/" ++ pp
                if !(← ownWriteOk peer "system/capability" path) then return ownWriteRefusal path
                -- B3 (rev 14 S-15 rules 2-3): the PEER sets `expires_at` (the caller's
                -- token's; none if it has none) and `parent` (the token's content hash); the
                -- caller does not — any it sent are dropped. An entry the peer writes itself
                -- (no capability) carries neither.
                let kvs := match p.data with
                  | .map kvs => kvs.filter (fun kv => match kv.1 with
                      | .text "expires_at" | .text "parent" | .text "minted_under" => false
                      | _ => true)
                  | _ => []
                let bound := match callerCap with
                  | none => []
                  | some cap =>
                    (match uintField cap "expires_at" with | some x => [(.text "expires_at", .uint x)] | none => [])
                    ++ [(.text "minted_under", .bytes cap.hash)]
                let entry := make "system/capability/policy-entry" (.map (kvs ++ bound))
                -- B5: `parent` must resolve later (an unresolvable parent is revoked, S-7).
                -- C DRAFT 10 item 3c: retain the chain against `entry`, bind `entry`, THEN keep
                -- the links' signatures (keep refuses a target not held, and a link retained
                -- for an owner not yet bound is not held). BEFORE (until 2026-11-03): one
                -- `persistAuthority` before the bind, retaining with no owner.
                let env : Envelope := { root := exec, included }
                let chain ← match callerCap with
                  | some cap => retainAuthority peer env cap entry
                  | none => pure []
                EntityCore.Store.bind peer.store path entry
                keepAuthoritySigs peer env chain
                pure (ok EntityCore.Wire.emptyParams)
            | none => pure (err 400 "unexpected_params"))
  | other => pure (err 501 "unsupported_operation" (some s!"capability: {other}"))

-- ── handlers handler (§6.13(a)) — register/unregister ─────────────────────────

/-- The install pattern, from effective_targets(EXECUTE.resource, local_peer_id)[0] (§6.2:
"read as effective_targets(EXECUTE.resource, local_peer_id)[0]"), CANONICALIZED, so
`system/handler/x`, `/{local}/system/handler/x` and `entity://{local}/system/handler/x` name one
pattern. A target in another peer's namespace installs nothing here.
BEFORE (until 2026-11-03): a raw `system/handler/` prefix test on `resource.targets[0]` as sent,
so the absolute and URI spellings of the local path answered 400 invalid_resource (go 06dc70d's
C DRAFT 10 register row is the first to send the absolute form).
§6.2's cardinality, from the effective list: zero → 400 path_required, more than one → 400
ambiguous_resource, a single pattern target → 400 malformed_resource. BEFORE (until 2026-11-05):
zero and many both answered ambiguous_resource and a pattern target installed at 200 (go
b66e7eb's register_cardinality rows, outside --profile core). -/
def registerPattern (localPeer : String) (exec : Entity) : Except Outcome String :=
  match EntityCore.Capability.effectiveTargets localPeer exec with
  | ([], _) | (_, false) => .error (err 400 "path_required" (some "register/unregister require a resource target"))
  | ([target0], _) =>
    -- -E E7: a trailing `/` names a listing, never a binding (§3.3, §1.4).
    -- BEFORE (until 2026-12-07): only the pattern case was refused.
    if isPatternPath target0 || target0.endsWith "/" then .error (err 400 "malformed_resource" (some target0)) else
    -- survivors are normalized, not canonical (as in `treePut`); `canonicalizePath`
    -- normalizes (D-15) and roots a peer-relative target at the local peer.
    let target := EntityCore.Capability.canonicalizePath localPeer target0
    let pfx := "/" ++ localPeer ++ "/system/handler/"
    if !target.startsWith pfx || target.length == pfx.length then
      .error (err 400 "invalid_resource" (some "resource target MUST be system/handler/{pattern}"))
    else .ok (target.drop pfx.length).toString
  | _ => .error (err 400 "ambiguous_resource" (some "register/unregister require exactly one resource target"))

-- §6.2: user-installed handlers MUST NOT register at reserved system/* patterns.
def isReservedSystemPattern (pattern : String) : Bool :=
  pattern == "system" || pattern.startsWith "system/"

/-- -J (core 0.8.4.13 §3.7, §6.2 `process_registration`'s `bound_hash(manifest.data.expression_path)`):
the content hash of the entity bound at `expressionPath` (read in this peer's frame, as dispatch
reads it), or `none` when nothing is bound there — a path bound to a deletion marker is absent, as
everywhere in this store. `register` records it on the handler as `expression`; dispatch compares
the binding it finds with it (`recordedExpressionRefusal`). -/
def boundExpressionHash (peer : Peer) (expressionPath : String) : IO (Option ByteArray) := do
  match ← EntityCore.Store.getAt peer.store (canonPath peer.localPeer expressionPath) with
  | some e => pure (if e.typ == "system/deletion-marker" then none else some e.hash)
  | none => pure none

/-- -F Amendment 5 F17 (§14.4; §6.2 `register`, *"presented = authority_of_this_access(request,
ctx); own_act = ctx.peer_own_act; if not own_act and presented is null: return error(403,
"capability_denied")"*): the authority a `register`'s access runs under, as an EXPLICIT state of
the call — never inferred from a null capability (§5.2's three-valued authority, F13).

* `ownAct` — the peer's own act (startup, local configuration): the one road with no bound, no
  `minted_under` and no `expires_at`, and the only one on which §6.2's *"a compiled handler the
  peer installs itself with an empty grant scope receives NO grant"* applies (K9). Reached only
  in process (`registerOwnAct`); no wire road builds it.
* `under (some a)` — an access that runs under `a`: the caller's verified capability when the
  register serves a caller's request (dispatch), or the executing handler's own grant when a
  handler registers on its own behalf (`registerOnOwnBehalf`, §6.8's table). Both are rule 1's
  bound, rule 2's `expires_at` and rule 3's `minted_under`, read the same way.
* `under none` — no authority: `403 capability_denied`, nothing written.

BEFORE (until 2026-12-07): `register` took `callerCap : Option Entity`, and `none` WAS the peer's
own act — so any in-process road reaching it with no capability installed a handler holding
whatever scope it asked for, unbounded, with no `minted_under`. -/
inductive RegisterAuthority where
  | ownAct
  | under (authority : Option Entity)

/-- `register` (§6.13(a)). `auth` is the authority its access runs under (`RegisterAuthority`):
dispatch passes `.under` the capability the caller PRESENTED; the peer's own act is `.ownAct`,
explicitly. -/
def register (peer : Peer) (exec : Entity) (auth : RegisterAuthority)
    (included : List (ByteArray × Entity) := []) : IO Outcome := do
  -- F17: `callerCap` below is `presented` (§14.4), the bound and `minted_under` source; it is
  -- `none` on the own act, which every later test reads as `ownAct` rather than as a null.
  let ownAct := match auth with | .ownAct => true | .under _ => false
  let callerCap : Option Entity := match auth with | .ownAct => none | .under a => a
  match registerPattern peer.localPeer exec with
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
        -- -41-C F4 (§3.12, *Resource carries the install path*): the pattern is the
        -- resource's (`registerPattern`, effective_targets(...)[0]); a PRESENT
        -- `manifest.pattern` that differs from it — byte inequality (DRAFT 2), a non-text value
        -- included — is `400 manifest_pattern_mismatch`, and nothing is installed.
        -- BEFORE (until 2026-12-01): a differing manifest.pattern was ignored.
        if let some mp := mapGet manifest "pattern" then
          if (match mp with | .text t => t != pattern | _ => true) then
            return err 400 "manifest_pattern_mismatch" (some "register: manifest.pattern differs from the resource's pattern")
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
        -- §6.13 `grant_scope = requested_scope or internal_scope or []` (post-0.8.3.25 rev 14
        -- S-15: the default self-grant is DELETED, for a handler the peer registers itself as
        -- for a caller's): absent falls through, an explicit `[]` is kept, and a handler
        -- declaring nothing is pure-functional. A declared scope must lie within the caller's
        -- presented capability, by `request`'s subset test — beyond it, 403
        -- scope_exceeds_authority, checked BEFORE anything is bound (rule 1).
        let grantScope : List Value := match field req "requested_scope", internalScope with
          | some (.array l), _ => l
          | _, some (.array l) => l
          | _, _ => []
        -- -F Amendment 5 F17 (§14.4): *"if not own_act and presented is null: return
        -- error(403, "capability_denied") ; a mint at no authority"*, where §6.2 computes
        -- `presented` — after the request's own 400s, before rule 1. Nothing is written.
        -- BEFORE (until 2026-12-07): a null capability was the peer's own act and installed.
        if !ownAct && callerCap.isNone then
          return err 403 "capability_denied" (some "register: no authority (no capability, and not the peer's own act)")
        -- §5.5a surface 4 (0.8.3.32, X-12): the handler grant in this peer's frame, the
        -- presented capability in its granter's (`withinCaller`).
        -- F17: keyed on `not own_act` (BEFORE until 2026-12-07: `callerCap.isSome`).
        let now ← EntityCore.Net.nowMs ()
        -- core 0.8.4.18 register (rule 4, -N): carried = mint_caveats(chain_of(presented), now()).
        -- chain_of is the request's chain for a caller's capability; for a handler registering on
        -- its own behalf, its grant followed by the chain its `minted_under` names (a hop is a
        -- holder). A presented capability never carries `minted_under` (§5.2 step 3 refuses it),
        -- so the field tells the two apart. The grant is clamped within the carried ttl (rules 2
        -- and 4) and carries no depth caveat: the text's grant has none.
        -- PLANT P-N-REG: drop the ttl term -> the oracle's
        -- caveat_mint_ttl_clamp_binds_what_is_held_never_the_entry red.
        let carried : Option EntityCore.Capability.MintCarry ← if ownAct then pure none else
          match callerCap with
          | none => pure none
          | some a => match mintedUnderOf a with
            | .hash _ => do
                -- `storedMintChain`: the grant, then every hop, `minted_under` at each. A chain
                -- that cannot be read bounds as a denial.
                match ← storedMintChain peer a with
                | some chain => pure (some (EntityCore.Capability.mintCaveats now chain))
                | none => pure (some { denied := true, ttl := none, depth := some 0 })
            | _ => pure (some (← presentedCarry peer { root := exec, included } a now))
        -- core 0.8.4.18 rule 4 (-N): a denying chain refuses the grant unless its scope is empty,
        -- 403 capability_denied, before rule 1 and before the first write.
        -- PLANT P-N-REGD: drop this arm -> tests/M1N.lean "N G" deny rows red (no oracle row
        -- drives it).
        if (carried.map (·.denied)).getD false && !grantScope.isEmpty then
          return err 403 "capability_denied" (some "register: a delegation caveat of the presented chain forbids the grant (section 6.2 rule 4)")
        if !ownAct && !withinCaller peer callerCap (← presentedFrame peer exec included callerCap) grantScope then
          return err 403 "scope_exceeds_authority" (some "register: the handler's grant exceeds the caller's capability")
        -- core 0.8.4.18: MIN_DEFINED(presented.expires_at, now + carried.ttl) (rules 2 and 4).
        let clamp := EntityCore.Capability.minDefined
          [callerCap.bind (fun c => uintField c "expires_at"), carried.bind (·.ttlTerm now)]
        -- §6.2 0.8.3.26 rule 2: the grant's `expires_at` must be later than its `created_at`
        -- (now); else 403 capability_expired and nothing is written — a peer never stores a
        -- grant that is already empty.
        if let some x := clamp then
          if x ≤ now then
            return err 403 "capability_expired" (some "register: the grant would be empty (expires_at not after created_at)")
        let interfaceRel := "system/handler/" ++ pattern
        let abs (rel : String) : String := "/" ++ peer.localPeer ++ "/" ++ rel
        -- -J (core 0.8.4.13 §3.7, §6.2 `process_registration`): `expression` is the hash of the
        -- expression bound at `expression_path` WHEN `register` RAN, absent when none is bound
        -- (or there is no `expression_path`). Dispatch runs only that expression (§6.1 step 2).
        -- BEFORE (until 2026-12-09): no `expression`; dispatch ran whatever was bound later.
        let expression ← match expressionPath with
          | some p => boundExpressionHash peer p
          | none => pure none
        -- (1) handler manifest at the pattern path
        let handlerE := make "system/handler"
          (.map ((.text "interface", .text interfaceRel) ::
                 (match expressionPath with | some p => [(.text "expression_path", .text p)] | none => [])
                 ++ (match expression with | some h => [(.text "expression", .bytes h)] | none => [])
                 ++ (match internalScope with | some s => [(.text "internal_scope", s)] | none => [])
                 ++ (match maxScope with | some s => [(.text "max_scope", s)] | none => [])
                 ++ (match constraintKeys with | some k => [(.text "constraint_keys", k)] | none => [])))
        -- (3, minted first so every write is checked before any is made) the self-issued
        -- signed grant. Rules 2-3 (rev 14 S-15, the field named by B C-10): its `expires_at`
        -- is the presented capability's (none if that has none) and its `minted_under` the
        -- capability's content hash, both set by the peer; it carries no `parent` (§5.5's
        -- chain link only). The peer's own registration carries neither.
        -- -K §3.2 (*"A peer that means two grants to end separately mints them distinct"*):
        -- two handler grants of one scope minted in one millisecond would be ONE token with
        -- one record, so a grant already recorded steps `created_at` (`mintDistinctRootAt`).
        -- Our drift 3 (§6.2 register pseudocode, *"if presented is null and no_grant_scope and
        -- manifest.data.expression_path is absent: … grant = absent"*; *"writes 3 and 4 do not
        -- occur"* [MUST]): the PEER'S OWN `register` (no presented capability) of a COMPILED
        -- handler (no `expression_path`) whose grant scope is empty — `requested_scope` (a
        -- member of the request) and `internal_scope` each absent, `null` or an empty array —
        -- mints, records and writes NO grant and no grant signature. A `register` at a caller's
        -- request always performs all five writes; a handler with an `expression_path` always
        -- receives its grant. A scope member present and not an array counts as a scope (it is
        -- not "absent or empty"), so a grant is written.
        -- BEFORE (until 2026-12-07): every `register` minted and wrote a grant, empty or not.
        let emptyScope (v : Option Value) : Bool := match v with
          | none | some .null => true
          | some (.array l) => l.isEmpty
          | some _ => false
        -- -F Amendment 5 F17: keyed on the explicit OWN ACT, never on a null capability.
        -- BEFORE (until 2026-12-07): `callerCap.isNone`.
        let noGrant := ownAct && expressionPath.isNone
          && (mapGet manifest "expression_path").isNone
          && emptyScope (field req "requested_scope") && emptyScope internalScope
        let minted : Option (Entity × Entity) ← if noGrant then pure none else do
          let m ← mintDistinctRootAt peer now peer.identity.identityHash
            (if ownAct then none else clamp) grantScope (callerCap.map (·.hash))
          pure (some m)
        let typeRels : List String := match field req "types" with
          | some (.map kvs) => kvs.filterMap (fun kv => match kv.1 with | .text tn => some ("system/type/" ++ tn) | _ => none)
          | _ => []
        -- B1: the handlers handler's own grant must cover each of its writes.
        -- The grant's signature is NOT in this write set: it is kept through `keepEntity` once
        -- the grant is bound (C DRAFT 7 item 3c — the peer's own handlers keep through keep).
        let grantRels := if minted.isSome then ["system/capability/grants/" ++ pattern] else []
        for rel in [pattern, interfaceRel] ++ grantRels ++ typeRels do
          if !(← ownWriteOk peer "system/handler" (abs rel)) then return ownWriteRefusal (abs rel)
        -- -K K3 (§6.8, DRAFT 2 §11 R1): the handler grant the peer mints for itself is a root
        -- the local key signs, so it is recorded — FIRST of this operation's writes, so a
        -- failed record write is `500`/`507` with nothing bound. BY SUBJECT (*"that the peer
        -- would honor if presented to it"*): a grant minted at a CALLER's request carries
        -- `minted_under`, and a presented chain carrying `minted_under` is refused 403 (B
        -- C-10, `verifyRequest`), so it is never a presentable root and is NOT recorded —
        -- recording it would also keep its owner bound after `unregister`, and with it the
        -- retention of the caller's chain (C DRAFT 10 item 3c). Logged: A-LEAN-K-2.
        if let some (token, _) := minted then
          if token |> (bytesField · "minted_under") |>.isNone then
            if let .error refusal ← recordIssuance peer token then return refusal
        -- B5: `parent` must resolve when dispatch reads the grant (S-7: unresolvable = revoked).
        -- C DRAFT 10 item 3c: the chain is retained against the handler GRANT (`token`), the
        -- authority it serves; its signatures are kept only once the grant is bound, below.
        -- BEFORE (until 2026-11-03): `persistAuthority` retained with no owner and kept here.
        let env : Envelope := { root := exec, included }
        let chain ← match callerCap, minted with
          | some cap, some (token, _) => retainAuthority peer env cap token
          | _, _ => pure []
        EntityCore.Store.bind peer.store (abs pattern) handlerE
        -- (2) associated types
        (match field req "types" with
         | some (.map kvs) => kvs.forM (fun kv =>
             match kv.1 with
             | .text tn => EntityCore.Store.bind peer.store (abs ("system/type/" ++ tn)) (make "system/type" kv.2)
             | _ => pure ())
         | _ => pure ())
        -- (3) self-issued signed grant + (4) its signature kept at the §3.5 pointer through
        -- keep. BEFORE (DRAFT 5): bound directly at the pointer under the handler's grant.
        if let some (token, sgn) := minted then
          EntityCore.Store.bind peer.store (abs ("system/capability/grants/" ++ pattern)) token
          keepAuthoritySigs peer env chain   -- after the owner is bound (C DRAFT 10 item 3c)
          let _ ← keepEntity peer sgn peer.identity.peerEntity
        -- (5) handler interface entity (discovery index)
        let ifaceE := make "system/handler/interface"
          (.map [(.text "pattern", .text pattern), (.text "name", .text name), (.text "operations", operations)])
        EntityCore.Store.bind peer.store (abs interfaceRel) ifaceE
        -- The result's `grant` (typed `system/capability/token`): the grant minted, or — none
        -- minted (drift 3) — absent. The peer's own register has no caller to read it.
        pure (ok (make "system/handler/register-result"
          (.map ([(.text "pattern", .text pattern)]
                 ++ (match minted with | some (token, _) => [(.text "grant", token.data)] | none => [])))))

/-- -F Amendment 5 F17 (§14.4): the peer's OWN ACT at `register` (startup, local configuration) —
the in-process seat that builds the explicit `RegisterAuthority.ownAct` state. Unreachable from
the wire: dispatch reaches `register` only through `handlersHandler`, which passes `.under` the
caller's capability. (No bootstrap road reaches `register`: `bootstrapHandler` binds the
built-ins directly.) -/
def registerOwnAct (peer : Peer) (exec : Entity) (included : List (ByteArray × Entity) := []) :
    IO Outcome :=
  register peer exec .ownAct included

def unregister (peer : Peer) (exec : Entity) : IO Outcome := do
  match registerPattern peer.localPeer exec with
  | .error e => pure e
  | .ok pattern => do
    let abs (rel : String) : String := "/" ++ peer.localPeer ++ "/" ++ rel
    -- Post-0.8.3.25 rev 5 (§6.2/§6.13(a)): `unregister` unbinds the manifest, the interface
    -- and the grant at `system/capability/grants/{pattern}`, and REMOVES NO SIGNATURE
    -- (post-0.8.3.30 C §2 item 5: the clause "a verified signature binding is never
    -- displaced" is struck — the rule it cited is gone). The landed removal deleted the signature over WHATEVER token
    -- `grants/{pattern}` named, a path anyone holding a capability on it can rebind, so a
    -- rebind then an unregister deleted any token's verified signature.
    -- §6.2 0.8.3.26: "A path that holds no `system/handler` entity answers `404
    -- not_registered` and nothing is unbound" — never a revocation marker or a policy entry.
    let holdsHandler := match ← EntityCore.Store.getAt peer.store (abs pattern) with
      | some e => e.typ == "system/handler"
      | none => false
    if !holdsHandler then
      return err 404 "not_registered" (some s!"unregister: no system/handler at {pattern}")
    -- B1: an unbind is a write; the handlers handler's own grant must cover each.
    for rel in ["system/capability/grants/" ++ pattern, pattern, "system/handler/" ++ pattern] do
      if !(← ownWriteOk peer "system/handler" (abs rel)) then return ownWriteRefusal (abs rel)
    EntityCore.Store.unbind peer.store (abs ("system/capability/grants/" ++ pattern))
    EntityCore.Store.unbind peer.store (abs pattern)
    EntityCore.Store.unbind peer.store (abs ("system/handler/" ++ pattern))
    pure (ok EntityCore.Wire.emptyParams)

def handlersHandler (peer : Peer) (exec : Entity) (callerCap : Option Entity := none)
    (included : List (ByteArray × Entity) := []) : IO Outcome := do
  match (textField exec "operation").getD "" with
  -- F17: dispatch's register runs under the caller's capability; `none` is no authority.
  | "register" => register peer exec (.under callerCap) included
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

-- ── §6.2 Signature Handler: `system/signature:keep` (post-0.8.3.30 C DRAFT 5 §2 item 3c) ──

/-- `keep`'s step a, decided by the REQUEST ALONE (§2 item 3c: *"`keep` reads nothing from
its envelope's `included`"*; nothing carried is staged into the store): `params` is not a
`system/signature/keep-request` entity, `signature` is absent or not a map or lacks any of
`signer`, `target`, `signature` (bytes), `identity` is ABSENT or not a map, or `identity` lacks
`public_key` or `key_type` → `400 invalid_params` (the input_type's shape — M1 DRAFT 5
decision 2). Answers the two maps as carried, for `keepCore` (b–f). The order a → f is RULED
at C DRAFT 6 (it is the order built provisionally at DRAFT 5). -/
def keepParse (exec : Entity) : Except Outcome (List (Value × Value) × List (Value × Value)) :=
  let bad (m : String) : Except Outcome (List (Value × Value) × List (Value × Value)) :=
    .error (err 400 "invalid_params" (some m))
  match entityField exec "params" with
  | none => bad "keep requires a system/signature/keep-request params entity"
  | some p =>
  if p.typ != "system/signature/keep-request" then bad "keep: params is not a system/signature/keep-request"
  else match field p "signature", field p "identity" with
  | some (.map sigKvs), some (.map idKvs) =>
    let isBytes (k : String) : Bool := match mapGet (.map sigKvs) k with | some (.bytes _) => true | _ => false
    if !(isBytes "signer" && isBytes "target" && isBytes "signature") then
      bad "keep: signature requires signer, target and signature bytes"
    else if (mapGet (.map idKvs) "public_key").isNone || (mapGet (.map idKvs) "key_type").isNone then
      bad "keep: identity requires public_key and key_type"
    else .ok (sigKvs, idKvs)
  | none, _ => bad "keep: signature is required"
  | some _, none => bad "keep: identity is required"
  | _, _ => bad "keep: signature and identity are DATA maps"

/-- A canonical `/{peer}/system/signature`, or anything under it — any peer's (0.8.3.32: *"a
signature pointer is never a held location for a remote caller"*). -/
def underSignaturePath (canonical : String) : Bool :=
  match canonical.splitOn "/" with
  | "" :: _peer :: "system" :: "signature" :: _ => true
  | _ => false

/-- `system/signature:keep` at a REMOTE CALLER's request (§6.2, 0.8.3.32: *"The peer's own `keep`
and a remote caller's differ [MUST]"*). Dispatch's scope check has already applied the
caller's `keep` grant to `resource`, so its 403 precedes everything here. Then, first failure
answers:
  a. params not a keep-request (`keepParse`)                         → 400 invalid_params
  b. the EFFECTIVE targets of `resource` (after the caller's excludes) are not exactly one
     concrete path P → 400 path_required (none) / ambiguous_resource (more than one) /
     malformed_resource (a pattern, the root or a trailing-`/` listing) — §3.3 as `treePut`
     assigns them; an inadmissible path is `invalid_path`, as at `treeGet`
  c. `signature.signer` is not the request's `author`, or P is `/{any}/system/signature` or
     under it                                                         → 400 invalid_params
  d–f. identity · key_type · the bytes (`keepAdmit`, shared with the peer's own keep)
  g. a `system/tree:get` of P by this caller would fail `check_caller_path` — the presented
     capability in its granter's frame (`ctx.granterPeer`) AND `system/tree`'s serve bound,
     handler pattern `system/tree` (`callerPathAllowed`)              → 403 capability_denied
  h. the entity BOUND AT P is not the one `target` names              → 404 target_not_held
Every check before h reads the request, the capability and the serve bound, never the peer's
state, so h is exactly the answer `get P` already gives this caller. A retention is never
*held* for a remote caller, and neither is the content store; nothing in `included` is read.
The pointer is the author's (signer = author). The write is the PEER'S OWN (§6.8 peer-level
writes) — this handler declares no scope and holds no grant (`ownGrantsFor`).
BEFORE (until 2026-11-09, X-2): a, then `keepCore` — any signer, no resource, held = bound
anywhere or retained, authorized by the `keep` operation alone.
Lifetime (*"a kept signature lasts as long as the peer holds its target"*): this peer has no
garbage collection, so nothing is ever collected and there is nothing to do. -/
def signatureHandler (peer : Peer) (ctx : DispatchCtx) : IO Outcome := do
  match keepParse ctx.exec with
  | .error o => pure o
  | .ok (sigKvs, idKvs) =>
  let (eff, _) := EntityCore.Capability.effectiveTargets peer.localPeer ctx.exec
  match eff with
  | [] => pure (err 400 "path_required" (some "keep: a remote caller's keep names the path P its target is bound at"))
  | [target0] =>
    let target := EntityCore.Capability.normalizeUri target0   -- D-15
    if !pathFlexOk target (write := false) then pure (err 400 "invalid_path" (some target))
    else if isPatternPath target || target == "" || target.endsWith "/" then
      pure (err 400 "malformed_resource" (some target))
    else do
    let path := canonPath peer.localPeer target
    let signerIsAuthor := match bytesField ctx.exec "author", (mapGet (.map sigKvs) "signer") with
      | some a, some (.bytes s) => baEq a s
      | _, _ => false
    if !signerIsAuthor then
      return err 400 "invalid_params" (some "keep: at a remote caller's request the signer is the author")
    if underSignaturePath path then
      return err 400 "invalid_params" (some "keep: a signature pointer is never a held location for a remote caller")
    match keepAdmit sigKvs idKvs with
    | .error o => pure o
    | .ok (sig, identity, tgt, pid) =>
      if !(← callerPathAllowed peer { ctx with pattern := "system/tree" } "get" path) then
        return err 403 "capability_denied" (some path)
      match ← EntityCore.Store.getAt peer.store path with
      | some e => if baEq e.hash tgt then keepStore peer sig identity tgt pid
                  else pure (err 404 "target_not_held" (some path))
      | none => pure (err 404 "target_not_held" (some path))
  | _ => pure (err 400 "ambiguous_resource" (some "keep: more than one effective target"))

-- ── §6.5 envelope `included` (revision 11, D8) ─────────────────────────────────
-- Carrying a thing persists nothing: what an envelope's `included` carries — signatures,
-- `system/peer` entities, capability links — is visible through the request's view
-- (`resolveHash`, `signatureVerifies`: `included`, then the store) for that dispatch only, and
-- is written to neither the content store nor the tree. The landed dispatcher-level
-- ingestion (`ingestSignatures`) is deleted, and so (post-0.8.3.30 C DRAFT 2 §2 item 3) is
-- tree:put's carried-signature bind: there is no exception. `keep` reads nothing from its
-- `included` either. Nothing is ingested from a response.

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

/-- The §PR-8 dispatch frame: the leaf cap's granter peer_id. A leaf with no single
`granter` (a multi-granter root, accepted only where the local peer is a signer that signed,
landed §5.5 M6) is framed locally. A single granter that does not resolve through the request's view, or does not
derive a peer_id, is `none` — a REFUSAL (revision 11 S-10: "a resolution that fails there is
a refusal, never a fallback to the local peer, a default frame, or anything else"). It
answered the local frame until 2026-10-11, behind a chain verifier that refuses such a leaf
first; the fallback is gone rather than relied on. -/
def dispatchGranterPeer (peer : Peer) (env : Envelope) (cap : Entity) : IO (Option String) := do
  match bytesField cap "granter" with
  | some gh => match ← resolveHash peer env gh with
    | some g => pure (EntityCore.Identity.peerIdOf g)   -- §7.4 peer_id_of
    | none => pure none
  | none => pure (some peer.localPeer)

-- ── §7a conformance handlers (the system/validate namespace) ──────────────────

def echoHandler (_peer : Peer) (exec : Entity) : IO Outcome := do
  match entityField exec "params" with
  | some p => pure (ok p)
  | none => pure (err 400 "invalid_params" (some "echo requires a params entity"))

/-- §1.4's PD-2 presented-authority arm, as post-0.8.3.33 -I DRAFT 1 (amended 11-17) narrows it:
the sender checks that the TARGET MINTED the credential FOR THIS PEER, and nothing else, and
answers the `peers` scope Dimension 4 relaxes to — the TARGET (I1: *"relaxes Dimension 4 — and
only Dimension 4 — to the target. What the credential covers is the target's to decide, on
arrival."*).

Every clause is required and failing any relaxes NOTHING (*"not presented authority"*, the
handler's grant decides unrelaxed):
* the CHAIN VERIFIES (§5.5's signature and attenuation walk, `Capability.provenanceVerdict`):
  every link's signature, linkage, `grant_subset` attenuation — so an UNREADABLE grant on a
  delegated CHILD link still fails (§3.6 rule 2 in `grant_subset`; -I §6's last row) — and
  §5.7's caveats;
* the ROOT is a single-signature root whose `granter` resolves to the TARGET peer (a K-of-N
  root is a GROUP's authority and never relaxes Dimension 4 — the 0.8.2.19 rule, unchanged);
* the LEAF `grantee` is the local peer.

DELETED by -I (2026-11-19), each now SENT and the target's to judge (-I §6): the credential's
own `handlers`/`operations`/`peers`/`resources` (the relaxation used to be the credential's
`peers` scope, absent → the target); its EXPIRY (the walk was `verifyChainRootedAt`, which
runs the temporal range test); its REVOCATION (`isRevoked` at the sender); and the READABILITY
of a target-minted single grant (`g.wellTyped`: an unreadable `peers` value or `constraints: 7`
relaxed nothing). No issuance record is read here: the root is the target's (-K §3.2). -/
def targetMintedPeersRelaxation (peer : Peer) (env : Envelope) (targetPeer : String)
    (cred : Entity) : IO (Option EntityCore.Capability.Scope) := do
  -- Nothing to relax — the default already covers this peer. Treating a
  -- self-targeted credential as a relaxation would make the exemption reachable with
  -- no foreign mint at all.
  if targetPeer == peer.localPeer then pure none
  else match ← collectChain peer env cred with
  | .error _ => pure none
  | .ok chain => do
      -- -H H1 + §5.5's NEVER_MATCH pass: a link that is not a `system/capability/token`, or
      -- that carries an unmatchable `handlers`/`resources` pattern, is not presented authority.
      if !EntityCore.Capability.chainStructurallyValid peer.localPeer chain then return none
      let links ← chain.mapM (resolveLink peer env)
      let auth ← match chain.getLast? with
        | some root => rootAuthorityOf peer env root targetPeer
        | none => pure (.single false)
      match EntityCore.Capability.provenanceVerdict { links, rootAuthority := auth }
              peer.localPeer (frameIsLocal := false) with
      | .allow =>
          -- The LEAF grantee must be this peer.
          let granteeLocal ← match bytesField cred "grantee" with
            | some gh => match ← resolveHash peer env gh with
                         | some ge => pure (EntityCore.Identity.peerIdOf ge == some peer.localPeer)   -- §7.4
                         | none => pure false
            | none => pure false
          pure (if granteeLocal then some { incl := [targetPeer], excl := [] } else none)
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
    -- (-I's mark, a `dispatch-outbound` param 0.8.4.12 → 0.8.4.13, is removed: core -O took the
    -- mode out of the text at 0.8.4.15. A param of that name is now an unknown member, ignored.)
    match deadline with
    | .error msg => pure (err 400 "invalid_params" (some msg))
    | .ok deadlineMs =>
    match field p "value" with
    | none => pure (err 400 "invalid_params" (some "dispatch-outbound requires value"))
    | some value =>
      -- GUIDE-CONFORMANCE §7a.1 `reentry_ancestors` (built with -37-A's wire rows, 0.8.3.39):
      -- the credential's parent links, the leaf's parent first, up to and including the root.
      -- Absent, the leaf is a root. Present, it is an array of entities (a member that does not
      -- decode makes it malformed, never a shorter list) and belongs to the presented arm, so
      -- without the triple it is 400 invalid_params and nothing is sent. The links ride in
      -- params like the rest of the credential (§7a.2a), join the verification bundle, and are
      -- forwarded in the outbound envelope's `included` so the target can walk the chain it
      -- minted the root of. BEFORE (until 2026-11-27): no such carrier.
      let ancestorsPresent := (field p "reentry_ancestors").isSome
      let ancestorsE := entityList "reentry_ancestors"
      if nPresent != 0 && nPresent != 3 then
        pure (err 400 "invalid_params" (some "dispatch-outbound reentry authority is all-or-none"))
      else if ancestorsPresent && ancestorsE.isNone then
        pure (err 400 "invalid_params" (some "reentry_ancestors must be an array of capability entities"))
      else if ancestorsPresent && nPresent != 3 then
        pure (err 400 "invalid_params" (some "reentry_ancestors belongs to the presented arm"))
      else do
        let hasCred := nPresent == 3
        let ancestors := if hasCred then ancestorsE.getD [] else []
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
        let credEntities := (match cred with | some c => [c] | none => []) ++ granters ++ capSigs ++ ancestors
        let bundle : Envelope :=
          { root := env.root, included := credEntities.map (fun e => (e.hash, e)) ++ env.included }
        -- §1.4: target_peer = extract_peer(uri, local_peer_id). The validator sends the
        -- absolute form, so the URI names the target. Where the uri is PEER-RELATIVE
        -- there is no peer in it and the §6.11 seam's destination is the connection's
        -- remote, so that is the fallback -- without it Dimension 4 passes vacuously.
        let uriPeer := EntityCore.Capability.extractPeer peer.localPeer target
        -- D DRAFT 2 item 1: a `target` dispatch_path refuses names NO peer. It is answered
        -- `400 invalid_path` and nothing is dispatched; it is never read as local, so it is
        -- never rewritten to the connection's remote below.
        if uriPeer == EntityCore.Capability.noPeer then
          pure (err 400 "invalid_path" (some target))
        else do
        let targetPeer ← if uriPeer == peer.localPeer then
                            pure ((← conn.remotePeerId.get).getD uriPeer)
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
            -- How the seam's end surfaced (§6.12, §7a.1), on either road below.
            let answerOf : Option OutboundResult → Outcome := fun r => match r with
              -- ASCII-ONLY WIRE STRING (see the forbidden_pattern note above): the
              -- `§6.11` this message used to carry is encoded and sent.
              -- §3.3's 503 default (post-0.8.3.24 rev 1, X-10): no reentry seam is a GENERIC
              -- unavailability, so `service_unavailable`; a seam whose transport closed before
              -- the response is §6.12's more-specific `connection_broken`. Until 2026-10-05
              -- both were `no_outbound_seam`, a code no spec defines (shared/findings/
              -- unspecified-disposition-codes-cohort-vocabulary.md).
              | none => err 503 "service_unavailable" (some "no live section 6.11 reentry connection")
              | some .closed => err 503 "connection_broken" (some "reentry transport closed before the response")
              -- §7a.1b: expiry of THIS request's deadline surfaces as recv_timeout.
              | some .timedOut => err 503 "recv_timeout" (some "dispatch-outbound deadline_ms expired")
              -- §4.0 (3): outstanding at the other end's CLOSE, so it was not admitted.
              | some .notAdmitted => err 503 "session_closing" (some "the other end closed the session before admitting the request")
              -- §6.12: accepted by §3.3's tests and malformed (an error with no code, a
              -- required field missing) -> 502 protocol_error, the transport's own code.
              | some (.protocolError _) => err 502 "protocol_error" (some "the response was accepted and is malformed")
              | some (.reply renv) =>
                let status := (uintField renv.root "status").getD 0
                let resultCbor := (field renv.root "result").getD (.map [])
                ok (make "primitive/any"
                  (.map [(.text "status", .uint status), (.text "result", resultCbor)]))
            -- THE THIRD-PEER ARM (keystone decision 2026-12-10, extending GUIDE-CONFORMANCE
            -- §7a.1, whose text sends back to the caller only; core §4.7's row "a dial that names
            -- a peer refuses a listener answering as another" asks for it). `target` names a peer
            -- P that is NOT the caller's: P's transport profiles are read from THIS peer's tree
            -- (`system/peer/transport/{h}/`), tried in §6.5.1a order, each dialed naming P —
            -- §4.7's initiator checks (the first frame a `hello`, its proof's `peer_id` P) end a
            -- session to anyone else with no frame sent. The one EXECUTE then goes exactly as
            -- the reentry road sends it, and the dialed session stays open after the answer (kept,
            -- never pooled: `keepDialed` below). No profile, and an establishment that fails for any reason, are both
            -- `503 service_unavailable` (our choice: the text names no code), saying which.
            -- `target` naming the caller, or peer-relative, is the reentry road, unchanged.
            let caller ← conn.remotePeerId.get
            if uriPeer != peer.localPeer && caller != some targetPeer then
              let (cands, rejected) ← transportCandidatesFor peer targetPeer
              if cands.isEmpty then
                let why := if rejected.isEmpty then "" else s!" ({"; ".intercalate rejected})"
                return err 503 "service_unavailable"
                  (some s!"no usable transport profile for the target peer{why}")
              let some dialer ← dialerRef.get
                | return err 503 "service_unavailable" (some "this peer has no dialer installed")
              let mut failures : List String := []
              let mut sess : Option DialedSession := none
              for c in cands do
                match ← dialer peer c.binding c.host c.port targetPeer with
                | .ok d => sess := some d; break
                | .error why => failures := failures ++ [s!"{c.profileId}: {why}"]
              match sess with
              | none =>
                pure (err 503 "service_unavailable"
                  (some s!"could not establish a session with the target peer ({"; ".intercalate failures})"))
              | some d =>
                -- The AMBIENT arm (no credential in params) to a peer that is not the caller: the
                -- authority this peer holds AT the target is the grant the target answered our
                -- `authenticate` with (§4.4), so that token is presented, with what verifies it.
                -- (On the reentry road the ambient arm carries no capability, unchanged.) The
                -- presented arm sends exactly the credential it was given.
                let (cred', granters', capSigs') := match cred, d.grant with
                  | none, some (tok, rest) => (some tok, rest, ([] : List Entity))
                  | _, _ => (cred, ancestors ++ granters, capSigs)
                -- The dialed session is NOT closed after the answer (lead's addendum, 2026-12-10:
                -- the peer it reached renews down it): it stays a live dialed session served by
                -- this peer's dispatch chain (§4.1), ended when the remote closes it or at
                -- shutdown (`closeDialedSessions`). It is not reused for a later dispatch.
                keepDialed d
                answerOf <$> outboundDispatch peer d.conn target operation inner none
                  cred' granters' capSigs' deadlineMs
            else
            -- The ancestors travel with the granters: `outboundDispatch` puts both in `included`.
            -- The outbound EXECUTE carries NO `resource`, on this road and the dial road (lead's
            -- addendum, 2026-12-10): §3.2 makes it optional and `echo` touches no path.
            -- `resource` above is THIS peer's §1.4 gate input (Dimension 2), never a claim to the
            -- target, whose credential (scoped to the handler it names) does not cover it.
            -- BEFORE (until 2026-12-10): sent on the wire, and a target refused it 403.
            answerOf <$> outboundDispatch peer conn target operation inner none
                     cred (ancestors ++ granters) capSigs deadlineMs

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

Any failure of 1-4 is treated as a missing grant: dispatch answers 403 `permission_denied`
(§6.8) — never a fallback to the caller's capability. A grant minted at a caller's request
carries `parent`, and dispatch reading the grant checks that link's validity and revocation
(§6.2 0.8.3.26 *Mints at a caller's request* rule 3, `parentValid`); a grant whose `parent`
fails is a grant that fails a check, so it too answers 403 `permission_denied` (§6.8). The
`Except` carries the code. -/
def validateOwnGrantAt (peer : Peer) (pattern : String) (now : UInt64) : IO (Except String (Option Entity)) := do
  match ← EntityCore.Store.getAt peer.store (EntityCore.Capability.grantPathFor peer.localPeer pattern) with
  -- B-2: absence is accepted ONLY for a compiled no-scope handler (`.ok none`: no grant, it
  -- admits nothing); every other missing grant is 403 permission_denied (§6.8).
  -- Our drift 1: the exception is keyed on the handler's own fields (`handlerHasNoGrantScope`),
  -- any resolved handler; one with no body bound then answers 501 at operation-existence.
  -- BEFORE (until 2026-12-07): `ownDeclaresNoScope` — installed built-ins only, so a
  -- tree-written compiled empty-scope handler answered 403 permission_denied here.
  | none => pure (if ← handlerHasNoGrantScope peer pattern then .ok none else .error "permission_denied")
  | some g =>
    let localId := peer.identity.identityHash
    let granterOk := g.typ == "system/capability/token"
      && (match bytesField g "granter" with | some gr => baEq gr localId | none => false)
    if !granterOk then pure (.error "permission_denied")
    -- 3. §3.5's read recipe at the local pointer (`signatureFoundAt`: target, signer, math;
    -- post-0.8.3.30 C). Not found here fails closed — §6.8: a missing grant.
    else if !(← signatureFoundAt peer peer.identity.peerEntity g.hash) then pure (.error "permission_denied")
    else
        -- §6.2 0.8.3.26 rule 3: a grant `register` minted at a caller's request records the
        -- caller's capability as `parent`; dispatch reading the grant checks that link's
        -- validity and revocation through DURABLE state (`parentValid`, no linkage). A failure
        -- is a missing grant (§6.8): 403 permission_denied. A grant the peer made itself
        -- carries no `parent`.
        let pOk ← match mintedUnderOf g with
          | .hash ph => parentValid peer ph now
          | .absent => pure true
          | .malformed => pure false   -- does not decode: a missing grant (§6.8)
        if !pOk then pure (.error "permission_denied")
        else if EntityCore.Capability.temporalOk g now then pure (.ok (some g)) else pure (.error "permission_denied")

/-- `validateOwnGrantAt` at this peer's clock. -/
def validateOwnGrant (peer : Peer) (pattern : String) : IO (Except String (Option Entity)) := do
  validateOwnGrantAt peer pattern (← EntityCore.Net.nowMs ())

-- ── dispatch chain (§6.5) ─────────────────────────────────────────────────────

/-- S-13 rev 4: the target handler's declared constraint keys, read from the STORED
`system/handler` at `pattern` (`constraint_keys`, an array of strings; absent = none).
Built-in handlers (`system/*`) declare none. -/
def handlerConstraintKeys (peer : Peer) (pattern : String) : IO (List String) := do
  if isReservedSystemPattern (stripLocal peer pattern) then return []
  match (← EntityCore.Store.getAt peer.store pattern).bind (fun h => field h "constraint_keys") with
  | some (.array xs) => pure (xs.filterMap (fun x => match x with | .text t => some t | _ => none))
  | _ => pure []

/-- -F Amendment 5 F17 (§14.4, §6.8's table: *"the executing handler's own grant when a handler
registers on its own behalf"*): the in-process seat for a handler at `handlerPattern` that
`register`s with no caller (an autonomous sub-dispatch). Shaped like `registerOwnAct` and, like
it, unreachable from the wire (no dispatch arm builds it). In order:

1. the handler's own grant, as dispatch reads it (`validateOwnGrantAt`: live, unrevoked, its
   stored authority live). A missing or invalid grant, or a no-scope handler's absent one (it
   admits nothing), is no authority: `403 capability_denied`, nothing written.
2. that grant must cover `system/handler` `register` at `exec`'s resource — `check_permission`
   in the local frame (the local peer granted it), the same predicate dispatch runs on a caller.
   DENY: `403 capability_denied`, nothing written.
3. `register` runs `.under` that grant: the requested scope within it (else `403
   scope_exceeds_authority`, nothing written), `minted_under` = its content hash, `expires_at`
   from it — the rules a caller's capability gets.

This peer has no production road for an autonomous register (no handler body sub-dispatches);
the seat exists so the rule is MEASURED. BEFORE (until 2026-12-07): no seat, and the only
in-process road (`register` with `none`) was read as the peer's own act, unbounded. -/
def registerOnOwnBehalf (peer : Peer) (handlerPattern : String) (exec : Entity) : IO Outcome := do
  let abs := if handlerPattern.startsWith ("/" ++ peer.localPeer ++ "/") then handlerPattern
             else "/" ++ peer.localPeer ++ "/" ++ handlerPattern
  let some grant ← (do match ← validateOwnGrantAt peer abs (← EntityCore.Net.nowMs ()) with
      | .ok (some g) => pure (some g)
      | _ => pure none)
    | pure (err 403 "capability_denied" (some "register: the handler holds no grant to act under"))
  if EntityCore.Capability.checkPermission peer.localPeer peer.localPeer exec grant "system/handler" != .allow then
    return err 403 "capability_denied" (some "register: the handler's grant does not cover register at the resource")
  register peer exec (.under (some grant))

/-- §6.5's operation-existence test, as its own step (§5.2's order, 0.8.3.27): does the
handler at `pattern` implement `op`? The built-ins answer from what their bodies serve
(`treeHandler`, `capabilityHandler`, `handlersHandler`; `typesHandler` implements none);
the §7a conformance handlers serve any operation; a domain handler implements its
operations only if it resolves to a runnable body (§6.1 — the `entityNativeDispatch`
conditions: an `expression_path` naming a `compute/literal`). -/
def operationImplemented (peer : Peer) (pattern : String) (op : String) : IO Bool := do
  -- Our drift 1: a built-in's operations exist only where the peer bound its body
  -- (`bodyBound`); any other handler entity, whatever its pattern, is entity-native.
  let bound ← bodyBound peer pattern
  -- At a pattern where the peer installed a built-in, an entity that is not the one it bound
  -- (replaced by a tree write) gets neither the built-in's body nor tree-supplied code: the
  -- grant there was minted for the built-in. No runnable body -> 501 (fail-closed choice).
  if !bound && (installedBuiltins peer.conformance).any (·.1 == stripLocal peer pattern) then
    return false
  match (if bound then stripLocal peer pattern else "") with
  | "system/tree" => pure (op == "get" || op == "put")
  | "system/capability" => pure (["request", "revoke", "configure", "delegate"].contains op)
  | "system/handler" => pure (op == "register" || op == "unregister")
  | "system/signature" => pure (op == "keep")
  | "system/type" => pure false
  | "system/validate/echo" | "system/validate/dispatch-outbound" => pure true
  | _ =>
    match ← EntityCore.Store.getAt peer.store pattern with
    | none => pure true   -- nothing bound: the body's own 404 answers it, unchanged
    | some he => match textField he "expression_path" with
      | none => pure false
      | some exprPath =>
        match ← EntityCore.Store.getAt peer.store (canonPath peer.localPeer exprPath) with
        | some expr => pure (expr.typ == "compute/literal")
        | none => pure false

/-- -J, core 0.8.4.13 §6.1 entity-native dispatch step 2 (*"Run the expression `register`
recorded [MUST]. The binding at `expression_path` MUST have the hash the handler's `expression`
records. A binding with another hash, or a binding where `register` recorded none, is refused 403
`permission_denied` without invoking the evaluator ... An unbound `expression_path` is §6.1's No
runnable body, unchanged"*), §6.8 item 1. Asked after the handler-grant validation (step 1) and
before operation-existence, of a handler that runs code from the tree — one with no body this peer
bound (`bodyBound`) and with an `expression_path`. `none` = nothing to refuse: a compiled body, no
`expression_path`, an unbound one (dispatch answers `501` as before), or a binding whose hash is
the one recorded. A recorded `expression` that is not a byte string records no hash. -/
def recordedExpressionRefusal (peer : Peer) (pattern : String) : IO (Option Outcome) := do
  if ← bodyBound peer pattern then return none
  match ← EntityCore.Store.getAt peer.store pattern with
  | none => pure none
  | some he => match textField he "expression_path" with
    | none => pure none
    | some exprPath =>
      match ← boundExpressionHash peer exprPath with
      | none => pure none
      | some bound =>
        let refuse := some (err 403 "permission_denied"
          (some "the expression bound at expression_path is not the one register recorded"))
        match field he "expression" with
        | some (.bytes recorded) => pure (if baEq recorded bound then none else refuse)
        | _ => pure refuse

/-- core 0.8.4.20 §3.3 *The responder's identity* (-M): a response that carries `request` and
answers a request whose `author` is not the session's peer carries the responder's identity
entity (`system/peer`) in `included` — the answer, the 500 fallback, and every refusal from
member types on. A refusal judged before member types (the drain's `503 session_closing`) is
the session peer's own and is not given it. The responder decides from its own state: a
request with no readable `author`, or a session with no peer yet, is not another author's. -/
def withResponderIdentity (peer : Peer) (remote : Option Entity) (exec : Entity) (env : Envelope) : Envelope :=
  let me := peer.identity.peerEntity
  match bytesField exec "author", remote with
  | some a, some r =>
    if !baEq a r.hash && !(env.included.any (fun kv => baEq kv.1 me.hash)) then
      { env with included := env.included ++ [(me.hash, me)] }
    else env
  | _, _ => env

def internalErrorResponse (env : Envelope) : Option Envelope :=
  let requestId := (textField env.root "request_id").getD ""
  some { root := EntityCore.Wire.makeResponse requestId 500 (EntityCore.Wire.errorResult "internal_error"),
         included := [] }

def dispatch (peer : Peer) (conn : Conn) (env : Envelope) : IO (Option Envelope) := do
  let exec := env.root
  -- §4.2 (0.8.3.26): before establishment anything but `authenticate` ends the session
  -- with no frame — a root of any other type included.
  if exec.typ != "system/protocol/execute" && !(← conn.established.get) then return none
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
    let remote ← conn.remotePeer.get
    let respondOwn (o : Outcome) : Option Envelope :=
      some { root := EntityCore.Wire.makeResponse requestId o.status o.result, included := o.included }
    let respond (o : Outcome) : Option Envelope :=
      (respondOwn o).map (withResponderIdentity peer remote exec)
    -- §4.2 (0.8.3.26): before establishment the responder accepts only `authenticate`
    -- and what is pipelined behind it; anything else ends the session with NO frame.
    -- (The transport ends it; pipelined frames are read only after authenticate.)
    -- The connection path in any §1.4 spelling that names this peer (`system/protocol/
    -- connect`, `/{local}/…`, `entity://{local}/…`); a foreign peer's is not ours.
    let isConnect := EntityCore.Capability.dispatchPath peer.localPeer uri
      == some ("/" ++ peer.localPeer ++ "/system/protocol/connect")
    -- Amendment DRAFT 2, D-1 (F147): before establishment a frame is an `authenticate` when
    -- its `uri` and `operation` say so — read as TEXT (one that is not text is "anything
    -- else" and ends the session) — and every other member is judged by MEMBER TYPES, §4.7's
    -- new step 1a, before the connection handler. An `authenticate` refused there is refused
    -- as §4.7 refuses an `authenticate`: `400 invalid_request`, and the session ends (the
    -- transport's `.refused`). Until DRAFT 2 an `authenticate` with `audience: 1` ESTABLISHED.
    if !(← conn.established.get) then
      if isConnect && textField exec "operation" == some "authenticate" then
        if !EntityCore.Wire.executeFieldsTyped exec then
          return respond (err 400 "invalid_request" (some "authenticate: an EXECUTE member is not of its declared type"))
        -- core -L (§4.7 step 1a): once every member types, a `params` under an unrun format.
        if EntityCore.Wire.paramsUnrunFormat exec then
          return respond (err 400 "unsupported_content_hash_format" (some "authenticate: params under a hash format this peer does not run"))
        return respond (← connectHandler peer conn exec env.included)
      else return none
    -- §4.0 Close (1): a peer that intends to close stops admitting — a later EXECUTE is
    -- refused `503 session_closing` (not admitted; the caller MAY send it elsewhere).
    if ← conn.closing.get then
      return respondOwn (err 503 "session_closing")
    -- §5.2's member-types step (0.8.3.27; F110, F114, F126): an EXECUTE whose fields do not type passed
    -- the receive boundary, so its 400 is NAMED (the transport names every response to a
    -- decoded envelope). Structure needs no signature to judge.
    if !EntityCore.Wire.executeFieldsTyped exec then
      return respond (err 400 "invalid_request" (some "an EXECUTE field is not of its declared type"))
    -- core -L (0.8.4.14, §5.2 member types; §4.7 step 1a for `connect:renew` and every other
    -- connect operation, which reach here too): every member typed, and `params` is under a
    -- format this peer does not run → `400 unsupported_content_hash_format`.
    if EntityCore.Wire.paramsUnrunFormat exec then
      return respond (err 400 "unsupported_content_hash_format" (some "params: a hash format this peer does not run"))
    let expiresAt := uintField exec "expires_at"
    let outcome ← do
      -- §6.5 (established): the connection path goes to the connection handler, no
      -- authentication required (§4.2).
      if isConnect then
        connectHandler peer conn exec env.included
      else do
        -- §4.7 / §6.5 — THE ADDRESS IS EVALUATED BEFORE AUTHENTICATION, in every state:
        -- canonicalize + validate_absolute_path (400 invalid_path), then a foreign
        -- namespace (400 invalid_request), then `audience` ≠ the local peer (400
        -- invalid_request, §3.2). Nothing here reads the signature, the capability or
        -- the session, so no value of them changes these answers; a 401 here would name
        -- a remedy (authenticate and retry) that cannot succeed.
        let addr := EntityCore.Capability.dispatchPath peer.localPeer uri
        if addr.isNone then
          pure (err 400 "invalid_path" (some uri))
        else
        if (match addr with
            | some a => EntityCore.Capability.extractPeer peer.localPeer a != peer.localPeer
            | none => false) then
          pure (err 400 "invalid_request" (some "not local peer"))
        else
        -- §3.2 (0.8.3.26): `audience` is required on every EXECUTE that carries `author`
        -- and names the peer the request is for; the address gate refuses one that is
        -- not this peer. An authored request with no `audience` names no receiver, and
        -- "required" is read fail-closed: refused the same way.
        let audienceOk := match field exec "audience", field exec "author" with
          | some (.text a), _ => a == peer.localPeer
          | none, none => true
          | _, _ => false
        if !audienceOk then
          pure (err 400 "invalid_request" (some "audience is not this peer"))
        else
        -- §5.2's order (carried-request DRAFT 3+, F110): address gate (above) →
        -- STRUCTURE (400 invalid_request) → signature (401) → the author's deadline
        -- (403 request_expired) → chain/capability (403) → scope → validity/revocation →
        -- … → operation-existence → the handler. (0.8.3.40 removed the `once` step.)
        --
        -- §4.2a (0.8.3.27; §4.7 "Retired (0.8.3.27): not_session_author"): 0.8.3.26's 401 not_session_author is
        -- DELETED. An authored EXECUTE on a session is verified on its own author,
        -- capability, audience and signature, whoever sent it, and runs under its OWN
        -- `capability` only — this peer never resolves authority through the session (no
        -- session grant, floor or policy entry is consulted at dispatch; verify_request's
        -- grantee == author refuses a carrier's grant).
        --
        -- STRUCTURE. An UNPROTECTED request with no `expires_at` (§4.2a): a CARRIED request (its
        -- `author` is not the session's peer), and ANY authored request on a session whose
        -- binding is not secure (`plain`, ENTITY-CHANNEL-PLAIN.md §4 rule 5) — one of the
        -- three places the core reads whether a binding is secure (§4.0).
        let authorH := bytesField exec "author"
        let sessionPeer ← conn.remotePeer.get
        let secure := (← conn.channel.get).secure
        let unprotected := match authorH, sessionPeer with
          | some a, some rp => !secure || !baEq a rp.hash
          | some _, none => true
          | none, _ => false
        if unprotected && expiresAt.isNone then
          pure (err 400 "invalid_request" (some "an unprotected request carries expires_at"))
        else
        -- Close-out B C-14: a non-connect EXECUTE with NO `author` is 401
        -- authentication_failed — §5.2's signature step is what an absent author fails.
        if authorH.isNone then pure (err 401 "authentication_failed")
        -- SIGNATURE (401), then THE AUTHOR'S DEADLINE: `expires_at` is the author's only
        -- once the signature says the author wrote it, so it is judged after it, and
        -- before the chain. Expired at `now ≥ expires_at + S` (§5.5's predicate, S our
        -- declared skew).
        -- K-29-1 alignment AL-1: the deadline is judged IMMEDIATELY after the request's
        -- own signature check and BEFORE `401 unresolvable_grantee` and `400
        -- chain_depth_exceeded` (proposal §3: "signature (401) → the author's deadline →
        -- chain linkage, signatures, attenuation and caveats"; core §3.3 classes
        -- `unresolvable_grantee` as structurally authz surfacing as 401 — part of the
        -- chain step). It used to sit after `unresolvable_grantee`, as both spike peers
        -- placed it.
        -- -41-B G4: an `author` under a hash format this peer does not run is refused
        -- NAMED at the signature step, `400 unsupported_content_hash_format`, before it is
        -- looked up — never read as a miss (`401`). (`verifyRequest` step 1 carries the same
        -- test for its other callers.) BEFORE (until 2026-12-01): `401` here.
        else if (authorH.map (fun a => classifyHash a == .unrun)).getD false then
          pure (err 400 "unsupported_content_hash_format" (some "author: a hash format this peer does not run"))
        -- core -L (0.8.4.14, §5.2 step 2, §1.5): an `author` that resolves under a `key_type`
        -- this peer does not verify is `400 unsupported_key_type` at the signature step, never
        -- `401` (BEFORE (until 2026-12-10): `verifiesOver` verified nothing and it was `401`).
        else if (match authorH.bind (includedGet env) with
                 -- core -C Am. 9 row 69: only an author NAMING a key_type string (`verifyRequest`).
                 -- PLANT P-69A: drop `namesKeyType author &&` -> r69Cases author rows, KT row 69 red (3).
                 | some author => EntityCore.Identity.namesKeyType author
                                  && !EntityCore.Identity.verifiesKeyType author
                 | none => false) then
          pure (err 400 "unsupported_key_type" (some "author: a key_type this peer does not verify"))
        else if (authenticateExec env).isNone then pure (err 401 "authentication_failed")
        else do
        let nowE ← EntityCore.Net.nowMs ()
        if (match expiresAt with
            | some e => decide (nowE.toNat ≥ e.toNat + EntityCore.Capability.SKEW_S_MS)
            | none => false) then
          pure (err 403 "request_expired")
        else do
        let verdict ← verifyRequest peer env
        -- Every request, `revoke` included, is verified the one way (landed §6.2: no
        -- carve-out, no granter-identity check; case (b) is deleted, revision 11 round).
        -- (`verdict` is computed after the deadline, so every chain answer — its 401
        -- carve-out, its 400 and its 403s — follows it.)
        -- The answers verify_request DECIDED but the pinned order defers past
        -- `check_permission` (chain, scope and expiry (403), then revocation of every link
        -- (403)): S-6's validity codes and L-18's capability_revoked. (Revision 12 withdraws
        -- S-9, and with it every key-revocation refusal.)
        let deferred : Option Outcome :=
          match verdict with
          | .expired => some (err 403 "capability_expired")
          | .notYetValid => some (err 403 "capability_not_yet_valid")
          | .revoked => some (err 403 "capability_revoked")
          -- §5.2 step 4b (0.8.3.34): emitted after scope, as step 4's codes are.
          | .noRecord => some (err 403 "capability_denied")
          | _ => none
        match verdict with
        | .unresolvableGrantee => pure (err 401 "unresolvable_grantee")
        | .authnFail => pure (err 401 "authentication_failed")
        | .authzDeny => pure (err 403 "capability_denied")
        | .storageError => pure (err 500 "storage_error")
        | .chainTooDeep => pure (err 400 "chain_depth_exceeded")
        -- -41-B G4: an address under a format this peer does not run, named (`err` answers
        -- through the ordinary response path, which carries `request`).
        | .unsupportedFormat => pure (err 400 "unsupported_content_hash_format")
        -- core -L: the author's or a single-sig granter's key type, named.
        | .unsupportedKeyType => pure (err 400 "unsupported_key_type")
        | .allow | .expired | .notYetValid | .revoked | .noRecord => do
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
          -- Amendment DRAFT 2, F128 (CORE-TREE-PATH-FLEX-1, F143/F144): RESOURCE ADMISSION
          -- (§5.4, §6.5 "Admit resource targets") comes BEFORE handler resolution and scope —
          -- "an inadmissible target is a fault in the caller's own bytes: its answer depends on
          -- nothing the caller is or holds". A `../` target was `403 capability_denied` here
          -- (check_permission's NEVER_MATCH) and `404` where no handler is bound; it is `400
          -- invalid_path` whatever the caller holds and whether or not a handler exists.
          if !(resourceAdmissible peer.localPeer exec) then
            pure (err 400 "invalid_path" (some "a resource path (target or exclude) is not an admissible path"))
          else
          match ← resolveHandler peer path with
          -- No handler → `404 handler_not_found`, WHATEVER the capability's validity.
          -- Amendment DRAFT 2 Part C, F128: §5.2's order is "… → resource admission (400
          -- invalid_path) → handler resolution (404 handler_not_found) → scope (403
          -- capability_denied) → validity → revocation → …", so a decided validity answer
          -- (`deferred`) is reached only past resolution and scope. This arm used to let it
          -- stand (`deferred.getD …`): an expired cap at a no-handler path answered 403
          -- capability_expired (A-LEAN-K31-2; amend-probe f128_expired_cap_no_handler).
          | none => pure (err 404 "handler_not_found" (some path))
          | some (pattern, _suffix) =>
            let callerCap := (bytesField exec "capability").bind (includedGet env)
            match callerCap with
            | none => pure (err 403 "capability_denied")
            | some cap => do
              match ← dispatchGranterPeer peer env cap with
              | none => pure (err 403 "capability_denied")
              | some granterPeer => do
              let declared ← handlerConstraintKeys peer pattern
              let permitted :=
                EntityCore.Capability.checkPermission peer.localPeer granterPeer exec cap
                  (stripLocal peer pattern) declared == .allow
              -- -G G4: the entry `check_permission` matched (first in `grants` order), carried
              -- to the handler; `some` exactly when `permitted`.
              let matched := EntityCore.Capability.matchedGrantEntry peer.localPeer granterPeer exec cap
                  (stripLocal peer pattern) declared
              if !permitted then pure (err 403 "capability_denied") else
              if let some d := deferred then pure d else do
              -- §6.5 (0.8.3.13): the handler grant is validated AFTER
              -- check_permission — so a caller check_permission refuses sees one
              -- answer whatever the grant's state — and BEFORE the handler step, for
              -- every handler. A request failing both the grant and the body is
              -- permission_denied, never 501.
              match ← validateOwnGrant peer pattern with
              | .error code => pure (err 403 code)
              -- §6.3 needs the OWNING handler's pattern and the caller's
              -- capability; both were just computed here, so they are CARRIED
              -- rather than recomputed (0.8.2.23). The granter frame too (rev 14 §5).
              | .ok ownGrant => do
              -- OPERATION-EXISTENCE, the last refusal §6.5 makes before the handler runs
              -- (§5.2's order, 0.8.3.27): a handler registered here that does not
              -- implement the named operation — a handler with no runnable body included —
              -- is `501 unsupported_operation`.
              -- 0.8.3.40: the `once` step that followed this one is gone with `once`; a
              -- request carrying `once` is served as if the member were absent (§2.10).
              let op := (textField exec "operation").getD ""
              -- -J (§6.1 step 2): a tree-supplied expression that `register` did not record is
              -- `403 permission_denied`, without invoking the evaluator — after the grant (step
              -- 1), before operation-existence (`501`).
              if let some refusal := (← recordedExpressionRefusal peer pattern) then pure refusal else
              if !(← operationImplemented peer pattern op) then
                pure (err 501 "unsupported_operation" (some s!"{stripLocal peer pattern}: {op}"))
              -- Our drift 1: a language-native body only where the peer installed it.
              else if !(← bodyBound peer pattern) then entityNativeDispatch peer pattern
              else match stripLocal peer pattern with
               | "system/tree" =>
                 treeHandler peer { exec, callerCap, pattern := stripLocal peer pattern,
                                    granterPeer := some granterPeer, matchedGrant := matched }
               | "system/capability" => capabilityHandler peer exec callerCap env.included (some granterPeer)
               | "system/handler" => handlersHandler peer exec callerCap env.included
               | "system/type" => typesHandler peer exec
               | "system/signature" =>
                 signatureHandler peer { exec, callerCap, pattern := "system/signature",
                                         granterPeer := some granterPeer, matchedGrant := matched }
               | "system/validate/echo" => echoHandler peer exec
               -- §1.4 PD-2 needs the OWNING handler's peer-relative pattern (Dimension
               -- 1 is matched peer-relative) and the parent envelope (the §7a.2a
               -- bundle base). Both were computed above, so they are CARRIED.
               | "system/validate/dispatch-outbound" =>
                   -- It declares a scope, so it always holds a grant; with none (B-2's
                   -- absence) it sub-dispatches nothing.
                   match ownGrant with
                   | some g => dispatchOutboundHandler peer conn exec (stripLocal peer pattern) env g
                   | none => pure (err 403 "permission_denied")
               | _ => entityNativeDispatch peer pattern
    pure (respond outcome)

-- ── bootstrap (§6.9) ──────────────────────────────────────────────────────────

def opSpec (input output : Option String) : Value :=
  .map ((match input with | some s => [(.text "input_type", .text s)] | none => [])
        ++ (match output with | some s => [(.text "output_type", .text s)] | none => []))

/-- Bootstrap one handler's tree entities (manifest at pattern, interface at index,
own grant) — shared by the core handlers and the §7a conformance handlers. -/
def bootstrapHandler (peer : Peer)
    (entry : String × String × List (String × Option String × Option String)) : IO Unit := do
  let (pattern, name, ops) := entry
  let operations : Value := .map (ops.map (fun (o, i, ou) => (.text o, opSpec i ou)))
  let handlerE := installedHandlerEntity pattern
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/" ++ pattern) handlerE
  let interfaceE := make "system/handler/interface"
    (.map [(.text "pattern", .text pattern), (.text "name", .text name), (.text "operations", operations)])
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/handler/" ++ pattern) interfaceE
  -- The SIGNATURE is bound too (R-d, 0.8.3.13): §6.8's dispatch-time validation
  -- verifies the grant against the local key, and this discarded it (`let (token, _)`)
  -- until 2026-10-01 — harmless while nothing validated, and the moment dispatch did,
  -- every bootstrap handler would answer 403 permission_denied.
  -- B-2: a built-in that declares no scope receives NO grant — nothing minted, nothing written.
  -- (The store is in-memory, so no pre-B-2 empty grant from an earlier run can be at boot.)
  if ownDeclaresNoScope peer.conformance pattern then return
  -- -K K3: the handler grant is a root the local key signs — recorded (distinct per pattern),
  -- before it is bound. K5: re-issued by this act on every start, under a new record.
  let (token, sgn) ← mintDistinctRootAt peer (← EntityCore.Net.nowMs ()) peer.identity.identityHash
    none (ownGrantsFor pattern)
  recordIssuanceOrThrow peer token
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/capability/grants/" ++ pattern) token
  EntityCore.Store.bind peer.store ("/" ++ peer.localPeer ++ "/system/signature/" ++ hex token.hash) sgn

def create (openGrants : Bool) (conformance : Bool) (seed : Option ByteArray := none) : IO Peer := do
  -- A `--name` seed gives a *persistent* identity (deterministic peer_id);
  -- otherwise mint a fresh per-boot keypair.
  let identity ← match seed with
    | some s => pure (EntityCore.Identity.ofSeed s)
    | none => EntityCore.Identity.generate
  let store ← EntityCore.Store.create
  let peer : Peer := { identity, store, localPeer := identity.peerId, openGrants, conformance,
                       limits := ← Limits.new }
  -- local identity entity in the store (root-granter resolution)
  EntityCore.Store.putEntity store identity.peerEntity
  -- publish the 54 core types (§9.5), and beside them §9.5's conditional class: the Signature
  -- Handler's two op types (C DRAFT 7 item 3c) and the Type handler's three (§3.10; this peer
  -- registers `system/type`, 0.8.4.11). BEFORE (DRAFT 5 decision 3): the floor alone; BEFORE
  -- (until 2026-12-08, K-08l-1): without the three §3.10 types.
  for (name, data) in EntityCore.TypeDefs.coreTypes ++ EntityCore.TypeDefs.signatureHandlerTypes
      ++ EntityCore.TypeDefs.typeHandlerTypes do
    EntityCore.Store.bind store ("/" ++ peer.localPeer ++ "/system/type/" ++ name) (make "system/type" data)
  -- bootstrap the core handlers
  for entry in bootstrapHandlers do bootstrapHandler peer entry
  -- §6.9a Peer Authority Bootstrap (L0): self-owner cap (detached-sig shape) + default policy
  let policyBase := "/" ++ peer.localPeer ++ "/system/capability/policy/"
  let (ownerToken, ownerSig) ← mintToken peer identity.identityHash none (ownerGrants peer)
  -- -K K3, §6.9a's L0 write-set item 4: the seed capability entity, *"each with its issuance
  -- record"*.
  recordIssuanceOrThrow peer ownerToken
  EntityCore.Store.bind store (policyBase ++ hex identity.identityHash) ownerToken
  EntityCore.Store.bind store ("/" ++ peer.localPeer ++ "/system/signature/" ++ hex ownerToken.hash) ownerSig
  let defaultGrants := if openGrants then openGrantsScope else discoveryFloor
  let defaultEntry := make "system/capability/policy-entry"
    (.map [(.text "peer_pattern", .text "default"), (.text "grants", .array defaultGrants)])
  EntityCore.Store.bind store (policyBase ++ "default") defaultEntry
  -- §7a conformance handlers — bootstrap ONLY under --validate
  if conformance then
    for entry in conformanceHandlers do bootstrapHandler peer entry
  pure peer

end EntityCore.Peer
