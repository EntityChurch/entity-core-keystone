/-
  Transport (L4) — a TCP listener and dialer whose every connection is a session over one
  registered channel binding (core 0.8.3.28 §4.0, §4.0a; `Session`), the per-session serve loop (§1.6 frames inside
  `DATA`, §4.8 inbound concurrency, §6.11 reentry), and the two-direction close.

  Concurrency model (the §7b OS-thread posture): one reader runs per session on a
  `.dedicated` thread (blocking recv never starves the compute pool). The reader
  demuxes inbound frames by root type — an EXECUTE_RESPONSE is routed to its awaiting
  outbound caller by `request_id` (an `IO.Promise`); an EXECUTE is dispatched on the
  task pool, at `Task.Priority.max` (see `readLoop`), so a handler that originates an outbound EXECUTE (§6.13(b)) and awaits its
  response does NOT block the reader. Either end may send an EXECUTE once the session
  is established (§4.1): the same loop serves a session this peer accepted and one it
  dialed. Encrypt-and-write is one step under one lock (§6.11 (a′), `Session.sendStream`).
-/
import EntityCore.Peer
import EntityCore.Session
import Std.Sync.Mutex

namespace EntityCore.Transport

open EntityCore.Model
open EntityCore.Session (SessionIO)
open EntityCore.Peer (Peer Conn dispatch internalErrorResponse withResponderIdentity OutboundResult)

/-- The declared drain deadline (§4.0 Close: RECOMMENDED 30 s): how long a closing end
waits for what it admitted to be answered before it sends `CLOSE` regardless. -/
def drainDeadlineMs : Nat := 30000

/-- One outstanding outbound call (§6.11 (b), §3.3): its `request_id`, the NAME of the
envelope it wrote (`envelopeName`), and where its answer goes. -/
abbrev PendingCall := String × ByteArray × IO.Promise OutboundResult

/-- Per-session IO state: the session, the reentry pending-map, and the count of
ADMITTED requests still unanswered (§4.0 Close, §4.11's bound on a chosen close).
`closeSent` is read and written only under `inflight`'s lock, so admission and our
`CLOSE` are ordered: nothing is admitted after the `CLOSE` decision.

§3.3: `signer` is this end's identity, which signs every response it writes; `remote` is
the session's authenticated peer (the same ref as the `Conn`'s), whose identity key every
response it sends us must verify under; `discarded` counts the responses the caller
discarded (§3.3: "A caller SHOULD count the responses it discards"). -/
structure ConnIO where
  sio : SessionIO
  pending : Std.Mutex (List PendingCall)
  inflight : Std.Mutex Nat
  closeSent : IO.Ref Bool
  signer : Option EntityCore.Identity.Self
  remote : IO.Ref (Option Entity)
  discarded : IO.Ref Nat
  /-- A tool's tap (the host's `-check`): sees every EXECUTE_RESPONSE the read loop
  decodes, BEFORE §3.3 routes or discards it — the only way to read a receive-boundary
  refusal, which names nothing and so ends nothing. `none` in the peer. -/
  tap : IO.Ref (Option (Envelope → IO Unit))

def ConnIO.new (sio : SessionIO) (signer : Option EntityCore.Identity.Self := none)
    (remote : Option (IO.Ref (Option Entity)) := none) : IO ConnIO := do
  let r ← match remote with | some r => pure r | none => IO.mkRef none
  pure { sio, pending := ← Std.Mutex.new [], inflight := ← Std.Mutex.new 0,
         closeSent := ← IO.mkRef false, signer, remote := r,
         discarded := ← IO.mkRef 0, tap := ← IO.mkRef none }

/-- One frame, sealed and written as one step (§6.11 (a′)). `false` when the session
can carry nothing more from us — or when the envelope is not `Wire.sendable` (amendment
DRAFT 2: an EXECUTE with an empty or non-text `request_id`, D-8; a connect EXECUTE carrying
`author` or `capability`, D-6). Every frame this peer writes goes through here, so those two
are impossible by construction rather than by every builder's care: the call fails as a
send that could not be made, and no byte is written. -/
def writeFramed (cio : ConnIO) (env : Envelope) : IO Bool :=
  if !EntityCore.Wire.sendable env then pure false
  else EntityCore.Session.sendFrame cio.sio env

/-- §3.3 at the responder (every binding, 0.8.3.27): the response names the envelope it answers (`request`, the
envelope's name; `none` for every refusal at or before the receive boundary, which names
nothing) and carries the responder's `system/signature` over its root in `included`. -/
def sealResponse (signer : Option EntityCore.Identity.Self) (request : Option ByteArray)
    (env : Envelope) : Envelope :=
  let root := match request, env.root.data with
    | some r, .map kvs =>
      make env.root.typ (.map ((kvs.filter (fun kv => match kv.1 with
        | .text "request" => false | _ => true)) ++ [(.text "request", .bytes r)]))
    | _, _ => env.root
  match signer with
  | some self =>
    let sg := EntityCore.Identity.signEntity self root
    { root, included := env.included ++ [(sg.hash, sg)] }
  | none => { root, included := env.included }

/-- Seal (§3.3) and write one EXECUTE_RESPONSE. -/
def writeResponse (cio : ConnIO) (request : Option ByteArray) (env : Envelope) : IO Bool :=
  writeFramed cio (sealResponse cio.signer request env)

/-- §3.3's signature half (F127): THE response's signature is one whose `target` is the
response root's content hash, by `responder`, verifying under its identity key. Any other
signature in `included` — one on a grant token the response carries — is not the
response's and decides nothing. -/
def signedBy (responder : Entity) (env : Envelope) : Bool :=
  -- §6.5's EXECUTE_RESPONSE arm as post-0.8.3.29 DRAFT 2 F160 item 4 words it: accept only
  -- if `signature_verifies` holds over the root for the peer asked. (It already was an
  -- any-over-candidates test; it is now the one predicate, not a copy of it.)
  EntityCore.Peer.signatureVerifies env env.root.hash responder.hash responder

/-- How a caller treats one received EXECUTE_RESPONSE (§3.3). -/
inductive ResponseVerdict where
  /-- Signed by the session's peer and named: route by `request_id`, then require the
  outstanding call there to have written the envelope `request` names. -/
  | named (requestId : String) (request : ByteArray)
  /-- Discarded (and counted): the call it claims stays outstanding to its deadline. -/
  | discard (why : String)
  deriving Inhabited

/-- §3.3 at the caller, on every binding (0.8.3.27 — the fold switched it on, and there is
no other arm): a response is accepted only when its signature over its ROOT verifies under
the identity key of `remote`, the peer the request was sent to, and it carries `request`
(matched against what is outstanding by `routeResponse`). An unsigned response, and one
with no `request`, is discarded. (Its wrapper was judged closed at the receive boundary.) -/
def responseVerdict (remote : Option Entity) (env : Envelope) : ResponseVerdict :=
  let rid := (textField env.root "request_id").getD ""
  match remote with
  | none => .discard "no session peer to verify the signature under"
  | some rp =>
    if !signedBy rp env then .discard "no valid signature over the root by the session's peer"
    else match bytesField env.root "request" with
      | some h => .named rid h
      | none => .discard "signed, but names no request (a no-name refusal ends nothing)"

/-- Route an inbound EXECUTE_RESPONSE to its awaiting outbound caller (§6.11 (b), §3.3). A
response the verdict discards, or that answers nothing outstanding and unanswered on this
session, is discarded and counted; the call it claims waits on to its deadline. -/
def routeResponse (cio : ConnIO) (env : Envelope) : IO Unit := do
  let pendingList ← cio.pending.atomically get
  let target : Option (IO.Promise OutboundResult) :=
    match responseVerdict (← cio.remote.get) env with
    | .named rid h => (pendingList.find? (fun pc => pc.1 == rid && baEq pc.2.1 h)).map (·.2.2)
    | .discard _ => none
  match target with
  | some p =>
    if ← p.isResolved then cio.discarded.modify (· + 1)
    else p.resolve (.reply env)
  | none => cio.discarded.modify (· + 1)

/-- ONE request's deadline timer (§6.11(c), GUIDE-CONFORMANCE §7a.1b). It resolves THIS
call's promise with `timedOut` at `deadline` (epoch ms) unless something resolved it
first — `IO.Promise.resolve` is first-call-wins, so a reply and an expiry race on the
promise and exactly one lands. Nothing here touches the socket (§6.11(c)). -/
partial def requestTimer (p : IO.Promise OutboundResult) (deadline : Nat) : IO Unit := do
  if ← p.isResolved then return
  let now := (← EntityCore.Net.nowMs ()).toNat
  if now ≥ deadline then p.resolve .timedOut
  else
    IO.sleep (UInt32.ofNat (min (deadline - now) 20))
    requestTimer p deadline

/-- §6.13(b) outbound primitive: send a request on this session and await ITS correlated
response under an optional per-request deadline. On any outcome the pending entry is
removed, so a late reply is discarded by `routeResponse`. -/
def outboundWithin (cio : ConnIO) (request : Envelope) (deadlineMs : Option Nat) :
    IO OutboundResult := do
  let requestId := (textField request.root "request_id").getD ""
  -- §3.3: registered under the NAME of the envelope it writes, which its answer names.
  let name := envelopeName request
  let p ← IO.Promise.new
  cio.pending.atomically (modify (fun l => (requestId, name, p) :: l))
  if let some d := deadlineMs then
    let deadline := (← EntityCore.Net.nowMs ()).toNat + d
    let _ ← IO.asTask (requestTimer p deadline) .dedicated
  if !(← writeFramed cio request) then p.resolve .closed
  let res ← IO.wait p.result?
  cio.pending.atomically (modify (fun l => l.filter (fun pc => !(pc.1 == requestId && baEq pc.2.1 name))))
  -- §6.12 `protocol_error`: a response §3.3 ACCEPTED (it resolved this call) that is
  -- malformed ends the call as 502, never as a reply the caller reads a status out of.
  match res.getD .closed with
  | .reply env => match EntityCore.Peer.responseMalformed env with
    | some why => pure (.protocolError why)
    | none => pure (.reply env)
  | r => pure r

/-- The unbounded form (no per-request deadline): `none` when no reply came. -/
def outbound (cio : ConnIO) (request : Envelope) : IO (Option Envelope) := do
  match ← outboundWithin cio request none with
  | .reply env => pure (some env)
  | _ => pure none

/-- Resolve every outstanding outbound request with `r`: `.closed` when the transport
ended otherwise than by both `CLOSE`s (§6.12 `connection_broken`), `.notAdmitted` at the
other end's `CLOSE` (§4.0 (3)). -/
def failPending (cio : ConnIO) (r : OutboundResult) : IO Unit := do
  let pendingList ← cio.pending.atomically get
  for kp in pendingList do kp.2.2.resolve r

/-- §4.11: a coded EXECUTE_RESPONSE for a frame refused before it became an admitted
request — correlated where the id is recoverable, otherwise the best-effort
uncorrelated frame. Signed (§3.3, §4.11) and NAMED NOTHING: every refusal at or before the
receive boundary carries no `request` (it MAY carry a salvaged `request_id`), and ends
nothing at the caller. -/
def refusePreAdmission (cio : ConnIO) (requestId : String)
    (cause : EntityCore.Wire.PreAdmission) : IO Unit := do
  let (status, code) := EntityCore.Wire.preAdmissionRefusal cause
  let resp : Envelope :=
    { root := EntityCore.Wire.makeResponse requestId status
                (EntityCore.Wire.errorResult code none),
      included := [] }
  let _ ← writeResponse cio none resp

/-- Send our `CLOSE` once nothing admitted is unanswered, or at the drain deadline
(§4.0 Close (2)); admission stops at the same instant under `inflight`'s lock. -/
partial def closeWhenDrained (cio : ConnIO) (deadline : Nat) : IO Unit := do
  let now := (← EntityCore.Net.nowMs ()).toNat
  let done ← cio.inflight.atomically do
    let n ← get
    if n == 0 || now ≥ deadline then
      cio.closeSent.set true
      EntityCore.Session.sendClose cio.sio
      pure true
    else pure false
  if !done then
    IO.sleep 5
    closeWhenDrained cio deadline

/-- This end intends to close (§4.0 Close (1)–(2)): stop admitting — a later EXECUTE is
refused `503 session_closing` — then send `CLOSE` when nothing admitted is unanswered.
The reader keeps running: it routes responses, reads and discards every EXECUTE after
our `CLOSE`, and ends the transport at the other end's `CLOSE`. -/
def beginClose (cio : ConnIO) (conn : Conn) : IO Unit := do
  conn.closing.set true
  closeWhenDrained cio ((← EntityCore.Net.nowMs ()).toNat + drainDeadlineMs)

/-- How a reader loop ended. -/
inductive LoopEnd where
  /-- The other end's `CLOSE`, on a frame boundary. -/
  | peerClosed
  /-- The transport ended without a `CLOSE` (or inside a frame). -/
  | truncated
  /-- The session failed (a message that did not open, a malformed one): no byte. -/
  | failed
  /-- This end chose to close (an idle over-size refusal). -/
  | weClose

/-- Reader loop for an ESTABLISHED session (§4.1, §6.11 demux): RESPONSE → route;
EXECUTE → admitted and dispatched on the pool, unless our `CLOSE` is out, after which
it is read and discarded (§4.0 Close (2)). -/
partial def readLoop (cio : ConnIO) (onExecute : Envelope → IO Unit) : IO LoopEnd := do
  match ← EntityCore.Session.readFrame cio.sio with
  | .closed => pure .peerClosed
  | .eof => pure .truncated
  | .failed => pure .failed
  | .truncated =>
    -- §4.11's framing arm: the transport ended inside a frame. The best-effort coded
    -- frame goes out (the other end may only have ended its sending direction).
    refusePreAdmission cio "" .frameTruncated
    pure .truncated
  | .tooLarge declared =>
    -- §4.10(a) / §4.11: refused on the declared length, body unread. With an admitted
    -- request in flight the peer MUST NOT close — it discards exactly the declared
    -- length, in chunks, and continues; on an idle session it closes.
    refusePreAdmission cio "" .frameTooLarge
    if (← cio.inflight.atomically get) > 0 then
      if ← EntityCore.Session.discardExact cio.sio declared then readLoop cio onExecute
      else pure .truncated
    else pure .weClose
  | .payload payload =>
  match EntityCore.Wire.envelopeOfPayloadE payload with
  | .error cause =>
    -- K-29-1 AL-3: a rejected frame whose root reads as an EXECUTE_RESPONSE is a
    -- RESPONSE that failed the receive boundary — discarded and counted, NO frame
    -- written back (§3.3 "A response is never answered", §4.11; folded 0.8.3.27). The call it claims
    -- stays outstanding to its deadline.
    -- Otherwise a rejected frame is owed a STATUS (§4.11), coded by its CAUSE. Either
    -- way the loop keeps serving: the length prefix completed, so the stream is
    -- synchronized.
    if EntityCore.Wire.salvageIsResponse payload then
      cio.discarded.modify (· + 1)
    else
      refusePreAdmission cio ((EntityCore.Wire.salvageRequestId payload).getD "") cause
    readLoop cio onExecute
  | .ok env =>
    if env.root.typ == "system/protocol/execute/response" then
      if let some f ← cio.tap.get then f env
      routeResponse cio env
    else
      -- ADMITTED: counted on the reader, before the task starts, under the same lock
      -- our CLOSE decision takes; uncounted once its response has been written.
      let admitted ← cio.inflight.atomically do
        if ← cio.closeSent.get then pure false
        else modify (· + 1); pure true
      -- Dispatched at `Task.Priority.max`, so an admitted request waits for the next FREE
      -- pool worker, never FIFO behind every default-priority task already queued. Lean's
      -- pool is FIFO within a priority and its width is not fixed: at most the host's
      -- hardware threads, and it grows only when an enqueue finds no idle worker, so a burst
      -- of queued work can run on however few workers already existed. BEFORE (until
      -- 2026-12-09): default priority, so an admitted request started only after the whole
      -- queue ahead of it, about (queued / width) task-holds — Selftest S5 §4.0(3) (256 ×
      -- 300 ms queued, 3000 ms budget) answered at 2401 ms at width 32, but the burst left the
      -- pool at 15 / 10 / 3 workers in some CPU-contended runs (that queue then drained in
      -- 6.0 s / 7.8 s / 25.8 s, and the first iteration went red). Now the answer follows one
      -- hold (~300 ms) at any width; the planted defect (`conn.closing` set at their CLOSE)
      -- still turns that row 503 ×3.
      if admitted then
        let _ ← IO.asTask (tryFinally (onExecute env) (cio.inflight.atomically (modify (· - 1))))
          Task.Priority.max
    readLoop cio onExecute

/-- Answer one inbound EXECUTE through the peer's dispatch (§4.8): per-request
isolation — an exception on one request must not tear the session down. -/
def answerExecute (peer : Peer) (conn : Conn) (cio : ConnIO) (env : Envelope) : IO Unit := do
  let resp ← try dispatch peer conn env catch _ => do
    -- §3.3 *The responder's identity* (-M): the 500 fallback is from member types on.
    let remote ← conn.remotePeer.get
    pure ((internalErrorResponse env).map (withResponderIdentity peer remote env.root))
  match resp with
  -- §3.3: `env` passed the whole receive boundary (it decoded), so every response to it —
  -- a result, a refusal, `503 session_closing`, a third root type's 400 — is NAMED.
  | some r => let _ ← writeResponse cio (some (envelopeName env)) r
  | none => pure ()

/-- §3.13 (0.8.3.26): connection state is keyed by session —
`system/connection/{peer_id}/{session}`, `{session}` this peer's local identifier for
the session (the first 8 bytes of its binding, hex). Close-out B C-2 (post-0.8.3.25 B,
DRAFT 2): the entry lives exactly as long as its session — written at establishment,
REMOVED at close or failure, no closed entries kept, and never persisted (this peer's
store is in-memory, so it holds no `system/connection` entry at boot). -/
def connectionPath (peer : Peer) (remotePeerId : String) (h : ByteArray) : String :=
  "/" ++ peer.localPeer ++ "/system/connection/" ++ remotePeerId ++ "/" ++ hex (h.extract 0 8)

def recordConnection (peer : Peer) (conn : Conn) (fd : UInt32) (chan : EntityCore.Session.Chan)
    (establishedAt : UInt64) : IO Unit := do
  let some rid ← conn.remotePeerId.get | return
  let h ← conn.binding.get
  let address ← EntityCore.Net.tcpPeerAddr fd
  -- §3.13 (0.8.3.27): `parameters.channel` is required on every record of a session, `ecs`
  -- included; `suite` is the binding's own suite (`ecs`) or cipher suite (`tls13`), and
  -- `plain` has none.
  let channel ← conn.channel.get
  let suite : List (EntityCore.Value × EntityCore.Value) ← match chan with
    | .ecs _ => pure [(.text "suite", .text EntityCore.Session.suiteName)]
    | .tls t => pure [(.text "suite", .text (← EntityCore.Session.tlsCipher t))]
    | .plain => pure []
  let e := make "system/connection"
    (.map [(.text "peer_id", .text rid), (.text "transport", .text "tcp"),
           (.text "address", .text address), (.text "status", .text "active"),
           (.text "established_at", .uint establishedAt),
           (.text "parameters", .map ([(.text "protocol_version", .text "entity-core/1.0"),
                                       (.text "hash_format", .text "ecfv1-sha256"),
                                       (.text "channel", .text channel.name)] ++ suite))])
  let path := connectionPath peer rid h
  try EntityCore.Store.bind peer.store path e catch _ => pure ()

/-- C-2: the session ended (close or failure) — its `system/connection` entry goes with it. -/
def dropConnection (peer : Peer) (conn : Conn) : IO Unit := do
  let some rid ← conn.remotePeerId.get | return
  let h ← conn.binding.get
  try EntityCore.Store.unbind peer.store (connectionPath peer rid h) catch _ => pure ()

/-- Run an established session to its end and close it (§4.0 Close (3)–(4)). -/
def runEstablished (peer : Peer) (conn : Conn) (cio : ConnIO) (establishedAt : UInt64) : IO Unit := do
  recordConnection peer conn cio.sio.fd cio.sio.chan establishedAt
  -- C-2: removed at close OR failure, so an exception out of the loop drops it too.
  try
    let how ← readLoop cio (answerExecute peer conn cio)
    match how with
    | .peerClosed =>
      -- (3): our outstanding requests were not admitted; answer what we admitted, then
      -- our own CLOSE. The transport ends after both CLOSEs.
      -- `conn.closing` is NOT set here: it means "THIS end intends to close" (§4.0 (1)) and
      -- dispatch refuses on it with 503 session_closing. Every EXECUTE the reader read
      -- before their CLOSE was admitted, and its dispatch task may not have run yet — set
      -- here, it refused those admitted requests (the oracle's
      -- session_close_answers_admitted_then_closes, 2026-10-13). Nothing is read after
      -- their CLOSE, so there is no later EXECUTE for the flag to refuse.
      -- §4.0 Close (3) (0.8.3.27): what a received CLOSE proves depends on the binding.
      -- Over a secure one it was sent by the other end, so what we had outstanding was NOT
      -- ADMITTED; over `plain` anyone on the path can write a CLOSE, so it proves nothing
      -- more and those requests' outcome is UNKNOWN, as after connection_broken.
      failPending cio (if cio.sio.channel.secure then .notAdmitted else .closed)
      closeWhenDrained cio ((← EntityCore.Net.nowMs ()).toNat + drainDeadlineMs)
    | .weClose =>
      conn.closing.set true
      closeWhenDrained cio ((← EntityCore.Net.nowMs ()).toNat + drainDeadlineMs)
      failPending cio .closed
    | .truncated | .failed =>
      -- (4): truncated — outstanding requests fail as connection_broken, outcome unknown.
      failPending cio .closed
  finally
    dropConnection peer conn

/-- How the pre-establishment phase ended at the responder (§4.2). -/
inductive PreEnd where
  | established
  /-- `authenticate` was refused and answered: drain and close. -/
  | refused
  /-- Anything else: end the session with no frame. -/
  | dropped

/-- Before establishment the responder accepts only `authenticate` and what is pipelined
behind it (§4.2). `authenticate` is answered here, on the reader, so nothing pipelined
behind it is read before it is decided; a refused `authenticate` discards what was
pipelined. Any other frame — a response, a root of another type, another operation, a
frame that does not decode and is not an `authenticate` — ends the session with no frame.
§4.10(g): a frame that would carry the session past the pre-establishment byte bound
ends it too — on its declared length, before its body is read, and again on the count at its
end. That count stops at the end of this frame (P4, PROPOSAL-POST-0.8.3.42-A DRAFT 3): what
is pipelined behind the first `authenticate` is judged after it, so bytes past its end — the
rest of the transport message carrying its tail included — are neither counted nor read
until it is decided; accepted, they are frames on the established session (the bound is
lifted), refused, they are drained unanswered. BEFORE (until 2026-12-02): (g) was read off
`bytesIn`, the raw count after the whole transport message carrying the frame's tail, so an
`authenticate` sharing a message with a large pipelined frame ended the session unanswered.

`decided` runs AT THE DECISION to refuse, before the refusal is written
(PROPOSAL-POST-0.8.3.42-A DRAFT 6, §4.10(f), K-02c-3): (f) is now "time from accept to the
responder's decision on the session's first `authenticate`", so once it is decided (f) has done
its work and must end nothing — not the answer, not the `CLOSE`, not the drain. The caller
re-arms its watchdog to the drain deadline there. An accepted one needs nothing: `dispatch`
sets `conn.established`, which stops the watchdog. BEFORE (until 2026-12-02): the watchdog
was re-armed only after the refusal had been written, so a (f) expiry between the decision
and the end of that write shut the transport under it. -/
def preEstablish (peer : Peer) (conn : Conn) (cio : ConnIO) (decided : IO Unit := pure ()) :
    IO PreEnd := do
  match ← EntityCore.Session.readFrame cio.sio (some EntityCore.Peer.maxPreAuthBytes) with
  | .payload payload =>
    if (← cio.sio.bytesInToHere) > EntityCore.Peer.maxPreAuthBytes then return .dropped
    match EntityCore.Wire.envelopeOfPayloadE payload with
    | .error cause =>
      -- -41-B G1 (DRAFT 6): a frame refused before establishment for its NESTING DEPTH
      -- (§4.10(d)) ends the session with no byte, WHATEVER the frame — the bound is judged
      -- before its `uri` and `operation` can be read, so a coded answer would depend on how
      -- far a decoder had got. (Its size, §4.10(a)/(g), is `.tooLarge` and the byte bound
      -- above: dropped too.) BEFORE (until 2026-12-01): an `authenticate` past the depth
      -- bound that the salvage pass could still read was answered `400 invalid_request`.
      if (match EntityCore.Codec.decode payload with
          | .error e => e.isTooDeep | .ok _ => false) then return .dropped
      -- §4.7 step 1 / G1 (DRAFT 5): a pre-admission refusal of a frame whose `uri` and
      -- `operation` say `authenticate` is answered with its code; any other refused frame
      -- (bytes that do not decode, a root that is not an EXECUTE, another operation) ends
      -- the session with no byte — no `CLOSE` (`.dropped`).
      if EntityCore.Wire.salvageIsAuthenticate payload then
        decided
        refusePreAdmission cio ((EntityCore.Wire.salvageRequestId payload).getD "") cause
        return .refused
      else return .dropped
    | .ok env =>
      match ← dispatch peer conn env with
      | none => return .dropped
      | some r =>
        let established ← conn.established.get
        if !established then decided
        -- §3.3: `authenticate`'s response, accepted or refused, is signed and named.
        let _ ← writeResponse cio (some (envelopeName env)) r
        if established then return .established else return .refused
  | .tooLarge _ => return .dropped
  | _ => return .dropped

/-- A refused `authenticate`'s drain (§4.2 as PROPOSAL-POST-0.8.3.42-A DRAFT 6 amends it,
K-02c-3): after its `CLOSE` the responder "drains, discarding each transport message as it
reads it and assembling no frame. The drain holds nothing, so §4.10(g) does not end it, and
§4.10(f) was met when the `authenticate` was decided; it ends at the initiator's `CLOSE`, at
the transport's end, at a message §4.0 ends a session on, at the drain deadline (§4.0), or
when §4.10(e) drops the session, and at nothing else." So it reads transport messages and
throws each away whole — no frame is parsed, so no frame's declared size can end it. Its ends,
the closed list: `pullMessage`'s `.close` (the initiator's `CLOSE`: it returns AT it, never runs
on to the deadline), `.eof` (the transport's end), `.failed` (a message that fails the
binding's protection, an unknown type, a `CLOSE` with a body, anything after `CLOSE`), and the
caller's watchdog at `drainDeadlineMs` (30 s, re-armed at the decision; a watchdog shutdown
surfaces here as `.eof`/`.failed`). §4.10(e) here REFUSES new sessions at its cap and evicts
none, so it never drops a draining one; the draining session keeps its (e) slot until the
drain ends (`serveConnection` calls `leavePreAuth` after it). BEFORE (until 2026-12-02, DRAFT 5):
the same code; DRAFT 6 closed the list it implements. -/
partial def drainUntilClosed (sio : SessionIO) : IO Unit := do
  sio.buf.set ByteArray.empty
  match ← EntityCore.Session.pullMessage sio with
  | .data => drainUntilClosed sio
  | _ => sio.buf.set ByteArray.empty

/-- The §4.10(f) watchdog: if the session is not established by `deadline`, end the
transport (both directions), which wakes a reader blocked in recv. `finished` guards the
fd: it is set, under the same lock, before the fd is closed, so a reused fd is never
touched. `deadline` is a ref: a refused `authenticate` re-arms it to the drain deadline
(K-02b-4), since (f) bounds the wait for an `authenticate`, and that one has been decided. -/
partial def preAuthWatchdog (fd : UInt32) (conn : Conn) (finished : Std.Mutex Bool)
    (deadline : IO.Ref Nat) : IO Unit := do
  if (← conn.established.get) || (← finished.atomically get) then return
  let now := (← EntityCore.Net.nowMs ()).toNat
  let d ← deadline.get
  if now ≥ d then
    finished.atomically do
      if !(← get) && !(← conn.established.get) then EntityCore.Net.tcpShutdown fd 2
  else
    IO.sleep (UInt32.ofNat (min (d - now) 50))
    preAuthWatchdog fd conn finished deadline

/-- The responder's half of `binding`'s exchange (§4.0a): the established channel, or
`none` (the session ends with no byte the binding does not itself send). -/
def respondChannel (binding : EntityCore.Channel.Binding) (fd : UInt32) (count : IO.Ref Nat) :
    IO (Option SessionIO) := do
  match binding with
  | .ecs =>
    match ← EntityCore.Session.responderHandshake fd count with
    | some s => pure (some (← SessionIO.new fd s count))
    | none => pure none
  | .plain =>
    match ← EntityCore.Session.plainResponder fd count with
    | some h => pure (some (← SessionIO.ofChan fd .plain h count))
    | none => pure none
  | .tls13 =>
    match ← EntityCore.Session.tlsEstablish fd EntityCore.Session.tlsRoleServer EntityCore.Peer.maxPreAuthBytes with
    | some (t, h) =>
      count.set (← EntityCore.Session.tlsRawIn t).toNat
      pure (some (← SessionIO.ofChan fd (.tls t) h count))
    | none => pure none

/-- The initiator's half of `binding`'s exchange. -/
def initiateChannel (binding : EntityCore.Channel.Binding) (fd : UInt32) (count : IO.Ref Nat)
    (offer : List String) : IO (Option SessionIO) := do
  match binding with
  | .ecs =>
    match ← EntityCore.Session.initiatorHandshake fd offer with
    | some s => pure (some (← SessionIO.new fd s count))
    | none => pure none
  | .plain =>
    match ← EntityCore.Session.plainInitiator fd with
    | some h => pure (some (← SessionIO.ofChan fd .plain h count))
    | none => pure none
  | .tls13 =>
    match ← EntityCore.Session.tlsEstablish fd EntityCore.Session.tlsRoleClient EntityCore.Peer.maxPreAuthBytes with
    | some (t, h) => pure (some (← SessionIO.ofChan fd (.tls t) h count))
    | none => pure none

/-- Serve one accepted connection as the RESPONDER (§4.0, §4.1) over the binding this
listener serves (an address serves the binding it names, §4.0a): admit it under the §4.10
pre-authentication bounds, run the binding's exchange, send the first frame, accept
`authenticate`, then serve the established session. Every refusal before the first frame
is a close with no byte. -/
def serveConnection (peer : Peer) (fd : UInt32) (binding : EntityCore.Channel.Binding := .ecs)
    -- A TEST SEAM, `id` everywhere but the selftest: an edit of this end's first frame
    -- before it is written (post-0.8.3.29 DRAFT 2 F160 items 3/6 are driven by a responder
    -- whose first frame carries a decoy `system/peer`; no production caller passes one).
    (firstFrameEdit : Envelope → Envelope := id)
    -- A TEST SEAM, `pure ()` everywhere but the selftest: run after the decision to refuse
    -- the first `authenticate` and before the refusal is written (-42-A DRAFT 6, K-02c-3: it
    -- stands in for a slow write, to show (f) no longer ends anything once decided).
    (afterDecision : IO Unit := pure ()) :
    IO Unit := do
  let finished ← Std.Mutex.new false
  let closeFd : IO Unit := do
    finished.atomically (set true)
    try EntityCore.Net.tcpClose fd catch _ => pure ()
  -- §4.10(h) handshakes begun per second, then (e) not-yet-authenticated sessions.
  if !(← peer.limits.takeHandshake (← EntityCore.Net.nowMs ())) then closeFd; return
  if !(← peer.limits.enterPreAuth) then closeFd; return
  let conn ← Conn.new binding
  let preAuthLeft ← IO.mkRef false
  let leavePreAuth : IO Unit := do
    if !(← preAuthLeft.get) then preAuthLeft.set true; peer.limits.leavePreAuth
  let deadline ← IO.mkRef ((← EntityCore.Net.nowMs ()).toNat + (← peer.limits.authDeadlineMs.get))
  let _ ← IO.asTask (preAuthWatchdog fd conn finished deadline) .dedicated
  let count ← IO.mkRef 0
  let res ← try respondChannel binding fd count catch _ => pure none
  match res with
  | none => leavePreAuth; closeFd
  | some sio =>
    conn.binding.set sio.binding
    let cio ← ConnIO.new sio (some peer.identity) (some conn.remotePeer)
    conn.outbound.set (some (fun req deadlineMs => outboundWithin cio req deadlineMs))
    let first := firstFrameEdit (← EntityCore.Peer.responderFirstFrame peer sio.binding binding)
    if !(← writeFramed cio first) then leavePreAuth; closeFd; return
    -- (f) is met at the decision (-42-A DRAFT 6, K-02c-3): a refusal re-arms the watchdog to
    -- the DRAIN deadline there, before it is written.
    let decided : IO Unit := do
      deadline.set ((← EntityCore.Net.nowMs ()).toNat + drainDeadlineMs)
      afterDecision
    let pre ← try preEstablish peer conn cio decided catch _ => pure .dropped
    match pre with
    | .established =>
      leavePreAuth
      runEstablished peer conn cio (← EntityCore.Net.nowMs ())
      EntityCore.Session.closeNotify sio
      closeFd
    | .refused =>
      -- §4.2 (-42-A DRAFT 6): the coded 401/400 went out first; then the responder "closes
      -- as §4.0 closes a session: it sends `CLOSE`, then drains" — nothing is admitted, so
      -- our CLOSE follows at once. The drain ends only on `drainUntilClosed`'s closed list
      -- (the DRAIN deadline is the watchdog, re-armed at the decision by `decided`) — never
      -- (f), never §4.10(g). BEFORE (until 2026-12-02): the re-arm sat here, after the write.
      EntityCore.Session.sendClose sio
      drainUntilClosed sio
      EntityCore.Session.closeNotify sio
      leavePreAuth
      closeFd
    | .dropped => leavePreAuth; closeFd

/-- Accept connections forever, each served on its own dedicated thread, over the one
binding this listener serves (`binding`; a listener is not required to serve several,
§4.0a, and this one does not). -/
partial def acceptLoop (peer : Peer) (lfd : UInt32) (binding : EntityCore.Channel.Binding := .ecs) :
    IO Unit := do
  let cfd ← EntityCore.Net.tcpAccept lfd
  if cfd == EntityCore.Net.badfd then pure ()
  else
    let _ ← IO.asTask (serveConnection peer cfd binding) .dedicated
    acceptLoop peer lfd binding

-- ── the initiator (§4.0, §4.1, §4.7) ────────────────────────────────────────

/-- A session this peer dialed: the IO state, the per-session state, the authenticate
response, and the reader's task. -/
structure Dialed where
  cio : ConnIO
  conn : Conn
  grantResponse : Envelope
  reader : Task (Except IO.Error Unit)
  /-- The responder's first frame, as checked (§4.7). -/
  firstFrame : Envelope
  /-- The `authenticate` envelope this end wrote. -/
  authEnvelope : Envelope
  /-- The responder's identity (the peer every response must be signed by). -/
  responder : Entity
  /-- The peer it authenticated as (the dialed one, or on a discovery dial the one accepted). -/
  responderId : String

/-- Why a dial ended without a session. -/
inductive DialError where
  | connect
  /-- The key exchange aborted (§4.0). -/
  | handshake
  /-- No first frame, or it failed one of §4.7's eight checks (the reason). -/
  | responder (reason : String)
  /-- `authenticate` was refused: the coded response. -/
  | refused (resp : Envelope)
  /-- The session ended before `authenticate` was answered. -/
  | noAnswer
  /-- -K K3: this peer's grant for the responder could not be recorded, so it was not minted
  and nothing was sent (the local refusal). -/
  | grantUnrecorded (refusal : String)
  /-- -41-B G14 (§4.10(i) as drafted): the establishment did not complete within
  `dialBoundMs`, the declared dial bound. -/
  | deadline
  deriving Inhabited

/-- -41-B G14 (§4.10(i) as drafted) — THE DECLARED DIAL BOUND: the time from starting a dial
to a verified `authenticate` response, the transport's connect and the channel binding's
exchange included, is finite and declared: 10 s (the RECOMMENDED value). Past it the dial
fails (`DialError.deadline`). This peer has no shared dial — every `dial` call is its own
establishment, so the dispatch waiting on it is its one caller, and it fails with it. -/
def dialBoundMs : Nat := 10000

/-- Dial `port` as the INITIATOR, naming the peer it dials (`dialed`, §4.7 "A dial names a
peer"): the key exchange, the eight checks on the responder's first frame — any failure
ends the session with no frame — then `authenticate` carrying this peer's grant for the
responder (a serving peer that dials sends `grant` with at least its floor, §4.4), and
`pipelined` frames behind it (§4.1). On the responder's grant the session is
established; the reader then serves it symmetrically. -/
def dialUnbounded (peer : Peer) (port : UInt16) (dialed : String) (pipelined : List Envelope)
    (offer : List String) (binding : EntityCore.Channel.Binding) (host : Option String)
    (fdRef : IO.Ref (Option UInt32)) : IO (Except DialError Dialed) := do
  -- A dialer speaks only the binding the address names (§4.0a), and never redials over
  -- another: a failed exchange is `.handshake`, and nothing here retries.
  let fd ← match host with
    | some h => EntityCore.Net.tcpConnectHost h port
    | none => EntityCore.Net.tcpConnect port
  if fd == EntityCore.Net.badfd then return .error .connect
  fdRef.set (some fd)
  let fail (e : DialError) : IO (Except DialError Dialed) := do
    try EntityCore.Net.tcpClose fd catch _ => pure ()
    pure (.error e)
  let count ← IO.mkRef 0
  let some sio ← (try initiateChannel binding fd count offer catch _ => pure none) | fail .handshake
  let conn ← Conn.new binding
  conn.binding.set sio.binding
  let cio ← ConnIO.new sio (some peer.identity) (some conn.remotePeer)
  -- the responder's first frame, read under the same pre-establishment byte bound
  let env ← match ← EntityCore.Session.readFrame sio with
    | .payload p =>
      if p.size > EntityCore.Peer.maxPreAuthBytes then return ← fail (.responder "first frame too large")
      match EntityCore.Wire.envelopeOfPayloadE p with
      | .ok e => pure e
      | .error _ => return ← fail (.responder "first frame does not decode")
    | _ => return ← fail (.responder "no first frame")
  -- A discovery dial (`dialed` empty, §4.7 "A dial names a peer") authenticates the key
  -- the responder presents and accepts its `peer_id` (trust on first use): only a tool
  -- whose caller asked for it makes one (the host's `-check`), never the peer itself.
  let dialed := if !dialed.isEmpty then dialed else
    ((EntityCore.Peer.theSessionProof env).bind (fun pr => textField pr "peer_id")).getD ""
  -- post-0.8.3.29 DRAFT 2, F160 item 6: the identity this session records for its peer is
  -- THE candidate that satisfied §4.7's check. It was re-selected here by the old first match
  -- (`find?` on `peer_id_of`), which once the check became a quantifier could land on a decoy
  -- the check had passed over — the planted entity, on the trusted side, and every later
  -- response (signed by the honest entity) then discarded.
  let respPeer ← match EntityCore.Peer.authenticateResponderFrame env dialed sio.binding binding with
    | .ok p => pure p
    | .error why => return ← fail (.responder why)
  -- this peer's grant to the responder: floor ∪ its policy entry for that identity
  let g ← EntityCore.Peer.currentGrant peer respPeer dialed
  -- -K K3: the grant is a root this key signs; recorded before it leaves (`currentGrant`). A
  -- failed record write mints nothing, so `authenticate` is never sent.
  if g.status != 200 then
    return ← fail (.grantUnrecorded s!"{g.status} {(textField g.result "code").getD ""}")
  -- F108: `authenticate`'s request_id is minted like every other (16 random bytes, hex).
  let authRid ← EntityCore.Peer.freshRequestId
  let auth ← EntityCore.Peer.authenticateEnvelope peer authRid sio.binding
               (some (g.result, g.included.map (·.2))) binding
  if !(← writeFramed cio auth) then return ← fail .noAnswer
  for p in pipelined do let _ ← writeFramed cio p
  -- before establishment the initiator expects the authenticate response and nothing else
  let resp ← match ← EntityCore.Session.readFrame sio with
    | .payload p => match EntityCore.Wire.envelopeOfPayloadE p with
      | .ok e => pure e
      | .error _ => return ← fail .noAnswer
    | _ => return ← fail .noAnswer
  if resp.root.typ != "system/protocol/execute/response" then return ← fail .noAnswer
  -- §3.3 at the caller, on `authenticate`'s answer: the responder (already authenticated
  -- by §4.7's checks) is the peer it must be signed by, and it must name the envelope
  -- this end wrote. A discarded answer ends the dial: nothing else may arrive before it.
  let heard := match responseVerdict (some respPeer) resp with
    | .named rid h => rid == authRid && baEq h (envelopeName auth)
    | .discard _ => false
  if !heard then
    cio.discarded.modify (· + 1)
    return ← fail .noAnswer
  if uintField resp.root "status" != some 200 then return ← fail (.refused resp)
  conn.remotePeer.set (some respPeer)
  conn.remotePeerId.set (some dialed)
  conn.established.set true
  conn.outbound.set (some (fun req deadlineMs => outboundWithin cio req deadlineMs))
  let establishedAt ← EntityCore.Net.nowMs ()
  let reader ← IO.asTask (do
      runEstablished peer conn cio establishedAt
      EntityCore.Session.closeNotify sio
      try EntityCore.Net.tcpClose fd catch _ => pure ()) .dedicated
  pure (.ok { cio, conn, grantResponse := resp, reader, firstFrame := env, authEnvelope := auth,
              responder := respPeer, responderId := dialed })

/-- `dialUnbounded` under the declared dial bound (-41-B G14, §4.10(i) as drafted): the clock
starts BEFORE the TCP connect and stops at the verified `authenticate` response. Past
`dialBoundMs` the dial fails with `.deadline`: the transport is shut down (both directions,
which wakes a reader blocked in the exchange or in `readFrame`), and an establishment that
completes after the bound is torn down rather than handed to anyone. The first of the two
(the waiter's expiry, the establishment's end) to claim `state` decides. BEFORE (until
2026-12-01): nothing bounded the initiator — a counterpart that accepted and never wrote held
the dial forever. -/
def dial (peer : Peer) (port : UInt16) (dialed : String) (pipelined : List Envelope := [])
    (offer : List String := [EntityCore.Session.suiteName])
    (binding : EntityCore.Channel.Binding := .ecs) (host : Option String := none)
    (boundMs : Nat := dialBoundMs) :
    IO (Except DialError Dialed) := do
  let started := (← EntityCore.Net.nowMs ()).toNat
  let fdRef ← IO.mkRef (none : Option UInt32)
  -- 0 = pending, 1 = the establishment ended first, 2 = the bound expired first.
  let state ← IO.mkRef (0 : Nat)
  let shut : IO Unit := do
    if let some fd ← fdRef.get then try EntityCore.Net.tcpShutdown fd 2 catch _ => pure ()
  let t ← IO.asTask (do
      let r ← try dialUnbounded peer port dialed pipelined offer binding host fdRef
              catch _ => pure (.error .handshake)
      let first ← state.modifyGet (fun st => if st == 0 then (true, 1) else (false, st))
      if !first then shut   -- the bound already expired: nobody receives this session
      pure r) .dedicated
  repeat
    if ← IO.hasFinished t then break
    if (← EntityCore.Net.nowMs ()).toNat ≥ started + boundMs then break
    IO.sleep 20
  let expired ← state.modifyGet (fun st => if st == 0 then (true, 2) else (false, st))
  if expired then
    shut
    return .error .deadline
  match t.get with
  | .ok r => pure r
  | .error _ => pure (.error .handshake)

/-- Send one request on a dialed session and await its answer. -/
def Dialed.request (d : Dialed) (env : Envelope) (deadlineMs : Option Nat := none) :
    IO OutboundResult :=
  outboundWithin d.cio env deadlineMs

/-- Write raw frame-stream bytes as one §1.6 frame (`4-byte length ‖ payload`) on a dialed
session — a tool's path (the host's `-check`) for a payload the envelope encoder would
never write (an extra wrapper key, an empty `included`, a mis-keyed entry). -/
def Dialed.writeRaw (d : Dialed) (payload : ByteArray) : IO Bool :=
  EntityCore.Session.sendStream d.cio.sio (EntityCore.Net.be32 payload.size ++ payload)

/-- Abandon a dialed session at once: no `CLOSE`, no drain (a tool's path, after a
receive-boundary refusal whose close is the responder's choice, §4.11). -/
def Dialed.abort (d : Dialed) : IO Unit := do
  try EntityCore.Net.tcpShutdown d.cio.sio.fd 2 catch _ => pure ()
  let _ ← IO.wait d.reader

/-- Close a dialed session (§4.0 Close) and wait for its transport to end. -/
def Dialed.close (d : Dialed) : IO Unit := do
  beginClose d.cio d.conn
  let _ ← IO.wait d.reader

/-- Why a dial ended without a session, as a dispatch's message says it. -/
def DialError.describe : DialError → String
  | .connect => "the transport did not connect"
  | .handshake => "the channel binding's key exchange failed"
  | .responder why => s!"the responder failed the initiator checks: {why}"
  | .refused _ => "authenticate was refused"
  | .noAnswer => "authenticate was not answered"
  | .grantUnrecorded why => s!"this peer's grant could not be recorded: {why}"
  | .deadline => "the declared dial bound expired"

/-- `dial` as the handler layer's `Peer.Dialer`: establish a session to `host:port` over
`binding`, NAMING `expected` (never a discovery dial — an empty name is refused here), so §4.7's
checks refuse any responder that is not that peer with no frame sent. -/
def handlerDialer : EntityCore.Peer.Dialer := fun peer binding host port expected => do
  if expected.isEmpty then return .error "no peer named"
  if port == 0 || port > 65535 then return .error "no port"
  match ← dial peer port.toUInt16 expected (binding := binding) (host := some host) with
  | .ok d =>
    let inc := d.grantResponse.included.map (·.2)
    let grant := (inc.find? (·.typ == "system/capability/token")).map (fun t =>
      (t, inc.filter (fun e => !baEq e.hash t.hash)))
    pure (.ok { conn := d.conn, close := d.close, grant,
                alive := do pure !(← IO.hasFinished d.reader) })
  | .error e => pure (.error e.describe)

/-- Every binary that links the transport gets the dialer (`Peer` cannot import this module). -/
initialize EntityCore.Peer.dialerRef.set (some handlerDialer)

end EntityCore.Transport
