/-
  Transport (L4) — TCP listener + per-connection serve loop over the FFI socket
  shim (§1.6 framing, §4.8 inbound concurrency, §6.11 reentry).

  Concurrency model (the §7b OS-thread posture): one reader runs per connection on
  a `.dedicated` thread (blocking recv never starves the compute pool). The reader
  demuxes inbound frames — an EXECUTE_RESPONSE is routed to its awaiting outbound
  caller by `request_id` (via an `IO.Promise`, the clean Lean alternative to the
  cohort's condition variables); an EXECUTE is dispatched on its OWN dedicated
  thread so a handler that originates an outbound EXECUTE (§6.13(b)) and awaits its
  response does NOT block the reader. Writes (responses + outbound requests share
  the fd) are serialized by a `Std.Mutex`. Shared store safety is the store's own
  mutex. The §6.13(b) handler-facing outbound seam is `outbound` below, wired to
  `conn.outbound` so a runtime-registered handler can reach it (§6.11 reentry).
-/
import EntityCore.Peer
import Std.Sync.Mutex

namespace EntityCore.Transport

open EntityCore.Model
open EntityCore.Peer (Peer Conn dispatch internalErrorResponse OutboundResult)

/-- Per-connection IO state: the fd, a write lock, the reentry pending-map, and the
count of ADMITTED requests still in flight (§4.11's bound on a chosen close, R-j). -/
structure ConnIO where
  fd : UInt32
  writeMutex : Std.Mutex Unit
  pending : Std.Mutex (List (String × IO.Promise OutboundResult))
  closed : IO.Ref Bool
  inflight : Std.Mutex Nat

def ConnIO.new (fd : UInt32) : IO ConnIO := do
  pure { fd, writeMutex := ← Std.Mutex.new (),
         pending := ← Std.Mutex.new [], closed := ← IO.mkRef false,
         inflight := ← Std.Mutex.new 0 }

/-- Serialized framed write (responses + outbound requests share the fd). -/
def writeFramed (cio : ConnIO) (env : Envelope) : IO Unit :=
  cio.writeMutex.atomically (EntityCore.Net.writeFrame cio.fd env)

/-- Route an inbound EXECUTE_RESPONSE to its awaiting outbound caller (§6.11). -/
def routeResponse (cio : ConnIO) (env : Envelope) : IO Unit := do
  let requestId := (textField env.root "request_id").getD ""
  let pendingList ← cio.pending.atomically get
  match pendingList.find? (·.1 == requestId) with
  | some (_, p) => p.resolve (.reply env)
  | none => pure ()

/-- ONE request's deadline timer (§6.11(c), GUIDE-CONFORMANCE §7a.1b). It resolves
THIS call's promise with `timedOut` at `deadline` (epoch ms) unless something resolved
it first — `IO.Promise.resolve` is first-call-wins (`Init/System/Promise.lean`,
v4.29.1), so a reply and an expiry race on the promise itself and exactly one of them
lands. It wakes in short slices and exits as soon as the promise is resolved, so a
long deadline does not hold a thread past its call. Nothing here touches the socket:
a connection-wide deadline primitive would race across every concurrent in-flight
request on the connection, which is what §6.11(c) forbids. -/
partial def requestTimer (p : IO.Promise OutboundResult) (deadline : Nat) : IO Unit := do
  if ← p.isResolved then return
  let now := (← EntityCore.Net.nowMs ()).toNat
  if now ≥ deadline then p.resolve .timedOut
  else
    IO.sleep (UInt32.ofNat (min (deadline - now) 20))
    requestTimer p deadline

/-- §6.13(b) outbound primitive: send a request, await ITS correlated response
(blocks this dispatch thread; the reader routes the reply), under an optional
per-request deadline in ms. The timer is owned by THIS CALL. On any outcome — expiry
included — the pending entry is removed, so a late reply is dropped by `routeResponse`
rather than mis-routed. -/
def outboundWithin (cio : ConnIO) (request : Envelope) (deadlineMs : Option Nat) :
    IO OutboundResult := do
  let requestId := (textField request.root "request_id").getD ""
  let p ← IO.Promise.new
  cio.pending.atomically (modify (fun l => (requestId, p) :: l))
  if let some d := deadlineMs then
    let deadline := (← EntityCore.Net.nowMs ()).toNat + d
    let _ ← IO.asTask (requestTimer p deadline) .dedicated
  writeFramed cio request
  let res ← IO.wait p.result?
  cio.pending.atomically (modify (fun l => l.filter (·.1 != requestId)))
  pure (res.getD .closed)

/-- The unbounded form (no per-request deadline): `none` on close. -/
def outbound (cio : ConnIO) (request : Envelope) : IO (Option Envelope) := do
  match ← outboundWithin cio request none with
  | .reply env => pure (some env)
  | _ => pure none

/-- Wake every pending outbound waiter on connection close. -/
def closeConn (cio : ConnIO) : IO Unit := do
  cio.closed.set true
  let pendingList ← cio.pending.atomically get
  for kp in pendingList do kp.2.resolve .closed

/-- Put the coded EXECUTE_RESPONSE §4.11 (0.8.2.25) requires on the wire for a frame
refused BEFORE it became an admitted request.

An EMPTY `request_id` IS the best-effort form, not a bug: §4.11 prescribes exactly
that where no id can be recovered ("otherwise a best-effort coded frame carrying no
correlation"). The alternative it replaced was silence — §4.11's other named
non-conformant behaviour, "the weaker of the two precisely because nothing surfaces
it". -/
def refusePreAdmission (cio : ConnIO) (requestId : String)
    (cause : EntityCore.Wire.PreAdmission) : IO Unit := do
  let (status, code) := EntityCore.Wire.preAdmissionRefusal cause
  let resp : Envelope :=
    { root := EntityCore.Wire.makeResponse requestId status
                (EntityCore.Wire.errorResult code none),
      included := [] }
  try writeFramed cio resp catch _ => pure ()

/-- Reader loop (§6.11 demux): RESPONSE → route; EXECUTE → dispatch on its own
dedicated thread (§4.8). Ends on connection close, or on a §4.11 framing refusal
AFTER the coded frame has gone out. -/
partial def readLoop (cio : ConnIO) (onExecute : Envelope → IO Unit) : IO Unit := do
  match ← EntityCore.Net.readFrameResult cio.fd with
  | .eof => pure ()   -- connection finished; a refusal of nothing
  | .refused cause =>
    -- §4.11: the coded frame goes out and THEN the loop ends. This is the TRUNCATED
    -- arm — the body never arrived, the sender is gone mid-frame, and nothing can
    -- resynchronize the stream — the one arm §9.1(f) lets force a close. No id is
    -- recoverable (the body was never read): the best-effort uncorrelated form.
    refusePreAdmission cio "" cause
  | .tooLarge declared =>
    -- §4.11 (0.8.2.29): where the close is a CHOICE it is BOUNDED by what is in
    -- flight. The length prefix completed, so the stream IS resynchronizable: with
    -- any admitted request in flight the peer MUST NOT close (§4.9(c) owes each a
    -- response) — it discards exactly the declared length, streamed in chunks and
    -- never buffered (§4.10(a)), and continues. On an IDLE connection the close
    -- stays: a DoS-sized prefix is refused without reading its body (the
    -- coordinator's option (b), R-j).
    refusePreAdmission cio "" .frameTooLarge
    if (← cio.inflight.atomically get) > 0 then
      if ← EntityCore.Net.discardExact cio.fd declared then readLoop cio onExecute
      else pure ()
  | .payload payload =>
  match EntityCore.Wire.envelopeOfPayloadE payload with
  | .error cause =>
    -- A rejected frame is owed a STATUS, not silence, and certainly not a closed
    -- connection. This branch used to be indistinguishable from EOF, so ONE
    -- malformed frame ended the read loop and every later request on the connection
    -- failed — what turned a single CAP-6a refusal into an 81-check cascade.
    --
    -- THE CODE IS THE CAUSE'S (§4.11, §5.2a). Every cause answered
    -- `non_canonical_ecf` until 0.8.2.24/.25 pinned them apart: a mis-keyed
    -- `included` entry is `400 hash_mismatch` (its encoding is canonical — what is
    -- false is the claim the key makes), a tag-policy violation keeps
    -- `non_canonical_ecf`, and everything else that never becomes an Envelope is
    -- `400 invalid_request`.
    --
    -- The frame is still REJECTED — only the request_id is salvaged, to correlate
    -- the response — and an unrecoverable id yields the uncorrelated best-effort
    -- frame rather than silence. The loop keeps serving.
    refusePreAdmission cio ((EntityCore.Wire.salvageRequestId payload).getD "") cause
    readLoop cio onExecute
  | .ok env =>
    if env.root.typ == "system/protocol/execute/response" then
      routeResponse cio env
    else
      -- Dispatch on the shared task pool (reused threads), NOT a fresh .dedicated
      -- thread per request: per-request thread creation is an O(requests)
      -- sustained-load latency runaway (§6.11). The reader itself stays on its own
      -- dedicated thread (blocking recv off the pool) and routes any reentry
      -- response, so a pool worker blocked on an outbound await never deadlocks.
      -- ADMITTED: counted on the READ LOOP, before the task starts, so a refusal read
      -- next can never miss it; uncounted only once its response has been written
      -- (`onExecute` writes it), however it ends.
      cio.inflight.atomically (modify (· + 1))
      let _ ← IO.asTask (tryFinally (onExecute env) (cio.inflight.atomically (modify (· - 1))))
      pure ()
    readLoop cio onExecute

/-- Serve one accepted connection: wire the §6.13(b) outbound seam, then read. -/
def serveConnection (peer : Peer) (fd : UInt32) : IO Unit := do
  let cio ← ConnIO.new fd
  let conn ← Conn.new
  conn.outbound.set (some (fun req deadlineMs => outboundWithin cio req deadlineMs))
  -- S-9: a revocation of the key this connection authenticates ends it. `shutdown`
  -- wakes the reader's blocking recv (a bare close from another thread does not).
  conn.closer.set (some (EntityCore.Net.tcpShutdown fd))
  let onExecute (env : Envelope) : IO Unit := do
    -- Per-request isolation: an exception on one request must not tear the
    -- connection down (§3.3 every EXECUTE gets a response).
    let resp ← try dispatch peer conn env catch _ => pure (internalErrorResponse env)
    match resp with
    | some r => (try writeFramed cio r catch _ => pure ())
    | none => pure ()
  readLoop cio onExecute
  closeConn cio
  EntityCore.Peer.unregisterSession peer conn
  try EntityCore.Net.tcpClose fd catch _ => pure ()

/-- Accept connections forever, each served on its own dedicated thread. -/
partial def acceptLoop (peer : Peer) (lfd : UInt32) : IO Unit := do
  let cfd ← EntityCore.Net.tcpAccept lfd
  if cfd == EntityCore.Net.badfd then pure ()
  else
    let _ ← IO.asTask (serveConnection peer cfd) .dedicated
    acceptLoop peer lfd

end EntityCore.Transport
