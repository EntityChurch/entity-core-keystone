/-
  The host's `-check ADDR` client: the interop harness's check list, run against a responder
  over the binding its address names (`tls13://h:p`, `plain://h:p`, `ecs://h:p` or a bare
  `h:p`). One line per row, `check: PASS|FAIL <row> <detail>`, then
  `check: done N pass, M fail`; exit 0 only if every row passes.

  The twelve rows are the keystone go host's (`protocol-generator/go/src/cmd/host/check.go`),
  under the same names, each expectation re-derived from core 0.8.3.28 and the channel
  documents (the citation is on each row). It is a TOOL: it makes a discovery dial (§4.7)
  and accepts the responder's `peer_id`, which the peer itself never does.
-/
import EntityCore.Transport

namespace EntityCore.Check

open EntityCore.Model
open EntityCore.Transport

/-- One run's tally. -/
structure Tally where
  pass : IO.Ref Nat
  fail : IO.Ref Nat

def Tally.row (t : Tally) (name : String) (ok : Bool) (detail : String) : IO Unit := do
  if ok then t.pass.modify (· + 1) else t.fail.modify (· + 1)
  IO.println s!"check: {if ok then "PASS" else "FAIL"} {name} {detail}"
  (← IO.getStdout).flush

/-- The (status, code) of a response (`code` only off 200). -/
def statusCode (env : Envelope) : Nat × String :=
  let s := (uintField env.root "status").map (·.toNat) |>.getD 0
  let code := if s == 200 then "" else
    ((EntityCore.Peer.entityField env.root "result").bind (fun r => textField r "code")).getD ""
  (s, code)

/-- A response verifies (§3.3): its signature over its ROOT by `responder`, and its
`request` names `sent`. (The transport already discarded anything else; this re-asks.) -/
def verifies (responder : Entity) (resp sent : Envelope) : Bool :=
  signedBy responder resp
    && (match bytesField resp.root "request" with
        | some r => baEq r (envelopeName sent)
        | none => false)

/-- A session operation (`connect`), with no `author` (§4.2a). -/
def connectEnvelope (op : String) (rid : String) : Envelope :=
  { root := make "system/protocol/execute"
      (.map [(.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
             (.text "operation", .text op), (.text "params", toCbor EntityCore.Wire.emptyParams)]),
    included := [] }

/-- The grant a responder delivered (§4.4): the token and the entities its chain needs
(the token's signature, the granter's `system/peer`). -/
def grantOf (resp : Envelope) : Option (Entity × List Entity) := do
  let r ← EntityCore.Peer.entityField resp.root "result"
  let th ← bytesField r "token"
  let tok ← includedGet resp th
  pure (tok, (resp.included.filter (fun ke => !baEq ke.1 th)).map (·.2))

/-- A signed EXECUTE authored by `by_` for `audience`: `system/tree:get` on `target`,
under `cap`, with `expires_at` and `once` as given. -/
def buildExec (by_ : EntityCore.Identity.Self) (audience : String) (rid : String)
    (expiresAt : Option Nat) (once : Bool) (cap : Option (Entity × List Entity)) (target : String) :
    Envelope :=
  let exec := make "system/protocol/execute"
    (.map ([(.text "request_id", .text rid),
            (.text "uri", .text ("/" ++ audience ++ "/system/tree")),
            (.text "operation", .text "get"),
            (.text "params", toCbor EntityCore.Wire.emptyParams),
            (.text "resource", .map [(.text "targets", .array [.text target])]),
            (.text "author", .bytes by_.identityHash),
            (.text "audience", .text audience)]
           ++ (match cap with | some (t, _) => [(.text "capability", .bytes t.hash)] | none => [])
           ++ (match expiresAt with | some e => [(.text "expires_at", .uint (UInt64.ofNat e))] | none => [])
           ++ (if once then [(.text "once", .bool true)] else [])))
  let sg := EntityCore.Identity.signEntity by_ exec
  let capEs : List Entity := match cap with | some (t, es) => t :: es | none => []
  let base : List (ByteArray × Entity) := [(by_.identityHash, by_.peerEntity), (sg.hash, sg)]
  let extra := capEs.filter (fun e => !base.any (fun kv => baEq kv.1 e.hash))
  { root := exec, included := base ++ extra.map (fun e => (e.hash, e)) }

/-- Send `env` on `d` and wait at most 10 s: the reply's (status, code, verifies), or
`(0, why, false)`. -/
def sendOn (d : Dialed) (env : Envelope) : IO (Nat × String × Bool) := do
  match ← d.request env (some 10000) with
  | .reply r => let (s, c) := statusCode r; pure (s, c, verifies d.responder r env)
  | .timedOut => pure (0, "no verified response (recv_timeout)", false)
  | .closed => pure (0, "no verified response (connection_broken)", false)
  | .notAdmitted => pure (0, "not admitted", false)

def dialAs (addr : String) (self : EntityCore.Identity.Self) :
    IO (Except String (Dialed × EntityCore.Channel.Binding)) := do
  let some (b, host, port) := EntityCore.Channel.parseAddress addr
    | return .error s!"not an address: {addr}"
  let peer ← EntityCore.Peer.create false false (some self.priv)
  match ← dial peer (UInt16.ofNat port) "" [] [EntityCore.Session.suiteName] b (some host) with
  | .ok d => return .ok (d, b)
  | .error e => return .error (match e with
      | .connect => "dial: connect"
      | .handshake => s!"dial: the {b.name} exchange failed"
      | .responder why => s!"handshake: responder's first frame: {why}"
      | .refused _ => "handshake: authenticate refused"
      | .noAnswer => "handshake: no verified authenticate response")

def freshSelf : IO EntityCore.Identity.Self := do
  pure (EntityCore.Identity.ofSeed (← IO.getRandomBytes 32))

def runCheck (addr : String) : IO UInt32 := do
  let t : Tally := { pass := ← IO.mkRef 0, fail := ← IO.mkRef 0 }
  let finish : IO UInt32 := do
    let p ← t.pass.get; let f ← t.fail.get
    IO.println s!"check: done {p} pass, {f} fail"
    pure (if f == 0 then 0 else 1)
  let me ← freshSelf
  let (d, b) ← match ← dialAs addr me with
    | .ok x => pure x
    | .error why =>
      IO.println s!"check: FAIL setup {why}"
      t.fail.modify (· + 1)
      return ← finish
  let ch := b.name
  let secure := b.secure
  let responder := d.responderId
  -- k1k2_responder_proof (§4.6, §4.7): the responder's proof names the binding dialed and
  -- covers the hello it arrived with. (The dial already refused any other; re-asked here.)
  let proof := EntityCore.Peer.theSessionProof d.firstFrame
  let pch := (proof.bind (fun p => textField p "channel")).getD ""
  let declOk := (proof.bind (fun p => bytesField p "declarations")).any
    (fun dh => baEq dh (EntityCore.Peer.floorHash d.firstFrame.root))
  t.row "k1k2_responder_proof" (pch == ch && declOk) s!"channel=\"{pch}\" declarations=hello:{declOk}"
  -- authenticate_response_signed (§3.3): signed over its root by the responder, naming the
  -- authenticate envelope this end wrote.
  t.row "authenticate_response_signed" (verifies d.responder d.grantResponse d.authEnvelope) ""
  -- renew_response_signed (§4.4, §3.3)
  let renew := connectEnvelope "renew" (← EntityCore.Peer.freshRequestId)
  let (rs, _, rv) ← sendOn d renew
  t.row "renew_response_signed" (rs == 200 && rv) s!"status={rs}"
  let target := "system/type/system/peer"
  let myGrant := grantOf d.grantResponse
  let now := (← EntityCore.Net.nowMs ()).toNat
  let later := now + 60000
  let past := now - 10 * 30000 - 60000
  let send (by_ : EntityCore.Identity.Self) (exp : Option Nat) (once : Bool)
      (cap : Option (Entity × List Entity)) : IO (Nat × String × Bool) := do
    sendOn d (buildExec by_ responder (← EntityCore.Peer.freshRequestId) exp once cap target)
  -- own_no_expiry (§4.2a): the session peer's own request needs no expires_at over a secure
  -- binding; over `plain` every authored request is unprotected → 400 invalid_request.
  let (s, c, v) ← send me none false myGrant
  if secure then
    -- re-derived (0.8.3.28 §4.2a): protected by the channel, so it simply runs — 200, not
    -- merely "not 400" (go's row): the target is a read the session grant covers.
    t.row "own_no_expiry" (s == 200 && v) s!"{ch}: {s} {c} (want 200)"
  else
    t.row "own_no_expiry" (s == 400 && c == "invalid_request" && v) s!"{ch}: {s} {c} (want 400 invalid_request)"
  let (s, c, v) ← send me (some later) false myGrant
  t.row "own_with_expiry" (s == 200 && v) s!"{s} {c} signed={v}"
  -- expired (§3.2, §5.2): past expires_at + S → 403 request_expired, after the signature.
  let (s, c, v) ← send me (some past) false myGrant
  t.row "expired" (s == 403 && c == "request_expired" && v) s!"{s} {c}"
  -- once_no_expiry (§4.2b item 1): once without expires_at → 400 invalid_request.
  let (s, c, v) ← send me none true myGrant
  t.row "once_no_expiry" (s == 400 && c == "invalid_request" && v) s!"{s} {c}"
  -- once_unsupported (§4.2b items 2, 4, 7): the arm is the responder's hello. No
  -- once_max_ms → 501 once_unsupported, never executed; declared and < 60 s → 400 (past
  -- its longest lifetime); declared and ≥ 60 s → 200, executed once.
  let (s, c, v) ← send me (some later) true myGrant
  match uintField d.firstFrame.root "once_max_ms" with
  | some mx =>
    if mx.toNat < 60000 then
      t.row "once_unsupported" (s == 400 && c == "invalid_request" && v) s!"{s} {c} (once_max_ms {mx} < 60000: want 400 invalid_request)"
    else
      t.row "once_unsupported" (s == 200 && v) s!"{s} {c} (once_max_ms {mx}: want 200, executed once)"
  | none =>
    t.row "once_unsupported" (s == 501 && c == "once_unsupported" && v) s!"{s} {c} (no once_max_ms: want 501 once_unsupported)"
  -- A second identity B takes its own grant on its own session, and closes it.
  let bSelf ← freshSelf
  match ← dialAs addr bSelf with
  | .error why =>
    for n in ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id"] do
      t.row n false s!"B's own session: {why}"
  | .ok (dB, _) =>
    let tokB := grantOf dB.grantResponse
    dB.close
    -- carried_runs (§4.2a): B's request, under B's own capability, carried on A's session
    -- with expires_at → it runs (200), and its response names B's envelope.
    let (s, c, v) ← send bSelf (some later) false tokB
    t.row "carried_runs" (s == 200 && v) s!"{s} {c} signed={v}"
    -- carried_no_expiry (§4.2a): a carried request is unprotected → 400 invalid_request.
    let (s, c, v) ← send bSelf none false tokB
    t.row "carried_no_expiry" (s == 400 && c == "invalid_request" && v) s!"{s} {c}"
    -- carried_carrier_grant (§4.2a, §5.2): B presenting the CARRIER's grant → re-derived:
    -- 403 capability_denied exactly ("a well-formed grantee that is not the author is 403
    -- capability_denied", §5.2's chain step), not any 403 (go's row).
    let (s, c, v) ← send bSelf (some later) false myGrant
    t.row "carried_carrier_grant" (s == 403 && c == "capability_denied" && v) s!"{s} {c}"
    -- two_authors_one_request_id (§3.2, §3.3): A and B choose the same request_id on one
    -- session; each response names its own envelope, so each is heard by its own author.
    let eA := buildExec me responder "same-id" (some later) false myGrant target
    let eB := buildExec bSelf responder "same-id" (some later) false tokB target
    let tA ← IO.asTask (sendOn d eA) .dedicated
    let tB ← IO.asTask (sendOn d eB) .dedicated
    let showR (r : Except IO.Error (Nat × String × Bool)) : String :=
      match r with | .ok (s, _, v) => s!"{s}/own={v}" | .error _ => "none"
    let gA := showR (← IO.wait tA)
    let gB := showR (← IO.wait tB)
    t.row "two_authors_one_request_id" (gA == "200/own=true" && gB == "200/own=true") s!"A={gA} B={gB}"
  d.close
  finish

end EntityCore.Check
