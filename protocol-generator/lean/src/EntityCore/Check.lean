/-
  The host's `-check ADDR` client: the interop harness's check list, run against a responder
  over the binding its address names (`tls13://h:p`, `plain://h:p`, `ecs://h:p` or a bare
  `h:p`). One line per row, `check: PASS|FAIL <row> <detail>`, then
  `check: done N pass, M fail`; exit 0 only if every row passes.

  The rows are `protocol-generator/shared/channel-interop/CHECKS.md`'s 24, in its order and
  under its names (the harness matches by name), each expectation re-derived from core
  0.8.3.28 and the channel documents (the citation is on each row). The keystone go host
  (`protocol-generator/go/src/cmd/host/check.go`) is the reference port. It is a TOOL: it makes a discovery dial (§4.7)
  and accepts the responder's `peer_id`, which the peer itself never does.
-/
import EntityCore.Transport

namespace EntityCore.Check

open EntityCore.Model
open EntityCore.Transport
open EntityCore (Value)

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

/-- A session operation (`connect`), with no `author` (§4.2a), plus `extra` members. -/
def connectEnvelope (op : String) (rid : String) (extra : List (Value × Value) := []) : Envelope :=
  { root := make "system/protocol/execute"
      (.map ([(.text "request_id", .text rid), (.text "uri", .text "system/protocol/connect"),
             (.text "operation", .text op), (.text "params", toCbor EntityCore.Wire.emptyParams)] ++ extra)),
    included := [] }

/-- The grant a responder delivered (§4.4): the token and the entities its chain needs
(the token's signature, the granter's `system/peer`). -/
def grantOf (resp : Envelope) : Option (Entity × List Entity) := do
  let r ← EntityCore.Peer.entityField resp.root "result"
  let th ← bytesField r "token"
  let tok ← includedGet resp th
  pure (tok, (resp.included.filter (fun ke => !baEq ke.1 th)).map (·.2))

/-- A signed EXECUTE authored by `by_` for `audience`: `system/tree:<op>` on `target`,
under `cap`, with `expires_at` and `once` as given (`none` = the member is absent;
`some false` writes `once: false`). Since 0.8.3.40 `once` is an unknown member a responder
ignores; the rows send it to check exactly that. -/
def buildExec (by_ : EntityCore.Identity.Self) (audience : String) (rid : String)
    (expiresAt : Option Nat) (once : Option Bool) (cap : Option (Entity × List Entity)) (target : String)
    (op : String := "get") : Envelope :=
  let exec := make "system/protocol/execute"
    (.map ([(.text "request_id", .text rid),
            (.text "uri", .text ("/" ++ audience ++ "/system/tree")),
            (.text "operation", .text op),
            (.text "params", toCbor EntityCore.Wire.emptyParams),
            (.text "resource", .map [(.text "targets", .array [.text target])]),
            (.text "author", .bytes by_.identityHash),
            (.text "audience", .text audience)]
           ++ (match cap with | some (t, _) => [(.text "capability", .bytes t.hash)] | none => [])
           ++ (match expiresAt with | some e => [(.text "expires_at", .uint (UInt64.ofNat e))] | none => [])
           ++ (match once with | some o => [(.text "once", .bool o)] | none => [])))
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
  | .protocolError why => pure (0, s!"protocol_error ({why})", false)
  | .noOpenConnection => pure (0, "no_open_connection", false)

/-- The responses a tap saw, in arrival order. -/
abbrev Seen := IO.Ref (Array Envelope)

def installTap (d : Dialed) : IO Seen := do
  let seen ← IO.mkRef #[]
  d.cio.tap.set (some (fun e => seen.modify (·.push e)))
  pure seen

/-- Wait until `deadline` (epoch ms) for a tapped response after `mark` whose `request_id`
is `rid`, or absent/empty (the uncorrelated refusal §4.11 permits: `request_id` is a MAY). -/
partial def awaitTapped (seen : Seen) (mark : Nat) (rid : String) (deadline : Nat) :
    IO (Option Envelope) := do
  let xs := (← seen.get).toList.drop mark
  match xs.find? (fun e => let i := (textField e.root "request_id").getD ""; i == rid || i == "") with
  | some e => pure (some e)
  | none =>
    if (← EntityCore.Net.nowMs ()).toNat ≥ deadline then pure none
    else
      IO.sleep 10
      awaitTapped seen mark rid deadline

/-- A wire value with the value under its top-level key `k` edited by `f`. -/
def editKey (v : Value) (k : String) (f : Value → Value) : Value :=
  match v with
  | .map kvs => .map (kvs.map (fun kv => match kv.1 with
      | .text t => if t == k then (kv.1, f kv.2) else kv
      | _ => kv))
  | other => other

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
      | .noAnswer => "handshake: no verified authenticate response"
      | .grantUnrecorded why => s!"dial: this peer's grant could not be recorded ({why})"
      | .deadline => "dial: the declared dial bound (10 s) passed before a verified authenticate response")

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
  let renewReply ← d.request renew (some 10000)
  let (rs, rv, renewed) := match renewReply with
    | .reply r => ((statusCode r).1, verifies d.responder r renew, some r)
    | _ => (0, false, none)
  t.row "renew_response_signed" (rs == 200 && rv) s!"status={rs}"
  let target := "system/type/system/peer"
  -- Every later row presents the token renew delivered (CHECKS.md row 3), taken as the dial
  -- takes authenticate's: it is the current grant (§4.2). Since core -F a mint revokes nothing,
  -- so this is a choice. BEFORE (until 2026-12-07): under 0.8.3.38 §4.2 a -P peer revoked the
  -- authenticate token at renew and answered it 403 capability_revoked.
  let myGrant := match renewed with
    | some r => if rs == 200 && rv then (grantOf r).orElse (fun _ => grantOf d.grantResponse) else grantOf d.grantResponse
    | none => grantOf d.grantResponse
  let now := (← EntityCore.Net.nowMs ()).toNat
  let later := now + 60000
  let past := now - 10 * 30000 - 60000
  let seen ← installTap d
  let sendAs (by_ : EntityCore.Identity.Self) (exp : Option Nat) (once : Option Bool)
      (cap : Option (Entity × List Entity)) (rid : String) (op : String := "get") :
      IO (Nat × String × Bool) := do
    sendOn d (buildExec by_ responder rid exp once cap target op)
  let send (by_ : EntityCore.Identity.Self) (exp : Option Nat) (once : Bool)
      (cap : Option (Entity × List Entity)) : IO (Nat × String × Bool) := do
    sendAs by_ exp (if once then some true else none) cap (← EntityCore.Peer.freshRequestId)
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
  -- 0.8.3.40: `once` left the core. On every row below that carries it, it is an unknown
  -- member and is ignored (§2.10); CHECKS.md §4. BEFORE (until 2026-11-29): rows 7, 8, 15, 17
  -- expected §4.2b's refusals and the once arm read off the responder's hello.
  -- once_ignored_no_expiry (§2.10; §4.2a): row 4's request with `once: true` → row 4's answer.
  let (s, c, v) ← send me none true myGrant
  if secure then
    t.row "once_ignored_no_expiry" (s == 200 && v) s!"{ch}: {s} {c} (want 200, as own_no_expiry)"
  else
    t.row "once_ignored_no_expiry" (s == 400 && c == "invalid_request" && v) s!"{ch}: {s} {c} (want 400 invalid_request, as own_no_expiry)"
  -- once_ignored (§2.10): `once: true` with a deadline is served → 200.
  let (s, c, v) ← send me (some later) true myGrant
  t.row "once_ignored" (s == 200 && v) s!"{s} {c} (want 200; 501 once_unsupported is withdrawn)"
  -- A second identity B takes its own grant on its own session, and closes it.
  let bSelf ← freshSelf
  match ← dialAs addr bSelf with
  | .error why =>
    for n in ["carried_runs", "carried_no_expiry", "carried_carrier_grant", "two_authors_one_request_id",
              "expired_before_chain"] do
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
    let sameId := "same-id-" ++ (← EntityCore.Peer.freshRequestId)
    let eA := buildExec me responder sameId (some later) none myGrant target
    let eB := buildExec bSelf responder sameId (some later) none tokB target
    let tA ← IO.asTask (sendOn d eA) .dedicated
    let tB ← IO.asTask (sendOn d eB) .dedicated
    let showR (r : Except IO.Error (Nat × String × Bool)) : String :=
      match r with | .ok (s, _, v) => s!"{s}/own={v}" | .error _ => "none"
    let gA := showR (← IO.wait tA)
    let gB := showR (← IO.wait tB)
    t.row "two_authors_one_request_id" (gA == "200/own=true" && gB == "200/own=true") s!"A={gA} B={gB}"
    -- expired_before_chain (§5.2's order; F123): the author's deadline is judged right after
    -- the request's own signature and before every chain refusal, so row 11's request (B
    -- under the CARRIER's grant; its control, 403 capability_denied) with a passed
    -- expires_at is 403 request_expired.
    let (s, c, v) ← send bSelf (some past) false myGrant
    t.row "expired_before_chain" (s == 403 && c == "request_expired" && v) s!"{s} {c} (want 403 request_expired)"
  -- once_unimplemented_operation (§6.5's operation-existence; §2.10): `once` changes nothing,
  -- so an operation the tree handler does not implement is 501 unsupported_operation.
  let onceRid ← EntityCore.Peer.freshRequestId
  let (s, c, v) ← sendAs me (some later) (some true) myGrant onceRid "frobnicate"
  t.row "once_unimplemented_operation" (s == 501 && c == "unsupported_operation" && v) s!"{s} {c} (want 501 unsupported_operation)"
  -- once_ignored_same_request_id (§2.10; §3.3): the same author and request_id on an
  -- implemented operation is served, and never 409 duplicate_request_id (no longer a core code).
  let (s, c, v) ← sendAs me (some later) (some true) myGrant onceRid
  t.row "once_ignored_same_request_id" (s == 200 && v) s!"{s} {c} (want 200; never 409)"
  -- once_false_is_absent (§2.10).
  let (s, c, v) ← sendAs me (some later) (some false) myGrant (← EntityCore.Peer.freshRequestId)
  t.row "once_false_is_absent" (s == 200 && v) s!"{s} {c} (want 200)"
  -- renew_once_ignored (§4.7 step 4 no longer refuses `once`; §2.10): the renew is served,
  -- signed and named. It mints, and a mint revokes nothing (§4.2, core -F F1); no
  -- later row here presents the session grant (18–19 are unsigned, 20–21 renew for
  -- themselves, 22–24 dial sessions of their own), so nothing is adopted from it.
  let renewOnce := connectEnvelope "renew" (← EntityCore.Peer.freshRequestId) [(.text "once", .bool true)]
  let (s, c, v) ← sendOn d renewOnce
  t.row "renew_once_ignored" (s == 200 && v) s!"{s} {c} (want 200)"
  -- member_types_before_address (§5.2's order: member types before the address; §4.7's
  -- address table; F126): an unsigned EXECUTE whose path fails validate_absolute_path and
  -- whose `audience` is the integer 1 is 400 invalid_request. address_gate_invalid_path is
  -- its control: the same request, well-typed, is 400 invalid_path.
  for (name, want, aud) in [("member_types_before_address", "invalid_request", Value.uint 1),
                            ("address_gate_invalid_path", "invalid_path", Value.text responder)] do
    let env : Envelope :=
      { root := make "system/protocol/execute"
          (.map [(.text "request_id", .text (← EntityCore.Peer.freshRequestId)),
                 (.text "uri", .text "/foo/system/tree"), (.text "operation", .text "get"),
                 (.text "params", toCbor EntityCore.Wire.emptyParams), (.text "audience", aud)]),
        included := [] }
    let (s, c, v) ← sendOn d env
    t.row name (s == 400 && c == want && v) s!"{s} {c} (want 400 {want})"
  -- response_not_answered / bad_response_not_answered (§3.3 "A response is never answered";
  -- §3.1; §4.11; §6.5): a response this end writes is discarded at the responder and nothing
  -- comes back within 1.5 s (every response the tap sees counts: nothing else is in
  -- flight); the session still serves `renew`.
  let notAnswered (name : String) (payload : ByteArray) : IO Unit := do
    let m := (← seen.get).size
    if !(← d.writeRaw payload) then
      t.row name false "write failed"
    else
      IO.sleep 1500
      let back := (← seen.get).size - m
      let (rs, _, rv) ← sendOn d (connectEnvelope "renew" (← EntityCore.Peer.freshRequestId))
      let alive := rs == 200 && rv
      t.row name (back == 0 && alive) s!"frames back={back}, session serves={alive} (want 0, true)"
  -- signed by this end over its root, answering a request_id the responder never sent
  let unsol := EntityCore.Wire.makeResponse ("unsolicited-" ++ (← EntityCore.Peer.freshRequestId)) 200
    EntityCore.Wire.emptyParams
  let unsolSig := EntityCore.Identity.signEntity me unsol
  let respEnv : Envelope := { root := unsol, included := [(unsolSig.hash, unsolSig)] }
  notAnswered "response_not_answered" (EntityCore.Wire.payloadOfEnvelope respEnv)
  -- the same, its envelope map carrying an extra key (the wrapper not closed)
  let badV := match envelopeToCbor respEnv with
    | .map kvs => Value.map (kvs ++ [(.text "extra", .uint 1)])
    | other => other
  notAnswered "bad_response_not_answered" (EntityCore.Codec.encode badV)
  d.close
  -- The receive boundary (§3.1; §1.8 item 1; §5.2a; §4.11): refused with a signed response
  -- carrying NO `request`, read off the tap (the caller discards it, §3.3). Each on a
  -- session of its own: with nothing admitted in flight the close is the responder's
  -- choice (§4.11), so no later row may depend on a session surviving it.
  let boundary (name : String) (edit : List (Value × Value) → List (Value × Value))
      (wantCode : String) : IO Unit := do
    match ← dialAs addr me with
    | .error why => t.row name false s!"own session: {why}"
    | .ok (dx, _) =>
      let sx ← installTap dx
      let rid ← EntityCore.Peer.freshRequestId
      let env := buildExec me dx.responderId rid (some later) none (grantOf dx.grantResponse) target
      let payload := EntityCore.Codec.encode (editKey (envelopeToCbor env) "included"
        (fun v => match v with | .map kvs => .map (edit kvs) | o => o))
      let m := (← sx.get).size
      if !(← dx.writeRaw payload) then
        t.row name false "write failed"
      else
        let dl := (← EntityCore.Net.nowMs ()).toNat + 10000
        match ← awaitTapped sx m rid dl with
        | none => t.row name false s!"no response (want a signed 400 {wantCode})"
        | some e =>
          let (s, c) := statusCode e
          let named := (field e.root "request").isSome
          let sg := signedBy dx.responder e
          t.row name (s == 400 && c == wantCode && !named && sg)
            s!"{s} {c} request={named} signed={sg} (want 400 {wantCode}, no request, signed)"
      dx.abort
  let stray := make "test/stray" (.map [(.text "n", .uint 1)])
  -- unreferenced_miskeyed_entry (§1.8 item 1; §5.2a, the receive-boundary row; SA-PY-95):
  -- an entry nothing references, under a key that is not its content hash.
  let last := stray.hash.size - 1
  let miskey := stray.hash.set! last (stray.hash.get! last ^^^ 0xff)
  boundary "unreferenced_miskeyed_entry" (fun kvs => kvs ++ [(.bytes miskey, toCbor stray)]) "hash_mismatch"
  -- included_unsupported_format (§4.11's table; §1.2): the extra entry keyed under format
  -- code 0x7f (32 zero bytes after it), a code the responder does not run.
  let k7f := ByteArray.mk #[0x7f] ++ ByteArray.mk (Array.replicate 32 0)
  boundary "included_unsupported_format" (fun kvs => kvs ++ [(.bytes k7f, toCbor stray)])
    "unsupported_content_hash_format"
  -- included_empty (§3.1: an `included` with no entries is not the closed wrapper; §4.11):
  -- 400 invalid_request, no request.
  boundary "included_empty" (fun _ => []) "invalid_request"
  finish

end EntityCore.Check
