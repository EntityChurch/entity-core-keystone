/-
  Wire framing (§1.6) and the §3.2 EXECUTE / §3.3 EXECUTE_RESPONSE builders.
  Frame := [4-byte BE length][CBOR payload]; the payload is a CBOR-encoded
  protocol envelope (§3.1). This module does payload↔envelope + the entity
  builders; the 4-byte header framing lives in the transport (Net) layer.
-/
import EntityCore.Model
import EntityCore.Codec

namespace EntityCore.Wire

open EntityCore (Value)
open EntityCore.Model

/-- §1.6 SHOULD bound — 16 MiB. -/
def maxFrame : Nat := 16 * 1024 * 1024

/-- CBOR payload of an envelope (no length header). -/
def payloadOfEnvelope (env : Envelope) : ByteArray :=
  EntityCore.Codec.encode (envelopeToCbor env)

/-- Recover ONLY the `request_id` from a frame the strict decoder rejected, so the
rejection can be delivered as a correlated response (§4.11: "correlated by `request_id`
where the id is available") instead of an uncorrelated one.

The frame stays rejected. Nothing else is read out of it: no entity is built,
nothing is stored, and a tag is discarded rather than interpreted. The salvage decoder
is the WELL-FORMEDNESS pass (R-x, 0.8.3.23): it reads every non-canonical member — a
tag at any position including the whole frame and the `request_id` itself, a
non-minimal head, an indefinite length, keys out of order, a duplicate key — so every
non-canonical frame whose `request_id` is a text string is answered correlated. Until
2026-10-02 salvage was the strict decoder minus tags, and every member but a tag was
answered uncorrelated. -/
def salvageRequestId (payload : ByteArray) : Option String :=
  match EntityCore.Codec.decodeSalvage payload with
  | .error _ => none
  | .ok v =>
      match mapGet v "root" with
      | some r =>
          match mapGet r "data" with
          | some d => match mapGet d "request_id" with
                      | some (.text rid) => some rid
                      | _ => none
          | none => none
      | none => none

/-- Whether a frame the strict decoder rejected is, read by the same salvage pass, an
`authenticate` (root an EXECUTE on `system/protocol/connect`, operation `authenticate`).
Before establishment that is the only frame a refusal may answer (§4.2, §4.11: the
coded-frame obligation reaches `authenticate` and what is pipelined behind it); any
other refused frame ends the session with no frame. Nothing else is read out of it. -/
def salvageIsAuthenticate (payload : ByteArray) : Bool :=
  match EntityCore.Codec.decodeSalvage payload with
  | .error _ => false
  | .ok v =>
    match mapGet v "root" with
    | some r =>
      let isText (o : Option Value) (t : String) : Bool :=
        match o with | some (.text x) => x == t | _ => false
      match mapGet r "data" with
      | some d => isText (mapGet r "type") "system/protocol/execute"
                  && (match mapGet d "uri" with
                      | some (.text u) => u == "system/protocol/connect" || u.endsWith "/system/protocol/connect"
                      | _ => false)
                  && isText (mapGet d "operation") "authenticate"
      | none => false
    | none => false

/-- K-29-1 alignment AL-3: does a frame the strict decoder REJECTED read as a RESPONSE?
True when the bytes decode as CBOR (by the same liberal well-formedness pass as
`salvageRequestId`, so a non-canonical frame counts) and the root map's `type` is the
text `system/protocol/execute/response`, read BEFORE any wrapper or shape check (an open
wrapper, `included: {}`, a root with no `content_hash`, a width or binding failure all
still read). Such a frame is discarded and counted with NO frame written back
(carried-request §3.1: "a caller discards a response whose wrapper is not this shape"; a
response is not a request, and a refusal of it answers nothing). Bytes that do not decode
as CBOR, or whose root is anything else, keep §4.11's coded refusal. -/
def salvageIsResponse (payload : ByteArray) : Bool :=
  match EntityCore.Codec.decodeSalvage payload with
  | .error _ => false
  | .ok v =>
    match mapGet v "root" with
    | some r => match mapGet r "type" with
      | some (.text t) => t == "system/protocol/execute/response"
      | _ => false
    | none => false

/-- Parse a CBOR payload to an envelope (`none` on malformed bytes). Retained for
callers with no error channel; the reader loop uses `envelopeOfPayloadE`, because a
caller that discards the CAUSE cannot answer the code §4.11 assigns it. -/
def envelopeOfPayload (payload : ByteArray) : Option Envelope :=
  match EntityCore.Codec.decode payload with
  | .ok v => envelopeOfCbor v
  | .error _ => none

/-- §4.11's pre-admission refusal causes (0.8.2.25). The two framing arms arise
BELOW the decoder, where no CBOR was ever parsed and there is no `CodecError` to
carry them, so they live here alongside the decode causes and the whole
classification is one table. -/
inductive PreAdmission where
  /-- §4.10(a) / N14: the declared envelope exceeds the configured maximum. Reported
  BEFORE the body is buffered, so nothing is spent on it. -/
  | frameTooLarge
  /-- A length prefix declaring N bytes followed by fewer — §4.11's framing arm.
  DISTINCT from EOF: a clean close is not a refusal of anything and there is nobody
  left to answer. -/
  | frameTruncated
  /-- §4.11's non-canonical row (§1.11, ECF §9.2; 0.8.2.27, every position 0.8.3.23):
  bytes that DECODE as CBOR and are not canonical ECF — a tag anywhere in the frame, a
  non-minimal head, an indefinite length, keys out of order, a duplicate key, a
  non-shortest float, `undefined` / an unassigned simple value, and (P-6, 2026-10-03)
  invalid UTF-8 in a text string. Was `tagRejected` and reached by a tag only; every other member
  answered `invalid_request` until 2026-10-02. -/
  | nonCanonical
  /-- §1.8 / §5.2a resolution integrity — a hash claim that does not bind. -/
  | hashMismatch
  /-- Bytes that never become an Envelope. -/
  | malformed
  /-- §1.2 (0.8.3.12): a content_hash naming a format code this peer does not run. -/
  | unsupportedHashFormat
  deriving Repr, Inhabited, BEq

/-- The (status, code) §4.11 assigns a pre-admission refusal's CAUSE (0.8.2.25).

"A peer that refuses a frame pre-admission MUST put a coded EXECUTE_RESPONSE on the
wire [MUST] — correlated by `request_id` where the id is available, and otherwise as
a best-effort coded frame carrying no correlation." §4.9(c)'s deliver-or-signal rule
is scoped to "every request the peer ADMITS" and therefore reaches none of these,
which is why §4.11 exists.

THE FRAME OBLIGATION BELONGS TO THE CLASS; THE CODE BELONGS TO THE CAUSE [MUST].

```
connect-auth proof-of-possession    401 authentication_failed  (the connect handler's)
envelope over the configured max     413 payload_too_large      (§4.10(a), N14)
resolution integrity (mis-keyed)     400 hash_mismatch          (§5.2a, §1.8)
content_hash format not computed     400 unsupported_content_hash_format (§1.2, 0.8.3.12)
decodes as CBOR, not canonical ECF   400 non_canonical_ecf      (§4.11, §1.11, ECF §9.2)
framing / does not decode as CBOR    400 invalid_request        (§4.7, §4.11)
root neither EXECUTE nor RESPONSE    400 invalid_request        (§3.3, N12/N17 — in
                                                                 dispatch, not here)
```

THE NON-CANONICAL ROW IS A CLASS, NOT THE TAG MEMBER (§4.11, §1.11, ECF §9.2 —
required since 0.8.2.27; tags at every position 0.8.3.23). This arm used to be the CBOR
tag-policy arm alone, and every other member reached `.malformed`: a non-minimal
integer, an indefinite length, keys out of order and a duplicate key all answered
`invalid_request`, which names a remedy (send something parseable) the caller's
already-parseable frame does not have. The line is drawn by `Codec.decode`'s
well-formedness pass, never by member. -/
def preAdmissionRefusal : PreAdmission → Nat × String
  | .frameTooLarge => (413, "payload_too_large")
  | .frameTruncated => (400, "invalid_request")
  | .nonCanonical => (400, "non_canonical_ecf")
  | .hashMismatch => (400, "hash_mismatch")
  | .malformed => (400, "invalid_request")
  | .unsupportedHashFormat => (400, "unsupported_content_hash_format")

/-- Parse a CBOR payload to an envelope, keeping the §4.11 CAUSE. -/
def envelopeOfPayloadE (payload : ByteArray) : Except PreAdmission Envelope :=
  match EntityCore.Codec.decode payload with
  | .error e => .error (if e.isNonCanonical then .nonCanonical else .malformed)
  | .ok v =>
    match envelopeOfCborE v with
    | .ok e => .ok e
    | .error .hashMismatch => .error .hashMismatch
    | .error .malformed => .error .malformed
    | .error .unsupportedHashFormat => .error .unsupportedHashFormat

-- ── builders ─────────────────────────────────────────────────────────────────

/-- system/protocol/error result entity (§3.3). -/
def errorResult (code : String) (message : Option String := none) : Entity :=
  make "system/protocol/error"
    (.map ((.text "code", .text code) ::
           (match message with | some m => [(.text "message", .text m)] | none => [])))

/-- Empty-params shape (§3.2): primitive/any whose data is the canonical empty map. -/
def emptyParams : Entity := make "primitive/any" (.map [])

/-- EXECUTE_RESPONSE builder (§3.3). `request` (§3.3, folded from carried-request DRAFT 6/7 §3a) is the
NAME of the envelope answered (`envelopeName`); absent on every refusal made at or before
the receive boundary, which names nothing. -/
def makeResponse (requestId : String) (status : Nat) (result : Entity)
    (request : Option ByteArray := none) : Entity :=
  make "system/protocol/execute/response"
    (.map ([(.text "request_id", .text requestId),
            (.text "status", .uint (UInt64.ofNat status)),
            (.text "result", toCbor result)]
           ++ (match request with | some r => [(.text "request", .bytes r)] | none => [])))

/-- §5.2's first step, **member types** (0.8.3.27; §3.2's declaration, §4.7's table): every
member §3.2 declares on an EXECUTE, WHERE PRESENT, has its declared type. Absence is not
judged here (dispatch refuses what an absence breaks). A root that fails it passed the
receive boundary, so its `400 invalid_request` is named.

**Amendment DRAFT 2, D-2 — THROUGH EVERY TYPE THE DECLARATION NAMES.** It used to type the
top level only (`resource`, `bounds`, `params` "a map"), so `resource: {targets: 5}` reached
`check_permission`, which had to decide what a non-list `targets` meant (it answered `403`),
and `params = {}` reached the handler (`200`). Now:
- `request_id`, `operation` (`primitive/string`), `uri` (`system/tree/path`), `audience`
  (`system/peer-id`) are text strings — a path is typed by STRING-NESS only (§2.6): typing
  never calls `validate_absolute_path`, so every `invalid_path` arm stays reachable;
- `author`, `capability` (`system/hash`) are byte strings;
- `expires_at` is a `primitive/uint`. (`once`, a `primitive/bool` here until 0.8.3.40, is no
  longer a member: it left the core, so `once: 5` is an unknown member and is ignored);
- `params` is a `core/entity` **whose `content_hash` binds it** (§1.8; D-2 makes it "MUST at
  member types"): the receive boundary's own entity test `wireEntityE` (a non-empty text
  `type`, a `data`, a byte-string `content_hash` of a form this peer runs, equal to the hash
  recomputed over `{type, data}`). `params = {}` and a lying hash are both `400
  invalid_request` here, never a store's `500`. It stops at `params.data`, which is the
  operation's `input_type` and the handler's to judge (`400 invalid_params`);
- `resource` is a `system/protocol/resource-target`: `targets` (required) and `exclude`
  (optional) are arrays of `system/tree/path`, i.e. of text strings;
- `bounds` is a `system/bounds`: `ttl`, `budget`, `cascade_depth`, `chain_depth` uints,
  `chain_id`, `parent_chain_id` text, `visited` an array of text — each where present;
- `deliver_to` is a `system/delivery-spec`: a text `uri`, and an `operation` that is text
  where present.

**Amendment DRAFT 3, D-11 (F152) — A STATED MINIMUM IS MEMBER TYPES.** §3.2 states two
minimums on these members, and member types judges presence and cardinality as structure:
`resource.targets` *"MUST contain at least one entry"* — `targets: []` is `400
invalid_request` here (it used to reach `check_resource_scope`, whose loop over an empty list
evaluates nothing: a caller-made vacuous authority check, answered `403`) — and `request_id`
is *"any non-empty string"* — `request_id: ""` is `400 invalid_request` here, before the
signature and authority. `exclude: []` states no minimum and is well-typed; the two empties
(`targets: [P], exclude: [P]`) are well-typed and stay §3.3's `400 path_required`.

**D-9 (F149) and F126: ONLY §3.2's members.** `deliver_token` is EXTENSION-SUBSCRIPTION's,
and a member nothing in §3.2 declares is an open-type field this check does not judge
(§2.10): a peer MUST NOT refuse an extension's member at core member types.

**Presence (core §3.2, §5.2 *Member types judges presence and cardinality*; oracle row
`session_member_types_absent_required_member_invalid_request`).** `request_id`, `uri`,
`operation` and `params` are not optional (§3.2's block declares no `optional` on them): an
EXECUTE missing one is `400 invalid_request` here, the order's first step. BEFORE (until
2026-12-09): `is` read an ABSENT member as well-typed, so no `request_id` and no `params` were
served `200`, no `uri` answered `404 handler_not_found` and no `operation` `501`. -/
def executeFieldsTyped (exec : Entity) : Bool :=
  let is (k : String) (ok : Value → Bool) : Bool :=
    match field exec k with | none => true | some v => ok v
  let isText (v : Value) : Bool := match v with | .text _ => true | _ => false
  let isNonEmptyText (v : Value) : Bool := match v with | .text t => !t.isEmpty | _ => false
  let isUInt (v : Value) : Bool := match v with | .uint _ => true | _ => false
  let isTextArray (v : Value) : Bool := match v with | .array xs => xs.all isText | _ => false
  let member (m : Value) (k : String) (ok : Value → Bool) : Bool :=
    match mapGet m k with | none => true | some v => ok v
  -- core -L (0.8.4.14, §5.2 *How deep member types goes*): a `params` whose `content_hash` is
  -- under a format this peer does not run is WELL-TYPED here (its hash decodes); it cannot be
  -- bound, and is refused after every member has typed, `400 unsupported_content_hash_format`
  -- (`paramsUnrunFormat`, asked by the caller). Malformed wins: a hash that does not decode, or
  -- a run format at the wrong width, is still `invalid_request` here. BEFORE (until 2026-12-10):
  -- an unrun format failed this test, `400 invalid_request`.
  let isBoundEntity (v : Value) : Bool :=
    match v with
    | .map _ => (match wireEntityE v with
                 | .ok _ => true
                 | .error .unsupportedHashFormat => true
                 | .error _ => false)
    | _ => false
  let isResourceTarget (v : Value) : Bool :=
    match v with
    | .map _ => (match mapGet v "targets" with
                 | some t@(.array (_ :: _)) => isTextArray t   -- D-11: at least one entry
                 | _ => false)
                && member v "exclude" isTextArray
    | _ => false
  let isBounds (v : Value) : Bool :=
    match v with
    | .map _ => ["ttl", "budget", "cascade_depth", "chain_depth"].all (member v · isUInt)
                && ["chain_id", "parent_chain_id"].all (member v · isText)
                && member v "visited" isTextArray
    | _ => false
  let isDelivery (v : Value) : Bool :=
    match v with
    | .map _ => (match mapGet v "uri" with | some (.text _) => true | _ => false)
                && member v "operation" isText
    | _ => false
  ["request_id", "uri", "operation", "params"].all (fun k => (field exec k).isSome)
    && ["request_id", "uri", "operation", "audience"].all (is · isText)
    && is "request_id" isNonEmptyText   -- D-11: "any non-empty string"
    -- -41-B G4 (DRAFT 6): `author` and `capability` are `system/hash`, judged at member
    -- types by whether they DECODE (§4.11's row: a truncated varint, an empty digest). An
    -- unrun format decodes and is G4's named 400 later. BEFORE (until 2026-12-01):
    -- bytes-ness only, so `h'02'` reached the lookup (401 / 403).
    -- core -C Am. 9 row 66: `deliver_token` is a member §3.2 DECLARES (system/hash, its meaning
    -- an extension's; since 0.8.4.11, -E), so it is typed like `author`: a mistyped one is 400
    -- invalid_request here, ahead of the signature. §5.2's "MUST NOT refuse an extension's
    -- member" is about members §3.2 does NOT declare. BEFORE (until 2026-12-21): untyped (D-9,
    -- F126's note), the reading from before it joined §3.2. PLANT P-D9: drop "deliver_token".
    && ["author", "capability", "deliver_token"].all (is · fun v => match v with
         | .bytes b => classifyHash b != .malformed
         | _ => false)
    && is "expires_at" isUInt
    && is "params" isBoundEntity
    && is "resource" isResourceTarget
    && is "bounds" isBounds
    && is "deliver_to" isDelivery

/-- Core -L (0.8.4.14, §5.2 member types, §3.2's `params` row, §4.7 step 1a): asked only of an
EXECUTE that `executeFieldsTyped` accepted — is its `params`' `content_hash` under a format this
peer does not run (its OWN set, `wireHashForm`; never one a session advertised)? Then it is
`400 unsupported_content_hash_format`, at member types, and never "a hash that does not bind". -/
def paramsUnrunFormat (exec : Entity) : Bool :=
  match field exec "params" with
  | some v@(.map _) => (match wireEntityE v with
                        | .error .unsupportedHashFormat => true
                        | _ => false)
  | _ => false

/-- §4.2a / §1.4: is `uri` a CONNECTION PATH, in any spelling — `system/protocol/connect`,
`/{peer}/system/protocol/connect`, `entity://{peer}/system/protocol/connect`? This is the
SENDER's test, so it names no local peer: the path it sends to is the remote's. -/
def isConnectionUri (uri : String) : Bool :=
  let u := if uri.startsWith "entity://" then "/" ++ (uri.drop "entity://".length).toString else uri
  let tail := "system/protocol/connect"
  u == tail || (match u.splitOn "/" with
    | "" :: _peer :: rest => "/".intercalate rest == tail
    | _ => false)

/-- The members that bind a request to an AUTHOR (amendment DRAFT 3, D-13 with D-6): a connect
EXECUTE carries none of them — a connect operation has no author and no signature, so on one
they are claims nobody signed. -/
def connectAuthoringMembers : List String := ["author", "capability", "audience", "expires_at"]

/-- **The sender's halves of amendment DRAFT 2, as ONE test at the one send point.**
- **D-8 (F150)**: *"a sender MUST NOT write the empty string as a `request_id`"* — an EXECUTE
  whose `request_id` is not a NON-EMPTY text string is never written. (A RESPONSE to a frame
  that read no `request_id` carries `""`: that is the refusal's half, and not judged here.)
- **D-6 (F137), widened by DRAFT 3's D-13 (F155 a)**: *"a connect EXECUTE is **sent** with none
  of `author`, `capability`, `audience` and `expires_at`"* (§4.2a) — an EXECUTE on a connection
  path carrying any of them (`connectAuthoringMembers`) is never written.
`Transport.writeFramed` asks it of every envelope, and every frame this peer writes goes
through `writeFramed`. So neither can happen by a slip in a builder — the general execute
path included: the builder that slips is refused at the wire. -/
def sendable (env : Envelope) : Bool :=
  if env.root.typ != "system/protocol/execute" then true
  else
    let ridOk := match field env.root "request_id" with
      | some (.text r) => !r.isEmpty
      | _ => false
    let connectBare := match field env.root "uri" with
      | some (.text u) => !isConnectionUri u
          || connectAuthoringMembers.all (fun k => (field env.root k).isNone)
      | _ => true
    ridOk && connectBare


/-- EXECUTE builder (§3.2) — the §6.13(b) handler outbound seam.

`capability` is OPTIONAL because §1.4's PD-2 AMBIENT arm carries no credential at all:
the sub-dispatch is authorized by the executing handler's own grant and there is
nothing to name. An empty `ByteArray` would NOT do — that is a present field holding a
hash that resolves to nothing, which §5.2 reads as an unresolvable capability rather
than as its absence. -/
def makeExecute (requestId uri operation : String) (params : Entity)
    (author : ByteArray) (capability : Option ByteArray) (resource : Option Value := none)
    (audience : Option String := none) : Entity :=
  make "system/protocol/execute"
    (.map ([(.text "request_id", .text requestId),
            (.text "uri", .text uri),
            (.text "operation", .text operation),
            (.text "params", toCbor params),
            (.text "author", .bytes author)]
           ++ (match capability with | some c => [(.text "capability", .bytes c)] | none => [])
           ++ (match resource with | some r => [(.text "resource", r)] | none => [])
           -- §3.2 (0.8.3.26): `audience`, the peer the request is for, required with author
           ++ (match audience with | some a => [(.text "audience", .text a)] | none => [])))

end EntityCore.Wire
