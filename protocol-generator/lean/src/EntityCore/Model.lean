/-
  Entity model — the materialized {type, data, content_hash} form (V7 §1.1, §3.4)
  and the protocol envelope (§3.1). Sits directly on the S2 codec `Value`:
  `hash` is `ContentHash.contentHash 0 type data` (varint(0x00) ‖ SHA-256(ECF
  {type,data})), computed over the FFI boundary.

  Spec-first note (matches the cohort): an entity's content_hash covers only
  {type, data} (§1.1); the wire form additionally carries `content_hash` as a
  field so entities are self-describing (§3.1). We keep the two forms distinct —
  `make` never sees a carried content_hash; it recomputes from {type, data} and
  trusts our hash, not the wire bytes (§5.2 validate-before-trust, §1.8 fidelity).

  These field accessors are PURE/total over `Value` — they are the substrate the
  pure verdict core (Capability) consumes, so nothing here may be `@[extern]`.
-/
import EntityCore.Codec.Value
import EntityCore.ContentHash

namespace EntityCore.Model

open EntityCore (Value)

/-- ByteArray structural equality (compares the underlying `Array UInt8`). Used
for content-hash / target / signer / parent byte-string comparisons. -/
def baEq (a b : ByteArray) : Bool := a.data == b.data

/-- A materialized entity. `hash` is the 33-byte content_hash
(format byte 0x00 ‖ 32-byte SHA-256 digest). -/
structure Entity where
  typ : String
  data : Value
  hash : ByteArray
  deriving Inhabited

/-- Construct an entity, computing its content_hash under the ecfv1-sha256 floor
(format_code 0). -/
def make (typ : String) (data : Value) : Entity :=
  { typ, data, hash := EntityCore.ContentHash.contentHash 0 typ data }

-- ── CBOR field helpers (data is a Map keyed by text strings) ─────────────────

/-- Look up a text-keyed entry in a `Value.map`. -/
def mapGet (v : Value) (key : String) : Option Value :=
  match v with
  | .map kvs => (kvs.find? (fun kv => match kv.1 with | .text t => t == key | _ => false)).map (·.2)
  | _ => none

def field (e : Entity) (key : String) : Option Value := mapGet e.data key

def textField (e : Entity) (key : String) : Option String :=
  match field e key with | some (.text s) => some s | _ => none

def bytesField (e : Entity) (key : String) : Option ByteArray :=
  match field e key with | some (.bytes b) => some b | _ => none

def uintField (e : Entity) (key : String) : Option UInt64 :=
  match field e key with | some (.uint n) => some n | _ => none

/-- Lowercase hex of a byte string (revocation-marker path segment, §5.1). -/
def hex (b : ByteArray) : String :=
  let digit (n : Nat) : Char :=
    if n < 10 then Char.ofNat (48 + n) else Char.ofNat (97 + n - 10)
  b.data.foldl (fun acc byte =>
    let v := byte.toNat
    (acc.push (digit (v / 16))).push (digit (v % 16))) ""

-- ── wire form: entity carries its content_hash (§3.1) ────────────────────────

/-- Serialize an entity to its wire `Value` (carries `content_hash`). -/
def toCbor (e : Entity) : Value :=
  .map [(.text "type", .text e.typ), (.text "data", e.data), (.text "content_hash", .bytes e.hash)]

/-- Why a wire entity or envelope was refused at the decode boundary. The CODE a
caller sees is selected from this, because "the frame obligation belongs to the
class; the CODE belongs to the cause [MUST]" (§4.11, 0.8.2.25) — a single code for
the whole class answers an honest caller under the wrong reason and sends them to
the wrong layer. -/
inductive EnvelopeRefusal where
  /-- §1.8 / §5.2a RESOLUTION INTEGRITY: an `included` entry filed under a key that
  is not its own `content_hash`, or an entity whose carried `content_hash` does not
  bind. §5.2a pins this to `400 hash_mismatch` [MUST] and rules `400
  non_canonical_ecf` NON-CONFORMANT here (0.8.2.24 N4/N5, 0.8.2.25 N16): the
  encoding is perfectly CANONICAL and carries no tag — what is false is the CLAIM
  THE KEY (or the carried hash) MAKES. The code selects the caller's remedy, so a
  code merely in the right family is still wrong. -/
  | hashMismatch
  /-- Bytes that never become an Envelope: a shape violation in the envelope or
  entity wrapper. §4.11's framing arm — `400 invalid_request`. -/
  | malformed
  /-- §1.2 (0.8.3.8/.12): a carried `content_hash` whose FORMAT CODE — a well-formed
  varint — names an algorithm this peer does not compute (a Reserved code, or any
  code other than `0x00`, the only one recomputed here). "What is emitted and refused
  is a CODE in an address", so this is `400 unsupported_content_hash_format`, decided
  BEFORE the recompute: nothing was mis-hashed. It read `hash_mismatch` until
  2026-10-01 (R-e of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13). -/
  | unsupportedHashFormat
  deriving Repr, Inhabited, BEq

def ofCborE (v : Value) : Except EnvelopeRefusal Entity :=
  match mapGet v "type", mapGet v "data" with
  | some (.text typ), some d =>
      let e := make typ d
      match mapGet v "content_hash" with
      -- §1.8 fidelity is the SAME RESOLUTION-INTEGRITY CAUSE as a mis-keyed
      -- `included` entry, one level in: canonical encoding, no tag, and the false
      -- thing is the hash claim.
      --
      -- The format is a VARINT (§1.2), so it is decoded with the codec, never read as
      -- a first byte: a MALFORMED prefix keeps its old answer (the carried hash cannot
      -- bind), and only a well-formed code other than 0x00 is "a code we do not run".
      | some (.bytes h) =>
        match EntityCore.Codec.Varint.varintDecode h with
        | some (code, _) =>
          if code != 0x00 then .error .unsupportedHashFormat
          else if baEq h e.hash then .ok e else .error .hashMismatch
        | none => if baEq h e.hash then .ok e else .error .hashMismatch
      | _ => .ok e
  | _, _ => .error .malformed

/-- Parse a wire entity, recomputing the hash from {type,data} and validating it
against the carried `content_hash` (§1.8 fidelity); we trust our hash, not the wire
bytes (§5.2). `none` on a malformed or mismatched entity — use `ofCborE` wherever
the CAUSE has to reach a caller. -/
def ofCbor (v : Value) : Option Entity :=
  match ofCborE v with | .ok e => some e | .error _ => none

-- ── envelope (§3.1) ──────────────────────────────────────────────────────────

/-- The protocol envelope: a root entity plus an `included` map keyed by each
entity's content_hash bytes (§3.1). -/
structure Envelope where
  root : Entity
  included : List (ByteArray × Entity)
  deriving Inhabited

/-- Resolve an included entity by its content_hash key. -/
def includedGet (env : Envelope) (h : ByteArray) : Option Entity :=
  (env.included.find? (fun ke => baEq ke.1 h)).map (·.2)

/-- Serialize an envelope to its wire `Value` (§3.1: `included` keyed by hash).

Carried-request DRAFT 7 (F121, F122): `included` is written ONLY when it has entries.
`{root}` and `{root, included: {}}` are two envelopes with one name, so a receiver refuses
the second, and this encoder — the one every send path goes through (requests, responses,
session operations, the responder's first frame, outbound dispatch) — never writes it.
A key repeated in the list is written once (`included` is a map). -/
def envelopeToCbor (env : Envelope) : Value :=
  let inc := env.included.foldl (fun (acc : List (ByteArray × Entity)) ke =>
    if acc.any (fun x => baEq x.1 ke.1) then acc else acc ++ [ke]) []
  .map ((.text "root", toCbor env.root) ::
        (if inc.isEmpty then []
         else [(.text "included", .map (inc.map (fun ke => (.bytes ke.1, toCbor ke.2))))]))

/-- The DRAFT 7 width rule (§6.3 `put` step 1, §1.2) on one `system/hash` at the wire
wrapper: a length is checked only against a code this peer runs.
- does not decode (empty, a truncated varint, a NON-MINIMAL varint such as `0x80 0x00`,
  or a format code with an EMPTY digest) → `malformed` (`400 invalid_request`);
- a code this peer does not run (anything but `0x00`, reserved or unallocated), whatever
  its length → `unsupportedHashFormat` (`400 unsupported_content_hash_format`);
- `0x00` with a digest that is not 32 bytes → `malformed` (`400 invalid_request`). -/
def wireHashForm (h : ByteArray) : Except EnvelopeRefusal Unit :=
  match EntityCore.Codec.Varint.varintDecode h with
  | none => .error .malformed
  | some (code, n) =>
    if h.size ≤ n then .error .malformed
    else if code != 0x00 then .error .unsupportedHashFormat
    else if h.size != n + 32 then .error .malformed
    else .ok ()

/-- -41-A Z1 (§1.2 as drafted): `ZERO_HASH`, the 33 bytes `0x00 ‖ 0x00×32`. It is never a
content hash, and it is recognized BY VALUE, before any test of the format code. No other
byte string is the zero hash (`h''`, `h'00'`, a shorter or longer run of zeros, an all-zero
digest under another code are each judged as any other `system/hash` at their site). -/
def zeroHash : ByteArray := ByteArray.mk (Array.replicate 33 0)

/-- How a `system/hash` reads at a site that RESOLVES or CONDITIONS on it (-41-A Z1/Z2,
-41-B G4, -41-C G9/G10/G11), in the one order those drafts share:
1. `zero` — it is `ZERO_HASH` (Z1: by value, before the format test);
2. `malformed` — it does not decode: a truncated or non-minimal varint, or a code with an
   EMPTY digest (`h'02'`). Malformed wins over the format test (§4.11, G9);
3. `unrun` — it decodes under a format code this peer does not run (anything but `0x00`,
   SHA-256, the only one computed here), whatever its length (§1.2);
4. `wrongWidth` — `0x00` with a digest that is not 32 bytes;
5. `ok` — a well-formed hash under a format this peer runs. -/
inductive HashClass | zero | malformed | unrun | wrongWidth | ok
  deriving BEq, Repr, Inhabited

def classifyHash (h : ByteArray) : HashClass :=
  if baEq h zeroHash then .zero
  else match EntityCore.Codec.Varint.varintDecode h with
  | none => .malformed
  | some (code, n) =>
    if h.size ≤ n then .malformed
    else if code != 0x00 then .unrun
    else if h.size != n + 32 then .wrongWidth
    else .ok

/-- The text keys of a wire map, in order; `none` when any key is not a TEXT string
(keys are matched on their encoded bytes: a byte string or an integer spelling `root`
is not `root`). -/
def wireTextKeys (kvs : List (Value × Value)) : Option (List String) :=
  kvs.foldr (fun kv acc => match kv.1, acc with
    | .text k, some r => some (k :: r)
    | _, _ => none) (some [])

/-- One entity map DIRECTLY in the wire wrapper (the root, or an `included` value) holds
exactly `{type, data, content_hash}` (F121). A key count and name test on the map head,
never applied to anything inside `data`. -/
def wireEntityShape (v : Value) : Bool :=
  match v with
  | .map kvs =>
    kvs.length == 3 && (match wireTextKeys kvs with
      | some ks => ks.contains "type" && ks.contains "data" && ks.contains "content_hash"
      | none => false)
  | _ => false

/-- One wire entity after its shape check: §6.3 `put` step 1's `core/entity` test (a
NON-EMPTY text `type`, `data`, a byte-string `content_hash`; F119: no `content_hash` is
`invalid_request`, never computed for the sender and never run), the width rule on its
`content_hash`, then binding (`hash_mismatch` when the carried hash is not the one
recomputed over `{type, data}`). -/
def wireEntityE (v : Value) : Except EnvelopeRefusal Entity := do
  let typ ← match mapGet v "type" with
    | some (.text t) => if t.isEmpty then .error .malformed else .ok t
    | _ => .error .malformed
  let d ← match mapGet v "data" with
    | some d => .ok d
    | none => .error .malformed
  let h ← match mapGet v "content_hash" with
    | some (.bytes h) => .ok h
    | _ => .error .malformed
  wireHashForm h
  let e := make typ d
  if baEq h e.hash then .ok e else .error .hashMismatch

/-- The entity test ALONE on one wire entity map (§6.3 `put` step 1's `core/entity`; F119):
a NON-EMPTY text `type`, a `data`, a byte-string `content_hash`. No hash is read. -/
def wireEntityTest (v : Value) : Bool :=
  (match mapGet v "type" with | some (.text t) => !t.isEmpty | _ => false)
    && (mapGet v "data").isSome
    && (match mapGet v "content_hash" with | some (.bytes _) => true | _ => false)

/-- The carried `content_hash` of a wire entity map (empty when it is not a byte string —
unreachable past `wireEntityTest`), and the bytes of an `included` key (likewise past the
closed-wrapper test). -/
def wireCarriedHash (v : Value) : ByteArray :=
  match mapGet v "content_hash" with | some (.bytes h) => h | _ => ByteArray.empty
def wireKeyBytes (k : Value) : ByteArray :=
  match k with | .bytes h => h | _ => ByteArray.empty

/-- The entity a wire map materializes as (`make` over `{type, data}`), past the entity test. -/
def wireEntityOf (v : Value) : Entity :=
  match mapGet v "type", mapGet v "data" with
  | some (.text t), some d => make t d
  | _, _ => default

def wireFormMalformed (h : ByteArray) : Bool :=
  match wireHashForm h with | .error .malformed => true | _ => false
def wireFormUnsupported (h : ByteArray) : Bool :=
  match wireHashForm h with | .error .unsupportedHashFormat => true | _ => false

/-- **Amendment DRAFT 2, D-4 (F134) — the receive boundary's causes, CAUSE-MAJOR.** After the
closed wrapper (which `envelopeOfCborE` judges whole, first), the first failing CAUSE is
answered, each cause judged over EVERY entity or hash before the next is asked:

  entity test over every entity → hash format over every hash → root binding →
  `included` bindings (an entry's own `content_hash`, then its key)

so the answer never depends on the order the `included` entries are read in — a not-entity
entry and a mis-keyed entry together are `malformed` (`400 invalid_request`) however their
keys sort. Until DRAFT 2 the entries were judged ENTRY-major, in a `foldrM` over the map, so
a frame carrying both answered `hash_mismatch` or `invalid_request` by key order (measured:
`session_amend_d4_cause_major`). Within the hash-format cause, a hash that does not decode
or has the wrong width (`malformed`) is ranked before a format this peer does not run
(`unsupportedHashFormat`) — the ranking is fixed, never by position (logged as an
ambiguity: the text names one cause, "hash format", and two codes).

Every cause is an `all`/`any` over the entries, which is what makes the verdict a function
of the entry SET: `boundaryCause_perm` (proofs/EntityCoreProofs/BoundaryProofs.lean) proves
it is invariant under every permutation of `included`. -/
def boundaryCause (rootV : Value) (inc : List (Value × Value)) : Option EnvelopeRefusal :=
  let anyHash (p : ByteArray → Bool) : Bool :=
    p (wireCarriedHash rootV) || inc.any (fun kv => p (wireKeyBytes kv.1) || p (wireCarriedHash kv.2))
  if !(wireEntityTest rootV && inc.all (fun kv => wireEntityTest kv.2)) then some .malformed
  else if anyHash wireFormMalformed then some .malformed
  else if anyHash wireFormUnsupported then some .unsupportedHashFormat
  else if !baEq (wireCarriedHash rootV) (wireEntityOf rootV).hash then some .hashMismatch
  else if !(inc.all (fun kv => baEq (wireCarriedHash kv.2) (wireEntityOf kv.2).hash)) then some .hashMismatch
  else if !(inc.all (fun kv => baEq (wireKeyBytes kv.1) (wireEntityOf kv.2).hash)) then some .hashMismatch
  else none

/-- The receive boundary's envelope parse (§3.1, §3.3, §6.3 `put` step 1, §1.8 item 1 — folded at 0.8.3.27 from carried-request DRAFT 7 §3.1, §3a, §6.3
`put` step 1). Every refusal here is made before admission, and its response names NO
`request`: each is something anyone on the path can make from an honest request. In
order:

1. **The wire wrapper is closed (F121).** The envelope map's keys are exactly `{root}` or
   `{root, included}`; `included`, when present, is a map with at least one entry, every
   key a byte string; every entity map directly in the envelope holds exactly
   `{type, data, content_hash}`. → `malformed` (`400 invalid_request`).
2. **`boundaryCause`** (amendment DRAFT 2, D-4): the entity test over every entity, the width
   rule over every hash, then binding — the root's, then each entry's `content_hash` and key
   → `hashMismatch` (`400 hash_mismatch`). Cause-major, never entry-major.

Only an envelope that passes all of it is named (`envelopeName`). -/
def envelopeOfCborE (v : Value) : Except EnvelopeRefusal Envelope := do
  let kvs ← match v with
    | .map kvs => .ok kvs
    | _ => .error .malformed
  let keys ← match wireTextKeys kvs with
    | some ks => .ok ks
    | none => .error .malformed
  if !(keys.all (fun k => k == "root" || k == "included")) || !(keys.contains "root") then
    .error .malformed
  let rootV ← match mapGet v "root" with
    | some r => .ok r
    | none => .error .malformed
  let incKvs ← match mapGet v "included" with
    | none => .ok []
    | some (.map []) => .error .malformed          -- DRAFT 7: `included: {}` is refused
    | some (.map ikvs) => .ok ikvs
    | some _ => .error .malformed
  if !(wireEntityShape rootV) then .error .malformed
  if !(incKvs.all (fun kv => (match kv.1 with | .bytes _ => true | _ => false) && wireEntityShape kv.2)) then
    .error .malformed
  if let some cause := boundaryCause rootV incKvs then .error cause
  .ok { root := wireEntityOf rootV,
        included := incKvs.map (fun kv => (wireKeyBytes kv.1, wireEntityOf kv.2)) }

/-- ECF §1.3's order on byte-string map keys: by ENCODED key length first, then bytewise
on the encoded bytes. -/
def ecfKeyLt (a b : ByteArray) : Bool :=
  let ea := EntityCore.Codec.encode (.bytes a)
  let eb := EntityCore.Codec.encode (.bytes b)
  if ea.size != eb.size then ea.size < eb.size
  else Id.run do
    for i in [0:ea.size] do
      if ea[i]! != eb[i]! then return ea[i]! < eb[i]!
    return false

/-- §3.3 (ENTITY-CBOR-ENCODING §5.3; folded from carried-request DRAFT 6/7 §3a): the envelope's NAME, carried as `request` by every
response to it that has one, and matched by the caller.

    name = 0x00 ‖ SHA-256( ECF( [ root.content_hash, k_1, …, k_n ] ) )

an ECF definite-length array of byte strings: the root's `content_hash`, then every
`included` key in ECF §1.3 order (encoded length first, then bytewise). It reuses the
hashes the envelope carries — one SHA-256 over a few dozen bytes per entity, never a
second pass over content. A responder computes it only over an envelope
`envelopeOfCborE` accepted, where every listed hash binds and the wrapper carries nothing
else: then one name is one envelope. ONE function, used by the caller (over the envelope
it wrote) and the responder (over the envelope it judged). This is its preimage. -/
def envelopeNamePreimage (env : Envelope) : ByteArray :=
  let keys := env.included.foldl (fun (acc : List ByteArray) ke =>
    if acc.any (fun x => baEq x ke.1) then acc else acc ++ [ke.1]) []
  let sorted := (keys.toArray.qsort ecfKeyLt).toList
  EntityCore.Codec.encode (.array ((env.root.hash :: sorted).map Value.bytes))

/-- The name itself: `0x00 ‖ SHA-256(envelopeNamePreimage env)`. -/
def envelopeName (env : Envelope) : ByteArray :=
  (ByteArray.mk #[0x00]) ++ EntityCore.Crypto.sha256 (envelopeNamePreimage env)

/-- The pre-0.8.2.24 shape, kept for callers with no error channel to consume a
cause. Every REFUSING call site should take `envelopeOfCborE` instead — a caller
that discards the cause cannot answer the code §4.11 assigns it. -/
def envelopeOfCbor (v : Value) : Option Envelope :=
  match envelopeOfCborE v with | .ok e => some e | .error _ => none

end EntityCore.Model
