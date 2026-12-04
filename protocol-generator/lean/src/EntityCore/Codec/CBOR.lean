/-
  Canonical ECF (Entity Canonical Form) CBOR encode / decode.

  The hand-rolled canonical layer (A-005, the cohort's 9th confirmation): a
  faithful ECF codec OWNS the canonical guarantees —

    * map keys sorted by ENCODED length then lexicographically over the encoded
      key bytes (§4.1 Rule 2);
    * minimal integer head form (Rule 1), full UInt64 / -2^64 range (no Int clamp);
    * shortest-form float ladder (Rule 4 / 4a) — `EntityCore.Codec.Float`, bit-level;
    * definite lengths only (Rule 3); indefinite heads rejected on decode;
    * recursive major-type-6 (tag) rejection on decode (§6.3 Option B);
    * canonical key order + duplicate-key rejection enforced on decode;
    * decode is THREE passes (R-x, 0.8.3.23): well-formedness ("does it decode as
      CBOR?" → `invalid_request`), the strict member tests, then re-encode-and-compare
      (ECF §10.3) — so every non-canonical member, anywhere in the frame, is the
      `non_canonical_ecf` class (`CodecError.isNonCanonical`).

  PROVE-VS-RUN CUT (S1 stance-1): `encode` (`buildValue`) is TOTAL and structurally
  recursive — it is the running encoder AND the T2/T3 proof surface. The decoder is
  `partial` for now (Track A floor); a kernel-reducible decode for the T1 round-trip
  is a Track-B refinement attempted in the proofs phase (time-boxed per the stance).
-/
import EntityCore.Codec.Value
import EntityCore.Codec.Error
import EntityCore.Codec.Float

namespace EntityCore.Codec

open EntityCore (Value CodecError)
open EntityCore.Codec.Float (be16 be32 be64 encodeFloatShortest decodeFloat16 decodeFloat32 decodeFloat64)

-- ── Canonical key ordering (length-then-lex over encoded key bytes) ──────────

/-- Lexicographic compare of two byte arrays from index `i`. Total (recurses
toward the shorter length). -/
def lexCmp (a b : ByteArray) (i : Nat) : Ordering :=
  if i ≥ a.size then (if i ≥ b.size then .eq else .lt)
  else if i ≥ b.size then .gt
  else if (a[i]!).toNat < (b[i]!).toNat then .lt
  else if (a[i]!).toNat > (b[i]!).toNat then .gt
  else lexCmp a b (i + 1)
termination_by a.size - i
decreasing_by simp_wf; omega

/-- Canonical key order: by encoded length, then bytewise lexicographic. -/
def keyCmp (a b : ByteArray) : Ordering :=
  if a.size < b.size then .lt
  else if a.size > b.size then .gt
  else lexCmp a b 0

/-- `a ≤ b` under canonical key order. -/
def keyLe (a b : ByteArray) : Bool :=
  match keyCmp a b with | .gt => false | _ => true

-- ── Encoded-pair sort (insertion sort — maps are small) ──────────────────────

def insertPair (p : ByteArray × ByteArray)
    : List (ByteArray × ByteArray) → List (ByteArray × ByteArray)
  | [] => [p]
  | q :: qs => if keyLe p.1 q.1 then p :: q :: qs else q :: insertPair p qs

def sortPairs : List (ByteArray × ByteArray) → List (ByteArray × ByteArray)
  | [] => []
  | p :: ps => insertPair p (sortPairs ps)

def concatPairs : List (ByteArray × ByteArray) → ByteArray
  | [] => ByteArray.empty
  | (k, v) :: rest => k ++ v ++ concatPairs rest

-- ── CBOR head (major type + minimal-length argument, Rule 1) ─────────────────

def buildHead (major : UInt8) (arg : UInt64) : ByteArray :=
  let mt : UInt8 := major <<< 5
  if arg < 24 then ByteArray.mk #[mt ||| arg.toUInt8]
  else if arg ≤ 0xFF then ByteArray.mk #[mt ||| 24, arg.toUInt8]
  else if arg ≤ 0xFFFF then ByteArray.mk #[mt ||| 25] ++ be16 arg.toUInt16
  else if arg ≤ 0xFFFFFFFF then ByteArray.mk #[mt ||| 26] ++ be32 arg.toUInt32
  else ByteArray.mk #[mt ||| 27] ++ be64 arg

-- ── Encode (total, pure; canonical by construction) ──────────────────────────

mutual
  /-- Canonically ECF-encode a `Value`. Total — the model only represents
  canonical-encodable shapes, so encode never fails. -/
  def buildValue : Value → ByteArray
    | .uint n => buildHead 0 n
    | .nint a => buildHead 1 a
    | .bytes b => buildHead 2 (UInt64.ofNat b.size) ++ b
    | .text s =>
        let enc := s.toUTF8
        buildHead 3 (UInt64.ofNat enc.size) ++ enc
    | .array xs => buildHead 4 (UInt64.ofNat xs.length) ++ buildArray xs
    | .map kvs =>
        buildHead 5 (UInt64.ofNat kvs.length) ++ concatPairs (sortPairs (encodePairs kvs))
    | .float d => encodeFloatShortest d
    | .bool b => ByteArray.mk #[if b then (0xF5 : UInt8) else 0xF4]
    | .null => ByteArray.mk #[0xF6]

  def buildArray : List Value → ByteArray
    | [] => ByteArray.empty
    | v :: vs => buildValue v ++ buildArray vs

  def encodePairs : List (Value × Value) → List (ByteArray × ByteArray)
    | [] => []
    | (k, v) :: rest => (buildValue k, buildValue v) :: encodePairs rest
end

/-- The public canonical encoder. -/
def encode (v : Value) : ByteArray := buildValue v

-- ── The received-nesting-depth bound (P-7 of the post-0.8.3.23 proposal) ─────

/-- THE bound on the nesting depth of a received frame (proposal P-7, §4.10(d) as
drafted; ECF §10.2's "64 levels"). Declared ONCE, here, and read by EVERY walk of
received bytes — the well-formedness pass (`liberalItem`, which is also the salvage
walk) and the strict pass (`decodeItem`); the re-encode compare and every later walk
read a `Value` those two already bounded. Each array, map and tag head is one level and
the frame's outermost item is depth 1, so `0x81`×64 `0x00` is admitted and `0x81`×65
`0x00` is refused `400 invalid_request` (a pre-admission refusal, §4.11).

WHY A MUST AND NOT A DECODER NICETY (probe, 2026-10-03, the UNCHANGED peer): both
walks recursed once per level with the depth chosen by the sender, and a 1 000 001-byte
frame (`0x81`×1 000 000 `0x00`) aborted the whole HOST process — "Stack overflow
detected", exit 134 — before authentication, on a fresh connection. A 20 000-deep frame
survived; that is a property of the default thread stack, not a bound. -/
def maxNestingDepth : Nat := 64

-- ── Decode (partial; canonical-form-enforcing; recursive tag rejection) ──────

/-- Read `n` big-endian bytes as a `UInt64` (n ≤ 8). -/
def readBE (n : Nat) (bs : ByteArray) (pos : Nat) : Option (UInt64 × Nat) :=
  if pos + n ≤ bs.size then
    some ((List.range n).foldl
      (fun acc i => (acc <<< 8) ||| (bs[pos + i]!).toUInt64) (0 : UInt64), pos + n)
  else none

/-- Read a CBOR head argument, enforcing MINIMAL encoding (Rule 1) and rejecting
indefinite (31) + reserved (28..30). -/
def readArg (ai : UInt8) (bs : ByteArray) (pos : Nat) : Except CodecError (UInt64 × Nat) :=
  let n := ai.toNat
  if n < 24 then .ok (ai.toUInt64, pos)
  else if n == 24 then
    match readBE 1 bs pos with
    | none => .error (.truncated "head: 1-byte arg")
    | some (v, p) => if v < 24 then .error (.nonCanonical "non-minimal 1-byte arg") else .ok (v, p)
  else if n == 25 then
    match readBE 2 bs pos with
    | none => .error (.truncated "head: 2-byte arg")
    | some (v, p) => if v ≤ 0xFF then .error (.nonCanonical "non-minimal 2-byte arg") else .ok (v, p)
  else if n == 26 then
    match readBE 4 bs pos with
    | none => .error (.truncated "head: 4-byte arg")
    | some (v, p) => if v ≤ 0xFFFF then .error (.nonCanonical "non-minimal 4-byte arg") else .ok (v, p)
  else if n == 27 then
    match readBE 8 bs pos with
    | none => .error (.truncated "head: 8-byte arg")
    | some (v, p) => if v ≤ 0xFFFFFFFF then .error (.nonCanonical "non-minimal 8-byte arg") else .ok (v, p)
  else if n == 31 then .error (.nonCanonical "indefinite-length head forbidden in ECF")
  else .error (.nonCanonical s!"reserved additional-info {n}")

mutual
  /-- The STRICT pass: decode one item, refusing every non-canonical member it meets
  (a non-minimal head, an indefinite length, a tag, keys out of order or duplicated, a
  non-shortest float, a simple value ECF has no value for). Run by `decode` only AFTER
  the well-formedness pass, so an error here is always the non-canonical class. -/
  partial def decodeItem (bs : ByteArray) (pos : Nat) (depth : Nat := 0) : Except CodecError (Value × Nat) :=
    if pos < bs.size then
      let ib := bs[pos]!
      let major := (ib >>> 5).toNat
      let ai := ib &&& 0x1F
      match major with
      | 0 => do let (a, p) ← readArg ai bs (pos + 1); pure (.uint a, p)
      | 1 => do let (a, p) ← readArg ai bs (pos + 1); pure (.nint a, p)
      | 2 => do
          let (len, p) ← readArg ai bs (pos + 1)
          let k := len.toNat
          if p + k ≤ bs.size then pure (.bytes (bs.extract p (p + k)), p + k)
          else .error (.truncated "byte string payload")
      | 3 => do
          let (len, p) ← readArg ai bs (pos + 1)
          let k := len.toNat
          if p + k ≤ bs.size then
            match String.fromUTF8? (bs.extract p (p + k)) with
            | some s => pure (.text s, p + k)
            | none => .error (.badUtf8 "text: invalid UTF-8")
          else .error (.truncated "text string payload")
      | 4 => if depth + 1 > maxNestingDepth then .error (.tooDeep s!"nesting deeper than {maxNestingDepth}")
             else do let (len, p) ← readArg ai bs (pos + 1); decodeArray bs p len.toNat [] (depth + 1)
      | 5 => if depth + 1 > maxNestingDepth then .error (.tooDeep s!"nesting deeper than {maxNestingDepth}")
             else do let (len, p) ← readArg ai bs (pos + 1); decodeMap bs p len.toNat [] none (depth + 1)
      | 6 => .error (.tagRejected s!"major-type-6 tag (ai={ai.toNat}) in the frame (§6.3, 0.8.3.23)")
      | 7 => decodeSimple ai bs (pos + 1)
      | _ => .error (.nonCanonical "impossible major type")
    else .error (.truncated "decode: unexpected end of input")

  partial def decodeArray (bs : ByteArray) (pos count : Nat) (acc : List Value) (depth : Nat)
      : Except CodecError (Value × Nat) :=
    match count with
    | 0 => pure (.array acc.reverse, pos)
    | k + 1 => do
        let (v, p) ← decodeItem bs pos depth
        decodeArray bs p k (v :: acc) depth

  partial def decodeMap (bs : ByteArray) (pos count : Nat) (acc : List (Value × Value))
      (prevKey : Option ByteArray) (depth : Nat) : Except CodecError (Value × Nat) :=
    match count with
    | 0 => pure (.map acc.reverse, pos)
    | k + 1 => do
        let (key, p1) ← decodeItem bs pos depth
        let (val, p2) ← decodeItem bs p1 depth
        let kb := buildValue key
        match prevKey with
        | none => decodeMap bs p2 k ((key, val) :: acc) (some kb) depth
        | some pb =>
            match keyCmp pb kb with
            | .lt => decodeMap bs p2 k ((key, val) :: acc) (some kb) depth
            | .eq => .error (.duplicateKey "map: duplicate key")
            | .gt => .error (.nonCanonical "map: keys not in canonical order")

  partial def decodeSimple (ai : UInt8) (bs : ByteArray) (pos : Nat)
      : Except CodecError (Value × Nat) :=
    match ai.toNat with
    | 20 => pure (.bool false, pos)
    | 21 => pure (.bool true, pos)
    | 22 => pure (.null, pos)
    | 23 => .error (.unsupported "undefined (0xF7) not used in ECF")
    | 25 =>
        match readBE 2 bs pos with
        | none => .error (.truncated "float16")
        | some (w, p) => pure (.float (decodeFloat16 w.toUInt16), p)
    | 26 =>
        match readBE 4 bs pos with
        | none => .error (.truncated "float32")
        | some (w, p) =>
            let d := decodeFloat32 w.toUInt32
            if encodeFloatShortest d == ByteArray.mk #[0xFA] ++ be32 w.toUInt32
            then pure (.float d, p) else .error (.nonCanonical "float32 not shortest")
    | 27 =>
        match readBE 8 bs pos with
        | none => .error (.truncated "float64")
        | some (w, p) =>
            let d := decodeFloat64 w
            if encodeFloatShortest d == ByteArray.mk #[0xFB] ++ be64 w
            then pure (.float d, p) else .error (.nonCanonical "float64 not shortest")
    | 24 => .error (.unsupported "simple value with 1-byte arg not in ECF")
    | n => .error (.unsupported s!"simple value ai={n} not in ECF")
end

-- ── The well-formedness pass (RFC 8949 §3, §5.3.1) ───────────────────────────
-- "Does it decode as CBOR?" is a different question from "is it canonical ECF?", and
-- §4.11 / §1.11 / ECF §9.2 answer them with different codes (0.8.2.27): bytes that do
-- not decode are `400 invalid_request`, bytes that decode and are not canonical are
-- `400 non_canonical_ecf`. A strict decoder that stops at the FIRST problem cannot draw
-- that line — a frame with a non-minimal integer near the front and a truncation at the
-- back is "does not decode", whatever it met first — so this pass reads EVERY
-- non-canonical member (any head width, indefinite lengths, tags, any key order,
-- duplicate keys, any float width, any well-formed simple value) and refuses only what
-- is not CBOR at all. Its result is also the SALVAGE value: tags are read through and
-- discarded, so a request_id survives a tag at any position.

/-- A head argument read LIBERALLY: any width, minimal or not. `none` = indefinite. -/
def readArgLiberal (ai : UInt8) (bs : ByteArray) (pos : Nat) : Except CodecError (Option UInt64 × Nat) :=
  let n := ai.toNat
  if n < 24 then .ok (some ai.toUInt64, pos)
  else if n ≤ 27 then
    match readBE (2 ^ (n - 24)) bs pos with
    | none => .error (.truncated "head argument")
    | some (v, p) => .ok (some v, p)
  else if n == 31 then .ok (none, pos)
  else .error (.malformed s!"reserved additional-info {n}")

/-- `k` payload bytes at `pos`, or truncated. -/
def liberalBytes (bs : ByteArray) (pos k : Nat) : Except CodecError (ByteArray × Nat) :=
  if pos + k ≤ bs.size then .ok (bs.extract pos (pos + k), pos + k)
  else .error (.truncated "string payload")

/-- A text string's payload, LIBERALLY (P-6 of the post-0.8.3.23 proposal, rev 1): invalid
UTF-8 is an RFC 8949 VALIDITY failure, not a well-formedness one — the item's head and
length were read and its payload is all there — so pass 1 does not refuse it; the strict
pass does, and it is the `non_canonical_ecf` class. Pass 1 returns such a payload as a
BYTE string, so the salvage never correlates by a `request_id` it could only mangle. -/
def liberalText (b : ByteArray) : Value :=
  match String.fromUTF8? b with
  | some s => .text s
  | none => .bytes b

mutual
  /-- One item, well-formedness only. -/
  partial def liberalItem (bs : ByteArray) (pos : Nat) (depth : Nat := 0) : Except CodecError (Value × Nat) := do
    if pos ≥ bs.size then throw (.truncated "decode: unexpected end of input")
    let ib := bs[pos]!
    let major := (ib >>> 5).toNat
    let ai := ib &&& 0x1F
    -- P-7: an array, map or tag head is one level, refused BEFORE its argument is read
    -- or anything under it is walked.
    if (major == 4 || major == 5 || major == 6) && depth + 1 > maxNestingDepth then
      throw (.tooDeep s!"nesting deeper than {maxNestingDepth}")
    if major == 7 then liberalSimple ai bs (pos + 1)
    else
      let (arg, p) ← readArgLiberal ai bs (pos + 1)
      match major, arg with
      | 0, some a => pure (.uint a, p)
      | 1, some a => pure (.nint a, p)
      | 2, some a => do let (b, q) ← liberalBytes bs p a.toNat; pure (.bytes b, q)
      | 2, none => do let (b, q) ← liberalChunks 2 bs p ByteArray.empty; pure (.bytes b, q)
      | 3, some a => do
          let (b, q) ← liberalBytes bs p a.toNat
          pure (liberalText b, q)
      | 3, none => do
          let (b, q) ← liberalChunks 3 bs p ByteArray.empty
          pure (liberalText b, q)
      | 4, n => liberalArray bs p (n.map (·.toNat)) [] (depth + 1)
      | 5, n => liberalMap bs p (n.map (·.toNat)) [] (depth + 1)
      | 6, some _ => liberalItem bs p (depth + 1)  -- read THROUGH the tag; the tag is discarded
      | _, _ => throw (.malformed "indefinite length on a major type that has none")

  /-- The chunks of an indefinite string: each a DEFINITE string of the same major type,
  up to the break. (A text chunk's UTF-8 is validity, not well-formedness — P-6; the
  indefinite length is non-ECF anyway, so such a frame is `non_canonical_ecf`.) -/
  partial def liberalChunks (major : Nat) (bs : ByteArray) (pos : Nat) (acc : ByteArray)
      : Except CodecError (ByteArray × Nat) := do
    if pos ≥ bs.size then throw (.truncated "indefinite string: no break")
    let ib := bs[pos]!
    if ib == 0xFF then return (acc, pos + 1)
    if (ib >>> 5).toNat != major then throw (.malformed "indefinite string: chunk of another type")
    match ← readArgLiberal (ib &&& 0x1F) bs (pos + 1) with
    | (none, _) => throw (.malformed "indefinite string: nested indefinite chunk")
    | (some k, p) =>
      let (b, q) ← liberalBytes bs p k.toNat
      liberalChunks major bs q (acc ++ b)

  partial def liberalArray (bs : ByteArray) (pos : Nat) (count : Option Nat) (acc : List Value)
      (depth : Nat) : Except CodecError (Value × Nat) := do
    match count with
    | some 0 => pure (.array acc.reverse, pos)
    | none =>
      if pos < bs.size && bs[pos]! == 0xFF then pure (.array acc.reverse, pos + 1)
      else
        let (v, p) ← liberalItem bs pos depth
        liberalArray bs p none (v :: acc) depth
    | some (k + 1) =>
        let (v, p) ← liberalItem bs pos depth
        liberalArray bs p (some k) (v :: acc) depth

  partial def liberalMap (bs : ByteArray) (pos : Nat) (count : Option Nat) (acc : List (Value × Value))
      (depth : Nat) : Except CodecError (Value × Nat) := do
    match count with
    | some 0 => pure (.map acc.reverse, pos)
    | none =>
      if pos < bs.size && bs[pos]! == 0xFF then pure (.map acc.reverse, pos + 1)
      else
        let (key, p1) ← liberalItem bs pos depth
        let (val, p2) ← liberalItem bs p1 depth
        liberalMap bs p2 none ((key, val) :: acc) depth
    | some (k + 1) =>
        let (key, p1) ← liberalItem bs pos depth
        let (val, p2) ← liberalItem bs p1 depth
        liberalMap bs p2 (some k) ((key, val) :: acc) depth

  /-- Major type 7. Every simple value is well-formed CBOR except a two-byte one below
  32 (RFC 8949 §3.3); ECF gives no value to `undefined` or an unassigned simple, so
  they read as `null` here and the strict pass refuses them as non-canonical. A break
  reaching this function is outside any indefinite item. -/
  partial def liberalSimple (ai : UInt8) (bs : ByteArray) (pos : Nat)
      : Except CodecError (Value × Nat) :=
    match ai.toNat with
    | 20 => pure (.bool false, pos)
    | 21 => pure (.bool true, pos)
    | 24 =>
        match readBE 1 bs pos with
        | none => .error (.truncated "simple value")
        | some (v, p) => if v < 32 then .error (.malformed "two-byte simple value below 32") else pure (.null, p)
    | 25 => match readBE 2 bs pos with
            | none => .error (.truncated "float16")
            | some (w, p) => pure (.float (decodeFloat16 w.toUInt16), p)
    | 26 => match readBE 4 bs pos with
            | none => .error (.truncated "float32")
            | some (w, p) => pure (.float (decodeFloat32 w.toUInt32), p)
    | 27 => match readBE 8 bs pos with
            | none => .error (.truncated "float64")
            | some (w, p) => pure (.float (decodeFloat64 w), p)
    | 31 => .error (.malformed "break outside an indefinite item")
    | n => if n ≥ 28 then .error (.malformed s!"reserved additional-info {n}") else pure (.null, pos)
end

/-- Pass 1 alone: does `bs` decode as ONE CBOR item with nothing after it? -/
def wellFormed (bs : ByteArray) : Except CodecError Value :=
  match liberalItem bs 0 with
  | .error e => .error e
  | .ok (v, p) =>
      if p == bs.size then .ok v
      else .error (.trailing s!"{bs.size - p} trailing byte(s)")

/-- Decode for the SALVAGE path: pass 1, with trailing bytes tolerated. Every
non-canonical member is read through — a tag at ANY position (the whole frame, the
envelope, an entity wrapper, `data`) is discarded and the item it wraps returned — so a
caller REJECTING the frame can still reach its `request_id` and answer §4.11's
correlated `400 non_canonical_ecf` rather than an uncorrelated one.

Used by ONE caller — `EntityCore.Wire.salvageRequestId`. Not a weakening of any
refusal: the frame is still rejected, the salvage result yields one string and is never
turned into an entity, stored, or forwarded, so §6.3's MUST NOT strip / preserve /
interpret all hold. Every ingestion route uses `decode`. -/
def decodeSalvage (bs : ByteArray) : Except CodecError Value :=
  match liberalItem bs 0 with
  | .error e => .error e
  | .ok (v, _) => .ok v

/-- Decode a single top-level value: THREE passes (R-x, 0.8.3.23).
1. well-formedness (`wellFormed`) — its errors are "does not decode";
2. the strict pass (`decodeItem`) — after (1) every error is the non-canonical class,
   and any that does not already say so is wrapped `.nonCanonical`;
3. RE-ENCODE AND COMPARE (ECF §10.3): the canonical encoding of the decoded value must
   be the received bytes. This catches what (2) does not test member by member — a NaN
   with a non-canonical payload or sign decoded as a float16 (Rule 4a), which the
   strict pass ADMITTED before 2026-10-02. -/
def decode (bs : ByteArray) : Except CodecError Value :=
  match wellFormed bs with
  | .error e => .error e
  | .ok _ =>
    match decodeItem bs 0 with
    | .error e => .error (if e.isNonCanonical || e.isTooDeep then e else .nonCanonical e.message)
    | .ok (v, p) =>
        if p != bs.size then .error (.nonCanonical "strict pass did not consume the item")
        else if (encode v).data == bs.data then .ok v
        else .error (.nonCanonical "re-encoding differs from the received bytes (ECF §10.3)")

end EntityCore.Codec
