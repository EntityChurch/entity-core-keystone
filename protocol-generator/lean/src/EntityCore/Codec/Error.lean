/- Codec error model. The pure codec returns `Except CodecError`; no exceptions,
no IO (the totality that makes the encoder a proof target). -/
namespace EntityCore

inductive CodecError where
  | truncated (msg : String)
  | nonCanonical (msg : String)      -- 400 non_canonical_ecf neighbourhood
  | tagRejected (msg : String)       -- §6.3 Option B
  | duplicateKey (msg : String)
  | unsupported (msg : String)
  | badUtf8 (msg : String)
  | trailing (msg : String)
  /-- Not well-formed CBOR (RFC 8949 §3, §5.3.1): a reserved additional-info value, a
  break outside an indefinite item, an indefinite string chunk of the wrong type, a
  two-byte simple value below 32. -/
  | malformed (msg : String)
  /-- P-7 (post-0.8.3.23 proposal; §4.10(d) as drafted): the frame nests deeper than
  `Codec.maxNestingDepth`. Well-formed, but the responder cannot act on it as a request:
  `400 invalid_request`, a pre-admission refusal (§4.11). NOT the non-canonical class. -/
  | tooDeep (msg : String)
  deriving Repr, Inhabited, BEq

def CodecError.message : CodecError → String
  | .truncated m | .nonCanonical m | .tagRejected m | .duplicateKey m
  | .unsupported m | .badUtf8 m | .trailing m | .malformed m | .tooDeep m => m

/-- THE PARTITION §4.11 / §1.11 / ECF §9.2 DRAW (0.8.2.27; whole frame 0.8.3.23): bytes
that DECODE as CBOR and are not canonical ECF are `400 non_canonical_ecf`; bytes that
do not decode are `400 invalid_request`. A tag, a non-minimal head, an indefinite
length, keys out of order, a duplicate key, a non-shortest float, a simple value ECF
has no value for (`undefined`, any unassigned simple) and — P-6 of the post-0.8.3.23
proposal, rev 1, 2026-10-03 — INVALID UTF-8 in a text string all decode (RFC 8949 §3
well-formedness is the line) — they are this class. Truncation, a reserved
additional-info, a misplaced break, a two-byte simple below 32 and trailing bytes do not.
`Codec.decode` only returns a class-true error after its well-formedness pass has
succeeded, so this reads the class, never a single member. -/
def CodecError.isNonCanonical : CodecError → Bool
  | .nonCanonical _ | .tagRejected _ | .duplicateKey _ | .unsupported _ | .badUtf8 _ => true
  | .truncated _ | .trailing _ | .malformed _ | .tooDeep _ => false

/-- The P-7 depth refusal (`400 invalid_request`), whichever walk met it. -/
def CodecError.isTooDeep : CodecError → Bool
  | .tooDeep _ => true
  | _ => false

end EntityCore
