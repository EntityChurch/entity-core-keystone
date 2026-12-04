/-
  peer_id construction and decoding (§1.5 / §7.3 / §7.4):

    peer_id = Base58( varint(key_type) ‖ varint(hash_type) ‖ digest )

  `formatPeerId` takes the abstract `(key_type, hash_type, digest)` components
  (the corpus `peer_id.*` form). `parsePeerId` is §7.4's `decode_peer_id`, and
  `isCanonicalPeerId` is §5.2's `is_canonical_peer_id` — one form per `key_type`
  (§1.5, 0.8.3.21). Pure (Base58 + varints, no crypto), so the capability core can
  ask it without leaving the proof surface.
-/
import EntityCore.Codec.Varint
import EntityCore.Base58

namespace EntityCore.PeerId

/-- Format peer-id components to a Base58 string. -/
def formatPeerId (keyType hashType : Nat) (digest : ByteArray) : String :=
  let payload :=
    EntityCore.Codec.Varint.varintEncode keyType
      ++ EntityCore.Codec.Varint.varintEncode hashType
      ++ digest
  EntityCore.Base58.base58Encode payload

/-- §7.4 `decode_peer_id` (0.8.3.21): Base58 → varint `key_type` → varint `hash_type` →
the remainder as the digest, which MUST be non-empty. `none` = does not decode. It does
NOT check the form; `isCanonicalPeerId` does. -/
def parsePeerId (pid : String) : Option (Nat × Nat × ByteArray) := do
  let bs ← EntityCore.Base58.base58Decode pid
  let (kt, n1) ← EntityCore.Codec.Varint.varintDecode bs
  let rest := bs.extract n1 bs.size
  let (ht, n2) ← EntityCore.Codec.Varint.varintDecode rest
  let digest := rest.extract n2 rest.size
  if digest.size == 0 then none else pure (kt, ht, digest)

/-- §1.5's canonical-form table, DECLARED ONCE AS DATA (0.8.3.24, V-1):
`(key_type, canonical hash_type, digest length)` for every code the table lists,
Reserved ones included (*"fixed in advance for reserved ones so that allocation needs no
second decision"*). The digest length is the one the canonical hash_type fixes — the
public-key size for identity-multihash (`0x00`), 32 bytes for SHA-256-form (`0x01`)
(§1.5 "One form per `key_type`", 0.8.3.24). Every form question below reads this list;
nothing restates it. -/
def canonicalFormTable : List (Nat × Nat × Nat) :=
  [ (0x01, 0x00, 32),   -- Ed25519: identity, 32 B pubkey
    (0x02, 0x01, 32),   -- Ed448: SHA-256-form
    (0x03, 0x01, 32),   -- ML-DSA-65: SHA-256-form
    (0x04, 0x00, 32),   -- SLH-DSA-SHA2-128s (Reserved): identity, 32 B pubkey
    (0x05, 0x01, 32),   -- ML-DSA-44 (Reserved)
    (0x06, 0x01, 32),   -- ML-DSA-87 (Reserved)
    (0x07, 0x01, 32),   -- FALCON-512 (Reserved)
    (0x08, 0x01, 32),   -- SLH-DSA-SHA2-192s (Reserved)
    (0x09, 0x00, 33),   -- secp256k1 (Reserved): identity, 33 B compressed
    (0x0A, 0x00, 33),   -- P-256 (Reserved): identity, 33 B compressed
    (0xFE, 0x01, 32) ]  -- experimental-test: SHA-256-form

/-- §1.5's ALLOCATED key types — the seed table's codes whose Status is anything but
Reserved: `0x01` (Production), `0x02` (Validated), `0x03` (Allocated), the experimental
range `0xF0`–`0xFD` and `0xFE` (experimental-test). A function of the PROTOCOL'S TABLE,
never of what this peer implements (post-0.8.3.24 proposal rev 1, X-5; the new §1.5 *Where
this binds*): `0xFE` in its declared form is a peer-id in a `peers` value, a policy
`peer_pattern` and a path segment on every peer, so two peers decide one grant's
readability identically. This peer implements Ed25519 only; the `unsupported_key_type`
refusal of an unimplemented key binds ONLY where the identity must be verified — a
`peer_id` field at `hello`/`authenticate` (§4.7 step 7, §4.6 step 0), which ask the
implemented set (`key_type == 0x01`), never this list. `0xF0`–`0xFD` have no declared form,
so `inDeclaredForm` keeps them non-canonical. Until 2026-10-05 this was `[0x01, 0x02, 0x03]`
and a declared-form `0xFE` id was not a peer-id here. -/
def allocatedKeyTypes : List Nat := [0x01, 0x02, 0x03] ++ (List.range 14).map (· + 0xF0) ++ [0xFE]

/-- The declared form of `kt`: `(canonical hash_type, digest length)`, `none` = no
declared form (`0x00`, `0x0B`–`0xFD`, `0xFF`, …). -/
def declaredForm (kt : Nat) : Option (Nat × Nat) :=
  (canonicalFormTable.find? (fun r => r.1 == kt)).map (fun r => r.2)

/-- §5.2 `canonical_hash_type` over the WHOLE declared table — the path guard's table. -/
def declaredCanonicalHashType (kt : Nat) : Option Nat := (declaredForm kt).map (·.1)

/-- §5.2 `declared_digest_length` (0.8.3.24). -/
def declaredDigestLength (kt : Nat) : Option Nat := (declaredForm kt).map (·.2)

/-- The canonical hash_type of an ALLOCATED key type (`none` = not allocated). Used by
`Identity.peerIdOfPubkey` to derive the one form; the form TEST is `inDeclaredForm`. -/
def canonicalHashType (kt : Nat) : Option Nat :=
  if allocatedKeyTypes.contains kt then declaredCanonicalHashType kt else none

/-- §5.2 `has_declared_form(kt)` (P-3 / 0.8.3.24). -/
def hasDeclaredForm (kt : Nat) : Bool := (declaredForm kt).isSome

/-- §5.2 `in_declared_form(key_type, hash_type, digest)` (0.8.3.24): the canonical
hash_type AND the digest length that hash_type fixes. A digest of any other length names
no key. `false` for a key_type with no declared form. -/
def inDeclaredForm (kt ht : Nat) (digest : ByteArray) : Bool :=
  match declaredForm kt with
  | some (h, len) => ht == h && digest.size == len
  | none => false

/-- §5.4's arm of `validate_absolute_path`, on a first segment (P-3, 0.8.3.24): it DECODES
(§7.4), its key_type HAS A DECLARED FORM, and it is NOT `in_declared_form` — another
hash_type OR another digest length (0.8.3.24; until 2026-10-05 only the hash_type was
compared, so `Base58(01 00 ‖ 33 B)` was addressable) → names no peer. A key_type with no
declared form is left to `is_peer_id` (§1.4's universal address space; §1.5's agility
path). Does NOT call `isCanonicalPeerId` — that one also asks "allocated". -/
def nonDeclaredFormSegment (seg : String) : Bool :=
  match parsePeerId seg with
  | some (kt, ht, d) => hasDeclaredForm kt && !inDeclaredForm kt ht d
  | none => false

/-- §5.2 `is_canonical_peer_id` (0.8.3.24; post-0.8.3.24 rev 1 X-5 — "allocated" is §1.5's
table, so a declared-form `0xFE` id is canonical here): `p` decodes, its `key_type` is allocated, and
it is `in_declared_form` — the canonical hash_type AND that form's digest length. ONE FORM
PER `key_type` (§1.5): a value that decodes in any other form — the SHA-256 form of an
Ed25519 key, or an Ed25519 identity digest of 31 or 33 bytes — is not a peer-id. Until
2026-10-05 (0.8.3.24, V-1) only the hash_type was compared; the length was checked only
for Ed25519 and only at the handshake (`Identity.peerIdDecodes`), so a wrong-length value
was a peer-id in `peers`, `peer_pattern` and the path guard. -/
def isCanonicalPeerId (p : String) : Bool :=
  match parsePeerId p with
  | some (kt, ht, d) => allocatedKeyTypes.contains kt && inDeclaredForm kt ht d
  | none => false

end EntityCore.PeerId
