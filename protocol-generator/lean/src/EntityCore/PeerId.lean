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

/-- §1.5's canonical-form table for the ALLOCATED key types — Production (Ed25519),
Validated (Ed448) and Allocated (ML-DSA-65) in §1.5's Status column. A Reserved code has
a canonical form fixed in advance but is not usable, and the experimental `0xFE` /
`0xF0–0xFD` range is deployment-local; neither is a peer-id this peer recognizes
(`none` = not allocated). Same table as the go vanguard's `CanonicalHashType`. -/
def canonicalHashType : Nat → Option Nat
  | 0x01 => some 0x00   -- Ed25519: identity-multihash
  | 0x02 => some 0x01   -- Ed448: SHA-256-form
  | 0x03 => some 0x01   -- ML-DSA-65: SHA-256-form
  | _ => none

/-- §5.2 `is_canonical_peer_id` (0.8.3.21): `p` decodes, its `key_type` is allocated,
and its `hash_type` is that key type's canonical one. ONE FORM PER `key_type` (§1.5): a
value that decodes in any other form — the SHA-256 form of an Ed25519 key, say — is not
a peer-id, so equal identities are equal strings and no comparison needs a key. -/
def isCanonicalPeerId (p : String) : Bool :=
  match parsePeerId p with
  | some (kt, ht, _) => canonicalHashType kt == some ht
  | none => false

end EntityCore.PeerId
