/-
  Identity (L1) — peer_id derivation and signature verification (§1.5, §3.5,
  §7.3, §7.4). A peer's identity is an Ed25519 keypair; the public artifacts
  derive from the public key.

  §1.5 v7.65 canonical Ed25519 peer_id is identity-multihash form:
    key_type = 0x01, hash_type = 0x00 (identity), digest = the RAW public_key.
  NOTE: §7.4's "NORMATIVE" pseudocode still shows the pre-v7.65 SHA-256 form
  (hash_type=0x01, SHA256(public_key)), which contradicts the §1.5 canonical-form
  table. We follow §1.5 (the later, specific contract); the divergence is the
  cohort's A-OC-007 / A-SW-008 finding — re-confirmed by this peer (§7. log).

  `verifySignature` is the §5.5 chain-walk crypto boundary: it calls the opaque
  FFI `ed25519Verify`, so it is part of the unproven shell, not the pure core.
-/
import EntityCore.Model
import EntityCore.PeerId
import EntityCore.Crypto

namespace EntityCore.Identity

open EntityCore (Value)
open EntityCore.Model

/-- §1.5 Ed25519 → identity-multihash peer_id: `Base58(varint(1) ‖ varint(0) ‖ pub)`. -/
def peerIdOfPubkey (publicKey : ByteArray) : String :=
  EntityCore.PeerId.formatPeerId 0x01 0x00 publicKey

/-- §7.4's `peer_id_of` (0.8.3.1): the peer_id of a resolved `system/peer`, DERIVED
from `(public_key, key_type)` and never read from a field. `key_type` maps through
the SAME table this peer verifies signatures with — `"ed25519"` → `0x01` and nothing
else (Ed25519 is the only algorithm `verifySignature` runs). Any other `key_type`,
ABSENT included, has no peer_id: `none`, which every call site treats as
unresolvable — a root check denies, ingestion does not bind. "A recovery narrower
than that table does not fail — it binds a signature at a different path."

Until 2026-10-01 every site called `peerIdOfPubkey` on `public_key` and ignored
`key_type` (R-b of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13). Do not widen this table
without widening `verifySignature` in the same change. -/
def peerIdOf (peer : Entity) : Option String :=
  match textField peer "key_type", bytesField peer "public_key" with
  | some "ed25519", some pk => some (peerIdOfPubkey pk)
  | _, _ => none

/-- The `key_type` of a Base58 peer_id (its leading LEB128 varint), for the §4.6
unsupported-key-type gate (AGILITY-UNKNOWN-1: a peer_id carrying key_type 0xFD is
rejected at authenticate even though the field still says "ed25519"). `none` if
the peer_id does not decode. -/
def peerIdKeyType (pid : String) : Option Nat := do
  let bytes ← EntityCore.Base58.base58Decode pid
  let rec go (i shift acc fuel : Nat) : Option Nat :=
    match fuel with
    | 0 => none
    | fuel + 1 =>
      if h : i < bytes.size then
        let byte := bytes[i]!.toNat
        let acc := acc + (byte % 128) * (2 ^ shift)
        if byte < 128 then some acc else go (i + 1) (shift + 7) acc fuel
      else none
  go 0 0 0 10

/-- Decode a Base58 peer_id into `(key_type, hash_type, digest)` (§1.5 / §7.4). `none`
when it is not Base58 or either varint does not decode. -/
def parsePeerId (pid : String) : Option (Nat × Nat × ByteArray) := do
  let bs ← EntityCore.Base58.base58Decode pid
  let (kt, n1) ← EntityCore.Codec.Varint.varintDecode bs
  let rest := bs.extract n1 bs.size
  let (ht, n2) ← EntityCore.Codec.Varint.varintDecode rest
  pure (kt, ht, rest.extract n2 rest.size)

/-- §1.5's `hash_type` registry allocates `0x00` and `0x01` and nothing else (0.8.3.16).
This peer implements both for Ed25519 (`0x01` by the R-i carve-out). -/
def allocatedHashType (ht : Nat) : Bool := ht == 0 || ht == 1

/-- §4.7 step 4's "a `peer_id` that does not decode" (0.8.3.16): not Base58, a truncated
varint, or a digest of the wrong length for its DECLARED types. Only an allocated
(`key_type`, `hash_type`) pair declares a length (Ed25519 → 32 under both); an
unallocated code is not structure but a key-type fact (step 7 / §4.6 step 3's place),
so it decodes here. -/
def peerIdDecodes (pid : String) : Option (Nat × Nat × ByteArray) := do
  let (kt, ht, d) ← parsePeerId pid
  if kt == 1 && allocatedHashType ht && d.size != 32 then none
  else pure (kt, ht, d)

/-- The digest of an Ed25519 key under a `hash_type`: identity (`0x00`) is the raw key,
SHA-256-form (`0x01`) its SHA-256 (§1.5's table). Any other hash_type has none. -/
def ed25519Digest (hashType : Nat) (publicKey : ByteArray) : Option ByteArray :=
  match hashType with
  | 0 => some publicKey
  | 1 => some (EntityCore.Crypto.sha256 publicKey)
  | _ => none

/-- §4.6 step 3 (0.8.2.29): does `pid` BIND `publicKey`? The derivation runs in the
`hash_type` the presented peer_id DECLARES, not the canonical one — "this step tests
the BINDING, not the FORM": a SHA-256-form peer_id for the right Ed25519 key binds, and
only different key material fails. Compared by re-deriving the whole string, so a
peer_id that decodes but is not the derived spelling does not bind. -/
def bindsPeerId (pid : String) (publicKey : ByteArray) : Bool :=
  match parsePeerId pid with
  | some (1, ht, _) =>
    match ed25519Digest ht publicKey with
    | some d => EntityCore.PeerId.formatPeerId 1 ht d == pid
    | none => false
  | _ => false

/-- §5.2 `canonical_peer_id(p, local_peer_id, scope_values)` (0.8.3.20): the §1.5 FORM
canonicalization of ONE peer-id value, used for BOTH operands of the `peers` match
(§3.6 rule 4) and for the handshake's stored-id check. THE one canonicalizer — every
`peers` call site reaches it through `Peer.peerResolver`.

Identity form (`hash_type 0x00`) is canonical and resolves to itself. A SHA-256-form
id resolves only when its public key is ON HAND, which is exactly two cases:
* (a) RECORDED — a `system/peer` in `known` (the store) whose key hashes to the digest;
* (b) EMBEDDED — an identity-form value in `scopeValues` (the raw include + exclude of
  the scope under evaluation; `*` skipped) whose key hashes to it. Needs no stored
  state and is not §1.5's prohibited correlation: the SHA-256 form is a function of
  the value.
Anything else — unparseable, another key type (the R-b table: Ed25519 only), a SHA-256
handle with no key on hand — is unresolvable (`none`). -/
def canonicalPeerId (known : List Entity) (scopeValues : List String) (p : String) :
    Option String :=
  match parsePeerId p with
  | some (1, 0, d) => if d.size == 32 then some (peerIdOfPubkey d) else none
  | some (1, 1, d) =>
    let recorded := known.findSome? (fun pe =>   -- (a)
      match peerIdOf pe, bytesField pe "public_key" with
      | some id, some pk => if baEq (EntityCore.Crypto.sha256 pk) d then some id else none
      | _, _ => none)
    recorded <|> scopeValues.findSome? (fun q =>   -- (b)
      if q == "*" then none
      else match parsePeerId q with
        | some (1, 0, qd) =>
          if qd.size == 32 && baEq (EntityCore.Crypto.sha256 qd) d then some (peerIdOfPubkey qd)
          else none
        | _ => none)
  | _ => none

/-- The `system/peer` entity (§3.5, v7.65: NO peer_id in the hashable basis). -/
def peerEntityOfPubkey (publicKey : ByteArray) : Entity :=
  Model.make "system/peer"
    (.map [(.text "public_key", .bytes publicKey), (.text "key_type", .text "ed25519")])

/-- Verify a `system/signature` entity against the signer's `system/peer` entity:
read the signer's `public_key`, verify the 64-byte `signature` over the 33-byte
`target` content_hash. The §5.2 signer-hash check is the caller's responsibility.
Calls the opaque FFI verifier → this is the trust boundary, never the pure core. -/
def verifySignature (signature signerPeer : Entity) : Bool :=
  match bytesField signature "target", bytesField signature "signature",
        bytesField signerPeer "public_key" with
  | some target, some sigBytes, some pub => EntityCore.Crypto.ed25519Verify pub target sigBytes
  | _, _, _ => false

/-- The local peer's own identity (a fresh Ed25519 keypair minted at boot). The
32-byte `priv` is the RFC-8032 seed/secret key (`ed25519Keygen` output), kept for
signing; everything else derives from the public key. -/
structure Self where
  priv : ByteArray
  publicKey : ByteArray
  peerId : String
  peerEntity : Entity
  identityHash : ByteArray
  deriving Inhabited

/-- Mint a fresh identity (validate-peer dials whatever peer listens, so a fresh
per-boot keypair is sufficient; no fixed seed→pubkey derivation needed). -/
def generate : IO Self := do
  let kp ← EntityCore.Crypto.ed25519Keygen 0
  let priv := kp.extract 0 32
  let pub := kp.extract 32 64
  let pe := peerEntityOfPubkey pub
  pure { priv := priv, publicKey := pub, peerId := peerIdOfPubkey pub,
         peerEntity := pe, identityHash := pe.hash }

/-- A *persistent* identity from a fixed 32-byte Ed25519 `seed` (the RFC-8032
secret key, loaded from an on-disk keypair via `--name`). Mirrors `generate` but
derives the public key deterministically from the seed (no randomness), so the
same seed always yields the same peer_id — and matches the Go validator's
`FromSeed(seed).PeerID()`. The validator's multisig accept-path probe co-signs AS
the peer, so it needs the peer's keypair on disk to share this identity. -/
def ofSeed (seed : ByteArray) : Self :=
  let pub := EntityCore.Crypto.ed25519SeedToPubkey seed
  let pe := peerEntityOfPubkey pub
  { priv := seed, publicKey := pub, peerId := peerIdOfPubkey pub,
    peerEntity := pe, identityHash := pe.hash }

/-- Sign an entity the PROTOCOL way: over its 33-byte content_hash (§7.3), and
build the `system/signature` entity (§3.5). Deterministic Ed25519, so pure. -/
def signEntity (self : Self) (target : Entity) : Entity :=
  let sigBytes := EntityCore.Crypto.ed25519Sign self.priv target.hash
  Model.make "system/signature"
    (.map [(.text "target", .bytes target.hash),
           (.text "signer", .bytes self.identityHash),
           (.text "algorithm", .text "ed25519"),
           (.text "signature", .bytes sigBytes)])

end EntityCore.Identity
