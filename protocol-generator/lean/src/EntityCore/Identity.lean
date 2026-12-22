/-
  Identity (L1) — peer_id derivation and signature verification (§1.5, §3.5,
  §7.3, §7.4). A peer's identity is an Ed25519 keypair; the public artifacts
  derive from the public key.

  §1.5 v7.65 canonical Ed25519 peer_id is identity-multihash form:
    key_type = 0x01, hash_type = 0x00 (identity), digest = the RAW public_key.
  ONE FORM PER key_type (§1.5, 0.8.3.21): any other hash_type — the SHA-256 form of an
  Ed25519 key included — is NOT a peer-id. This module never constructs one, and
  `derive` takes the hash_type from §1.5's TABLE (`PeerId.canonicalHashType`), never
  from the key's size. (§7.4's skeleton once showed the SHA-256 form — the cohort's
  A-OC-007 / A-SW-008 finding; 0.8.3.21's §7.4 derives in `canonical_hash_type`.)

  `verifiesOver` is the §5.5 chain-walk crypto boundary: it calls the opaque
  FFI `ed25519Verify`, so it is part of the unproven shell, not the pure core.
-/
import EntityCore.Model
import EntityCore.PeerId
import EntityCore.Crypto

namespace EntityCore.Identity

open EntityCore (Value)
open EntityCore.Model

/-- §7.4 `derive_peer_id` for Ed25519, in its §1.5 canonical form — `canonicalHashType
0x01` is identity (`0x00`), so `Base58(varint(1) ‖ varint(0) ‖ pub)`. The form comes from
the table, whatever the key's length: a malformed over-long Ed25519 key still derives the
identity form (and fails to verify), never the SHA-256 one. -/
def peerIdOfPubkey (publicKey : ByteArray) : String :=
  EntityCore.PeerId.formatPeerId 0x01 ((EntityCore.PeerId.canonicalHashType 0x01).getD 0x00) publicKey

/-- §7.4's `peer_id_of` (0.8.3.1): the peer_id of a resolved `system/peer`, DERIVED
from `(public_key, key_type)` and never read from a field. `key_type` maps through
the SAME table this peer verifies signatures with — `"ed25519"` → `0x01` and nothing
else (Ed25519 is the only algorithm `verifiesOver` runs). Any other `key_type`,
ABSENT included, has no peer_id: `none`, which every call site treats as
unresolvable — a root check denies, ingestion does not bind. "A recovery narrower
than that table does not fail — it binds a signature at a different path."

Until 2026-10-01 every site called `peerIdOfPubkey` on `public_key` and ignored
`key_type` (R-b of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13). Do not widen this table
without widening `verifiesOver` in the same change. -/
def peerIdOf (peer : Entity) : Option String :=
  match textField peer "key_type", bytesField peer "public_key" with
  | some "ed25519", some pk => some (peerIdOfPubkey pk)
  | _, _ => none

/-- §1.5 / §7.3 `verifies_key_type` (core -L, folded 0.8.4.14): does this peer verify
signatures by `peer`'s `key_type`? `"ed25519"` and nothing else — the one verifier
`verifiesOver` dispatches to. A Reserved code's name, a string §1.5's table does not list,
and an absent or non-text `key_type` are all "does not verify" (§7.4's `key_type_code` is
null). Widen with `peerIdOf` and `verifiesOver`, never alone. -/
def verifiesKeyType (peer : Entity) : Bool :=
  textField peer "key_type" == some "ed25519"

/-- Core -C Am. 9 row 69 (§1.5 *Where this binds*, §5.2 step 2, §5.5's single-sig signature):
"An identity entity that names no `key_type` string is not refused for its key type. It
verifies nothing: `401` as an `author`, `403 capability_denied` as a granter." So the named
`400 unsupported_key_type` is asked only of an identity that NAMES a `key_type` string this
peer does not verify (`namesKeyType && !verifiesKeyType`); one naming none falls to the
signature, which `verifiesOver` cannot verify. BEFORE (until 2026-12-21): an absent or
non-text `key_type` was the named 400. -/
def namesKeyType (peer : Entity) : Bool :=
  (textField peer "key_type").isSome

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
      if i < bytes.size then
        let byte := bytes[i]!.toNat
        let acc := acc + (byte % 128) * (2 ^ shift)
        if byte < 128 then some acc else go (i + 1) (shift + 7) acc fuel
      else none
  go 0 0 0 10

/-- Decode a Base58 peer_id into `(key_type, hash_type, digest)` — §7.4's
`decode_peer_id`, which lives in `PeerId` (pure) so the capability core can ask it. -/
def parsePeerId (pid : String) : Option (Nat × Nat × ByteArray) :=
  EntityCore.PeerId.parsePeerId pid

/-- §4.7 step 4's "a `peer_id` that does not decode" is §7.4 `decode_peer_id`, exactly:
not Base58, a malformed varint, or an empty digest. It does NOT check the form — a value
that decodes in a form §1.5 does not admit, a WRONG DIGEST LENGTH included, is a key-type
fact: `authenticate`'s §4.7 step 7, `400 unsupported_key_type`
(post-0.8.3.24 proposal rev 1, X-6; its §4.7 step-4 edit). Until 2026-10-05 an Ed25519
(`0x01`, allocated hash_type) id with a digest other than 32 bytes did not decode here and
was answered `400 invalid_request`, on §1.2's Status paragraph (*"a digest of the wrong
length for its declared types"*) — which the proposal does not edit; see the lean SITES
note in SWEEP-RECIPE-0.8.3.24-to-proposal-post-24-rev1. -/
def peerIdDecodes (pid : String) : Option (Nat × Nat × ByteArray) :=
  parsePeerId pid

/-- §4.6 step 3, identity binding: `pid` is the peer-id derived from `publicKey` in its
key_type's canonical form (§1.5 / §7.4). A presented id in a form §1.5 does not admit
never reaches this step — `connectAuthenticate` refuses it `400 unsupported_key_type`
first (0.8.3.21) — so this derives and compares in the ONE form: byte equality, and
`false` means different key material (`401 identity_mismatch`). Until 0.8.3.21 this
derived in whatever hash_type the presented id declared, so a SHA-256-form spelling of
the key bound and was canonicalized on acceptance; `canonicalPeerId` (0.8.3.20's
recorded-key / scope-embedded resolution) is DELETED with it. -/
def bindsPeerId (pid : String) (publicKey : ByteArray) : Bool :=
  pid == peerIdOfPubkey publicKey

/-- The `system/peer` entity (§3.5, v7.65: NO peer_id in the hashable basis). -/
def peerEntityOfPubkey (publicKey : ByteArray) : Entity :=
  Model.make "system/peer"
    (.map [(.text "public_key", .bytes publicKey), (.text "key_type", .text "ed25519")])

/-- **THE ONE VERIFICATION ENTRY POINT** of this peer: did the holder of `signer`'s key sign
the 33-byte content hash `h`? The verifier is DISPATCHED FROM THE SIGNER'S `key_type` (§7.3)
— `"ed25519"` is the one this peer runs; any other `key_type`, absent included, verifies
nothing (this peer verifies no Ed448). It reads the 64-byte `signature` member of `sig` and
verifies it over `h` — the hash the CALLER is asking about, never `sig`'s own `target` field
— under the key of `signer`, the identity the caller EXPECTS (post-0.8.3.30 C DRAFT 5 §2
items 2 and 2a): the EXECUTE's author, a capability's granter, the local peer. Never a key
the signature entity names or carries. **No field of `sig` is compared** — `target`,
`signer` and its type are outside the signed bytes, so anyone holding the entity can rewrite
them; the fields locate (callers find candidates by them), the math judges.

**Strict verification, exact set `[MUST]` (§7.3, C DRAFT 5 §2 item 7; F175, F181).**
`ed25519Verify` is the codec C-ABI's `ec_ed25519_verify` (`libentitycore_codec`); this peer
adds NO pre-check of its own — strictness (refuse `S ≥ L`, a non-canonical `A` or `R`, a
small-order `A` or `R`, a failed cofactorless equation; accept everything else) is the
codec's contract (C-ABI §3.7). Measured per vector against the shared
`ed25519-strict` corpus by the selftest's `PC7` rows, not assumed.
Calls the opaque FFI verifier → this is the trust boundary, never the pure core. -/
def verifiesOver (sig : Entity) (h : ByteArray) (signer : Entity) : Bool :=
  match textField signer "key_type", bytesField sig "signature", bytesField signer "public_key" with
  | some "ed25519", some sigBytes, some pub => EntityCore.Crypto.ed25519Verify pub h sigBytes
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
build the `system/signature` entity (§3.5) — `{target, signer, signature}`. Deterministic
Ed25519, so pure. **No `algorithm` member** (post-0.8.3.30 C DRAFT 5 §2 item 7a: the field is
removed from `system/signature`; a received one is ignored under MUST-ignore). -/
def signEntity (self : Self) (target : Entity) : Entity :=
  let sigBytes := EntityCore.Crypto.ed25519Sign self.priv target.hash
  Model.make "system/signature"
    (.map [(.text "target", .bytes target.hash),
           (.text "signer", .bytes self.identityHash),
           (.text "signature", .bytes sigBytes)])

end EntityCore.Identity
