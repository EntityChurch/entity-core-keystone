{-# LANGUAGE BangPatterns #-}

-- | peer_id derivation + format/parse (V7 §1.5 / §7.4).
--
-- @peer_id = Base58( varint(key_type) ‖ varint(hash_type) ‖ digest )@
--
-- §7.4 defers to the §1.5 canonical-form-per-key_type table for @hash_type@ +
-- digest construction (the v7.74 E1 erratum — the peer-id §7.4/§1.5 tension the
-- OCaml/Zig/Swift peers flagged is already reconciled here):
--
--   * Ed25519 (@key_type 0x01@) → @hash_type 0x00@ (identity-multihash); the
--     digest IS the raw 32-byte public key (v7.64+).
--   * Ed448 (@0x02@), ML-DSA, etc. → @hash_type 0x01@ (SHA-256-form); the digest
--     is @SHA-256(canonical_pubkey_encoding)@.
--
-- 'formatPeerId' takes the abstract @(key_type, hash_type, digest)@ components
-- (the corpus @peer_id.*@ form). 'derivePeerId' takes a public key + key_type
-- and computes the canonical @hash_type@/digest first (the protocol + agility
-- path).
module EntityCore.PeerId
  ( PeerIdParts (..)
  , formatPeerId
  , parsePeerId
  , derivePeerId
  , canonicalHashType
  , allocatedKeyType
  , isCanonicalPeerId
  , declaredCanonicalHashType
  , hasDeclaredForm
  ) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS

import EntityCore.Base58 (base58Decode, base58Encode)
import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Varint (varintDecode, varintEncode)

-- | The abstract components of a peer id.
data PeerIdParts = PeerIdParts
  { pidKeyType :: !Integer
  , pidHashType :: !Integer
  , pidDigest :: !BS.ByteString
  }
  deriving (Eq, Show)

-- | Format the components to a Base58 peer-id 'BS.ByteString' (ASCII).
formatPeerId :: PeerIdParts -> BS.ByteString
formatPeerId (PeerIdParts kt ht digest) =
  let !payload = varintEncode kt <> varintEncode ht <> digest
   in base58Encode payload

-- | §7.4's @decode_peer_id@ (0.8.3.21): Base58 → varint key_type → varint
-- hash_type → the remaining bytes as the digest, which MUST be non-empty ("if either
-- varint is malformed, or digest is empty: return does-not-decode"). It does NOT
-- check the form; 'isCanonicalPeerId' does.
parsePeerId :: BS.ByteString -> Either CodecError PeerIdParts
parsePeerId b58 = do
  payload <- base58Decode b58
  (!kt, !r1) <- varintDecode payload
  (!ht, !digest) <- varintDecode r1
  if BS.null digest
    then Left (Truncated "peer_id: empty digest (§7.4)")
    else Right (PeerIdParts kt ht digest)

-- | §1.5's ALLOCATED key types — Production, Validated, and Allocated (validation
-- deferred): Ed25519 @0x01@, Ed448 @0x02@, ML-DSA-65 @0x03@. Reserved codes have
-- no usable form, and the experimental @0xFE@ / @0xF0–0xFD@ range is
-- deployment-local; neither names a peer-id this peer recognizes (the go
-- vanguard's call, kept for cohort uniformity).
allocatedKeyType :: Integer -> Bool
allocatedKeyType kt = kt == 0x01 || kt == 0x02 || kt == 0x03

-- | §5.2's @is_canonical_peer_id@ (0.8.3.21): @p@ decodes (§7.4), its key_type is
-- allocated (§1.5), and its hash_type is that key_type's canonical one. ONE FORM
-- PER KEY_TYPE: a value that decodes in any other form — the SHA-256 form of an
-- Ed25519 key — is not a peer-id, so equal identities are equal strings and no
-- comparison of peer-ids needs a public key.
isCanonicalPeerId :: BS.ByteString -> Bool
isCanonicalPeerId p = case parsePeerId p of
  Right (PeerIdParts kt ht _) -> allocatedKeyType kt && ht == canonicalHashType kt
  Left _ -> False

-- | §1.5's CANONICAL-FORM TABLE, read whole (post-0.8.3.23 proposal P-3): the
-- declared canonical @hash_type@ of every code the table lists — allocated AND
-- reserved, whose form is "fixed in advance so that allocation needs no second
-- decision" — and 'Nothing' for a code it does not list (@0x00@, @0x0B@–@0xFD@,
-- @0xFF@ and beyond). This is NOT 'allocatedKeyType': knowing a code's form is a
-- fact about the protocol version this peer implements, not about which algorithms
-- it can sign or verify. Read only by @validate_absolute_path@'s guard
-- ('EntityCore.Capability.nonCanonicalPeerSegment'); 'isCanonicalPeerId' keeps the
-- allocated cut.
declaredCanonicalHashType :: Integer -> Maybe Integer
declaredCanonicalHashType kt = case kt of
  0x01 -> Just 0x00 -- Ed25519, identity-multihash
  0x02 -> Just 0x01 -- Ed448
  0x03 -> Just 0x01 -- ML-DSA-65
  0x04 -> Just 0x00 -- SLH-DSA-SHA2-128s (Reserved), identity-multihash
  0x05 -> Just 0x01 -- ML-DSA-44 (Reserved)
  0x06 -> Just 0x01 -- ML-DSA-87 (Reserved)
  0x07 -> Just 0x01 -- FALCON-512 (Reserved)
  0x08 -> Just 0x01 -- SLH-DSA-SHA2-192s (Reserved)
  0x09 -> Just 0x00 -- secp256k1 (Reserved), identity-multihash
  0x0A -> Just 0x00 -- P-256 (Reserved), identity-multihash
  0xFE -> Just 0x01 -- experimental-test
  _ -> Nothing

-- | P-3's @has_declared_form(key_type)@: the code is in §1.5's canonical-form table.
hasDeclaredForm :: Integer -> Bool
hasDeclaredForm = maybe False (const True) . declaredCanonicalHashType

-- | The canonical @hash_type@ for a @key_type@ (§1.5): Ed25519 → 0x00
-- identity-multihash; everything else → 0x01 SHA-256-form.
canonicalHashType :: Integer -> Integer
canonicalHashType 0x01 = 0x00
canonicalHashType _ = 0x01

-- | §7.4's @derive_peer_id@: the @hash_type@ is 'canonicalHashType' from the §1.5
-- TABLE, never chosen by key size, so a non-canonical id is never constructed
-- (§1.5, 0.8.3.21). Ed25519 uses the raw pubkey as the digest whatever its length;
-- other keys hash it under SHA-256.
derivePeerId :: Integer -> BS.ByteString -> PeerIdParts
derivePeerId kt pubkey =
  let !ht = canonicalHashType kt
      !digest =
        if ht == 0x00
          then pubkey -- identity-multihash: digest IS the pubkey
          else BA.convert (hash pubkey :: Digest SHA256)
   in PeerIdParts kt ht digest
