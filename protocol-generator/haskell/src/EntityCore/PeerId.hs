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
  , declaredForm
  , inDeclaredForm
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

-- | §1.5's ALLOCATED key types: listed in the @key_type@ seed table with a status
-- other than Reserved (0.8.3.24) — Ed25519 @0x01@, Ed448 @0x02@, ML-DSA-65 @0x03@,
-- the experimental range @0xF0–0xFD@ and @0xFE@ experimental-test. A fact about §1.5's
-- TABLES, never about which algorithms this peer implements (post-0.8.3.24 proposal
-- rev 1, X-5: "two peers MUST decide one grant's readability identically"): a
-- declared-form @0xFE@ id is a peer-id here although this peer verifies Ed25519
-- only. The @unsupported_key_type@ refusal of a key this peer does not implement
-- binds only where it must VERIFY the identity — a @peer_id@ field at @hello@ /
-- @authenticate@ (§4.7 step 7) — and those sites test the implemented set
-- (@0x01@) directly, never this predicate. Until X-5 this was @0x01–0x03@ only (the
-- go vanguard's call), so a received grant whose @peers.exclude@ named a @0xFE@ id
-- was void here and honoured on a peer that read §5.2's comment the other way.
allocatedKeyType :: Integer -> Bool
allocatedKeyType kt = kt == 0x01 || kt == 0x02 || kt == 0x03 || (kt >= 0xF0 && kt <= 0xFE)

-- | §5.2's @is_canonical_peer_id@ (0.8.3.21; digest length 0.8.3.24; allocated read
-- from §1.5's tables, post-0.8.3.24 rev 1 X-5): @p@ decodes (§7.4), its key_type is
-- allocated (§1.5 — @0xF0–0xFD@ are allocated but have no declared form, so they stay
-- non-canonical), and it is 'inDeclaredForm' — the
-- key_type's canonical hash_type AND the digest length that hash_type fixes. ONE
-- FORM PER KEY_TYPE: a value that decodes in any other form — the SHA-256 form of an
-- Ed25519 key, or an Ed25519 identity form over 33 bytes — is not a peer-id, so equal
-- identities are equal strings and no comparison of peer-ids needs a public key.
-- Until 0.8.3.24 this compared the hash_type only, so a 31- or 33-byte Ed25519
-- "identity" was a peer-id here (mint stored it, a received grant naming it was
-- readable, the path guard let it through).
isCanonicalPeerId :: BS.ByteString -> Bool
isCanonicalPeerId p = case parsePeerId p of
  Right (PeerIdParts kt ht digest) -> allocatedKeyType kt && inDeclaredForm kt ht digest
  Left _ -> False

-- | §1.5's CANONICAL-FORM TABLE, read whole, AS DATA (post-0.8.3.23 proposal P-3;
-- digest length 0.8.3.24): for every code the table lists — allocated AND reserved,
-- whose form is "fixed in advance so that allocation needs no second decision" — the
-- declared canonical @hash_type@ and the digest length that hash_type fixes: the
-- public-key size (the table's Pubkey column) for identity-multihash @0x00@, 32 bytes
-- for SHA-256-form @0x01@. 'Nothing' for a code the table does not list (@0x00@,
-- @0x0B@–@0xFD@, @0xFF@ and beyond). This is NOT 'allocatedKeyType': knowing a code's
-- form is a fact about the protocol version this peer implements, not about which
-- algorithms it can sign or verify.
declaredForm :: Integer -> Maybe (Integer, Int)
declaredForm kt = case kt of
  0x01 -> Just (0x00, 32) -- Ed25519, identity-multihash, 32 B public key
  0x02 -> Just (0x01, 32) -- Ed448, SHA-256-form
  0x03 -> Just (0x01, 32) -- ML-DSA-65, SHA-256-form
  0x04 -> Just (0x00, 32) -- SLH-DSA-SHA2-128s (Reserved), identity-multihash, 32 B
  0x05 -> Just (0x01, 32) -- ML-DSA-44 (Reserved)
  0x06 -> Just (0x01, 32) -- ML-DSA-87 (Reserved)
  0x07 -> Just (0x01, 32) -- FALCON-512 (Reserved)
  0x08 -> Just (0x01, 32) -- SLH-DSA-SHA2-192s (Reserved)
  0x09 -> Just (0x00, 33) -- secp256k1 (Reserved), identity-multihash, 33 B compressed
  0x0A -> Just (0x00, 33) -- P-256 (Reserved), identity-multihash, 33 B compressed
  0xFE -> Just (0x01, 32) -- experimental-test, SHA-256-form
  _ -> Nothing

-- | The declared canonical @hash_type@ alone ('declaredForm''s first half).
declaredCanonicalHashType :: Integer -> Maybe Integer
declaredCanonicalHashType = fmap fst . declaredForm

-- | §5.2's @in_declared_form(key_type, hash_type, digest)@ (0.8.3.24): the
-- declared canonical hash_type AND the declared digest length. 'False' for a
-- key_type with no declared form. Read by 'isCanonicalPeerId' (behind its allocated
-- cut) and by @validate_absolute_path@'s guard
-- ('EntityCore.Capability.nonCanonicalPeerSegment', behind 'hasDeclaredForm').
inDeclaredForm :: Integer -> Integer -> BS.ByteString -> Bool
inDeclaredForm kt ht digest = case declaredForm kt of
  Just (cht, len) -> ht == cht && BS.length digest == len
  Nothing -> False

-- | P-3's @has_declared_form(key_type)@: the code is in §1.5's canonical-form table.
hasDeclaredForm :: Integer -> Bool
hasDeclaredForm = maybe False (const True) . declaredForm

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
