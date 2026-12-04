{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}

-- | Identity (L1) — a peer's keypair and the entities derived from it
-- (§1.5, §3.5, §7.3, §7.4). The peer's identity is a 32-byte Ed25519 seed;
-- everything else derives:
--
-- @
--   public_key    = Ed25519 pub of seed                       (32 bytes)
--   peer_id       = Base58(varint(1) ‖ varint(0) ‖ public_key)  (§1.5 identity-multihash)
--   peer entity   = system/peer { public_key, key_type }        (§3.5; v7.65 — NO
--                   peer_id in the hashable basis)
--   identity_hash = content_hash(peer entity)
-- @
--
-- Signing is over the full 33-byte content_hash (format byte + digest, §7.3), so
-- a signature is bound to the hash format.
--
-- §1.5/§7.4 reconciliation (the v7.74 E1 erratum, A-HS-NNN corroboration):
-- Ed25519 peer_id is identity-multihash form (key_type 0x01, hash_type 0x00,
-- digest = the raw public key). §7.4's older "NORMATIVE" SHA-256-form pseudocode
-- is superseded by the §1.5 table in v7.74; we follow §1.5 (derivePeerId).
module EntityCore.Identity
  ( Identity (..)
  , identityOfSeed
  , peerEntityOfPubkey
  , peerIdOfPubkey
  , peerIdOf
  , bindsPeerId
  , signEntity
  , verifySignature
  , ed25519VerifyRaw
  ) where

import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE

import EntityCore.Codec.Value (Value (..))
import EntityCore.ContentHash (authorContentHash, peerIdentityFloorFormat)
import EntityCore.Model (Entity (..), bytesField, makeEntity, textField)
import EntityCore.PeerId (PeerIdParts (..), derivePeerId, formatPeerId, parsePeerId)
import qualified EntityCore.Signature as Sig

-- | A peer's local identity. All derived fields are precomputed at construction.
data Identity = Identity
  { idSeed :: ByteString -- ^ 32-byte Ed25519 seed
  , idPublicKey :: ByteString -- ^ 32 bytes
  , idPeerId :: Text -- ^ Base58 (ASCII)
  , idPeerEntity :: Entity
  , idIdentityHash :: ByteString -- ^ content_hash(peer entity), 33 bytes
  }

-- | The @system/peer@ entity for a public key (§3.5; v7.65 — no peer_id field in
-- the hashable basis).
peerEntityOfPubkey :: ByteString -> Entity
peerEntityOfPubkey publicKey =
  makeEntity
    "system/peer"
    (VMap [(VText "public_key", VBytes publicKey), (VText "key_type", VText "ed25519")])

-- | The Ed25519 canonical peer_id (identity-multihash, §1.5): key_type 0x01,
-- hash_type 0x00, digest = the raw public key.
peerIdOfPubkey :: ByteString -> Text
peerIdOfPubkey publicKey = TE.decodeUtf8 (formatPeerId (derivePeerId 0x01 publicKey))

-- | §7.4's @peer_id_of@ (0.8.3.1): the peer_id of a resolved @system/peer@,
-- DERIVED from @(public_key, key_type)@ and never read from a field.
--
-- @
-- peer_id_of(peer):
--   code = key_type_code(peer.data.key_type)   ; §1.5 string → code table
--   if code is null: return null               ; unallocated key_type — no peer_id
--   return derive_peer_id(peer.data.public_key, code)
-- @
--
-- /"An implementation MUST derive with the same @key_type@ table it verifies
-- signatures with"/ — and this peer verifies Ed25519 only on the wire
-- ('verifySignature'; Ed448 lives in the agility test corpus, not here), so the
-- table is @{"ed25519" -> 0x01}@ and EVERYTHING else, absent included, has no
-- peer_id. Each call site treats 'Nothing' "as it treats an unresolvable entity (a
-- root check denies; ingestion does not bind)". Until 2026-10-01 every site
-- derived Ed25519 from @public_key@ and ignored @key_type@.
peerIdOf :: Entity -> Maybe Text
peerIdOf peer = case (textField peer "key_type", bytesField peer "public_key") of
  (Just "ed25519", Just pk) -> Just (peerIdOfPubkey pk)
  _ -> Nothing

-- | §4.6 step 3 (0.8.2.29): does the presented @peer_id@ BIND this Ed25519
-- @public_key@? Answers the CANONICAL id when it does.
--
-- /"This step tests the BINDING, not the FORM [MUST]. The derivation is run in the
-- @hash_type@ the presented @peer_id@ declares, not in the canonical one"/ — so a
-- well-formed SHA-256-form id (@hash_type 0x01@, digest @SHA-256(public_key)@) for
-- the presented key binds exactly as the identity form (@0x00@, digest = the key)
-- does, and MUST NOT be refused @401 identity_mismatch@. The responder then
-- /"canonicalize[s] on acceptance"/ (§1.5), which is why the answer is the
-- canonical form rather than a 'Bool': every later reader of the remote's identity
-- sees one spelling.
--
-- 'Nothing' — different key material, another key_type, an unknown hash_type, or
-- an id that does not parse — is the caller's @identity_mismatch@.
bindsPeerId :: ByteString -> Text -> Maybe Text
bindsPeerId publicKey presented = case parsePeerId (TE.encodeUtf8 presented) of
  Right (PeerIdParts 0x01 ht digest)
    | ht == 0x00, digest == publicKey -> Just canonical
    | ht == 0x01, digest == BA.convert (hash publicKey :: Digest SHA256) -> Just canonical
  _ -> Nothing
  where
    canonical = peerIdOfPubkey publicKey

-- | Build the local identity from a 32-byte seed. Errors only on a malformed
-- seed length (caught at host startup, not on the wire).
identityOfSeed :: ByteString -> Either String Identity
identityOfSeed seed = do
  publicKey <- either (Left . show) Right (Sig.ed25519PubkeyFromSeed seed)
  let peerEntity = peerEntityOfPubkey publicKey
  -- §4.5a item 1a: the identity entity is authored at the ECFv1-SHA-256 floor
  -- unconditionally. This goes through 'authorContentHash' rather than reading
  -- the entity's precomputed 'entHash' so the pin is a constraint the peer's own
  -- authoring path EXECUTES, not a property it happens to have. The two agree by
  -- construction today; if a future change threads a format through here, this
  -- refuses instead of silently minting a second identity form.
  identityHash <-
    either (Left . show) Right
      (authorContentHash peerIdentityFloorFormat (entType peerEntity) (entData peerEntity))
  Right
    Identity
      { idSeed = seed
      , idPublicKey = publicKey
      , idPeerId = peerIdOfPubkey publicKey
      , idPeerEntity = peerEntity
      , idIdentityHash = identityHash
      }

-- | Sign an entity's content_hash; produce the @system/signature@ entity (§3.5):
-- target = signed entity hash, signer = our identity hash.
signEntity :: Identity -> Entity -> Entity
signEntity ident target =
  let !sigBytes = either (const "") id (Sig.ed25519Sign (idSeed ident) (entHash target))
   in makeEntity
        "system/signature"
        ( VMap
            [ (VText "target", VBytes (entHash target))
            , (VText "signer", VBytes (idIdentityHash ident))
            , (VText "algorithm", VText "ed25519")
            , (VText "signature", VBytes sigBytes)
            ]
        )

-- | Verify a @system/signature@ entity against the signer's @system/peer@ entity.
-- Reads public_key from the peer entity; the §5.2 signer-hash check is the
-- caller's responsibility.
verifySignature :: Entity -> Entity -> Bool
verifySignature signature signerPeer =
  case (bytesField signature "target", bytesField signature "signature", bytesField signerPeer "public_key") of
    (Just target, Just sigBytes, Just pub) ->
      either (const False) id (Sig.ed25519Verify pub target sigBytes)
    _ -> False

-- | Verify a raw Ed25519 signature over @msg@ under @pubkey@ (the §4.6
-- proof-of-possession check, where there is no @system/signature@ entity yet).
ed25519VerifyRaw :: ByteString -> ByteString -> ByteString -> Either String Bool
ed25519VerifyRaw pubkey msg sigBytes =
  either (Left . show) Right (Sig.ed25519Verify pubkey msg sigBytes)
