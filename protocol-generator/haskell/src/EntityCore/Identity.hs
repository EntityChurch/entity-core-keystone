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
  , isIdentityEntity
  , bindsPeerId
  , signEntity
  , verifySignature
  , verifyOver
  , signatureAtPointer
  , signatureVerifies
  , verifiesKeyType
  , namesKeyType
  , signatureIn
  , ed25519VerifyRaw
  ) where

import Data.ByteString (ByteString)
import Data.Maybe (isJust)
import Data.Text (Text)
import qualified Data.Text.Encoding as TE

import EntityCore.Codec.Value (Value (..))
import EntityCore.ContentHash (authorContentHash, peerIdentityFloorFormat)
import EntityCore.Model (Entity (..), bytesField, makeEntity, textField)
import EntityCore.PeerId (derivePeerId, formatPeerId)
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

-- | Post-0.8.3.29 DRAFT 3 F160 item 3 (F170): is @c@ THE identity entity — a
-- @system/peer@ whose content hash is the floor hash (§4.5a item 1a) of its OWN
-- @{public_key, key_type}@? The entity is rebuilt from the candidate's two fields
-- under ECFv1-SHA-256 and the hashes compared, so a @system/peer@ with any further
-- data member (it derives the same peer_id under another hash) is not it, however
-- well it signs. The hash compared is the one RECOMPUTED from the candidate's data
-- by the caller ('makeEntity'), never a hash the envelope claims for it.
isIdentityEntity :: Entity -> Bool
isIdentityEntity c =
  entType c == "system/peer"
    && case (bytesField c "public_key", textField c "key_type") of
      (Just pk, Just kt) ->
        authorContentHash peerIdentityFloorFormat "system/peer" (VMap [(VText "public_key", VBytes pk), (VText "key_type", VText kt)])
          == Right (entHash c)
      _ -> False

-- | §4.6 step 3, identity binding: is @presented@ the peer-id derived from this
-- Ed25519 @public_key@ in its key_type's canonical form (§1.5 / §7.4)? A presented
-- id in a form §1.5 does not admit never reaches this step — the caller refuses it
-- @400 unsupported_key_type@ first (0.8.3.21) — so this derives and compares in the
-- one form, by byte equality, and 'False' means different key material:
-- @401 identity_mismatch@.
--
-- Until 0.8.3.21 this derived in whatever @hash_type@ the presented id declared
-- (R-i, 0.8.2.29's "binding, not form"), so a SHA-256-form spelling of the key bound
-- and the responder canonicalized it on acceptance. §1.5 no longer admits one.
bindsPeerId :: ByteString -> Text -> Bool
bindsPeerId publicKey presented = presented == peerIdOfPubkey publicKey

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
-- target = signed entity hash, signer = our identity hash. No @algorithm@ member:
-- post-0.8.3.30 C DRAFT 5 §2 item 7a removes the field from @system/signature@
-- (until DRAFT 3 this emitted @algorithm: "ed25519"@).
signEntity :: Identity -> Entity -> Entity
signEntity ident target =
  let !sigBytes = either (const "") id (Sig.ed25519Sign (idSeed ident) (entHash target))
   in makeEntity
        "system/signature"
        ( VMap
            [ (VText "target", VBytes (entHash target))
            , (VText "signer", VBytes (idIdentityHash ident))
            , (VText "signature", VBytes sigBytes)
            ]
        )

-- | Verify a @system/signature@ entity against the signer's @system/peer@ entity,
-- over the hash its own @target@ names. Only for a candidate already LOCATED by its
-- @target@ (and @signer@) — an @included@ scan ('signatureVerifies'); a pointer
-- read verifies over the hash it asks about ('signatureAtPointer').
verifySignature :: Entity -> Entity -> Bool
verifySignature signature signerPeer =
  maybe False (\t -> verifyOver t signature signerPeer) (bytesField signature "target")

-- | Do @signature@'s @signature@ bytes verify over @h@ under @signerPeer@'s key?
-- No other member of the signature is read.
--
-- The verifier is dispatched from the SIGNER's @key_type@ (§7.3) — this peer
-- verifies @ed25519@ only, so any other key_type, absent included, does not
-- verify (Ed448 is never verified on the wire; 'Sig.ed448Verify' is the codec
-- corpus's). The key is the EXPECTED signer's (C DRAFT 5 §2 item 2a): every caller
-- passes the identity it expects (the EXECUTE's author, a link's granter, the
-- local peer), never one the signature entity names or carries. @algorithm@ no
-- longer exists (item 7a) and a leftover member is never read (MUST-ignore).
-- Ed25519 is verified strictly, with exactly item 7's refusal set
-- ('Sig.ed25519Verify').
verifyOver :: ByteString -> Entity -> Entity -> Bool
verifyOver h signature signerPeer =
  case (bytesField signature "signature", bytesField signerPeer "public_key", textField signerPeer "key_type") of
    (Just sigBytes, Just pub, Just "ed25519") ->
      either (const False) id (Sig.ed25519Verify pub h sigBytes)
    _ -> False

-- | §3.5's READ RECIPE at the invariant pointer @/{B}/system/signature/{hex(H)}@
-- (post-0.8.3.30 C DRAFT 5 §2 item 2): did B sign H? **The fields locate; the math
-- judges.** NO field of the found entity is compared — not @target@, not @signer@,
-- not its type: the path already names B and H, and the entity's @signature@ bytes
-- verify over @H@ under B's key (@signerPeer@, the expected signer's
-- @system/peer@) or they do not ('verifyOver'). 'False' — nothing at the path, or
-- bytes that do not verify — means "B's signature was not found THERE", never "B
-- did not sign". SUPERSEDED: DRAFT 2 also required @target == H@ and
-- @signer == hash(B)@, which could only refuse a genuine signature (F173's
-- relabel) and never admit a false one.
signatureAtPointer :: ByteString -> Entity -> Maybe Entity -> Bool
signatureAtPointer h signerPeer = maybe False (\sg -> verifyOver h sg signerPeer)

-- | §5.2 @signature_verifies(target, signer_id, signer, included)@ (0.8.3.29 F159;
-- post-0.8.3.29 DRAFT 2 F160 item 1, a rule over a CLASS): true when ANY
-- @system/signature@ in @included@ whose @target@ is @target@ and whose @signer@ is
-- @signerId@ verifies against @signer@. Signatures by other signers, and ones by
-- this signer that do not verify, are ignored; no verifying one is 'False'.
--
-- EVERY check in this peer that a named signer signed a target with candidates
-- drawn from an envelope's @included@ IS this predicate — the request's own
-- signature, each chain link and multi-sig constituent (and their count), the
-- session proof in both directions, a response's signature. A check that SELECTS
-- one candidate (by target, by signer, by position) and then judges it is the
-- defect: @included@ is outside the signed root, and whoever can add to it chooses
-- what is selected. (Superseded: the core helpers @findSignature@, first match by
-- target, and @findSignatureBySigner@ are removed — DRAFT 2 F160 item 5.)
signatureVerifies :: ByteString -> ByteString -> Entity -> [(ByteString, Entity)] -> Bool
signatureVerifies target signerId signer included = isJust (signatureIn target signerId signer included)

-- | §7.3's @verifies_key_type@ over a resolved @system/peer@ (core 0.8.4.14 -L, §1.5
-- *Where this binds*): is its @key_type@ one this peer verifies? This peer verifies
-- @ed25519@ only. "A @key_type@ string whose code in this section's table is Reserved,
-- or that the table does not list ... is one the peer does not verify", and so is an
-- allocated one it does not implement (@ed448@, @ml-dsa-65@). An absent or non-text
-- @key_type@ is 'namesKeyType''s (core -C Am. 9 row 69), asked first. Read where a
-- verdict rests on verifying that identity alone — the request's @author@ (§5.2 step
-- 2), a single-sig @granter@ (§5.5), @keep@'s @signer@ (§6.2) — and, as "not
-- counted", over a multi-granter's signers.
verifiesKeyType :: Entity -> Bool
verifiesKeyType e = textField e "key_type" == Just "ed25519"

-- | core -C Am. 9 row 69 (§1.5 *Where this binds*, §5.2 step 2, §5.5's single-sig
-- signature): "An identity entity that names no @key_type@ string is not refused for
-- its key type. It verifies nothing: @401@ as an @author@, @403 capability_denied@ as
-- a granter." The @400 unsupported_key_type@ is for a string naming an algorithm this
-- peer does not verify. Asked BEFORE 'verifiesKeyType' at those two sites. BEFORE
-- (until 2026-12-21): an absent key_type was one this peer does not verify, 400
-- (keystone's reading A-HS-0815-1, which row 69 rules the other way).
namesKeyType :: Entity -> Bool
namesKeyType e = isJust (textField e "key_type")

-- | The first candidate in @included@ that 'signatureVerifies' accepts: located by
-- @target == target@ and @signer == signerId@ (C DRAFT 5 §2 item 2: "in
-- @included@, a reader finds candidates by @target@ and @signer@"), verified over
-- the hash asked about under the key of the signer asked about ('verifyOver'). Used
-- where a handler KEEPS what it found (§6.5's remaining bullet) — which one of
-- several that verify is irrelevant (nothing reads a difference, §2 item 1).
signatureIn :: ByteString -> ByteString -> Entity -> [(ByteString, Entity)] -> Maybe Entity
signatureIn target signerId signer included =
  case [e | (_, e) <- included, located e, verifyOver target e signer] of
    (e : _) -> Just e
    [] -> Nothing
  where
    located e =
      entType e == "system/signature"
        && bytesField e "target" == Just target
        && bytesField e "signer" == Just signerId

-- | Verify a raw Ed25519 signature over @msg@ under @pubkey@ (the §4.6
-- proof-of-possession check, where there is no @system/signature@ entity yet).
ed25519VerifyRaw :: ByteString -> ByteString -> ByteString -> Either String Bool
ed25519VerifyRaw pubkey msg sigBytes =
  either (Left . show) Right (Sig.ed25519Verify pubkey msg sigBytes)
