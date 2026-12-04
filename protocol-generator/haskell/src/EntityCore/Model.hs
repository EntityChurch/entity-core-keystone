{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE OverloadedStrings #-}
{-# LANGUAGE StrictData #-}

-- | The materialized entity @{type, data, content_hash}@ (V7 §1.1, §3.4) and the
-- protocol envelope (§3.1). Sits directly on the S2 codec: 'entityHash' is
-- @varint(0x00) ‖ SHA-256(ECF{type,data})@ (the §9.1 floor) and entities
-- serialize through 'EntityCore.Codec.encode'.
--
-- Spec-first note: an entity's content_hash covers only @{type, data}@ (§1.1);
-- the wire form additionally carries @content_hash@ as a field so entities are
-- self-describing across serialization (§3.1). The two forms are kept distinct —
-- 'makeEntity' never hashes the content_hash field.
--
-- Strict-fields discipline (A-HS-002): 'Entity' / 'Envelope' fields are strict
-- ('StrictData'); a decoded entity does not retain the input buffer through a
-- thunk chain. The wire bytes themselves are strict 'BS.ByteString'.
module EntityCore.Model
  ( Entity (..)
  , makeEntity
  , Envelope (..)
    -- * Field accessors (data is a CBOR map)
  , mapGet
  , field
  , textField
  , bytesField
  , uintField
  , entityField
  , entityListField
    -- * Wire form
  , entityToCbor
  , entityOfCbor
  , envelopeToCbor
  , envelopeOfCbor
  , includedGet
  , envelopeName
    -- * Misc
  , hexOf
  ) where

import Control.DeepSeq (NFData (..))
import Crypto.Hash (Digest, SHA256, hash)
import qualified Data.ByteArray as BA
import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.List (sortOn)
import Data.Text (Text)
import qualified Data.Text as T
import Data.Word (Word64)
import Numeric (showHex)

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Value (Value (..))
import EntityCore.Codec.Varint (varintDecode)
import EntityCore.ContentHash (entityContentHash)

-- | A materialized entity. @entHash@ is the 33-byte content_hash (format byte
-- @0x00@ + 32-byte SHA-256 digest) under the ecfv1-sha256 floor.
data Entity = Entity
  { entType :: Text
  , entData :: Value
  , entHash :: ByteString
  }
  deriving (Eq, Show)

instance NFData Entity where
  rnf (Entity t d h) = rnf t `seq` rnf d `seq` rnf h

-- | Construct a materialized entity, computing its content_hash under the
-- ecfv1-sha256 floor (format_code 0).
makeEntity :: Text -> Value -> Entity
makeEntity !typ !dataV =
  let !h = entityContentHash typ dataV
   in Entity typ dataV h

-- ── CBOR field helpers (data is a Map) ───────────────────────────────────────

-- | Look up @key@ in a CBOR map value.
mapGet :: Value -> Text -> Maybe Value
mapGet (VMap kvs) key =
  foldr (\(k, v) acc -> case k of VText t | t == key -> Just v; _ -> acc) Nothing kvs
mapGet _ _ = Nothing

-- | Look up a field in the entity's @data@ map.
field :: Entity -> Text -> Maybe Value
field e = mapGet (entData e)

textField :: Entity -> Text -> Maybe Text
textField e key = case field e key of Just (VText s) -> Just s; _ -> Nothing

bytesField :: Entity -> Text -> Maybe ByteString
bytesField e key = case field e key of Just (VBytes s) -> Just s; _ -> Nothing

uintField :: Entity -> Text -> Maybe Word64
uintField e key = case field e key of Just (VUInt n) -> Just n; _ -> Nothing

-- | Decode a nested @value@ at @key@ as an entity (recomputing + validating its
-- hash). 'Nothing' if the field is absent or not a well-formed entity map.
entityField :: Entity -> Text -> Maybe Entity
entityField e key = case field e key of
  Just v -> either (const Nothing) Just (entityOfCbor v)
  Nothing -> Nothing

-- | Decode an ARRAY of nested entities at @key@.
--
-- GUIDE-CONFORMANCE §7a.1's @reentry_granters@ / @reentry_cap_signatures@ are
-- plural carriers [0.8.2.19] — arrays, with the single-granter case an array of
-- one. 'Nothing' means the key is absent or is not a list; an array whose members
-- do not all decode is a MALFORMED carrier and is also 'Nothing', never a silently
-- shorter list, because the caller's all-or-none test would then read a partial
-- credential as a complete one.
entityListField :: Entity -> Text -> Maybe [Entity]
entityListField e key = case field e key of
  Just (VArray l) -> traverse (either (const Nothing) Just . entityOfCbor) l
  _ -> Nothing

-- ── wire form: entity carries its content_hash ───────────────────────────────

entityToCbor :: Entity -> Value
entityToCbor e =
  VMap
    [ (VText "type", VText (entType e))
    , (VText "data", entData e)
    , (VText "content_hash", VBytes (entHash e))
    ]

-- | Parse a wire entity, recomputing the hash from @{type,data}@ and validating
-- it against the carried content_hash per entity fidelity (§1.8). Returns the
-- recomputed-canonical entity (we trust our hash, not the wire bytes —
-- §5.2 validate-before-trust).
entityOfCbor :: Value -> Either CodecError Entity
entityOfCbor c = do
  typ <- case mapGet c "type" of
    Just (VText s) -> Right s
    _ -> Left (Unsupported "entity: missing/invalid type")
  dataV <- case mapGet c "data" of
    Just d -> Right d
    Nothing -> Left (Unsupported "entity: missing data")
  let !e = makeEntity typ dataV
  case mapGet c "content_hash" of
    -- §1.2 (0.8.3.8/.12): "What is emitted and refused is a CODE in an address —
    -- a hash, a key, a peer_id", and a peer "MUST refuse one it receives with the
    -- table's unsupported code — 400 unsupported_content_hash_format". A carried
    -- hash whose FORMAT is anything but 0x00 (the only format this peer recomputes
    -- at ingest) is refused as that, decided BEFORE the recompute: nothing was
    -- mis-hashed, the address names an algorithm we do not run. It read
    -- 400 hash_mismatch until 2026-10-01.
    --
    -- The format is a VARINT (§7.3), so it is DECODED, never read as a first byte:
    -- a malformed varint is not "a code we do not run" and keeps its old answer
    -- (the carried hash cannot bind -> hash_mismatch below).
    Just (VBytes h)
      | Right (code, _) <- varintDecode h
      , code /= 0x00 ->
          Left (UnsupportedHashFormat code)
    -- §1.8 fidelity is the SAME RESOLUTION-INTEGRITY CAUSE as a mis-keyed
    -- `included` entry, one level in: the encoding is canonical and carries no
    -- tag, and what is false is the claim the content_hash makes. §5.2a pins that
    -- cause to 400 hash_mismatch [MUST] and rules non_canonical_ecf non-conformant
    -- there (0.8.2.24 N4/N5) — so both arms answer HashMismatch.
    Just (VBytes h) | h /= entHash e -> Left (HashMismatch "entity: content_hash mismatch (§1.8 fidelity)")
    _ -> Right e

-- ── envelope (§3.1) ──────────────────────────────────────────────────────────

-- | A protocol envelope: a root entity plus the @included@ set keyed by content
-- hash. The included set MUST survive every dispatch surface, request and result
-- side (N5).
data Envelope = Envelope
  { envRoot :: Entity
  , envIncluded :: [(ByteString, Entity)] -- ^ key = entity content_hash bytes
  }
  deriving (Eq, Show)

instance NFData Envelope where
  rnf (Envelope r inc) = rnf r `seq` rnf inc

includedGet :: Envelope -> ByteString -> Maybe Entity
includedGet env h = lookup h (envIncluded env)

-- | The wire map. Carried-request DRAFT 7 (F121): @included@ is present only when it
-- has entries — @{root}@ and @{root, included: {}}@ are two envelopes with one name,
-- so a receiver refuses the second, and this encoder never writes it.
envelopeToCbor :: Envelope -> Value
envelopeToCbor env =
  let inc = map (\(k, e) -> (VBytes k, entityToCbor e)) (envIncluded env)
   in VMap
        ( (VText "root", entityToCbor (envRoot env))
            : [(VText "included", VMap inc) | not (null inc)]
        )

-- | The receive boundary's envelope parse (§3.1, §3.3, §4.11; 0.8.3.27 — was carried-request DRAFT 7 §3.1, §3a,
-- §6.3 @put@ step 1). Every failure here is refused before admission and the
-- refusal names NO @request@: each is something anyone on the path can make from an
-- honest request. In order:
--
-- 1. __The wire wrapper is closed (F121).__ The envelope map holds @root@ and, when
--    it has entries, @included@, and nothing else; every entity map DIRECTLY in it
--    (the root, each @included@ value) holds exactly @type@, @data@, @content_hash@.
--    A key count on map heads, never a pass over content, and never applied below
--    the wrapper: an envelope or entity held in @data@ is content, open as content.
--    -> @400 invalid_request@.
-- 2. __Each is a @core/entity@:__ a non-empty text @type@, @data@, and a
--    @content_hash@ byte string (F119: a root with no @content_hash@ is not an
--    entity, never run). -> @400 invalid_request@.
-- 3. __The hash's format (the DRAFT 7 width rule),__ for every @content_hash@ and
--    every @included@ key: one that does not decode as a @system/hash@ (empty, a
--    truncated varint, the format prefix with no digest) -> @400 invalid_request@; a
--    code this peer does not run, reserved or unallocated, WHATEVER ITS LENGTH ->
--    @400 unsupported_content_hash_format@ (a reserved code's width in §1.2 is an
--    earmark, not a fact); a code it runs (0x00) at the wrong total length ->
--    @400 invalid_request@.
-- 4. __Binding:__ a @content_hash@ that is not the hash recomputed over
--    @{type, data}@, or an @included@ key that is not its entity's hash ->
--    @400 hash_mismatch@.
--
-- Only an envelope that passes all four is named ('envelopeName').
envelopeOfCbor :: Value -> Either CodecError Envelope
envelopeOfCbor c = do
  -- Amendment DRAFT 2, D-4: CAUSE-MAJOR. Each cause is judged over EVERY entity
  -- and hash before the next cause is judged at all, so the first failing CAUSE's
  -- code is emitted whatever the order of the @included@ keys: closed wrapper ->
  -- entity test over every entity -> hash format over every hash -> root binding
  -- -> the @included@ key bindings. Until DRAFT 2 this ran entity-major (each
  -- @included@ entry through all its tests in turn), so a not-entity entry and a
  -- mis-keyed one together answered @invalid_request@ or @hash_mismatch@ by how
  -- their keys sorted.
  (rootC, incKvs) <- wrapper c
  let entities = rootC : map snd incKvs
  -- the entity test, every entity
  mapM_ entityTest entities
  -- hash format, every hash: each content_hash, then each included key
  --
  -- Amendment DRAFT 3, D-12 (F154): inside this cause MALFORMED WINS, whatever
  -- the order. Every hash is classified first ('hashForm'), then the cause answers
  -- invalid_request if ANY is malformed and unsupported_content_hash_format only
  -- otherwise. Until DRAFT 3 the first failing hash in the walk decided, so an
  -- unsupported key sorting ahead of a wrong-width SHA-256 key answered
  -- unsupported_content_hash_format.
  mapM_ (\(k, _) -> case k of VBytes _ -> Right (); _ -> invalid "envelope: included key not a byte string") incKvs
  let verdicts =
        [hashForm h | e <- entities, Just (VBytes h) <- [mapGet e "content_hash"]]
          ++ [hashForm h | (VBytes h, _) <- incKvs]
      isFormat e = case e of UnsupportedHashFormat _ -> True; _ -> False
  case ([v | v@(Left e) <- verdicts, not (isFormat e)], [v | v@(Left e) <- verdicts, isFormat e]) of
    (bad : _, _) -> bad
    ([], fmt : _) -> fmt
    ([], []) -> Right ()
  -- root binding
  root <- entityOfCbor rootC
  -- the included key bindings (an entry's own content_hash binding and its key)
  included <- mapM parseIncluded incKvs
  Right (Envelope root included)
  where
    invalid = Left . Unsupported
    wrapper (VMap kvs) = do
      let keys = [k | (VText k, _) <- kvs]
      if length keys /= length kvs || any (`notElem` ["root", "included"]) keys
        then invalid "envelope: a key the wire wrapper does not define (F121)"
        else Right ()
      rootC <- maybe (invalid "envelope: missing root") Right (lookup (VText "root") kvs)
      incKvs <- case lookup (VText "included") kvs of
        Nothing -> Right []
        Just (VMap []) -> invalid "envelope: included present with no entries (DRAFT 7)"
        Just (VMap ikvs) -> Right ikvs
        Just _ -> invalid "envelope: included not a map"
      entityShape rootC
      mapM_ (entityShape . snd) incKvs
      Right (rootC, incKvs)
    wrapper _ = invalid "envelope: not a map"
    entityShape (VMap kvs)
      | length kvs == 3
      , all (\k -> lookup (VText k) kvs /= Nothing) ["type", "data", "content_hash"] =
          Right ()
    entityShape (VMap _) = invalid "envelope: an entity map holds a key beside type, data, content_hash, or lacks one (F121, F119)"
    entityShape _ = invalid "envelope: an entity is not a map"
    parseIncluded (VBytes h, v) = do
      e <- entityOfCbor v
      -- §3.1: included content_hash MUST match the map key. §5.2a pins the
      -- disposition for refusing it at the decode boundary to 400 hash_mismatch
      -- [MUST] (0.8.2.24 N4/N5) — see 'HashMismatch'. This answered
      -- NonCanonicalEcf until then, which §5.2a names non-conformant here.
      if h /= entHash e
        then Left (HashMismatch "envelope: included key != entity content_hash")
        else Right (h, e)
    parseIncluded _ = invalid "envelope: included key not a byte string"

-- | The @core/entity@ test on one entity of the wire wrapper (F119): a non-empty
-- text @type@ and a @content_hash@ byte string ('envelopeOfCbor''s shape check has
-- already required the three keys).
entityTest :: Value -> Either CodecError ()
entityTest c = do
  case mapGet c "type" of
    Just (VText t) | not (T.null t) -> Right ()
    _ -> Left (Unsupported "entity: type absent, not text, or empty")
  case mapGet c "content_hash" of
    Just (VBytes _) -> Right ()
    _ -> Left (Unsupported "entity: content_hash absent or not a byte string (F119)")

-- | The DRAFT 7 width rule (§6.3 @put@ step 1, §1.2) on one @system/hash@. A length
-- is checked only against a code this peer runs.
--
-- Amendment DRAFT 3, D-12's per-hash classification (as §6.3 @put@ step 1 orders
-- it): a hash that does not decode — a truncated varint, an EMPTY DIGEST (the
-- format byte alone; §6.3 step 1 names it) — is malformed; one whose format this
-- peer does not run is unsupported whatever its (non-empty) length; one whose
-- format it runs, at the wrong width, is malformed. 'envelopeOfCbor' then lets a
-- malformed verdict win over an unsupported one across the envelope.
hashForm :: ByteString -> Either CodecError ()
hashForm h = case varintDecode h of
  Left _ -> Left (Unsupported "hash: does not decode (empty or truncated varint)")
  Right (_, digest) | BS.null digest -> Left (Unsupported "hash: empty digest (does not decode)")
  Right (code, digest)
    | code /= 0x00 -> Left (UnsupportedHashFormat code)
    | BS.length digest /= 32 -> Left (Unsupported "hash: wrong length for ecfv1-sha256")
    | otherwise -> Right ()

-- | §3.3 (0.8.3.27): the envelope's NAME, carried as @request@ by a
-- response to it and matched by the caller.
--
-- @0x00 ‖ SHA-256(ECF([root.content_hash, k_1 … k_n]))@: an ECF array of the
-- root's content hash, then every @included@ key in ECF §1.3 order (encoded length
-- first, then bytewise). It reuses the hashes the envelope carries, so it costs one
-- SHA-256 over a few dozen bytes per entity and never a second pass over content.
-- A responder computes it only over an envelope 'envelopeOfCbor' accepted, where
-- every listed hash binds and the wrapper carries nothing else: then one name is one
-- envelope. One function, used by the caller and the responder.
envelopeName :: Envelope -> ByteString
envelopeName env =
  let keys = dedupe (sortOn (\k -> let b = encode (VBytes k) in (BS.length b, b)) (map fst (envIncluded env)))
      preimage = encode (VArray (VBytes (entHash (envRoot env)) : map VBytes keys))
   in BS.cons 0x00 (BA.convert (hash preimage :: Digest SHA256))
  where
    dedupe (a : b : r) | a == b = dedupe (b : r)
    dedupe (a : r) = a : dedupe r
    dedupe [] = []

-- | Lowercase hex of a byte string (path keys; §3.5 invariant pointer).
hexOf :: ByteString -> Text
hexOf = T.pack . concatMap byteHex . BS.unpack
  where
    byteHex w = let s = showHex w "" in if length s == 1 then '0' : s else s
