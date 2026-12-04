{-# LANGUAGE BangPatterns #-}
{-# LANGUAGE LambdaCase #-}

-- | Canonical ECF (Entity Canonical Form) CBOR encode / decode.
--
-- This is the hand-rolled canonical layer (A-005, 8th confirmation): a faithful
-- ECF codec OWNS the canonical guarantees regardless of any CBOR library —
--
--   * map keys sorted by ENCODED length then lexicographically over the encoded
--     key bytes (ENTITY-CBOR-ENCODING §2.2 Rule 2);
--   * minimal integer head form (Rule 1) — and full 'Word64' / -2^64 range,
--     NOT clamped to 'Int64';
--   * shortest-form float ladder (Rule 4 / Rule 4a, in "EntityCore.Codec.Float");
--   * definite lengths only (Rule 3); indefinite-length heads rejected on decode;
--   * recursive major-type-6 (tag) rejection on decode (§6.3 Option B) — N2;
--   * empty map = single byte @0xA0@ (N3), empty array = @0x80@.
--
-- == Laziness discipline (A-HS-002 — THE Haskell-specific watch-item)
--
-- The encoder accumulates output in a strict 'BS.ByteString' (NOT lazy
-- 'BL.ByteString' — lazy chunks would defer + leak). 'encode' builds a
-- 'BSB.Builder' and immediately forces it to a strict 'BS.ByteString' with
-- @BL.toStrict@; the result is bang-bound so no builder thunk escapes. The
-- map-key sort materialises @(encodedKeyBytes, encodedValueBytes)@ pairs
-- strictly before sorting — the sort key is the FORCED encoded bytes, never a
-- lazy thunk, so ordering is deterministic and no thunk chain survives the
-- fold. The decoder threads its cursor as a strict 'BS.ByteString' slice and
-- bang-binds each step; @decodeFully@ forces the decoded 'Value' (it is built
-- from strict-field constructors) so no thunk retains the input buffer.
module EntityCore.Codec.CBOR
  ( encode
  , decode
  , decodeSalvage
  , encodeKey
  ) where

import Control.Monad (when)
import Data.Bits (shiftL, shiftR, (.&.), (.|.))
import qualified Data.ByteString as BS
import qualified Data.ByteString.Builder as BSB
import qualified Data.ByteString.Lazy as BL
import Data.List (sortBy)
import Data.Ord (comparing)
import qualified Data.Text.Encoding as TE
import Data.Word (Word16, Word32, Word64, Word8)

import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Float (decodeFloat16, decodeFloat32, decodeFloat64, encodeFloatShortest)
import EntityCore.Codec.Value (Value (..))

-- ─────────────────────────────────────────────────────────────────────────────
-- Encode (total, pure; canonical by construction)
-- ─────────────────────────────────────────────────────────────────────────────

-- | Canonically ECF-encode a 'Value' to a strict 'BS.ByteString'. Total — the
-- model can only represent canonical-encodable shapes, so encode never fails.
encode :: Value -> BS.ByteString
encode v =
  let !out = BL.toStrict (BSB.toLazyByteString (buildValue v))
   in out

buildValue :: Value -> BSB.Builder
buildValue = \case
  VUInt n -> buildHead 0 (fromIntegral n)
  VNInt arg -> buildHead 1 (fromIntegral arg)
  VBytes bs -> buildHead 2 (fromIntegral (BS.length bs)) <> BSB.byteString bs
  VText t ->
    let !enc = TE.encodeUtf8 t -- UTF-8 BYTE length, not Text code-point length
     in buildHead 3 (fromIntegral (BS.length enc)) <> BSB.byteString enc
  VArray xs ->
    buildHead 4 (fromIntegral (length xs)) <> mconcat (map buildValue xs)
  VMap kvs -> buildMap kvs
  VFloat d -> BSB.byteString (encodeFloatShortest d)
  VBool b -> BSB.word8 (if b then 0xf5 else 0xf4)
  VNull -> BSB.word8 0xf6

-- | Encode a single value to its standalone canonical bytes (used as the map-key
-- sort key + by content_hash callers).
encodeKey :: Value -> BS.ByteString
encodeKey = encode

-- | Build a CBOR head: major type in the top 3 bits, then the minimal-length
-- argument (Rule 1). Carries the full 64-bit argument range.
buildHead :: Word8 -> Word64 -> BSB.Builder
buildHead major arg
  | arg < 24 = BSB.word8 (mt .|. fromIntegral arg)
  | arg <= 0xff = BSB.word8 (mt .|. 24) <> BSB.word8 (fromIntegral arg)
  | arg <= 0xffff = BSB.word8 (mt .|. 25) <> BSB.word16BE (fromIntegral arg)
  | arg <= 0xffffffff = BSB.word8 (mt .|. 26) <> BSB.word32BE (fromIntegral arg)
  | otherwise = BSB.word8 (mt .|. 27) <> BSB.word64BE arg
  where
    !mt = major `shiftL` 5

-- | Encode a map: sort entries by (encoded-key-length, encoded-key-bytes), then
-- emit head + each key/value. The sort key is the FORCED encoded key bytes
-- (A-HS-002): the @(kBytes, vBytes)@ pairs are bang-materialised before the
-- sort so ordering never depends on an unforced thunk.
buildMap :: [(Value, Value)] -> BSB.Builder
buildMap kvs =
  let !encoded = map (\(k, v) -> let !kb = encode k; !vb = encode v in (kb, vb)) kvs
      !sorted = sortBy (comparing (\(kb, _) -> (BS.length kb, kb))) encoded
   in buildHead 5 (fromIntegral (length sorted))
        <> mconcat (map (\(kb, vb) -> BSB.byteString kb <> BSB.byteString vb) sorted)

-- ─────────────────────────────────────────────────────────────────────────────
-- Decode (total Either; canonical-form enforcing; recursive tag rejection N2)
-- ─────────────────────────────────────────────────────────────────────────────

-- | Decode a single top-level canonical-ECF 'Value' from strict bytes. It answers
-- in TWO CLASSES, because §4.7 / §4.11 give them two codes and two remedies
-- (R-x of SWEEP-RECIPE-0.8.3.20-to-0.8.3.23):
--
--   * bytes that do NOT decode as CBOR — truncated, a reserved additional-info
--     value, a misplaced break, a wrong-type chunk, a two-byte simple value below
--     32, invalid UTF-8 in a text string, trailing bytes after the item — answer
--     'Truncated' / 'Malformed' / 'TrailingBytes' (→ 400 invalid_request);
--   * bytes that DO decode and are not canonical ECF answer 'NonCanonicalEcf',
--     'TagRejected' or 'DuplicateKey' — the non-canonical CLASS (→ 400
--     non_canonical_ecf), whatever the member and wherever it sits.
--
-- The order IS the partition: a well-formedness pass first ('liberalItem'), so a
-- frame that is both truncated and non-canonical is the framing arm ("your bytes
-- are truncated" is not "re-encode"). Then the strict pass, which names the member
-- it meets (a tag at any depth, §6.3; Rule 1; Rule 3; Rule 5; key order; shortest
-- float). Then §10.3's detection rule itself — re-encode and COMPARE (ENTITY-CBOR-
-- ENCODING §9.2, §5.4 (a)) — which is the only thing that sees a NaN that is not
-- Rule 4a's F9 7E00. Until this sweep every member but the tag answered
-- invalid_request, and a NaN payload (F9 7E01) was ADMITTED.
--
-- INVALID UTF-8 IS CLASSED AS "DOES NOT DECODE", as the go vanguard did: RFC 8949
-- §3.1 makes a text string's content UTF-8, and ECF §9.2 lists "Validate UTF-8" as
-- its own decoder MUST beside item 1's canonical refusal. A WELL-FORMED simple value
-- ECF has no value for (undefined, an unassigned simple) decodes as CBOR, so it is
-- non-canonical. Both are the recipe's ⚠ unsure items, classified the cohort's way.
decode :: BS.ByteString -> Either CodecError Value
decode bs = do
  (_, !rest) <- liberalItem bs
  if BS.null rest
    then Right ()
    else Left (TrailingBytes ("decode: " ++ show (BS.length rest) ++ " trailing byte(s)"))
  (!v, _) <- either (Left . asNonCanonical) Right (decodeItem bs)
  if encode v == bs
    then Right v
    else Left (NonCanonicalEcf "bytes differ from their canonical re-encoding (ECF §10.3)")

-- | Every refusal the STRICT pass makes after the well-formedness pass accepted the
-- bytes is a member of the non-canonical class. The member's own constructor is kept
-- where it has one (diagnostics); anything else is re-labelled, never re-classed.
asNonCanonical :: CodecError -> CodecError
asNonCanonical e = case e of
  NonCanonicalEcf _ -> e
  TagRejected _ -> e
  DuplicateKey _ -> e
  other -> NonCanonicalEcf (show other)

-- | Parse @bs@ for the sole purpose of REPORTING a rejection, not of accepting one:
-- it is 'decode''s well-formedness pass, which READS every non-canonical member — a
-- tag is looked through, a non-minimal or indefinite head is read for its value, a
-- duplicate or out-of-order key is kept, any simple value reads as null — so the
-- caller can locate the @request_id@ of a frame 'decode' refused (§4.11: "correlated
-- by request_id where the id is available"). Trailing bytes are not checked.
--
-- Used by ONE wire caller, 'EntityCore.Wire.salvageRequestId'. That is not a
-- weakening of any reject: the frame is still rejected, the salvage result yields
-- one string and is never turned into an entity, stored, or forwarded, so §6.3's
-- MUST NOT strip / preserve / interpret all hold. The ingestion path uses 'decode'.
-- (It replaces @decodeAllowTags@, which looked through tags only and was strict
-- about everything else, so a frame whose request_id was itself non-minimal or
-- indefinite answered uncorrelated.)
decodeSalvage :: BS.ByteString -> Either CodecError Value
decodeSalvage bs = fst <$> liberalItem bs

-- ── the well-formedness pass ─────────────────────────────────────────────────

-- | Read one WELL-FORMED CBOR item (RFC 8949 §3, Appendix C) and nothing stricter:
-- non-minimal heads, indefinite lengths, tags, duplicate and out-of-order keys,
-- every float width and every simple value are READ. What it refuses is what does
-- not decode: truncation, additional-info 28–30, a break outside an indefinite
-- item, an indefinite head on a major type that has none, a chunk of the wrong type
-- inside an indefinite string, a two-byte simple value below 32, invalid UTF-8.
liberalItem :: BS.ByteString -> Either CodecError (Value, BS.ByteString)
liberalItem bs = case BS.uncons bs of
  Nothing -> Left (Truncated "decode: empty input")
  Just (!ib, !rest) ->
    let !major = ib `shiftR` 5
        !ai = ib .&. 0x1f
     in if ai >= 28 && ai <= 30
          then Left (Malformed ("reserved additional-info " ++ show ai))
          else case major of
            0 -> do (!a, !r) <- definite ai rest; Right (VUInt a, r)
            1 -> do (!a, !r) <- definite ai rest; Right (VNInt a, r)
            2 -> do (!b, !r) <- liberalString 2 ai rest; Right (VBytes b, r)
            3 -> do
              (!b, !r) <- liberalString 3 ai rest
              case TE.decodeUtf8' b of
                Left _ -> Left (Malformed "text: invalid UTF-8")
                Right !t -> Right (VText t, r)
            4 -> do
              (!xs, !r) <- liberalCollect ai rest liberalItem
              Right (VArray xs, r)
            5 -> do
              (!kvs, !r) <- liberalCollect ai rest liberalPair
              Right (VMap kvs, r)
            6 -> do
              -- Looked THROUGH, never kept: the tag is reported by the strict pass.
              (_, !r) <- definite ai rest
              liberalItem r
            _ -> liberalSimple ai rest
  where
    definite ai r
      | ai == 31 = Left (Malformed "indefinite-length head on a type that has none")
      | otherwise = liberalArg ai r

liberalPair :: BS.ByteString -> Either CodecError ((Value, Value), BS.ByteString)
liberalPair r = do
  (!k, !r1) <- liberalItem r
  (!v, !r2) <- liberalItem r1
  Right ((k, v), r2)

-- | A container's elements: @ai@ 31 reads to the break, anything else reads the
-- head's count (minimal or not). Each element consumes at least one byte, so a
-- huge declared count ends in 'Truncated', never in a long loop over nothing.
liberalCollect ::
  Word8 -> BS.ByteString -> (BS.ByteString -> Either CodecError (a, BS.ByteString)) -> Either CodecError ([a], BS.ByteString)
liberalCollect ai rest0 el
  | ai == 31 = indef [] rest0
  | otherwise = do
      (!n, !r) <- liberalArg ai rest0
      counted [] n r
  where
    counted acc 0 r = Right (reverse acc, r)
    counted acc k r = do
      (!e, !r') <- el r
      counted (e : acc) (k - 1) r'
    indef acc r = case BS.uncons r of
      Nothing -> Left (Truncated "indefinite item: no break")
      Just (0xff, r') -> Right (reverse acc, r')
      Just _ -> do
        (!e, !r') <- el r
        indef (e : acc) r'

-- | A string's payload: definite, or indefinite as chunks of the SAME major type,
-- each definite, up to the break. Lengths are compared before any conversion, so
-- a 2^64-1 length is 'Truncated' rather than a negative 'Int'.
liberalString :: Word8 -> Word8 -> BS.ByteString -> Either CodecError (BS.ByteString, BS.ByteString)
liberalString major ai rest0
  | ai == 31 = chunks [] rest0
  | otherwise = do
      (!n, !r) <- liberalArg ai rest0
      liberalTake n r
  where
    chunks acc r = case BS.uncons r of
      Nothing -> Left (Truncated "indefinite string: no break")
      Just (0xff, r') -> Right (BS.concat (reverse acc), r')
      Just (cb, r')
        | cb `shiftR` 5 /= major || cb .&. 0x1f >= 28 ->
            Left (Malformed "indefinite string: a chunk of the wrong type")
        | otherwise -> do
            (!n, !r1) <- liberalArg (cb .&. 0x1f) r'
            (!c, !r2) <- liberalTake n r1
            -- RFC 8949 §3.2.3: each text chunk is itself a valid text string.
            case (major, TE.decodeUtf8' c) of
              (3, Left _) -> Left (Malformed "text chunk: invalid UTF-8")
              _ -> chunks (c : acc) r2

liberalTake :: Word64 -> BS.ByteString -> Either CodecError (BS.ByteString, BS.ByteString)
liberalTake n r
  | toInteger n > toInteger (BS.length r) = Left (Truncated ("need " ++ show n ++ " bytes, have " ++ show (BS.length r)))
  | otherwise = Right (BS.splitAt (fromIntegral n) r)

-- | A head argument read for its VALUE, minimal or not (@ai@ 0..27 only).
liberalArg :: Word8 -> BS.ByteString -> Either CodecError (Word64, BS.ByteString)
liberalArg ai r
  | ai < 24 = Right (fromIntegral ai, r)
  | ai <= 27 = do
      (!w, !r') <- liberalTake (2 ^ (fromIntegral ai - 24 :: Int)) r
      Right (beWord w, r')
  | otherwise = Left (Malformed ("additional-info " ++ show ai ++ " has no argument"))

-- | Major type 7, liberally: every simple value and every float width READ. A
-- simple value ECF has no value for reads as null (it is refused, as the
-- non-canonical member it is, by the strict pass).
liberalSimple :: Word8 -> BS.ByteString -> Either CodecError (Value, BS.ByteString)
liberalSimple ai rest = case ai of
  20 -> Right (VBool False, rest)
  21 -> Right (VBool True, rest)
  24 -> do
    (!w, !r) <- liberalTake 1 rest
    if BS.head w < 32
      then Left (Malformed "two-byte simple value below 32 (RFC 8949 §3.3)")
      else Right (VNull, r)
  25 -> do (!w, !r) <- liberalTake 2 rest; Right (VFloat (decodeFloat16 (fromIntegral (beWord w))), r)
  26 -> do (!w, !r) <- liberalTake 4 rest; Right (VFloat (decodeFloat32 (fromIntegral (beWord w))), r)
  27 -> do (!w, !r) <- liberalTake 8 rest; Right (VFloat (decodeFloat64 (beWord w)), r)
  31 -> Left (Malformed "a break with no indefinite item open")
  _ -> Right (VNull, rest) -- null, undefined, unassigned 0..19: well-formed

-- ── the strict pass ──────────────────────────────────────────────────────────

-- | Decode one item, returning it and the remaining bytes. Cursor is a strict
-- slice; each step is bang-bound.
decodeItem :: BS.ByteString -> Either CodecError (Value, BS.ByteString)
decodeItem bs = case BS.uncons bs of
  Nothing -> Left (Truncated "decode: empty input")
  Just (!ib, !rest) ->
    let !major = ib `shiftR` 5
        !ai = ib .&. 0x1f
     in case major of
          0 -> do (!arg, !r) <- readArg ai rest; Right (VUInt arg, r)
          1 -> do (!arg, !r) <- readArg ai rest; Right (VNInt arg, r)
          2 -> do
            (!len, !r) <- readArg ai rest
            (!payload, !r') <- takeN (fromIntegral len) r
            Right (VBytes payload, r')
          3 -> do
            (!len, !r) <- readArg ai rest
            (!payload, !r') <- takeN (fromIntegral len) r
            case TE.decodeUtf8' payload of
              Left _ -> Left (NonCanonicalEcf "text: invalid UTF-8")
              Right !t -> Right (VText t, r')
          4 -> do
            (!len, !r) <- readArg ai rest
            decodeArray (fromIntegral len) r
          5 -> do
            (!len, !r) <- readArg ai rest
            decodeMap (fromIntegral len) r
          -- §6.3 / N2 (ECF 1.10): a major-type-6 item ANYWHERE in the frame —
          -- data, envelope, entity wrapper, or wrapping the whole frame — is
          -- rejected. Not interpreted, not stripped, not preserved.
          6 -> Left (TagRejected ("tag major-type-6 (ai=" ++ show ai ++ ") on the wire"))
          7 -> decodeSimpleOrFloat ai rest
          _ -> Left (NonCanonicalEcf "decode: impossible major type")

-- | Read a head argument per the additional-info value, enforcing MINIMAL
-- encoding (Rule 1): a 1/2/4/8-byte argument that would fit in a shorter form
-- is non-canonical. Rejects indefinite (31) and reserved (28..30).
readArg :: Word8 -> BS.ByteString -> Either CodecError (Word64, BS.ByteString)
readArg ai bs
  | ai < 24 = Right (fromIntegral ai, bs)
  | ai == 24 = do
      (!w, !r) <- takeN 1 bs
      let !v = fromIntegral (BS.head w)
      if v < 24 then Left (NonCanonicalEcf "int: non-minimal 1-byte arg") else Right (v, r)
  | ai == 25 = do
      (!w, !r) <- takeN 2 bs
      let !v = beWord w
      if v <= 0xff then Left (NonCanonicalEcf "int: non-minimal 2-byte arg") else Right (v, r)
  | ai == 26 = do
      (!w, !r) <- takeN 4 bs
      let !v = beWord w
      if v <= 0xffff then Left (NonCanonicalEcf "int: non-minimal 4-byte arg") else Right (v, r)
  | ai == 27 = do
      (!w, !r) <- takeN 8 bs
      let !v = beWord w
      if v <= 0xffffffff then Left (NonCanonicalEcf "int: non-minimal 8-byte arg") else Right (v, r)
  | ai == 31 = Left (NonCanonicalEcf "indefinite-length head forbidden in ECF")
  | otherwise = Left (NonCanonicalEcf ("reserved additional-info " ++ show ai))

-- | Big-endian fold of up to 8 bytes into a 'Word64'.
beWord :: BS.ByteString -> Word64
beWord = BS.foldl' (\ !acc b -> (acc `shiftL` 8) .|. fromIntegral b) 0

-- | Split off exactly @n@ bytes or fail with 'Truncated'.
takeN :: Int -> BS.ByteString -> Either CodecError (BS.ByteString, BS.ByteString)
takeN n bs
  | n < 0 = Left (NonCanonicalEcf "negative length")
  | BS.length bs < n = Left (Truncated ("need " ++ show n ++ " bytes, have " ++ show (BS.length bs)))
  | otherwise = Right (BS.splitAt n bs)

decodeArray :: Int -> BS.ByteString -> Either CodecError (Value, BS.ByteString)
decodeArray = go []
  where
    go acc 0 r = Right (VArray (reverse acc), r)
    go acc k r = do
      (!v, !r') <- decodeItem r
      go (v : acc) (k - 1) r'

-- | Decode a map of @n@ entries, enforcing canonical key order
-- (length-then-lex over encoded key bytes) AND duplicate-key rejection (N3
-- neighborhood). The previous key's encoded bytes thread through so each new
-- key is checked to be strictly greater.
decodeMap :: Int -> BS.ByteString -> Either CodecError (Value, BS.ByteString)
decodeMap total = go [] Nothing total
  where
    go acc _ 0 r = Right (VMap (reverse acc), r)
    go acc prevKey k r = do
      (!key, !r1) <- decodeItem r
      (!val, !r2) <- decodeItem r1
      let !kb = encode key
      case prevKey of
        Nothing -> pure ()
        Just !pb -> when (keyOrder pb kb /= LT) $
          if pb == kb
            then Left (DuplicateKey "map: duplicate key")
            else Left (NonCanonicalEcf "map: keys not in canonical order")
      go ((key, val) : acc) (Just kb) (k - 1) r2

-- | Canonical key order: by encoded length, then lexicographic over bytes.
keyOrder :: BS.ByteString -> BS.ByteString -> Ordering
keyOrder a b = compare (BS.length a) (BS.length b) <> compare a b

-- | Decode a major-type-7 head: false/true/null, or a float (f16/f32/f64).
-- Rejects @undefined@ (0xf7) and any simple value not in ECF, and enforces
-- shortest-float (a value that would fit in a narrower width is non-canonical).
decodeSimpleOrFloat :: Word8 -> BS.ByteString -> Either CodecError (Value, BS.ByteString)
decodeSimpleOrFloat ai rest = case ai of
  20 -> Right (VBool False, rest)
  21 -> Right (VBool True, rest)
  22 -> Right (VNull, rest)
  23 -> Left (Unsupported "undefined (0xf7) not used in ECF")
  25 -> do
    (!w, !r) <- takeN 2 rest
    Right (VFloat (decodeFloat16 (fromIntegral (beWord w) :: Word16)), r)
  26 -> do
    (!w, !r) <- takeN 4 rest
    let !d = decodeFloat32 (fromIntegral (beWord w) :: Word32)
    if encodeFloatShortest d == BS.cons 0xfa w
      then Right (VFloat d, r)
      else Left (NonCanonicalEcf "float32 not shortest")
  27 -> do
    (!w, !r) <- takeN 8 rest
    let !d = decodeFloat64 (beWord w)
    if encodeFloatShortest d == BS.cons 0xfb w
      then Right (VFloat d, r)
      else Left (NonCanonicalEcf "float64 not shortest")
  24 -> Left (Unsupported "simple value with 1-byte arg not in ECF")
  _ -> Left (Unsupported ("simple value ai=" ++ show ai ++ " not in ECF"))
