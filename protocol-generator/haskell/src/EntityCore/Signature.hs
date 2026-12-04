{-# LANGUAGE BangPatterns #-}

-- | Ed25519 + Ed448 signing / verification (V7 §7.3) via crypton — native.
--
-- Both algorithms are RFC-8032 deterministic (no RNG: a fixed seed + fixed
-- message gives a fixed signature). Ed25519 is the §9.1 floor (32-byte pubkey,
-- 64-byte signature); Ed448 is the crypto-agility higher bar (57-byte pubkey,
-- 114-byte signature) — NATIVE here via crypton, the headline data point: Haskell
-- is the first peer with native FULL agility incl. Ed448 (A-HS-007).
--
-- == What is signed
--
-- The PROTOCOL signing path (§7.3) signs over the @content_hash@ bytes. The
-- codec CORPUS @signature.*@ vectors, however, sign over the ECF preimage
-- (@ECF{type,data}@) — the locked-corpus convention (cf. Swift A-SW-007). Both
-- are just "sign these bytes"; this module signs whatever message it is given.
-- 'EntityCore.ContentHash.ecfOfEntity' produces the corpus message;
-- 'EntityCore.ContentHash.contentHash' produces the protocol message.
module EntityCore.Signature
  ( -- * Ed25519 (the §9.1 floor)
    ed25519PubkeyFromSeed
  , ed25519Sign
  , ed25519Verify
  , ed25519ScalarCanonical
  , ed25519StrictRefusal
  , ed25519L
    -- * Ed448 (crypto-agility, native)
  , ed448PubkeyFromSeed
  , ed448Sign
  , ed448Verify
  ) where

import qualified Crypto.Error as CE
import qualified Crypto.PubKey.Ed25519 as Ed25519
import qualified Crypto.PubKey.Ed448 as Ed448
import qualified Data.ByteArray as BA
import qualified Data.ByteString as BS
import Data.Maybe (isNothing)

import EntityCore.Codec.Error (CodecError (..))

-- ── Ed25519 ──────────────────────────────────────────────────────────────────

-- | Derive the 32-byte Ed25519 public key from a 32-byte seed.
ed25519PubkeyFromSeed :: BS.ByteString -> Either CodecError BS.ByteString
ed25519PubkeyFromSeed seed = do
  !sk <- secretKey25519 seed
  Right (BA.convert (Ed25519.toPublic sk))

-- | Deterministically sign @msg@ with the 32-byte seed, returning the 64-byte
-- signature.
ed25519Sign :: BS.ByteString -> BS.ByteString -> Either CodecError BS.ByteString
ed25519Sign seed msg = do
  !sk <- secretKey25519 seed
  let !pk = Ed25519.toPublic sk
      !sig = Ed25519.sign sk pk msg
  Right (BA.convert sig)

-- | Verify a 64-byte Ed25519 signature over @msg@ under a 32-byte public key,
-- STRICTLY, with EXACTLY the refusal set of post-0.8.3.30 C DRAFT 5 §2 item 7
-- (core §7.3, RFC 8032 §5.1.7):
--
--   * @S >= L@ (F175: anyone can compute @S + L@ from public bytes);
--   * a non-canonical encoding of @A@ or @R@ (@y >= p@, or @x = 0@ with the sign
--     bit set), or one that decodes to no curve point;
--   * @A@ or @R@ of small order (@[8]P@ is the identity);
--   * the cofactorless equation @[S]B = R + [k]A@ fails.
--
-- Everything else verifies — refusing MORE is non-conformant too, so there is no
-- prime-order-subgroup check (a mixed-order @A@ whose @k@ is a multiple of 8
-- verifies).
--
-- crypton 1.1.5's own @ed25519_sign_open@ (cbits/ed25519/ed25519.c) is NOT this
-- set: it rejects only @RS[63] & 224@ (S >= 2^253, so @S + L@ verifies whenever
-- @S + L < 2^253@), reduces a non-canonical @y@, and does not test small order.
-- So the first three refusals are explicit pre-checks here ('ed25519StrictRefusal',
-- pure 'Integer' arithmetic over RFC 8032 §5.1.3's decoding), and crypton supplies
-- only the cofactorless equation: it recomputes @R' = [S]B - [k]A@ and compares its
-- ENCODING with the 32 bytes of @R@, which — @R@ already proven canonical — is
-- point equality. Measured per vector against
-- @shared/test-vectors/ed25519-strict/@ (StrictSpec), not assumed. Every
-- verification in the peer (the entity signature, the session proof's raw verify)
-- goes through here.
ed25519Verify :: BS.ByteString -> BS.ByteString -> BS.ByteString -> Either CodecError Bool
ed25519Verify pubkey msg sigBytes = do
  !pk <- mapCrypto "ed25519 pubkey" (Ed25519.publicKey pubkey)
  !sig <- mapCrypto "ed25519 sig" (Ed25519.signature sigBytes)
  Right (isNothing (ed25519StrictRefusal pubkey sigBytes) && Ed25519.verify pk msg sig)

-- | Which of the exact set's three PRE-EQUATION refusals these bytes hit, first in
-- the order S, encodings (A then R), small order (A then R); 'Nothing' when none
-- does and only the equation is left to decide. Expects a 32-byte key and a
-- 64-byte signature (anything else is refused as @"length"@).
ed25519StrictRefusal :: BS.ByteString -> BS.ByteString -> Maybe String
ed25519StrictRefusal pubkey sigBytes
  | BS.length pubkey /= 32 || BS.length sigBytes /= 64 = Just "length"
  | not (ed25519ScalarCanonical sigBytes) = Just "S_ge_L"
  | otherwise = case (decodePoint pubkey, decodePoint (BS.take 32 sigBytes)) of
      (Nothing, _) -> Just "noncanonical_A"
      (_, Nothing) -> Just "noncanonical_R"
      (Just a, Just r)
        | smallOrder a -> Just "small_order_A"
        | smallOrder r -> Just "small_order_R"
        | otherwise -> Nothing

-- | RFC 8032 §5.1.7 step 1: the signature's @S@ half, read as a little-endian
-- integer, is in @[0, L)@. False for a signature that is not 64 bytes.
ed25519ScalarCanonical :: BS.ByteString -> Bool
ed25519ScalarCanonical sigBytes
  | BS.length sigBytes /= 64 = False
  | otherwise = leInteger (BS.drop 32 sigBytes) < ed25519L

-- | The order of the Ed25519 base point: L = 2^252 + 27742317777372353535851937790883648493.
ed25519L :: Integer
ed25519L = 2 ^ (252 :: Int) + 27742317777372353535851937790883648493

leInteger :: BS.ByteString -> Integer
leInteger = BS.foldr (\b acc -> acc * 256 + fromIntegral b) 0

-- ── RFC 8032 §5.1.3 point decoding, canonical only (affine, Integer) ─────────

fieldP :: Integer
fieldP = 2 ^ (255 :: Int) - 19

curveD :: Integer
curveD = (-121665 * modInv 121666) `mod` fieldP

modPow :: Integer -> Integer -> Integer
modPow b0 e0 = go (b0 `mod` fieldP) e0 1
  where
    go _ 0 acc = acc
    go b e acc = go (b * b `mod` fieldP) (e `div` 2) (if odd e then acc * b `mod` fieldP else acc)

modInv :: Integer -> Integer
modInv x = modPow x (fieldP - 2)

-- | Decode a 32-byte point encoding, refusing a non-canonical one: @y >= p@,
-- @x = 0@ with the sign bit set, or no square root (not a curve point).
decodePoint :: BS.ByteString -> Maybe (Integer, Integer)
decodePoint enc
  | y >= fieldP = Nothing
  | (v * x0 * x0 - u) `mod` fieldP == 0 = finish x0
  | (v * x0 * x0 + u) `mod` fieldP == 0 = finish (x0 * modPow 2 ((fieldP - 1) `div` 4) `mod` fieldP)
  | otherwise = Nothing
  where
    raw = leInteger enc
    signBit = raw `div` (2 ^ (255 :: Int))
    y = raw `mod` (2 ^ (255 :: Int))
    u = (y * y - 1) `mod` fieldP
    v = (curveD * y * y + 1) `mod` fieldP
    x0 = u * modPow v 3 * modPow (u * modPow v 7) ((fieldP - 5) `div` 8) `mod` fieldP
    finish x
      | x == 0 && signBit == 1 = Nothing
      | x `mod` 2 /= signBit = Just ((fieldP - x) `mod` fieldP, y)
      | otherwise = Just (x, y)

-- | The twisted-Edwards addition law (a = -1), complete on the curve.
pointAdd :: (Integer, Integer) -> (Integer, Integer) -> (Integer, Integer)
pointAdd (x1, y1) (x2, y2) =
  let t = curveD * x1 * x2 * y1 * y2 `mod` fieldP
      x3 = (x1 * y2 + x2 * y1) * modInv (1 + t) `mod` fieldP
      y3 = (y1 * y2 + x1 * x2) * modInv (1 - t) `mod` fieldP
   in (x3, y3)

-- | @[8]P@ is the identity @(0, 1)@.
smallOrder :: (Integer, Integer) -> Bool
smallOrder pt =
  let dbl q = pointAdd q q
   in dbl (dbl (dbl pt)) == (0, 1)

secretKey25519 :: BS.ByteString -> Either CodecError Ed25519.SecretKey
secretKey25519 seed
  | BS.length seed /= 32 = Left (BadCrypto "ed25519 seed must be 32 bytes")
  | otherwise = mapCrypto "ed25519 seed" (Ed25519.secretKey seed)

-- ── Ed448 (native agility) ───────────────────────────────────────────────────

-- | Derive the 57-byte Ed448 public key from a 57-byte seed.
ed448PubkeyFromSeed :: BS.ByteString -> Either CodecError BS.ByteString
ed448PubkeyFromSeed seed = do
  !sk <- secretKey448 seed
  Right (BA.convert (Ed448.toPublic sk))

-- | Deterministically sign @msg@ with the 57-byte seed, returning the 114-byte
-- signature.
ed448Sign :: BS.ByteString -> BS.ByteString -> Either CodecError BS.ByteString
ed448Sign seed msg = do
  !sk <- secretKey448 seed
  let !pk = Ed448.toPublic sk
      !sig = Ed448.sign sk pk msg
  Right (BA.convert sig)

-- | Verify a 114-byte Ed448 signature over @msg@ under a 57-byte public key.
--
-- NOT the strict set (C DRAFT 5 §2 item 7's RFC 8032 §5.2.7 refusals): this is
-- crypton's verifier as-is, reached only by the crypto-agility CODEC corpus. The
-- peer verifies no protocol signature under Ed448 — 'EntityCore.Identity' dispatches
-- @ed25519@ only, and any other key_type does not verify — so no signature the
-- protocol defines reaches this function. A peer that starts verifying Ed448 on the
-- wire owes the four refusals here first.
ed448Verify :: BS.ByteString -> BS.ByteString -> BS.ByteString -> Either CodecError Bool
ed448Verify pubkey msg sigBytes = do
  !pk <- mapCrypto "ed448 pubkey" (Ed448.publicKey pubkey)
  !sig <- mapCrypto "ed448 sig" (Ed448.signature sigBytes)
  Right (Ed448.verify pk msg sig)

secretKey448 :: BS.ByteString -> Either CodecError Ed448.SecretKey
secretKey448 seed
  | BS.length seed /= 57 = Left (BadCrypto "ed448 seed must be 57 bytes")
  | otherwise = mapCrypto "ed448 seed" (Ed448.secretKey seed)

-- ── crypton CryptoFailable → Either CodecError ───────────────────────────────

mapCrypto :: String -> CE.CryptoFailable a -> Either CodecError a
mapCrypto what = CE.onCryptoFailure (\e -> Left (BadCrypto (what ++ ": " ++ show e))) Right
