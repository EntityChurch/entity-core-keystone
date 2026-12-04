{-# LANGUAGE OverloadedStrings #-}

-- | Q-7 of SWEEP-RECIPE-0.8.3.23-to-proposal-post-23-rev1 — proposal P-7: a finite,
-- declared bound on the nesting depth of a received frame (default 64), enforced at
-- or before EVERY walk of the received bytes. A frame past it is @400
-- invalid_request@, pre-admission (§4.11), and the peer keeps serving (C-1: a
-- status-only row cannot see a crash, so every refusal row is followed by a request
-- on the SAME connection that must succeed).
--
-- Levels: every array, map and tag head counts one, the outermost item is depth 1
-- (so 64 nested arrays around a scalar are depth 64).
--
-- PLANTS (each must redden a named example):
--   N1 no bound (openLevel always admits)          → "walks", "wire: bound + 1"
--   N2 bound only in the strict decoder, not in the
--      well-formedness / salvage walk               → "walks" (decodeSalvage row)
--   N3 bound 4                                      → "wire: positive control", "walks"
module DepthBoundSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.CBOR (decode, decodeSalvage, decodeStrictWalk, maxReceivedDepth)
import EntityCore.Codec.Error (CodecError (..))
import EntityCore.Codec.Value (Value (..))
import EntityCore.Wire (preAdmissionRefusal)

import WireHarness

-- | Depth of a decoded value, counted as the bound counts it (a container is a level).
depthOf :: Value -> Int
depthOf v = case v of
  VArray xs -> 1 + maximum (0 : map depthOf xs)
  VMap kvs -> 1 + maximum (0 : concatMap (\(k, x) -> [depthOf k, depthOf x]) kvs)
  _ -> 0

-- | @n@ nested single-element arrays around @0x00@ (depth n).
nestA :: Int -> BS.ByteString
nestA n = BS.replicate n 0x81 <> BS.singleton 0x00

nestV :: Int -> Value
nestV 0 = VUInt 0
nestV n = VArray [nestV (n - 1)]

-- | A valid hello whose unknown params field nests the frame to EXACTLY @total@
-- (the field's value sits under the params data map; 'depthOf' checks the result
-- wherever the frame still decodes).
helloAtDepth :: Text -> Int -> BS.ByteString
helloAtDepth rid total =
  let base = either (error . show) depthOf (decode (helloWith "probe" [(VText "xdeep", VUInt 0)]))
      -- with the field a scalar, the base frame's deepest container is the params
      -- data map holding it, so the field's arrays start one level below `base`
   in helloWith rid [(VText "xdeep", nestV (total - base))]

isTooDeep :: Either CodecError a -> Bool
isTooDeep (Left (TooDeep _)) = True
isTooDeep _ = False

spec :: Spec
spec = describe "Q-7 / P-7: a declared received-nesting-depth bound (64), at every walk" $ do
  it "the bound is the declared constant 64 and TooDeep maps to 400 invalid_request" $ do
    maxReceivedDepth `shouldBe` 64
    preAdmissionRefusal (Right (TooDeep "x")) `shouldBe` (400, "invalid_request")

  it "walks: each walk of received bytes enforces the bound BY ITSELF (decode, the well-formedness/salvage walk, the strict walk)" $ do
    let walks :: [(String, BS.ByteString -> Either CodecError ())]
        walks = [("decode", fmap (const ()) . decode), ("decodeSalvage", fmap (const ()) . decodeSalvage), ("decodeStrictWalk", fmap (const ()) . decodeStrictWalk)]
        -- (label, bytes, refused?)
        rows :: [(String, BS.ByteString, Bool)]
        rows =
          [ ("64 arrays (at the bound)", nestA 64, False)
          , ("65 arrays (bound + 1)", nestA 65, True)
          , ("20000 arrays", nestA 20000, True)
          , ("63 maps {\"a\": ...} around 0 (depth 63)", BS.concat (replicate 63 (BS.pack [0xa1, 0x61, 0x61])) <> BS.singleton 0x00, False)
          , ("64 maps", BS.concat (replicate 64 (BS.pack [0xa1, 0x61, 0x61])) <> BS.singleton 0x00, False)
          , ("65 maps", BS.concat (replicate 65 (BS.pack [0xa1, 0x61, 0x61])) <> BS.singleton 0x00, True)
          , ("64 arrays around a tag head (the tag is level 65)", BS.replicate 64 0x81 <> BS.pack [0xc0, 0x00], True)
          , ("32 arrays and 33 maps interleaved (65)", BS.concat (replicate 32 (BS.pack [0x81, 0xa1, 0x61, 0x61])) <> BS.pack [0x81, 0x00], True)
          ]
        bad =
          [ (w, lbl, either show (const "ok") r)
          | (w, f) <- walks
          , (lbl, b, refused) <- rows
          , let r = f b
          , if refused then not (isTooDeep r) else isTooDeep r
          ]
    bad `shouldBe` ([] :: [(String, String, String)])

  it "wire: positive control — the peer's own hello, and a hello nested to EXACTLY 64, are served 200" $
    withListeningPeer $ \_ port -> do
      -- one connection each: a second hello on an established connection is a 409
      let f64 = helloAtDepth "d-64" 64
      either (error . show) depthOf (decode f64) `shouldBe` 64
      a0 <- withEstConn port $ \s -> rxSend s (helloFrame "d-own")
      a1 <- withEstConn port $ \s -> rxSend s f64
      (a0, a1) `shouldBe` (Answer 200 "" "d-own", Answer 200 "" "d-64")

  it "wire: bound + 1 (a hello nested to 65) → 400 invalid_request, and the same connection then serves a hello" $
    withListeningPeer $ \_ port -> withEstConn port $ \s -> do
      let f65 = helloAtDepth "d-65" 65
      isTooDeep (decode f65) `shouldBe` True
      a <- rxSend s f65
      b <- rxSend s (helloFrame "d-after")
      let okA = case a of Answer 400 "invalid_request" _ -> True; _ -> False
      (okA, a, b) `shouldBe` (True, a, Answer 200 "" "d-after")

  it "wire: the 20 000-deep frame → 400 invalid_request (uncorrelated: no id is recoverable), the same connection then serves a hello, and so does a fresh one" $
    withListeningPeer $ \_ port -> do
      (a, b) <- withEstConn port $ \s -> do
        a <- rxSend s (nestA 20000)
        b <- rxSend s (helloFrame "deep-after")
        pure (a, b)
      c <- withEstConn port $ \s -> rxSend s (helloFrame "deep-fresh")
      (a, b, c) `shouldBe` (Answer 400 "invalid_request" "", Answer 200 "" "deep-after", Answer 200 "" "deep-fresh")
