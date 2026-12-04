{-# LANGUAGE OverloadedStrings #-}

-- | R-k and R-l of SWEEP-RECIPE-0.8.2.31-to-0.8.3.13 — both conformant by source
-- read on this peer and pinned here so they cannot regress (no rule of this sweep
-- has an oracle gate). Each row names its PLANT.
--
-- R-k (§4.7, 0.8.2.29; CBOR §6.3; fn ¹⁴(e)): a CBOR major-type-6 item ANYWHERE in
-- any entity's @data@, at any depth, @included@ entities too, and tag 55799 like
-- any other, is @400 non_canonical_ecf@. The tags are SPLICED into an otherwise
-- valid frame, so the untagged antecedent decodes and the refusal is the tag's.
--
-- R-l (§6.5, 0.8.2.30; fn ¹⁴(f)): @501@ is reachable only AFTER
-- @check_permission@ — an unimplemented operation outside the caller's grant is
-- @403@, never a disclosure that the operation does not exist.
module TagAndOrderSpec (spec) where

import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Codec.CBOR (encode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model
import EntityCore.Wire (envelopeOfFrame, makeExecute, preAdmissionRefusal)
import PeerHarness

marker :: Value
marker = VText "TAG-MARKER-0001"

-- | An envelope whose root is an EXECUTE and whose one @included@ entity nests
-- 'marker' three maps deep in its @data@.
fixture :: (BS.ByteString, Entity)
fixture =
  let nested = makeEntity "primitive/any" (VMap [(VText "a", VMap [(VText "b", VMap [(VText "c", marker)])])])
      exec = makeExecute "k" "system/validate/echo" "echo" (makeEntity "primitive/any" (VMap [])) Nothing (BS.replicate 33 0) Nothing
   in (encode (envelopeToCbor (Envelope exec [(entHash nested, nested)])), exec)

-- | Replace the FIRST occurrence of @needle@ in @hay@ (it must occur exactly once).
splice :: BS.ByteString -> BS.ByteString -> BS.ByteString -> BS.ByteString
splice needle replacement hay =
  let (pre, rest) = BS.breakSubstring needle hay
   in if BS.null rest || not (BS.null (snd (BS.breakSubstring needle (BS.drop 1 rest))))
        then error "splice: needle absent or not unique"
        else pre <> replacement <> BS.drop (BS.length needle) rest

refusal :: BS.ByteString -> Maybe (Int, Text)
refusal payload = case envelopeOfFrame payload of
  Left e -> Just (preAdmissionRefusal (Right e))
  Right _ -> Nothing

spec :: Spec
spec = do
  describe "R-k: tag policy at ANY nesting depth, tag 55799 a member (§4.7, CBOR §6.3)" $ do
    let (payload, exec) = fixture
    it "antecedent: the untagged frame decodes" $
      refusal payload `shouldBe` Nothing

    -- PLANT K1: check tags at depth 0 only (nested decodes skip the reject).
    it "(1) tag 0 three maps deep inside an INCLUDED entity's data -> 400 non_canonical_ecf" $ do
      let m = encode marker
      refusal (splice m (BS.singleton 0xc0 <> m) payload) `shouldBe` Just (400, "non_canonical_ecf")

    -- PLANT K2: special-case 55799 (self-described CBOR) as transparent.
    it "(2) tag 55799 wrapping the ROOT entity's whole data -> 400 non_canonical_ecf" $ do
      let d = encode (entData exec)
      refusal (splice d (BS.pack [0xd9, 0xd9, 0xf7] <> d) payload) `shouldBe` Just (400, "non_canonical_ecf")

  describe "R-l: 501 is reachable only AFTER check_permission (§6.5, 0.8.2.30)" $ do
    let noop = makeEntity "primitive/any" (VMap [])
    -- PLANT L1: test the handler's operations BEFORE check_permission (answer 501
    -- for an op the handler does not implement, whatever the grant).
    it "an unimplemented op OUTSIDE the caller's grant -> 403 capability_denied" $ do
      h <- newH False
      r <- call h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]] "system/tree" "frobnicate" noop Nothing
      (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")
    -- Antecedent through the same call: the same op INSIDE the grant reaches the
    -- handler, which does not implement it.
    it "antecedent: the same unimplemented op INSIDE the grant -> 501 unsupported_operation" $ do
      h <- newH False
      r <- call h [grantOf ["system/tree"] ["frobnicate"] ["*", "/*/*"]] "system/tree" "frobnicate" noop Nothing
      (rStatus r, rCode r) `shouldBe` (501, Just "unsupported_operation")
    it "regression: an IMPLEMENTED op outside the grant is 403 too" $ do
      h <- newH False
      r <- call h [grantOf ["system/tree"] ["get"] ["*", "/*/*"]] "system/tree" "put" noop Nothing
      (rStatus r, rCode r) `shouldBe` (403, Just "capability_denied")
