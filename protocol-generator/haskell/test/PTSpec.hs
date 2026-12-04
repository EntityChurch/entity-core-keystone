{-# LANGUAGE OverloadedStrings #-}

-- | PT — pseudocode transcription (2026-10-24). One row per arm of three §5.2
-- functions in the pinned 0.8.3.29 snapshot (@ENTITY-CORE-PROTOCOL.md@):
-- @signature_verifies@ ('signatureVerifies'), @effective_targets@
-- ('effectiveTargets') and @check_resource_scope@ ('checkResourceScope'). Row names
-- carry the arm id (SV*, ET*, CRS*); every refusal sits beside an admitted control
-- that differs only in the input the arm is about.
--
-- Arms already covered exactly elsewhere, and therefore NOT repeated here:
--   ET1  ScopeAlgebraSpec "THE TWO EMPTIES ARE DISTINCT: absent resource is (mempty, False)"
--   ET3  Post29Spec (F156a) / (F156b), ScopeAlgebraSpec "an unmatchable caller exclude covers every target"
--   ET5  ScopeAlgebraSpec "ACCEPT: a target no exclude covers survives, in the caller's OWN spelling"
module PTSpec (spec) where

import Data.ByteString (ByteString)
import qualified Data.ByteString as BS
import Data.Text (Text)
import Test.Hspec

import EntityCore.Capability (Scope (..), checkResourceScope, effectiveTargets)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Identity (Identity (..), signEntity, signatureVerifies)
import EntityCore.Model
import PeerHarness (seedIdentity, treeGetResource)

local :: Text
local = "2KHoAk7A5JmhygZJAdBua8iRD1CnBoJRfUBHgZeXNRTeFg"

inc :: Entity -> (ByteString, Entity)
inc e = (entHash e, e)

-- | Replace one member of an entity's data map, re-deriving its hash.
withMember :: Text -> Value -> Entity -> Entity
withMember k v e = case entData e of
  VMap kvs -> makeEntity (entType e) (VMap [(kk, if kk == VText k then v else vv) | (kk, vv) <- kvs])
  _ -> e

who, other :: Identity
who = seedIdentity 0x71
other = seedIdentity 0x72

tgt, tgtX :: Entity
tgt = makeEntity "test/pt-target" (VMap [(VText "tag", VText "H")])
tgtX = makeEntity "test/pt-target" (VMap [(VText "tag", VText "X")])

-- | signature_verifies(H, who, who's peer entity, included).
sv :: [Entity] -> Bool
sv = signatureVerifies (entHash tgt) (idIdentityHash who) (idPeerEntity who) . map inc

good, bad :: Entity
good = signEntity who tgt
-- right target, right signer, bytes that do not verify
bad = withMember "signature" (VBytes (BS.replicate 64 0x00)) good

execWith :: Value -> Entity
execWith r = makeEntity "system/protocol/execute" (VMap [(VText "operation", VText "get"), (VText "resource", r)])

et :: [Text] -> [Text] -> [Text]
et ts ex = fst (effectiveTargets local (execWith (treeGetResource ts ex)))

crs :: [Text] -> [Text] -> [Text] -> [Text] -> Bool
crs incl gexcl ts ex = checkResourceScope local local (treeGetResource ts ex) (Scope incl gexcl)

spec :: Spec
spec = describe "PT" $ do
  describe "PT signature_verifies (§5.2, 0.8.3.29)" $ do
    it "PT SV1 one genuine signature, target H, signer matches, verifies -> true" $
      sv [good] `shouldBe` True
    it "PT SV2 no system/signature in included (empty; only other types) -> false; control SV1" $
      (sv [], sv [tgt, idPeerEntity who], sv [tgt, idPeerEntity who, good]) `shouldBe` (False, False, True)
    it "PT SV3 the signer's GENUINE signature over a different hash X -> false; control over H -> true" $
      (sv [signEntity who tgtX], sv [good]) `shouldBe` (False, True)
    it "PT SV4 signer field names another identity (bytes by the signer's key over H) -> false; control -> true" $
      (sv [withMember "signer" (VBytes (idIdentityHash other)) good], sv [good]) `shouldBe` (False, True)
    it "PT SV5 target and signer match, bytes do not verify -> false; control -> true" $
      (sv [bad], sv [good]) `shouldBe` (False, True)
    it "PT SV6 order-independence: non-verifying decoy before -> true, after -> true" $
      (sv [bad, good], sv [good, bad]) `shouldBe` (True, True)
    it "PT SV7 another signer's valid signature over H listed first, genuine present -> true; that one alone -> false" $
      (sv [signEntity other tgt, good], sv [signEntity other tgt]) `shouldBe` (True, False)
    it "PT SV8 another type carrying matching target/signer/signature is ignored: alone -> false; control -> true" $
      (sv [makeEntity "test/pt-lookalike" (entData good)], sv [makeEntity "test/pt-lookalike" (entData good), good])
        `shouldBe` (False, True)

  describe "PT effective_targets (§5.2, 0.8.3.29)" $ do
    it "PT ET2 targets absent / empty -> []; control [qA] -> [qA]" $
      ( fst (effectiveTargets local (execWith (VMap [])))
      , et [] []
      , et ["system/type/qA"] []
      )
        `shouldBe` ([], [], ["system/type/qA"])
    it "PT ET4 a caller-excluded target is skipped, an uncovered sibling kept; control no exclude keeps both" $
      (et ["system/type/qA", "system/type/qB"] ["system/type/qB"], et ["system/type/qA", "system/type/qB"] [])
        `shouldBe` (["system/type/qA"], ["system/type/qA", "system/type/qB"])
    it "PT ET6 a NEVER_MATCH target is not removed by any caller exclude (stays); control a matchable target is" $
      (et ["../x"] ["*"], et ["system/type/x"] ["*"]) `shouldBe` (["../x"], [])
    it "PT ET7 several survivors keep the caller's order" $
      (et ["c/z", "a/x", "b/y"] [], et ["c/z", "a/x", "b/y"] ["a/x"])
        `shouldBe` (["c/z", "a/x", "b/y"], ["c/z", "b/y"])

  describe "PT check_resource_scope (§5.2, 0.8.3.29)" $ do
    it "PT CRS1 concrete target covered by grant include, no excludes -> true" $
      crs ["app/*"] [] ["app/x"] [] `shouldBe` True
    it "PT CRS2 concrete target failing validate_absolute_path (//, DEL) -> false; control app/x -> true" $
      (crs ["app/*"] [] ["app//x"] [], crs ["app/*"] [] ["app/x\DEL"] [], crs ["app/*"] [] ["app/x"] [])
        `shouldBe` (False, False, True)
    it "PT CRS3 target not covered by grant include -> false; control -> true" $
      (crs ["app/*"] [] ["other/x"] [], crs ["app/*"] [] ["app/x"] []) `shouldBe` (False, True)
    it "PT CRS4 pattern target, overlapping grant exclude not caller-covered -> false; caller-covered -> true" $
      (crs ["app/*"] ["app/secret"] ["app/*"] [], crs ["app/*"] ["app/secret"] ["app/*"] ["app/secret"])
        `shouldBe` (False, True)
    it "PT CRS5 pattern target, NON-overlapping grant exclude -> true; control overlapping -> false" $
      (crs ["*"] ["other/secret"] ["app/*"] [], crs ["*"] ["app/secret"] ["app/*"] [])
        `shouldBe` (True, False)
    it "PT CRS6 pattern target, grant exclude canonicalizing to NEVER_MATCH -> false; control matchable -> true" $
      (crs ["app/*"] ["../x"] ["app/*"] [], crs ["app/*"] ["other/x"] ["app/*"] [])
        `shouldBe` (False, True)
    it "PT CRS7 concrete target matching a grant exclude -> false; control unmatched -> true" $
      (crs ["app/*"] ["app/secret"] ["app/secret"] [], crs ["app/*"] ["app/secret"] ["app/x"] [])
        `shouldBe` (False, True)
    it "PT CRS8 concrete target, grant exclude NEVER_MATCH -> false; control matchable -> true" $
      (crs ["app/*"] ["../x"] ["app/x"] [], crs ["app/*"] ["other/y"] ["app/x"] [])
        `shouldBe` (False, True)
    it "PT CRS9 over effective_targets: an out-of-grant target the caller excluded is not checked -> true; control -> false" $
      (crs ["app/*"] [] ["app/x", "outside"] ["outside"], crs ["app/*"] [] ["app/x", "outside"] [])
        `shouldBe` (True, False)
    it "PT CRS10 every effective target must pass: one bad among good -> false; control all good -> true" $
      (crs ["app/*"] [] ["app/x", "outside", "app/y"] [], crs ["app/*"] [] ["app/x", "app/y"] [])
        `shouldBe` (False, True)
    it "PT CRS11 empty effective set (all caller-excluded; unmatchable caller exclude) -> true; control -> false" $
      (crs ["app/*"] [] ["outside"] ["outside"], crs ["app/*"] [] ["outside"] ["../x"], crs ["app/*"] [] ["outside"] [])
        `shouldBe` (True, True, False)
    it "PT CRS12 empty effective set (every target caller-excluded) under a grant with a NEVER_MATCH exclude -> true; control one target not excluded -> false" $
      (crs ["app/*"] ["../x"] ["outside"] ["outside"], crs ["app/*"] ["../x"] ["app/x", "outside"] ["outside"])
        `shouldBe` (True, False)
    it "PT CRS13 empty targets list (and absent targets) -> true; control CRS1's covered target -> true, uncovered -> false" $
      ( crs ["app/*"] [] [] []
      , checkResourceScope local local (VMap []) (Scope ["app/*"] [])
      , crs ["app/*"] [] ["app/x"] []
      , crs ["app/*"] [] ["other/x"] []
      )
        `shouldBe` (True, True, True, False)
