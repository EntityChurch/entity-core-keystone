{-# LANGUAGE OverloadedStrings #-}

-- | A-HS-009 byte-diff: render all 53 §9.5 core types from the in-code model and
-- assert each entity's content_hash is byte-identical to the Go-rendered
-- @type-registry-vectors.cbor@ set (the S8 drift target). The codec being
-- byte-green at S2 means the only residual risk is field-shape data, which this
-- per-type digest diff catches. Mirrors the Zig A-ZIG-008 test / TS
-- type-registry.test.ts.
module TypeRegistrySpec (spec) where

import Control.Monad (forM_)
import qualified Data.ByteString as BS
import Data.List (find)
import qualified Data.Map.Strict as Map
import Data.Text (Text)
import qualified Data.Text as T
import Numeric (showHex)
import Test.Hspec

import EntityCore.Codec.CBOR (decode)
import EntityCore.Codec.Value (Value (..))
import EntityCore.Model (Entity (..), makeEntity)
import EntityCore.TypeDefs (TypeDef (..), allTypes, coreTypeCount, typeDefData)

vectorsPath :: FilePath
vectorsPath = "../shared/test-vectors/type-registry/type-registry-vectors.cbor"

spec :: Spec
spec = describe "A-HS-009: §9.5 53-type registry render byte-diff" $ do
  raw <- runIO (BS.readFile vectorsPath)
  let parsed = do
        root <- either (Left . show) Right (decode raw)
        case root of
          VArray items -> traverse parseVector items
          _ -> Left "vector root not an array"
  case parsed of
    Left e -> it "loads the vector set" $ expectationFailure e
    Right rows -> do
      let want = Map.fromList rows
      it "rendered exactly 53 core types" $
        coreTypeCount `shouldBe` (53 :: Int)
      forM_ allTypes $ \td ->
        let e = makeEntity "system/type" (typeDefData td)
            -- entHash = 0x00 format byte ‖ 32-byte SHA-256 digest; the
            -- vector carries the bare digest after the "ecf-sha256:" prefix.
            gotHex = hexOf (BS.drop 1 (entHash e))
         in case lookup (tdName td) aheadOfCorpus of
              -- A DECLARED divergence, pinned both ways: not the corpus's bytes, and
              -- exactly the bytes this peer chose.
              Just (corpusHex, oursHex) ->
                it (T.unpack (tdName td) ++ " is AHEAD of the Go vector, by a pinned hash") $ do
                  Map.lookup (tdName td) want `shouldBe` Just corpusHex
                  gotHex `shouldBe` oursHex
              Nothing ->
                it (T.unpack (tdName td) ++ " content_hash byte-identical to the Go vector") $
                  case Map.lookup (tdName td) want of
                    Nothing -> expectationFailure ("type missing from vector set: " ++ T.unpack (tdName td))
                    Just wantHex -> gotHex `shouldBe` wantHex

-- | Types this peer renders AHEAD of the shared go-rendered corpus, with (the
-- corpus's digest, ours). The corpus at @shared/test-vectors/type-registry/@ is not
-- this peer's to edit; when it moves, the entry goes.
--
-- Revision 14 (2026-10-12): @system/capability/revocation@ is BACK on the corpus
-- (@959ece55…@) — revision 13 §0.4 withdrew the marker's @expires_at@, so its row is
-- the ordinary byte-identical one again. @system/capability/policy-entry@ gains
-- S-15's optional @expires_at@ and @parent@. The second digest below is THIS PEER'S
-- RENDER of the revision-14 shape, not a shared corpus vector.
aheadOfCorpus :: [(Text, (Text, Text))]
aheadOfCorpus =
  [ ( "system/capability/policy-entry"
    , ("35b8798e8a3812ffb4da1c18e3d03efec618243304400008778ba4bd213bc4e7", "fd7e1f50136b82b22b6e56365ccd23564d5109ce27b77ff6dcf1282db1300482")
    )
  ]

-- | Parse one @{name, content_hash, ...}@ vector row → (name, digest-hex).
parseVector :: Value -> Either String (Text, Text)
parseVector (VMap kvs) = do
  name <- field "name"
  ch <- field "content_hash"
  case T.stripPrefix "ecf-sha256:" ch of
    Just d -> Right (name, d)
    Nothing -> Left ("content_hash without ecf-sha256 prefix: " ++ T.unpack ch)
  where
    field n = case snd <$> find (\(k, _) -> k == VText n) kvs of
      Just (VText t) -> Right t
      _ -> Left ("vector missing text field " ++ T.unpack n)
parseVector _ = Left "vector row not a map"

hexOf :: BS.ByteString -> Text
hexOf = T.pack . concatMap byteHex . BS.unpack
  where
    byteHex w = let s = showHex w "" in if length s == 1 then '0' : s else s
