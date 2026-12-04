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
spec = describe "A-HS-009: §9.5 54-type registry render byte-diff" $ do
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
      it "rendered exactly 54 core types (the §9.5 floor at type system 4.7)" $
        coreTypeCount `shouldBe` (54 :: Int)
      forM_ allTypes $ \td ->
        let e = makeEntity "system/type" (typeDefData td)
            -- entHash = 0x00 format byte ‖ 32-byte SHA-256 digest; the
            -- vector carries the bare digest after the "ecf-sha256:" prefix.
            gotHex = hexOf (BS.drop 1 (entHash e))
         in case lookup (tdName td) aheadOfCorpus of
              -- A DECLARED divergence, pinned both ways: not the corpus's bytes (or
              -- absent from it), and exactly the bytes this peer chose.
              Just (corpusHex, oursHex) ->
                it (T.unpack (tdName td) ++ " is AHEAD of the Go vector, by a pinned hash") $ do
                  Map.lookup (tdName td) want `shouldBe` corpusHex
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
--
-- The three connect types (core 0.8.3.26 §3.8; type system 4.7 §9.2, §9.3 and the
-- session-proof paragraph) are THIS PEER'S OWN RENDER of 4.7 — no nonce, hello's
-- skew_ms, authenticate's declarations and grant, session-proof new (absent from
-- the corpus). They are diffed against the oracle's at the re-pin.
--
-- Re-pin at go 03e8b27 (2026-10-15): core post-0.8.3.25 B C-10 renames S-15's link
-- @parent@ -> @minted_under@ on policy-entry and adds @minted_under@ to the token;
-- channel proposal K-1/K-2 add optional @channel@ and @declarations@ to
-- session-proof. All three digests below are THIS PEER'S RENDER of those shapes.
aheadOfCorpus :: [(Text, (Maybe Text, Text))]
aheadOfCorpus =
  [ ( "system/capability/policy-entry"
    , (Just "35b8798e8a3812ffb4da1c18e3d03efec618243304400008778ba4bd213bc4e7", "37895a0df581ee2058eb3e5343376e1cb3894c1d397891c4f95a90290e97516c")
    )
  , ( "system/protocol/connect/authenticate"
    , (Just "659b825342b5068724c02154fc8c1d3fac35bf2e54d9f9fe0061c057197746b8", "c3b51a031e0221a47f27c2152021b67f89a86f8a44cd8f030d413e9f35094371")
    )
  , ( "system/protocol/connect/hello"
    , (Just "5c107209cf62a6e3368dfd35bffe4a92efeb4c506d3be167ba1ff6a850e20620", "71cc75da358929728f72d1dd1b36e5e330e63075e23e853bf15034efcb7979f3")
    )
  , -- the carry: session-proof keeps dev's optional channel/declarations (A-79)
    ("system/protocol/connect/session-proof", (Nothing, "251c1e50ccbda894ac3b04cea09390c6f1feff90c0383bf41dc4e3b214594335"))
  , ("system/capability/token", (Just "a5e7ebbd1d0064c309e54dc3b1cf8b65100ca0ce1635713702f1cb079d140d6b", "f0f4b7e7d42f80d065d7a1ee568c347717fda592f30864a641605cef24495326"))
  , -- spike/plain (carried-request DRAFT 2): + expires_at, + once
    ( "system/protocol/execute"
    , (Just "71dd3207bb7b5506b903d608e6a4ce45ab66778eff623fa1fd07a8edb054da77", "19c7f122be129e60923149a94465ab4533e8be72d8cb66a38f175850af1a4ed3")
    )
  , -- spike/plain §3a: + request (system/hash, optional)
    ( "system/protocol/execute/response"
    , (Just "abb33f5811fef22c2e8baeb96108374c2c38ccef80136814cbe5e004071a4eb5", "10774acea7b3ebfe17766bcbb8b30f3e2ddfdec3a617f5bff964cebc2f2b3d02")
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
