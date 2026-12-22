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
--
-- K-29-1 AL-7 (2026-10-16): authenticate and hello gain optional @once_max_ms@
-- (primitive/uint), execute optional @audience@ (system/peer-id — the oracle's
-- render; the brief had said primitive/string). The three digests below are the
-- candidate oracle's own (go 8dab8b9, its type_system WARN's "local" hash), so this
-- peer's render is byte-identical to the oracle's for all three.
--
-- EXTENSION-DURABILITY retired (2026-11-17): execute loses `durability_request` and
-- execute/response loses `durability`. The two digests below are the candidate
-- oracle's own render (its type_system WARN's "local" hash before this change), so
-- both are byte-identical to the oracle's again.
--
-- 0.8.3.40 (`once` leaves the core, 2026-12-01): authenticate and hello lose
-- `once_max_ms`, execute loses `once`. The three digests below are the oracle's own
-- render at go 934d066e (its type_system_*_match "local" hash); AL-7's were
-- 5fc0a6a1…, 83872d91… and 0168a521….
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
    ("system/protocol/connect/session-proof", (Nothing, "2a6b5a26086c55074ee63727b1232a29305f4e728ae5afa816223a33ebf922cd"))
    -- 0.8.3.34 (§3.6, §5.1): + `nonce` (primitive/bytes, optional); go's render, which
    -- this peer equals. Without it (until 2026-11-27) ours was f0f4b7e7…5326.
  , ("system/capability/token", (Just "a5e7ebbd1d0064c309e54dc3b1cf8b65100ca0ce1635713702f1cb079d140d6b", "a2e9d1c469303a0e8feab99971dee3287e1ca3d2b87401702798aa873a4fd960"))
  , -- spike/plain (carried-request DRAFT 2): + expires_at, + once
    ( "system/protocol/execute"
    , (Just "71dd3207bb7b5506b903d608e6a4ce45ab66778eff623fa1fd07a8edb054da77", "002dedb60f351934055a460a9983f262ab6e53036bd45196b683d4a77775f7a3")
    )
  , -- post-0.8.3.30 C DRAFT 5 §2 item 7a: `algorithm` removed from the type
    ( "system/signature"
    , (Just "a15f82c83279a6a982d236b4c848f62ba5af6e25f2379fa9b769eafd18047024", "7f2fdbed6e49e3fc43fa9081f8305fa9245028d769a5fba629b514d9d262001c")
    )
  , -- spike/plain §3a: + request (system/hash, optional)
    -- + `budget_consumed` (primitive/uint, optional, core §3.3), 2026-11-27: the oracle's
    -- render of the spec's block (go 14ac2151's type_system_*_match "local" hash).
    -- Without it, 5dc73695…15c2.
    ( "system/protocol/execute/response"
    , (Just "abb33f5811fef22c2e8baeb96108374c2c38ccef80136814cbe5e004071a4eb5", "defe1d0dc4513a61c6d23e8a42bdcfb73cadda556a4613d10adac1f864fd7a3c")
    )
  , -- 2026-11-27, each the oracle's render of the spec's block (go 14ac2151); the corpus
    -- still carries the old shape, which was this peer's render until then:
    -- no `peer_id` (NATIVE §10.1 [MUST]); with it, 47772b56…f322 (corpus).
    ( "system/peer"
    , (Just "47772b56d50baa96b99e42cec8dc7d63a699f874ff1e710622c948e9ed2ff322", "fea300f94cf967a54bbabec15a7c3484c2de197f4df7944acb1494c729a4c553")
    )
  , -- core §3.3's `{code, message?}`; with EXTENSION-CONTINUATION's `rejected_marker`,
    -- 5b20c13a…9e5e (corpus).
    ( "system/protocol/error"
    , (Just "5b20c13af577efe9205164e980858fee27f15a5884f15d1b6bb68b02f3179e5e", "9d4fd215bfd959da470a072326125e9ce90211a39ecaf4c0adfdf63349c1d5a7")
    )
  , -- `operation` optional (core §3.11, NATIVE §10.7); required, dd3caa62…a70c (corpus).
    ( "system/delivery-spec"
    , (Just "dd3caa625ef40c3527f8d8f528e4dcfe202a3c9833fac4408166785ac656a70c", "dd6866ff29054b5cb22e4f39e705f6a60d0a4002cc0c379373659b2a99714e1e")
    )
  , -- -E E2a (2026-12-07, §3.7's blocks are the home): + `constraint_keys` on
    -- system/handler; the manifest as its block states it (no `extends`, `pattern`
    -- optional, + `constraint_keys`). Ours equals the go pilot's pin of the oracle's
    -- render of the spec's block (go 92d8350d); the corpus still carries the old shapes.
    -- core 0.8.4.13 (-J, 2026-12-09): + `expression` (system/hash, optional). Ours is
    -- the type floor rendered from the 0.8.4.13 text; without it, ff85b74c…1719 (the
    -- 0.8.4.11 render, the go oracle d5f4d5cb's census expectation).
    ( "system/handler"
    , (Just "dd2302c241b75a2f412b6208b0140782dcc1443280a27c27a5baa4d6c0919935", "580b25a301788f341c39355fe73bc437b75f6969aca52271f622cbc4e12c7c25")
    )
  , ( "system/handler/manifest"
    , (Just "cae7ff32dada03996aaf05682ef7413746606e7c31ba47e025e9c26d63f1e2e7", "c4b837b77021974766bf7b96b554a553919816ecc431b71914927df577e971e9")
    )
  , -- K-08r-1 (2026-12-08, core 0.8.4.11 §3.11's block): + `chain_depth`
    -- (primitive/uint, optional). Ours equals the oracle's "local" render of the spec's
    -- block (its type_system_bounds_match message); without it, cd0b0a87…422d (corpus).
    ( "system/bounds"
    , (Just "cd0b0a87f5ce9ad61852eec0c842de30e55ffdf4fd472936827a4f3bb90e422d", "af53b40263acc7eb6ec66237cc7bfc3a82da24ba18e11443e1a43fba836af05e")
    )
  , -- F354 / -C Am. 5 row 57 (2026-12-09): `"fields": {}` as NTS §4.9 writes it. Ours
    -- equals the type floor rendered from the text (type-registry-core-vectors); the
    -- harvest corpus omits `fields` (2a887a7e…), which arch ruled wrong.
    ( "system/deletion-marker"
    , (Just "2a887a7ed8cf9c479c1f5038e4ea8aa39108e1b5cf5c7850dff857968c068dc0", "e165826008b460b1dc812e3a592621df068490aa8edf4a4cfb104e721c7e342f")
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
